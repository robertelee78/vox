//! The rendezvous **service** (ADR-016 §"The rendezvous service and the member
//! bundle record"; the ADR-012 board made reachable).
//!
//! Any node serves this on its [`VoxEndpoint`](crate::transport::quic::VoxEndpoint)
//! and the configured anchors are simply the peers a client publishes to and
//! reads from. It is a request/response protocol on one bi-stream typed
//! [`StreamKind::Rendezvous`]: length-prefixed canonical-CBOR frames
//! ([`crate::transport::framing`]), each request answered in order, the client
//! half-closing when done. The room-board requests:
//!
//! - **`PUT <record>`** for any of the three record kinds — member address
//!   (`0x0007`), pre-join (`0x0008`), member bundle (`0x0012`) — identified by the
//!   record's own struct tag. The server answers `ACCEPTED <previous, revision>`
//!   for board writes or `REJECTED <reason>`.
//!   Every PUT is gated by the existing [`RendezvousStore`] policy: member-only
//!   for the two member kinds (via the [`MembershipOracle`] — the channel's
//!   authenticated membership, ADR-007), self-verifying for pre-join, and the
//!   anti-replay / refresh-floor / TTL / clock-skew / capacity rules for all. The
//!   record is self-authenticating, so the connection's peer need not be its
//!   author: a member may re-publish a peer's current record to a second anchor.
//! - **`GET <channelID, epoch, kinds, known_revision?>`** returns every live record
//!   of the requested kinds as `RECORD <wire>` frames terminated by `END <revision>`.
//!   An exact known revision returns only `END`, without scanning or serializing records.
//!   Revisions change on effective record mutation, expiry and board restart. A client remembers
//!   one only after a complete reply and successful validation/admission/mirroring, scoped to
//!   the authenticated board, room, epoch and requested kinds.
//!   Reading is open to any authenticated peer that knows the channelID (the
//!   rendezvous half of the ADR-005 link **is** the read capability; the
//!   passphrase, never in the link, gates the join). Records come back
//!   parsed-but-unverified: a member verifies them against its membership view
//!   and a joiner against the fingerprint it was given out of band.
//!
//! Computer managers use this same authenticated stream to register, redeem, revoke and
//! query a bounded pair-specific transport capability. These entries are ephemeral, separate
//! from room records, and confer neither room membership nor computer trust. After an anchor
//! restarts the managers re-register retained credentials; ordinary direct reach is independent.
//!
//! Frames are capped at [`MAX_RENDEZVOUS_FRAME`] (measured: a member bundle
//! record with a full one-time prekey is 18 084 bytes, a pre-join record with
//! eight IPv6 endpoints 20 211; the hard bundle cap is
//! [`MAX_PREKEY_BUNDLE_BYTES`]), and a `GET` reply at [`MAX_GET_RECORDS`] frames
//! so a hostile server cannot stream forever. A frame the server cannot parse as
//! a request resets the stream with the ADR-008 coded close
//! ([`wire_error_for`]); a record it can parse but must refuse is answered, not
//! reset, because refusal is the protocol's normal outcome.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use subtle::ConstantTimeEq;

use quinn::{RecvStream, SendStream};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::genesis::Genesis;
use crate::hash::{sha256_concat, Digest32};
use crate::identity::composite::CompositePublicKey;
use crate::nat::record::{
    MemberBundleRecord, PreJoinRecord, RendezvousRecord, MAX_PREKEY_BUNDLE_BYTES,
};
use crate::nat::store::{RendezvousStore, Source, MAX_AUTHORS_PER_BUCKET, MAX_PREJOIN_PER_CHANNEL};
use crate::time::Clock;
use crate::transport::framing::{read_frame, read_frame_until, write_frame};
use crate::transport::quic::{close_code, VoxConnection};
use crate::transport::streams::{open_typed, StreamKind};
use crate::wire::wire_error_for;
use crate::wire::{parse_frame, StructTag};

/// The largest rendezvous frame either side will read: the bundle cap plus room
/// for the record's other fields and its composite signature (~3.5 KiB).
pub const MAX_RENDEZVOUS_FRAME: usize = MAX_PREKEY_BUNDLE_BYTES + 16 * 1024;

/// The most `RECORD` frames a client accepts for one `GET`: the store can hold at
/// most this many live records for one `(channelID, epoch)`, plus the genesis.
pub const MAX_GET_RECORDS: usize = 4 * MAX_AUTHORS_PER_BUCKET + MAX_PREJOIN_PER_CHANNEL + 1;

/// Which record kinds a `GET` asks for (a bit set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordKinds(u8);

impl RecordKinds {
    /// Member address records (`0x0007`).
    pub const MEMBERS: Self = Self(0b001);
    /// Member bundle records (`0x0012`).
    pub const BUNDLES: Self = Self(0b010);
    /// Pre-join records (`0x0008`).
    pub const PREJOINS: Self = Self(0b100);
    /// The channel genesis (`0x000D`) — what a cold joiner needs before it can
    /// build channel state at all (ADR-007).
    pub const GENESIS: Self = Self(0b1000);
    /// Admission notices (`0x0020`) and the members' own withdraws (`0x001A`, scope member), the
    /// withdraws first (#520): what lets a member learn of an admitted newcomer while it is
    /// offline, and never of one that left.
    pub const NOTICES: Self = Self(0b1_0000);
    /// Every kind.
    pub const ALL: Self = Self(0b1_1111);

    /// Combine two sets.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The wire bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Parse wire bits; a set bit outside the three kinds is malformed.
    pub fn from_bits(bits: u64) -> Result<Self> {
        if bits == 0 || bits & !u64::from(Self::ALL.0) != 0 {
            return Err(Error::MalformedRendezvous("rendezvous get kinds"));
        }
        Ok(Self(bits as u8))
    }
}

/// A client → server request.
#[derive(Clone, PartialEq, Eq)]
pub enum RendezvousRequest {
    /// Register this authenticated computer's bounded transport invitation, never room authority.
    ComputerRegister {
        /// Anchor identity to which this registration is bound.
        anchor: Digest32,
        /// Stable random registration identifier, retained by the computer.
        registration: Digest32,
        /// Domain-separated hash of the independent transport token.
        verifier: Digest32,
        /// Absolute expiry, bounded by the anchor's current clock.
        expires_ms: u64,
        /// Established counterpart, or the first authenticated redeemer for an invitation.
        peer: Option<Digest32>,
    },
    /// Prove the independent transport token as this connection's authenticated identity.
    ComputerRedeem {
        /// The registered inviter, and the only destination this token authorizes.
        owner: Digest32,
        /// Exact registration.
        registration: Digest32,
        /// Secret transport capability, never the pairing PAKE secret.
        token: Digest32,
    },
    /// Cancel this authenticated computer's registration, including live capability relays.
    ComputerRevoke {
        /// Exact registration to revoke; absent is an idempotent success.
        registration: Digest32,
    },
    /// Read only this authenticated owner's current redeemed counterpart.
    ComputerPeer {
        /// Exact registration owned by the caller.
        registration: Digest32,
    },
    /// Publish one framed record (`0x0007`, `0x0008` or `0x0012`).
    Put {
        /// The record's wire bytes (its struct tag says which kind).
        record: Vec<u8>,
    },
    /// Fetch every live record of `kinds` for `(channel_id, epoch)`.
    Get {
        /// The channel.
        channel_id: Digest32,
        /// The epoch (pre-join records are epoch-less and always match).
        epoch: u64,
        /// The kinds wanted.
        kinds: RecordKinds,
        /// The last complete revision this client processed for this exact query scope. Empty on
        /// the first read; a matching token asks for no repeated record frames.
        known_revision: Option<Digest32>,
    },
}

impl std::fmt::Debug for RendezvousRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Put { record } => f.debug_struct("Put").field("record", record).finish(),
            Self::Get {
                channel_id,
                epoch,
                kinds,
                known_revision,
            } => f
                .debug_struct("Get")
                .field("channel_id", channel_id)
                .field("epoch", epoch)
                .field("kinds", kinds)
                .field("known_revision", known_revision)
                .finish(),
            Self::ComputerRegister { .. } => f.write_str("ComputerRegister(<redacted>)"),
            Self::ComputerRedeem { .. } => f.write_str("ComputerRedeem(<redacted>)"),
            Self::ComputerPeer { registration } => f
                .debug_struct("ComputerPeer")
                .field("registration", registration)
                .finish(),
            Self::ComputerRevoke { registration } => f
                .debug_struct("ComputerRevoke")
                .field("registration", registration)
                .finish(),
        }
    }
}

/// Why the server refused a `PUT` — closed and coded, never free text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RejectReason {
    /// A member-kind record whose author the channel's membership does not know.
    NotMember = 1,
    /// The record did not parse or verify (bad tag body, signature, binding).
    Malformed = 2,
    /// Zero/over-long TTL, expired or future-dated.
    Policy = 3,
    /// The `(channelID, epoch)` bucket is full.
    Capacity = 4,
    /// The frame's struct tag is not a rendezvous record kind.
    UnknownKind = 5,
    /// The board already holds a **newer** record from that author (a non-advancing `seq` or
    /// `timestamp`). Its own code because it means opposite things by whose record it is: for a
    /// record a node mirrors on another member's behalf it is benign — somebody got there first
    /// with fresher news — and for the node's *own* record it means the board has something newer
    /// from us than we do, which is real. Folded into `Policy` the two could not be told apart, and
    /// every stale mirror was reported to the person as a refusal.
    Stale = 6,
    /// The record's author left the room: a withdraw it signed is no older than the record
    /// (V030-14, #520). Its own code, so a refused replay of a departed member's admission says
    /// why.
    Withdrawn = 7,
    /// The signed publication time is outside the board's accepted clock window. Distinct from
    /// generic policy so a publisher does not proceed as though the record landed and later blame
    /// the responder's authentication when the board never authorized it.
    Clock = 8,
    /// The member board cannot authorize this identity: removed or its fold is refreshing.
    RoomAuthorization = 9,
}

impl RejectReason {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::NotMember),
            2 => Some(Self::Malformed),
            3 => Some(Self::Policy),
            4 => Some(Self::Capacity),
            5 => Some(Self::UnknownKind),
            6 => Some(Self::Stale),
            7 => Some(Self::Withdrawn),
            8 => Some(Self::Clock),
            9 => Some(Self::RoomAuthorization),
            _ => None,
        }
    }

    /// The reason as the `&'static str` the [`Error::RendezvousRejected`]
    /// taxonomy carries client-side.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotMember => "rejected: author is not a room member",
            Self::Malformed => "rejected: malformed record",
            Self::Policy => "rejected: policy",
            Self::Capacity => "rejected: capacity",
            Self::UnknownKind => "rejected: unknown record kind",
            Self::Stale => "rejected: the board holds a newer record from that author",
            Self::Withdrawn => {
                "rejected: withdrawn: its author left the room, or the room was ended"
            }
            Self::Clock => "rejected: timestamp is outside the board's accepted clock window",
            Self::RoomAuthorization => "rejected: room authorization is removed or refreshing",
        }
    }

    /// Classify a store/parse error.
    fn for_error(err: &Error) -> Self {
        match err {
            Error::RendezvousRejected("author is not a room member") => Self::NotMember,
            Error::RendezvousRejected(s) if s.ends_with("at capacity") => Self::Capacity,
            Error::RendezvousRejected(s) if s.starts_with("non-increasing") => Self::Stale,
            Error::RendezvousRejected("withdrawn") => Self::Withdrawn,
            Error::RendezvousRejected(
                "timestamp too far in the future" | "record already expired",
            ) => Self::Clock,
            Error::RendezvousRejected(_) => Self::Policy,
            _ => Self::Malformed,
        }
    }
}

/// A server → client response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RendezvousResponse {
    /// A non-board operation was accepted without a board revision transition.
    Accepted,
    /// A board `PUT` was admitted, with the exact room revision immediately before and after
    /// that write. A client may advance a revision it already processed only when `previous`
    /// matches it; an intervening writer instead makes the next exchange fetch the changed board.
    BoardAccepted {
        /// Revision immediately before this put was evaluated.
        previous: Digest32,
        /// Revision immediately after this put was evaluated.
        revision: Digest32,
    },
    /// The `PUT` was refused.
    Rejected(RejectReason),
    /// One live record (its wire bytes) answering a `GET`.
    Record(Vec<u8>),
    /// End of a complete `GET` reply, with the opaque room revision of its atomic snapshot.
    End(Digest32),
    /// Exact redeemed counterpart, absent until redemption or after expiry/revocation.
    ComputerPeer(Option<Digest32>),
}

const OP_PUT: u64 = 1;
const OP_GET: u64 = 2;
const OP_COMPUTER_REGISTER: u64 = 3;
const OP_COMPUTER_REDEEM: u64 = 4;
const OP_COMPUTER_REVOKE: u64 = 5;
const OP_COMPUTER_PEER: u64 = 6;
const OP_ACCEPTED: u64 = 1;
const OP_REJECTED: u64 = 2;
const OP_RECORD: u64 = 3;
const OP_END: u64 = 4;

impl RendezvousRequest {
    /// Canonical room-board requests (1–2) and scoped computer transport requests (3–6).
    #[must_use]
    pub fn to_frame(&self) -> Vec<u8> {
        let mut e = Encoder::for_secrets();
        match self {
            Self::ComputerRegister {
                anchor,
                registration,
                verifier,
                expires_ms,
                peer,
            } => {
                e.array(6)
                    .uint(OP_COMPUTER_REGISTER)
                    .bytes(anchor)
                    .bytes(registration)
                    .bytes(verifier)
                    .uint(*expires_ms)
                    .bytes(peer.as_ref().map_or(&[][..], |p| &p[..]));
            }
            Self::ComputerRedeem {
                owner,
                registration,
                token,
            } => {
                e.array(4)
                    .uint(OP_COMPUTER_REDEEM)
                    .bytes(owner)
                    .bytes(registration)
                    .bytes(token);
            }
            Self::ComputerPeer { registration } => {
                e.array(2).uint(OP_COMPUTER_PEER).bytes(registration);
            }
            Self::ComputerRevoke { registration } => {
                e.array(2).uint(OP_COMPUTER_REVOKE).bytes(registration);
            }
            Self::Put { record } => {
                e.array(2).uint(OP_PUT).bytes(record);
            }
            Self::Get {
                channel_id,
                epoch,
                kinds,
                known_revision,
            } => {
                e.array(5)
                    .uint(OP_GET)
                    .bytes(channel_id)
                    .uint(*epoch)
                    .uint(u64::from(kinds.bits()))
                    .bytes(
                        known_revision
                            .as_ref()
                            .map_or(&[][..], |revision| &revision[..]),
                    );
            }
        }
        e.finish()
    }

    fn clear_transport_secret(&mut self) {
        if let Self::ComputerRedeem { token, .. } = self {
            zeroize::Zeroize::zeroize(token);
        }
    }

    /// Parse a request frame.
    pub fn from_frame(frame: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(frame);
        let n = d.array()?;
        let op = d.uint()?;
        let id = |d: &mut Decoder<'_>| -> Result<Digest32> {
            d.bytes()?
                .try_into()
                .map_err(|_| Error::MalformedRendezvous("computer transport identity length"))
        };
        let req = match (op, n) {
            (OP_COMPUTER_REGISTER, 6) => {
                let anchor = id(&mut d)?;
                let registration = id(&mut d)?;
                let verifier = id(&mut d)?;
                let expires_ms = d.uint()?;
                let bytes = d.bytes()?;
                let peer = if bytes.is_empty() {
                    None
                } else {
                    Some(bytes.try_into().map_err(|_| {
                        Error::MalformedRendezvous("computer transport peer length")
                    })?)
                };
                Self::ComputerRegister {
                    anchor,
                    registration,
                    verifier,
                    expires_ms,
                    peer,
                }
            }
            (OP_COMPUTER_REDEEM, 4) => Self::ComputerRedeem {
                owner: id(&mut d)?,
                registration: id(&mut d)?,
                token: id(&mut d)?,
            },
            (OP_COMPUTER_PEER, 2) => Self::ComputerPeer {
                registration: id(&mut d)?,
            },
            (OP_COMPUTER_REVOKE, 2) => Self::ComputerRevoke {
                registration: id(&mut d)?,
            },
            (OP_PUT, 2) => Self::Put {
                record: d.bytes()?.to_vec(),
            },
            (OP_GET, 5) => {
                let channel_id: Digest32 = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedRendezvous("rendezvous get room id length"))?;
                let epoch = d.uint()?;
                let kinds = RecordKinds::from_bits(d.uint()?)?;
                let revision = d.bytes()?;
                let known_revision = if revision.is_empty() {
                    None
                } else {
                    Some(revision.try_into().map_err(|_| {
                        Error::MalformedRendezvous("rendezvous get revision length")
                    })?)
                };
                Self::Get {
                    channel_id,
                    epoch,
                    kinds,
                    known_revision,
                }
            }
            _ => return Err(Error::MalformedRendezvous("rendezvous request op")),
        };
        d.finish()?;
        Ok(req)
    }
}

impl RendezvousResponse {
    /// Canonical board response (1–4), or exact registered computer peer (6).
    #[must_use]
    pub fn to_frame(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            Self::ComputerPeer(peer) => {
                e.array(2)
                    .uint(OP_COMPUTER_PEER)
                    .bytes(peer.as_ref().map_or(&[][..], |p| p.as_slice()));
            }
            Self::Accepted => {
                e.array(1).uint(OP_ACCEPTED);
            }
            Self::BoardAccepted { previous, revision } => {
                e.array(3).uint(OP_ACCEPTED).bytes(previous).bytes(revision);
            }
            Self::Rejected(r) => {
                e.array(2).uint(OP_REJECTED).uint(u64::from(*r as u8));
            }
            Self::Record(w) => {
                e.array(2).uint(OP_RECORD).bytes(w);
            }
            Self::End(revision) => {
                e.array(2).uint(OP_END).bytes(revision);
            }
        }
        e.finish()
    }

    /// Parse a response frame.
    pub fn from_frame(frame: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(frame);
        let n = d.array()?;
        let op = d.uint()?;
        let resp = match (op, n) {
            (OP_COMPUTER_PEER, 2) => {
                let bytes = d.bytes()?;
                Self::ComputerPeer(if bytes.is_empty() {
                    None
                } else {
                    Some(bytes.try_into().map_err(|_| {
                        Error::MalformedRendezvous("computer transport peer length")
                    })?)
                })
            }
            (OP_ACCEPTED, 1) => Self::Accepted,
            (OP_ACCEPTED, 3) => Self::BoardAccepted {
                previous: d.bytes()?.try_into().map_err(|_| {
                    Error::MalformedRendezvous("rendezvous put previous revision length")
                })?,
                revision: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedRendezvous("rendezvous put revision length"))?,
            },
            (OP_REJECTED, 2) => {
                let v = u8::try_from(d.uint()?)
                    .map_err(|_| Error::MalformedRendezvous("rendezvous reject reason"))?;
                Self::Rejected(
                    RejectReason::from_u8(v)
                        .ok_or(Error::MalformedRendezvous("rendezvous reject reason"))?,
                )
            }
            (OP_RECORD, 2) => Self::Record(d.bytes()?.to_vec()),
            (OP_END, 2) => Self::End(
                d.bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedRendezvous("rendezvous end revision length"))?,
            ),
            _ => return Err(Error::MalformedRendezvous("rendezvous response op")),
        };
        d.finish()?;
        Ok(resp)
    }
}

/// The channel-membership oracle the service gates member-kind `PUT`s with: the
/// composite public key of `author_id` **iff** it is a member of
/// `(channel_id, epoch)` (ADR-007 authenticated membership). A node answers from
/// its open channels' state; an anchor from the genesis, admin certificates and
/// stored records it has verified.
pub trait MembershipOracle: Send + Sync {
    /// The member's key, or `None` for a non-member (or an unknown channel).
    fn member_key(
        &self,
        channel_id: &Digest32,
        epoch: u64,
        author_id: &Digest32,
    ) -> Option<CompositePublicKey>;
    /// Only validated room-local exclusions may suppress a member-board record.
    fn removed(&self, _channel_id: &Digest32, _epoch: u64, _author_id: &Digest32) -> bool {
        false
    }

    /// Pre-join has no epoch; use the member board's current epoch.
    fn removed_current(&self, _channel_id: &Digest32, _author_id: &Digest32) -> bool {
        false
    }

    /// Published incarnation of that exclusion set, for board snapshot tokens.
    fn removal_generation(&self, _channel_id: &Digest32, _epoch: u64) -> u64 {
        0
    }

    /// Member boards expose their serialized profile writer for egress fencing;
    /// discovery-only anchors do not own a room profile.
    fn room_store(
        &self,
        _channel_id: &Digest32,
        _epoch: u64,
    ) -> Option<Arc<crate::node::store::Store>> {
        None
    }
}

/// The live records a `GET` returned, parsed by kind. Records whose signer is carried in the
/// record itself (genesis and pre-join) are verified and room-bound on arrival; member-scoped
/// records and withdrawals remain for the room holder to verify against its authenticated view.
#[derive(Debug, Clone, Default)]
pub struct RecordSet {
    /// Member address records.
    pub members: Vec<RendezvousRecord>,
    /// Member bundle records.
    pub bundles: Vec<MemberBundleRecord>,
    /// Pre-join records.
    pub prejoins: Vec<PreJoinRecord>,
    /// The channel genesis, if the board holds it.
    pub genesis: Option<Genesis>,
    /// Who ended the room, when the board took it off at a signed end instead (V030-14). The
    /// board's word: it checked the withdraw against the room's creator or admin roster, which a
    /// joiner does not hold.
    pub ended_by: Option<Digest32>,
    /// The complete signed room withdrawals. A room holder must verify and mirror these before
    /// retaining the response's revision; `ended_by` is only the joiner's display consequence.
    pub room_withdraws: Vec<crate::nat::withdraw::BoardWithdraw>,
    /// The members' own withdraws (#520), unverified: each is checked against the leaver's key.
    pub withdraws: Vec<crate::nat::withdraw::BoardWithdraw>,
    /// Admission notices (#520), unverified: each is checked against its witness's key.
    pub notices: Vec<crate::nat::notice::AdmissionNotice>,
}

impl RecordSet {
    /// Record frames in this complete requested snapshot. This is exposed through shipped sync
    /// status so an operator can distinguish a revision-only board read from repeated inventory.
    #[must_use]
    pub fn record_count(&self) -> usize {
        usize::from(self.genesis.is_some())
            + self.members.len()
            + self.bundles.len()
            + self.prejoins.len()
            + self.withdraws.len()
            + self.room_withdraws.len()
            + self.notices.len()
    }
}

/// One completely parsed board read. `records` is absent only when the peer authenticated on the
/// typed connection returned the exact revision supplied by this client; callers must retain the
/// new revision only after they have successfully processed any returned records.
#[derive(Debug)]
pub struct BoardRead {
    /// Opaque causal token scoped by the serving board to this room.
    pub revision: Digest32,
    /// A full requested snapshot when changed or first read; no repeated records when unchanged.
    pub records: Option<RecordSet>,
}

/// The exact causal transition made by one accepted board write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardWrite {
    /// Revision immediately before the write was evaluated.
    pub previous_revision: Digest32,
    /// Revision immediately after the write was evaluated.
    pub revision: Digest32,
}

/// Which rooms a board keeps for a peer that brings their genesis — the rooms it will
/// **anchor** (see [`RendezvousService::serve_rooms`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AnchorRooms {
    /// None: this node is not an anchor. It keeps the boards of the rooms it holds, which it
    /// files itself, and takes no room from a peer.
    #[default]
    Held,
    /// Any room brought to it (`vox node --serve anyone`, the default for an anchor).
    Anyone,
    /// Only rooms whose genesis names one of these creators (`vox node --serve trusted`: the
    /// anchor profile's `vox trust` list).
    CreatedBy(std::collections::BTreeSet<Digest32>),
}

impl AnchorRooms {
    /// **May this node anchor the room `genesis` founds?** The one predicate both the board's
    /// genesis acceptance and the node's adoption of a room go through, so the two cannot
    /// disagree about which rooms this node serves.
    #[must_use]
    pub fn may_anchor(&self, genesis: &Genesis) -> bool {
        match self {
            Self::Held => false,
            Self::Anyone => true,
            Self::CreatedBy(creators) => {
                creators.contains(&genesis.body.creator_pubkey.fingerprint())
            }
        }
    }
}

/// Told a channelID when a member-kind record **from a peer** is admitted to this board.
///
/// A plain closure rather than a typed sender because `nat` must not depend on `node`: the
/// node installs one that turns the call into an event on its actor's queue.
pub type AdmittedHook = Arc<dyn Fn(Digest32) + Send + Sync>;

/// Maximum life of one transport registration. Established pairs renew the same exact record;
/// invitation approval expiry is independently enforced by the computer ceremony.
pub const COMPUTER_TRANSPORT_TTL_MS: u64 = 600_000;
const MAX_COMPUTER_REGISTRATIONS: usize = 256;
const MAX_COMPUTER_REGISTRATIONS_PER_OWNER: usize = 4;
const MAX_COMPUTER_REGISTRATIONS_PER_SOURCE: usize = 16;

struct ComputerRegistration {
    verifier: Digest32,
    peer: Option<Digest32>,
    redeemed: bool,
    expires_ms: u64,
    source: Source,
    expiry: tokio::sync::watch::Sender<Option<u64>>,
}

/// A pair-specific transport permit. Revocation/expiry ends its live relays; renewal of the
/// same authenticated pair extends them. It is not room membership or computer trust.
pub struct ComputerTransportPermit {
    expiry: tokio::sync::watch::Receiver<Option<u64>>,
    clock: Clock,
}
impl ComputerTransportPermit {
    /// Wait until the exact capability expires, is revoked, or its anchor state disappears.
    pub async fn revoked(mut self) {
        loop {
            let until = *self.expiry.borrow_and_update();
            let Some(until) = until else { return };
            let remaining = until.saturating_sub((self.clock)());
            if remaining == 0 {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(remaining)) => {},
                changed = self.expiry.changed() => { if changed.is_err() { return; } },
            }
        }
    }
}

fn computer_verifier(
    anchor: &Digest32,
    owner: &Digest32,
    registration: &Digest32,
    token: &Digest32,
) -> Digest32 {
    sha256_concat(&[
        b"vox/computer-transport/v1\0",
        anchor,
        owner,
        registration,
        token,
    ])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegistrationEvent {
    Pending,
    Registered,
    Removed,
}

struct RegistrationWaiters {
    changed: tokio::sync::watch::Sender<RegistrationEvent>,
    waiting: usize,
}

type RegistrationKey = (Digest32, Digest32);
type RegistrationEvents = Arc<Mutex<BTreeMap<RegistrationKey, RegistrationWaiters>>>;

struct ComputerRevocation {
    expires_ms: u64,
    source: Source,
}

/// Test-only exact publication hold: owner arm, held registration, release socket, waiting
/// redeemer marker, apparatus fault. Normal builds contain neither the name nor the hook.
#[cfg(feature = "test-knobs")]
const TEST_HOLD_COMPUTER_REGISTRATION: &str = "VOX_TEST_HOLD_COMPUTER_REGISTRATION_FILE";

#[cfg(feature = "test-knobs")]
fn registration_proof_files() -> Option<[std::path::PathBuf; 5]> {
    std::env::var(TEST_HOLD_COMPUTER_REGISTRATION)
        .ok()?
        .split('\t')
        .map(std::path::PathBuf::from)
        .collect::<Vec<_>>()
        .try_into()
        .ok()
}

#[cfg(feature = "test-knobs")]
fn registration_proof_fault(files: &[std::path::PathBuf; 5], words: &str) -> ! {
    let _ = std::fs::write(&files[4], words);
    eprintln!("APPARATUS: computer registration hold: {words}");
    std::process::exit(70);
}

#[cfg(feature = "test-knobs")]
fn registration_proof_key((owner, registration): RegistrationKey) -> Vec<u8> {
    [owner.as_slice(), registration.as_slice()].concat()
}

/// A scoped interest in one exact registration. Cancellation removes the last registry entry;
/// neither a dead stream nor an absent owner leaves an event cell behind.
struct RegistrationWaiter {
    key: RegistrationKey,
    events: RegistrationEvents,
    changed: tokio::sync::watch::Receiver<RegistrationEvent>,
}

impl Drop for RegistrationWaiter {
    fn drop(&mut self) {
        let mut events = lock(&self.events);
        if let Some(entry) = events.get_mut(&self.key) {
            entry.waiting -= 1;
            if entry.waiting == 0 {
                events.remove(&self.key);
            }
        }
    }
}

/// The server side: a [`RendezvousStore`] behind a lock, the membership oracle
/// and a clock. Clone-cheap (`Arc`s) so one service serves every connection.
#[derive(Clone)]
pub struct RendezvousService {
    store: Arc<Mutex<RendezvousStore>>,
    oracle: Arc<dyn MembershipOracle>,
    clock: Clock,
    /// See [`RendezvousService::on_admitted`].
    admitted: Option<AdmittedHook>,
    /// See [`RendezvousService::on_withdrawn`].
    withdrawn: Option<AdmittedHook>,
    /// See [`RendezvousService::serve_rooms`].
    rooms: AnchorRooms,
    computer_anchor: Option<Digest32>,
    computer_registrations: Arc<Mutex<BTreeMap<(Digest32, Digest32), ComputerRegistration>>>,
    /// Authenticated revocations retain the admitted source and already-known lifetime. Active
    /// and unexpired revoked entries share the existing admission budgets: cancellation moves
    /// the same reservation, so recent revocations may cause a new capacity refusal. Unknown
    /// registrations, including after restart, never acquire an invented expiry or reservation.
    computer_revocations: Arc<Mutex<BTreeMap<RegistrationKey, ComputerRevocation>>>,
    computer_registration_events: RegistrationEvents,
}

/// Whether a record by `author` that the board took credits its room to the source it came from
/// ([`Source`]): only when the peer that put it **wrote** it — a genesis put by its creator, an
/// address or bundle record put by its member — and then whether or not the board already held it.
/// A room's records are served to anyone who asks, so putting one proves nothing about who put it:
/// credited to whoever put it, a stranger re-sent a real room's records from its own network and
/// the room was evicted with the stranger's own rooms (V210-70, c4). And the member's own put must
/// credit even when it changes nothing: credited only when it stored something new, a stranger that
/// put the records on a board first left the member's republish a no-op, the room credited to no
/// one (c5).
fn wrote(publisher: Option<&Digest32>, author: &Digest32) -> bool {
    publisher == Some(author)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl RendezvousService {
    /// A service over `store`, gating member-kind records with `oracle`.
    #[must_use]
    pub fn new(
        store: Arc<Mutex<RendezvousStore>>,
        oracle: Arc<dyn MembershipOracle>,
        clock: Clock,
    ) -> Self {
        Self {
            store,
            oracle,
            clock,
            admitted: None,
            withdrawn: None,
            rooms: AnchorRooms::Held,
            computer_anchor: None,
            computer_registrations: Arc::new(Mutex::new(BTreeMap::new())),
            computer_revocations: Arc::new(Mutex::new(BTreeMap::new())),
            computer_registration_events: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Which rooms this board keeps when a peer brings their genesis — what an **anchor** is
    /// for (`vox node`: a member points `--anchor` at it and it keeps that room's board).
    /// [`AnchorRooms::Held`] by default, and for every node that is not an anchor.
    ///
    /// A board that took any peer's genesis made that genesis's creator a member here
    /// (`node::network::classify`), and a genesis is something anybody can mint: an
    /// unknown peer published one for a room it had just invented and could then open
    /// every stream a member can, relay through this node, and list its room in this
    /// node's status. A node that holds rooms files their geneses itself (see
    /// [`RendezvousService::handle_local`]); a peer never needs to give it one.
    pub fn serve_rooms(&mut self, rooms: AnchorRooms) {
        lock(&self.computer_registrations).retain(|key @ (owner, _), record| {
            let permitted = match &rooms {
                AnchorRooms::Anyone => true,
                AnchorRooms::CreatedBy(identities) => identities.contains(owner),
                AnchorRooms::Held => false,
            };
            if !permitted {
                record.expiry.send_replace(None);
                self.registration_changed(*key, RegistrationEvent::Removed);
            }
            permitted
        });
        self.rooms = rooms;
    }

    /// Whether this node may anchor the room `genesis` founds (see [`AnchorRooms::may_anchor`]).
    #[must_use]
    pub fn may_anchor(&self, genesis: &Genesis) -> bool {
        self.rooms.may_anchor(genesis)
    }

    /// Whether this node explicitly serves as an anchor, rather than only holding its own rooms.
    /// Only that public role offers its endpoint list to arbitrary authenticated peers.
    #[must_use]
    pub fn is_served_anchor(&self) -> bool {
        !matches!(self.rooms, AnchorRooms::Held)
    }

    /// Bind transport registrations to this authenticated network identity.
    pub(crate) fn computer_anchor(&mut self, identity: Digest32) {
        self.computer_anchor = Some(identity);
    }

    fn registration_waiter(&self, key: RegistrationKey) -> RegistrationWaiter {
        let mut events = lock(&self.computer_registration_events);
        let entry = events.entry(key).or_insert_with(|| RegistrationWaiters {
            changed: tokio::sync::watch::channel(RegistrationEvent::Pending).0,
            waiting: 0,
        });
        entry.waiting += 1;
        RegistrationWaiter {
            key,
            events: Arc::clone(&self.computer_registration_events),
            changed: entry.changed.subscribe(),
        }
    }

    fn registration_changed(&self, key: RegistrationKey, event: RegistrationEvent) {
        if let Some(entry) = lock(&self.computer_registration_events).get(&key) {
            entry.changed.send_replace(event);
        }
    }

    fn computer_registration_permitted(&self, owner: &Digest32) -> bool {
        self.computer_anchor.is_some()
            && match &self.rooms {
                AnchorRooms::Anyone => true,
                AnchorRooms::CreatedBy(identities) => identities.contains(owner),
                AnchorRooms::Held => false,
            }
    }

    fn registration_revoked(&self, key: RegistrationKey) -> bool {
        let now = (self.clock)();
        let mut revoked = lock(&self.computer_revocations);
        revoked.retain(|_, record| record.expires_ms > now);
        revoked.contains_key(&key)
    }

    #[cfg(feature = "test-knobs")]
    async fn hold_registration_for_proof(&self, key: RegistrationKey, send: &SendStream) {
        let Some(files) = registration_proof_files() else {
            return;
        };
        if std::fs::read(&files[0]).ok().as_deref() != Some(key.0.as_slice())
            || std::fs::remove_file(&files[0]).is_err()
        {
            return;
        }
        let _ = std::fs::remove_file(&files[2]);
        let listener = tokio::net::UnixListener::bind(&files[2]).unwrap_or_else(|error| {
            registration_proof_fault(&files, &format!("release socket: {error}"))
        });
        std::fs::write(&files[1], registration_proof_key(key)).unwrap_or_else(|error| {
            registration_proof_fault(&files, &format!("held marker: {error}"))
        });
        tokio::select! {
            _ = listener.accept() => {},
            _ = send.stopped() => {},
        }
        let _ = std::fs::remove_file(&files[1]);
        let _ = std::fs::remove_file(&files[2]);
    }

    #[cfg(feature = "test-knobs")]
    fn mark_registration_waiting_for_proof(&self, key: RegistrationKey) {
        let Some(files) = registration_proof_files() else {
            return;
        };
        let exact = registration_proof_key(key);
        if std::fs::read(&files[1]).ok().as_deref() != Some(exact.as_slice()) {
            return;
        }
        if let Ok(previous) = std::fs::read(&files[3]) {
            if previous != exact {
                registration_proof_fault(&files, "waiting marker named another registration");
            }
        } else {
            std::fs::write(&files[3], exact).unwrap_or_else(|error| {
                registration_proof_fault(&files, &format!("waiting marker: {error}"))
            });
        }
    }

    #[cfg(feature = "test-knobs")]
    fn mark_registration_revoked_for_proof(&self, key: RegistrationKey) {
        let Some(files) = registration_proof_files() else {
            return;
        };
        let exact = registration_proof_key(key);
        if std::fs::read(&files[3]).ok().as_deref() != Some(exact.as_slice()) {
            return;
        }
        std::fs::write(files[3].with_extension("revoked"), exact).unwrap_or_else(|error| {
            registration_proof_fault(&files, &format!("revoked marker: {error}"))
        });
    }

    /// The invitation can reach its holder before the owner's independent publication reaches
    /// this anchor. Absence is pending publication, not a token/policy refusal. Park this one
    /// request on its exact event; no history worker, Management slot or registry lock is held.
    /// The caller's receive-half cancellation stops our send half and drops the scoped waiter.
    async fn await_registration(&self, key: RegistrationKey, send: &SendStream) -> bool {
        // A service which cannot admit this owner's publication has an actual policy refusal,
        // not pending work. Let the normal one-shot validation return that refusal immediately.
        if !self.computer_registration_permitted(&key.0) {
            return true;
        }
        let mut waiter = self.registration_waiter(key);
        loop {
            // Subscribe before checking absence, so publication cannot be lost between the
            // predicate and the wait. An existing entry, including an expired one, proceeds to
            // the ordinary policy check exactly once; actual refusals are never retried.
            let event = *waiter.changed.borrow_and_update();
            if lock(&self.computer_registrations).contains_key(&key)
                || self.registration_revoked(key)
                || event != RegistrationEvent::Pending
            {
                return true;
            }
            #[cfg(feature = "test-knobs")]
            {
                self.mark_registration_waiting_for_proof(key);
                if std::env::var("VOX_TEST_FX28_MUTANT").as_deref()
                    == Ok("redeem-rejects-pending-registration")
                {
                    return true;
                }
            }
            tokio::select! {
                _ = send.stopped() => return false,
                changed = waiter.changed.changed() => {
                    if changed.is_err() { return false; }
                }
            }
        }
    }

    /// Whether this identity may open a circuit stream for its already-redeemed pair.
    /// The circuit's destination is still checked separately, and no other stream is admitted.
    pub(crate) fn computer_transport_peer(&self, peer: &Digest32) -> bool {
        let now = (self.clock)();
        lock(&self.computer_registrations)
            .iter()
            .any(|((owner, _), r)| {
                r.expires_ms > now && r.redeemed && (owner == peer || r.peer.as_ref() == Some(peer))
            })
    }

    /// Only the exact authenticated owner and redeemer may use this alternative relay gate.
    pub(crate) fn computer_transport(
        &self,
        a: &Digest32,
        b: &Digest32,
    ) -> Option<ComputerTransportPermit> {
        let now = (self.clock)();
        lock(&self.computer_registrations)
            .iter()
            .find_map(|((owner, _), r)| {
                (r.expires_ms > now
                    && r.redeemed
                    && ((owner == a && r.peer.as_ref() == Some(b))
                        || (owner == b && r.peer.as_ref() == Some(a))))
                .then(|| ComputerTransportPermit {
                    expiry: r.expiry.subscribe(),
                    clock: Arc::clone(&self.clock),
                })
            })
    }

    fn computer_request(
        &self,
        publisher: Option<&Digest32>,
        source: Option<Source>,
        request: &RendezvousRequest,
    ) -> std::result::Result<(), RejectReason> {
        let owner = *publisher.ok_or(RejectReason::Policy)?;
        let anchor = self.computer_anchor.ok_or(RejectReason::Policy)?;
        let now = (self.clock)();
        let mut records = lock(&self.computer_registrations);
        let mut revoked = lock(&self.computer_revocations);
        revoked.retain(|_, record| record.expires_ms > now);
        records.retain(|key, r| {
            if r.expires_ms <= now {
                r.expiry.send_replace(None);
                self.registration_changed(*key, RegistrationEvent::Removed);
                false
            } else {
                true
            }
        });
        let outcome = match request {
            RendezvousRequest::ComputerRegister {
                anchor: expected,
                registration,
                verifier,
                expires_ms,
                peer,
            } => {
                let permitted = self.computer_registration_permitted(&owner);
                if !permitted
                    || revoked.contains_key(&(owner, *registration))
                    || *expected != anchor
                    || peer.as_ref() == Some(&owner)
                    || *expires_ms <= now
                    || *expires_ms > now.saturating_add(COMPUTER_TRANSPORT_TTL_MS)
                {
                    return Err(RejectReason::Policy);
                }
                if let Some(r) = records.get_mut(&(owner, *registration)) {
                    if !bool::from(r.verifier.ct_eq(verifier))
                        || (r.peer.is_some() && peer.is_some() && r.peer != *peer)
                    {
                        return Err(RejectReason::Policy);
                    }
                    if r.peer.is_none() {
                        r.peer = *peer;
                    }
                    r.expires_ms = *expires_ms;
                    r.expiry.send_replace(Some(*expires_ms));
                    self.registration_changed(
                        (owner, *registration),
                        RegistrationEvent::Registered,
                    );
                    return Ok(());
                }
                let source = source.ok_or(RejectReason::Policy)?;
                // The original registration reserved its retained lifetime, not merely its
                // active interval. Moving it to revocations cannot create free admission slots
                // while still retaining its evidence and source/accounting cost.
                if records.len() + revoked.len() >= MAX_COMPUTER_REGISTRATIONS
                    || records.keys().filter(|(id, _)| *id == owner).count()
                        + revoked.keys().filter(|(id, _)| *id == owner).count()
                        >= MAX_COMPUTER_REGISTRATIONS_PER_OWNER
                    || records
                        .values()
                        .filter(|r| r.source.level(0) == source.level(0))
                        .count()
                        + revoked
                            .values()
                            .filter(|r| r.source.level(0) == source.level(0))
                            .count()
                        >= MAX_COMPUTER_REGISTRATIONS_PER_SOURCE
                {
                    return Err(RejectReason::Capacity);
                }
                records.insert(
                    (owner, *registration),
                    ComputerRegistration {
                        verifier: *verifier,
                        peer: *peer,
                        redeemed: false,
                        expires_ms: *expires_ms,
                        source,
                        expiry: tokio::sync::watch::channel(Some(*expires_ms)).0,
                    },
                );
                Ok(())
            }
            RendezvousRequest::ComputerRedeem {
                owner: target,
                registration,
                token,
            } => {
                if owner == *target || revoked.contains_key(&(*target, *registration)) {
                    return Err(RejectReason::Policy);
                }
                let r = records
                    .get_mut(&(*target, *registration))
                    .ok_or(RejectReason::Policy)?;
                let verifier = computer_verifier(&anchor, target, registration, token);
                if !bool::from(r.verifier.ct_eq(&verifier)) || r.peer.is_some_and(|p| p != owner) {
                    return Err(RejectReason::Policy);
                }
                r.peer = Some(owner);
                r.redeemed = true;
                Ok(())
            }
            RendezvousRequest::ComputerRevoke { registration } => {
                if let Some(r) = records.remove(&(owner, *registration)) {
                    revoked
                        .entry((owner, *registration))
                        .and_modify(|held| held.expires_ms = held.expires_ms.max(r.expires_ms))
                        .or_insert(ComputerRevocation {
                            expires_ms: r.expires_ms,
                            source: r.source,
                        });
                    r.expiry.send_replace(None);
                    #[cfg(feature = "test-knobs")]
                    self.mark_registration_revoked_for_proof((owner, *registration));
                }
                Ok(())
            }
            _ => Err(RejectReason::Malformed),
        };
        // Publish under the same record lock as the transition. Otherwise a delayed Register
        // event could overwrite a later Revoke event and strand an exact missing-record waiter.
        // Waiter subscription releases the event lock before taking records; Drop takes only
        // events, so records -> revocations -> events never crosses an inverse acquisition or
        // an await. The revocation ledger uses only each already-recorded lease's expiry.
        if outcome.is_ok() {
            match request {
                RendezvousRequest::ComputerRegister { registration, .. } => {
                    self.registration_changed(
                        (owner, *registration),
                        RegistrationEvent::Registered,
                    );
                }
                RendezvousRequest::ComputerRevoke { registration } => {
                    self.registration_changed((owner, *registration), RegistrationEvent::Removed);
                }
                _ => {}
            }
        }
        drop(revoked);
        drop(records);
        outcome
    }

    /// Be told when a record by an author **other than this node** is admitted.
    ///
    /// This is the seam that makes learning a new member event-driven. A member's bundle only
    /// reaches an anchor because a member that already knows it **vouches** by publishing it on
    /// (see this service's `put`), and the node holding that board had no way to notice one
    /// had arrived: the record landed, nothing was told, and the onward mirror waited for whatever
    /// happened to trigger a publish next. Measured on a real three-process room, that left the
    /// anchor knowing 1 of 2 members in 2 runs of 3 — a newcomer nobody away from the room could
    /// reconcile with, for no reason a person could see.
    pub fn on_admitted(&mut self, hook: AdmittedHook) {
        self.admitted = Some(hook);
    }

    /// Be told when a signed withdraw takes records off this board (V030-14). Nothing else
    /// happens on a node when a room ends — its members go quiet — so without this a board that
    /// had taken the room off kept showing it, in `vox node` and `vox status`, until something
    /// unrelated next published the node's view.
    pub fn on_withdrawn(&mut self, hook: AdmittedHook) {
        self.withdrawn = Some(hook);
    }

    /// The shared store (for the owning node's own reads and pruning).
    #[must_use]
    pub fn store(&self) -> &Arc<Mutex<RendezvousStore>> {
        &self.store
    }

    /// The current opaque revision of this node's own board for `channel_id`, settling only a
    /// due expiry boundary. Used to avoid offering an unchanged local board back to a peer.
    pub fn revision(&self, channel_id: &Digest32) -> Digest32 {
        let now = (self.clock)();
        lock(&self.store).revision(channel_id, now)
    }

    /// Evaluate one request against the store, producing the ordered responses
    /// the stream will carry. Pure with respect to the transport, so the policy
    /// is testable without QUIC.
    #[must_use]
    pub fn handle(
        &self,
        publisher: Option<&Digest32>,
        source: Option<Source>,
        request: &RendezvousRequest,
    ) -> Vec<RendezvousResponse> {
        self.handle_as(publisher, source, request, false)
    }

    /// [`RendezvousService::handle`] for a request **this node** makes of its own board
    /// (`publisher` is this node). A genesis filed this way is one of the node's own rooms,
    /// or one it anchors, and is pinned: never refused for want of room, never displaced.
    #[must_use]
    pub fn handle_local(
        &self,
        publisher: &Digest32,
        request: &RendezvousRequest,
    ) -> Vec<RendezvousResponse> {
        self.handle_as(Some(publisher), None, request, true)
    }

    fn handle_as(
        &self,
        publisher: Option<&Digest32>,
        source: Option<Source>,
        request: &RendezvousRequest,
        local: bool,
    ) -> Vec<RendezvousResponse> {
        let now = (self.clock)();
        match request {
            RendezvousRequest::ComputerPeer { registration } => {
                let Some(owner) = publisher else {
                    return vec![RendezvousResponse::Rejected(RejectReason::Policy)];
                };
                let peer = lock(&self.computer_registrations)
                    .get(&(*owner, *registration))
                    .filter(|r| r.expires_ms > now && r.redeemed)
                    .and_then(|r| r.peer);
                vec![RendezvousResponse::ComputerPeer(peer)]
            }
            RendezvousRequest::ComputerRegister { .. }
            | RendezvousRequest::ComputerRedeem { .. }
            | RendezvousRequest::ComputerRevoke { .. } => {
                let outcome = self.computer_request(publisher, source, request);
                vec![match outcome {
                    Ok(()) => RendezvousResponse::Accepted,
                    Err(reason) => RendezvousResponse::Rejected(reason),
                }]
            }
            RendezvousRequest::Put { record } => {
                vec![match self.put(publisher, source, record, now, local) {
                    Ok((previous, revision)) => {
                        RendezvousResponse::BoardAccepted { previous, revision }
                    }
                    Err(e) => RendezvousResponse::Rejected(e),
                }]
            }
            RendezvousRequest::Get {
                channel_id,
                epoch,
                kinds,
                known_revision,
            } => {
                // Revision comparison and a changed snapshot share the one store lock. An
                // unchanged room checks only its next-expiry scalar and causal token; it neither
                // scans nor serializes its records.
                let mut store = lock(&self.store);
                let stored_revision = store.revision(channel_id, now);
                let generation = self.oracle.removal_generation(channel_id, *epoch);
                let revision = if generation == 0 {
                    stored_revision
                } else {
                    crate::hash::sha256_concat(&[
                        b"vox/board-removal-revision/v1",
                        channel_id,
                        &epoch.to_be_bytes(),
                        &generation.to_be_bytes(),
                        &stored_revision,
                    ])
                };
                if known_revision
                    .as_ref()
                    .is_some_and(|known| bool::from(known.ct_eq(&revision)))
                {
                    return vec![RendezvousResponse::End(revision)];
                }
                let mut out = Vec::new();
                if kinds.contains(RecordKinds::MEMBERS) {
                    out.extend(
                        store
                            .current_members(channel_id, *epoch, now)
                            .into_iter()
                            .filter(|r| !self.oracle.removed(channel_id, *epoch, &r.author_id))
                            .map(|r| RendezvousResponse::Record(r.to_wire())),
                    );
                }
                if kinds.contains(RecordKinds::BUNDLES) {
                    out.extend(
                        store
                            .current_bundles(channel_id, *epoch, now)
                            .into_iter()
                            .filter(|r| !self.oracle.removed(channel_id, *epoch, &r.author_id))
                            .map(|r| RendezvousResponse::Record(r.to_wire())),
                    );
                }
                if kinds.contains(RecordKinds::PREJOINS) {
                    out.extend(
                        store
                            .current_prejoins(channel_id, now)
                            .into_iter()
                            .filter(|r| !self.oracle.removed(channel_id, *epoch, &r.asserted_id()))
                            .map(|r| RendezvousResponse::Record(r.to_wire())),
                    );
                }
                if kinds.contains(RecordKinds::NOTICES) {
                    // The withdraws first, so a reader refuses a notice of a member that left
                    // before it could admit it (#520).
                    out.extend(
                        store
                            .member_withdraws(channel_id)
                            .into_iter()
                            .map(|w| RendezvousResponse::Record(w.to_vec())),
                    );
                    out.extend(
                        store
                            .notices(channel_id)
                            .into_iter()
                            .filter(|n| !self.oracle.removed(channel_id, *epoch, &n.joiner()))
                            .map(|n| RendezvousResponse::Record(n.to_wire())),
                    );
                }
                if kinds.contains(RecordKinds::GENESIS) {
                    if let Some(g) = store.genesis(channel_id) {
                        out.push(RendezvousResponse::Record(g.to_wire()));
                    } else if let Some(ended) = store.room_ended(channel_id) {
                        // In the genesis's place: the room was ended, and this is the withdraw
                        // that took it off (V030-14).
                        out.push(RendezvousResponse::Record(ended.to_vec()));
                    }
                }
                out.push(RendezvousResponse::End(revision));
                out
            }
        }
    }

    /// The authenticated key for `author` in `(channel, epoch)`, from what this node
    /// knows: its own membership view (the oracle), the **creator** named by the
    /// genesis it holds, or a **bundle record** it already holds for that author —
    /// which carries the author's key, and was admitted only on the evidence it carries
    /// (see `put`). This is how a node that *anchors* a channel it is not a member of
    /// comes to know that channel's members (ADR-016 M15.2a).
    fn known_key(
        &self,
        store: &RendezvousStore,
        channel: &Digest32,
        epoch: u64,
        author: &Digest32,
        now: u64,
    ) -> Option<CompositePublicKey> {
        if self.oracle.removed(channel, epoch, author) {
            return None;
        }
        if let Some(key) = self.oracle.member_key(channel, epoch, author) {
            return Some(key);
        }
        if let Some(g) = store.genesis(channel) {
            if g.body.creator_pubkey.fingerprint() == *author {
                return Some(g.body.creator_pubkey.clone());
            }
        }
        store
            .bundle(channel, epoch, author, now)
            .and_then(|b| CompositePublicKey::from_bytes(&b.prekey_bundle.root_pub).ok())
            // A member this board learned of from its admission notice (#520).
            .or_else(|| store.notice_key(channel, author).cloned())
    }

    /// The key a bundle record for an author this board does not know yet may be admitted
    /// under: the one it carries, **if its join witness holds up** — signed by a key this
    /// board already knows for that room, over this room, this epoch and this author
    /// (ADR-016 M17.6). The chain starts at the creator, whom the genesis names.
    ///
    /// It used to be enough that the record came *from* a peer this board knew as a member:
    /// the publisher was taken to vouch. So any member could put any key on another node's
    /// board, and that key was then a member there — it could open every stream a member can
    /// and relay through the node — with no evidence anyone ever admitted it. Members forward
    /// one another's bundles all the time (the mirror loop), so this happened without anyone
    /// meaning it to. A member's own node already refused such a key as an author
    /// (`ChannelState::admit_from_board`); the board now asks for the same evidence.
    fn witnessed_key(
        &self,
        store: &RendezvousStore,
        rec: &MemberBundleRecord,
        now: u64,
    ) -> Option<CompositePublicKey> {
        let witness = rec.admission.witness()?;
        let witness_key =
            self.known_key(store, &rec.channel_id, rec.epoch, &witness.witness_id, now)?;
        witness
            .verify(&witness_key, &rec.channel_id, rec.epoch, &rec.author_id)
            .ok()?;
        CompositePublicKey::from_bytes(&rec.prekey_bundle.root_pub).ok()
    }

    /// Admit one framed record by its struct tag.
    /// `publisher` is the authenticated peer the record came in from (this node itself
    /// for a local publish, `None` when nobody is named). It matters for a pre-join: a
    /// joiner announces **itself**, so a pre-join is taken only from the identity it
    /// names. `source` is where it came from, which a full board shares itself out by
    /// ([`Source`]); `local` says the request is this node's own (see
    /// [`RendezvousService::handle_local`]).
    fn put(
        &self,
        publisher: Option<&Digest32>,
        source: Option<Source>,
        record: &[u8],
        now: u64,
        local: bool,
    ) -> std::result::Result<(Digest32, Digest32), RejectReason> {
        let tag = parse_frame(record)
            .map(|f| f.tag)
            .map_err(|e| RejectReason::for_error(&e))?;
        let room_epoch = match tag {
            StructTag::RendezvousRecord => {
                let rec =
                    RendezvousRecord::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                Some((rec.channel_id, rec.epoch))
            }
            StructTag::MemberBundleRecord => {
                let rec = MemberBundleRecord::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                Some((rec.channel_id, rec.epoch))
            }
            StructTag::PreJoinRecord => {
                let rec =
                    PreJoinRecord::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                Some((rec.channel_id, 0))
            }
            StructTag::AdmissionNotice => {
                let rec = crate::nat::notice::AdmissionNotice::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                Some((rec.channel_id(), rec.witness.epoch))
            }
            StructTag::BoardWithdraw => {
                let rec = crate::nat::withdraw::BoardWithdraw::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                Some((rec.channel_id, rec.epoch))
            }
            _ => None,
        };
        if let Some((room, epoch)) = room_epoch {
            if let Some(store) = self.oracle.room_store(&room, epoch) {
                let generation = self.oracle.removal_generation(&room, epoch);
                return store
                    .with_publication_fence(|| {
                        if crate::node::channel::governance::removal_generation(&store, &room)?
                            != generation
                        {
                            return Err(Error::StreamRefused("room authorization changed"));
                        }
                        Ok(self.put_unfenced(publisher, source, record, now, local))
                    })
                    .map_err(|e| RejectReason::for_error(&e))?;
            }
        }
        self.put_unfenced(publisher, source, record, now, local)
    }

    fn put_unfenced(
        &self,
        publisher: Option<&Digest32>,
        source: Option<Source>,
        record: &[u8],
        now: u64,
        local: bool,
    ) -> std::result::Result<(Digest32, Digest32), RejectReason> {
        let tag = parse_frame(record)
            .map(|f| f.tag)
            .map_err(|e| RejectReason::for_error(&e))?;
        // Set by the arms below for a member-kind record that arrived **from a peer** rather than
        // from this node's own local publish, **and taught this board something**: an author it
        // held nothing for, or a changed claim. The narrower test "the publisher is not the
        // author" is wrong: the case that matters most is a newcomer putting *its own* bundle on a
        // member's board, which is publisher == author and is precisely the record that has to
        // travel onward for anyone else to reconcile with it. A local publish is excluded because
        // this node already mirrors its own records. And a member's routine refresh of a claim this
        // board already holds is not news (#179): every node told of news republishes, so counting
        // a refresh made two members' boards wake each other about a hundred times a second, and
        // each wake cost the actor 3–40 ms that a local post then queued behind.
        let mut grew: Option<Digest32> = None;
        let mut withdrew: Option<Digest32> = None;
        // The revision pair is observed under the same lock as the mutation. It lets an
        // exchanging client prove that its own successful PUT is the only transition from the
        // snapshot it read; if another writer intervened, the client keeps its old token and
        // fetches the changed board next time.
        let res = match tag {
            StructTag::RendezvousRecord => {
                let rec =
                    RendezvousRecord::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                let (cid, epoch, author) = (rec.channel_id, rec.epoch, rec.author_id);
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                let key = self.known_key(&store, &cid, epoch, &author, now);
                let res = store.accept_member(rec, |_| key.clone(), now);
                if res.is_ok() && wrote(publisher, &author) {
                    store.note_source(&cid, source);
                }
                res.map(|learned| {
                    if learned && publisher.is_some() {
                        grew = Some(cid);
                    }
                    (previous_revision, store.revision(&cid, now))
                })
            }
            StructTag::MemberBundleRecord => {
                let rec = MemberBundleRecord::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                let (cid, epoch, author) = (rec.channel_id, rec.epoch, rec.author_id);
                if self.oracle.removed(&cid, epoch, &author) {
                    return Err(RejectReason::NotMember);
                }
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                let key = self
                    .known_key(&store, &cid, epoch, &author, now)
                    .or_else(|| self.witnessed_key(&store, &rec, now));
                let res = store.accept_bundle(rec, |_| key.clone(), now);
                if res.is_ok() && wrote(publisher, &author) {
                    store.note_source(&cid, source);
                }
                res.map(|learned| {
                    if learned && publisher.is_some() {
                        grew = Some(cid);
                    }
                    (previous_revision, store.revision(&cid, now))
                })
            }
            StructTag::PreJoinRecord => {
                let rec =
                    PreJoinRecord::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                // A joiner announces itself. Taken from anyone, one connection could fill a
                // room's pre-join slots with keys it minted by the hundred (V210-70); taken
                // only from the identity it names, each slot costs an authenticated
                // connection of its own.
                if publisher.is_some_and(|p| *p != rec.asserted_id()) {
                    return Err(RejectReason::Policy);
                }
                let cid = rec.channel_id;
                if self.oracle.removed_current(&cid, &rec.asserted_id()) {
                    return Err(RejectReason::RoomAuthorization);
                }
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                store
                    .accept_prejoin(rec, now)
                    .map(|()| (previous_revision, store.revision(&cid, now)))
            }
            // Self-validating: its hash is the channelID, so no author check is
            // needed or possible (ADR-007; see `accept_genesis`). Whether this board takes
            // it is another matter: only its own rooms, or a room it may anchor (see
            // `serve_rooms`), and a genesis it already holds is always a no-op.
            StructTag::GenesisRecord => {
                let genesis =
                    Genesis::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                let cid = genesis.channel_id();
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                if !local
                    && store.genesis(&genesis.channel_id()).is_none()
                    && !self.rooms.may_anchor(&genesis)
                {
                    return Err(RejectReason::Policy);
                }
                // Credited only to its creator: anyone can bring a room's genesis (see `wrote`).
                let creator = genesis.body.creator_pubkey.fingerprint();
                let source = source.filter(|_| wrote(publisher, &creator));
                store
                    .accept_genesis(genesis, local, now, source)
                    .map(|()| (previous_revision, store.revision(&cid, now)))
            }
            // A signed withdraw (V030-14): a member's own records, or a whole room, off this
            // board at once — and kept off.
            StructTag::BoardWithdraw => {
                use crate::nat::withdraw::{BoardWithdraw, WithdrawScope};
                let w =
                    BoardWithdraw::from_wire(record).map_err(|e| RejectReason::for_error(&e))?;
                if self.oracle.removed(&w.channel_id, w.epoch, &w.author_id) {
                    return Err(RejectReason::NotMember);
                }
                // Permanent negative state must pass the current signed-clock policy before
                // either the authenticated or the pending-withdraw path mutates.
                crate::nat::store::check_clock_sanity(w.timestamp_ms, now)
                    .map_err(|e| RejectReason::for_error(&e))?;
                let cid = w.channel_id;
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                let key = match w.scope {
                    WithdrawScope::Member => self
                        .known_key(&store, &w.channel_id, w.epoch, &w.author_id, now)
                        .or_else(|| store.prejoin_key(&w.channel_id, &w.author_id, now).cloned()),
                    // The creator, or a member its current roster names: an admin whose admin
                    // was taken back is refused.
                    WithdrawScope::Room => {
                        let creator = store
                            .genesis(&w.channel_id)
                            .map(|g| g.body.creator_pubkey.clone())
                            .or_else(|| store.ended_creator(&w.channel_id).cloned());
                        match creator {
                            Some(c) if c.fingerprint() == w.author_id => Some(c),
                            Some(_) if store.is_roster_admin(&w.channel_id, &w.author_id) => {
                                self.known_key(&store, &w.channel_id, w.epoch, &w.author_id, now)
                            }
                            _ => None,
                        }
                    }
                };
                match key {
                    None if w.scope == WithdrawScope::Member => {
                        // A member's own withdraw for a member this board knows no key for yet is
                        // held, unchecked, until a notice brings the key (#520): sent first so a
                        // notice of a member that left is refused, it must not be lost for coming
                        // first.
                        store.hold_pending_withdraw(w);
                        Ok((previous_revision, store.revision(&cid, now)))
                    }
                    None => return Err(RejectReason::NotMember),
                    Some(key) => {
                        w.verify(&key).map_err(|e| RejectReason::for_error(&e))?;
                        match w.scope {
                            WithdrawScope::Member => {
                                store.withdraw_member(&w.channel_id, &w.author_id, w.timestamp_ms);
                                // Kept to pass on with the room's notices (#520).
                                if store.keep_member_withdraw(
                                    &w.channel_id,
                                    &w.author_id,
                                    w.timestamp_ms,
                                    record.to_vec(),
                                ) && publisher.is_some()
                                {
                                    grew = Some(w.channel_id);
                                }
                            }
                            WithdrawScope::Room => {
                                store.withdraw_room(&w.channel_id, Some(record.to_vec()));
                            }
                        }
                        withdrew = Some(w.channel_id);
                        Ok((previous_revision, store.revision(&cid, now)))
                    }
                }
            }
            // A newcomer's admission, as its admitting member witnessed it (#520): taken only on a
            // witness this board can check, as a bundle is (V210-70), and never for a member
            // whose withdraw is no older than the witness.
            StructTag::AdmissionNotice => {
                let notice = crate::nat::notice::AdmissionNotice::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                let (cid, epoch) = (notice.channel_id(), notice.witness.epoch);
                if self.oracle.removed(&cid, epoch, &notice.joiner()) {
                    return Err(RejectReason::NotMember);
                }
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                let Some(key) =
                    self.known_key(&store, &cid, epoch, &notice.witness.witness_id, now)
                else {
                    return Err(RejectReason::NotMember);
                };
                notice
                    .verify(&key, &cid, epoch)
                    .map_err(|e| RejectReason::for_error(&e))?;
                store.accept_notice(notice).map(|learned| {
                    if learned && publisher.is_some() {
                        grew = Some(cid);
                    }
                    (previous_revision, store.revision(&cid, now))
                })
            }
            // A room's admins, from its creator (V030-14).
            StructTag::AdminRoster => {
                let r = crate::nat::withdraw::AdminRoster::from_wire(record)
                    .map_err(|e| RejectReason::for_error(&e))?;
                let cid = r.channel_id;
                let mut store = lock(&self.store);
                let previous_revision = store.revision(&cid, now);
                let Some(creator) = store
                    .genesis(&r.channel_id)
                    .map(|g| g.body.creator_pubkey.clone())
                else {
                    return Err(RejectReason::NotMember);
                };
                r.verify(&creator)
                    .map_err(|e| RejectReason::for_error(&e))?;
                store.accept_roster(&cid, r.timestamp_ms, r.admins);
                Ok((previous_revision, store.revision(&cid, now)))
            }
            _ => return Err(RejectReason::UnknownKind),
        };
        // Fired after the match, so the store guard each arm took is already gone: a hook runs
        // node code, and holding a board lock into it is how a board lock ends up inside somebody
        // else's await. Only for a record whose author is not the publisher — that is precisely
        // the "somebody new landed here" case — and only on admission, so a refreshed record
        // declined by the ADR-012 floor says nothing.
        if res.is_ok() {
            if let (Some(hook), Some(cid)) = (self.admitted.as_ref(), grew) {
                hook(cid);
            }
            if let (Some(hook), Some(cid)) = (self.withdrawn.as_ref(), withdrew) {
                hook(cid);
            }
        }
        res.map_err(|e| RejectReason::for_error(&e))
    }

    /// Serve one already-typed rendezvous stream until the peer half-closes
    /// (`Ok`) or sends something that is not a request (the stream is reset with
    /// the coded close and the error returned). Never holds the store lock across
    /// an `await`.
    pub async fn serve_stream(
        &self,
        publisher: Digest32,
        source: Source,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<()> {
        loop {
            let frame = match read_frame(&mut recv, MAX_RENDEZVOUS_FRAME).await {
                Ok(Some(f)) => f,
                Ok(None) => {
                    // Clean FIN: the client is done. Our FIN completes the exchange.
                    let _ = send.finish();
                    return Ok(());
                }
                Err(e) => {
                    reset(&mut send, &mut recv, &e);
                    return Err(e);
                }
            };
            let frame = zeroize::Zeroizing::new(frame);
            let mut request = match RendezvousRequest::from_frame(&frame) {
                Ok(r) => r,
                Err(e) => {
                    reset(&mut send, &mut recv, &e);
                    return Err(e);
                }
            };
            drop(frame);
            #[cfg(feature = "test-knobs")]
            if let RendezvousRequest::ComputerRegister { registration, .. } = &request {
                self.hold_registration_for_proof((publisher, *registration), &send)
                    .await;
            }
            if let RendezvousRequest::ComputerRedeem {
                owner,
                registration,
                ..
            } = &request
            {
                if *owner != publisher
                    && !self
                        .await_registration((*owner, *registration), &send)
                        .await
                {
                    request.clear_transport_secret();
                    return Ok(());
                }
            }
            let fence = match &request {
                RendezvousRequest::Get {
                    channel_id, epoch, ..
                } => self.oracle.room_store(channel_id, *epoch).map(|store| {
                    (
                        *channel_id,
                        *epoch,
                        self.oracle.removal_generation(channel_id, *epoch),
                        store,
                    )
                }),
                _ => None,
            };
            let responses = self.handle(Some(&publisher), Some(source), &request);
            request.clear_transport_secret();
            for response in responses {
                let wire = response.to_frame();
                let result = if let Some((room, epoch, generation, store)) = &fence {
                    use std::future::Future as _;
                    use std::task::Poll;
                    let mut write = std::pin::pin!(write_frame(&mut send, &wire));
                    std::future::poll_fn(|cx| {
                        match store.with_publication_fence(|| {
                            if crate::node::channel::governance::removal_generation(store, room)?
                                != *generation
                                || self.oracle.removed(room, *epoch, &publisher)
                            {
                                return Err(Error::StreamRefused("room authorization changed"));
                            }
                            Ok(write.as_mut().poll(cx))
                        }) {
                            Ok(result) => result,
                            Err(error) => Poll::Ready(Err(error)),
                        }
                    })
                    .await
                } else {
                    write_frame(&mut send, &wire).await
                };
                if let Err(e) = result {
                    reset(&mut send, &mut recv, &e);
                    return Err(e);
                }
            }
        }
    }
}

/// Reset both halves with the ADR-008 code for `err`.
fn reset(send: &mut SendStream, recv: &mut RecvStream, err: &Error) {
    let code = close_code(wire_error_for(err));
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

async fn write_transport_frame_until(
    send: &mut SendStream,
    frame: &[u8],
    deadline: std::time::Instant,
) -> Result<()> {
    tokio::time::timeout_at(deadline.into(), write_frame(send, frame))
        .await
        .map_err(|_| {
            Error::Unreachable("computer transport request reached its owner's deadline")
        })?
}

/// The client side of one rendezvous stream.
pub struct RendezvousClient {
    send: SendStream,
    recv: RecvStream,
}

impl RendezvousClient {
    /// Open a rendezvous stream on `conn`.
    pub async fn open(conn: &VoxConnection) -> Result<Self> {
        let (send, recv) = open_typed(conn, StreamKind::Rendezvous).await?;
        Ok(Self { send, recv })
    }

    async fn next_response(&mut self) -> Result<RendezvousResponse> {
        let frame = read_frame(&mut self.recv, MAX_RENDEZVOUS_FRAME)
            .await?
            .ok_or(Error::MalformedRendezvous("rendezvous stream closed early"))?;
        RendezvousResponse::from_frame(&frame)
    }

    async fn next_response_until(
        &mut self,
        deadline: std::time::Instant,
    ) -> Result<RendezvousResponse> {
        let frame = read_frame_until(&mut self.recv, MAX_RENDEZVOUS_FRAME, deadline)
            .await?
            .ok_or(Error::MalformedRendezvous("rendezvous stream closed early"))?;
        RendezvousResponse::from_frame(&frame)
    }

    /// Register/renew only this authenticated connection's computer identity at this anchor.
    // The authenticated anchor/owner, exact capability and existing caller deadline form one
    // registration; keep the time owner explicit rather than introducing a hidden stage budget.
    #[allow(clippy::too_many_arguments)]
    pub async fn register_computer_transport(
        &mut self,
        anchor: Digest32,
        owner: Digest32,
        registration: Digest32,
        token: &Digest32,
        expires_ms: u64,
        peer: Option<Digest32>,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.computer_transport_request(
            RendezvousRequest::ComputerRegister {
                anchor,
                registration,
                verifier: computer_verifier(&anchor, &owner, &registration, token),
                expires_ms,
                peer,
            },
            deadline,
        )
        .await
    }

    /// Redeem the separate transport secret for exactly the registered owner.
    pub async fn redeem_computer_transport(
        &mut self,
        owner: Digest32,
        registration: Digest32,
        token: &Digest32,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.computer_transport_request(
            RendezvousRequest::ComputerRedeem {
                owner,
                registration,
                token: *token,
            },
            deadline,
        )
        .await
    }

    /// Revoke this authenticated connection's own registration and any relays using it.
    pub async fn revoke_computer_transport(
        &mut self,
        registration: Digest32,
        deadline: std::time::Instant,
    ) -> Result<()> {
        self.computer_transport_request(
            RendezvousRequest::ComputerRevoke { registration },
            deadline,
        )
        .await
    }

    /// Read the counterpart of this connection's own registration, never another owner's.
    pub async fn computer_transport_peer(
        &mut self,
        registration: Digest32,
        deadline: std::time::Instant,
    ) -> Result<Option<Digest32>> {
        write_transport_frame_until(
            &mut self.send,
            &RendezvousRequest::ComputerPeer { registration }.to_frame(),
            deadline,
        )
        .await?;
        match self.next_response_until(deadline).await? {
            RendezvousResponse::ComputerPeer(peer) => Ok(peer),
            RendezvousResponse::Rejected(r) => Err(Error::RendezvousRejected(r.as_str())),
            _ => Err(Error::MalformedRendezvous(
                "computer transport: unexpected peer response",
            )),
        }
    }

    async fn computer_transport_request(
        &mut self,
        mut request: RendezvousRequest,
        deadline: std::time::Instant,
    ) -> Result<()> {
        let bytes = zeroize::Zeroizing::new(request.to_frame());
        request.clear_transport_secret();
        write_transport_frame_until(&mut self.send, &bytes, deadline).await?;
        match self.next_response_until(deadline).await? {
            RendezvousResponse::Accepted => Ok(()),
            RendezvousResponse::Rejected(r) => Err(Error::RendezvousRejected(r.as_str())),
            _ => Err(Error::MalformedRendezvous(
                "computer transport: unexpected response",
            )),
        }
    }

    async fn put_response(&mut self, record: &[u8]) -> Result<RendezvousResponse> {
        if record.len() > MAX_RENDEZVOUS_FRAME {
            return Err(Error::SizeLimitExceeded("rendezvous record"));
        }
        let req = RendezvousRequest::Put {
            record: record.to_vec(),
        };
        write_frame(&mut self.send, &req.to_frame()).await?;
        self.next_response().await
    }

    /// Publish one framed record. A refusal surfaces as
    /// [`Error::RendezvousRejected`] carrying [`RejectReason::as_str`].
    pub async fn put(&mut self, record: &[u8]) -> Result<()> {
        match self.put_response(record).await? {
            RendezvousResponse::BoardAccepted { .. } => Ok(()),
            RendezvousResponse::Rejected(r) => Err(Error::RendezvousRejected(r.as_str())),
            _ => Err(Error::MalformedRendezvous(
                "rendezvous put: unexpected response",
            )),
        }
    }

    /// Publish one framed board record and return its causal revision edge. A response without
    /// the required transition is malformed. [`Self::put`] deliberately discards the edge.
    pub async fn put_with_revision(&mut self, record: &[u8]) -> Result<Option<BoardWrite>> {
        match self.put_response(record).await? {
            RendezvousResponse::BoardAccepted { previous, revision } => Ok(Some(BoardWrite {
                previous_revision: previous,
                revision,
            })),
            RendezvousResponse::Rejected(r) => Err(Error::RendezvousRejected(r.as_str())),
            _ => Err(Error::MalformedRendezvous(
                "rendezvous put: response omitted its revision transition",
            )),
        }
    }

    /// Fetch the live records of `kinds` for `(channel_id, epoch)`, parsed by
    /// kind and **unverified**. A reply frame that does not parse as a record of
    /// a requested kind, or more than [`MAX_GET_RECORDS`] frames, is an error.
    pub async fn get(
        &mut self,
        channel_id: &Digest32,
        epoch: u64,
        kinds: RecordKinds,
    ) -> Result<RecordSet> {
        self.get_if_changed(channel_id, epoch, kinds, None)
            .await?
            .records
            .ok_or(Error::MalformedRendezvous(
                "rendezvous first get omitted its snapshot",
            ))
    }

    /// Fetch a full snapshot only when the authenticated board's room revision differs from
    /// `known_revision`. The revision is returned only after the complete response parsed; the
    /// caller decides when processing is durable enough to remember it.
    pub async fn get_if_changed(
        &mut self,
        channel_id: &Digest32,
        epoch: u64,
        kinds: RecordKinds,
        known_revision: Option<Digest32>,
    ) -> Result<BoardRead> {
        let req = RendezvousRequest::Get {
            channel_id: *channel_id,
            epoch,
            kinds,
            known_revision,
        };
        write_frame(&mut self.send, &req.to_frame()).await?;
        let mut set = RecordSet::default();
        let mut count = 0usize;
        loop {
            match self.next_response().await? {
                RendezvousResponse::End(revision) => {
                    let unchanged = known_revision
                        .as_ref()
                        .is_some_and(|known| bool::from(known.ct_eq(&revision)));
                    if unchanged && count != 0 {
                        return Err(Error::MalformedRendezvous(
                            "rendezvous unchanged get returned records",
                        ));
                    }
                    return Ok(BoardRead {
                        revision,
                        records: (!unchanged).then_some(set),
                    });
                }
                RendezvousResponse::Record(wire) => {
                    count += 1;
                    if count > MAX_GET_RECORDS {
                        return Err(Error::SizeLimitExceeded("rendezvous get records"));
                    }
                    let tag = parse_frame(&wire)?.tag;
                    match tag {
                        StructTag::RendezvousRecord if kinds.contains(RecordKinds::MEMBERS) => {
                            let record = RendezvousRecord::from_wire(&wire)?;
                            if record.channel_id != *channel_id || record.epoch != epoch {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: member record is not this room epoch's",
                                ));
                            }
                            set.members.push(record);
                        }
                        StructTag::MemberBundleRecord if kinds.contains(RecordKinds::BUNDLES) => {
                            let record = MemberBundleRecord::from_wire(&wire)?;
                            if record.channel_id != *channel_id || record.epoch != epoch {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: bundle record is not this room epoch's",
                                ));
                            }
                            set.bundles.push(record);
                        }
                        StructTag::PreJoinRecord if kinds.contains(RecordKinds::PREJOINS) => {
                            let record = PreJoinRecord::from_wire(&wire)?;
                            if record.channel_id != *channel_id {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: prejoin record is not this room's",
                                ));
                            }
                            // Unlike member-scoped evidence, a pre-join carries the exact key and
                            // prekey bundle needed to verify itself. Do that before an End token
                            // can make this response cacheable.
                            record.verify()?;
                            set.prejoins.push(record);
                        }
                        StructTag::GenesisRecord if kinds.contains(RecordKinds::GENESIS) => {
                            let g = Genesis::from_wire(&wire)?;
                            // The board is only availability: verify the genesis and
                            // bind it to the channelID we asked for.
                            g.verify()?;
                            if g.channel_id() != *channel_id {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: genesis is not this room's",
                                ));
                            }
                            set.genesis = Some(g);
                        }
                        StructTag::BoardWithdraw => {
                            use crate::nat::withdraw::{BoardWithdraw, WithdrawScope};
                            let w = BoardWithdraw::from_wire(&wire)?;
                            if w.channel_id != *channel_id {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: withdraw is not this room's",
                                ));
                            }
                            match w.scope {
                                WithdrawScope::Room if kinds.contains(RecordKinds::GENESIS) => {
                                    set.ended_by = Some(w.author_id);
                                    set.room_withdraws.push(w);
                                }
                                WithdrawScope::Member if kinds.contains(RecordKinds::NOTICES) => {
                                    set.withdraws.push(w);
                                }
                                _ => {
                                    return Err(Error::MalformedRendezvous(
                                        "rendezvous get: record of an unrequested kind",
                                    ))
                                }
                            }
                        }
                        StructTag::AdmissionNotice if kinds.contains(RecordKinds::NOTICES) => {
                            let n = crate::nat::notice::AdmissionNotice::from_wire(&wire)?;
                            if n.channel_id() != *channel_id {
                                return Err(Error::MalformedRendezvous(
                                    "rendezvous get: notice is not this room's",
                                ));
                            }
                            set.notices.push(n);
                        }
                        _ => {
                            return Err(Error::MalformedRendezvous(
                                "rendezvous get: record of an unrequested kind",
                            ))
                        }
                    }
                }
                _ => {
                    return Err(Error::MalformedRendezvous(
                        "rendezvous get: unexpected response",
                    ))
                }
            }
        }
    }

    /// Finish: half-close the request side. The server answers with its own FIN.
    pub fn finish(mut self) {
        let _ = self.send.finish();
    }
}
