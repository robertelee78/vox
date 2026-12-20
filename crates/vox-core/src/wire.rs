//! Wire contracts shared series-wide (ADR-008): the struct-type tag registry,
//! struct framing, the per-struct domain-separation labels, the sync frame IDs,
//! and the application error-code table.
//!
//! ## Struct framing
//! Every signed/authenticated struct is transmitted/stored as
//! `tag(2, big-endian) ‖ version(1) ‖ canonical_cbor_body` (see [`frame`]).
//!
//! ## Signing input
//! The authenticator over a struct is computed over `domain_sep ‖ canonical_bytes`
//! (ADR-008), where `domain_sep` is the ASCII label from
//! [`StructTag::domain_sep`] and `canonical_bytes` is the CBOR body. The tag and
//! version are *not* re-hashed: the domain label already pins both the struct
//! type and its `/v1` version, so a verifier that uses the wrong label simply
//! fails the check (see [`signing_input`]).

use crate::error::{Error, Result};

/// The format version every struct is emitted at unless [`StructTag::format_version`] says
/// otherwise.
pub const FORMAT_VERSION: u8 = 1;

/// The format version of a struct whose times are in **milliseconds** (the decider, 2026-10-07:
/// every time Vox stores, sends, compares or expires is in milliseconds). Its version 1 carried
/// them in seconds.
pub const MS_FORMAT_VERSION: u8 = 2;

/// A room genesis whose signed body binds authenticated sparse history (ADR-036).
pub const HISTORY_GENESIS_VERSION: u8 = 3;

/// The ADR-008 struct-type tag registry. The 2-byte tag identifies the
/// structure so identical canonical bytes are never cross-interpreted (the
/// serialization analogue of ADR-003's algorithm prefixes).
///
/// This tag space is **disjoint from** the ADR-003 ciphersuite-ID space; the two
/// never co-occur on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[non_exhaustive]
pub enum StructTag {
    /// `0x0001` — per-author hash-linked log entry (ADR-008).
    LogEntry = 0x0001,
    /// `0x0002` — Sender-Key distribution message (ADR-006).
    Skdm = 0x0002,
    /// `0x0003` — admin / governance certificate (ADR-007).
    AdminCert = 0x0003,
    /// `0x0004` — per-sender consent grant (ADR-007).
    ConsentGrant = 0x0004,
    /// `0x0005` — consent revocation (ADR-007).
    ConsentRevocation = 0x0005,
    /// `0x0006` — policy / passphrase-rotation update (ADR-007).
    PolicyRotation = 0x0006,
    /// `0x0007` — rendezvous record (ADR-012).
    RendezvousRecord = 0x0007,
    /// `0x0008` — pre-join record (ADR-012).
    PreJoinRecord = 0x0008,
    // `0x0009` is RESERVED. It was the TLS identity extension (ADR-011 requirement 6), which
    // carried a node's identity in its certificate; since the identity exchange (requirement 37)
    // no certificate carries one. Never reused; `from_u16` refuses it like any unknown tag.
    /// `0x000A` — file chunk manifest (ADR-014).
    ChunkManifest = 0x000A,
    // `0x000B` is RESERVED. It was the DGKA setup entry of deniable mode (ADR-009), which
    // is removed from the code (PRD-001 R43); no build ever wrote one. It is not reused, so
    // no bytes can ever be read as both; `from_u16` refuses it like any unknown tag.
    /// `0x000C` — personal self-channel entry (ADR-008).
    SelfChannelEntry = 0x000C,
    /// `0x000D` — channel genesis record (ADR-007).
    GenesisRecord = 0x000D,
    /// `0x000E` — admin-delegation revocation (ADR-007).
    AdminDelegationRevocation = 0x000E,
    /// `0x000F` — tunnel service advertisement (ADR-013).
    ServiceAdvertisement = 0x000F,
    // `0x0010` is RESERVED: deniable mode's ephemeral-signing-key publication (ADR-009,
    // removed, PRD-001 R43). Never written by any build, never reused.
    /// `0x0011` — transport session-establishment record (ADR-011).
    SessionEstablishment = 0x0011,
    /// `0x0012` — member prekey-bundle rendezvous record (ADR-016 M14): a
    /// member's root-signed prekey bundle on the rendezvous board.
    MemberBundleRecord = 0x0012,
    // `0x0013` is RESERVED. It was the service-grant exclusion of the withdrawn capability
    // model (ADR-017 M17.7, PRD-001 R44): a genesis service grant confers nothing, so there
    // is nothing to exclude anyone from. No release ever posted one. Never reused.
    /// `0x0014` — join witness (ADR-016 M17.6): the member that actually verified a
    /// joiner's ADR-005 passphrase proof signs that it did so. A key becomes an author
    /// only on such evidence, which is what makes "no member can add another member"
    /// enforceable rather than merely intended.
    JoinWitness = 0x0014,
    /// `0x0015` — presence (V210-164): a member's own signed statement that it has left the
    /// room, or is back in it. The log's record of who is still in it.
    Presence = 0x0015,
    /// `0x0016` — an author's checkpoint on its own feed (ADR-023 decision 3): below the
    /// named position its skeletons are past retention, and a node holding the checkpoint
    /// may drop their signatures.
    Checkpoint = 0x0016,
    /// `0x0017` — key-package (ADR-023 decision 4, M23.3): a sender-key message sealed to one
    /// member and posted to the room's log, so any member that replicates the log carries it
    /// to a recipient who is never online with its sender.
    KeyPackage = 0x0017,
    /// `0x0018` — service share (V030-25): a member's own statement that it shares a named
    /// service with the room, or no longer does, so every member can list what is shared.
    ServiceShare = 0x0018,
    /// `0x0019` — room lifecycle (V030-08): the creator (or an admin it named) ending the room
    /// for everyone, or the creator's chosen idle end.
    RoomLifecycle = 0x0019,
    /// `0x001A` — board withdraw (V030-14): takes a member's records, or a whole room, off a
    /// rendezvous board at once.
    BoardWithdraw = 0x001A,
    /// `0x001B` — admin roster (V030-14): a room's current admins as its creator signed them, so
    /// a board can tell a current admin's room withdraw from a removed admin's.
    AdminRoster = 0x001B,
    /// `0x001C` — identity exchange flight 1, `ASK` (ADR-011 requirement 28): the dialler names
    /// the node it wants, `[0x001C, 2, target_fp]`. Never signed.
    IdentityAsk = 0x001C,
    /// `0x001D` — identity exchange flight 2, `PROVE` (ADR-011 requirement 28): the named node's
    /// composite key, its per-attach instance and its signature under `vox-id/v2/resp`.
    IdentityProve = 0x001D,
    /// `0x001E` — identity exchange flight 3, `CLAIM` (ADR-011 requirement 28): the dialler's
    /// composite key, its per-attach instance and its signature under `vox-id/v2/init`.
    IdentityClaim = 0x001E,
    /// `0x001F` — room name (ADR-028 R-1): the room's one shared name, stated by its creator or
    /// an admin. The causally last statement by an admin wins, as retention does.
    RoomName = 0x001F,
    /// `0x0020` — admission notice (#520): a newcomer's composite key with the join witness its
    /// admitting member signed, so every member learns of the newcomer while it is offline. It
    /// carries no signature of its own: the witness is the evidence.
    AdmissionNotice = 0x0020,
    /// The room's complete signed anchor set (ADR-032 AN-5).
    RoomAnchors = 0x0021,
    /// An author's signed augmented append-only log head (ADR-036).
    LogHead = 0x0022,
    /// A canonical content-addressed control frontier (ADR-036).
    ControlContext = 0x0023,
    /// A signed room-scoped member removal (ADR-007 G-29).
    MemberRemoval = 0x0024,
    /// A creator-signed member readmission (ADR-007 G-29).
    MemberReadmission = 0x0025,
    /// Creator's complete administrative base (ADR-059).
    AuthorityBase = 0x0026,
    /// One issuer's own head-bound administrative changes (ADR-059).
    AuthorityIssuer = 0x0027,
    /// An eligible admin's assembly of independently verified statements (ADR-059).
    AuthorityAssembly = 0x0028,
    /// One sender's recipient-bound current consent statement (ADR-059 FP-3).
    #[cfg(feature = "authority-candidate")]
    SenderStatement = 0x0029,
    /// Recipient-private sealed sender evidence (ADR-059 FP-3).
    #[cfg(feature = "authority-candidate")]
    SealedSenderStatement = 0x002A,
    /// Immutable version, length and page identities of one evidence transfer.
    #[cfg(feature = "authority-candidate")]
    FenceManifest = 0x002B,
}

impl StructTag {
    /// All registered tags, in ascending order.
    pub const ALL: [StructTag; 36 + 3 * cfg!(feature = "authority-candidate") as usize] = [
        StructTag::LogEntry,
        StructTag::Skdm,
        StructTag::AdminCert,
        StructTag::ConsentGrant,
        StructTag::ConsentRevocation,
        StructTag::PolicyRotation,
        StructTag::RendezvousRecord,
        StructTag::PreJoinRecord,
        StructTag::ChunkManifest,
        StructTag::SelfChannelEntry,
        StructTag::GenesisRecord,
        StructTag::AdminDelegationRevocation,
        StructTag::ServiceAdvertisement,
        StructTag::SessionEstablishment,
        StructTag::MemberBundleRecord,
        StructTag::JoinWitness,
        StructTag::Presence,
        StructTag::Checkpoint,
        StructTag::KeyPackage,
        StructTag::ServiceShare,
        StructTag::RoomLifecycle,
        StructTag::BoardWithdraw,
        StructTag::AdminRoster,
        StructTag::IdentityAsk,
        StructTag::IdentityProve,
        StructTag::IdentityClaim,
        StructTag::RoomName,
        StructTag::AdmissionNotice,
        StructTag::RoomAnchors,
        StructTag::LogHead,
        StructTag::ControlContext,
        StructTag::MemberRemoval,
        StructTag::MemberReadmission,
        StructTag::AuthorityBase,
        StructTag::AuthorityIssuer,
        StructTag::AuthorityAssembly,
        #[cfg(feature = "authority-candidate")]
        StructTag::SenderStatement,
        #[cfg(feature = "authority-candidate")]
        StructTag::SealedSenderStatement,
        #[cfg(feature = "authority-candidate")]
        StructTag::FenceManifest,
    ];

    /// The 2-byte tag value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Resolve a tag from its 2-byte value, or [`Error::UnknownStructTag`].
    pub fn from_u16(v: u16) -> Result<Self> {
        // Linear scan over a 28-element table: trivial and avoids an
        // unsafe transmute or a brittle hand-maintained match-on-int.
        Self::ALL
            .into_iter()
            .find(|t| t.as_u16() == v)
            .ok_or(Error::UnknownStructTag(v))
    }

    /// The format version this build writes: authenticated-history genesis at version 3,
    /// other timed structs at version 2, and the remaining structs at version 1.
    #[must_use]
    pub const fn format_version(self) -> u8 {
        match self {
            StructTag::GenesisRecord => HISTORY_GENESIS_VERSION,
            StructTag::RendezvousRecord
            | StructTag::PreJoinRecord
            | StructTag::MemberBundleRecord
            | StructTag::JoinWitness
            | StructTag::BoardWithdraw
            | StructTag::AdminCert
            | StructTag::PolicyRotation
            | StructTag::RoomLifecycle
            | StructTag::SessionEstablishment => MS_FORMAT_VERSION,
            _ => FORMAT_VERSION,
        }
    }

    /// Whether a version-1 frame of this struct, whose times are in seconds, is still read. A
    /// struct a room's log keeps (its genesis, an admin cert, a policy update, a lifecycle fact) is
    /// read at version 1 and its seconds converted, so every room made before stays as it was
    /// and its id is unchanged. A board record expires within days and every node upgrades
    /// together, so its version 1 is refused ([`Error::OlderFormat`]).
    #[must_use]
    pub const fn reads_seconds_format(self) -> bool {
        matches!(
            self,
            StructTag::GenesisRecord
                | StructTag::AdminCert
                | StructTag::PolicyRotation
                | StructTag::RoomLifecycle
        )
    }

    /// A person's name for the struct, for a refusal.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            StructTag::RendezvousRecord => "board record",
            StructTag::PreJoinRecord => "pre-join board record",
            StructTag::MemberBundleRecord => "member bundle board record",
            StructTag::JoinWitness => "join witness",
            StructTag::BoardWithdraw => "board withdraw",
            StructTag::GenesisRecord => "room genesis",
            StructTag::AdminCert => "admin certificate",
            StructTag::PolicyRotation => "retention change",
            StructTag::RoomLifecycle => "room lifecycle fact",
            StructTag::SessionEstablishment => "session record",
            _ => "record",
        }
    }

    /// The domain-separation label at `version`: [`StructTag::domain_sep`] for the version this
    /// build writes, and the version-1 label of a struct that changed, so a version-1 struct read
    /// from a log is verified over exactly what its signer signed.
    #[must_use]
    pub const fn domain_sep_at(self, version: u8) -> &'static str {
        if matches!(self, StructTag::LogEntry) && version == 2 {
            return "vox/log-entry/v2";
        }
        if matches!(self, StructTag::GenesisRecord) && version == MS_FORMAT_VERSION {
            return "vox/genesis/v2";
        }
        if version == self.format_version() {
            return self.domain_sep();
        }
        self.domain_sep_v1()
    }

    /// The ASCII domain-separation label used as the prefix of this struct's signing input, at
    /// the version this build writes: `vox/<struct>/v2` for a struct at [`MS_FORMAT_VERSION`],
    /// `vox/<struct>/v1` otherwise. This is the single source of truth for the labels referenced
    /// by the individual ADRs.
    #[must_use]
    pub const fn domain_sep(self) -> &'static str {
        match self {
            StructTag::RendezvousRecord => "vox/rendezvous-record/v2",
            StructTag::PreJoinRecord => "vox/pre-join-record/v2",
            StructTag::MemberBundleRecord => "vox/member-bundle-record/v2",
            StructTag::JoinWitness => "vox/join-witness/v2",
            StructTag::BoardWithdraw => "vox/board-withdraw/v2",
            StructTag::GenesisRecord => "vox/genesis/v3",
            StructTag::AdminCert => "vox/admin-cert/v2",
            StructTag::PolicyRotation => "vox/policy-rotation/v2",
            StructTag::RoomLifecycle => "vox/room-lifecycle/v2",
            StructTag::SessionEstablishment => "vox/session-establishment/v2",
            _ => self.domain_sep_v1(),
        }
    }

    /// The version-1 label of every struct.
    const fn domain_sep_v1(self) -> &'static str {
        match self {
            StructTag::LogEntry => "vox/log-entry/v1",
            StructTag::Skdm => "vox/skdm/v1",
            StructTag::AdminCert => "vox/admin-cert/v1",
            StructTag::ConsentGrant => "vox/consent-grant/v1",
            StructTag::ConsentRevocation => "vox/consent-revocation/v1",
            StructTag::PolicyRotation => "vox/policy-rotation/v1",
            StructTag::RendezvousRecord => "vox/rendezvous-record/v1",
            StructTag::PreJoinRecord => "vox/pre-join-record/v1",
            StructTag::ChunkManifest => "vox/chunk-manifest/v1",
            StructTag::SelfChannelEntry => "vox/self-channel-entry/v1",
            StructTag::GenesisRecord => "vox/genesis/v1",
            StructTag::AdminDelegationRevocation => "vox/admin-delegation-revocation/v1",
            StructTag::ServiceAdvertisement => "vox/service-advertisement/v1",
            StructTag::SessionEstablishment => "vox/session-establishment/v1",
            StructTag::MemberBundleRecord => "vox/member-bundle-record/v1",
            StructTag::JoinWitness => "vox/join-witness/v1",
            StructTag::Presence => "vox/presence/v1",
            StructTag::Checkpoint => "vox/checkpoint/v1",
            StructTag::KeyPackage => "vox/key-package/v1",
            StructTag::ServiceShare => "vox/service-share/v1",
            StructTag::RoomLifecycle => "vox/room-lifecycle/v1",
            StructTag::BoardWithdraw => "vox/board-withdraw/v1",
            StructTag::AdminRoster => "vox/admin-roster/v1",
            // The identity flights are version 2 and carry their own direction labels (ADR-011
            // requirement 31): `transport::identity` signs under exactly these strings. `ASK` is
            // never signed; its label exists so no other struct can take it.
            StructTag::IdentityAsk => "vox-id/v2/ask",
            StructTag::IdentityProve => "vox-id/v2/resp",
            StructTag::IdentityClaim => "vox-id/v2/init",
            StructTag::RoomName => "vox/room-name/v1",
            StructTag::RoomAnchors => "vox/room-anchors/v1",
            StructTag::AdmissionNotice => "vox/admission-notice/v1",
            StructTag::LogHead => "vox/log-head/v1",
            StructTag::ControlContext => "vox/log-context/v1",
            StructTag::MemberRemoval => "vox/member-removal/v1",
            StructTag::MemberReadmission => "vox/member-readmission/v1",
            StructTag::AuthorityBase => "vox/authority-base/v1",
            StructTag::AuthorityIssuer => "vox/authority-issuer/v1",
            StructTag::AuthorityAssembly => "vox/authority-assembly/v1",
            #[cfg(feature = "authority-candidate")]
            StructTag::SenderStatement => "vox/sender-statement/v1",
            #[cfg(feature = "authority-candidate")]
            StructTag::SealedSenderStatement => "vox/sealed-sender-statement/v1",
            #[cfg(feature = "authority-candidate")]
            StructTag::FenceManifest => "vox/fence-manifest/v1",
        }
    }
}

/// Frame a canonical CBOR body for the wire: `tag(2 BE) ‖ version(1) ‖ body`, at the version
/// this build writes the struct ([`StructTag::format_version`]).
#[must_use]
pub fn frame(tag: StructTag, body: &[u8]) -> Vec<u8> {
    frame_at(tag, tag.format_version(), body)
}

/// [`frame`] at `version`: a version-1 struct read from a log is written back exactly as it was.
#[must_use]
pub fn frame_at(tag: StructTag, version: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(3));
    out.extend_from_slice(&tag.as_u16().to_be_bytes());
    out.push(version);
    out.extend_from_slice(body);
    out
}

/// A parsed wire frame: its struct tag, format version, and CBOR body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The struct-type tag.
    pub tag: StructTag,
    /// The format version byte.
    pub version: u8,
    /// The canonical CBOR body (still to be decoded by the struct's codec).
    pub body: &'a [u8],
}

/// Parse a wire frame, resolving the tag and requiring a version this build
/// implements. Rejects unknown tags ([`Error::UnknownStructTag`]) and
/// unsupported versions ([`Error::UnsupportedVersion`]).
pub fn parse_frame(bytes: &[u8]) -> Result<Frame<'_>> {
    let tag_bytes = bytes.get(0..2).ok_or(Error::UnknownStructTag(0))?;
    let tag_val = u16::from_be_bytes([tag_bytes[0], tag_bytes[1]]);
    let tag = StructTag::from_u16(tag_val)?;
    let version = *bytes.get(2).ok_or(Error::UnsupportedVersion {
        tag: tag_val,
        version: 0,
    })?;
    let legacy_genesis =
        tag == StructTag::GenesisRecord && matches!(version, FORMAT_VERSION | MS_FORMAT_VERSION);
    if version != tag.format_version()
        && !(tag == StructTag::LogEntry && version == 2)
        && !legacy_genesis
    {
        if version == FORMAT_VERSION && tag.format_version() == MS_FORMAT_VERSION {
            if !tag.reads_seconds_format() {
                return Err(Error::OlderFormat {
                    what: tag.name(),
                    version,
                    current: MS_FORMAT_VERSION,
                });
            }
        } else {
            return Err(Error::UnsupportedVersion {
                tag: tag_val,
                version,
            });
        }
    }
    Ok(Frame {
        tag,
        version,
        body: &bytes[3..],
    })
}

/// A time held in milliseconds, as a struct at `version` encodes it: whole seconds at
/// [`FORMAT_VERSION`] (1), for a struct written before its times were milliseconds. Such a struct
/// was read from whole seconds ([`time_decoded`]), so this is exact.
#[must_use]
pub const fn time_encoded(ms: u64, version: u8) -> u64 {
    if version == FORMAT_VERSION {
        ms / 1_000
    } else {
        ms
    }
}

/// A time as a struct at `version` encodes it, in milliseconds: never a value read in the wrong
/// unit.
#[must_use]
pub const fn time_decoded(v: u64, version: u8) -> u64 {
    if version == FORMAT_VERSION {
        v.saturating_mul(1_000)
    } else {
        v
    }
}

/// Build the signing/authentication input for a struct: `domain_sep ‖ body`
/// (ADR-008). `body` is the canonical CBOR encoding of the struct's fields.
#[must_use]
pub fn signing_input(tag: StructTag, body: &[u8]) -> Vec<u8> {
    signing_input_at(tag, tag.format_version(), body)
}

/// [`signing_input`] at `version`: what the signer of a version-1 struct signed.
#[must_use]
pub fn signing_input_at(tag: StructTag, version: u8, body: &[u8]) -> Vec<u8> {
    let dom = tag.domain_sep_at(version).as_bytes();
    let mut out = Vec::with_capacity(dom.len().saturating_add(body.len()));
    out.extend_from_slice(dom);
    out.extend_from_slice(body);
    out
}

/// Anti-entropy sync frame IDs (ADR-008). Each frame is a 1-byte ID followed by
/// a canonical-CBOR body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum FrameId {
    /// `0x01` — opening frame carrying the mode bitmap.
    Hello = 0x01,
    /// `0x02` — feeds a peer holds: `[(author_id, max_seq, head_hash)]`.
    Have = 0x02,
    /// `0x03` — requested ranges: `[(author_id, from_seq, to_seq)]`.
    Want = 0x03,
    /// `0x04` — a log entry (skeleton + optional payload).
    Entry = 0x04,
    /// `0x05` — Negentropy range-reconciliation payload.
    Neg = 0x05,
    /// `0x06` — bounded signed head, context, proof or header (ADR-036).
    Meta = 0x06,
    /// `0x07` — one credited payload chunk (ADR-036).
    Chunk = 0x07,
    /// `0x08` — the bounded response's explicit outcome and continuation hint.
    Done = 0x08,
    /// `0x09` — cancellation of one exact bounded request.
    Cancel = 0x09,
    /// `0x0A` — acknowledgement of one exact persisted payload offset.
    Ack = 0x0A,
}

impl FrameId {
    /// The 1-byte frame ID.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Resolve a frame ID from its byte, or [`Error::UnknownStructTag`] reused as
    /// a generic "unknown wire token" — callers at the sync layer translate this
    /// into a [`WireError::SyncModeUnsupported`] stream close where appropriate.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(FrameId::Hello),
            0x02 => Some(FrameId::Have),
            0x03 => Some(FrameId::Want),
            0x04 => Some(FrameId::Entry),
            0x05 => Some(FrameId::Neg),
            0x06 => Some(FrameId::Meta),
            0x07 => Some(FrameId::Chunk),
            0x08 => Some(FrameId::Done),
            0x09 => Some(FrameId::Cancel),
            0x0A => Some(FrameId::Ack),
            _ => None,
        }
    }
}

/// `HELLO` mode bitmap bit: frontier sync (default, required of every peer).
pub const SYNC_MODE_FRONTIER: u8 = 0b0000_0001;
/// `HELLO` mode bitmap bit: Negentropy range-reconciliation (required at scale).
pub const SYNC_MODE_RANGE_RECONCILIATION: u8 = 0b0000_0010;
/// `HELLO` mode bitmap bit: authenticated live/control and explicit bounded history.
/// This mode never falls back to an archive-draining reconciliation mode.
pub const SYNC_MODE_BOUNDED_HISTORY: u8 = 0b0000_0100;

/// The single wire application-error contract (ADR-008). A hard fail closes the
/// QUIC stream/connection with one of these codes — never a silent downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[repr(u8)]
#[non_exhaustive]
pub enum WireError {
    /// `0x01` — protocol version unsupported.
    #[error("protocol version unsupported")]
    ProtocolVersionUnsupported = 0x01,
    /// `0x02` — offered suite below the channel policy floor (ADR-003).
    #[error("suite below floor")]
    SuiteBelowFloor = 0x02,
    /// `0x03` — unknown struct tag.
    #[error("unknown struct tag")]
    UnknownStructTag = 0x03,
    /// `0x04` — unknown algorithm id.
    #[error("unknown algo id")]
    UnknownAlgoId = 0x04,
    /// `0x05` — authenticator (signature/MAC) invalid.
    #[error("authenticator invalid")]
    AuthenticatorInvalid = 0x05,
    // `0x06` is RESERVED. It was "per-author quota exceeded" until the quota was
    // removed (PRD-001 R3): an admitted author has no rate or volume limit, so no
    // peer ever sends it. It is not reused, so an old peer's `0x06` can never be
    // read as something else; `from_code` maps it to `None` like any unknown code.
    /// `0x07` — sync mode unsupported / mismatched.
    #[error("sync mode unsupported")]
    SyncModeUnsupported = 0x07,
    /// `0x08` — `(channelID, epoch)` mismatch.
    #[error("epoch mismatch")]
    EpochMismatch = 0x08,
    /// `0x09` — the **transport** failed mid-session: the peer went away, the stream
    /// reset, a frame could not be written or read. Nothing about the protocol or the
    /// peer's frames was wrong, which is exactly why it has its own code: before this
    /// existed every such failure was reported as `0x01`
    /// (protocol-version-unsupported), so a peer that simply closed its laptop was
    /// diagnosed as speaking the wrong version (ADR-008, ADR-016 M15.2c).
    #[error("transport failed")]
    TransportFailed = 0x09,
    /// `0x0A` — this end closed the connection because the peer **stopped answering**: a
    /// liveness probe went unanswered, or nothing arrived for `SILENCE_IS_DEATH` (ADR-012,
    /// #40). The connection is presumed to lead to a process that no longer exists — a peer
    /// that crashed and restarted — so the close is bookkeeping, and nothing about the peer's
    /// identity or its frames was wrong. Before this code existed these closes carried
    /// `0x05` (authenticator invalid), which any log or live peer would read as an
    /// authentication failure.
    #[error("no answer to a liveness probe")]
    Unresponsive = 0x0A,
    /// `0x0B` — refused because this end's own session for the same room is running: most often
    /// with the very peer that asked, because both ends pushed on the same event (a
    /// **collision**, the commonest failure between two live members, which the push retry
    /// resolves), otherwise with another peer. Nothing about the peer, its frames or the path was
    /// wrong. Sent only to a room peer. Before this code existed such a refusal carried `0x05`
    /// (authenticator invalid), and the initiator, which never read the code, reported it as a
    /// transport failure wrapped in a governance error (#202).
    #[error("the peer was busy syncing this room")]
    SessionBusy = 0x0B,
    /// `0x0C` — refused because the peer does not know this node as a member of the room **yet**:
    /// it holds only this node's pre-join record, because the member records that admit it have
    /// not reached it (#217). The commonest case is a member that has just joined and syncs with an
    /// anchor before the member that admitted it has mirrored its bundle there. It clears by itself
    /// within seconds, and the push retry resolves it.
    ///
    /// Sent **only to a pending joiner**, which already holds the room's invitation, so it learns
    /// nothing it did not know; a stranger is still refused with the uninformative `0x05`. Before
    /// this code existed this refusal carried `0x05`, and a member that had just joined reported
    /// "sync failed: authenticator invalid" — an integrity failure — for a record still in flight.
    #[error("the peer does not know this node as a member of the room yet")]
    NotYetMember = 0x0C,
    /// `0x0D` — this end is **stopping**: a node shutting down (Ctrl-C, SIGTERM, a restart) or
    /// locking closes every connection with this (V210-93). Nothing about the peer was wrong.
    /// Before this code existed those closes carried `0x05`, and a peer that reported its anchor
    /// gone said "authenticator invalid" every time the anchor was simply stopped.
    #[error("the peer stopped")]
    ShuttingDown = 0x0D,
    /// `0x0E` — this end closed a **duplicate** connection to the same peer process: one that lost
    /// the tie-break against the connection kept, or a retired one whose grace was over
    /// (V210-93). The peer is still connected over the other. Before this code existed those
    /// closes carried `0x05` too.
    #[error("a duplicate connection was retired")]
    Superseded = 0x0E,
    /// `0x0F` — **not available**: the one refusal of the identity exchange (ADR-011 requirement
    /// 32). A listener closes a connection with it, with no reason text and no flight, whether the
    /// node asked for is unknown or detached, the flight was malformed or oversize, the source was
    /// over its rate limit, or the exporter could not be read — so a dialler learns only that the
    /// node it named does not answer here.
    #[error("not available")]
    NotAvailable = 0x0F,
    /// `0x10` — malformed or oversized protocol input, not ordinary resource exhaustion.
    #[error("protocol limits exceeded")]
    ProtocolLimits = 0x10,
}

impl WireError {
    /// The 1-byte application error code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Resolve a wire error from its code byte.
    pub fn from_code(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(WireError::ProtocolVersionUnsupported),
            0x02 => Some(WireError::SuiteBelowFloor),
            0x03 => Some(WireError::UnknownStructTag),
            0x04 => Some(WireError::UnknownAlgoId),
            0x05 => Some(WireError::AuthenticatorInvalid),
            0x07 => Some(WireError::SyncModeUnsupported),
            0x08 => Some(WireError::EpochMismatch),
            0x09 => Some(WireError::TransportFailed),
            0x0A => Some(WireError::Unresponsive),
            0x0B => Some(WireError::SessionBusy),
            0x0C => Some(WireError::NotYetMember),
            0x0D => Some(WireError::ShuttingDown),
            0x0E => Some(WireError::Superseded),
            0x0F => Some(WireError::NotAvailable),
            0x10 => Some(WireError::ProtocolLimits),
            _ => None,
        }
    }
}
/// Map a parse/verify [`Error`] to the M0 wire application-error code (ADR-008
/// §"Abort / error signalling"). This is the single place the structured error
/// taxonomy is collapsed onto the coded wire contract, so an unknown struct
/// tag / unsupported version / unknown algo is **never** misreported as a generic
/// authenticator failure.
#[must_use]
pub fn wire_error_for(err: &Error) -> WireError {
    match err {
        Error::UnknownStructTag(_) => WireError::UnknownStructTag,
        Error::UnsupportedVersion { .. } => WireError::ProtocolVersionUnsupported,
        Error::UnknownAlgoId(_) | Error::UnexpectedAlgo { .. } => WireError::UnknownAlgoId,
        Error::SuiteBelowFloor { .. } => WireError::SuiteBelowFloor,
        // Signature/authenticator failures, malformed structures, and oversize/CBOR
        // malformation are all "this authenticator/
        // structure is not acceptable" → AuthenticatorInvalid. (Size limits are a
        // structural rejection; there is no dedicated size code in the M0 table.)
        _ => WireError::AuthenticatorInvalid,
    }
}
