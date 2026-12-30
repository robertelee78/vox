//! **A Session is sealed to the members its node trusts with drive** (ADR-029 SC-2, SC-2a, SC-2b;
//! #543).
//!
//! Each node keeps, per room, a second sender-key chain beside its sender key: its **drive key**.
//! Every entry of every one of its Sessions in the room is sealed under it, and it is released only
//! to members whose keyring entry carries drive (ADR-028 K-14). One chain per (room, node), not one
//! per Session: drive is granted per keyring entry, so all of a node's Sessions have the same
//! readers, and a key per Session would only multiply the releases.
//!
//! It is the sender-key machinery (ADR-006) over its own namespace. New private-policy chains,
//! their SKDMs and messages bind [`policy_drive_channel`]; older originals retain their
//! [`drive_channel`] binding. Both differ from the room sender key's namespace. New steps use
//! the private Session stream and store outside the room log (SA-7). Published older writers'
//! ordinary drive-sealed entries remain readable during upgrade.
//!
//! - **Release** (SC-2a): to each member admitted to the room whose keyring entry carries drive,
//!   from where it became owed the key, so it reads from then onward: a member that had drive when
//!   a generation was minted reads that generation whole, one that gained drive (or was admitted)
//!   later reads from that moment. Owed again at every new generation, retried on the tick. The
//!   cause of every release is that keyring entry (ADR-020 3.3).
//! - **Rotation** (SC-2b): when a member it was released or promised (marked owed, its floor
//!   signed) no longer has drive (downgraded to read, or untrusted), a new chain with fresh keys,
//!   released to the members that still have drive. The member keeps what it read and reads
//!   nothing sealed afterwards.
//! - **Receiving**: a drive key is taken only from a node this node trusts (V210-118), as the sender
//!   key is.
//!
//! The delivery ledger is local and sealed: the keyring is the authority on who may read, and the
//! ledger only says who has been given which generation.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::group::senderkey::ChainKey;
use crate::group::skdm::Skdm;
use crate::group::state::{ReceiverChain, SenderChain};
use crate::hash::Digest32;
use crate::identity::composite::RootSigner;
use crate::node::channel::private_policy::{Grant, Position};

/// Exact durable release obligation. A receiver acknowledgement must name the whole
/// obligation, not merely a generation which may have belonged to an earlier grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryIntent {
    pub revision: u64,
    pub grant: Grant,
    pub mark: Position,
}

/// Primary author permission state, never reconstructed from a Session projection.
pub(crate) struct AuthorPolicy {
    pub epoch: u64,
    pub author_membership: u64,
    pub revision: u64,
    pub introduced: Position,
    pub effective: Position,
    pub holders: BTreeMap<Digest32, Grant>,
    /// Existing holders whose bounded legacy start selection has not decided yet.
    pub initial: BTreeMap<Digest32, u64>,
    /// Former holders learn only their own denial; retained for retry after restart.
    pub denials: BTreeMap<Digest32, (u64, u64)>,
}

pub(crate) struct OwedDelivery {
    pub intent: DeliveryIntent,
    pub sealed: bool,
}

/// Domain of a room's drive namespace.
const DRIVE_DOMAIN: &[u8] = b"vox/session-key/v1";
const POLICY_DRIVE_DOMAIN: &[u8] = b"vox/session-key/private-policy/v1";

/// Encoding version of the sealed drive state.
const DRIVE_VERSION: u64 = 3;

/// The most drive keys a room holds from other members, across generations.
pub const MAX_DRIVE_CHAINS: usize = 4096;

/// Retained sealed originals cannot consume the live generation's intent capacity.
pub(crate) const MAX_SEALED_DRIVE_DELIVERIES: usize = MAX_DRIVE_CHAINS;
pub(crate) const MAX_DRIVE_DELIVERY_INTENTS: usize =
    MAX_SEALED_DRIVE_DELIVERIES + crate::node::channel::AUTHORS_HARD_LIMIT;

/// The id a room's drive keys are bound to in place of the room's own: `SHA-256(domain ‖ room)`.
#[must_use]
pub fn drive_channel(channel_id: &Digest32) -> Digest32 {
    crate::hash::sha256_concat(&[DRIVE_DOMAIN, channel_id])
}

/// The native channel for private-policy-governed drive generations.
#[must_use]
pub fn policy_drive_channel(channel_id: &Digest32) -> Digest32 {
    crate::hash::sha256_concat(&[POLICY_DRIVE_DOMAIN, channel_id])
}

/// The session id of the entry a node writes under a new drive generation when it changed its
/// key because a member lost drive (SC-2b): no harness session has it, so it is no Session's
/// entry. Members read from it that the key changed, at once rather than at the next entry.
pub const KEY_CHANGED: &str = "vox:drive-key";

/// Whether `session_id` is [`KEY_CHANGED`]'s: an entry that is no Session's, never shown as one.
#[must_use]
pub fn is_key_changed(session_id: &str) -> bool {
    session_id == KEY_CHANGED
}

/// One Session entry this node opened, or wrote (ADR-029 SC-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// The entry's ADR-008 hash.
    pub entry_hash: Digest32,
    /// The node whose session it is: the entry's author.
    pub author: Digest32,
    /// The author's recorded send time, milliseconds since the Unix epoch.
    pub created_millis: u64,
    /// The harness's session id.
    pub session_id: String,
    /// The activity item, as the harness's format has it.
    pub body: String,
}

/// A floor's author, recipient, room epoch and drive-key generation.
pub(crate) type SessionFloorKey = (Digest32, Digest32, u64, u64);

/// The recipient's membership generation, first permitted key iteration and first log sequence.
pub(crate) type SessionFloorBoundary = (u64, u64, u64);

/// A room's drive key material: this node's own chain, the drive keys other members released to
/// it, and to whom this node has released which generation.
#[derive(Default)]
pub struct DriveState {
    /// This node's drive chain here; none until its first Session entry in the room.
    pub(crate) chain: Option<SenderChain>,
    /// The live generation's iteration-0 key, from which each release is made at its mark.
    origin: Option<ChainKey>,
    /// Member → `(generation, iteration)` from which it is owed this node's drive key: where the
    /// live generation stood when it became owed it.
    marks: BTreeMap<Digest32, (u64, u64)>,
    /// Drive keys released to this node, by `(author, generation)`.
    pub(crate) receivers: BTreeMap<(Digest32, u64), ReceiverChain>,
    /// Member → the generation of this node's drive key last released to it.
    pub(crate) delivered: BTreeMap<Digest32, u64>,
    pub(crate) policy: Option<AuthorPolicy>,
    pub(crate) owed: BTreeMap<(Digest32, u64), OwedDelivery>,
    /// One exact native signed SKDM per release mark, shared by all obligations
    /// at that mark. Rotation retains only marks still referenced by an unsealed
    /// obligation; sealed old generations keep their original Delivery instead.
    pub(crate) releases: BTreeMap<Position, Zeroizing<Vec<u8>>>,
    /// Entries opened in a render pass, placed once its batch has committed.
    pub(crate) pending: Vec<(SessionRow, u64)>,
    /// Session ids and reserved room-wide Session-news markers not yet announced
    /// ([`crate::node::api::NodeEvent::SessionEntry`]).
    pub(crate) news: Vec<String>,
    /// Whether this node changed its key here and has written nothing under the new one yet, so
    /// a member that lost drive cannot tell ([`KEY_CHANGED`]); `None` until worked out from the
    /// room's log. Not kept: it is worked out again when the room is opened.
    pub(crate) change_unsaid: Option<bool>,
    /// Authors whose unavailable drive key has already been announced since their last
    /// accepted key. Bounded by receiver authors, never by the number of withheld entries.
    /// Not kept: reopening may announce each current author's unavailable key once again.
    pub(crate) told_unheld: std::collections::HashSet<Digest32>,
}

/// Which Session entries a page is of (ADR-034 FR-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFilter {
    /// Every Session's.
    All,
    /// The Session with this harness session id, whoever wrote them (its node's own, and the drive
    /// entries naming it); or the one Session whose id begins with it, eight characters or more.
    Session(String),
    /// Raw records for the Session summary's entry count and newest-change marker.
    SessionRaw(String),
    /// Revalidate at most 128 held logical activity origins in one exact room incarnation.
    /// Missing/expired entries are omitted; mismatched identities or authority are refused.
    Entries {
        /// Exact Session author.
        node: Digest32,
        /// Complete harness Session id.
        session_id: String,
        /// Logical origins already held by the caller, including any selected Details.
        entries: Vec<Digest32>,
        /// Opaque saved-room identity from the page that supplied those entries.
        instance: [u8; 16],
    },
    /// Those announcing a file out of a Session (DR-1.8).
    FilesOut,
    /// Requests still answerable, without walking the Session's transcript.
    Pending(String),
    /// A named request's parts and resolution, however far back it was asked.
    Request {
        /// The complete harness Session id.
        session_id: String,
        /// The request's harness reference.
        reference: String,
    },
}

/// One page of Session activity, oldest origins first, with each origin's complete parts and
/// outcomes. Raw filters instead carry records in their original order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPage {
    /// Activity origins and their indexed companions, or raw records for a raw filter.
    pub rows: Vec<SessionRow>,
    /// How many older activities (raw records for a raw filter) precede this page.
    pub older: u64,
}

/// Whether `row` announces a file out of its Session (ADR-029 DR-1.8, #546): what a member with
/// drive pulls by itself.
#[must_use]
pub fn is_file_out(row: &SessionRow) -> bool {
    // Most of a Session is not files: those are passed over without parsing them.
    row.body.contains(r#""file""#)
        && serde_json::from_str::<serde_json::Value>(&row.body)
            .is_ok_and(|v| v["kind"] == "file" && v["dir"] == "out")
}

impl DriveState {
    pub(crate) fn floor_mark(&self, member: &Digest32) -> Option<(u64, u64)> {
        self.marks.get(member).copied()
    }

    /// Restrict a live release to an authorized boundary; never broaden its key.
    pub(crate) fn restrict_mark(&mut self, member: &Digest32, generation: u64, iteration: u64) {
        if let Some(mark) = self.marks.get_mut(member) {
            if mark.0 == generation {
                mark.1 = mark.1.max(iteration);
            }
        }
    }

    /// Make `chain` this node's live drive generation, marking every member of `holders` owed it
    /// from its first entry.
    pub fn begin(&mut self, chain: SenderChain, holders: impl IntoIterator<Item = Digest32>) {
        let same_domain = self.chain.as_ref().is_some_and(|previous| {
            previous.channel_id() == chain.channel_id() && previous.epoch() == chain.epoch()
        });
        let (_, origin) = chain.current_position();
        let live = chain.chain_id();
        self.marks = holders.into_iter().map(|m| (m, (live, 0))).collect();
        self.origin = Some(origin);
        self.chain = Some(chain);
        // Rotation replaces the old origin. Keep only signed release marks
        // whose obligation still has not produced a Delivery; reconcile drops
        // changed grants and empty generations.
        if same_domain {
            let unsealed: BTreeSet<_> = self
                .owed
                .values()
                .filter(|owed| !owed.sealed)
                .map(|owed| owed.intent.mark)
                .collect();
            self.releases.retain(|mark, _| unsealed.contains(mark));
        } else {
            self.releases.clear();
        }
    }

    /// The members owed this node's live drive key: each of `members` (the room's, this node
    /// excepted) that `drive` names and that has not been released the live generation. A member
    /// owed it for the first time is marked owed from the chain's position now.
    pub fn take_owed(
        &mut self,
        members: &BTreeSet<Digest32>,
        drive: &BTreeSet<Digest32>,
    ) -> Vec<Digest32> {
        let Some(chain) = &self.chain else {
            return Vec::new();
        };
        let (live, now) = (chain.chain_id(), chain.next_iteration());
        let owed: Vec<Digest32> = members
            .iter()
            .filter(|m| drive.contains(*m))
            .filter(|m| self.delivered.get(*m) != Some(&live))
            .copied()
            .collect();
        for m in &owed {
            let mark = self.marks.entry(*m).or_insert((live, now));
            if mark.0 != live {
                *mark = (live, now);
            }
        }
        owed
    }

    /// The SKDM releasing the live drive key to `member` from its mark, and the generation it
    /// releases.
    pub fn release_for(&self, signer: &dyn RootSigner, member: &Digest32) -> Result<(Skdm, u64)> {
        let (Some(chain), Some(origin)) = (&self.chain, &self.origin) else {
            return Err(Error::Profile("this node has no drive key in the room"));
        };
        let live = chain.chain_id();
        let from = match self.marks.get(member) {
            Some((g, i)) if *g == live => *i,
            _ => chain.next_iteration(),
        };
        let mut key = origin.clone();
        for _ in 0..from {
            key = key.advance()?;
        }
        Ok((chain.skdm_for(signer, from, key)?, live))
    }

    /// Record that `member` holds generation `generation`.
    pub fn note_delivered(&mut self, member: Digest32, generation: u64) {
        self.delivered
            .entry(member)
            .and_modify(|old| *old = (*old).max(generation))
            .or_insert(generation);
    }

    /// Forget `members` as holders of this node's drive key: they lost drive, and the key that
    /// replaces it is not theirs (SC-2b).
    pub fn forget(&mut self, members: &[Digest32]) {
        for m in members {
            self.delivered.remove(m);
            self.marks.remove(m);
        }
    }

    /// The members released or promised this node's live drive key that `drive` no longer names:
    /// each one is why the key must change (SC-2b). A promised member's signed floor names it at
    /// the live generation before its release is sent, and only a new generation withdraws that.
    #[must_use]
    pub fn lost(&self, drive: &BTreeSet<Digest32>) -> Vec<Digest32> {
        self.delivered
            .keys()
            .chain(self.marks.keys())
            .filter(|m| !drive.contains(*m))
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Whether this node holds any drive key of `author`'s.
    #[must_use]
    pub fn holds_from(&self, author: &Digest32) -> bool {
        self.receivers.keys().any(|(a, _)| a == author)
    }

    /// The sealed v3 state: `[version, chain-or-empty, origin-or-empty, receivers,
    /// delivered, marks, policy-or-empty, owed, live-native-releases]`. The policy
    /// fixes introduced/revision/unbroken starts; owed rows name exact grant and
    /// release mark plus whether a sealed original exists. V2 remains readable.
    /// Secret-bearing, so the buffer zeroizes on drop.
    #[must_use]
    pub fn to_state(&self) -> Zeroizing<Vec<u8>> {
        self.state_with_receiver(None)
    }

    /// Serialize a candidate ratchet in the same transaction as its private record, without
    /// publishing that receiver in memory before the transaction commits.
    pub(crate) fn state_with_receiver(
        &self,
        replacement: Option<((Digest32, u64), &ReceiverChain)>,
    ) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::for_secrets();
        e.array(9).uint(DRIVE_VERSION);
        match &self.chain {
            Some(c) => e.bytes(&c.to_state()),
            None => e.bytes(&[]),
        };
        match &self.origin {
            Some(o) => e.bytes(o.bytes()),
            None => e.bytes(&[]),
        };
        e.array(self.receivers.len());
        for (slot, r) in &self.receivers {
            let receiver = replacement
                .filter(|(selected, _)| selected == slot)
                .map_or(r, |(_, candidate)| candidate);
            e.bytes(&receiver.to_state());
        }
        e.array(self.delivered.len());
        for (m, g) in &self.delivered {
            e.array(2).bytes(m).uint(*g);
        }
        e.array(self.marks.len());
        for (m, (g, i)) in &self.marks {
            e.array(3).bytes(m).uint(*g).uint(*i);
        }
        self.encode_authoring(&mut e);
        Zeroizing::new(e.finish())
    }

    /// Encode only selected candidate replacements alongside borrowed unchanged receivers.
    pub(crate) fn state_with_receivers(
        &self,
        replacements: &BTreeMap<(Digest32, u64), ReceiverChain>,
    ) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::for_secrets();
        e.array(9).uint(DRIVE_VERSION);
        match &self.chain {
            Some(chain) => e.bytes(&chain.to_state()),
            None => e.bytes(&[]),
        };
        match &self.origin {
            Some(origin) => e.bytes(origin.bytes()),
            None => e.bytes(&[]),
        };
        e.array(self.receivers.len());
        for (slot, receiver) in &self.receivers {
            e.bytes(&replacements.get(slot).unwrap_or(receiver).to_state());
        }
        e.array(self.delivered.len());
        for (member, generation) in &self.delivered {
            e.array(2).bytes(member).uint(*generation);
        }
        e.array(self.marks.len());
        for (member, (generation, iteration)) in &self.marks {
            e.array(3).bytes(member).uint(*generation).uint(*iteration);
        }
        self.encode_authoring(&mut e);
        Zeroizing::new(e.finish())
    }

    fn encode_authoring(&self, e: &mut Encoder) {
        e.array(usize::from(self.policy.is_some()));
        if let Some(policy) = &self.policy {
            e.array(10)
                .uint(policy.epoch)
                .uint(policy.author_membership)
                .uint(policy.revision)
                .uint(policy.introduced.generation)
                .uint(policy.introduced.iteration)
                .uint(policy.effective.generation)
                .uint(policy.effective.iteration)
                .array(policy.holders.len());
            for (member, grant) in &policy.holders {
                e.array(4)
                    .bytes(member)
                    .uint(grant.membership)
                    .uint(grant.start.generation)
                    .uint(grant.start.iteration);
            }
            e.array(policy.initial.len());
            for (member, membership) in &policy.initial {
                e.array(2).bytes(member).uint(*membership);
            }
            e.array(policy.denials.len());
            for (member, (membership, revision)) in &policy.denials {
                e.array(3).bytes(member).uint(*membership).uint(*revision);
            }
        }
        e.array(self.owed.len());
        for ((member, generation), owed) in &self.owed {
            e.array(8)
                .bytes(member)
                .uint(*generation)
                .uint(owed.intent.revision)
                .uint(owed.intent.grant.membership)
                .uint(owed.intent.grant.start.generation)
                .uint(owed.intent.grant.start.iteration)
                .uint(owed.intent.mark.iteration)
                .uint(u64::from(owed.sealed));
        }
        e.array(self.releases.len());
        for (mark, skdm) in &self.releases {
            e.array(3)
                .uint(mark.generation)
                .uint(mark.iteration)
                .bytes(skdm);
        }
    }

    /// Strict decode of [`Self::to_state`]. The Session rows come from the plaintext cache.
    pub fn from_state(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let fields = d.array()?;
        let version = d.uint()?;
        if !matches!((fields, version), (6, 2) | (9, DRIVE_VERSION)) {
            return Err(Error::MalformedAtRest("drive state version"));
        }
        let chain = match d.bytes()? {
            [] => None,
            state => Some(SenderChain::from_state(state)?),
        };
        let origin = match d.bytes()? {
            [] => None,
            key => Some(ChainKey::from_bytes(
                key.try_into()
                    .map_err(|_| Error::MalformedAtRest("drive origin key"))?,
            )),
        };
        let n = d.array()?;
        if n > MAX_DRIVE_CHAINS {
            return Err(Error::SizeLimitExceeded("room drive keys"));
        }
        let mut receivers = BTreeMap::new();
        for _ in 0..n {
            let r = ReceiverChain::from_state(d.bytes()?)?;
            receivers.insert((r.author_id(), r.chain_id()), r);
        }
        let n = d.array()?;
        let mut delivered = BTreeMap::new();
        for _ in 0..n {
            if d.array()? != 2 {
                return Err(Error::MalformedAtRest("drive ledger row"));
            }
            let m: Digest32 = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedAtRest("drive ledger member"))?;
            delivered.insert(m, d.uint()?);
        }
        let n = d.array()?;
        let mut marks = BTreeMap::new();
        for _ in 0..n {
            if d.array()? != 3 {
                return Err(Error::MalformedAtRest("drive mark row"));
            }
            let m: Digest32 = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedAtRest("drive mark member"))?;
            marks.insert(m, (d.uint()?, d.uint()?));
        }
        let mut policy = None;
        let mut owed = BTreeMap::new();
        let mut releases = BTreeMap::new();
        if version == DRIVE_VERSION {
            let bad = || Error::MalformedAtRest("Drive author policy");
            let member = |d: &mut Decoder<'_>| -> Result<Digest32> {
                d.bytes()?.try_into().map_err(|_| bad())
            };
            match d.array()? {
                0 => {}
                1 => {
                    if d.array()? != 10 {
                        return Err(bad());
                    }
                    let epoch = d.uint()?;
                    let author_membership = d.uint()?;
                    let revision = d.uint()?;
                    let introduced = Position {
                        generation: d.uint()?,
                        iteration: d.uint()?,
                    };
                    let effective = Position {
                        generation: d.uint()?,
                        iteration: d.uint()?,
                    };
                    if revision == 0 || introduced > effective {
                        return Err(bad());
                    }
                    let mut holders = BTreeMap::new();
                    let n = d.array()?;
                    if n == 0 || n > crate::node::channel::AUTHORS_HARD_LIMIT {
                        return Err(bad());
                    }
                    for _ in 0..n {
                        if d.array()? != 4 {
                            return Err(bad());
                        }
                        let peer = member(&mut d)?;
                        let grant = Grant {
                            membership: d.uint()?,
                            start: Position {
                                generation: d.uint()?,
                                iteration: d.uint()?,
                            },
                        };
                        if grant.start > effective || holders.insert(peer, grant).is_some() {
                            return Err(bad());
                        }
                    }
                    let mut initial = BTreeMap::new();
                    let n = d.array()?;
                    if n > crate::node::channel::AUTHORS_HARD_LIMIT {
                        return Err(bad());
                    }
                    for _ in 0..n {
                        if d.array()? != 2 {
                            return Err(bad());
                        }
                        let peer = member(&mut d)?;
                        if holders.contains_key(&peer) || initial.insert(peer, d.uint()?).is_some()
                        {
                            return Err(bad());
                        }
                    }
                    let mut denials = BTreeMap::new();
                    let n = d.array()?;
                    if n > crate::node::channel::AUTHORS_HARD_LIMIT {
                        return Err(bad());
                    }
                    for _ in 0..n {
                        if d.array()? != 3 {
                            return Err(bad());
                        }
                        let peer = member(&mut d)?;
                        let denial = (d.uint()?, d.uint()?);
                        if holders.contains_key(&peer)
                            || denial.1 == 0
                            || denial.1 > revision
                            || denials.insert(peer, denial).is_some()
                        {
                            return Err(bad());
                        }
                    }
                    policy = Some(AuthorPolicy {
                        epoch,
                        author_membership,
                        revision,
                        introduced,
                        effective,
                        holders,
                        initial,
                        denials,
                    });
                }
                _ => return Err(bad()),
            }
            let n = d.array()?;
            if n > MAX_DRIVE_DELIVERY_INTENTS {
                return Err(Error::SizeLimitExceeded("Drive delivery intents"));
            }
            for _ in 0..n {
                if d.array()? != 8 {
                    return Err(bad());
                }
                let peer = member(&mut d)?;
                let generation = d.uint()?;
                let intent = DeliveryIntent {
                    revision: d.uint()?,
                    grant: Grant {
                        membership: d.uint()?,
                        start: Position {
                            generation: d.uint()?,
                            iteration: d.uint()?,
                        },
                    },
                    mark: Position {
                        generation,
                        iteration: d.uint()?,
                    },
                };
                let sealed = match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                if policy.as_ref().is_none_or(|policy| {
                    intent.revision == 0
                        || intent.revision > policy.revision
                        || policy.holders.get(&peer) != Some(&intent.grant)
                        || intent.mark < intent.grant.start
                        || intent.mark.generation > policy.effective.generation
                }) || owed
                    .insert((peer, generation), OwedDelivery { intent, sealed })
                    .is_some()
                {
                    return Err(bad());
                }
            }
            if owed.values().filter(|owed| owed.sealed).count() > MAX_SEALED_DRIVE_DELIVERIES {
                return Err(Error::SizeLimitExceeded("sealed Drive deliveries"));
            }
            let n = d.array()?;
            if n > MAX_DRIVE_CHAINS {
                return Err(Error::SizeLimitExceeded("Drive native releases"));
            }
            for _ in 0..n {
                if d.array()? != 3 {
                    return Err(bad());
                }
                let mark = Position {
                    generation: d.uint()?,
                    iteration: d.uint()?,
                };
                let skdm = d.bytes()?;
                if skdm.len() > 32 * 1024
                    || releases
                        .insert(mark, Zeroizing::new(skdm.to_vec()))
                        .is_some()
                {
                    return Err(bad());
                }
            }
            let live = chain.as_ref().map(|chain| chain.chain_id());
            if releases.keys().any(|mark| match chain.as_ref() {
                Some(chain) if mark.generation == chain.chain_id() => {
                    mark.iteration > chain.next_iteration()
                }
                Some(chain) if mark.generation < chain.chain_id() => !owed
                    .values()
                    .any(|owed| !owed.sealed && owed.intent.mark == *mark),
                _ => true,
            }) || owed.iter().any(|((_, generation), owed)| {
                (!owed.sealed || Some(*generation) == live)
                    && !releases.contains_key(&owed.intent.mark)
            }) {
                return Err(bad());
            }
        }
        d.finish()?;
        Ok(Self {
            chain,
            origin,
            marks,
            receivers,
            delivered,
            policy,
            owed,
            releases,
            pending: Vec::new(),
            news: Vec::new(),
            change_unsaid: None,
            told_unheld: std::collections::HashSet::new(),
        })
    }
}
