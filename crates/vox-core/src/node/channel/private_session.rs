//! Session payloads live outside the public room log. New sealed rows retain the
//! wire once and its one-record opener; old rendered-body rows remain readable.

use super::session_projection::{floor_index, private_index};
use super::*;

pub(crate) mod pending_control;
pub(crate) mod pending_upgrade;

/// Activity for a Session this node has not opened yet: it waits, queued, for the opening.
pub(crate) const SESSION_NOT_OPEN: &str = "the Session is not open yet; its activity waits for it";
use crate::node::sessionstream::{Cursor, Locator, Record, MAX_RECORD};

const SUPPORT: &str = "vox/private-session-stream/v1";
pub(super) const CONTROL_REFRESHING: &str = "Session control facts are refreshing";
const SEG_LEGACY_DRIVE_GENERATIONS: u64 = 19;
const SEG_PRIVATE_PULLS: u64 = 23;
const WORK_ROWS: usize = 32;
const WORK_BYTES: usize = 1024 * 1024;
const TRUST_CHANGED: &str = "private trust incarnation changed";
pub(super) const PULL_MARKS_PER_DONOR: usize = 32;
const PULL_CHECKPOINT_BYTES: usize = AUTHORS_HARD_LIMIT * (2048 + PULL_MARKS_PER_DONOR * 256) + 256;

type TrustNonce = Option<[u8; crate::atrest::sek::NONCE_LEN]>;

/// This node's private Session tip, `(donor incarnation, newest arrival)`: told to nobody. It
/// wakes the connections' tellers, whose bounded discovery walk decides with the serve's own
/// per-record rule what each peer may be told (`history_stream::private::Telling`). Changed
/// only by the native installs that move it.
pub(super) struct PrivateTip(tokio::sync::watch::Sender<Cursor>);
impl Default for PrivateTip {
    fn default() -> Self {
        Self(tokio::sync::watch::Sender::new(Cursor::default()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PullEvidence {
    floor_revision: u64,
    authority_generation: u64,
    membership: u64,
    release: Digest32,
    trust: TrustNonce,
}

#[derive(Clone)]
struct PullMark {
    author: Digest32,
    chain: u64,
    evidence: PullEvidence,
    projection_wait: Option<Digest32>,
}

/// One independent, constant-size overflow obligation. It never widens the main
/// floor/evidence range, and a completed interval stays dormant on unchanged openings.
#[derive(Clone)]
struct PullProjection {
    basis: Digest32,
    active_basis: Option<Digest32>,
}

/// Disposable native search priority. All positions remain owed by the ordinary range.
#[derive(Clone, Default)]
struct PullRecent {
    range: Option<(u64, u64)>,
    wait: Option<Digest32>,
    // The old alternation bit while the shared pending page belongs to recent inventory.
    saved_projection: Option<bool>,
}

impl PullRecent {
    fn validate(&self, pending: &[Locator], pending_projection: bool) -> Result<()> {
        if self.range.is_some_and(|(lo, hi)| lo == 0 || lo > hi)
            || (self.wait.is_some() && self.range.is_none())
            || (self.saved_projection.is_some() && (pending.is_empty() || pending_projection))
        {
            return Err(Error::MalformedAtRest("private recent demand"));
        }
        Ok(())
    }
}

/// Runtime dependencies only. The original legacy checkpoint remains sealed and unchanged;
/// decoding validates its retired cursor/continuation fields without recreating that runtime.
#[derive(Clone)]
struct PullDemand {
    marks: BTreeMap<Digest32, PullMark>,
    range: Option<(u64, u64)>,
    completed_stamp: Option<Digest32>,
    active_stamp: Option<Digest32>,
    unidentified: bool,
    rediscover: bool,
    projection: Option<PullProjection>,
}

fn decode_pull_demands(d: &mut Decoder<'_>) -> Result<BTreeMap<Digest32, PullDemand>> {
    fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedAtRest("private pull demand digest"))
    }
    fn stamp(d: &mut Decoder<'_>) -> Result<Option<Digest32>> {
        match d.bytes()? {
            [] => Ok(None),
            bytes => {
                Ok(Some(bytes.try_into().map_err(|_| {
                    Error::MalformedAtRest("private pull demand stamp")
                })?))
            }
        }
    }
    let count = d.array()?;
    if count > AUTHORS_HARD_LIMIT {
        return Err(Error::MalformedAtRest("private pull demand peer bound"));
    }
    let mut demands = BTreeMap::new();
    for _ in 0..count {
        let fields = d.array()?;
        if !matches!(fields, 12 | 14 | 15) {
            return Err(Error::MalformedAtRest("private pull demand row"));
        }
        let peer = digest(d)?;
        let _incarnation = digest(d)?;
        let count = d.array()?;
        if count > PULL_MARKS_PER_DONOR {
            return Err(Error::MalformedAtRest("private pull demand mark bound"));
        }
        let mut marks = BTreeMap::new();
        for _ in 0..count {
            if d.array()? != 11 {
                return Err(Error::MalformedAtRest("private pull demand mark"));
            }
            let hash = digest(d)?;
            let _source = digest(d)?;
            let position = d.uint()?;
            let author = digest(d)?;
            let chain = d.uint()?;
            let floor_revision = d.uint()?;
            let authority_generation = d.uint()?;
            let membership = d.uint()?;
            let release = digest(d)?;
            let trust = match d.bytes()? {
                [] => None,
                bytes => Some(
                    bytes
                        .try_into()
                        .map_err(|_| Error::MalformedAtRest("private pull trust nonce"))?,
                ),
            };
            let projection_wait = stamp(d)?;
            let mark = PullMark {
                author,
                chain,
                evidence: PullEvidence {
                    floor_revision,
                    authority_generation,
                    membership,
                    release,
                    trust,
                },
                projection_wait,
            };
            if position == 0 || marks.insert(hash, mark).is_some() {
                return Err(Error::MalformedAtRest("duplicate private pull demand"));
            }
        }
        let range = match d.array()? {
            0 => None,
            2 => {
                let lo = d.uint()?;
                let hi = d.uint()?;
                if lo == 0 || lo > hi {
                    return Err(Error::MalformedAtRest("private pull demand range"));
                }
                Some((lo, hi))
            }
            _ => return Err(Error::MalformedAtRest("private pull demand range")),
        };
        let _scan_after = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(Error::MalformedAtRest("private pull demand scan")),
        };
        let _scan_through = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(Error::MalformedAtRest("private pull demand frontier")),
        };
        let pending_count = d.array()?;
        if pending_count > WORK_ROWS {
            return Err(Error::MalformedAtRest("private pull pending bound"));
        }
        let mut pending = Vec::with_capacity(pending_count);
        for _ in 0..pending_count {
            if d.array()? != 2 {
                return Err(Error::MalformedAtRest("private pull pending row"));
            }
            let id = d.uint()?;
            let hash = digest(d)?;
            if id == 0
                || pending
                    .last()
                    .is_some_and(|previous: &Locator| previous.id >= id)
            {
                return Err(Error::MalformedAtRest("private pull pending order"));
            }
            pending.push(Locator { id, hash });
        }
        let completed_stamp = stamp(d)?;
        let active_stamp = stamp(d)?;
        let _successor_stamp = stamp(d)?;
        let unidentified = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(Error::MalformedAtRest("private pull unidentified flag")),
        };
        let rediscover = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(Error::MalformedAtRest("private pull rediscovery flag")),
        };
        let projection = if fields >= 14 {
            match d.array()? {
                0 => None,
                7 => {
                    let lo = d.uint()?;
                    let hi = d.uint()?;
                    if lo == 0 || lo > hi {
                        return Err(Error::MalformedAtRest("private projection demand range"));
                    }
                    let basis = digest(d)?;
                    let active_basis = stamp(d)?;
                    let _successor_basis = stamp(d)?;
                    let mut cursor = || match d.array()? {
                        0 => Ok(None),
                        1 => Ok(Some(d.uint()?)),
                        _ => Err(Error::MalformedAtRest("private projection demand cursor")),
                    };
                    let _scan_after = cursor()?;
                    let _scan_through = cursor()?;
                    Some(PullProjection {
                        basis,
                        active_basis,
                    })
                }
                _ => return Err(Error::MalformedAtRest("private projection demand row")),
            }
        } else {
            None
        };
        let pending_projection = fields >= 14
            && match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(Error::MalformedAtRest("private projection pending flag")),
            };
        if pending_projection && !pending.is_empty() && projection.is_none() {
            return Err(Error::MalformedAtRest(
                "private projection pending without range",
            ));
        }
        let _recent = if fields == 15 {
            match d.array()? {
                0 => None,
                3 => {
                    let range = match d.array()? {
                        0 => None,
                        2 => Some((d.uint()?, d.uint()?)),
                        _ => return Err(Error::MalformedAtRest("private recent range")),
                    };
                    let wait = stamp(d)?;
                    let saved_projection = match d.array()? {
                        0 => None,
                        1 => Some(match d.uint()? {
                            0 => false,
                            1 => true,
                            _ => return Err(Error::MalformedAtRest("private recent pending flag")),
                        }),
                        _ => return Err(Error::MalformedAtRest("private recent pending")),
                    };
                    let recent = PullRecent {
                        range,
                        wait,
                        saved_projection,
                    };
                    recent.validate(&pending, pending_projection)?;
                    Some(recent)
                }
                _ => return Err(Error::MalformedAtRest("private recent demand row")),
            }
        } else {
            None
        };
        let demand = PullDemand {
            marks,
            range,
            completed_stamp,
            active_stamp,
            unidentified,
            rediscover,
            projection,
        };
        if demands.insert(peer, demand).is_some() {
            return Err(Error::MalformedAtRest("duplicate private pull demand peer"));
        }
    }
    Ok(demands)
}

/// Whether a private Session record (message lifetime) or step (step lifetime) has expired here
/// by `now`, including what a lengthening keeps expired (`retention::Fence`).
pub(super) fn expired(
    saved: &Stored,
    now: u64,
    expiry: Expiry,
    read: &impl crate::node::retention::FenceRead,
) -> Result<bool> {
    let (kind, base) = aged(saved);
    expiry.expired(kind, base, saved.first_seen, saved.arrival, now, read)
}

/// The instant a record or step reaches its lifetime in `expiry`, as [`expired`] ages it: what
/// a page carrying it may not be written at or after (ADR-056 D-5). `None`: kept forever.
pub(super) fn deadline(saved: &Stored, expiry: Expiry) -> Option<u64> {
    let (kind, base) = aged(saved);
    let ttl = expiry.ttl[kind];
    (ttl != 0).then(|| base.saturating_add(ttl.saturating_mul(1_000)))
}

/// Which lifetime a saved item lives by (0 messages and Session records, 1 Session steps), and
/// the instant its age runs from: the claim, never later than first sight.
pub(super) fn aged(saved: &Stored) -> (usize, u64) {
    let kind = if saved
        .row
        .as_ref()
        .is_some_and(|row| crate::node::sessions::is_record(&row.body))
    {
        0
    } else {
        1
    };
    let claimed = saved
        .row
        .as_ref()
        .map(|row| row.created_millis)
        .or_else(|| saved.record.legacy_claimed_ms())
        .unwrap_or(saved.first_seen);
    (kind, saved.first_seen.min(claimed))
}

/// Callers only signal that committed public steps need inspection. The actual work is a
/// disk cursor, not one resident hash for every historical step.
#[derive(Default)]
pub(super) struct LegacyPending(bool);
/// What one bounded turn of a Session-record refresh did (ADR-038 FX-24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionRefresh {
    /// The records are current.
    Complete,
    /// Bounded work was done and more remains: the next turn comes at once.
    Progressed,
    /// Nothing could be done yet; what it waits for, in the words a person reads.
    Waiting(&'static str),
}

/// `VOX_TEST_PRIVATE_POLICY_HOLD_FILE`: while the named file exists, no room's private-Session
/// policy is ready, as while its Session-floor index refreshes. Read only by a `test-knobs`
/// build; a release `vox` holds nothing (#300).
#[cfg(feature = "test-knobs")]
pub const TEST_PRIVATE_POLICY_HOLD_ENV: &str = "VOX_TEST_PRIVATE_POLICY_HOLD_FILE";
#[cfg(feature = "test-knobs")]
fn private_policy_held() -> bool {
    std::env::var_os(TEST_PRIVATE_POLICY_HOLD_ENV)
        .filter(|path| !path.is_empty())
        .is_some_and(|path| std::path::Path::new(&path).exists())
}

/// What one bounded step of a room's private-Session work was; see
/// `ChannelState::prepare_pending_private_upgrade`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionAdvance {
    /// Work this turn did; more may remain.
    Advanced,
    /// Nothing could be done yet: the policy, the floor index or a peer's control receipt.
    Waiting,
    /// Nothing is left.
    Complete,
}

impl LegacyPending {
    pub(super) fn insert(&mut self, _hash: Digest32) {
        self.0 = true;
    }
    pub(super) fn is_empty(&self) -> bool {
        !self.0
    }
}

struct LegacyWork {
    through: u64,
    after: Option<u64>,
    migrating: bool,
}

struct RefreshWork {
    grant: Digest32,
    public: u64,
    through: u64,
    public_after: Option<(u64, u64, Digest32)>,
    private_after: Option<[u8; 64]>,
    stage: u8,
}

pub(super) fn support_body(room: &Digest32, author: &Digest32) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(3).text(SUPPORT).bytes(room).bytes(author);
    let mut body = GROUP_MSG_SIGN_DOMAIN.as_bytes().to_vec();
    body.extend(e.finish());
    body
}

pub(super) fn is_support(body: &[u8]) -> bool {
    let Some(bytes) = body.strip_prefix(GROUP_MSG_SIGN_DOMAIN.as_bytes()) else {
        return false;
    };
    let mut d = Decoder::new(bytes);
    d.array().ok() == Some(3)
        && d.text().ok() == Some(SUPPORT)
        && d.bytes().is_ok_and(|b| b.len() == 32)
        && d.bytes().is_ok_and(|b| b.len() == 32)
        && d.finish().is_ok()
}

#[derive(Clone, Copy)]
pub(super) struct AttentionOpening {
    pub(super) after: crate::node::api::HistoryCursor,
    pub(super) identity: Digest32,
}

pub(super) struct Stored {
    pub(super) record: Record,
    // An authorized legacy body can arrive before its drive key package is installed.
    pub(super) row: Option<SessionRow>,
    // HMAC(CK_i, 0x01), the AEAD key for precisely this ciphertext, never CK_i.
    // Sealed with the row under its room SEK and (PrivateSession, id) associated
    // data. It leaves/erases with that row and never enters Record::wire.
    opener: Option<crate::group::senderkey::MessageKey>,
    pub(super) first_seen: u64,
    pub(super) arrival: u64,
    // Own lifecycle records retain the public arrival boundary of their publication.
    // This stays local, is copied on grant refresh, and is never transmitted to peers.
    attention_after: Option<AttentionOpening>,
}

pub(super) type FloorSweep = (u64, u64, Vec<(Digest32, u64)>);

#[derive(Default)]
pub(super) struct PrivateSessions {
    pub(super) legacy_pending: LegacyPending,
    legacy_work: Option<LegacyWork>,
    // Preparation found the legacy migration waiting on a member's records (a row whose
    // causal past has not arrived). It resumes once the room is published (#1203).
    legacy_deferred: bool,
    restoring: bool,
    floor_replay_done: bool,
    // The basis of the last complete correction sweep of this node's retained Session floors:
    // its floor revision, the removal generation and each swept recipient's membership start.
    floor_sweep: Option<FloorSweep>,
    restore_after: Option<u64>,
    pending_active: bool,
    pending_after: Option<u64>,
    pending_through: u64,
    refresh: Option<RefreshWork>,
    invalid_noted: bool,
    pub(super) upgrading: bool,
    controls_import: bool,
    controls_import_after: Option<(usize, u64, Digest32)>,
    controls_after: Option<Digest32>,
    next: u64,
    incarnation: Option<Digest32>,
    cursors: BTreeMap<Digest32, Cursor>,
    demands: BTreeMap<Digest32, PullDemand>,
    observed_tips: BTreeMap<Digest32, Cursor>,
    tip: PrivateTip,
    revision: u64,
    // Admission and open retain a capability recheck. Sparse controls deliver the existing
    // authenticated statement to later members; this obligation cannot force a duplicate.
    // Non-sparse rooms retain their existing live reannouncement behavior.
    support_owed: bool,
    // A missing first announcement must not append from a restored older own head.
    // Only automatic capability publication waits for a current recipient's authenticated
    // own-head discovery; ordinary offline user actions do not.
    support_rediscovery: bool,
}

impl Stored {
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::for_secrets();
        e.array(if self.opener.is_some() { 9 } else { 8 })
            .uint(if self.opener.is_some() { 5 } else { 4 })
            .bytes(&self.record.wire());
        if self.opener.is_some() {
            let mut metadata = Encoder::new();
            if let Some(row) = &self.row {
                metadata
                    .array(7)
                    .uint(CACHE_VERSION)
                    .bytes(&row.entry_hash)
                    .bytes(&row.author)
                    .uint(row.created_millis)
                    .uint(crate::node::content::KIND_SESSION)
                    .text(&row.session_id)
                    .text("");
            }
            e.bytes(&metadata.finish());
        } else {
            e.bytes(&self.row.as_ref().map_or_else(Vec::new, session_cache_bytes));
        }
        e.uint(self.first_seen);
        e.uint(self.arrival);
        if let Some(after) = self.attention_after {
            e.bytes(&after.after.instance)
                .uint(after.after.arrival)
                .bytes(&after.identity);
        } else {
            e.bytes(&[]).uint(0).bytes(&[]);
        }
        if let Some(key) = &self.opener {
            e.bytes(key.bytes());
        }
        Zeroizing::new(e.finish())
    }

    pub(super) fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let fields = d.array()?;
        let version = d.uint()?;
        if !matches!(
            (fields, version),
            (4, 1) | (7, 2) | (8, 3) | (8, 4) | (9, 5)
        ) {
            return Err(Error::MalformedAtRest("private Session state version"));
        }
        let record = Record::read(d.bytes()?)?;
        let mut row = match d.bytes()? {
            [] => None,
            bytes => {
                let CacheRow::Session(row) = parse_cache(bytes)? else {
                    return Err(Error::MalformedAtRest("private Session cache kind"));
                };
                Some(row)
            }
        };
        let first_seen = d.uint()?;
        let arrival = if version >= 4 { d.uint()? } else { 0 };
        let attention_after = if version >= 2 {
            let instance = d.bytes()?;
            let arrival = d.uint()?;
            let identity = d.bytes()?;
            match (instance, identity) {
                ([], []) if arrival == 0 => None,
                (bytes, identity) => Some(AttentionOpening {
                    after: crate::node::api::HistoryCursor {
                        instance: bytes.try_into().map_err(|_| {
                            Error::MalformedAtRest("private Session attention instance")
                        })?,
                        arrival,
                    },
                    identity: identity.try_into().map_err(|_| {
                        Error::MalformedAtRest("private Session attention identity")
                    })?,
                }),
            }
        } else {
            None
        };
        let opener = if version == 3 || version == 5 {
            let key = crate::group::senderkey::MessageKey::from_bytes(
                d.bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("private Session opener length"))?,
            );
            let metadata = row
                .as_mut()
                .ok_or(Error::MalformedAtRest("private Session metadata missing"))?;
            if !metadata.body.is_empty() {
                return Err(Error::MalformedAtRest(
                    "private Session metadata contains body",
                ));
            }
            let content = reopen(&record, &key)
                .map_err(|_| Error::MalformedAtRest("private Session opener"))?;
            if metadata.created_millis != content.created_millis
                || metadata.session_id != content.session_id
            {
                return Err(Error::MalformedAtRest("private Session metadata binding"));
            }
            metadata.body = content.body;
            Some(key)
        } else {
            None
        };
        d.finish()?;
        if row.as_ref().is_some_and(|row| {
            row.entry_hash != record.hash() || row.author != record.message.header.author_id
        }) {
            return Err(Error::MalformedAtRest("private Session cache binding"));
        }
        Ok(Self {
            record,
            row,
            opener,
            first_seen,
            arrival,
            attention_after,
        })
    }
}

fn reopen(
    record: &Record,
    key: &crate::group::senderkey::MessageKey,
) -> Result<crate::node::content::SessionEntry> {
    let plaintext = Zeroizing::new(record.message.reopen_private(key)?);
    let Decoded::Session(content) = crate::node::content::decode(&plaintext)? else {
        return Err(Error::MalformedAtRest("private Session content kind"));
    };
    Ok(content)
}

impl ChannelState {
    pub(super) fn private_id(&self, store: &Store, hash: &Digest32) -> Result<Option<u64>> {
        let snapshot = store.snapshot()?;
        private_index::find(&snapshot, &self.sek, &self.channel_id, hash)
    }

    pub(super) fn private_attention_after(
        &self,
        store: &Store,
        opening: &Digest32,
    ) -> Result<Option<AttentionOpening>> {
        self.private_attention_after_in(&store.snapshot()?, opening)
    }

    pub(super) fn private_attention_after_in(
        &self,
        snapshot: &crate::node::store::Snapshot,
        opening: &Digest32,
    ) -> Result<Option<AttentionOpening>> {
        let Some(id) = private_index::find(snapshot, &self.sek, &self.channel_id, opening)? else {
            return Ok(None);
        };
        let saved = self
            .private_at_in(snapshot, id)?
            .ok_or(Error::MalformedAtRest(
                "Session attention opening source missing",
            ))?;
        if saved.record.hash() != *opening || saved.record.message.header.author_id != self.me() {
            return Err(Error::MalformedAtRest("Session attention opening binding"));
        }
        Ok(saved.attention_after)
    }

    pub(super) fn private_at_in(
        &self,
        snapshot: &crate::node::store::Snapshot,
        id: u64,
    ) -> Result<Option<Stored>> {
        snapshot
            .get_segment_bounded(
                &self.channel_id,
                SegmentKind::PrivateSession,
                id,
                2 * MAX_RECORD,
            )?
            .map(|segment| self.read_private(id, &segment))
            .transpose()
    }

    pub(super) fn read_private(
        &self,
        id: u64,
        segment: &crate::atrest::store::SealedSegment,
    ) -> Result<Stored> {
        if segment.ciphertext.len()
            > 2 * crate::node::sessionstream::MAX_RECORD + crate::atrest::sek::TAG_LEN
        {
            return Err(Error::MalformedAtRest(
                "private Session stored row exceeds format",
            ));
        }
        Stored::read(&open_segment(
            &self.sek,
            SegmentKind::PrivateSession,
            id,
            segment,
        )?)
    }

    /// A ready sealed observation is a denial boundary, never a grant. Missing evidence is
    /// meaningful only after the published feed has been inspected through its current head.
    pub(super) fn legacy_drive_generation(
        &self,
        store: &Store,
        author: &Digest32,
    ) -> Result<Option<u64>> {
        self.legacy_drive_generation_in(&store.snapshot()?, author)
    }

    pub(super) fn legacy_drive_generation_in(
        &self,
        snapshot: &crate::node::store::Snapshot,
        author: &Digest32,
    ) -> Result<Option<u64>> {
        let fact = private_index::control(snapshot, &self.sek, &self.channel_id, author)?;
        if self.private_sessions.controls_import
            || self.private_sessions.restoring
            || fact.through < self.dag.verified_head(author)
        {
            return Err(Error::StreamRefused("Session control facts are refreshing"));
        }
        Ok(fact.generation)
    }

    /// Whether the legacy indexes have scanned every public position. Encrypted legacy drive
    /// generations can live in ordinary Content, so missing bodies leave this predicate pending.
    fn legacy_private_controls_ready(&self, store: &Store) -> Result<bool> {
        if self.private_sessions.controls_import || self.private_sessions.restoring {
            return Ok(false);
        }
        let snapshot = store.snapshot()?;
        for author in self.authors.keys() {
            if private_index::control(&snapshot, &self.sek, &self.channel_id, author)?.through
                < self.dag.verified_head(author)
                || self
                    .floor_author(Transaction::Snapshot(&snapshot), author)?
                    .through
                    < self.dag.verified_head(author)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the current Session control effects are complete at one author's exact head.
    /// Sparse control proofs deliberately omit ordinary/archive bodies, so their durable receipt
    /// replaces sequence contiguity only for signed Session floors and support declarations.
    pub(crate) fn current_session_control_ready(
        &self,
        store: &Store,
        author: &Digest32,
    ) -> Result<bool> {
        if self.private_sessions.controls_import || self.private_sessions.restoring {
            return Ok(false);
        }
        if super::session_projection::private_controls::read(
            &store.snapshot()?,
            &self.sek,
            &self.channel_id,
            super::session_projection::private_controls::Slot::Current {
                author: *author,
                recipient: self.me(),
            },
        )?
        .is_some()
        {
            return Ok(true);
        }
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        self.current_session_control_ready_in(&read, author)
    }
    pub(crate) fn private_control_entry_ready(
        &self,
        store: &Store,
        author: &Digest32,
        seq: u64,
    ) -> Result<bool> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(entry) = read.get(author, seq)? else {
            return Ok(false);
        };
        Ok(read.log_id(&entry.entry_hash())?.is_some())
    }
    pub(crate) fn private_control_frontier_ready(
        &self,
        store: &Store,
        author: &Digest32,
        through: u64,
    ) -> Result<bool> {
        Ok(self.dag.verified_head(author) >= through
            && self.current_session_control_ready(store, author)?)
    }

    pub(super) fn ordinary_session_control_ready_in(
        &self,
        read: &entry_store::Read<'_>,
        author: &Digest32,
    ) -> Result<bool> {
        pending_upgrade::control_ready(
            read,
            &self.sek,
            &self.channel_id,
            author,
            self.dag.verified_head(author),
            self.private_sessions.controls_import || self.private_sessions.restoring,
        )
    }

    pub(super) fn current_session_control_ready_in(
        &self,
        read: &entry_store::Read<'_>,
        author: &Digest32,
    ) -> Result<bool> {
        #[cfg(feature = "authority-candidate")]
        let pending = self.private_sessions.controls_import || self.private_sessions.restoring;
        if self.ordinary_session_control_ready_in(read, author)? {
            return Ok(true);
        }
        // Readiness for this reader's current generation is not a complete
        // historical control prefix. Every actual record still checks its
        // original floor, generation, recipient membership and retained key.
        #[cfg(feature = "authority-candidate")]
        if !pending {
            return read.current_session_evidence(author, &self.me(), super::current::wall());
        }
        Ok(false)
    }

    pub(super) fn current_session_controls_ready(&self, store: &Store) -> Result<bool> {
        for author in self.authors.keys() {
            if !self.current_session_control_ready(store, author)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether some author's Session control frontier is behind its verified head here, so
    /// the bounded catch-up has work (#1206). A frontier falls behind whenever an author's
    /// rows are accepted out of sequence — a page of bounded sync, a row held and released
    /// later — because the receive path advances it only through a contiguous row; nothing
    /// but the catch-up closes the gap, and until it does every answer about that author is
    /// "Session control facts are refreshing".
    pub(crate) fn session_controls_lagging(&self, store: &Store) -> Result<bool> {
        if self.poisoned.get() || self.has_left(&self.me()) {
            return Ok(false);
        }
        self.current_session_controls_ready(store)
            .map(|ready| !ready)
    }

    pub(crate) fn needs_session_upgrade(&self) -> bool {
        self.private_sessions.upgrading
            || self.private_sessions.restoring
            || !self.private_sessions.floor_replay_done
            || self.private_sessions.controls_import
            || !self.private_sessions.legacy_pending.is_empty()
            || self.private_sessions.legacy_work.is_some()
            || self.private_sessions.pending_active
    }

    /// Session upgrade work this node finishes alone: restoring its index, importing its legacy
    /// controls, migrating legacy steps. What can remain after it (an author's control receipt,
    /// a pending private pull) needs a peer, and a peer is reached only once the room is
    /// published (ADR-037 R1): a room's preparation must not wait on it. Measured on the shipped
    /// candidate: a reopened sparse room waited here for a receipt no sync could bring it, and
    /// stayed "preparing history" for as long as the daemon ran.
    pub(crate) fn session_upgrade_local_work(&self) -> bool {
        self.private_sessions.upgrading
            || self.private_sessions.restoring
            || !self.private_sessions.floor_replay_done
            || self.private_sessions.controls_import
            || (!self.private_sessions.legacy_deferred && self.legacy_upgrade_pending())
    }

    pub(crate) fn legacy_upgrade_pending(&self) -> bool {
        !self.private_sessions.legacy_pending.is_empty()
            || self.private_sessions.legacy_work.is_some()
    }

    /// Leave a legacy migration that waits on a member's records to the published room: a
    /// member is reached only once the room is published (ADR-037 R1). False when there is
    /// no such migration to leave, or it was already left.
    pub(crate) fn defer_legacy_upgrade(&mut self) -> bool {
        if self.private_sessions.legacy_deferred || !self.legacy_upgrade_pending() {
            return false;
        }
        self.private_sessions.legacy_deferred = true;
        true
    }

    pub(crate) fn resume_deferred_legacy_upgrade(&mut self) {
        self.private_sessions.legacy_deferred = false;
    }

    pub(crate) fn legacy_upgrade_deferred(&self) -> bool {
        self.private_sessions.legacy_deferred
    }

    // An incomplete governance projection must neither expire saved Session bodies nor
    // release them using a policy sampled before the current canonical room history.
    pub(crate) fn private_policy_ready(&self, store: &Store, now: u64) -> Result<bool> {
        #[cfg(feature = "test-knobs")]
        if private_policy_held() {
            // A proof holds the room here, as a Session-floor index behind its authors' heads
            // does at a restart, to stage a peer's key that arrives while the policy is not
            // ready: its pass is saved as pending and not run (ADR-038 FX-26).
            return Ok(false);
        }
        match self.require_governance_ready(store, crate::time::Ms(now)) {
            Ok(_) => Ok(true),
            Err(error)
                if super::governance::refreshing(&error) || floor_index::refreshing(&error) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn supports_private(&mut self, store: &Store, peer: &Digest32) -> Result<bool> {
        if !self.current_session_control_ready(store, peer)? {
            #[cfg(feature = "authority-candidate")]
            let current =
                if self.private_sessions.controls_import || self.private_sessions.restoring {
                    false
                } else {
                    let read = self.entries.read(store, &self.sek, &self.channel_id)?;
                    floor_index::source_replay(read.transaction(), &self.sek, &self.channel_id)?.1
                        && read.current_session_evidence(
                            peer,
                            &self.me(),
                            crate::time::Ms(self.now_hint),
                        )?
                };
            #[cfg(not(feature = "authority-candidate"))]
            let current = false;
            if !current {
                return Err(Error::StreamRefused(CONTROL_REFRESHING));
            }
        }
        Ok(
            private_index::control(&store.snapshot()?, &self.sek, &self.channel_id, peer)?
                .support
                .is_some(),
        )
    }

    pub(super) fn restore_private_sessions(&mut self, store: &Store) -> Result<()> {
        let snapshot = store.snapshot()?;
        let state = private_index::restart(&snapshot, &self.sek, &self.channel_id)?;
        self.private_sessions.controls_import = snapshot
            .get_segment(
                &self.channel_id,
                SegmentKind::KeyMaterial,
                SEG_LEGACY_DRIVE_GENERATIONS,
            )?
            .is_some();
        self.private_sessions.controls_import_after = None;
        self.private_sessions.controls_after = None;
        self.private_sessions.restoring = !state.complete;
        self.private_sessions.restore_after = state.after;
        self.private_sessions.next = state.next;
        self.publish_private_tip();
        self.private_sessions.pending_active = state.pending;
        self.private_sessions.pending_after = state.pending_after;
        self.private_sessions.pending_through = state.pending_through;
        // A restart may follow admission but precede the first capability announcement.
        // Retain its recheck; sparse history consults durable support before appending.
        self.private_sessions.support_owed = true;
        self.private_sessions.support_rediscovery = self.uses_sparse_history(store)?;
        self.restore_private_pulls(store)?;
        Ok(())
    }

    pub(crate) fn private_support_discovery_pending(&self) -> bool {
        self.private_sessions.support_rediscovery
    }
    /// Caller carries an actual useful Head response on the exact current recipient port,
    /// after refreshing the higher-head write fence. This is not a universal rollback verdict.
    pub(crate) fn private_support_discovery_reply_valid(
        &self,
        store: &Store,
        hint: crate::node::history_stream::HeadHint,
    ) -> Result<bool> {
        if !self.private_sessions.support_rediscovery || hint.author != self.me() {
            return Ok(false);
        }
        let read = self.history_read(store)?;
        let Some(head) = read.history_head(&hint.head)? else {
            return Ok(false);
        };
        if head.binding.room != self.channel_id
            || head.binding.author != self.me()
            || head.root.leaves != hint.size
            || !read.history_head_accepted(&hint.head, head.binding)?
        {
            return Ok(false);
        }
        Ok(true)
    }

    pub(crate) fn owe_private_support(&mut self) {
        self.private_sessions.support_owed = true;
    }

    // Cursor scope follows held grant generations, not ratchet iterations. A grant saved
    // immediately before a crash invalidates the old cursor even if its reset was not saved.
    fn private_pull_binding(&self) -> Digest32 {
        let mut e = Encoder::new();
        e.array(3)
            .bytes(&self.channel_id)
            .uint(self.epoch)
            .array(self.drive.receivers.len());
        for (author, generation) in self.drive.receivers.keys() {
            e.array(2).bytes(author).uint(*generation);
        }
        crate::hash::sha256(&e.finish())
    }

    fn private_refetch_stamp(&self, store: &Store, demand: &PullDemand) -> Result<Digest32> {
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(
            &snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?;
        let trust = snapshot.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )?;
        let mut authors: BTreeSet<Digest32> =
            demand.marks.values().map(|mark| mark.author).collect();
        if demand.range.is_some() || demand.unidentified || demand.rediscover {
            authors.extend(self.authors.keys().copied());
        }
        let mut e = Encoder::new();
        e.array(7)
            .uint(self.epoch)
            .uint(view.authority_generation())
            .uint(self.admission(&self.me()).0)
            .bytes(trust.as_ref().map_or(&[][..], |nonce| &nonce[..]))
            .array(authors.len());
        for author in &authors {
            let revision = floor_index::author(
                entry_store::Transaction::Snapshot(&snapshot),
                &self.sek,
                &self.channel_id,
                author,
            )?
            .revision;
            e.array(2).bytes(author).uint(revision);
        }
        let relevant = self
            .drive
            .receivers
            .iter()
            .filter(|((author, _), _)| authors.contains(author));
        e.array(relevant.clone().count());
        for ((author, chain), receiver) in relevant {
            e.array(3)
                .bytes(author)
                .uint(*chain)
                .bytes(&receiver.history_release_binding().1);
        }
        let count = if demand.rediscover {
            self.private_sessions
                .demands
                .values()
                .map(|held| held.marks.len())
                .sum()
        } else {
            0
        };
        e.array(count);
        if demand.rediscover {
            for (peer, held) in &self.private_sessions.demands {
                for hash in held.marks.keys() {
                    e.array(2).bytes(peer).bytes(hash);
                }
            }
        }
        Ok(crate::hash::sha256(&e.finish()))
    }

    pub(super) fn session_gap_grant_in(
        &self,
        view: &entry_store::RenderView<'_>,
    ) -> Result<Digest32> {
        let authority = governance::View::pinned(
            view.snapshot(),
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?;
        let trust = view
            .snapshot()
            .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )?;
        let mut e = Encoder::new();
        e.array(5)
            .bytes(&self.private_pull_binding())
            .uint(authority.authority_generation())
            .uint(self.admission(&self.me()).0)
            .bytes(trust.as_ref().map_or(&[][..], |nonce| &nonce[..]))
            .array(self.drive.receivers.len());
        for ((author, generation), receiver) in &self.drive.receivers {
            e.array(3)
                .bytes(author)
                .uint(*generation)
                .bytes(&receiver.history_release_binding().1);
        }
        Ok(crate::hash::sha256_concat(&[
            b"vox/session-gap-grant/v1",
            &e.finish(),
        ]))
    }

    fn private_mark_evidence(&self, store: &Store, mark: &PullMark) -> Result<PullEvidence> {
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(
            &snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?;
        Ok(PullEvidence {
            floor_revision: floor_index::author(
                entry_store::Transaction::Snapshot(&snapshot),
                &self.sek,
                &self.channel_id,
                &mark.author,
            )?
            .revision,
            authority_generation: view.authority_generation(),
            membership: self.admission(&self.me()).0,
            release: self
                .drive
                .receivers
                .get(&(mark.author, mark.chain))
                .map_or([0; 32], |receiver| receiver.history_release_binding().1),
            trust: store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )?,
        })
    }

    pub(crate) fn private_refetch_evidence_changed(&self, store: &Store) -> Result<bool> {
        for demand in self.private_sessions.demands.values() {
            for mark in demand.marks.values() {
                let projection_changed = match mark.projection_wait {
                    Some(stamp) => self
                        .author_opening_fingerprint(store, &mark.author)?
                        .is_some_and(|current| current != stamp),
                    None => false,
                };
                if self.private_mark_evidence(store, mark)? != mark.evidence || projection_changed {
                    return Ok(true);
                }
            }
            if demand.range.is_some() || demand.unidentified || demand.rediscover {
                let stamp = self.private_refetch_stamp(store, demand)?;
                let prior = demand.active_stamp.or(demand.completed_stamp);
                if prior != Some(stamp) {
                    return Ok(true);
                }
            }
            if let Some(projection) = &demand.projection {
                if self.private_opening_basis(store)?.is_some_and(|current| {
                    Some(current) != projection.active_basis.or(Some(projection.basis))
                }) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn restore_private_pulls(&mut self, store: &Store) -> Result<()> {
        let Some(segment) = store.get_segment(
            &self.channel_id,
            SegmentKind::KeyMaterial,
            SEG_PRIVATE_PULLS,
        )?
        else {
            return Ok(());
        };
        if segment.ciphertext.len() > PULL_CHECKPOINT_BYTES {
            return Err(Error::MalformedAtRest("private pull cursor bound"));
        }
        let bytes = open_segment(
            &self.sek,
            SegmentKind::KeyMaterial,
            SEG_PRIVATE_PULLS,
            &segment,
        )?;
        let mut d = Decoder::new(&bytes);
        let fields = d.array()?;
        if !matches!(fields, 4 | 5) || d.uint()? != 1 {
            return Err(Error::MalformedAtRest("private pull cursor version"));
        }
        self.private_sessions.incarnation = match d.bytes()? {
            [] => None,
            b => Some(
                b.try_into()
                    .map_err(|_| Error::MalformedAtRest("private stream incarnation"))?,
            ),
        };
        self.publish_private_tip();
        let binding: Digest32 = d
            .bytes()?
            .try_into()
            .map_err(|_| Error::MalformedAtRest("private pull grant binding"))?;
        let count = d.array()?;
        if count > AUTHORS_HARD_LIMIT {
            return Err(Error::MalformedAtRest("private pull peer bound"));
        }
        let mut cursors = BTreeMap::new();
        for _ in 0..count {
            if d.array()? != 3 {
                return Err(Error::MalformedAtRest("private pull peer cursor"));
            }
            let peer = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedAtRest("private pull peer"))?;
            let incarnation = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedAtRest("private pull incarnation"))?;
            let after = d.uint()?;
            if cursors
                .insert(peer, Cursor { incarnation, after })
                .is_some()
            {
                return Err(Error::MalformedAtRest("duplicate private pull peer"));
            }
        }
        let demands = if fields == 5 {
            decode_pull_demands(&mut d)?
        } else {
            BTreeMap::new()
        };
        d.finish()?;
        self.private_sessions.demands = demands;
        if binding == self.private_pull_binding() {
            self.private_sessions.cursors = cursors;
        }
        Ok(())
    }

    pub(super) fn private_expiry_ready(&self, store: &Store, now: u64) -> Result<bool> {
        if !self.private_policy_ready(store, now)? {
            return Ok(false);
        }
        if self.needs_session_upgrade() {
            return Ok(false);
        }
        let snapshot = store.snapshot()?;
        let now = now.max(
            super::retention_clock::read_snapshot(&snapshot, &self.sek, &self.channel_id)?
                .observed_ms,
        );
        Ok(matches!(
            private_index::next_expired(
                &snapshot,
                &self.sek,
                &self.channel_id,
                now,
                self.walk_expiry(1),
                None,
            )?,
            private_index::ExpiryStep::Complete
        ))
    }

    fn private_save_failed(&mut self, error: &Error) {
        if super::governance::refreshing(error) || Self::authorization_refreshing(error) {
            return;
        }
        self.mark_poisoned();
        self.save_error = Some(error.to_string());
    }
}

#[path = "pending_session.rs"]
pub(crate) mod pending_session;

impl ChannelState {
    pub(super) fn publish_private_tip(&self) {
        let now = Cursor {
            incarnation: self.private_sessions.incarnation.unwrap_or_default(),
            after: self.private_sessions.next.saturating_sub(1),
        };
        self.private_sessions.tip.0.send_if_modified(|was| {
            let changed = *was != now;
            *was = now;
            changed
        });
    }

    fn private_peer_current(&self, store: &Store, peer: &Digest32) -> Result<bool> {
        // A room this node left carries no Session traffic either way (ADR-023 RL-8.1a).
        Ok(!self.has_left(&self.me())
            && self.drive_members().contains(peer)
            && self.room_peer_current(store, peer)?
            && !self.is_member_removed(store, &self.me())?)
    }

    pub(super) fn reset_private_pulls(&mut self) {
        self.private_sessions.revision = self.private_sessions.revision.wrapping_add(1);
        self.private_sessions.cursors.clear();
        self.private_sessions.observed_tips.clear();
    }
}

impl ChannelState {
    /// Coverage changed only inside Sessions, never in the room's conversation or unread.
    fn note_session_gap_changed(&mut self) {
        self.gen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.drive.news.push(session_gap::NEWS.to_owned());
    }

    pub(crate) fn session_gap_donor(
        &self,
        store: &Store,
        instance: [u8; 16],
        selector: [u8; 16],
    ) -> Result<Digest32> {
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let (scope, _, _) =
            session_gap::author_recovery(view.snapshot(), &self.sek, &self.channel_id, selector)?;
        if scope.instance != instance || view.history_instance() != instance {
            return Err(Error::StreamRefused(
                "the original Session gap authority is unavailable",
            ));
        }
        Ok(scope.donor)
    }

    pub(crate) fn pause_session_gap(
        &mut self,
        store: &Store,
        selector: [u8; 16],
        generation: Option<u64>,
        reason: &str,
    ) -> Result<bool> {
        let scope =
            match session_gap::scope(&store.snapshot()?, &self.sek, &self.channel_id, selector) {
                Ok(scope) => scope,
                Err(Error::StreamRefused(_)) => return Ok(false),
                Err(error) => return Err(error),
            };
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let unavailable = view.history_instance() != scope.instance
            || (self
                .require_governance_ready(store, crate::time::Ms(self.now_hint))
                .is_ok()
                && self.session_gap_grant_in(&view)? != scope.grant)
            || self
                .private_sessions
                .observed_tips
                .get(&scope.donor)
                .is_some_and(|tip| tip.incarnation != scope.incarnation);
        drop(view);
        let mut batch = store.batch()?;
        batch.derived();
        let changed = session_gap::pause_in(
            &mut batch,
            &self.sek,
            &self.channel_id,
            selector,
            generation,
            reason,
            unavailable,
        )?;
        if !changed {
            return Ok(false);
        }
        batch.commit()?;
        self.note_session_gap_changed();
        Ok(changed)
    }

    pub(crate) fn acknowledge_session_gap(
        &mut self,
        store: &Store,
        instance: [u8; 16],
        selector: [u8; 16],
    ) -> Result<()> {
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let scope = session_gap::scope(view.snapshot(), &self.sek, &self.channel_id, selector)?;
        let authority_changed =
            scope.instance != instance || scope.grant != self.session_gap_grant_in(&view)?;
        drop(view);
        let mut batch = store.batch()?;
        batch.derived();
        if self
            .entries
            .view(Transaction::Batch(&batch), &self.sek, &self.channel_id)?
            .sparse_history_instance()
            != instance
        {
            return Err(Error::StreamRefused(
                "the Session gap room instance changed",
            ));
        }
        session_gap::acknowledge_in(
            &mut batch,
            &self.sek,
            &self.channel_id,
            selector,
            authority_changed,
        )?;
        batch.commit()?;
        self.note_session_gap_changed();
        Ok(())
    }
}
