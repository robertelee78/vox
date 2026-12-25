//! Session payloads live outside the public room log. New sealed rows retain the
//! wire once and its one-record opener; old rendered-body rows remain readable.

use super::session_projection::{floor_index, private_index};
use super::*;

pub(crate) mod pending_control;
pub(crate) mod pending_upgrade;

/// Activity for a Session this node has not opened yet: it waits, queued, for the opening.
pub(crate) const SESSION_NOT_OPEN: &str = "the Session is not open yet; its activity waits for it";
use crate::node::sessionstream::{
    Ask, Cursor, Locator, Page, Query as PrivateQuery, Record, MAX_RECORD,
};

const SUPPORT: &str = "vox/private-session-stream/v1";
pub(super) const CONTROL_REFRESHING: &str = "Session control facts are refreshing";
const SEG_LEGACY_DRIVE_GENERATIONS: u64 = 19;
const SEG_PRIVATE_PULLS: u64 = 23;
const WORK_ROWS: usize = 32;
const WORK_BYTES: usize = 1024 * 1024;
const TRUST_CHANGED: &str = "private trust incarnation changed";
pub(super) const PULL_MARKS_PER_DONOR: usize = 32;
const PULL_CHECKPOINT_BYTES: usize = AUTHORS_HARD_LIMIT * (2048 + PULL_MARKS_PER_DONOR * 256) + 256;
const PROJECTION_UNAVAILABLE: Digest32 = [0; 32];

type TrustNonce = Option<[u8; crate::atrest::sek::NONCE_LEN]>;

/// Native context for one END-only, reader-known opening. This is not a read capability.
#[cfg(feature = "authority-candidate")]
pub(super) struct EndGrantContext<'a> {
    pub room: &'a Digest32,
    pub author: &'a Digest32,
    pub recipient: &'a Digest32,
    pub root: Digest32,
    pub now: u64,
    pub removal_generation: u64,
    pub verified: Option<u64>,
    pub controls_pending: bool,
    pub step: bool,
    pub membership: Option<u64>,
    pub eligible: bool,
    pub expiry: crate::node::retention::Expiry,
}

/// A signed grant covered this exact native opening at its original generation.
/// Only an exact current END may use this fact; old bodies and keys remain forbidden.
#[cfg(feature = "authority-candidate")]
pub(super) fn end_opening_granted(
    store: &Store,
    sek: &Sek,
    context: EndGrantContext<'_>,
    original: &Stored,
) -> Result<bool> {
    use vox_agentcomms::envelope::{Envelope, SESSION};

    let header = &original.record.message.header;
    let Some(row) = original.row.as_ref() else {
        return Ok(false);
    };
    if !context.eligible
        || original.record.legacy_entry().is_some()
        || original.record.room != *context.room
        || header.author_id != *context.author
        || header.channel_id != crate::node::drive::drive_channel(context.room)
        || row.author != *context.author
        || row.entry_hash != original.record.hash()
        || !Envelope::parse(&row.body).is_ok_and(|env| env.kind == SESSION)
    {
        return Ok(false);
    }
    let (Some(membership), Some(verified)) = (context.membership, context.verified) else {
        return Err(Error::StreamRefused(floor_index::REFRESHING));
    };
    governance::check_removal_generation(store, sek, context.room, context.removal_generation)?;
    let snapshot = Arc::new(store.snapshot()?);
    if expired(
        original,
        context.now,
        context.expiry,
        &entry_store::fence_snapshot(&snapshot, sek, context.room),
    )? {
        return Ok(false);
    }
    let view = governance::View::pinned(&snapshot, sek, context.room, context.root, context.now)?;
    if view.is_member_removed(context.author)? || view.is_member_removed(context.recipient)? {
        return Ok(false);
    }
    let index = entry_store::EntryIndex::default();
    let read = index.read_snapshot(Arc::clone(&snapshot), sek, context.room)?;
    if !pending_upgrade::control_ready(
        &read,
        sek,
        context.room,
        context.author,
        verified,
        context.controls_pending,
    )? {
        return Err(Error::StreamRefused(floor_index::REFRESHING));
    }
    drop(read);
    drop(view);
    drop(snapshot);
    let floor = floor_index::authorized_floor_progress(
        store,
        sek,
        context.room,
        context.root,
        context.now,
        &(
            *context.author,
            *context.recipient,
            header.epoch,
            header.chain_id,
        ),
        membership,
        // This proves the grant at the opening's time, not permission to
        // backfill an old body after readmission. Only a fresh current END
        // may use it; current membership, Drive and removal stay required.
        false,
        context.step,
    )?
    .decided()?;
    Ok(floor.is_some_and(|(held_membership, iteration, _)| {
        held_membership == membership && header.iteration >= iteration
    }))
}

/// What a connection's loop asks a peer of this room's private Sessions now
/// (`ChannelState::select_private_ask`).
pub(crate) enum PrivateAsk {
    Ask(Ask),
    /// Nothing is owed of this peer now, or this node may not ask it.
    Nothing,
    /// The room cannot decide now; it decides at a later publication.
    Undecided,
}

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
    incarnation: Digest32,
    position: u64,
    author: Digest32,
    chain: u64,
    evidence: PullEvidence,
    projection_wait: Option<Digest32>,
}

/// One independent, constant-size overflow obligation. It never widens the main
/// floor/evidence range, and a completed interval stays dormant on unchanged openings.
#[derive(Clone)]
struct PullProjection {
    range: (u64, u64),
    basis: Digest32,
    active_basis: Option<Digest32>,
    successor_basis: Option<Digest32>,
    scan_after: Option<u64>,
    scan_through: Option<u64>,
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

#[derive(Clone)]
struct PullDemand {
    incarnation: Digest32,
    marks: BTreeMap<Digest32, PullMark>,
    range: Option<(u64, u64)>,
    scan_after: Option<u64>,
    scan_through: Option<u64>,
    pending: Vec<Locator>,
    completed_stamp: Option<Digest32>,
    active_stamp: Option<Digest32>,
    successor_stamp: Option<Digest32>,
    unidentified: bool,
    rediscover: bool,
    projection: Option<PullProjection>,
    // Last inventory kind, also the owner of pending: alternate independent intervals.
    pending_projection: bool,
    recent: Option<PullRecent>,
}

impl PullDemand {
    fn ready_recent(&mut self, lo: u64, hi: u64) {
        let recent = self.recent.get_or_insert_with(PullRecent::default);
        recent.range = Some(match recent.range {
            Some((first, last))
                if recent.wait.is_none()
                    || (lo <= last.saturating_add(1) && first <= hi.saturating_add(1)) =>
            {
                (first.min(lo), last.max(hi))
            }
            _ => (lo, hi),
        });
        recent.wait = None;
    }

    fn wait_recent(&mut self, position: u64, stamp: Digest32) {
        let recent = self.recent.get_or_insert_with(PullRecent::default);
        match recent.range {
            Some(_) if recent.wait.is_none() => {}
            Some((lo, hi))
                if position >= lo.saturating_sub(1) && position <= hi.saturating_add(1) =>
            {
                recent.range = Some((lo.min(position), hi.max(position)));
                // Keep the older baseline: this new blocker must not hide its eligibility.
            }
            _ => {
                recent.range = Some((position, position));
                recent.wait = Some(stamp);
            }
        }
    }

    fn recent_pending(&self) -> bool {
        self.recent
            .as_ref()
            .is_some_and(|recent| recent.saved_projection.is_some())
    }

    fn restore_recent_projection(&mut self) {
        if !self.pending.is_empty() {
            return;
        }
        if let Some(recent) = &mut self.recent {
            if let Some(saved) = recent.saved_projection.take() {
                self.pending_projection = saved;
            }
            if recent.range.is_none() {
                self.recent = None;
            }
        }
    }

    fn extend_range(&mut self, lo: u64, hi: u64, stamp: Option<Digest32>, unscanned: bool) {
        let previous = self.range;
        self.range = Some(match previous {
            Some((first, last)) => (first.min(lo), last.max(hi)),
            None => (lo, hi),
        });
        if let Some(active) = self.active_stamp {
            if let Some(stamp) = stamp {
                self.successor_stamp = (stamp != active).then_some(stamp);
            }
        } else if let Some(completed) = self.completed_stamp {
            if stamp == Some(completed) {
                let frontier = self
                    .scan_after
                    .or(previous.map(|(_, last)| last))
                    .unwrap_or(lo - 1);
                if unscanned && hi > frontier {
                    // Keep the old unresolved prefix and its evidence baseline. Only the
                    // newly exposed tail is work until a genuinely new baseline arrives.
                    self.active_stamp = Some(completed);
                    self.scan_after = Some(frontier.max(lo - 1));
                    self.scan_through = Some(hi);
                } else if !unscanned {
                    self.scan_after = Some(frontier.max(hi));
                }
            }
        } else if previous.is_none() && !unscanned {
            self.completed_stamp = stamp;
            self.scan_after = Some(hi);
        }
    }

    fn extend_projection(&mut self, position: u64, basis: Digest32) {
        if let Some(projection) = &mut self.projection {
            projection.range.0 = projection.range.0.min(position);
            projection.range.1 = projection.range.1.max(position);
            if let Some(active) = projection.active_basis {
                projection.successor_basis = (active != basis).then_some(basis);
            }
        } else {
            self.projection = Some(PullProjection {
                range: (position, position),
                basis,
                active_basis: None,
                successor_basis: None,
                scan_after: Some(position),
                scan_through: None,
            });
        }
    }

    fn finish_scan(&mut self) {
        if !self.pending.is_empty() {
            return;
        }
        if let Some(projection) = &mut self.projection {
            if let Some(active) = projection.active_basis.filter(|_| {
                projection
                    .scan_after
                    .zip(projection.scan_through)
                    .is_some_and(|(after, end)| after >= end)
            }) {
                projection.active_basis = None;
                projection.basis = active;
                projection.scan_through = None;
                // A later opening basis is coalesced, not allowed to restart a finite pass.
                if projection
                    .successor_basis
                    .take()
                    .is_some_and(|next| next != projection.basis)
                {
                    projection.scan_after = None;
                }
            }
        }
        if let Some(active) = self.active_stamp {
            if let Some((after, end)) = self.scan_after.zip(self.scan_through) {
                if after >= end {
                    self.completed_stamp = Some(active);
                    self.active_stamp = None;
                    self.scan_through = None;
                    let successor = self.successor_stamp.take();
                    if successor.is_some_and(|next| next != active) {
                        // The old obligations remain: a changed baseline must revisit them.
                        self.completed_stamp = None;
                    } else if self.range.is_some_and(|(_, hi)| hi > end) {
                        // Continue above the proven frontier, never at the old range's lo.
                        self.active_stamp = Some(active);
                        self.scan_through = self.range.map(|(_, hi)| hi);
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
struct AutoSelection {
    query: PrivateQuery,
    cursor: Cursor,
    stamp: Digest32,
    authority_generation: u64,
    projection: bool,
    recent: bool,
    attempted: Option<(PullEvidence, Option<Digest32>)>,
}

fn encode_pull_demands(e: &mut Encoder, demands: &BTreeMap<Digest32, PullDemand>) -> Result<()> {
    if demands.len() > AUTHORS_HARD_LIMIT {
        return Err(Error::MalformedAtRest("private pull demand peer bound"));
    }
    e.array(demands.len());
    for (peer, demand) in demands {
        if demand.marks.len() > PULL_MARKS_PER_DONOR {
            return Err(Error::MalformedAtRest("private pull demand mark bound"));
        }
        if let Some(recent) = &demand.recent {
            recent.validate(&demand.pending, demand.pending_projection)?;
        }
        e.array(15)
            .bytes(peer)
            .bytes(&demand.incarnation)
            .array(demand.marks.len());
        for (hash, mark) in &demand.marks {
            e.array(11)
                .bytes(hash)
                .bytes(&mark.incarnation)
                .uint(mark.position)
                .bytes(&mark.author)
                .uint(mark.chain)
                .uint(mark.evidence.floor_revision)
                .uint(mark.evidence.authority_generation)
                .uint(mark.evidence.membership)
                .bytes(&mark.evidence.release)
                .bytes(
                    mark.evidence
                        .trust
                        .as_ref()
                        .map_or(&[][..], |nonce| &nonce[..]),
                )
                .bytes(
                    mark.projection_wait
                        .as_ref()
                        .map_or(&[][..], |stamp| &stamp[..]),
                );
        }
        match demand.range {
            Some((lo, hi)) => {
                e.array(2).uint(lo).uint(hi);
            }
            None => {
                e.array(0);
            }
        }
        match demand.scan_after {
            Some(after) => {
                e.array(1).uint(after);
            }
            None => {
                e.array(0);
            }
        }
        match demand.scan_through {
            Some(through) => {
                e.array(1).uint(through);
            }
            None => {
                e.array(0);
            }
        }
        if demand.pending.len() > WORK_ROWS {
            return Err(Error::MalformedAtRest("private pull pending bound"));
        }
        e.array(demand.pending.len());
        for locator in &demand.pending {
            e.array(2).uint(locator.id).bytes(&locator.hash);
        }
        for stamp in [
            demand.completed_stamp,
            demand.active_stamp,
            demand.successor_stamp,
        ] {
            e.bytes(stamp.as_ref().map_or(&[][..], |value| &value[..]));
        }
        e.uint(u64::from(demand.unidentified));
        e.uint(u64::from(demand.rediscover));
        if let Some(projection) = &demand.projection {
            e.array(7)
                .uint(projection.range.0)
                .uint(projection.range.1)
                .bytes(&projection.basis);
            for stamp in [projection.active_basis, projection.successor_basis] {
                e.bytes(stamp.as_ref().map_or(&[][..], |value| &value[..]));
            }
            for cursor in [projection.scan_after, projection.scan_through] {
                e.array(usize::from(cursor.is_some()));
                if let Some(cursor) = cursor {
                    e.uint(cursor);
                }
            }
        } else {
            e.array(0);
        }
        e.uint(u64::from(demand.pending_projection));
        if let Some(recent) = &demand.recent {
            e.array(3);
            if let Some((lo, hi)) = recent.range {
                e.array(2).uint(lo).uint(hi);
            } else {
                e.array(0);
            }
            e.bytes(recent.wait.as_ref().map_or(&[][..], |stamp| &stamp[..]));
            e.array(usize::from(recent.saved_projection.is_some()));
            if let Some(saved) = recent.saved_projection {
                e.uint(u64::from(saved));
            }
        } else {
            e.array(0);
        }
    }
    Ok(())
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
        let incarnation = digest(d)?;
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
            let source = digest(d)?;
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
                incarnation: source,
                position,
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
        let scan_after = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(Error::MalformedAtRest("private pull demand scan")),
        };
        let scan_through = match d.array()? {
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
        let successor_stamp = stamp(d)?;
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
                    let successor_basis = stamp(d)?;
                    let mut cursor = || match d.array()? {
                        0 => Ok(None),
                        1 => Ok(Some(d.uint()?)),
                        _ => Err(Error::MalformedAtRest("private projection demand cursor")),
                    };
                    let scan_after = cursor()?;
                    let scan_through = cursor()?;
                    Some(PullProjection {
                        range: (lo, hi),
                        basis,
                        active_basis,
                        successor_basis,
                        scan_after,
                        scan_through,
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
        let recent = if fields == 15 {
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
            incarnation,
            marks,
            range,
            scan_after,
            scan_through,
            pending,
            completed_stamp,
            active_stamp,
            successor_stamp,
            unidentified,
            rediscover,
            projection,
            pending_projection,
            recent,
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

#[cfg(feature = "authority-candidate")]
#[derive(Clone)]
struct CurrentRefresh {
    source: std::sync::Arc<super::session_projection::current_view::RefreshSource>,
    number: u64,
    count: Option<u64>,
    bundle: Option<String>,
    after: Option<[u8; 64]>,
    copying: bool,
    needs_copy: bool,
    replacement: Option<u64>,
}

struct RefreshWork {
    grant: Digest32,
    public: u64,
    through: u64,
    public_after: Option<(u64, u64, Digest32)>,
    private_after: Option<[u8; 64]>,
    stage: u8,
    #[cfg(feature = "authority-candidate")]
    current_cursor: super::session_projection::current_view::RefreshCursor,
    #[cfg(feature = "authority-candidate")]
    current: Option<CurrentRefresh>,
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
    automatic: BTreeMap<Digest32, AutoSelection>,
    yield_old: BTreeSet<Digest32>,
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

    fn private_at_in(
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

    /// Independent derived upkeep, never an authoring/readiness or permission prerequisite.
    /// Old descriptors remain on the exact scan until the bounded own-public baseline ends.
    pub(crate) fn own_public_generation_owed(&self, store: &Store) -> Result<bool> {
        if self.poisoned.get() || self.has_left(&self.me()) {
            return Ok(false);
        }
        let Some(feed) = self.dag.feed(&self.me()).filter(|feed| !feed.is_empty()) else {
            return Ok(false);
        };
        let snapshot = store.snapshot()?;
        Ok(
            private_index::control(&snapshot, &self.sek, &self.channel_id, &self.me())?
                .public_observed_through
                < feed.max_seq(),
        )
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

    fn private_mark_attempt(
        &self,
        store: &Store,
        mark: &PullMark,
    ) -> Result<(PullEvidence, Option<Digest32>)> {
        let projection = match mark.projection_wait {
            Some(saved) => Some(
                self.author_opening_fingerprint(store, &mark.author)?
                    .unwrap_or(saved),
            ),
            None => None,
        };
        Ok((self.private_mark_evidence(store, mark)?, projection))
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

    fn select_private_refetch(
        &self,
        store: &Store,
        peer: Digest32,
    ) -> Result<Option<AutoSelection>> {
        let Some(demand) = self.private_sessions.demands.get(&peer) else {
            return Ok(None);
        };
        let Some(boundary) = self
            .private_sessions
            .observed_tips
            .get(&peer)
            .or_else(|| self.private_sessions.cursors.get(&peer))
        else {
            return Ok(None);
        };
        if boundary.incarnation != demand.incarnation || boundary.after == 0 {
            return Ok(None);
        }
        let stamp = self.private_refetch_stamp(store, demand)?;
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(
            &snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?;
        let authority_generation = view.authority_generation();
        if let Some(locator) = demand.pending.first() {
            return Ok(Some(AutoSelection {
                query: PrivateQuery::ArchiveRecords {
                    lo: locator.id,
                    hi: locator.id,
                    positions: vec![locator.clone()],
                },
                cursor: boundary.clone(),
                stamp: if demand.pending_projection {
                    demand
                        .projection
                        .as_ref()
                        .and_then(|projection| projection.active_basis)
                        .ok_or(Error::MalformedAtRest(
                            "private projection pending basis missing",
                        ))?
                } else {
                    stamp
                },
                authority_generation,
                projection: demand.pending_projection,
                recent: demand.recent_pending(),
                attempted: demand
                    .marks
                    .get(&locator.hash)
                    .map(|mark| self.private_mark_attempt(store, mark))
                    .transpose()?,
            }));
        }
        let recent = demand
            .recent
            .as_ref()
            .filter(|recent| recent.wait.is_none_or(|wait| wait != stamp))
            .and_then(|recent| recent.range)
            .and_then(|(lo, hi)| {
                let hi = hi
                    .min(lo.saturating_add(WORK_ROWS as u64 - 1))
                    .min(boundary.after);
                (lo <= hi).then(|| AutoSelection {
                    query: PrivateQuery::ArchiveInventory {
                        lo,
                        hi,
                        before: hi.saturating_add(1),
                    },
                    cursor: boundary.clone(),
                    stamp,
                    authority_generation,
                    projection: false,
                    recent: true,
                    attempted: None,
                })
            });
        if recent.is_some() && !self.private_sessions.yield_old.contains(&peer) {
            return Ok(recent);
        }
        let mut earliest: Option<(Digest32, &PullMark)> = None;
        for (hash, mark) in &demand.marks {
            let projection_changed = match mark.projection_wait {
                Some(saved) => self
                    .author_opening_fingerprint(store, &mark.author)?
                    .is_some_and(|current| current != saved),
                None => false,
            };
            if mark.incarnation == boundary.incarnation
                && mark.position <= boundary.after
                && (self.private_mark_evidence(store, mark)? != mark.evidence || projection_changed)
                && earliest
                    .as_ref()
                    .is_none_or(|(_, held)| mark.position < held.position)
            {
                earliest = Some((*hash, mark));
            }
        }
        if let Some((hash, mark)) = earliest {
            return Ok(Some(AutoSelection {
                query: PrivateQuery::ArchiveRecords {
                    lo: mark.position,
                    hi: mark.position,
                    positions: vec![Locator {
                        id: mark.position,
                        hash,
                    }],
                },
                cursor: boundary.clone(),
                stamp,
                authority_generation,
                projection: false,
                recent: false,
                attempted: Some(self.private_mark_attempt(store, mark)?),
            }));
        }
        let opening_basis = if demand.projection.is_some() {
            self.private_opening_basis(store)?
        } else {
            None
        };
        let projection_due =
            demand
                .projection
                .as_ref()
                .zip(opening_basis)
                .is_some_and(|(projection, basis)| {
                    projection.active_basis.is_some() || projection.basis != basis
                });
        if (demand.range.is_some() || demand.unidentified || demand.rediscover)
            && (demand.active_stamp.is_some() || demand.completed_stamp != Some(stamp))
            && (!projection_due || demand.pending_projection)
        {
            let (lo, hi) = if demand.unidentified || demand.rediscover {
                (1, demand.scan_through.unwrap_or(boundary.after))
            } else {
                let (lo, hi) = demand
                    .range
                    .ok_or(Error::Profile("private refetch range missing"))?;
                (lo, hi.min(demand.scan_through.unwrap_or(hi)))
            };
            let after = demand.active_stamp.and(demand.scan_after);
            let first = after.map_or(lo, |at| at.saturating_add(1)).max(lo);
            let last = first
                .saturating_add(WORK_ROWS as u64 - 1)
                .min(hi)
                .min(boundary.after);
            if first <= last {
                return Ok(Some(AutoSelection {
                    query: PrivateQuery::ArchiveInventory {
                        lo: first,
                        hi: last,
                        before: last.saturating_add(1),
                    },
                    cursor: boundary.clone(),
                    stamp,
                    authority_generation,
                    projection: false,
                    recent: false,
                    attempted: None,
                }));
            }
        }
        if let Some(projection) = &demand.projection {
            if let Some(basis) = opening_basis {
                if projection.active_basis.is_some() || projection.basis != basis {
                    let (lo, hi) = projection.range;
                    let after = projection.active_basis.and(projection.scan_after);
                    let first = after.map_or(lo, |at| at.saturating_add(1)).max(lo);
                    let last = first
                        .saturating_add(WORK_ROWS as u64 - 1)
                        .min(projection.scan_through.unwrap_or(hi))
                        .min(hi)
                        .min(boundary.after);
                    if first <= last {
                        return Ok(Some(AutoSelection {
                            query: PrivateQuery::ArchiveInventory {
                                lo: first,
                                hi: last,
                                before: last.saturating_add(1),
                            },
                            cursor: boundary.clone(),
                            stamp: projection.active_basis.unwrap_or(basis),
                            authority_generation,
                            projection: true,
                            recent: false,
                            attempted: None,
                        }));
                    }
                }
            }
        }
        Ok(recent)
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
    /// This node's private Session tip, never told (`PrivateTip`): what wakes the connections'
    /// tell to decide again what each peer may be told (`history_stream::pull` tell).
    pub(crate) fn private_tip(&self) -> tokio::sync::watch::Receiver<Cursor> {
        self.private_sessions.tip.0.subscribe()
    }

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

    /// The peers the private serve would answer now (`prepare_pending_private_page`'s room and
    /// peer preconditions). A roster, not read authorization: a Have tells each of them only a
    /// position a native discovery quantum found it may be served (`history_stream::private::
    /// Telling`), so a member that may read nothing here learns nothing about the feed. Empty
    /// while this node cannot serve any. `None` while the room cannot decide whom it would
    /// serve: its governance refreshing (`require_governance_ready`) or its Session upgrade
    /// work running (`needs_session_upgrade`). That is a wait, not a refusal: nobody is told
    /// anything meanwhile (the serve's own preconditions refuse too), and the room's next
    /// publication after it ends decides again.
    pub(crate) fn private_have_peers(&self, store: &Store) -> Option<BTreeSet<Digest32>> {
        if self.poisoned.get() {
            return Some(BTreeSet::new());
        }
        if self.needs_session_upgrade()
            || self
                .require_governance_ready(store, crate::time::Ms(self.now_hint))
                .is_err()
        {
            return None;
        }
        // This snapshot already enumerates drive members. Rebuilding that roster and
        // reopening the same local removal decision for every peer made each publication
        // quadratic while catching up on a room's history.
        let me = self.me();
        if self.has_left(&me) {
            return Some(BTreeSet::new());
        }
        let mut peers = self.drive_members();
        if !peers.is_empty() && self.is_member_removed(store, &me).unwrap_or(true) {
            return Some(BTreeSet::new());
        }
        peers.retain(|peer| self.room_peer_current(store, peer).unwrap_or(false));
        Some(peers)
    }

    fn private_peer_current(&self, store: &Store, peer: &Digest32) -> Result<bool> {
        // A room this node left carries no Session traffic either way (ADR-023 RL-8.1a).
        Ok(!self.has_left(&self.me())
            && self.drive_members().contains(peer)
            && self.room_peer_current(store, peer)?
            && !self.is_member_removed(store, &self.me())?)
    }

    /// What a connection's loop asks its peer of this room's private Sessions now (ruling
    /// correction 2), from this node's durable private debt and the peer's private tip as its
    /// Have told it (`tip`, an observation of the donor, never a permission, a read floor or
    /// proof that earlier records are retained): the old automatic debt (`select_private_refetch`:
    /// pending locators, marks whose evidence or opening changed, unscanned ranges and the
    /// overflow projection), or the live tail when the tip is beyond this node's cursor for the
    /// peer. `prefer_live`: the live tail first when both are owed. `Nothing`: nothing is owed of
    /// this peer now, or this node may not ask it (not Drive-eligible, the peer announces no
    /// private support, no receiver to read with). `Undecided`: the room cannot decide now (its
    /// governance or Session floors refreshing, the peer's Session controls refreshing); the
    /// room decides at a later publication. Every page still passes the native receive checks
    /// (`PageFlow`).
    pub(crate) fn select_private_ask(
        &mut self,
        store: &Store,
        peer: Digest32,
        tip: Option<&Cursor>,
        prefer_live: bool,
    ) -> Result<PrivateAsk> {
        if self.poisoned.get() || self.drive.receivers.is_empty() {
            return Ok(PrivateAsk::Nothing);
        }
        if !self.private_policy_ready(store, self.now_hint)? {
            return Ok(PrivateAsk::Undecided);
        }
        if !self.private_peer_current(store, &peer)? {
            return Ok(PrivateAsk::Nothing);
        }
        match self.supports_private(store, &peer) {
            Ok(true) => {}
            Ok(false) => return Ok(PrivateAsk::Nothing),
            Err(Error::StreamRefused(why)) if why == CONTROL_REFRESHING => {
                return Ok(PrivateAsk::Undecided);
            }
            Err(error) => return Err(error),
        }
        let revision = self.private_sessions.revision;
        let cursor = self
            .private_sessions
            .cursors
            .get(&peer)
            .cloned()
            .unwrap_or_default();
        let live = tip.is_some_and(|tip| {
            tip.after > 0 && (tip.incarnation != cursor.incarnation || tip.after > cursor.after)
        });
        if !(live && prefer_live) {
            if let Some(selection) = self.select_private_refetch(store, peer)? {
                let ask = Ask {
                    revision,
                    room: self.channel_id,
                    epoch: self.epoch,
                    query: selection.query.clone(),
                    cursor: selection.cursor.clone(),
                };
                // Pending may itself carry mark evidence; snapshot its real owner rather
                // than inferring an old nonpending turn from selection.attempted.
                let pending = self
                    .private_sessions
                    .demands
                    .get(&peer)
                    .is_some_and(|demand| !demand.pending.is_empty());
                if selection.recent
                    && matches!(&selection.query, PrivateQuery::ArchiveInventory { .. })
                {
                    self.private_sessions.yield_old.insert(peer);
                } else if !selection.recent && !pending {
                    self.private_sessions.yield_old.remove(&peer);
                }
                self.private_sessions.automatic.insert(peer, selection);
                return Ok(PrivateAsk::Ask(ask));
            }
        }
        // The live tail asks exactly the anchor the peer told (`through`), never a search.
        Ok(match tip.filter(|_| live) {
            Some(through) => PrivateAsk::Ask(Ask {
                revision,
                room: self.channel_id,
                epoch: self.epoch,
                query: PrivateQuery::LiveTail {
                    through: through.clone(),
                },
                cursor,
            }),
            None => PrivateAsk::Nothing,
        })
    }

    /// Reuse the native current cursor and authority even after the live tail has
    /// caught up. The reconciliation anchor never becomes that cursor.
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn private_reconcile_ask(
        &self,
        store: &Store,
        peer: Digest32,
        through: Cursor,
    ) -> Result<Option<Ask>> {
        if self.poisoned.get()
            || !self.private_policy_ready(store, self.now_hint)?
            || !self.private_peer_current(store, &peer)?
            || !self.holds_drive_key(&peer)
        {
            return Ok(None);
        }
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let (known, refreshing) = self.drive_from_known_view(&view)?;
        if !known.contains(&peer) || refreshing.contains(&peer) {
            return Ok(None);
        }
        Ok(Some(Ask {
            revision: self.private_sessions.revision,
            room: self.channel_id,
            epoch: self.epoch,
            cursor: self
                .private_sessions
                .cursors
                .get(&peer)
                .cloned()
                .unwrap_or_default(),
            query: PrivateQuery::LiveTail { through },
        }))
    }

    /// Stable generation scope for explicit private history. Ratchet iteration advances do
    /// not change it; a durable receiver generation or membership change does.
    pub(crate) fn private_history_scope(
        &self,
        store: &Store,
        peer: &Digest32,
    ) -> Result<(Cursor, Digest32)> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || !self.private_peer_current(store, peer)?
            || !self.current_session_controls_ready(store)?
        {
            return Err(Error::StreamRefused(
                "private history authority is unavailable",
            ));
        }
        let boundary = self
            .private_sessions
            .observed_tips
            .get(peer)
            .or_else(|| self.private_sessions.cursors.get(peer))
            .cloned()
            .ok_or(Error::StreamRefused(
                "current private donor boundary is not available yet",
            ))?;
        Ok((boundary, self.private_pull_binding()))
    }

    pub(crate) fn private_history_ask(
        &self,
        store: &Store,
        bounds: crate::node::history_demand::Bounds,
        plan: &crate::node::history_demand::PrivatePlan,
    ) -> Result<Ask> {
        let (boundary, grant) = self.private_history_scope(store, &plan.donor)?;
        if boundary.incarnation != bounds.head || grant != plan.grant || bounds.hi > boundary.after
        {
            return Err(Error::StreamRefused(
                "private history donor or Drive generation changed",
            ));
        }
        if let Some(gap) = plan.gap.filter(|gap| !gap.complete) {
            let view = self
                .entries
                .render_view(store, &self.sek, &self.channel_id)?;
            let scope =
                session_gap::scope(view.snapshot(), &self.sek, &self.channel_id, gap.selector)?;
            if scope.donor != plan.donor
                || scope.instance != view.history_instance()
                || scope.pull_grant != plan.grant
                || scope.grant != self.session_gap_grant_in(&view)?
            {
                return Err(Error::StreamRefused(
                    "the saved Session gap permission changed",
                ));
            }
        }
        let query = if !plan.inventory_done {
            PrivateQuery::ArchiveInventory {
                lo: bounds.lo,
                hi: bounds.hi,
                before: bounds
                    .hi
                    .checked_add(1)
                    .ok_or(Error::SizeLimitExceeded("private history boundary"))?,
            }
        } else {
            PrivateQuery::ArchiveRecords {
                lo: bounds.lo,
                hi: bounds.hi,
                positions: plan.positions.clone(),
            }
        };
        Ok(Ask {
            revision: self.private_sessions.revision,
            room: self.channel_id,
            epoch: self.epoch,
            cursor: Cursor {
                incarnation: bounds.head,
                after: bounds.hi,
            },
            query,
        })
    }

    pub(crate) fn private_recovery_after(&self, peer: &Digest32, incarnation: Digest32) -> u64 {
        self.private_sessions
            .cursors
            .get(peer)
            .filter(|c| c.incarnation == incarnation)
            .map_or(0, |c| c.after)
    }

    pub(super) fn reset_private_pulls(&mut self) {
        self.private_sessions.revision = self.private_sessions.revision.wrapping_add(1);
        self.private_sessions.cursors.clear();
        self.private_sessions.observed_tips.clear();
        self.private_sessions.automatic.clear();
        self.private_sessions.yield_old.clear();
    }
}

impl ChannelState {
    /// Coverage changed only inside Sessions, never in the room's conversation or unread.
    fn note_session_gap_changed(&mut self) {
        self.gen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.drive.news.push(session_gap::NEWS.to_owned());
    }

    pub(crate) fn begin_session_gap(
        &mut self,
        store: &Store,
        instance: [u8; 16],
        selector: [u8; 16],
    ) -> Result<(
        crate::node::history_demand::Bounds,
        crate::node::history_demand::PrivatePlan,
    )> {
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let scope = session_gap::scope(view.snapshot(), &self.sek, &self.channel_id, selector)?;
        let current_grant = self.session_gap_grant_in(&view)?;
        let current_instance = view.history_instance();
        let authority_generation = governance::View::pinned(
            view.snapshot(),
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?
        .authority_generation();
        let trust = view
            .snapshot()
            .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )?;
        drop(view);
        let observed = self.private_history_scope(store, &scope.donor);
        let (boundary, grant) = match observed {
            Ok(observed) => observed,
            Err(error) => {
                self.pause_session_gap(store, selector, None, &error.to_string())?;
                return Err(error);
            }
        };
        if instance != scope.instance
            || current_instance != instance
            || boundary.incarnation != scope.incarnation
            || grant != scope.pull_grant
            || current_grant != scope.grant
        {
            self.pause_session_gap(
                store,
                selector,
                None,
                "The original room, donor incarnation or Drive grant changed.",
            )?;
            return Err(Error::StreamRefused("the original Session gap authority is unavailable; acknowledge its notice and refresh"));
        }
        let mut batch = store.batch()?;
        batch.derived();
        governance::check_authority_generation_in(
            &batch,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
            authority_generation,
        )?;
        if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )? != trust
            || self
                .entries
                .view(Transaction::Batch(&batch), &self.sek, &self.channel_id)?
                .sparse_history_instance()
                != instance
        {
            return Err(Error::StreamRefused(TRUST_CHANGED));
        }
        let next = session_gap::begin_in(
            &mut batch,
            &self.sek,
            &self.channel_id,
            selector,
            scope,
            boundary.after,
        )?;
        batch.commit()?;
        self.note_session_gap_changed();
        Ok(next)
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
