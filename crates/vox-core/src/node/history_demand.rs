//! Bounded durable staging for explicit archive and current live/control (ADR-036 H-4/H-7).
//!
//! The disk record never authorizes traffic. Only an explicit start/resume produces an Active
//! handle, and every mutation checks its durable fencing serial. Callers recheck current room,
//! trust and audience authority before use. Partial pages are sealed provisional bytes, never
//! canonical LogDb entries. Obtain a shared Job outside actor locks before calling this module.
//! Legacy archive work, and an entry an earlier build admitted, keep one fixed slot per node,
//! including paused work; a person's public and private requests are a set of saved records
//! instead ([`owe_public`], [`owe_private`]), each owed by the loops from the step that saved it.
//! Live and control each have one separate fixed slot so neither a paused archive nor a large
//! live body blocks essential control. Those slots add no workers or memory pool; their actual
//! buffers use the shared foreground jobs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::history_budget::{BufferCharge, Job};
use super::history_stream::{Continuation, Purpose, RequestId};
use super::profile::Profile;
use super::store::{Batch, Snapshot as StoreSnapshot, Store};
use crate::atrest::sek::Sek;
use crate::atrest::store::{open_segment, seal_segment, SegmentKind};
use crate::error::{Error, Result};
use crate::hash::{sha256, Digest32};
use crate::log::feed::MAX_SEQ;
use crate::log::history::{MAX_CHUNK_BYTES, MAX_HEADER_BYTES, MAX_PAGE_ENTRIES, MAX_PAYLOAD_BYTES};

const KIND: SegmentKind = SegmentKind::HistoryDemand;
const HEADER: u64 = 0;
const STATE_BYTES: usize = 64 * 1024;
const STATE_WORK: usize = 8 * STATE_BYTES;
const PAGE_BYTES: usize = MAX_CHUNK_BYTES;
const PAGE_COUNT: u64 = (MAX_PAYLOAD_BYTES / PAGE_BYTES) as u64;
// version, node scope, request, entry hash, page number; all are inside the AEAD body.
const PAGE_PREFIX: usize = 1 + 32 + 16 + 32 + 8;
const PAGE_WORK: usize = 4 * (PAGE_BYTES + PAGE_PREFIX + 64);
// Respect both the 64-row and 1-MiB slice bounds even if removed value bytes count as work.
const RECLAIM_ROWS: u64 = ((1024 * 1024 - STATE_BYTES) / (PAGE_BYTES + PAGE_PREFIX + 64)) as u64;

/// One owned, unlocked worker context. It may not outlive its tracked node task: lock and
/// authority withdrawal cancel it and await that bounded worker before reporting completion.
/// The actor checks current authority/activation before dispatch and again before sending ACK.
pub struct Context {
    node: Digest32,
    scope: Digest32,
    slot: Slot,
    store: Arc<Store>,
    key: Sek,
    cancellation: Cancellation,
    // Declared after the key: release the lock-completion barrier only after secrets drop.
    _secret_work: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Archive,
    Live,
    Control,
}

/// The actor retains this handle to fence a worker even when a blocking disk call cannot abort.
#[derive(Clone)]
pub struct Cancellation(Arc<AtomicBool>);

impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

impl Context {
    /// Explicit archive commands, and the restore of a person's saved public requests when their
    /// room opens under the binding they were saved with (ruling correction 4). A retained
    /// private or legacy record cannot create or resume this context.
    pub fn unlocked(
        profile: &Profile,
        secret_work: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    ) -> Result<Self> {
        Self::with_slot(profile, Slot::Archive, secret_work)
    }
    /// Current-purpose work only; a network handler cannot use this to start archive demand.
    pub fn current_unlocked(
        profile: &Profile,
        purpose: Purpose,
        secret_work: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    ) -> Result<Self> {
        let slot = match purpose {
            Purpose::Live => Slot::Live,
            Purpose::Control => Slot::Control,
            Purpose::History => return Err(invalid("archive requires explicit local demand")),
        };
        Self::with_slot(profile, slot, secret_work)
    }
    fn with_slot(
        profile: &Profile,
        slot: Slot,
        secret_work: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    ) -> Result<Self> {
        let key = crate::atrest::seal::sek(profile.signer()?, b"vox/history-demand-sek/v1")?;
        let node = profile.fingerprint();
        let mut scope = node_scope(node, slot);
        if slot == Slot::Archive {
            let snapshot = profile.store().snapshot()?;
            let alternate = current_archive_scope(node);
            let alternate_exists = snapshot
                .get_segment_bounded(&alternate, KIND, HEADER, STATE_BYTES)?
                .is_some();
            let old_legacy = snapshot
                .get_segment_bounded(&scope, KIND, HEADER, STATE_BYTES)?
                .map(|segment| decode(&key, &scope, &segment))
                .transpose()?
                .is_some_and(|state| state.legacy.is_some());
            if alternate_exists || old_legacy {
                scope = alternate;
            }
        }
        Ok(Self {
            node,
            scope,
            slot,
            store: profile.store_handle(),
            key,
            cancellation: Cancellation(Arc::new(AtomicBool::new(false))),
            _secret_work: secret_work,
        })
    }
    pub fn cancellation(&self) -> Cancellation {
        self.cancellation.clone()
    }
    fn fingerprint(&self) -> Digest32 {
        self.node
    }
    fn store(&self) -> &Store {
        &self.store
    }
    fn check(&self) -> Result<()> {
        if self.cancellation.is_cancelled() {
            Err(invalid(CANCELLED))
        } else {
            Ok(())
        }
    }
}

/// Exact current authority, supplied and rechecked by the room owner, not by a peer cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub room: Digest32,
    /// Saved room incarnation captured by the explicit local selection.
    pub instance: [u8; 16],
    pub epoch: u64,
    /// Public scope or the digest of the exact private audience.
    pub audience: Digest32,
    /// Digest of the current authorization/grant incarnation, including the room instance.
    pub grant: Digest32,
}

/// Immutable local authorization for one logical page; continuation never resets its count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounds {
    pub head: Digest32,
    pub lo: u64,
    pub hi: u64,
    pub entries: usize,
}

impl Bounds {
    fn validate(self) -> Result<()> {
        if self.lo == 0
            || self.lo > self.hi
            || self.hi > MAX_SEQ
            || self.entries == 0
            || self.entries > MAX_PAGE_ENTRIES
        {
            return Err(invalid("history demand bounds"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Progress {
    Paused,
    Pending,
    More,
    Unavailable,
    Complete,
    Cancelled,
}

impl Progress {
    fn terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Cancelled)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub entry: Digest32,
    pub seq: u64,
    pub length: u64,
    pub offset: u64,
    /// Exact already-authenticated header, needed to finish the same entry after explicit resume.
    pub header: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cursor {
    pub query_kind: u8,
    pub next_seq: u64,
    pub entry: Option<Digest32>,
    pub offset: u64,
}

/// The exact entry already admitted to the room, retained through staging cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdmittedEntry {
    pub entry: Digest32,
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cleanup {
    next: u64,
    last: u64,
}

/// Original author authority and exclusive local anchor for a bounded scoped page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopedPrivatePlan {
    pub author: Digest32,
    pub author_membership: u64,
    pub grant: super::channel::private_policy::Grant,
    pub before: Option<super::sessionstream::scoped::Coordinate>,
    #[serde(default)]
    pub legacy_gap: Option<super::channel::session_gap::GapRequest>,
}

/// A private operation uses the same archive slot and immutable original interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrivatePlan {
    pub donor: Digest32,
    pub grant: Digest32,
    pub inventory_done: bool,
    pub positions: Vec<super::sessionstream::Locator>,
    #[serde(default)]
    pub gap: Option<super::channel::session_gap::GapRequest>,
    #[serde(default)]
    pub scoped: Option<ScopedPrivatePlan>,
}
/// Bind the immutable local page selection, never a carrier-local sequence.
pub(crate) fn scoped_head(
    binding: Binding,
    donor: Digest32,
    scoped: &ScopedPrivatePlan,
) -> Digest32 {
    let mut bytes = Vec::with_capacity(160);
    bytes.extend_from_slice(b"vox/scoped-private-archive/v1\0");
    bytes.extend_from_slice(&binding.room);
    bytes.extend_from_slice(&binding.instance);
    bytes.extend_from_slice(&binding.epoch.to_be_bytes());
    bytes.extend_from_slice(&donor);
    bytes.extend_from_slice(&scoped.author);
    bytes.extend_from_slice(&scoped.author_membership.to_be_bytes());
    bytes.extend_from_slice(&scoped.grant.membership.to_be_bytes());
    bytes.extend_from_slice(&scoped.grant.start.generation.to_be_bytes());
    bytes.extend_from_slice(&scoped.grant.start.iteration.to_be_bytes());
    if let Some(before) = scoped.before {
        bytes.push(1);
        bytes.extend_from_slice(&before.epoch.to_be_bytes());
        bytes.extend_from_slice(&before.generation.to_be_bytes());
        bytes.extend_from_slice(&before.iteration.to_be_bytes());
    } else {
        bytes.push(0);
    }
    if let Some(gap) = scoped.legacy_gap {
        bytes.push(1);
        bytes.extend_from_slice(&gap.selector);
        bytes.extend_from_slice(&gap.generation.to_be_bytes());
        bytes.push(u8::from(gap.complete));
    }
    crate::hash::sha256(&bytes)
}

impl PrivatePlan {
    fn validate(&self, bounds: Bounds) -> Result<()> {
        if self.scoped.is_some() {
            if bounds.lo != 1
                || bounds.hi != bounds.entries as u64
                || bounds.entries > super::sessionstream::PAGE_RECORDS
                || !self.positions.is_empty()
            {
                return Err(bad());
            }
            return Ok(());
        }
        if bounds.hi - bounds.lo >= super::sessionstream::PAGE_RECORDS as u64
            || self.positions.len() > super::sessionstream::PAGE_RECORDS
            || (!self.inventory_done && !self.positions.is_empty())
            || self
                .positions
                .iter()
                .any(|p| p.id < bounds.lo || p.id > bounds.hi)
            || self.positions.windows(2).any(|p| p[0].id >= p[1].id)
        {
            return Err(bad());
        }
        Ok(())
    }
}

/// One explicitly selected legacy prefix. The provisional spool owns its exact tail and
/// publication cursor; this record only preserves the original local authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyPlan {
    pub author: Digest32,
    pub from: u64,
    pub through: u64,
    pub expected_base: u64,
}
impl LegacyPlan {
    fn validate(&self, bounds: Bounds) -> Result<()> {
        if self.from != bounds.lo
            || self.through != bounds.hi
            || self.expected_base.checked_add(1) != Some(self.from)
            || bounds.entries > 64
        {
            return Err(bad());
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    // Reconstructed from the authenticated envelope, never supplied by serialized state.
    #[serde(skip)]
    scope: Digest32,
    pub request: RequestId,
    pub binding: Binding,
    pub bounds: Bounds,
    pub remaining: usize,
    pub body: Option<Body>,
    pub cursor: Option<Cursor>,
    #[serde(default)]
    pub(crate) admitted: Option<AdmittedEntry>,
    #[serde(default)]
    pub(crate) private: Option<PrivatePlan>,
    #[serde(default)]
    pub(crate) legacy: Option<LegacyPlan>,
    progress: Progress,
    serial: u64,
    cleanup: Option<Cleanup>,
}

impl State {
    /// A retained operation is always paused without a live handle from explicit local demand.
    pub fn progress(&self, active: Option<&Active>) -> Progress {
        if self.progress.terminal() || active.is_some_and(|a| a.matches(self)) {
            self.progress
        } else {
            Progress::Paused
        }
    }

    pub fn reclaiming(&self) -> bool {
        self.cleanup.is_some()
    }

    fn validate(&self) -> Result<()> {
        self.bounds.validate()?;
        if let Some(private) = &self.private {
            private.validate(self.bounds)?;
            if let Some(scoped) = &private.scoped {
                if self.binding.audience != private.donor
                    || self.binding.grant != private.grant
                    || scoped
                        .before
                        .is_some_and(|before| before.epoch != self.binding.epoch)
                    || scoped_head(self.binding, private.donor, scoped) != self.bounds.head
                {
                    return Err(bad());
                }
            }
            if self.body.is_some() || self.cursor.is_some() || self.legacy.is_some() {
                return Err(bad());
            }
        }
        if let Some(legacy) = &self.legacy {
            legacy.validate(self.bounds)?;
            if self.body.is_some()
                || self.cursor.is_some()
                || (self.progress == Progress::Complete && self.remaining != 0)
            {
                return Err(bad());
            }
        }
        let maximum_remaining = self.legacy.map_or(Ok(self.bounds.entries), |legacy| {
            usize::try_from(legacy.through - legacy.expected_base).map_err(|_| bad())
        })?;
        if self.serial == 0 || self.remaining > maximum_remaining {
            return Err(bad());
        }
        if let Some(admitted) = self.admitted {
            if admitted.seq < self.bounds.lo
                || admitted.seq > self.bounds.hi
                || self.body.is_some()
                || self.private.is_some()
                || self.legacy.is_some()
            {
                return Err(bad());
            }
        }
        if let Some(body) = &self.body {
            if body.seq < self.bounds.lo
                || body.seq > self.bounds.hi
                || body.length > MAX_PAYLOAD_BYTES as u64
                || body.offset > body.length
                || body.header.is_empty()
                || body.header.len() > MAX_HEADER_BYTES
                || self.cleanup.is_some()
                || self.progress.terminal()
            {
                return Err(bad());
            }
        }
        if let Some(cursor) = self.cursor {
            if cursor.query_kind > 4
                || cursor.next_seq < self.bounds.lo
                || cursor.next_seq > self.bounds.hi
                || cursor.offset > MAX_PAYLOAD_BYTES as u64
                || (cursor.offset != 0 && cursor.entry.is_none())
            {
                return Err(bad());
            }
        }
        if let Some(cleanup) = self.cleanup {
            if cleanup.next == 0 || cleanup.next > cleanup.last || cleanup.last > PAGE_COUNT {
                return Err(bad());
            }
        }
        Ok(())
    }
}

/// The allocation reservation follows the retained header across worker/actor handoff.
pub struct Snapshot {
    state: State,
    _charge: BufferCharge,
}

impl Snapshot {
    pub fn state(&self) -> &State {
        &self.state
    }
}

/// Never serialized or reconstructed during restart. A commit failure invalidates this handle.
pub struct Active {
    node: Digest32,
    scope: Digest32,
    request: RequestId,
    serial: u64,
    valid: bool,
    binding: Binding,
    cancellation: Cancellation,
}

impl Active {
    pub fn request(&self) -> RequestId {
        self.request
    }
    pub fn binding(&self) -> Binding {
        self.binding
    }
    pub fn matches(&self, state: &State) -> bool {
        self.valid
            && !self.cancellation.is_cancelled()
            && self.scope == state.scope
            && self.request == state.request
            && self.serial == state.serial
            && self.binding == state.binding
            && !state.progress.terminal()
    }
}

/// One decrypted storage page. Its charge remains held until the plaintext is wiped.
pub struct Page {
    bytes: Zeroizing<Vec<u8>>,
    _charge: BufferCharge,
}

impl Page {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[PAGE_PREFIX..]
    }
}

/// The actor replaced, paused or stopped this request; a worker still holding its context stops
/// at its next store step. A local decision, never a fault of the room or of the peer.
pub(crate) const CANCELLED: &str = "history worker was cancelled";

fn invalid(message: &'static str) -> Error {
    Error::Profile(message)
}
fn bad() -> Error {
    Error::MalformedAtRest("history demand state")
}
fn charge(job: &Job, bytes: usize) -> Result<BufferCharge> {
    job.reserve_or_pressure(bytes)
}

/// The exact demand-state working envelope prepaid with a staged record. Semantic application
/// borrows this proof after it has begun; it never performs another fallible byte reservation.
pub(crate) struct AdmissionCharge {
    _charge: BufferCharge,
}

/// Exact durable terminal state returned to the one accepted local Cancel owner.
pub(crate) enum LocalCancelOutcome {
    NewlyCancelled(Box<CommittedCancel>),
    AlreadyCancelled(Box<CommittedCancel>),
    AlreadyComplete,
}

/// Capability to reclaim only the exact request whose Cancelled fence is already durable.
pub(crate) struct CommittedCancel {
    node: Digest32,
    scope: Digest32,
    request: RequestId,
    binding: Binding,
}

pub(crate) enum CommittedReclaim {
    More,
    Complete,
    Superseded,
}

impl AdmissionCharge {
    pub(crate) fn reserve(job: &Job) -> Result<Self> {
        charge(job, STATE_WORK).map(|charge| Self { _charge: charge })
    }
    /// Peak while reconstructing a staged body: one page's temporary state/page buffers and,
    /// when it shares the record's lane, the original demand Snapshot are simultaneously live.
    pub(crate) fn reconstruction_peak(record: usize, shared_snapshot: bool) -> Result<usize> {
        record
            .checked_add(STATE_WORK + PAGE_WORK)
            .and_then(|bytes| bytes.checked_add(if shared_snapshot { STATE_WORK } else { 0 }))
            .ok_or(Error::SizeLimitExceeded("history reconstruction envelope"))
    }

    pub(crate) fn total(record: usize) -> Result<usize> {
        record
            .checked_add(STATE_WORK)
            .ok_or(Error::SizeLimitExceeded("history completion envelope"))
    }

    pub(crate) fn split_from(combined: &mut BufferCharge) -> Result<Self> {
        let charge = combined
            .split_off(STATE_WORK)
            .ok_or(Error::SizeLimitExceeded("history completion envelope"))?;
        Ok(Self { _charge: charge })
    }
}

/// Complete bounded preparation for one accepted Resume. The private branch can retain both
/// its original and refreshed Snapshot; public/legacy preparation does not reserve that credit.
/// Activation and an immediate pause are sequential and borrow the same mutation credit.
pub(crate) struct ResumeAdmission {
    _scratch: BufferCharge,
    inspect: Option<AdmissionCharge>,
    mutation: AdmissionCharge,
    followup: Option<AdmissionCharge>,
}

impl ResumeAdmission {
    pub(crate) fn reserve(job: &Job, scratch: usize, private: bool) -> Result<Self> {
        let peak = STATE_WORK
            .checked_mul(if private { 3 } else { 2 })
            .and_then(|state| scratch.checked_add(state))
            .ok_or(Error::SizeLimitExceeded(
                "history resume preparation envelope",
            ))?;
        let mut combined = charge(job, peak)?;
        let inspect = AdmissionCharge::split_from(&mut combined)?;
        let mutation = AdmissionCharge::split_from(&mut combined)?;
        let followup = private
            .then(|| AdmissionCharge::split_from(&mut combined))
            .transpose()?;
        Ok(Self {
            _scratch: combined,
            inspect: Some(inspect),
            mutation,
            followup,
        })
    }

    pub(crate) fn inspect(&mut self, context: &Context) -> Result<Option<Snapshot>> {
        let credit = self
            .inspect
            .take()
            .ok_or_else(|| invalid("history resume inspection credit"))?;
        inspect_precharged(context, credit)
    }

    pub(crate) fn mutation(&self) -> &AdmissionCharge {
        &self.mutation
    }

    pub(crate) fn is_private(&self) -> bool {
        self.followup.is_some()
    }
}

/// Complete memory admission for one local Status or Cancel. The actor obtains this before it
/// accepts the action; the worker then consumes these exact credits without another reservation.
pub(crate) struct LocalAdmission {
    inspect: AdmissionCharge,
    mutation: Option<AdmissionCharge>,
}

impl LocalAdmission {
    pub(crate) fn status(job: &Job) -> Result<Self> {
        Ok(Self {
            inspect: AdmissionCharge::reserve(job)?,
            mutation: None,
        })
    }

    pub(crate) fn cancel(job: &Job) -> Result<Self> {
        let peak = STATE_WORK
            .checked_mul(2)
            .ok_or(Error::SizeLimitExceeded("local history operation envelope"))?;
        let mut combined = charge(job, peak)?;
        let inspect = AdmissionCharge::split_from(&mut combined)?;
        Ok(Self {
            inspect,
            mutation: Some(AdmissionCharge { _charge: combined }),
        })
    }

    pub(crate) fn inspect(
        self,
        context: &Context,
    ) -> Result<(Option<Snapshot>, Option<AdmissionCharge>)> {
        let snapshot = inspect_precharged(context, self.inspect)?;
        Ok((snapshot, self.mutation))
    }
}

fn key(context: &Context) -> Result<&Sek> {
    context.check()?;
    Ok(&context.key)
}
fn scope(context: &Context) -> Digest32 {
    context.scope
}
fn node_scope(node: Digest32, slot: Slot) -> Digest32 {
    let mut bytes = b"vox/history-demand-scope/v1".to_vec();
    bytes.extend_from_slice(&node);
    bytes.push(match slot {
        Slot::Archive => 0,
        Slot::Live => 1,
        Slot::Control => 2,
        // 3 was the automatic own-recovery slot; its namespace is `own_recovery_scope`, purged
        // with the room (`purge_own_recovery_in`). Never reused.
        // Scope code 4 was used for key bodies and is retired.
    });
    sha256(&bytes)
}

/// A new archive owner can coexist with an untouched obsolete legacy request.
fn current_archive_scope(node: Digest32) -> Digest32 {
    let mut bytes = b"vox/history-demand-current-archive/v1".to_vec();
    bytes.extend_from_slice(&node);
    sha256(&bytes)
}

/// Identify the exact obsolete request without changing or reclaiming its saved bytes.
pub(crate) fn obsolete_legacy_request(
    context: &Context,
    room: Digest32,
    instance: [u8; 16],
    request: Option<RequestId>,
) -> Result<bool> {
    if context.slot != Slot::Archive || context.scope == node_scope(context.node, Slot::Archive) {
        return Ok(false);
    }
    context.check()?;
    let scope = node_scope(context.node, Slot::Archive);
    let Some(segment) =
        context
            .store()
            .snapshot()?
            .get_segment_bounded(&scope, KIND, HEADER, STATE_BYTES)?
    else {
        return Ok(false);
    };
    let state = decode(key(context)?, &scope, &segment)?;
    Ok(state.legacy.is_some()
        && state.binding.room == room
        && state.binding.instance == instance
        && request.is_none_or(|request| state.request == request))
}

fn own_recovery_scope(node: Digest32, room: Digest32) -> Digest32 {
    let mut bytes = b"vox/history-demand-own-recovery-scope/v1".to_vec();
    bytes.extend_from_slice(&node);
    bytes.extend_from_slice(&room);
    sha256(&bytes)
}

/// Room retirement deletes derived staging in the same lifecycle transaction.
pub(crate) fn purge_own_recovery_in(
    batch: &mut Batch<'_>,
    node: Digest32,
    room: Digest32,
) -> Result<()> {
    batch.purge_channel(&own_recovery_scope(node, room))?;
    Ok(())
}

type RetainedLegacyOwner = (Digest32, RequestId, [u8; 16], Digest32);

/// The exact paused legacy owner retained in the one archive slot, if there is one.
/// Reopen uses this bounded header read before touching provisional room roots. It does not
/// create an active handle or authorize network work; an explicit Resume is still required.
pub(crate) fn retained_legacy_owner(profile: &Profile) -> Result<Option<RetainedLegacyOwner>> {
    let key = crate::atrest::seal::sek(profile.signer()?, b"vox/history-demand-sek/v1")?;
    let scope = node_scope(profile.fingerprint(), Slot::Archive);
    let Some(segment) =
        profile
            .store()
            .snapshot()?
            .get_segment_bounded(&scope, KIND, HEADER, STATE_BYTES)?
    else {
        return Ok(None);
    };
    let state = match decode(&key, &scope, &segment) {
        Ok(state) => state,
        Err(
            Error::MalformedAtRest(_) | Error::AtRestUnlockFailed | Error::SizeLimitExceeded(_),
        ) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let Some(plan) = state.legacy else {
        return Ok(None);
    };
    Ok(
        (!state.progress.terminal() && state.cleanup.is_none()).then_some((
            state.binding.room,
            state.request,
            state.binding.instance,
            plan.author,
        )),
    )
}
fn decode(
    key: &Sek,
    scope: &Digest32,
    segment: &crate::atrest::store::SealedSegment,
) -> Result<State> {
    decode_at(key, scope, HEADER, segment)
}
fn decode_at(
    key: &Sek,
    scope: &Digest32,
    id: u64,
    segment: &crate::atrest::store::SealedSegment,
) -> Result<State> {
    if segment.ciphertext.len() > STATE_BYTES + 16 {
        return Err(bad());
    }
    let bytes = open_segment(key, KIND, id, segment)?;
    let (version, bound, mut state): (u8, Digest32, State) =
        serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if version != 1 || bound != *scope {
        return Err(bad());
    }
    state.scope = *scope;
    state.validate()?;
    Ok(state)
}
fn load(batch: &Batch<'_>, key: &Sek, scope: &Digest32) -> Result<Option<State>> {
    batch
        .get_segment_bounded(scope, KIND, HEADER, STATE_BYTES)?
        .map(|s| decode(key, scope, &s))
        .transpose()
}
fn put(batch: &mut Batch<'_>, key: &Sek, scope: &Digest32, state: &State) -> Result<()> {
    put_at(batch, key, scope, HEADER, state)
}
fn put_at(
    batch: &mut Batch<'_>,
    key: &Sek,
    scope: &Digest32,
    id: u64,
    state: &State,
) -> Result<()> {
    state.validate()?;
    let bytes = Zeroizing::new(serde_json::to_vec(&(1u8, scope, state)).map_err(|_| bad())?);
    if bytes.len() > STATE_BYTES {
        return Err(bad());
    }
    batch.put_segment(scope, KIND, id, &seal_segment(key, KIND, id, &bytes)?)
}
fn live(
    batch: &Batch<'_>,
    key: &Sek,
    scope: &Digest32,
    context: &Context,
    active: &Active,
) -> Result<State> {
    let state = load(batch, key, scope)?.ok_or_else(|| invalid("no history demand"))?;
    if active.node != context.fingerprint() || !active.matches(&state) {
        return Err(invalid("history demand is paused, cancelled or replaced"));
    }
    authorize_in(batch, context, state.binding)?;
    Ok(state)
}
fn authorize_in(batch: &Batch<'_>, context: &Context, binding: Binding) -> Result<()> {
    let current = super::history_stream::authorization_generation_in(
        batch,
        context.node,
        binding.room,
        binding.instance,
        binding.epoch,
    )?;
    if current != binding.grant {
        return Err(invalid("history demand authorization changed"));
    }
    Ok(())
}
fn commit_context(mut batch: Batch<'_>, context: &Context) -> Result<()> {
    context.check()?;
    // Provisional archive pages and the demand's staging are derived: the person's request is
    // asked again if a crash loses them (ADR-038 FX-30).
    batch.derived();
    batch.commit()?;
    context.check()
}
fn commit(batch: Batch<'_>, active: &mut Active, context: &Context) -> Result<()> {
    let result = commit_context(batch, context);
    if result.is_err() {
        active.valid = false;
    }
    result
}
fn next_serial(serial: u64) -> Result<u64> {
    serial
        .checked_add(1)
        .ok_or_else(|| invalid("history demand serial exhausted"))
}

/// Local status/cache inspection only; does not create an Active handle or request peer work.
pub fn inspect(context: &Context, job: &Job) -> Result<Option<Snapshot>> {
    inspect_precharged(context, AdmissionCharge::reserve(job)?)
}

pub(crate) fn inspect_precharged(
    context: &Context,
    admission: AdmissionCharge,
) -> Result<Option<Snapshot>> {
    let charge = admission._charge;
    let key = key(context)?;
    let scope = scope(context);
    context
        .store()
        .snapshot()?
        .get_segment_bounded(&scope, KIND, HEADER, STATE_BYTES)?
        .map(|segment| {
            Ok(Snapshot {
                state: decode(key, &scope, &segment)?,
                _charge: charge,
            })
        })
        .transpose()
}

/// Inspect an exact admitted locator using a borrowed mutation workspace. The decoded state
/// is dropped before the workspace can be reused for a reclamation slice.
pub(crate) fn has_admitted_recovery(
    context: &Context,
    _workspace: &AdmissionCharge,
    room: Digest32,
    instance: [u8; 16],
    request: RequestId,
    expected: Option<AdmittedEntry>,
) -> Result<bool> {
    let key = key(context)?;
    let scope = scope(context);
    let Some(segment) =
        context
            .store()
            .snapshot()?
            .get_segment_bounded(&scope, KIND, HEADER, STATE_BYTES)?
    else {
        return Ok(false);
    };
    let state = decode(key, &scope, &segment)?;
    Ok(state.request == request
        && state.binding.room == room
        && state.binding.instance == instance
        && state.admitted.is_some()
        && expected.is_none_or(|expected| state.admitted == Some(expected))
        && !matches!(
            state.progress(None),
            Progress::Cancelled | Progress::Complete
        ))
}

/// The caller prepaid this mutation and supplies freshly rechecked authority. Bounds and
/// remaining count come only from disk. Public archive demand may renew its activation's trust
/// nonce after current authorization is checked, without changing its selected scope. Private
/// grants and legacy recovery retain exact-binding semantics. Precommit authorization/cancellation
/// checks remain; postcommit observer cancellation cannot replace successful activation with failure.
pub(crate) fn resume_precharged(
    context: &Context,
    request: RequestId,
    binding: Binding,
    _admission: &AdmissionCharge,
) -> Result<Active> {
    let key = key(context)?;
    let scope = scope(context);
    let mut batch = context.store().batch()?;
    authorize_in(&batch, context, binding)?;
    let mut state = load(&batch, key, &scope)?.ok_or_else(|| invalid("no history demand"))?;
    // A durable public selection is not an old worker's authorization lease. An unrelated trust
    // edit fences that worker, but explicit Resume (or its retained same-quantum handoff) checks
    // current authority above and may activate the SAME selection under the current nonce.
    // Private audience/grant changes and legacy recovery still require the exact old binding.
    let same_public_scope = context.slot == Slot::Archive
        && state.private.is_none()
        && state.legacy.is_none()
        && binding.audience == [0; 32]
        && state.binding.room == binding.room
        && state.binding.instance == binding.instance
        && state.binding.epoch == binding.epoch
        && state.binding.audience == binding.audience;
    if state.request != request
        || (state.binding != binding && !same_public_scope)
        || state.progress.terminal()
    {
        return Err(invalid(
            "history demand authority changed or operation ended",
        ));
    }
    if state.cleanup.is_some() {
        return Err(invalid("history staging reclamation is pending"));
    }
    // Commit the fresh binding with the serial: no handle from the earlier activation can
    // match this record, and the selected bounds, body, cursor and remaining work stay intact.
    state.binding = binding;
    state.serial = next_serial(state.serial)?;
    state.progress = Progress::Pending;
    put(&mut batch, key, &scope, &state)?;
    // A successful activation is a durable fact even if observer cancellation arrives just
    // after commit. Dispatch still requires the actor's fresh authority/lifecycle checks.
    context.check()?;
    batch.commit()?;
    Ok(Active {
        node: context.fingerprint(),
        scope,
        request,
        serial: state.serial,
        valid: true,
        binding,
        cancellation: context.cancellation(),
    })
}

fn page_prefix(scope: &Digest32, request: &RequestId, entry: &Digest32, page: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(PAGE_PREFIX);
    bytes.push(1);
    bytes.extend_from_slice(scope);
    bytes.extend_from_slice(request);
    bytes.extend_from_slice(entry);
    bytes.extend_from_slice(&page.to_be_bytes());
    bytes
}
fn open_page(
    key: &Sek,
    scope: &Digest32,
    request: &RequestId,
    entry: &Digest32,
    page: u64,
    segment: &crate::atrest::store::SealedSegment,
    expected: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if page == 0 || page > PAGE_COUNT || segment.ciphertext.len() > PAGE_PREFIX + PAGE_BYTES + 16 {
        return Err(bad());
    }
    let bytes = open_segment(key, KIND, page, segment)?;
    if bytes.len() != PAGE_PREFIX + expected
        || bytes[..PAGE_PREFIX] != page_prefix(scope, request, entry, page)
    {
        return Err(bad());
    }
    Ok(bytes)
}
fn held_in_page(offset: u64, page: u64) -> usize {
    offset
        .saturating_sub((page - 1) * PAGE_BYTES as u64)
        .min(PAGE_BYTES as u64) as usize
}

fn read_bound(
    snapshot: &StoreSnapshot,
    key: &Sek,
    scope: &Digest32,
    context: &Context,
    active: &Active,
) -> Result<State> {
    let segment = snapshot
        .get_segment_bounded(scope, KIND, HEADER, STATE_BYTES)?
        .ok_or_else(|| invalid("no history demand"))?;
    let state = decode(key, scope, &segment)?;
    if active.node != context.fingerprint() || !active.matches(&state) {
        return Err(invalid("history demand is paused, cancelled or replaced"));
    }
    Ok(state)
}

/// Read a single bounded page into a charged buffer. Assembly requires a separate full-body charge.
pub fn read_page(context: &Context, active: &Active, page: u64, job: &Job) -> Result<Page> {
    let charge = charge(job, STATE_WORK + PAGE_WORK)?;
    if page == 0 || page > PAGE_COUNT {
        return Err(invalid("history staging page"));
    }
    let key = key(context)?;
    let scope = scope(context);
    let snapshot = context.store().snapshot()?;
    let state = read_bound(&snapshot, key, &scope, context, active)?;
    let body = state
        .body
        .as_ref()
        .ok_or_else(|| invalid("no history body"))?;
    let held = held_in_page(body.offset, page);
    if held == 0 {
        return Err(invalid("history page is not persisted"));
    }
    let segment = snapshot
        .get_segment_bounded(&scope, KIND, page, PAGE_PREFIX + PAGE_BYTES)?
        .ok_or_else(bad)?;
    let bytes = open_page(
        key,
        &scope,
        &state.request,
        &body.entry,
        page,
        &segment,
        held,
    )?;
    context.check()?;
    Ok(Page {
        bytes,
        _charge: charge,
    })
}

fn schedule_cleanup(state: &mut State) {
    let pages = state
        .body
        .take()
        .map_or(0, |body| body.offset.div_ceil(PAGE_BYTES as u64));
    if pages != 0 {
        state.cleanup = Some(Cleanup {
            next: 1,
            last: pages,
        });
    }
    state.cursor = None;
}

/// Call only after complete hash/signature/governance admission, in that SAME accepted-entry Batch.
/// This adds one row, so the caller must reserve one row in its <=64-row publication slice.
/// Commit failure must poison the enclosing admission; no ACK/progress is claimed on that failure.
pub(crate) fn entry_admitted(
    batch: &mut Batch<'_>,
    context: &Context,
    active: &Active,
    entry: Digest32,
    _admission: &AdmissionCharge,
) -> Result<()> {
    let key = key(context)?;
    let scope = scope(context);
    let mut state = live(batch, key, &scope, context, active)?;
    let Some(body) = state
        .body
        .as_ref()
        .filter(|b| b.entry == entry && b.offset == b.length)
    else {
        return Err(invalid("history entry is incomplete or changed"));
    };
    let admitted_seq = body.seq;
    schedule_cleanup(&mut state);
    if context.slot == Slot::Archive && state.private.is_none() && state.legacy.is_none() {
        state.admitted = Some(AdmittedEntry {
            entry,
            seq: admitted_seq,
        });
    }
    put(batch, key, &scope, &state)
}

/// Commit one bodyless, authenticated entry that is complete for this node's recipient role.
/// The caller invokes this only from the exact entry's semantic-effect transaction, after its
/// inclusion proof and typed dispatch have succeeded. Unlike body staging, this both advances
/// the archive count and moves the cursor below the role-only header atomically.
pub(crate) fn role_header_admitted(
    batch: &mut Batch<'_>,
    context: &Context,
    active: &Active,
    seq: u64,
    _admission: &AdmissionCharge,
) -> Result<()> {
    let key = key(context)?;
    let scope = scope(context);
    let mut state = load(batch, key, &scope)?.ok_or_else(|| invalid("no history demand"))?;
    // The same settled semantic effect can be handed back after the callback that completed
    // this request: bounded contiguous feed restoration continues independently and asks the
    // effect step to finish once more. Match the exact activation and authorize it before the
    // terminal idempotence check; `Active::matches` intentionally rejects terminal work.
    if active.node != context.fingerprint()
        || !active.valid
        || active.cancellation.is_cancelled()
        || active.scope != state.scope
        || active.request != state.request
        || active.serial != state.serial
        || active.binding != state.binding
    {
        return Err(invalid("history demand is paused, cancelled or replaced"));
    }
    authorize_in(batch, context, state.binding)?;
    if seq < state.bounds.lo || seq > state.bounds.hi {
        return Err(invalid("role-complete history header exceeds demand"));
    }
    let next = seq.checked_sub(1).filter(|next| *next >= state.bounds.lo);
    let already_admitted = state.body.is_none()
        && state.cleanup.is_none()
        && ((state.progress == Progress::Complete && state.remaining == 0)
            || state.cursor.is_some_and(|cursor| {
                cursor.query_kind == 4
                    && next == Some(cursor.next_seq)
                    && cursor.entry.is_none()
                    && cursor.offset == 0
            }));
    if already_admitted {
        return Ok(());
    }
    if !active.matches(&state) {
        return Err(invalid("history demand is paused, cancelled or replaced"));
    }
    if state.body.is_some()
        || state.cleanup.is_some()
        || state.remaining == 0
        || seq < state.bounds.lo
        || seq > state.bounds.hi
        || state.progress != Progress::More
        || !state.cursor.is_some_and(|cursor| {
            cursor.query_kind == 4
                && cursor.next_seq == seq
                && cursor.entry.is_none()
                && cursor.offset == 0
        })
    {
        return Err(invalid("role-complete history header changed"));
    }
    state.admitted = None;
    state.remaining -= 1;
    if state.remaining == 0 {
        state.cursor = None;
        state.progress = Progress::Complete;
    } else if let Some(next) = next {
        let cursor = state
            .cursor
            .as_mut()
            .ok_or_else(|| invalid("role-complete history cursor vanished"))?;
        cursor.next_seq = next;
    } else {
        return Err(invalid("role-complete lower bound left remaining entries"));
    }
    put(batch, key, &scope, &state)
}

pub(crate) fn checkpoint_precharged(
    context: &Context,
    active: &mut Active,
    progress: Progress,
    cursor: Option<&Continuation>,
    _charge: &AdmissionCharge,
) -> Result<()> {
    if matches!(progress, Progress::Cancelled | Progress::Paused) {
        return Err(invalid("use explicit history cancel/pause"));
    }
    if progress == Progress::More && cursor.is_none() {
        return Err(invalid("history More requires a bounded continuation"));
    }
    let key = key(context)?;
    let scope = scope(context);
    let mut batch = context.store().batch()?;
    let mut state = live(&batch, key, &scope, context, active)?;
    if progress == Progress::Complete
        && (state.body.is_some()
            || state.cleanup.is_some()
            || cursor.is_some()
            || state.remaining != 0)
    {
        return Err(invalid("history demand still has unfinished work"));
    }
    let next_cursor = if let Some(cursor) = cursor {
        if cursor.head != state.bounds.head
            || cursor.lo != state.bounds.lo
            || cursor.hi != state.bounds.hi
            || cursor.next_seq < state.bounds.lo
            || cursor.next_seq > state.bounds.hi
            || cursor.entries_remaining != state.remaining
            || cursor.query_kind > 4
            || match &state.body {
                Some(body) => {
                    cursor.entry != Some(body.entry)
                        || cursor.offset != body.offset
                        || cursor.next_seq != body.seq
                }
                None => cursor.entry.is_some() || cursor.offset != 0,
            }
        {
            return Err(invalid("history continuation exceeds persisted demand"));
        }
        Some(Cursor {
            query_kind: cursor.query_kind,
            next_seq: cursor.next_seq,
            entry: cursor.entry,
            offset: cursor.offset,
        })
    } else {
        None
    };
    if state.progress == progress && state.cursor == next_cursor && state.admitted.is_none() {
        // Exact Active, current authority and all cursor/credit invariants were checked in
        // this serialized batch. An identical checkpoint has no durable work to commit.
        let result = context.check();
        if result.is_err() {
            active.valid = false;
        }
        return result;
    }
    state.cursor = next_cursor;
    state.admitted = None;
    state.progress = progress;
    put(&mut batch, key, &scope, &state)?;
    commit(batch, active, context)?;
    if progress.terminal() {
        active.valid = false;
    }
    Ok(())
}

/// A person's public and private older-history requests (ruling correction 4, build order 6)
/// are saved each in its own record under one scope of this node, never in the one archive
/// slot: accepting one never displaces another. A record keeps the request, its binding, its
/// original bounds, what remains, whether it is paused and, for a private request, its plan
/// (original donor, Drive grant; the donor incarnation is `bounds.head`). Nothing is staged for
/// it: the loops fetch its positions or private pages and the native admission admits them.
pub(crate) const PUBLIC_REQUESTS: usize = 64;

fn public_scope(node: Digest32) -> Digest32 {
    let mut bytes = b"vox/history-demand-public/v1".to_vec();
    bytes.extend_from_slice(&node);
    sha256(&bytes)
}

/// One saved request, as its record holds it.
pub(crate) struct Public {
    pub request: RequestId,
    pub binding: Binding,
    pub bounds: Bounds,
    pub remaining: usize,
    pub paused: bool,
    /// A private request's plan as saved: its original donor and Drive grant.
    pub private: Option<PrivatePlan>,
}

impl Public {
    fn of(state: &State) -> Self {
        Self {
            request: state.request,
            binding: state.binding,
            bounds: state.bounds,
            remaining: state.remaining,
            paused: state.progress == Progress::Paused,
            private: state.private.clone(),
        }
    }
}

/// Every saved public request with its record's segment, oldest first. At most
/// [`PUBLIC_REQUESTS`] records, each within [`STATE_BYTES`].
fn public_in(batch: &Batch<'_>, key: &Sek, scope: &Digest32) -> Result<Vec<(u64, State)>> {
    let mut saved = Vec::new();
    let mut after = None;
    while let Some(id) = batch.segment_id_after(scope, KIND, after)? {
        if saved.len() >= PUBLIC_REQUESTS {
            return Err(bad());
        }
        after = Some(id);
        let segment = batch
            .get_segment_bounded(scope, KIND, id, STATE_BYTES)?
            .ok_or_else(bad)?;
        let state = decode_at(key, scope, id, &segment)?;
        if state.legacy.is_some()
            || state.body.is_some()
            || state.cursor.is_some()
            || state.admitted.is_some()
            || state.cleanup.is_some()
            || state.progress.terminal()
        {
            return Err(bad());
        }
        saved.push((id, state));
    }
    Ok(saved)
}

fn save_public(batch: &mut Batch<'_>, key: &Sek, scope: &Digest32, state: &State) -> Result<()> {
    let id = match batch.last_segment_id(scope, KIND)? {
        Some(last) => last.checked_add(1).ok_or_else(bad)?,
        None => 1,
    };
    put_at(batch, key, scope, id, state)
}

/// Durably accept a person's public request under current authorization: the caller owes it
/// in the same step. A request for exactly the interval of one already saved and not paused is
/// that request (its id is returned and nothing is written). Refused, displacing nothing, while
/// this node keeps [`PUBLIC_REQUESTS`].
pub(crate) fn owe_public(
    context: &Context,
    request: RequestId,
    binding: Binding,
    bounds: Bounds,
) -> Result<RequestId> {
    bounds.validate()?;
    let key = key(context)?;
    let scope = public_scope(context.node);
    let mut batch = context.store().batch()?;
    authorize_in(&batch, context, binding)?;
    let saved = public_in(&batch, key, &scope)?;
    if let Some((_, same)) = saved.iter().find(|(_, state)| {
        state.binding.room == binding.room
            && state.private.is_none()
            && state.bounds == bounds
            && state.progress != Progress::Paused
    }) {
        return Ok(same.request);
    }
    if saved.iter().any(|(_, state)| state.request == request) {
        return Err(invalid("history request ID must be fresh"));
    }
    if saved.len() >= PUBLIC_REQUESTS {
        return Err(invalid(
            "this node already keeps 64 older-history requests; cancel one first",
        ));
    }
    let state = State {
        scope,
        request,
        binding,
        bounds,
        remaining: bounds.entries,
        body: None,
        cursor: None,
        admitted: None,
        private: None,
        legacy: None,
        progress: Progress::Pending,
        serial: 1,
        cleanup: None,
    };
    save_public(&mut batch, key, &scope, &state)?;
    context.check()?;
    batch.commit()?;
    Ok(request)
}

/// Durably accept a person's private archive request under current authorization: its
/// original donor, Drive grant and bounds (the donor incarnation is `bounds.head`), owed by the
/// caller in the same step to that donor's connection only. A request for exactly the interval
/// of one already saved for the same donor and not paused is that request. Refused, displacing
/// nothing, while this node keeps [`PUBLIC_REQUESTS`].
pub(crate) fn owe_private(
    context: &Context,
    request: RequestId,
    binding: Binding,
    bounds: Bounds,
    plan: PrivatePlan,
) -> Result<RequestId> {
    bounds.validate()?;
    plan.validate(bounds)?;
    if plan.inventory_done
        || binding.audience != plan.donor
        || plan.scoped.as_ref().is_some_and(|scoped| {
            plan.grant != binding.grant
                || scoped
                    .before
                    .is_some_and(|before| before.epoch != binding.epoch)
                || scoped_head(binding, plan.donor, scoped) != bounds.head
        })
    {
        return Err(bad());
    }
    let key = key(context)?;
    let scope = public_scope(context.node);
    let mut batch = context.store().batch()?;
    authorize_in(&batch, context, binding)?;
    let saved = public_in(&batch, key, &scope)?;
    if let Some((_, same)) = saved.iter().find(|(_, state)| {
        state.binding.room == binding.room
            && state.bounds == bounds
            && state
                .private
                .as_ref()
                .is_some_and(|held| held.donor == plan.donor && held.grant == plan.grant)
            && state.progress != Progress::Paused
    }) {
        return Ok(same.request);
    }
    if saved.iter().any(|(_, state)| state.request == request) {
        return Err(invalid("history request ID must be fresh"));
    }
    if saved.len() >= PUBLIC_REQUESTS {
        return Err(invalid(
            "this node already keeps 64 older-history requests; cancel one first",
        ));
    }
    let state = State {
        scope,
        request,
        binding,
        bounds,
        remaining: bounds.entries,
        body: None,
        cursor: None,
        admitted: None,
        private: Some(plan),
        legacy: None,
        progress: Progress::Pending,
        serial: 1,
        cleanup: None,
    };
    save_public(&mut batch, key, &scope, &state)?;
    context.check()?;
    batch.commit()?;
    Ok(request)
}

/// Every saved public request, oldest first. Reading authorizes nothing: the caller owes a
/// request again only under its current binding.
pub(crate) fn public_requests(context: &Context) -> Result<Vec<Public>> {
    let key = key(context)?;
    let batch = context.store().batch()?;
    Ok(public_in(&batch, key, &public_scope(context.node))?
        .iter()
        .map(|(_, state)| Public::of(state))
        .collect())
}

/// The saved request `request` now stands at `progress` with `remaining` left: Complete and
/// Cancelled end its record; Paused keeps it until an explicit Resume. Its bounds and binding are
/// never changed here. Returns whether the record existed.
pub(crate) fn settle_public(
    context: &Context,
    request: RequestId,
    progress: Progress,
    remaining: usize,
) -> Result<bool> {
    let key = key(context)?;
    let scope = public_scope(context.node);
    let mut batch = context.store().batch()?;
    let Some((id, mut state)) = public_in(&batch, key, &scope)?
        .into_iter()
        .find(|(_, state)| state.request == request)
    else {
        return Ok(false);
    };
    if progress.terminal() {
        batch.delete_segment(&scope, KIND, id)?;
    } else {
        state.serial = next_serial(state.serial)?;
        state.progress = progress;
        state.remaining = remaining.min(state.bounds.entries);
        put_at(&mut batch, key, &scope, id, &state)?;
    }
    context.check()?;
    batch.commit()?;
    Ok(true)
}

/// An explicit Resume of a saved public request under current authority: the same request and
/// original bounds, owed again under `binding`, which must name the record's room, instance and
/// epoch (only the authorization nonce may be current rather than the saved one).
pub(crate) fn resume_public(
    context: &Context,
    request: RequestId,
    binding: Binding,
) -> Result<Public> {
    let key = key(context)?;
    let scope = public_scope(context.node);
    let mut batch = context.store().batch()?;
    authorize_in(&batch, context, binding)?;
    let Some((id, mut state)) = public_in(&batch, key, &scope)?
        .into_iter()
        .find(|(_, state)| state.request == request)
    else {
        return Err(invalid("no such saved history request"));
    };
    if state.binding.room != binding.room
        || state.binding.instance != binding.instance
        || state.binding.epoch != binding.epoch
        || state.binding.audience != binding.audience
    {
        return Err(invalid(
            "history demand authority changed or operation ended",
        ));
    }
    state.binding = binding;
    state.serial = next_serial(state.serial)?;
    state.progress = Progress::Pending;
    put_at(&mut batch, key, &scope, id, &state)?;
    context.check()?;
    batch.commit()?;
    Ok(Public::of(&state))
}

/// A public or private request an earlier build saved in the node's one archive slot joins the
/// saved set unchanged (request, binding, original bounds, what remains, a private request's
/// plan), and the slot's record is cancelled in the same transaction with any body it staged
/// scheduled for bounded reclamation ([`reclaim_precharged`]). A request whose admitted entry is
/// still being recovered locally, a legacy one, or one already ended stays where it is. Returns
/// the request moved.
pub(crate) fn migrate_public_slot(context: &Context) -> Result<Option<RequestId>> {
    if context.slot != Slot::Archive {
        return Ok(None);
    }
    let key = key(context)?;
    let slot = scope(context);
    let public = public_scope(context.node);
    let mut batch = context.store().batch()?;
    let Some(mut state) = load(&batch, key, &slot)? else {
        return Ok(None);
    };
    if state.legacy.is_some()
        || state.admitted.is_some()
        || state.cleanup.is_some()
        || state.progress.terminal()
    {
        return Ok(None);
    }
    let saved = public_in(&batch, key, &public)?;
    if saved.len() >= PUBLIC_REQUESTS || saved.iter().any(|(_, s)| s.request == state.request) {
        return Ok(None);
    }
    let moved = State {
        scope: public,
        request: state.request,
        binding: state.binding,
        bounds: state.bounds,
        remaining: state.remaining,
        body: None,
        cursor: None,
        admitted: None,
        private: state.private.clone(),
        legacy: None,
        progress: if state.progress == Progress::Paused {
            Progress::Paused
        } else {
            Progress::Pending
        },
        serial: 1,
        cleanup: None,
    };
    save_public(&mut batch, key, &public, &moved)?;
    state.serial = next_serial(state.serial)?;
    state.progress = Progress::Cancelled;
    schedule_cleanup(&mut state);
    put(&mut batch, key, &slot, &state)?;
    context.check()?;
    batch.commit()?;
    Ok(Some(moved.request))
}

/// First fence demand atomically; bounded reclamation is separate and never starts peer traffic.
pub fn cancel(context: &Context, request: RequestId, job: &Job) -> Result<()> {
    let charge = AdmissionCharge::reserve(job)?;
    cancel_precharged(context, request, &charge)
}

/// Cancel using an already-accounted state workspace; no allocation admission occurs here.
pub(crate) fn cancel_precharged(
    context: &Context,
    request: RequestId,
    _charge: &AdmissionCharge,
) -> Result<()> {
    let key = key(context)?;
    let scope = scope(context);
    let mut batch = context.store().batch()?;
    let mut state = load(&batch, key, &scope)?.ok_or_else(|| invalid("no history demand"))?;
    if state.request != request {
        return Err(invalid("history request ID changed"));
    }
    if state.progress.terminal() {
        return Ok(());
    }
    state.serial = next_serial(state.serial)?;
    state.progress = Progress::Cancelled;
    state.admitted = None;
    schedule_cleanup(&mut state);
    put(&mut batch, key, &scope, &state)?;
    commit_context(batch, context)
}

/// Commit the exact local cancellation and return capability-bound cleanup ownership. Lifecycle
/// cancellation immediately before commit still refuses; cancellation observed after a successful
/// commit cannot change the durable outcome into an error.
pub(crate) fn cancel_owned_precharged(
    context: &Context,
    request: RequestId,
    _charge: &AdmissionCharge,
) -> Result<LocalCancelOutcome> {
    let key = key(context)?;
    let scope = scope(context);
    let mut batch = context.store().batch()?;
    let mut state = load(&batch, key, &scope)?.ok_or_else(|| invalid("no history demand"))?;
    if state.request != request {
        return Err(invalid("history request ID changed"));
    }
    let binding = state.binding;
    let committed = || CommittedCancel {
        node: context.node,
        scope,
        request,
        binding,
    };
    match state.progress {
        Progress::Cancelled => {
            return Ok(LocalCancelOutcome::AlreadyCancelled(Box::new(committed())));
        }
        Progress::Complete => return Ok(LocalCancelOutcome::AlreadyComplete),
        _ => {}
    }
    state.serial = next_serial(state.serial)?;
    state.progress = Progress::Cancelled;
    state.admitted = None;
    schedule_cleanup(&mut state);
    put(&mut batch, key, &scope, &state)?;
    // Preserve the lifecycle fence until the commit's linearization point. A later observation
    // cannot truthfully deny the committed result.
    context.check()?;
    batch.commit()?;
    Ok(LocalCancelOutcome::NewlyCancelled(Box::new(committed())))
}

/// Reclaim one bounded slice owned by an exact durable Cancelled capability. The retained Context
/// keeps the key and secret-work lease alive, but postcommit lifecycle cancellation cannot revoke
/// deletion of this exact request. Missing or replaced state is never recreated.
pub(crate) fn reclaim_committed(
    context: &Context,
    committed: &CommittedCancel,
    _charge: &AdmissionCharge,
) -> Result<CommittedReclaim> {
    if context.node != committed.node || context.scope != committed.scope {
        return Err(invalid("history cancellation owner changed"));
    }
    let key = &context.key;
    let mut batch = context.store().batch()?;
    let Some(mut state) = load(&batch, key, &committed.scope)? else {
        return Ok(CommittedReclaim::Superseded);
    };
    if state.request != committed.request
        || state.binding != committed.binding
        || state.progress != Progress::Cancelled
    {
        return Ok(CommittedReclaim::Superseded);
    }
    let Some(mut cleanup) = state.cleanup else {
        return Ok(CommittedReclaim::Complete);
    };
    let end = cleanup.last.min(cleanup.next + RECLAIM_ROWS - 1);
    for page in cleanup.next..=end {
        batch.delete_segment(&committed.scope, KIND, page)?;
    }
    cleanup.next = end + 1;
    state.cleanup = (cleanup.next <= cleanup.last).then_some(cleanup);
    put(&mut batch, key, &committed.scope, &state)?;
    batch.commit()?;
    Ok(if state.cleanup.is_none() {
        CommittedReclaim::Complete
    } else {
        CommittedReclaim::More
    })
}

/// At most 14 page deletes plus one header write (also <=1 MiB). New start waits for true.
/// Safe after restart for cancelled/completed staging: reclamation does not authorize any sync.
pub fn reclaim(context: &Context, request: RequestId, job: &Job) -> Result<bool> {
    let charge = AdmissionCharge::reserve(job)?;
    reclaim_precharged(context, request, &charge)
}

/// Reclaim one bounded slice using an already-accounted state workspace.
pub(crate) fn reclaim_precharged(
    context: &Context,
    request: RequestId,
    _charge: &AdmissionCharge,
) -> Result<bool> {
    let key = key(context)?;
    let scope = scope(context);
    let mut batch = context.store().batch()?;
    let mut state = load(&batch, key, &scope)?.ok_or_else(|| invalid("no history demand"))?;
    if state.request != request {
        return Err(invalid("history request ID changed"));
    }
    let Some(mut cleanup) = state.cleanup else {
        return Ok(true);
    };
    let end = cleanup.last.min(cleanup.next + RECLAIM_ROWS - 1);
    for page in cleanup.next..=end {
        batch.delete_segment(&scope, KIND, page)?;
    }
    cleanup.next = end + 1;
    state.cleanup = (cleanup.next <= cleanup.last).then_some(cleanup);
    put(&mut batch, key, &scope, &state)?;
    commit_context(batch, context)?;
    Ok(state.cleanup.is_none())
}
