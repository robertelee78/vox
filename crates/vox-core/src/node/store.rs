//! The node's persistent store (ADR-016 §"Persistence: redb, sealed segments,
//! XDG layout").
//!
//! One `redb` file per profile. The API is **typed to sealed artifacts**: the only
//! things that can be written are ADR-010 [`SealedSegment`]s (log pages, plaintext
//! cache pages, indices, key material — each sealed under the channel SEK by
//! [`crate::atrest::store::seal_segment`] *before* it reaches here) and
//! [`SekWrap`]s (the double-locked SEK). The store therefore never holds plaintext
//! or a raw key, which is the ADR-010 at-rest property expressed as a type
//! signature rather than a convention.
//!
//! ## Tables
//! - `segments`: `(channel_id, kind, segment_id) → canonical SealedSegment bytes`
//! - `small_segments`: the same keys and seals, for values up to 1,024 bytes
//! - `sek_wraps`: `channel_id → canonical SekWrap bytes`
//! - `meta`: public node facts, schema version and completed room packing
//!
//! Version-1 stores remain readable from either segment table. New writes choose
//! one table and delete the other copy in the same transaction; opened rooms move
//! legacy small rows in bounded transactions. The first such write advances the
//! schema marker atomically, so an older binary refuses rather than omitting rows.
//!
//! (The `rendezvous` table is M14's.)
//!
//! ## Transactions
//! Single writes are one transaction each (committed and durable on return).
//! [`Store::batch`] groups several writes into one atomic transaction — a log
//! append and the chain-state advance it implies must land together or not at all.
//! `redb` has one writer at a time; the `Node` actor is that writer.
//!
//! ## Space
//! Deleting (TTL pruning) does not shrink the file; compaction does, and
//! the node schedules it after pruning (ADR-016 §Consequences).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use redb::{
    Database, ReadOnlyDatabase, ReadableDatabase, ReadableTable, StorageBackend, TableDefinition,
};

use crate::atrest::sek::SekWrap;
use crate::atrest::store::{
    sealed_segment_from_slice, sealed_segment_to_vec, SealedSegment, SegmentKind,
};
use crate::error::{Error, Result};
use crate::hash::Digest32;

/// The newest on-disk schema this build writes; version 1 remains readable.
pub const SCHEMA_VERSION: u32 = 2;

type SegmentKey = (Digest32, u8, u64);
const SEGMENTS: TableDefinition<SegmentKey, &[u8]> = TableDefinition::new("segments");
const SMALL_SEGMENTS: TableDefinition<SegmentKey, &[u8]> = TableDefinition::new("small_segments");
const SMALL_SEGMENT_BYTES: usize = 1024;

fn small_segment(bytes: usize) -> bool {
    #[cfg(feature = "test-knobs")]
    if super::computer::fx28_mutant("small-rows-mixed") {
        return false;
    }
    bytes <= SMALL_SEGMENT_BYTES
}
const SEK_WRAPS: TableDefinition<Digest32, &[u8]> = TableDefinition::new("sek_wraps");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const META_SCHEMA: &str = "schema_version";

// The file grows by a quarter and commits trim a quarter free at its end; give back only excess
// above that slack.
const MIN_COMPACTION_RECLAIM_BYTES: u64 = 64 * 1024 * 1024;

// One give-back move step copies at most this many bytes of pages, unless its first group (a
// page and the parents rewritten with it) alone is larger, as a leaf holding one value over
// 16 MiB is. Choosing the pages still walks every table page, so a step's time grows with the
// store's pages. A mitigation (RG-13 fix2), adopted after one post waited 12.7 s on a 2.75 GB
// store after a restart, before any cap; no measured run fails without it.
const GIVE_BACK_STEP_BYTES: u64 = 16 * 1024 * 1024;

/// What one give-back pass left: file and held bytes, its commits, how long it took, the
/// longest commit writers waited for, the most bytes one move step copied, and the retired
/// bytes it left for reads to release.
struct GaveBack {
    file: u64,
    held: u64,
    steps: u32,
    took: std::time::Duration,
    longest: std::time::Duration,
    largest_move: u64,
    waiting: u64,
}

/// What a store file is and holds, measured under the writer: the file's length, the bytes it
/// holds (allocated, less pages committed transactions retired), those retired bytes, and the
/// free bytes at its end.
#[derive(Clone, Copy)]
struct Measured {
    file: u64,
    held: u64,
    retired: u64,
    free_at_end: u64,
}

/// What `vox status` says of a store: what it holds, and whether it is giving space back or
/// waits for reads to end to go on (RG-13). It never waits for the store's writer (RG-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreSpace {
    /// Bytes the store holds: allocated, less pages committed transactions retired. `None`
    /// until the store has measured them.
    pub held_bytes: Option<u64>,
    /// `held_bytes` was measured for this answer. Otherwise a write held the store, and it is
    /// the store's last measure: at a give-back step or an earlier answer.
    pub held_now: bool,
    /// A give-back pass is started and not finished.
    pub giving_back: bool,
    /// A pass stopped where reads still see the pages it retired; their end resumes it.
    pub waiting_for_reads: bool,
}

/// A store's give-back passes (RG-13). Every read of the store shares it: a pass that finds
/// pages it retired still seen by reads records which reads those are, and the end of the
/// oldest open one of them resumes it. A commit frees retired pages only up to the oldest open
/// read, so no other read's end frees a page: a pass it resumed would only commit again. No
/// timer and no fixed number of commits.
#[derive(Default)]
struct GiveBack {
    now: Mutex<GiveBackNow>,
    /// Counts each time a pass began to wait; a read keeps the count it began under, so only
    /// reads begun before the wait resume it.
    waits: AtomicU64,
    /// One pass at a time; a pass asked for meanwhile sets `again` and the running one repeats.
    pass: Mutex<()>,
    again: AtomicBool,
    /// The reads open now, each by the order it began in.
    open: Mutex<OpenReads>,
    /// Set by the first pass, which always starts from the shared store on the daemon's
    /// runtime: a read may end on any thread, and the pass it resumes runs on that runtime.
    store: std::sync::OnceLock<(std::sync::Weak<Store>, tokio::runtime::Handle)>,
}

#[derive(Default)]
struct GiveBackNow {
    /// Passes started (or resumed) and not finished.
    passes: u32,
    /// The `waits` count of the wait reads may end, while a pass waits for them.
    waiting: Option<u64>,
    /// The oldest open read, begun after that count, ended while the pass waited.
    missed: bool,
    /// What the store held when it last measured, under its writer.
    held: Option<u64>,
}

impl GiveBack {
    fn now(&self) -> MutexGuard<'_, GiveBackNow> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open(&self) -> MutexGuard<'_, OpenReads> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for the reads begun until now. Set before the pass's last trim, so a read that ends
    /// after that trim freed what it could always finds it set.
    fn wait_for_reads(&self) -> u64 {
        let wait = self.waits.fetch_add(1, Ordering::SeqCst);
        let mut now = self.now();
        now.waiting = Some(wait);
        now.missed = false;
        wait
    }

    /// The last trim left retired pages. Reads begun after `wait` may see some of them: one
    /// begun before a commit (an ordinary post, or that trim itself) retired pages it sees.
    /// Wait for every read begun until now, which includes each read that can still see one;
    /// or, when one of those later reads already ended (after the trim, perhaps, so its pages
    /// are still retired), `false`: wait and trim again. `true` too when a read the pass waited
    /// for ended and resumed it.
    fn wait_again(&self, wait: u64) -> bool {
        let mut now = self.now();
        #[cfg(feature = "test-knobs")]
        if super::computer::fx28_mutant("rg13-no-rewait") {
            return true;
        }
        if now.waiting != Some(wait) {
            return true;
        }
        if now.missed {
            return false;
        }
        now.waiting = Some(self.waits.fetch_add(1, Ordering::SeqCst));
        true
    }

    fn stop_waiting(&self, wait: u64) {
        let mut now = self.now();
        if now.waiting == Some(wait) {
            now.waiting = None;
        }
    }

    /// The read begun under `began`, `order`th, ended: when it was the oldest open read of the
    /// handle open now and a pass waits for it, resume the pass.
    fn read_ended(&self, began: u64, order: u64) {
        if !self.open().end(order) {
            return;
        }
        let resume = {
            let mut now = self.now();
            match now.waiting {
                Some(wait) if began <= wait => {
                    #[cfg(feature = "test-knobs")]
                    if super::computer::fx28_mutant("rg13-no-resume") {
                        return;
                    }
                    now.waiting = None;
                    now.passes += 1;
                    Some(wait)
                }
                Some(_) => {
                    now.missed = true;
                    None
                }
                None => None,
            }
        };
        if let Some(wait) = resume {
            if let Some((store, runtime)) = self.store.get() {
                if let Some(store) = store.upgrade() {
                    Store::spawn_give_back(store, runtime);
                    return;
                }
            }
            let mut now = self.now();
            now.passes -= 1;
            now.waiting.get_or_insert(wait);
        }
    }
}

/// The reads of a store open now. They begin one at a time under this, so the order they began
/// in is the order of the store versions they see. A read of a handle the store has since
/// replaced (`rewrite_fresh_locked`, `make_writable`, `finish_replacement`) sees another file,
/// whose pages no pass gives back: it neither resumes a pass nor holds back the reads of the
/// handle open now, the first of which is the oldest.
#[derive(Default)]
struct OpenReads {
    next: u64,
    /// The order of the first read of the handle open now.
    since: u64,
    open: std::collections::BTreeSet<u64>,
}

impl OpenReads {
    fn begin(&mut self) -> u64 {
        let order = self.next;
        self.next += 1;
        self.open.insert(order);
        order
    }

    /// Whether the read that ended was the oldest open read of the handle open now.
    fn end(&mut self, order: u64) -> bool {
        let oldest = self.open.range(self.since..).next() == Some(&order);
        self.open.remove(&order);
        oldest
    }

    /// The store installed another handle, under its handle lock: reads begun from now on are
    /// its reads.
    fn new_handle(&mut self) {
        self.since = self.next;
    }
}

/// The end of one read of a store; see [`GiveBack`].
struct ReadEnd {
    give_back: Arc<GiveBack>,
    began: u64,
    order: u64,
}

impl Drop for ReadEnd {
    fn drop(&mut self) {
        self.give_back.read_ended(self.began, self.order);
    }
}

/// Successful store-backend flush calls across this process, including opening, recovery and
/// rewrite files. Count the completed I/O, not transactions classified as durable.
static FULL_FLUSHES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn full_flushes() -> u64 {
    FULL_FLUSHES.load(Ordering::Relaxed)
}

/// Preserve redb's native file and locking behavior, observing only successful sync_data calls,
/// and the failure that latched the file (`IoFault`).
#[derive(Debug)]
struct FlushObservedBackend(redb::backends::FileBackend, IoFault);

/// The I/O failure that latched a database handle, as the OS said it. redb latches a handle on a
/// failed write, resize, sync, length or read, and refuses every later write on it with only
/// "Previous I/O error", so whichever writer comes next would otherwise name the latch and not its
/// cause: a full disk is said as a full disk by every refused write, whichever write met it
/// (`Cached::write_refused`). redb's latch hands its cause over itself, at its transition
/// (`StorageBackend::latched`, a Vox hunk in `vendor/redb`): not a best-effort write's failure,
/// which does not latch, nor a read failing after the latch.
type IoFault = Arc<std::sync::OnceLock<String>>;

impl StorageBackend for FlushObservedBackend {
    fn len(&self) -> std::io::Result<u64> {
        self.0.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
        self.0.read(offset, out)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.0.set_len(len)
    }

    fn sync_data(&self) -> std::io::Result<()> {
        self.0.sync_data()?;
        FULL_FLUSHES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.0.write(offset, data)
    }

    fn close(&self) -> std::io::Result<()> {
        self.0.close()
    }

    fn latched(&self, error: &std::io::Error) {
        let _ = self.1.set(error.to_string());
    }

    fn try_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<bool, redb::BackendError> {
        self.0.try_lock_range(start, end)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<bool, redb::BackendError> {
        self.0.try_lock_shared_range(start, end)
    }

    fn lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<(), redb::BackendError> {
        self.0.lock_range(start, end)
    }

    fn lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<(), redb::BackendError> {
        self.0.lock_shared_range(start, end)
    }

    fn unlock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<(), redb::BackendError> {
        self.0.unlock_range(start, end)
    }

    fn query_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<bool, redb::BackendError> {
        self.0.query_lock_range(start, end)
    }
}

/// Cache credits are shared by all stores in this process, including temporary rewrite
/// handles. Exhaustion opens another database uncached; it never refuses a node or waits.
/// These are redb cache limits, not a bound on transaction scratch or process memory.
const DATABASE_CACHE_BYTES: usize = 32 * 1024 * 1024;
const ALL_DATABASE_CACHE_BYTES: usize = 256 * 1024 * 1024;
static DATABASE_CACHE_USED: AtomicUsize = AtomicUsize::new(0);

struct DatabaseCacheLease(usize);

impl DatabaseCacheLease {
    fn reserve() -> Self {
        let reserved = DATABASE_CACHE_USED
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(DATABASE_CACHE_BYTES)
                    .filter(|next| *next <= ALL_DATABASE_CACHE_BYTES)
            })
            .is_ok();
        Self(if reserved { DATABASE_CACHE_BYTES } else { 0 })
    }
}

impl Drop for DatabaseCacheLease {
    fn drop(&mut self) {
        DATABASE_CACHE_USED.fetch_sub(self.0, Ordering::Relaxed);
    }
}

/// Non-owning observation of the final profile database/transaction and directory guard release.
#[derive(Clone)]
pub(crate) struct ProfileClosed(Arc<ProfileClosure>);

struct ProfileClosure {
    closed: AtomicBool,
    changed: Arc<tokio::sync::Notify>,
}

impl ProfileClosed {
    pub(crate) async fn wait(self) {
        let mut changed = Box::pin(Arc::clone(&self.0.changed).notified_owned());
        changed.as_mut().enable();
        if !self.0.closed.load(Ordering::Acquire) {
            changed.await;
        }
    }
}

/// Every database and owned transaction retains this guard. Its observer retains no file.
struct ProfileOwner {
    lock: Option<std::fs::File>,
    closure: Arc<ProfileClosure>,
}

impl Drop for ProfileOwner {
    fn drop(&mut self) {
        // Cached drops its inner database/transaction first. The actual directory guard is
        // released before publishing completion, including when the last owner is a Snapshot.
        drop(self.lock.take());
        self.closure.closed.store(true, Ordering::Release);
        self.closure.changed.notify_waiters();
    }
}

/// Private redb ownership adapter. Transactions can outlive the database handle that made
/// them: Snapshot does, and a reopen can overlap a read. Every such owner keeps the same
/// lease. Field order frees redb's owner before returning its last cache credits.
struct Cached<T> {
    inner: T,
    /// Keep Database::drop from closing the backend while an owned transaction still reads it.
    database: Option<Arc<Database>>,
    cache: Arc<DatabaseCacheLease>,
    profile: Option<Arc<ProfileOwner>>,
    /// A read's end, after `inner` has ended it: it may resume a waiting give-back pass.
    read_end: Option<ReadEnd>,
    /// A writable handle's latching I/O failure (`IoFault`); none for anything else.
    fault: Option<IoFault>,
}

impl<T> std::ops::Deref for Cached<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> std::ops::DerefMut for Cached<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl Cached<Arc<Database>> {
    fn begin_read(
        &self,
    ) -> std::result::Result<Cached<redb::ReadTransaction>, redb::TransactionError> {
        Ok(Cached {
            inner: self.inner.begin_read()?,
            database: Some(Arc::clone(&self.inner)),
            cache: Arc::clone(&self.cache),
            profile: self.profile.clone(),
            read_end: None,
            fault: None,
        })
    }

    fn begin_write(
        &self,
    ) -> std::result::Result<Cached<redb::WriteTransaction>, redb::TransactionError> {
        Ok(Cached {
            inner: self.inner.begin_write()?,
            database: Some(Arc::clone(&self.inner)),
            cache: Arc::clone(&self.cache),
            profile: self.profile.clone(),
            read_end: None,
            fault: None,
        })
    }

    /// [`storage`] for a write this handle refused: one refused because an I/O failure latched
    /// the handle names that failure (a full disk stays a full disk, whichever write met it),
    /// not only the latch.
    fn write_refused(&self, op: &'static str) -> impl FnOnce(redb::TransactionError) -> Error + '_ {
        move |error| {
            let cause = match &error {
                redb::TransactionError::Storage(redb::StorageError::PreviousIo) => {
                    self.fault.as_ref().and_then(|fault| fault.get().cloned())
                }
                _ => None,
            };
            match cause {
                Some(cause) => storage(op)(format!(
                    "{cause} (an earlier I/O failed; no write is taken until the store recovers)"
                )),
                None => storage(op)(error),
            }
        }
    }
}

impl Cached<ReadOnlyDatabase> {
    fn begin_read(
        &self,
    ) -> std::result::Result<Cached<redb::ReadTransaction>, redb::TransactionError> {
        Ok(Cached {
            inner: self.inner.begin_read()?,
            database: None,
            cache: Arc::clone(&self.cache),
            profile: self.profile.clone(),
            read_end: None,
            fault: None,
        })
    }
}

impl Cached<redb::WriteTransaction> {
    fn commit(self) -> std::result::Result<(), redb::CommitError> {
        let Self {
            inner,
            database,
            cache,
            profile,
            ..
        } = self;
        let result = inner.commit();
        drop(database);
        drop(cache);
        drop(profile);
        result
    }

    fn set_durability(
        &mut self,
        durability: redb::Durability,
    ) -> std::result::Result<(), redb::SetDurabilityError> {
        self.inner.set_durability(durability)
    }
}

fn database_builder() -> (redb::Builder, Arc<DatabaseCacheLease>) {
    let cache = Arc::new(DatabaseCacheLease::reserve());
    let mut builder = redb::Builder::new();
    // redb supports zero cache bytes; the file and its transactions remain usable.
    builder.set_cache_size(cache.0);
    (builder, cache)
}

fn open_database(path: &Path) -> std::result::Result<Cached<Arc<Database>>, redb::DatabaseError> {
    let (builder, cache) = database_builder();
    // Match Builder::create's non-truncating open and native backend exactly.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let fault = IoFault::default();
    let backend = FlushObservedBackend(redb::backends::FileBackend::new(file)?, Arc::clone(&fault));
    Ok(Cached {
        inner: Arc::new(builder.create_with_backend(backend)?),
        database: None,
        cache,
        profile: None,
        read_end: None,
        fault: Some(fault),
    })
}

fn open_read_only_database(
    path: &Path,
) -> std::result::Result<Cached<ReadOnlyDatabase>, redb::DatabaseError> {
    let (builder, cache) = database_builder();
    Ok(Cached {
        inner: builder.open_read_only(path)?,
        database: None,
        cache,
        profile: None,
        read_end: None,
        fault: None,
    })
}

// Segment codes 6 and 7 (an anchor's ciphertext copy of a room, ADR-023 decision 6) are retired
// and never reused.

/// Stable on-disk code for a [`SegmentKind`] (part of the key; never reordered).
const fn kind_code(kind: SegmentKind) -> u8 {
    match kind {
        SegmentKind::LogDb => 1,
        SegmentKind::PlaintextCache => 2,
        SegmentKind::Index => 3,
        SegmentKind::KeyMaterial => 4,
        SegmentKind::PrekeyRing => 5,
        // The keyring is not stored as a segment (it is a sealed blob in `meta`,
        // because it belongs to no channel), but a kind must map to a stable code
        // or this match stops being exhaustive.
        SegmentKind::Trust => 8,
        SegmentKind::SessionClassification => 9,
        SegmentKind::PrivateSession => 10,
        SegmentKind::EntryIndex => 11,
        SegmentKind::ProvisionalLog => 12,
        SegmentKind::SessionIndex => 14,
        SegmentKind::GovernanceIndex => 15,
        SegmentKind::SessionIngress => 13,
        SegmentKind::SessionAttention => 16,
        SegmentKind::HistoryDemand => 17,
        SegmentKind::ReceiverReleases => 18,
        SegmentKind::ReceiverStates => 19,
        SegmentKind::OwnHistoricalKeys => 20,
        SegmentKind::PrivateControl => 21,
    }
}

fn storage<E: std::fmt::Display>(op: &'static str) -> impl FnOnce(E) -> Error {
    move |e| {
        let mut detail = e.to_string();
        if detail.contains("No space left on device") {
            detail.insert_str(0, "the disk is full; free disk space: ");
        }
        Error::Storage { op, detail }
    }
}

#[derive(Debug)]
struct ReceivedOwner {
    room: Digest32,
}

/// One exact flow's latest received transaction. Pointer identity distinguishes concurrent lanes,
/// including two lanes in the same room. A durable commit covers every transaction through its
/// own identity, so independent debts can be settled without lending ownership between flows.
struct PendingReceived {
    owner: Arc<ReceivedOwner>,
    through: u64,
}

struct Epochs {
    /// Identity for every transaction. Exhaustion is rejected before commit, never after it.
    next_transaction: u64,
    durable_through: u64,
    pending: Vec<PendingReceived>,
    /// Semantic receipts retain exact flow/transaction owners across room lock and reopen.
    received_authors: BTreeMap<(Digest32, Digest32), Vec<ReceivedDebt>>,
    /// A database replacement whose directory entry has not
    /// yet been synced. This debt survives reopen or directory-sync failure and gates every
    /// later write and acknowledgement until the exact replacement becomes durable.
    replacement: bool,
    replacement_generation: u64,
    replacement_completed: u64,
    durable_changed: tokio::sync::watch::Sender<(u64, u64)>,
}

impl Default for Epochs {
    fn default() -> Self {
        Self {
            next_transaction: 0,
            durable_through: 0,
            pending: Vec::new(),
            received_authors: BTreeMap::new(),
            replacement: false,
            replacement_generation: 0,
            replacement_completed: 0,
            durable_changed: tokio::sync::watch::channel((0, 0)).0,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ReceivedSettlement {
    pub(crate) debt: Option<ReceivedDebt>,
    pub(crate) replacement_pending: bool,
    replacement: u64,
    changed: tokio::sync::watch::Receiver<(u64, u64)>,
}

impl ReceivedSettlement {
    pub(crate) async fn settled(mut self) {
        loop {
            let (through, replacement) = *self.changed.borrow_and_update();
            if self
                .debt
                .as_ref()
                .is_none_or(|debt| through >= debt.through)
                && replacement >= self.replacement
            {
                return;
            }
            if self.changed.changed().await.is_err() {
                return;
            }
        }
    }
}

/// An exact room/flow/transaction durability obligation. A stale token is a no-op; it can never
/// adopt a later flow's bytes merely because both use the same store.
#[derive(Debug, Clone)]
pub(crate) struct ReceivedDebt {
    owner: Arc<ReceivedOwner>,
    through: u64,
}

/// Shared ownership of the Received commits made by one bounded flow. Clones belong to that
/// flow's receiver handoffs only. A successful partial turn carries this owner forward; a final,
/// failed or retired turn fences and settles exactly its transactions.
#[derive(Debug, Clone)]
pub(crate) struct ReceivedFlow {
    owner: Arc<ReceivedOwner>,
}

impl ReceivedFlow {
    pub(crate) fn new(room: Digest32) -> Self {
        Self {
            owner: Arc::new(ReceivedOwner { room }),
        }
    }

    /// Run one complete synchronous received publication under this exact flow. Nested store
    /// batches inherit the owner, so post-publication cursor/index writes cannot flush or orphan
    /// the entry's debt.
    pub(crate) fn scope<T>(&self, body: impl FnOnce() -> T) -> T {
        RECEIVED_SCOPE.with(|scope| scope.borrow_mut().push(self.clone()));
        struct Pop;
        impl Drop for Pop {
            fn drop(&mut self) {
                RECEIVED_SCOPE.with(|scope| {
                    scope.borrow_mut().pop();
                });
            }
        }
        let _pop = Pop;
        body()
    }

    fn current() -> Option<Self> {
        RECEIVED_SCOPE.with(|scope| scope.borrow().last().cloned())
    }

    pub(crate) fn debt(&self, store: &Store) -> Result<Option<ReceivedDebt>> {
        store.received_debt(self)
    }
}

thread_local! {
    static RECEIVED_SCOPE: std::cell::RefCell<Vec<ReceivedFlow>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// What a [`Batch`] holds, which decides how it commits (ADR-038 FX-30). Only what a person
/// would lose is flushed to disk: a node's own entries, consent, trust, keys, Session records
/// and the format marker, received or own. Derived state (indexes, render caches, cursors,
/// verifier contexts, held positions, sweeps) commits without a flush and is rebuilt after a
/// crash from the entries, the proofs and the peers. Any other received entry commits without a
/// flush too, and reaches disk with the next durable commit, before this node acknowledges
/// holding it through the exact [`ReceivedDebt`] which created it. So does received governance
/// history this node is catching up on (ADR-054 Amendment 5), at most 64 commits at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Nothing said: flushed, as every commit was before FX-30. The safe default.
    Unsaid,
    /// Holds something of the ruled set: flushed, whatever else was said of the batch.
    Ruled,
    /// Derived state only: committed in memory, carried by the next flush.
    Derived,
    /// A received entry outside the ruled set, with the derived state that admitted it.
    Received,
}

/// The profile store.
pub struct Store {
    db: RwLock<Backing>,
    path: PathBuf,
    opened_directory: super::paths::FileIdentity,
    opened_file: Mutex<super::paths::FileIdentity>,
    /// The store's one writer (ADR-038 FX-30): every write transaction is begun, committed and
    /// its received ownership moved while this is held, so the commit's visibility and its mark are one
    /// step to every other holder. redb admits one writer at a time anyway; this names it.
    writer: Mutex<Epochs>,
    /// `Epochs::next_transaction` as of the last commit, readable without the writer.
    committed_transaction: AtomicU64,
    /// One agreement settlement may wait for this store's physical writer at a time.
    agreement_settlement: Arc<tokio::sync::Semaphore>,
    /// The profile directory's lock, when this store is a profile's (V210-100). Declared after
    /// `db` so it is released only after the database is closed: the store goes with its last
    /// handle, and the lock with it — never before, which let a vox waiting for the lock open a
    /// store the other was still closing and be refused.
    profile_owner: Option<Arc<ProfileOwner>>,
    /// Its give-back passes, shared with its reads (RG-13).
    give_back: Arc<GiveBack>,
    /// Per room: what committed batches changed of its history since the room last took it,
    /// for the room's in-memory record of what it holds (`channel::held_history`).
    history_touched: Mutex<BTreeMap<Digest32, HistoryTouched>>,
    #[cfg(feature = "authority-candidate")]
    pub(crate) fence_pins: Mutex<super::channel::fence_store::Pins>,
    /// The emission fence (ADR-056 D-5): an output that may expire or lose its authority takes
    /// it shared around its check and one non-blocking write poll (`sessionstream::write_checked`),
    /// and a batch takes it exclusive only around the instant its commit becomes visible with
    /// what the commit publishes ([`Batch::publish_retention`]), so no poll straddles a commit:
    /// a removal, a trust withdrawal or a retention change. A room's closing takes it exclusive
    /// too (`ChannelState::revoke_retention`).
    /// Not the writer: a long store operation (a give-back pass waiting for reads to end) never
    /// takes it. Lock order: the writer, then this; an emitter takes this alone, never the
    /// writer, and holds it across no await.
    emission: Arc<RwLock<()>>,
}

/// What committed batches changed of one room's history: every author whose heads, coverage or
/// positions changed, with those positions; or, after a rebuilt index, everything.
#[derive(Debug, Default)]
pub(crate) struct HistoryTouched {
    pub(crate) all: bool,
    pub(crate) authors: BTreeMap<Digest32, BTreeSet<u64>>,
}

impl HistoryTouched {
    fn merge(&mut self, other: Self) {
        self.all |= other.all;
        for (author, positions) in other.authors {
            self.authors.entry(author).or_default().extend(positions);
        }
    }
}

/// How the store's file is open.
///
/// **Read-only until the identity is unlocked.** Opening a redb file writable writes to it —
/// its header and allocator state change on open and on close even if no transaction commits —
/// and a profile used to be opened writable the moment a node started, before any passphrase
/// was tried. So a command refused for a wrong passphrase had already written the profile,
/// changing its bytes and mtime (found 2026-09-25, on a real profile). A locked profile only
/// needs to read its public facts; it becomes writable in [`Store::make_writable`], which
/// `Profile::unlock` calls once the passphrase has been proved.
///
/// The single-writer rule is unchanged: a read-only open of a file some process holds open
/// for writing is refused just as a second writable open is, as [`Error::ProfileBusy`].
enum Backing {
    Writable(Cached<Arc<Database>>),
    ReadOnly(Cached<ReadOnlyDatabase>),
    /// Only between releasing the read-only handle and taking the writable one.
    Closed,
}

impl Backing {
    fn begin_read(&self) -> Result<Cached<redb::ReadTransaction>> {
        match self {
            Backing::Writable(db) => db.begin_read().map_err(storage("begin read")),
            Backing::ReadOnly(db) => db.begin_read().map_err(storage("begin read")),
            Backing::Closed => Err(Error::Storage {
                op: "begin read",
                detail: "the store is being reopened".into(),
            }),
        }
    }
}

/// redb names the busy case precisely; do not lose that by flattening it into a generic
/// storage failure. A profile that is merely *busy* is not a profile that is broken, and only
/// the caller can say what to do about it.
fn open_error(path: &Path, e: redb::DatabaseError) -> Error {
    if matches!(e, redb::DatabaseError::DatabaseAlreadyOpen) {
        Error::ProfileBusy
    } else {
        let action = match &e {
            redb::DatabaseError::Storage(redb::StorageError::Io(error))
                if error.kind() == std::io::ErrorKind::StorageFull =>
            {
                "the disk is full; free disk space and try again"
            }
            redb::DatabaseError::Storage(redb::StorageError::Io(error))
                if error.kind() != std::io::ErrorKind::InvalidData =>
            {
                "check the file's permissions and the disk, then try again"
            }
            _ => "restore it from a backup, or move it aside to start a new node",
        };
        Error::Storage {
            op: "open",
            detail: format!(
                "the store could not be read at {}: {e}; {action}",
                path.display()
            ),
        }
    }
}

impl Store {
    /// What committed batches changed of `room`'s history since the last take.
    pub(crate) fn take_history_touched(&self, room: &Digest32) -> HistoryTouched {
        let mut touched = self
            .history_touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        touched.remove(room).unwrap_or_default()
    }

    /// Positions a reader found changed without a batch of its own (a body's lifetime ended).
    pub(crate) fn touch_history(&self, room: Digest32, author: Digest32, positions: BTreeSet<u64>) {
        let mut touched = self
            .history_touched
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        touched.entry(room).or_default().merge(HistoryTouched {
            all: false,
            authors: BTreeMap::from([(author, positions)]),
        });
    }

    /// Open (creating if absent) the store at `path` **writable**, set the file to `0600`, and
    /// initialize or verify the schema version. A file this build cannot read
    /// (garbage, or a newer schema) is a [`Error::Storage`], never a panic.
    pub fn open(path: &Path) -> Result<Self> {
        let db = open_database(path).map_err(|error| open_error(path, error))?;
        super::paths::set_private_file_mode(path)?;
        let store = Self {
            db: RwLock::new(Backing::Writable(db)),
            path: path.to_owned(),
            opened_directory: super::paths::FileIdentity::of(
                path.parent().unwrap_or(Path::new(".")),
            )?,
            opened_file: Mutex::new(super::paths::FileIdentity::of(path)?),
            writer: Mutex::new(Epochs::default()),
            committed_transaction: AtomicU64::new(0),
            agreement_settlement: Arc::new(tokio::sync::Semaphore::new(1)),
            profile_owner: None,
            give_back: Arc::default(),
            history_touched: Mutex::default(),
            #[cfg(feature = "authority-candidate")]
            fence_pins: Mutex::default(),
            emission: Arc::default(),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an existing store **read-only**, writing nothing to it, for a profile whose
    /// identity is still locked — see `Backing`. It becomes writable with
    /// [`Self::make_writable`].
    ///
    /// Only a library recovery request permits a writable open before unlock: redb repairs
    /// its own committed state, without initializing Vox tables. Missing public facts are
    /// refused; the profile compares them with the unlocked vault before Vox writes.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let backing = match open_read_only_database(path) {
            Ok(db) => Backing::ReadOnly(db),
            Err(redb::DatabaseError::RepairAborted) => {
                Backing::Writable(open_database(path).map_err(|error| open_error(path, error))?)
            }
            Err(error) => return Err(open_error(path, error)),
        };
        let store = Self {
            db: RwLock::new(backing),
            path: path.to_owned(),
            opened_directory: super::paths::FileIdentity::of(
                path.parent().unwrap_or(Path::new(".")),
            )?,
            opened_file: Mutex::new(super::paths::FileIdentity::of(path)?),
            writer: Mutex::new(Epochs::default()),
            committed_transaction: AtomicU64::new(0),
            agreement_settlement: Arc::new(tokio::sync::Semaphore::new(1)),
            profile_owner: None,
            give_back: Arc::default(),
            history_touched: Mutex::default(),
            #[cfg(feature = "authority-candidate")]
            fence_pins: Mutex::default(),
            emission: Arc::default(),
        };
        if store.schema_is_current()? {
            Ok(store)
        } else {
            Err(Error::Storage {
                op: "read schema",
                detail: format!("the store could not be read at {}: its schema or tables are missing; no Vox state was written; restore it from a backup, or move it aside to start a new node", path.display()),
            })
        }
    }

    /// Keep `lock` (the profile directory's) for as long as this store is open, releasing it only
    /// after the database is closed (V210-100).
    #[must_use]
    pub fn keep_lock(mut self, lock: std::fs::File) -> Self {
        let owner = Arc::new(ProfileOwner {
            lock: Some(lock),
            closure: Arc::new(ProfileClosure {
                closed: AtomicBool::new(false),
                changed: Arc::new(tokio::sync::Notify::new()),
            }),
        });
        match self.db.get_mut().unwrap_or_else(PoisonError::into_inner) {
            Backing::Writable(db) => db.profile = Some(Arc::clone(&owner)),
            Backing::ReadOnly(db) => db.profile = Some(Arc::clone(&owner)),
            Backing::Closed => {}
        }
        self.profile_owner = Some(owner);
        self
    }

    pub(crate) fn profile_closed(&self) -> Option<ProfileClosed> {
        self.profile_owner
            .as_ref()
            .map(|owner| ProfileClosed(Arc::clone(&owner.closure)))
    }

    fn keep_profile<T>(&self, mut db: Cached<T>) -> Cached<T> {
        db.profile = self.profile_owner.clone();
        db
    }

    /// Re-save the room's sealed state durably, without replaying the failed operation.
    /// redb 4.3 latches native I/O failures and refuses every subsequent write. For that
    /// specific latch, reconstruct all readable live rows on a fresh inode instead.
    /// Old read transactions keep their original MVCC owner. Any unreadable row
    /// aborts reconstruction without replacing the original store.
    pub fn resave_room_after_write_failure(&self, channel: &Digest32) -> Result<()> {
        // Keep one lock order for every writer, including `rewrite_fresh`: writer before db.
        // Taking the read snapshot first would let a rewrite hold `writer` while waiting for
        // this `db` read, and this recovery wait for `writer` in the other direction.
        let mut epochs = self.writer()?;
        let backing = self.db.read().unwrap_or_else(PoisonError::into_inner);
        let Backing::Writable(db) = &*backing else {
            return Err(Error::Storage {
                op: "recover room",
                detail: "the store is read-only until the identity is unlocked".into(),
            });
        };
        let original = db.begin_read().map_err(storage("retry read"))?;
        let txn = match db.begin_write() {
            Ok(txn) => txn,
            Err(redb::TransactionError::Storage(redb::StorageError::PreviousIo)) => {
                drop(original);
                drop(backing);
                return self.rewrite_fresh_locked(&mut epochs);
            }
            Err(error) => return Err(storage("retry write")(error)),
        };
        {
            for definition in [SEGMENTS, SMALL_SEGMENTS] {
                let Some(saved) = source_table(&original, definition, "retry read segments")?
                else {
                    continue;
                };
                let mut writable = txn
                    .open_table(definition)
                    .map_err(storage("retry write segments"))?;
                let lo: SegmentKey = (*channel, 0, 0);
                let hi: SegmentKey = (*channel, u8::MAX, u64::MAX);
                for row in saved
                    .range(lo..=hi)
                    .map_err(storage("retry room segments"))?
                {
                    let (key, value) = row.map_err(storage("retry room segment"))?;
                    writable
                        .insert(key.value(), value.value())
                        .map_err(storage("retry save segment"))?;
                }
            }
            let wraps = original
                .open_table(SEK_WRAPS)
                .map_err(storage("retry read room wrap"))?;
            if let Some(wrap) = wraps
                .get(*channel)
                .map_err(storage("retry read room wrap"))?
            {
                txn.open_table(SEK_WRAPS)
                    .map_err(storage("retry write room wrap"))?
                    .insert(*channel, wrap.value())
                    .map_err(storage("retry save room wrap"))?;
            }
        }
        self.commit_flushed(txn, &mut epochs, "retry commit room")
    }

    /// Reopen a read-only store writable; a no-op for one that already is.
    ///
    /// # Errors
    /// [`Error::ProfileBusy`] if another process took the profile in between, or a storage
    /// error — in which case the store stays readable as it was.
    pub fn make_writable(&self) -> Result<()> {
        self.verify_location()?;
        let mut backing = self.db.write().unwrap_or_else(PoisonError::into_inner);
        if matches!(*backing, Backing::Writable(_)) {
            return Ok(());
        }
        // The read-only handle is released first: redb refuses a writable open of a file this
        // process still holds open.
        drop(std::mem::replace(&mut *backing, Backing::Closed));
        self.give_back.open().new_handle();
        match open_database(&self.path) {
            Ok(db) => {
                super::paths::set_private_file_mode(&self.path)?;
                *backing = Backing::Writable(self.keep_profile(db));
                Ok(())
            }
            Err(e) => {
                if let Ok(db) = open_read_only_database(&self.path) {
                    *backing = Backing::ReadOnly(self.keep_profile(db));
                }
                Err(open_error(&self.path, e))
            }
        }
    }

    /// Rewrite the store into a **new file** holding only its live rows, and put that file in
    /// place of this one (V210-40, #214).
    ///
    /// redb is copy-on-write: a row replaced in a transaction leaves its old page in the file
    /// until the space is reused, and compaction moves pages without clearing what they leave
    /// behind. So after the node-wide blobs are re-sealed, the old seals, which a quantum
    /// adversary can open from the public key, are still in `store.redb`. A fresh database
    /// written from the live rows never contains them. The new file is written beside the old
    /// one, made durable, then renamed over it (an atomic replace); a crash before the rename
    /// leaves the old store whole. redb keeps no journal or WAL beside the file, so there is
    /// nothing else to replace. What the filesystem keeps of the old file's freed blocks is
    /// beyond any file-level rewrite; disk encryption covers that.
    ///
    /// # Errors
    /// The store is not writable, or the new file cannot be written or put in place. The old
    /// backing stays installed until the durable replacement has been successfully renamed.
    pub fn rewrite_fresh(&self) -> Result<()> {
        // A write transaction can outlive the `db` guard that created it (`Cached` above).
        // Serialize the complete snapshot and replacement with every such transaction, or one
        // can commit to the old inode after the snapshot and disappear at the rename.
        let mut epochs = self.writer()?;
        self.rewrite_fresh_locked(&mut epochs)
    }

    /// The caller owns the writer; never recursively acquire it during recovery.
    fn rewrite_fresh_locked(&self, epochs: &mut Epochs) -> Result<()> {
        self.verify_location()?;
        // The writer excludes every competing replacement. The owned read transaction
        // retains its database/cache/profile without holding the backing lock through I/O.
        let r = {
            let backing = self.db.read().unwrap_or_else(PoisonError::into_inner);
            let Backing::Writable(old) = &*backing else {
                return Err(Error::Storage {
                    op: "rewrite store",
                    detail: "the store is not open for writing".to_owned(),
                });
            };
            old.begin_read().map_err(storage("begin read"))?
        };
        let mut fresh_path = self.path.clone().into_os_string();
        fresh_path.push(".rewrite");
        let fresh_path = PathBuf::from(fresh_path);
        let _ = std::fs::remove_file(&fresh_path);
        let copied = (|| -> Result<Cached<Arc<Database>>> {
            let fresh =
                open_database(&fresh_path).map_err(|error| open_error(&fresh_path, error))?;
            super::paths::set_private_file_mode(&fresh_path)?;
            let w = fresh.begin_write().map_err(storage("begin write"))?;
            {
                for definition in [SEGMENTS, SMALL_SEGMENTS] {
                    if let Some(from) = source_table(&r, definition, "open segments")? {
                        let mut to = w.open_table(definition).map_err(storage("open segments"))?;
                        for item in from.iter().map_err(storage("iterate segments"))? {
                            let (k, v) = item.map_err(storage("iterate segments"))?;
                            to.insert(k.value(), v.value())
                                .map_err(storage("write segment"))?;
                        }
                    }
                }
                if let Some(from) = source_table(&r, SEK_WRAPS, "open sek_wraps")? {
                    let mut to = w.open_table(SEK_WRAPS).map_err(storage("open sek_wraps"))?;
                    for item in from.iter().map_err(storage("iterate sek_wraps"))? {
                        let (k, v) = item.map_err(storage("iterate sek_wraps"))?;
                        to.insert(k.value(), v.value())
                            .map_err(storage("write sek wrap"))?;
                    }
                }
                if let Some(from) = source_table(&r, META, "open meta")? {
                    let mut to = w.open_table(META).map_err(storage("open meta"))?;
                    for item in from.iter().map_err(storage("iterate meta"))? {
                        let (k, v) = item.map_err(storage("iterate meta"))?;
                        to.insert(k.value(), v.value())
                            .map_err(storage("write meta"))?;
                    }
                }
            }
            w.commit().map_err(storage("commit"))?;
            Ok(fresh)
        })();
        let fresh = match copied {
            Ok(fresh) => fresh,
            Err(error) => {
                self.verify_location()?;
                let _ = std::fs::remove_file(&fresh_path);
                return Err(error);
            }
        };
        let replacement_generation =
            epochs
                .replacement_generation
                .checked_add(1)
                .ok_or(Error::Storage {
                    op: "replace store",
                    detail: "store replacement generation exhausted".into(),
                })?;
        self.verify_location()?;
        // Both handles remain open across rename, each on its own inode.
        let install = std::fs::rename(&fresh_path, &self.path).map_err(|error| Error::Path {
            op: "replace store",
            detail: format!("{}: {error}", self.path.display()),
        });
        if let Err(error) = install {
            let _ = std::fs::remove_file(&fresh_path);
            return Err(error);
        }
        *self
            .opened_file
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = super::paths::FileIdentity::of(&self.path)?;
        // Rename has installed the new inode, but it is not durable until its directory is
        // synced. Record that exact debt before directory sync. A failed sync leaves the
        // new backing writable, but gates later writes and acknowledgements on this exact
        // replacement becoming durable.
        epochs.replacement = true;
        epochs.replacement_generation = replacement_generation;
        let mut backing = self.db.write().unwrap_or_else(PoisonError::into_inner);
        *backing = Backing::Writable(self.keep_profile(fresh));
        self.give_back.open().new_handle();
        drop(backing);
        self.finish_replacement(epochs)?;
        Ok(())
    }

    /// Finish an installed store replacement before any later write can hide its directory-sync
    /// debt. Returns whether this call made the replacement durable (and therefore flushed its
    /// captured received debt).
    fn finish_replacement(&self, epochs: &mut Epochs) -> Result<bool> {
        if !epochs.replacement {
            return Ok(false);
        }
        self.verify_location()?;
        {
            let mut backing = self.db.write().unwrap_or_else(PoisonError::into_inner);
            if matches!(*backing, Backing::Closed) {
                *backing = Backing::Writable(self.keep_profile(
                    open_database(&self.path).map_err(|error| open_error(&self.path, error))?,
                ));
                self.give_back.open().new_handle();
                super::paths::set_private_file_mode(&self.path)?;
            }
            if !matches!(*backing, Backing::Writable(_)) {
                return Err(Error::Storage {
                    op: "finish store replacement",
                    detail: "the installed store is not open for writing".into(),
                });
            }
        }
        // Clear the debt only after the directory entry is durable. If this fails, every later
        // writer and every pending-received acknowledgement comes back through this exact step.
        super::paths::sync_dir(&self.path)?;
        epochs.replacement = false;
        epochs.replacement_completed = epochs.replacement_generation;
        Self::settle_durable_through(epochs, epochs.next_transaction);
        Ok(true)
    }

    fn verify_location(&self) -> Result<()> {
        super::paths::verify_profile_directory(
            self.path.parent().unwrap_or(Path::new(".")),
            Some(self.opened_directory),
        )?;
        let opened = *self
            .opened_file
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if super::paths::FileIdentity::of(&self.path).ok() != Some(opened) {
            let node = self
                .path
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .unwrap_or("<node>");
            let unlock = vox_text::shell::command(&["vox", "node", "unlock", "--", node]);
            return Err(Error::Path {
                op: "write the opened store",
                detail: format!(
                    "store {} is gone or replaced; nothing was written; run `vox daemon --restart`, then `{unlock}`",
                    self.path.display()
                ),
            });
        }
        Ok(())
    }

    /// Begin a read transaction on whichever handle is open. Its end may resume a give-back
    /// pass that waits for it: the count is taken before the read begins, and the read begins
    /// in its order among the open reads ([`OpenReads`]).
    fn begin_read(&self) -> Result<Cached<redb::ReadTransaction>> {
        let began = self.give_back.waits.load(Ordering::SeqCst);
        let db = self.db.read().unwrap_or_else(PoisonError::into_inner);
        let mut open = self.give_back.open();
        let mut txn = db.begin_read()?;
        let order = open.begin();
        drop(open);
        drop(db);
        txn.read_end = Some(ReadEnd {
            give_back: Arc::clone(&self.give_back),
            began,
            order,
        });
        Ok(txn)
    }

    /// Begin a write transaction, holding the store's writer — refused, writing nothing, while
    /// the store is read-only.
    fn writer(&self) -> Result<MutexGuard<'_, Epochs>> {
        let mut epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.verify_location()?;
        self.finish_replacement(&mut epochs)?;
        Ok(epochs)
    }

    /// The emission fence: shared around an output's check and one write poll, exclusive
    /// around a commit's visibility or a room's closing (see the field's account of its lock
    /// order).
    pub(crate) fn emission(&self) -> &Arc<RwLock<()>> {
        &self.emission
    }

    /// Serialize one nonblocking irreversible publication step with commit.
    /// The closure must never await or start another Store write.
    pub(crate) fn with_publication_fence<T>(&self, step: impl FnOnce() -> Result<T>) -> Result<T> {
        let _writer = self.writer()?;
        step()
    }

    fn begin_write(&self) -> Result<(MutexGuard<'_, Epochs>, Cached<redb::WriteTransaction>)> {
        let epochs = self.writer()?;
        match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
            Backing::Writable(db) => Ok((
                epochs,
                db.begin_write().map_err(db.write_refused("begin write"))?,
            )),
            Backing::ReadOnly(_) | Backing::Closed => Err(Error::Storage {
                op: "begin write",
                detail: "the store is read-only until the identity is unlocked".into(),
            }),
        }
    }

    fn init_schema(&self) -> Result<()> {
        // **Read first; write only a store that needs it.** This used to open a write
        // transaction and commit it on every open, schema present or not — and every one-shot
        // verb opens the store before the identity passphrase is tried, so a command refused
        // for a wrong passphrase had already committed a write to the profile, changing its
        // bytes and mtime (found 2026-09-25, on a real profile). A store whose tables exist and
        // whose schema matches needs nothing written, so nothing is. The file lock that makes a
        // second process on the profile a `ProfileBusy` is taken by `Database::create`, not by
        // this transaction, so the single-writer rule is unchanged.
        if self.schema_is_current()? {
            return Ok(());
        }
        let (mut epochs, txn) = self.begin_write()?;
        {
            let mut meta = txn.open_table(META).map_err(storage("open meta"))?;
            // Ensure the other tables exist so readers never see "table missing".
            txn.open_table(SEGMENTS).map_err(storage("open segments"))?;
            txn.open_table(SEK_WRAPS)
                .map_err(storage("open sek_wraps"))?;
            // Copy the stored version out before any mutable use of the table.
            let found: Option<[u8; 4]> =
                match meta.get(META_SCHEMA).map_err(storage("read schema"))? {
                    None => None,
                    Some(v) => Some(v.value().try_into().map_err(|_| Error::Storage {
                        op: "read schema",
                        detail: "schema version is not 4 bytes".into(),
                    })?),
                };
            match found {
                None => {
                    txn.open_table(SMALL_SEGMENTS)
                        .map_err(storage("open small segments"))?;
                    meta.insert(META_SCHEMA, SCHEMA_VERSION.to_be_bytes().as_slice())
                        .map_err(storage("write schema"))?;
                }
                Some(bytes) => {
                    let found = u32::from_be_bytes(bytes);
                    if !matches!(found, 1 | SCHEMA_VERSION) {
                        return Err(Error::Storage {
                            op: "schema check",
                            detail: format!(
                                "on-disk schema {found}, this build reads {SCHEMA_VERSION}"
                            ),
                        });
                    }
                }
            }
        }
        self.commit_flushed(txn, &mut epochs, "commit")
    }

    /// Whether every table exists and the stored schema is this build's — a store that needs
    /// no write to be opened. A schema from another build is an error here, as it is below.
    fn schema_is_current(&self) -> Result<bool> {
        let txn = self.begin_read()?;
        let (Ok(meta), Ok(_), Ok(_)) = (
            txn.open_table(META),
            txn.open_table(SEGMENTS),
            txn.open_table(SEK_WRAPS),
        ) else {
            // A table that does not exist yet is what the write path creates.
            return Ok(false);
        };
        let Some(v) = meta.get(META_SCHEMA).map_err(storage("read schema"))? else {
            return Ok(false);
        };
        let bytes: [u8; 4] = v.value().try_into().map_err(|_| Error::Storage {
            op: "read schema",
            detail: "schema version is not 4 bytes".into(),
        })?;
        let found = u32::from_be_bytes(bytes);
        if !matches!(found, 1 | SCHEMA_VERSION) {
            return Err(Error::Storage {
                op: "schema check",
                detail: format!("on-disk schema {found}, this build reads {SCHEMA_VERSION}"),
            });
        }
        if found == SCHEMA_VERSION {
            txn.open_table(SMALL_SEGMENTS)
                .map_err(storage("open small segments"))?;
        }
        Ok(true)
    }

    /// The stored schema version (1 until the first small-row write on an old store).
    pub fn schema_version(&self) -> Result<u32> {
        let txn = self.begin_read()?;
        let meta = txn.open_table(META).map_err(storage("open meta"))?;
        let v = meta
            .get(META_SCHEMA)
            .map_err(storage("read schema"))?
            .ok_or(Error::Storage {
                op: "read schema",
                detail: "missing".into(),
            })?;
        let bytes: [u8; 4] = v.value().try_into().map_err(|_| Error::Storage {
            op: "read schema",
            detail: "schema version is not 4 bytes".into(),
        })?;
        Ok(u32::from_be_bytes(bytes))
    }

    /// Write one sealed segment (its own durable transaction).
    pub fn put_segment(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        seg: &SealedSegment,
    ) -> Result<()> {
        let mut b = self.batch()?;
        // This convenience writes durable state. Say so explicitly because a call made while a
        // receive flow owns the thread-local batch scope must not silently inherit Received.
        b.ruled();
        b.put_segment(channel, kind, id, seg)?;
        b.commit()
    }

    /// Write one sealed segment of derived state, its own transaction, without a flush
    /// ([`Batch::derived`]; ADR-038 FX-30).
    pub fn put_segment_derived(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        seg: &SealedSegment,
    ) -> Result<()> {
        let mut b = self.batch()?;
        b.derived();
        b.put_segment(channel, kind, id, seg)?;
        b.commit()
    }

    /// Hold one read snapshot across a paged lookup, including its final log entry.
    pub(crate) fn snapshot(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            txn: self.begin_read()?,
        })
    }

    /// Read one sealed segment.
    pub fn get_segment(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<SealedSegment>> {
        let txn = self.begin_read()?;
        let mixed = txn.open_table(SEGMENTS).map_err(storage("open segments"))?;
        let small = source_table(&txn, SMALL_SEGMENTS, "open small segments")?;
        segment_from_tables(
            &mixed,
            small.as_ref(),
            (*channel, kind_code(kind), id),
            None,
        )
    }

    /// Read just an immutable sealed object's nonce under the caller's emission fence.
    /// The database value and ciphertext stay borrowed, including for large policy states.
    pub(crate) fn get_segment_nonce(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<[u8; crate::atrest::sek::NONCE_LEN]>> {
        let txn = self.begin_read()?;
        let mixed = txn.open_table(SEGMENTS).map_err(storage("open segments"))?;
        let small = source_table(&txn, SMALL_SEGMENTS, "open small segments")?;
        for table in small.as_ref().into_iter().chain(std::iter::once(&mixed)) {
            if let Some(value) = table
                .get((*channel, kind_code(kind), id))
                .map_err(storage("read segment"))?
            {
                return crate::atrest::store::sealed_segment_parts(value.value())
                    .map(|(nonce, _)| Some(nonce));
            }
        }
        Ok(None)
    }

    /// Every sealed segment of `kind` in `channel`, ordered by id ascending.
    pub fn segments(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
    ) -> Result<Vec<(u64, SealedSegment)>> {
        let mut out = Vec::new();
        self.visit_segments(channel, kind, |id, segment| {
            out.push((id, segment));
            Ok(())
        })?;
        Ok(out)
    }

    /// Visit sealed segments in ascending id order from one consistent read snapshot.
    ///
    /// Only the current segment is decoded here; the visitor decides what it retains. The
    /// transaction stays open through the synchronous visit, without a whole-room ciphertext
    /// collection. Any read, decode or visitor error stops the visit and is returned unchanged.
    pub fn visit_segments(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        mut visit: impl FnMut(u64, SealedSegment) -> Result<()>,
    ) -> Result<()> {
        let txn = self.begin_read()?;
        let mixed = txn.open_table(SEGMENTS).map_err(storage("open segments"))?;
        let small = source_table(&txn, SMALL_SEGMENTS, "open small segments")?;
        let lo: SegmentKey = (*channel, kind_code(kind), 0);
        let hi: SegmentKey = (*channel, kind_code(kind), u64::MAX);
        let mut legacy = mixed.range(lo..=hi).map_err(storage("range segments"))?;
        let mut packed = small
            .as_ref()
            .map(|table| table.range(lo..=hi))
            .transpose()
            .map_err(storage("range small segments"))?;
        let mut a = legacy
            .next()
            .transpose()
            .map_err(storage("iterate segments"))?;
        let mut b = packed
            .as_mut()
            .and_then(Iterator::next)
            .transpose()
            .map_err(storage("iterate small segments"))?;
        while a.is_some() || b.is_some() {
            if let Some((key, value)) = b.take_if(|(key, _)| {
                a.as_ref()
                    .is_none_or(|(other, _)| key.value() <= other.value())
            }) {
                let id = key.value().2;
                visit(id, sealed_segment_from_slice(value.value())?)?;
                if a.as_ref().is_some_and(|(key, _)| key.value().2 == id) {
                    a = legacy
                        .next()
                        .transpose()
                        .map_err(storage("iterate segments"))?;
                }
                b = packed
                    .as_mut()
                    .and_then(Iterator::next)
                    .transpose()
                    .map_err(storage("iterate small segments"))?;
            } else if let Some((key, value)) = a.take() {
                visit(key.value().2, sealed_segment_from_slice(value.value())?)?;
                a = legacy
                    .next()
                    .transpose()
                    .map_err(storage("iterate segments"))?;
            }
        }
        Ok(())
    }

    /// Delete one sealed segment; returns whether it existed.
    pub fn delete_segment(&self, channel: &Digest32, kind: SegmentKind, id: u64) -> Result<bool> {
        let mut b = self.batch()?;
        let existed = b.delete_segment(channel, kind, id)?;
        b.commit()?;
        Ok(existed)
    }

    /// Delete one sealed segment of derived state without a flush ([`Batch::derived`]).
    pub fn delete_segment_derived(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<bool> {
        let mut b = self.batch()?;
        b.derived();
        let existed = b.delete_segment(channel, kind, id)?;
        b.commit()?;
        Ok(existed)
    }

    /// Delete **everything this store holds of one channel** (a room left or ended, V030-08): every
    /// sealed segment of every kind and its SEK wrap, in one durable transaction. Returns how
    /// many rows went. The freed pages still hold the old bytes until the space is reused; a
    /// caller that must leave none follows with [`Store::rewrite_fresh`].
    pub fn purge_channel(&self, channel: &Digest32) -> Result<usize> {
        let mut batch = self.batch()?;
        let gone = batch.purge_channel(channel)?;
        batch.commit()?;
        Ok(gone)
    }

    /// Persist a channel's double-locked SEK wrap (its own durable transaction).
    pub fn put_sek_wrap(&self, channel: &Digest32, wrap: &SekWrap) -> Result<()> {
        let mut b = self.batch()?;
        b.put_sek_wrap(channel, wrap)?;
        b.commit()
    }

    /// Read a channel's SEK wrap.
    pub fn get_sek_wrap(&self, channel: &Digest32) -> Result<Option<SekWrap>> {
        let txn = self.begin_read()?;
        let t = txn
            .open_table(SEK_WRAPS)
            .map_err(storage("open sek_wraps"))?;
        match t.get(*channel).map_err(storage("read sek wrap"))? {
            None => Ok(None),
            Some(v) => SekWrap::from_canonical_slice(v.value()).map(Some),
        }
    }

    /// Every channel that has a SEK wrap, in key order.
    pub fn channels(&self) -> Result<Vec<Digest32>> {
        let txn = self.begin_read()?;
        let t = txn
            .open_table(SEK_WRAPS)
            .map_err(storage("open sek_wraps"))?;
        let mut out = Vec::new();
        for item in t.iter().map_err(storage("iterate sek_wraps"))? {
            let (k, _) = item.map_err(storage("iterate sek_wraps"))?;
            out.push(k.value());
        }
        Ok(out)
    }

    /// Write a public metadata entry (its own durable transaction). Meta holds
    /// only public facts (schema version, identity fingerprint, creation time).
    pub fn put_meta(&self, name: &str, value: &[u8]) -> Result<()> {
        self.put_meta_checked(name, value, || Ok(()))
    }

    /// Stage one metadata write, then check its caller-owned condition at the transaction commit
    /// boundary. A refused check drops the transaction without publishing it.
    pub(crate) fn put_meta_checked(
        &self,
        name: &str,
        value: &[u8],
        before_commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let (mut epochs, txn) = self.begin_write()?;
        {
            let mut meta = txn.open_table(META).map_err(storage("open meta"))?;
            meta.insert(name, value).map_err(storage("write meta"))?;
        }
        before_commit()?;
        self.commit_flushed(txn, &mut epochs, "commit")
    }

    /// Read a public metadata entry.
    pub fn get_meta(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let txn = self.begin_read()?;
        let meta = txn.open_table(META).map_err(storage("open meta"))?;
        Ok(meta
            .get(name)
            .map_err(storage("read meta"))?
            .map(|v| v.value().to_vec()))
    }

    /// Copy only a fixed metadata prefix, without allocating the rest of an at-rest value.
    /// Used for an existing sealed record's incarnation nonce, never to authenticate its body.
    pub(crate) fn get_meta_prefix<const N: usize>(&self, name: &str) -> Result<Option<[u8; N]>> {
        let txn = self.begin_read()?;
        let meta = txn.open_table(META).map_err(storage("open meta"))?;
        let value = meta.get(name).map_err(storage("read meta"))?;
        value
            .map(|value| {
                value
                    .value()
                    .get(..N)
                    .ok_or(Error::MalformedAtRest("metadata prefix missing"))?
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("metadata prefix length"))
            })
            .transpose()
    }

    /// Read and replace one metadata entry in **one** write transaction, so two callers cannot
    /// interleave between the read and the write (redb admits one writer at a time). `f` is
    /// given the current value and returns the new one, plus whatever it wants to hand back.
    pub fn update_meta<T>(
        &self,
        name: &str,
        f: impl FnOnce(Option<&[u8]>) -> Result<(Vec<u8>, T)>,
    ) -> Result<T> {
        let (mut epochs, txn) = self.begin_write()?;
        let out = {
            let mut meta = txn.open_table(META).map_err(storage("open meta"))?;
            let current = meta
                .get(name)
                .map_err(storage("read meta"))?
                .map(|v| v.value().to_vec());
            let (next, out) = f(current.as_deref())?;
            meta.insert(name, next.as_slice())
                .map_err(storage("write meta"))?;
            out
        };
        self.commit_flushed(txn, &mut epochs, "commit")?;
        Ok(out)
    }

    /// Begin an atomic multi-write batch. Nothing is visible until
    /// [`Batch::commit`]; a dropped batch writes nothing. It commits flushed to disk unless it
    /// says it holds only derived state ([`Batch::derived`]); received entries outside the
    /// ruled set begin through `Self::received_batch`. A batch that then queues something of the
    /// ruled set is flushed anyway ([`Batch::ruled`]) (ADR-038 FX-30).
    pub fn batch(&self) -> Result<Batch<'_>> {
        if let Some(flow) = ReceivedFlow::current() {
            return self.received_batch(&flow);
        }
        let (epochs, txn) = self.begin_write()?;
        Ok(Batch {
            txn,
            store: self,
            class: Class::Unsaid,
            received_flow: None,
            received_authors: BTreeSet::new(),
            small_schema_checked: false,
            history_touched: BTreeMap::new(),
            segments_written: 0,
            epochs,
            retention: None,
        })
    }

    /// Begin a batch owned by one exact receive flow. Its debt is tracked independently by Arc
    /// identity. Other flows and ordinary writers remain live; if one performs a durable commit,
    /// redb makes every earlier transaction durable and the corresponding debts are retired.
    pub(crate) fn received_batch(&self, flow: &ReceivedFlow) -> Result<Batch<'_>> {
        let epochs = self.writer()?;
        let txn = match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
            Backing::Writable(db) => db
                .begin_write()
                .map_err(db.write_refused("begin received write"))?,
            Backing::ReadOnly(_) | Backing::Closed => {
                return Err(Error::Storage {
                    op: "begin received write",
                    detail: "the store is read-only until the identity is unlocked".into(),
                })
            }
        };
        Ok(Batch {
            txn,
            store: self,
            class: Class::Received,
            received_flow: Some(flow.clone()),
            received_authors: BTreeSet::new(),
            small_schema_checked: false,
            history_touched: BTreeMap::new(),
            segments_written: 0,
            epochs,
            retention: None,
        })
    }

    /// One flushed, empty write transaction: it carries every commit made without a flush since
    /// the last one to disk (redb persists its pending `Durability::None` commits with the next
    /// `Immediate` one; measured 2026-10-21 on redb 4.3.0: 2,000 unflushed commits then one
    /// flush, every row on disk after a SIGKILL). It holds redb's one writer for the whole disk
    /// flush. No measured duration is a correctness bound: FX-31 moves flush latency off paths
    /// that do not depend on it. Nothing to flush costs one `F_FULLFSYNC` all the same, so callers
    /// present an exact `ReceivedDebt` (ADR-038 FX-30).
    ///
    /// # Errors
    /// The transaction cannot be begun or committed.
    pub fn flush(&self) -> Result<()> {
        let mut epochs = self.writer()?;
        if self.finish_replacement(&mut epochs)? {
            return Ok(());
        }
        let txn = match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
            Backing::Writable(db) => db.begin_write().map_err(db.write_refused("begin flush"))?,
            Backing::ReadOnly(_) | Backing::Closed => return Ok(()),
        };
        self.commit_flushed(txn, &mut epochs, "flush")
    }

    /// Capture the exact creating flow's durability debt. Room equality is necessary but never
    /// sufficient: a concurrent lane in the same room has a different Arc owner and cannot be
    /// acknowledged through this capability.
    pub(crate) fn received_debt(&self, flow: &ReceivedFlow) -> Result<Option<ReceivedDebt>> {
        let mut epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.finish_replacement(&mut epochs)?;
        let Some(pending) = epochs.pending.iter().find(|pending| {
            pending.owner.room == flow.owner.room && Arc::ptr_eq(&pending.owner, &flow.owner)
        }) else {
            return Ok(None);
        };
        Ok(Some(ReceivedDebt {
            owner: Arc::clone(&pending.owner),
            through: pending.through,
        }))
    }

    /// Capture only the durable obligations for the exact room and author being advertised.
    pub(crate) fn received_debts_for_author(
        &self,
        room: Digest32,
        author: Digest32,
    ) -> Result<Vec<ReceivedDebt>> {
        let mut epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.finish_replacement(&mut epochs)?;
        Ok(epochs
            .received_authors
            .get(&(room, author))
            .cloned()
            .unwrap_or_default())
    }

    /// Semantic receive owners in one room, for an agreement over its ordered set.
    /// Source-only receive work is deliberately excluded.
    pub(crate) fn agreement_settlement_slot(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.agreement_settlement)
    }

    /// The identity of the last committed transaction: it moves with every commit, so an
    /// operation that read it before and after knows whether anything committed meanwhile.
    pub(crate) fn transaction_identity(&self) -> u64 {
        self.committed_transaction.load(Ordering::Acquire)
    }

    pub(crate) fn received_semantic_debts_for_room(
        &self,
        room: Digest32,
    ) -> (Vec<ReceivedDebt>, bool) {
        let epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let debts = epochs
            .received_authors
            .range((room, [0; 32])..=(room, [u8::MAX; 32]))
            .flat_map(|(_, debts)| debts.iter().cloned())
            .collect();
        (debts, epochs.replacement)
    }

    /// Every receive owner's debt in one room: each flow's latest received transaction not yet
    /// durable, with or without an author an effect associated with it (a source whose effect
    /// is still owed, a body refilled before its effect). An author debt is never outside it:
    /// it is registered in the same commit that sets its flow's debt to that transaction, a
    /// flow's debt only grows, and both leave together once durable
    /// ([`Self::settle_durable_through`]).
    pub(crate) fn received_debts_for_room(&self, room: Digest32) -> Vec<ReceivedDebt> {
        let epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        epochs
            .pending
            .iter()
            .filter(|pending| pending.owner.room == room)
            .map(|pending| ReceivedDebt {
                owner: Arc::clone(&pending.owner),
                through: pending.through,
            })
            .collect()
    }

    /// Capture without attempting fallible replacement completion. The returned watch is
    /// subscribed under the same writer that publishes successful durability changes.
    pub(crate) fn received_settlement(&self, flow: &ReceivedFlow) -> ReceivedSettlement {
        let epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let debt = epochs
            .pending
            .iter()
            .find(|pending| Arc::ptr_eq(&pending.owner, &flow.owner))
            .map(|pending| ReceivedDebt {
                owner: Arc::clone(&pending.owner),
                through: pending.through,
            });
        ReceivedSettlement {
            debt,
            replacement_pending: epochs.replacement,
            replacement: epochs.replacement_generation,
            changed: epochs.durable_changed.subscribe(),
        }
    }

    pub(crate) fn finish_received_replacement(&self) -> Result<()> {
        let mut epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.finish_replacement(&mut epochs)?;
        Ok(())
    }

    /// Flush one exact receive-owned transaction. If another durable commit already covered
    /// it, return without beginning a transaction even when newer debt exists. This is the
    /// ownership boundary that makes an empty/unrelated round write nothing (ADR-038 FX-30).
    ///
    /// # Errors
    /// As [`Self::flush`].
    pub(crate) fn flush_received_through(&self, debt: ReceivedDebt) -> Result<bool> {
        let mut epochs = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.finish_replacement(&mut epochs)?;
        if epochs.durable_through >= debt.through {
            return Ok(false);
        }
        let owned = epochs.pending.iter().any(|pending| {
            Arc::ptr_eq(&pending.owner, &debt.owner) && pending.through >= debt.through
        });
        if !owned {
            return Ok(false);
        }
        let txn = match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
            Backing::Writable(db) => db.begin_write().map_err(db.write_refused("begin flush"))?,
            Backing::ReadOnly(_) | Backing::Closed => {
                return Err(Error::Storage {
                    op: "begin received flush",
                    detail: "received entries are pending but the store is not open for writing"
                        .into(),
                })
            }
        };
        txn.commit().map_err(storage("flush received debt"))?;
        let through = epochs.next_transaction;
        Self::settle_durable_through(&mut epochs, through);
        Ok(true)
    }

    fn settle_durable_through(epochs: &mut Epochs, through: u64) {
        epochs.durable_through = epochs.durable_through.max(through);
        epochs
            .durable_changed
            .send_replace((epochs.durable_through, epochs.replacement_completed));
        epochs
            .pending
            .retain(|pending| pending.through > epochs.durable_through);
        epochs.received_authors.retain(|_, owners| {
            owners.retain(|owner| owner.through > epochs.durable_through);
            !owners.is_empty()
        });
    }

    /// Commit a raw transaction flushed to disk. Admission guarantees that no other receive
    /// owner has pending debt which this commit could accidentally carry.
    fn commit_flushed(
        &self,
        txn: Cached<redb::WriteTransaction>,
        epochs: &mut Epochs,
        op: &'static str,
    ) -> Result<()> {
        txn.commit().map_err(storage(op))?;
        Self::settle_durable_through(epochs, epochs.next_transaction);
        Ok(())
    }

    /// Give space back while the store is shared (RG-13): after a prune (retention, or a private
    /// drive's expiry), once after Ready, and when the oldest open read a pass waits for ends.
    /// While the file exceeds 1.25 times what it holds by 64 MiB, a pass trims the end of the
    /// file, moves the highest pages into the lowest free ones, and trims again. Each step is one
    /// durable commit under the writer: writers wait for one step at a time, reads never wait.
    /// The pass is counted at once, so `vox status` says so before it starts. Best effort: a
    /// failure is logged and the node goes on.
    pub(crate) fn give_back_space(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let _ = self
            .give_back
            .store
            .set((Arc::downgrade(self), runtime.clone()));
        self.give_back.now().passes += 1;
        Self::spawn_give_back(Arc::clone(self), &runtime);
    }

    /// Run one counted pass on a blocking thread of the daemon's runtime.
    fn spawn_give_back(store: Arc<Self>, runtime: &tokio::runtime::Handle) {
        runtime.spawn_blocking(move || {
            store.give_back_passes();
            store.give_back.now().passes -= 1;
        });
    }

    /// One pass at a time: a pass asked for while another runs makes that one run again rather
    /// than wait beside it.
    fn give_back_passes(&self) {
        #[cfg(feature = "test-knobs")]
        if super::computer::fx28_mutant("rg13-no-give-back") {
            return;
        }
        let give_back = &self.give_back;
        loop {
            give_back.again.store(true, Ordering::SeqCst);
            let pass = match give_back.pass.try_lock() {
                Ok(pass) => pass,
                Err(std::sync::TryLockError::Poisoned(pass)) => pass.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return,
            };
            give_back.again.store(false, Ordering::SeqCst);
            self.give_back_pass();
            drop(pass);
            if !give_back.again.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    fn give_back_pass(&self) {
        let node = self
            .path
            .parent()
            .and_then(Path::file_name)
            .map_or_else(|| "<node>".into(), |name| name.to_string_lossy());
        match self.give_back_rounds(|file, held| {
            eprintln!(
                "vox daemon: node {node}: giving back disk space (file {file} bytes, holds {held} bytes)"
            );
        }) {
            Ok(Some(pass)) => eprintln!(
                "vox daemon: node {node}: store file is now {} bytes, holds {} bytes; \
                 {} steps in {} ms; writes waited at most {} ms; one step moved at most {} bytes{}",
                pass.file,
                pass.held,
                pass.steps,
                pass.took.as_millis(),
                pass.longest.as_millis(),
                pass.largest_move,
                if pass.waiting > 0 {
                    format!(
                        "; reads still see {} retired bytes, and giving back goes on when they end",
                        pass.waiting
                    )
                } else {
                    String::new()
                }
            ),
            Ok(None) => {}
            Err(error) => {
                eprintln!("vox daemon: node {node}: store compaction skipped: {error}; continuing");
            }
        }
    }

    /// What the pass left, or `None` when nothing was over the threshold or the store closed.
    ///
    /// Held bytes are allocated pages, metadata trees included, less the data pages committed
    /// transactions retired: a commit frees those only once no open read still sees them. The
    /// invariant: after the last event that frees space, once no read still sees a page a
    /// commit retired, the file is within 1.25 times what it holds plus 64 MiB without any
    /// further trigger. A pass ends within that bound; or waiting for the reads that still see
    /// pages it retired, the end of the oldest of which resumes it ([`GiveBack`]); or when a
    /// move found nothing lower free for the highest pages.
    fn give_back_rounds(&self, notice: impl FnOnce(u64, u64)) -> Result<Option<GaveBack>> {
        let began = std::time::Instant::now();
        let mut steps = 0_u32;
        let mut longest = std::time::Duration::ZERO;
        let mut largest_move = 0_u64;
        let over = |at: &Measured| {
            at.file.saturating_sub(at.held.saturating_add(at.held / 4))
                >= MIN_COMPACTION_RECLAIM_BYTES
        };
        // Under the writer: one durable commit, a trim (`Some(false)`), which first frees what
        // no open read still sees and then gives back the free end, or a move of the highest
        // pages (`Some(true)`); then, before any other writer, what the file is and holds.
        let mut step = |work: Option<bool>| -> Result<Option<Measured>> {
            let mut epochs = self.writer()?;
            let started = std::time::Instant::now();
            if let Some(relocate) = work {
                let mut txn = match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
                    Backing::Writable(db) => db
                        .begin_write()
                        .map_err(db.write_refused("begin give back"))?,
                    Backing::ReadOnly(_) | Backing::Closed => return Ok(None),
                };
                if relocate {
                    let moved = txn
                        .compact_pages_and_trim(GIVE_BACK_STEP_BYTES)
                        .map_err(storage("give back space"))?;
                    largest_move = largest_move.max(moved);
                } else {
                    txn.trim_at_commit();
                }
                self.commit_flushed(txn, &mut epochs, "give back space")?;
                steps += 1;
            }
            let txn = match &*self.db.read().unwrap_or_else(PoisonError::into_inner) {
                Backing::Writable(db) => db
                    .begin_write()
                    .map_err(db.write_refused("measure store"))?,
                Backing::ReadOnly(_) | Backing::Closed => return Ok(None),
            };
            let space = txn.space().map_err(storage("measure store"))?;
            drop(txn);
            let file = std::fs::metadata(&self.path)
                .map_err(storage("measure store file"))?
                .len();
            let held = space.allocated.saturating_sub(space.retired);
            // Published before the writer is released, so a later measure (taken only under
            // the writer) is never overwritten by this older one.
            self.give_back.now().held = Some(held);
            drop(epochs);
            longest = longest.max(started.elapsed());
            Ok(Some(Measured {
                file,
                held,
                retired: space.retired,
                free_at_end: space.free_at_end,
            }))
        };
        let Some(mut now) = step(None)?.filter(|at| over(at)) else {
            self.give_back.now().waiting = None;
            return Ok(None);
        };
        notice(now.file, now.held);
        #[cfg(feature = "test-knobs")]
        if std::env::var_os("VOX_TEST_COMPACT_FAIL").is_some() {
            return Err(Error::Storage {
                op: "compact",
                detail: "compaction fault staged by proof".into(),
            });
        }
        // A trim's last free pass runs after the trim, so what it releases the next trim gives
        // back: trim again while a trim shrinks the file, releases retired pages or frees more
        // of the end. Retired pages left after that are seen by reads. A move is always followed
        // by a trim: the system pages it vacated (and those its commit rewrote) are freed only
        // by the next commit, and no measure counts them until then. A move whose trims gave
        // nothing back found nothing lower.
        let mut trims_progress = true;
        let mut moved = false;
        let mut moved_at = u64::MAX;
        let waiting = loop {
            if !over(&now) {
                break 0;
            }
            if moved || (trims_progress && (now.free_at_end > 0 || now.retired > 0)) {
                let Some(after) = step(Some(false))? else {
                    return Ok(None);
                };
                trims_progress = after.file < now.file
                    || after.retired < now.retired
                    || after.free_at_end > now.free_at_end;
                moved = false;
                now = after;
                continue;
            }
            if now.retired > 0 {
                // Wait for the reads begun until now, before one more trim frees what those
                // that already ended let go: a read ending after it resumes the pass. Reads
                // begun meanwhile are waited for once that trim shows what is left.
                #[cfg(feature = "test-knobs")]
                Self::hold_wait_for_proof("before");
                let wait = self.give_back.wait_for_reads();
                #[cfg(feature = "test-knobs")]
                Self::hold_wait_for_proof("armed");
                let Some(after) = step(Some(false))? else {
                    return Ok(None);
                };
                now = after;
                if now.retired > 0 {
                    if self.give_back.wait_again(wait) {
                        break now.retired;
                    }
                    continue;
                }
                self.give_back.stop_waiting(wait);
                trims_progress = true;
                continue;
            }
            if now.file >= moved_at {
                break 0;
            }
            moved_at = now.file;
            let Some(after) = step(Some(true))? else {
                return Ok(None);
            };
            now = after;
            moved = true;
            // Mutant: the move judged by what its own commit shows, as before RG-13 fix3.
            #[cfg(feature = "test-knobs")]
            if super::computer::fx28_mutant("rg13-no-trim-after-move") {
                moved = false;
                trims_progress = true;
            }
        };
        if waiting == 0 {
            self.give_back.now().waiting = None;
        }
        Ok(Some(GaveBack {
            file: now.file,
            held: now.held,
            steps,
            took: began.elapsed(),
            longest,
            largest_move,
            waiting,
        }))
    }

    /// What `vox status` says of this store, without waiting for its writer (RG-12): measured
    /// now when no writer holds the store, between two steps of a pass, never inside one;
    /// otherwise what it last measured. `None` while it is not open for writing.
    pub(crate) fn space(&self) -> Option<StoreSpace> {
        let mut fresh = None;
        if let Ok(epochs) = self.writer.try_lock() {
            if !epochs.replacement {
                let space = match self.db.try_read().as_deref() {
                    Ok(Backing::Writable(db)) => {
                        db.begin_write().ok().and_then(|txn| txn.space().ok())
                    }
                    Ok(Backing::ReadOnly(_) | Backing::Closed) => return None,
                    Err(_) => None,
                };
                if let Some(space) = space {
                    let held = space.allocated.saturating_sub(space.retired);
                    // Published while the writer is held, as every pass step does.
                    self.give_back.now().held = Some(held);
                    fresh = Some(held);
                }
            }
            drop(epochs);
        }
        let now = self.give_back.now();
        Some(StoreSpace {
            // Measured now: this answer's own measure, never the shared one another
            // measurer may have replaced since.
            held_bytes: fresh.or(now.held),
            held_now: fresh.is_some(),
            giving_back: now.passes > 0,
            waiting_for_reads: now.waiting.is_some(),
        })
    }

    /// Test apparatus (RG-13): while the file `VOX_TEST_HOLD_GIVE_BACK_WAIT_FILE` names exists,
    /// a pass about to wait for reads stops before it begins to wait (`<file>.before` exists)
    /// and again after (`<file>.armed`), each time until that marker is removed.
    #[cfg(feature = "test-knobs")]
    fn hold_wait_for_proof(stage: &str) {
        let Some(path) = std::env::var_os("VOX_TEST_HOLD_GIVE_BACK_WAIT_FILE").map(PathBuf::from)
        else {
            return;
        };
        if !path.exists() {
            return;
        }
        let marker = path.with_extension(stage);
        let _ = std::fs::write(&marker, stage);
        while marker.exists() {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Test apparatus (RG-13): while a file `VOX_TEST_HOLD_STORE_READ_FILE` names exists (a
    /// path list: one held read each), one read of this store stays open, as a pending save's
    /// pinned read does; `<file>.open` exists while it is open. Each time the file appears
    /// again, a new read is held.
    #[cfg(feature = "test-knobs")]
    pub(crate) fn hold_read_for_proof(self: &Arc<Self>) {
        let Some(paths) = std::env::var_os("VOX_TEST_HOLD_STORE_READ_FILE") else {
            return;
        };
        for path in std::env::split_paths(&paths) {
            let store = Arc::downgrade(self);
            let open = path.with_extension("open");
            let pause = || std::thread::sleep(std::time::Duration::from_millis(20));
            std::thread::spawn(move || loop {
                while !path.exists() {
                    if store.strong_count() == 0 {
                        return;
                    }
                    pause();
                }
                let Some(read) = store.upgrade().and_then(|store| store.begin_read().ok()) else {
                    return;
                };
                let _ = std::fs::write(&open, "a store read is open");
                while path.exists() {
                    pause();
                }
                drop(read);
                let _ = std::fs::remove_file(&open);
            });
        }
    }

    /// Repartition only this opened room. Each native transaction examines at most 64
    /// legacy keys and moves at most 64 KiB; insert, deletion and schema marker commit together.
    /// A restart needs no cursor record: it scans the legacy rows which remain.
    pub(crate) fn pack_small_room_rows(&self, channel: &Digest32) -> Result<()> {
        let complete = format!("small_rows_packed/{}", super::link::b32_encode(channel));
        if self.get_meta(&complete)?.is_some() {
            return Ok(());
        }
        let mut after = None;
        loop {
            let mut batch = self.batch()?;
            batch.derived();
            let (rows, last) = {
                let mixed = batch
                    .txn
                    .open_table(SEGMENTS)
                    .map_err(storage("open segments"))?;
                let low = after.map_or(Bound::Included((*channel, 0, 0)), Bound::Excluded);
                let high = Bound::Included((*channel, u8::MAX, u64::MAX));
                let mut rows = Vec::new();
                let mut last = None;
                for row in mixed
                    .range((low, high))
                    .map_err(storage("range room segments"))?
                    .take(64)
                {
                    let (key, value) = row.map_err(storage("read room segment"))?;
                    last = Some(key.value());
                    if small_segment(value.value().len()) {
                        rows.push((key.value(), value.value().to_vec()));
                    }
                }
                (rows, last)
            };
            let Some(last) = last else {
                batch.put_meta(&complete, &[1])?;
                return batch.commit();
            };
            after = Some(last);
            if rows.is_empty() {
                continue;
            }
            #[cfg(feature = "test-knobs")]
            let moved_stable = rows.iter().any(|(key, _)| matches!(key.1, 2 | 3));
            batch.small_schema()?;
            {
                let mut mixed = batch
                    .txn
                    .open_table(SEGMENTS)
                    .map_err(storage("open segments"))?;
                let mut small = batch
                    .txn
                    .open_table(SMALL_SEGMENTS)
                    .map_err(storage("open small segments"))?;
                for (key, value) in rows {
                    if small
                        .get(key)
                        .map_err(storage("read small segment"))?
                        .is_none()
                    {
                        small
                            .insert(key, value.as_slice())
                            .map_err(storage("move small segment"))?;
                    }
                    #[cfg(feature = "test-knobs")]
                    if super::computer::fx28_mutant("small-rows-duplicate")
                        && matches!(key.1, 2 | 3)
                    {
                        continue;
                    }
                    mixed.remove(key).map_err(storage("delete moved segment"))?;
                }
            }
            #[cfg(feature = "test-knobs")]
            if moved_stable && std::env::var_os("VOX_TEST_SMALL_ROWS_COMMITTED").is_some() {
                batch.ruled();
            }
            #[cfg(feature = "test-knobs")]
            if std::env::var_os("VOX_TEST_SMALL_ROWS_FAIL_FILE")
                .is_some_and(|path| Path::new(&path).exists())
            {
                eprintln!("vox: small-row move ENOSPC fault engaged before commit");
                return Err(storage("pack small rows")(
                    std::io::Error::from_raw_os_error(28),
                ));
            }
            batch.commit()?;
            #[cfg(feature = "test-knobs")]
            if let Some(marker) =
                std::env::var_os("VOX_TEST_SMALL_ROWS_COMMITTED").filter(|_| moved_stable)
            {
                let marker = PathBuf::from(marker);
                std::fs::write(&marker, b"one bounded small-row move committed\n")
                    .map_err(storage("write proof marker"))?;
                while marker.exists() {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
            }
        }
    }
}

/// `table` in the store being rewritten, or `None` only when it **does not exist**: a store that
/// never wrote a table has nothing of it to carry. Every other failure (I/O, corruption, a type
/// mismatch) is returned, so [`Store::rewrite_fresh`] stops before the rename and the old store
/// stays as it was. Skipping on any error, as this first did, would have committed a new file
/// missing that table and renamed it over the only copy: a failed read of `sek_wraps` during an
/// upgrade would have deleted every room's key (found in verification of #214).
fn source_table<K: redb::Key + 'static, V: redb::Value + 'static>(
    r: &redb::ReadTransaction,
    table: TableDefinition<K, V>,
    op: &'static str,
) -> Result<Option<redb::ReadOnlyTable<K, V>>> {
    match r.open_table(table) {
        Ok(t) => Ok(Some(t)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(Error::Storage {
            op,
            detail: e.to_string(),
        }),
    }
}

fn segment_from_tables<T: ReadableTable<SegmentKey, &'static [u8]>>(
    mixed: &T,
    small: Option<&T>,
    key: SegmentKey,
    plaintext_limit: Option<usize>,
) -> Result<Option<SealedSegment>> {
    for table in small.into_iter().chain(std::iter::once(mixed)) {
        if let Some(value) = table.get(key).map_err(storage("read segment"))? {
            if plaintext_limit.is_some_and(|limit| value.value().len() > limit.saturating_add(64)) {
                return Err(Error::MalformedAtRest("sealed object exceeds read bound"));
            }
            return sealed_segment_from_slice(value.value()).map(Some);
        }
    }
    Ok(None)
}

fn segment_id_in<T: ReadableTable<SegmentKey, &'static [u8]>>(
    table: &T,
    channel: &Digest32,
    kind: SegmentKind,
    after: Option<u64>,
    last: bool,
) -> Result<Option<u64>> {
    let low = after.map_or(Bound::Included((*channel, kind_code(kind), 0)), |id| {
        Bound::Excluded((*channel, kind_code(kind), id))
    });
    let high = Bound::Included((*channel, kind_code(kind), u64::MAX));
    let mut rows = table
        .range((low, high))
        .map_err(storage("range segments"))?;
    let row = if last { rows.next_back() } else { rows.next() };
    Ok(row
        .transpose()
        .map_err(storage("iterate segments"))?
        .map(|(key, _)| key.value().2))
}

fn segment_id_from_tables<T: ReadableTable<SegmentKey, &'static [u8]>>(
    mixed: &T,
    small: Option<&T>,
    channel: &Digest32,
    kind: SegmentKind,
    after: Option<u64>,
    last: bool,
) -> Result<Option<u64>> {
    let mixed = segment_id_in(mixed, channel, kind, after, last)?;
    let small = small
        .map(|table| segment_id_in(table, channel, kind, after, last))
        .transpose()?
        .flatten();
    Ok(match (mixed, small) {
        (Some(a), Some(b)) => Some(if last { a.max(b) } else { a.min(b) }),
        (a, b) => a.or(b),
    })
}

/// One consistent sealed-segment snapshot. It owns no Store or SEK reference.
pub(crate) struct Snapshot {
    txn: Cached<redb::ReadTransaction>,
}

impl Snapshot {
    /// Read only a fixed metadata incarnation from this exact pinned snapshot.
    pub(crate) fn get_meta_prefix<const N: usize>(&self, name: &str) -> Result<Option<[u8; N]>> {
        let meta = self.txn.open_table(META).map_err(storage("open meta"))?;
        let value = meta.get(name).map_err(storage("read meta"))?;
        value
            .map(|value| {
                value
                    .value()
                    .get(..N)
                    .ok_or(Error::MalformedAtRest("metadata prefix missing"))?
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("metadata prefix length"))
            })
            .transpose()
    }

    /// Bound a sealed object's serialized size before copying ciphertext out of redb.
    /// The caller reserves its plaintext/ciphertext working set before this read.
    pub(crate) fn get_segment_bounded(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        plaintext_limit: usize,
    ) -> Result<Option<SealedSegment>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = source_table(&self.txn, SMALL_SEGMENTS, "open small segments")?;
        segment_from_tables(
            &mixed,
            small.as_ref(),
            (*channel, kind_code(kind), id),
            Some(plaintext_limit),
        )
    }
    /// Read the last segment key without opening its sealed body.
    pub(crate) fn last_segment_id(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
    ) -> Result<Option<u64>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = source_table(&self.txn, SMALL_SEGMENTS, "open small segments")?;
        segment_id_from_tables(&mixed, small.as_ref(), channel, kind, None, true)
    }

    /// Read only the next segment key. A readiness check never copies the sealed body.
    pub(crate) fn segment_id_after(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        after: Option<u64>,
    ) -> Result<Option<u64>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = source_table(&self.txn, SMALL_SEGMENTS, "open small segments")?;
        segment_id_from_tables(&mixed, small.as_ref(), channel, kind, after, false)
    }

    pub(crate) fn get_segment(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<SealedSegment>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = source_table(&self.txn, SMALL_SEGMENTS, "open small segments")?;
        segment_from_tables(
            &mixed,
            small.as_ref(),
            (*channel, kind_code(kind), id),
            None,
        )
    }
    /// The next sealed row in this pinned snapshot, without materializing the remaining range.
    pub(crate) fn segment_after(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        after: Option<u64>,
    ) -> Result<Option<(u64, SealedSegment)>> {
        self.segment_id_after(channel, kind, after)?
            .map(|id| {
                self.get_segment(channel, kind, id)
                    .map(|segment| segment.map(|segment| (id, segment)))
            })
            .transpose()
            .map(Option::flatten)
    }
}

/// An open write transaction over the store (see [`Store::batch`]).
pub struct Batch<'a> {
    txn: Cached<redb::WriteTransaction>,
    store: &'a Store,
    class: Class,
    received_flow: Option<ReceivedFlow>,
    received_authors: BTreeSet<Digest32>,
    /// What this batch changed of each room's history, installed in the store at commit.
    history_touched: BTreeMap<Digest32, HistoryTouched>,
    /// How many segment puts and deletes this batch queued (`Batch::segments_written`).
    segments_written: u64,
    small_schema_checked: bool,
    /// The store's writer, held from the batch's beginning to its commit's mark.
    epochs: MutexGuard<'a, Epochs>,
    /// A room's committed retention generation this batch sets, published as its commit
    /// becomes visible ([`Self::publish_retention`]).
    retention: Option<(Arc<AtomicU64>, u64)>,
}

impl Batch<'_> {
    /// Publish `generation` to `to` (a room's `ChannelState::retention_published`) in the same
    /// instant this batch's commit becomes visible, under the emission fence: no write poll
    /// sees the commit without it. A room closed since (`sessionstream::RETENTION_CLOSED`)
    /// stays closed.
    pub(crate) fn publish_retention(&mut self, to: &Arc<AtomicU64>, generation: u64) {
        self.retention = Some((Arc::clone(to), generation));
    }

    fn small_schema(&mut self) -> Result<()> {
        if self.small_schema_checked {
            return Ok(());
        }
        let changed = {
            let mut meta = self.txn.open_table(META).map_err(storage("open meta"))?;
            let version: [u8; 4] = meta
                .get(META_SCHEMA)
                .map_err(storage("read schema"))?
                .ok_or(Error::MalformedAtRest("schema marker missing"))?
                .value()
                .try_into()
                .map_err(|_| Error::MalformedAtRest("schema marker size"))?;
            if u32::from_be_bytes(version) == SCHEMA_VERSION {
                false
            } else {
                meta.insert(META_SCHEMA, SCHEMA_VERSION.to_be_bytes().as_slice())
                    .map_err(storage("write schema"))?;
                true
            }
        };
        if changed {
            self.ruled();
        }
        self.small_schema_checked = true;
        Ok(())
    }

    /// This batch changed `author`'s history in `room`: its heads or coverage, and position
    /// `seq` when given. Installed in the store at commit; a dropped batch changed nothing.
    pub(crate) fn touch_history(&mut self, room: &Digest32, author: Digest32, seq: Option<u64>) {
        let positions = self
            .history_touched
            .entry(*room)
            .or_default()
            .authors
            .entry(author)
            .or_default();
        positions.extend(seq);
    }

    /// This batch rebuilt `room`'s whole index.
    pub(crate) fn touch_history_all(&mut self, room: &Digest32) {
        self.history_touched.entry(*room).or_default().all = true;
    }

    /// Associate an author's visible semantic state with this exact received transaction.
    /// The association is installed under the Store writer immediately after commit.
    pub(crate) fn note_received_author(&mut self, author: Digest32) -> Result<()> {
        if self.received_flow.is_none() {
            return Err(Error::MalformedAtRest("received semantic owner is missing"));
        }
        self.received_authors.insert(author);
        Ok(())
    }
    /// This batch holds derived state only (ADR-038 FX-30): it commits without a flush and
    /// rides to disk with the next flushed commit. Said once, at the top of the batch; a later
    /// [`Self::ruled`] overrides it.
    pub fn derived(&mut self) {
        if !matches!(self.class, Class::Ruled) {
            self.class = Class::Derived;
        }
    }

    /// This batch holds something of the ruled set (an own entry, consent, trust, a key, a
    /// Session record, the format marker), so it is flushed to disk whatever else was said of
    /// it (ADR-038 FX-30). The writers of such things say so themselves.
    pub fn ruled(&mut self) {
        self.class = Class::Ruled;
    }

    /// Read and replace one metadata entry inside this batch's serialized write transaction.
    /// The replacement remains invisible with the rest of the batch until commit.
    pub(crate) fn update_meta<T>(
        &mut self,
        name: &str,
        f: impl FnOnce(Option<&[u8]>) -> Result<(Vec<u8>, T)>,
    ) -> Result<T> {
        let mut meta = self.txn.open_table(META).map_err(storage("open meta"))?;
        let current = meta
            .get(name)
            .map_err(storage("read meta"))?
            .map(|v| v.value().to_vec());
        let (next, out) = f(current.as_deref())?;
        meta.insert(name, next.as_slice())
            .map_err(storage("write meta"))?;
        Ok(out)
    }

    /// Read a fixed metadata incarnation inside the same serialized publication transaction.
    pub(crate) fn get_meta_prefix<const N: usize>(&self, name: &str) -> Result<Option<[u8; N]>> {
        let meta = self.txn.open_table(META).map_err(storage("open meta"))?;
        let value = meta.get(name).map_err(storage("read meta"))?;
        value
            .map(|value| {
                value
                    .value()
                    .get(..N)
                    .ok_or(Error::MalformedAtRest("metadata prefix missing"))?
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("metadata prefix length"))
            })
            .transpose()
    }

    /// Check an immutable object's incarnation inside this writer without copying ciphertext.
    pub(crate) fn get_segment_nonce(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<[u8; crate::atrest::sek::NONCE_LEN]>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        for table in [&small, &mixed] {
            if let Some(value) = table
                .get((*channel, kind_code(kind), id))
                .map_err(storage("read segment"))?
            {
                return crate::atrest::store::sealed_segment_parts(value.value())
                    .map(|(nonce, _)| Some(nonce));
            }
        }
        Ok(None)
    }

    /// Read this transaction's bounded object without first copying an unbounded value.
    pub(crate) fn get_segment_bounded(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        plaintext_limit: usize,
    ) -> Result<Option<SealedSegment>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        segment_from_tables(
            &mixed,
            Some(&small),
            (*channel, kind_code(kind), id),
            Some(plaintext_limit),
        )
    }
    /// Serialized sealed bytes in this Batch, without copying or decrypting the row.
    /// Bounded representation cleanup uses this to leave large full-body entries alone.
    pub(crate) fn segment_stored_bytes(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<usize>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        let key = (*channel, kind_code(kind), id);
        for table in [&small, &mixed] {
            if let Some(value) = table.get(key).map_err(storage("read segment"))? {
                return Ok(Some(value.value().len()));
            }
        }
        Ok(None)
    }

    /// Read the last segment key without opening its sealed body.
    pub(crate) fn last_segment_id(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
    ) -> Result<Option<u64>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        segment_id_from_tables(&mixed, Some(&small), channel, kind, None, true)
    }

    /// Read only the next segment key. A readiness check never copies the sealed body.
    pub(crate) fn segment_id_after(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        after: Option<u64>,
    ) -> Result<Option<u64>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        segment_id_from_tables(&mixed, Some(&small), channel, kind, after, false)
    }

    /// Read this transaction's writes as well as its original rows. Reading through Store
    /// here would miss a split/root update made earlier in this same batch.
    pub(crate) fn get_segment(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<SealedSegment>> {
        let mixed = self
            .txn
            .open_table(SEGMENTS)
            .map_err(storage("open segments"))?;
        let small = self
            .txn
            .open_table(SMALL_SEGMENTS)
            .map_err(storage("open small segments"))?;
        segment_from_tables(&mixed, Some(&small), (*channel, kind_code(kind), id), None)
    }

    /// The next sealed row in this transaction, without materializing the remaining range.
    pub(crate) fn segment_after(
        &self,
        channel: &Digest32,
        kind: SegmentKind,
        after: Option<u64>,
    ) -> Result<Option<(u64, SealedSegment)>> {
        self.segment_id_after(channel, kind, after)?
            .map(|id| {
                self.get_segment(channel, kind, id)
                    .map(|segment| segment.map(|segment| (id, segment)))
            })
            .transpose()
            .map(Option::flatten)
    }

    /// Delete one room's rows and wrap in this transaction, one key at a time.
    /// Callers can commit a bounded cleanup receipt with the deletion itself.
    pub(crate) fn purge_channel(&mut self, channel: &Digest32) -> Result<usize> {
        let mut gone = 0usize;
        let low: SegmentKey = (*channel, 0, 0);
        let high: SegmentKey = (*channel, u8::MAX, u64::MAX);
        for definition in [SEGMENTS, SMALL_SEGMENTS] {
            let mut table = self
                .txn
                .open_table(definition)
                .map_err(storage("open segments"))?;
            loop {
                let next = table
                    .range(low..=high)
                    .map_err(storage("range segments"))?
                    .next()
                    .transpose()
                    .map_err(storage("iterate segments"))?
                    .map(|(key, _)| key.value());
                let Some(key) = next else { break };
                if table
                    .remove(key)
                    .map_err(storage("delete segment"))?
                    .is_some()
                {
                    gone += 1;
                }
            }
        }
        let complete = format!("small_rows_packed/{}", super::link::b32_encode(channel));
        self.txn
            .open_table(META)
            .map_err(storage("open meta"))?
            .remove(complete.as_str())
            .map_err(storage("delete packing marker"))?;
        #[cfg(feature = "test-knobs")]
        if crate::node::computer::fx28_mutant("leave-keep-sek-wrap") {
            return Ok(gone);
        }
        let mut wraps = self
            .txn
            .open_table(SEK_WRAPS)
            .map_err(storage("open sek_wraps"))?;
        if wraps
            .remove(*channel)
            .map_err(storage("delete sek wrap"))?
            .is_some()
        {
            gone += 1;
        }
        Ok(gone)
    }

    /// Queue a sealed segment write.
    pub fn put_segment(
        &mut self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        seg: &SealedSegment,
    ) -> Result<()> {
        let bytes = sealed_segment_to_vec(seg);
        let key: SegmentKey = (*channel, kind_code(kind), id);
        let (target, other) = if small_segment(bytes.len()) {
            self.small_schema()?;
            (SMALL_SEGMENTS, SEGMENTS)
        } else {
            (SEGMENTS, SMALL_SEGMENTS)
        };
        self.txn
            .open_table(target)
            .map_err(storage("open segments"))?
            .insert(key, bytes.as_slice())
            .map_err(storage("write segment"))?;
        self.txn
            .open_table(other)
            .map_err(storage("open segments"))?
            .remove(key)
            .map_err(storage("delete old segment"))?;
        self.segments_written += 1;
        Ok(())
    }

    /// Queue a sealed segment delete; returns whether it existed.
    pub fn delete_segment(
        &mut self,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<bool> {
        let key: SegmentKey = (*channel, kind_code(kind), id);
        let mut existed = false;
        for definition in [SEGMENTS, SMALL_SEGMENTS] {
            existed |= self
                .txn
                .open_table(definition)
                .map_err(storage("open segments"))?
                .remove(key)
                .map_err(storage("delete segment"))?
                .is_some();
        }
        self.segments_written += 1;
        Ok(existed)
    }

    /// How many commits since the last one flushed to disk: what a crash now would lose.
    pub(crate) fn unflushed_transactions(&self) -> u64 {
        self.epochs
            .next_transaction
            .saturating_sub(self.epochs.durable_through)
    }

    /// How many segment puts and deletes this batch has queued: a caller that wrote only
    /// segments can tell a write that changed nothing (`HistoryAdmission`, JoinDesign S2).
    pub(crate) fn segments_written(&self) -> u64 {
        self.segments_written
    }

    /// Queue a public metadata write (see [`Store::put_meta`]).
    pub fn put_meta(&mut self, name: &str, value: &[u8]) -> Result<()> {
        let mut meta = self.txn.open_table(META).map_err(storage("open meta"))?;
        meta.insert(name, value).map_err(storage("write meta"))?;
        Ok(())
    }

    /// Queue a SEK wrap write.
    pub fn put_sek_wrap(&mut self, channel: &Digest32, wrap: &SekWrap) -> Result<()> {
        let mut t = self
            .txn
            .open_table(SEK_WRAPS)
            .map_err(storage("open sek_wraps"))?;
        t.insert(*channel, wrap.to_canonical_vec().as_slice())
            .map_err(storage("write sek wrap"))?;
        Ok(())
    }

    /// Commit every queued write atomically: flushed to disk unless the batch said it holds
    /// only derived state or a received entry outside the ruled set (`Class`).
    pub fn commit(self) -> Result<()> {
        let Self {
            mut txn,
            store,
            class,
            received_flow,
            received_authors,
            history_touched,
            small_schema_checked: _,
            segments_written: _,
            mut epochs,
            retention,
        } = self;
        let class = if !received_authors.is_empty() && matches!(class, Class::Derived) {
            Class::Received
        } else {
            class
        };
        let flushed = matches!(class, Class::Unsaid | Class::Ruled);
        if !flushed {
            txn.set_durability(redb::Durability::None)
                .map_err(storage("set durability"))?;
        }
        // Allocate the exact transaction identity before committing. Exhaustion therefore leaves
        // both the store and its durability ownership unchanged.
        let transaction = epochs
            .next_transaction
            .checked_add(1)
            .ok_or(Error::Storage {
                op: "commit",
                detail: "store transaction identity exhausted".into(),
            })?;
        {
            // Exclusive only for the instant the commit becomes visible: an emitter's check
            // and poll ([`Store::emission`]) come wholly before it or wholly after it and what
            // it publishes.
            let _visible = store
                .emission
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let committed = txn.commit();
            if let Some((to, generation)) = retention {
                // A commit can fail after redb made it visible (its reclamation runs after the
                // new root is published): whether the new generation holds is then unknown, and
                // nothing checked against the room's retention passes until a later commit
                // publishes one.
                let published = if committed.is_ok() {
                    generation
                } else {
                    crate::node::sessionstream::RETENTION_UNKNOWN
                };
                let _ = to.fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    (current != crate::node::sessionstream::RETENTION_CLOSED).then_some(published)
                });
            }
            committed.map_err(storage("commit"))?;
        }
        if !history_touched.is_empty() {
            let mut sink = store
                .history_touched
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (room, touched) in history_touched {
                sink.entry(room).or_default().merge(touched);
            }
        }
        epochs.next_transaction = transaction;
        store
            .committed_transaction
            .store(transaction, Ordering::Release);
        if flushed {
            Store::settle_durable_through(&mut epochs, transaction);
        } else if matches!(class, Class::Received) {
            if let Some(flow) = received_flow {
                if let Some(pending) = epochs
                    .pending
                    .iter_mut()
                    .find(|pending| Arc::ptr_eq(&pending.owner, &flow.owner))
                {
                    pending.through = transaction;
                } else {
                    epochs.pending.push(PendingReceived {
                        owner: Arc::clone(&flow.owner),
                        through: transaction,
                    });
                }
                for author in received_authors {
                    let owners = epochs
                        .received_authors
                        .entry((flow.owner.room, author))
                        .or_default();
                    if let Some(previous) = owners
                        .iter_mut()
                        .find(|previous| Arc::ptr_eq(&previous.owner, &flow.owner))
                    {
                        previous.through = previous.through.max(transaction);
                    } else {
                        owners.push(ReceivedDebt {
                            owner: Arc::clone(&flow.owner),
                            through: transaction,
                        });
                    }
                }
            }
        }
        Ok(())
    }
}
