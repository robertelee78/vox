//! Revocable committed read publication: compact metadata and a bounded sealed-page cache,
//! never sender keys, receiver chains, or a plaintext history mirror. Ordinary queries own
//! short snapshots; one admitted-save MVCC lease preserves committed roots through pending
//! I/O and failed-write recovery. A client never owns that lease.
use super::*;
use std::sync::{Mutex, Weak};

pub(super) struct ReadFacts {
    pub gen: Arc<std::sync::atomic::AtomicU64>,
    pub generation: u64,
    pub projection_ready: bool,
    pub display_rewrite: u64,
    pub display_removals: u64,
    pub body_generation: u64,
    pub classification_revision: u64,
    pub incarnation: u64,
    pub now_hint: u64,
    // Selection-only freshness state, guarded by the publication mutex. It neither
    // changes committed roots nor invalidates a caller's read-authority revision.
    pub member_hello_epoch: std::cell::Cell<u64>,
    pub member_hello_expiry: std::cell::Cell<Option<u64>>,
    channel: Digest32,
    me: Digest32,
    retention: u64,
    step_retention: u64,
    /// The lifetimes and the fences in force when this read was captured or refreshed: those the
    /// saved projection record names (`ChannelState::switch_lifetimes`).
    lifetimes: Lifetimes,
    pub verified: BTreeMap<Digest32, u64>,
    members: Vec<Digest32>,
    pub held: BTreeMap<Digest32, u64>,
    pub legacy_cache_trusted: Option<BTreeSet<Digest32>>,
    consent: Option<Arc<governance::ConsentFacts>>,
    governance_ready: bool,
    governance_until: u64,
    /// Every "not received yet" row was decided under the governance now current
    /// (`ChannelState::owed_decided`); the reader also needs governance current at read time.
    pub owed_shown: bool,
}
impl ReadFacts {
    pub(super) fn capture(ch: &ChannelState) -> Self {
        let members = ch.members();
        Self {
            gen: ch.gen.clone(),
            generation: ch.gen.load(std::sync::atomic::Ordering::Relaxed),
            projection_ready: !ch.projection_state.pending
                && ch.projection_state.policy
                    == Some([
                        ch.configured_lifetimes()[0],
                        ch.configured_lifetimes()[1],
                        ch.legacy_sessions.display_revision(),
                    ]),
            display_rewrite: ch.display_rewrite,
            display_removals: ch.display_removals,
            body_generation: ch.dag.body_generation(),
            classification_revision: ch.legacy_sessions.display_revision(),
            incarnation: ch.projection_state.incarnation,
            now_hint: ch.now_hint,
            member_hello_epoch: std::cell::Cell::new(0),
            member_hello_expiry: std::cell::Cell::new(None),
            channel: ch.channel_id,
            me: ch.me(),
            retention: ch.effective_retention(),
            step_retention: ch.effective_step_retention(),
            lifetimes: ch.lifetimes(),
            verified: members
                .iter()
                .map(|author| (*author, ch.dag.verified_head(author)))
                .collect(),
            members,
            held: ch.held.clone(),
            legacy_cache_trusted: ch.legacy_cache_trusted.clone(),
            consent: ch.consent_facts().ok(),
            governance_ready: ch.governance_ready,
            governance_until: ch.governance_display.valid_until,
            owed_shown: ch.governance_ready && ch.owed_decided.shown(),
        }
    }
    pub(super) fn channel_id(&self) -> &Digest32 {
        &self.channel
    }
    pub(super) fn me(&self) -> Digest32 {
        self.me
    }
    pub(super) fn members(&self) -> &[Digest32] {
        &self.members
    }
    pub(super) fn effective_retention(&self) -> u64 {
        self.retention
    }
    /// The retention generation the lifetimes of this read were reckoned under.
    pub(super) fn retention_generation(&self) -> u64 {
        self.lifetimes.at().generation
    }
    pub(super) fn effective_step_retention(&self) -> u64 {
        self.step_retention
    }
    /// The fences in force for this read.
    pub(super) fn retention_fence(&self) -> [Fence; 2] {
        self.lifetimes.at().fence
    }
    /// The fences a walk for due rows applies (`history::State::clean`).
    pub(super) fn walk_fence(&self) -> [Fence; 2] {
        self.lifetimes.walk()
    }
    pub(super) fn lifetimes(&self) -> Lifetimes {
        self.lifetimes
    }
    pub(super) fn governance_current(&self, now: u64) -> bool {
        self.governance_ready && (self.governance_until == 0 || now < self.governance_until)
    }
    pub(super) fn require_governance_display(&self, now: u64) -> Result<()> {
        #[cfg(feature = "test-knobs")]
        let held = std::env::var_os("VOX_TEST_HOLD_GOVERNANCE_READ_FILE")
            .is_some_and(|path| std::path::Path::new(&path).exists());
        #[cfg(not(feature = "test-knobs"))]
        let held = false;
        if self.governance_current(now) && !held {
            Ok(())
        } else {
            Err(Error::Profile(governance::REFRESHING))
        }
    }
    pub(super) fn consent_facts(&self) -> Result<Arc<governance::ConsentFacts>> {
        self.consent
            .clone()
            .ok_or(Error::Profile(governance::REFRESHING))
    }
    fn same_publication(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.gen, &other.gen)
            && self.generation == other.generation
            && self.projection_ready == other.projection_ready
            && self.display_rewrite == other.display_rewrite
            && self.display_removals == other.display_removals
            && self.body_generation == other.body_generation
            && self.classification_revision == other.classification_revision
            && self.incarnation == other.incarnation
            && self.retention == other.retention
            && self.step_retention == other.step_retention
            && self.lifetimes == other.lifetimes
            && self.members == other.members
            && self.held == other.held
            && self.verified == other.verified
            && self.legacy_cache_trusted == other.legacy_cache_trusted
            && self.governance_ready == other.governance_ready
            && self.governance_until == other.governance_until
            && self.owed_shown == other.owed_shown
            && match (&self.consent, &other.consent) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

struct Publication {
    facts: ReadFacts,
    entries: entry_store::EntryIndex,
    directory_revision: u64,
    cache_only: bool,
    revision: u64,
    /// The pending save owns this one MVCC lease, never a client or cursor.
    pending_snapshot: Option<Arc<crate::node::store::Snapshot>>,
}
impl Publication {
    fn render<'a>(&'a self, store: &Store, sek: &'a Sek) -> Result<entry_store::RenderView<'a>> {
        match &self.pending_snapshot {
            Some(snapshot) => {
                self.entries
                    .render_snapshot(snapshot.clone(), sek, &self.facts.channel)
            }
            None => self.entries.render_view(store, sek, &self.facts.channel),
        }
    }
    fn expiry_observation(
        &self,
        store: &Store,
        sek: &Sek,
        requested: u64,
        clock: retention_clock::Clock,
    ) -> Result<(u64, bool)> {
        let expiry = self.facts.lifetimes.at();
        if clock.generation != expiry.generation {
            return Err(Error::StreamRefused(CHANGED));
        }
        let now = requested.max(self.facts.now_hint).max(clock.observed_ms);
        if now <= clock.observed_ms {
            return Ok((now, false));
        }
        let view = self.render(store, sek)?;
        if view.directory_revision() != self.directory_revision {
            return Err(Error::StreamRefused(CHANGED));
        }
        if !view.read_index().retention_ready() {
            // An incomplete age index cannot prove this boundary redundant.
            return Ok((now, true));
        }
        let owed = view
            .read_index()
            .next_owed_expiry_after(clock.observed_ms)?;
        let crossed = if self.cache_only {
            owed.is_some_and(|at| at <= now) || expiry.ttl.iter().any(|ttl| *ttl != 0)
        } else {
            let public = view
                .read_index()
                .next_retention_expiry(clock.observed_ms, expiry.ttl)?;
            let private = session_projection::private_index::next_expiry_after(
                view.snapshot(),
                sek,
                &self.facts.channel,
                clock.observed_ms,
                expiry.ttl,
            )?;
            public
                .into_iter()
                .chain(private)
                .chain(owed)
                .min()
                .is_some_and(|at| at <= now)
        };
        Ok((now, crossed))
    }
}

/// One open-room incarnation. Readers have weak SEK/Store access; closing or locking the
/// room revokes the resource and drains its bounded active reads before clearing its cache.
pub(crate) struct ReadResource {
    publication: Mutex<Option<Publication>>,
    sek: crate::atrest::sek::WeakSek,
    /// The room's published committed retention generation (`ChannelState::retention_published`).
    retention_published: Arc<std::sync::atomic::AtomicU64>,
    store: Weak<Store>,
}
impl std::fmt::Debug for ReadResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadResource").finish_non_exhaustive()
    }
}
impl PartialEq for ReadResource {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for ReadResource {}

/// The admitted save carries this lease through physical completion and delta installation.
/// Its native snapshot contains sealed storage only and is never held by a waiting client.
/// Failed republication leaves the preceding view with the resource until replacement or revoke.
pub(crate) struct PendingHistoryRead {
    resource: Arc<ReadResource>,
    snapshot: Arc<crate::node::store::Snapshot>,
    release_snapshot: bool,
}
impl PendingHistoryRead {
    /// Keep the prior committed view in its resource until republication or revocation.
    pub(crate) fn retain_saved_read(&mut self) {
        self.release_snapshot = false;
    }
}
impl Drop for PendingHistoryRead {
    fn drop(&mut self) {
        if self.release_snapshot {
            self.resource.release_pending_snapshot(&self.snapshot);
        }
    }
}

impl ReadResource {
    /// Evidence slots use the entry allocator, so even a hidden page advances
    /// the directory revision. Hold readers across that commit just as for a
    /// retention switch. Never refresh a stale view or a pinned save this way.
    #[cfg(feature = "authority-candidate")]
    pub(in crate::node::channel) fn commit_evidence(
        &self,
        batch: crate::node::store::Batch<'_>,
        before: u64,
        after: u64,
    ) -> Result<()> {
        let mut current = self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        batch.commit()?;
        if let Some(active) = current
            .as_mut()
            .filter(|p| p.pending_snapshot.is_none() && p.directory_revision == before)
        {
            active.directory_revision = after;
            active.revision = active.revision.wrapping_add(1).max(1);
        }
        Ok(())
    }

    /// The store this room's reads come from.
    pub(crate) fn store(&self) -> Weak<Store> {
        Weak::clone(&self.store)
    }
    /// Public board membership follows applied removals, not pending causal work.
    /// The publication and secret lifetime still fail closed; private egress uses
    /// the stricter authorization check below.
    pub(crate) fn public_membership_current(&self, room: &Digest32, generation: u64) -> bool {
        if self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_none()
        {
            return false;
        }
        let Some(store) = self.store.upgrade() else {
            return false;
        };
        self.sek
            .with(|_| crate::node::channel::governance::removal_generation(&store, room))
            .is_ok_and(|current| current == generation)
    }

    pub(crate) fn removal_authorization_current(&self, room: &Digest32, generation: u64) -> bool {
        if self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_none()
        {
            return false;
        }
        let Some(store) = self.store.upgrade() else {
            return false;
        };
        self.sek
            .with(|sek| {
                crate::node::channel::governance::check_removal_generation(
                    &store, sek, room, generation,
                )
            })
            .is_ok()
    }

    /// Run `step` inside the publication fence only while the room's membership counter is
    /// `generation`, and, for a room key sealed for `target`, while the departure sequence
    /// recorded when it was sealed is still the target's (R2).
    pub(crate) fn with_removal_fence<T>(
        &self,
        room: &Digest32,
        generation: u64,
        target: Option<(Digest32, u64)>,
        signer: Option<&dyn crate::identity::composite::RootSigner>,
        step: impl FnOnce() -> T,
    ) -> Option<T> {
        let store = self.store.upgrade()?;
        store
            .with_publication_fence(|| {
                if !self.removal_authorization_current(room, generation) {
                    return Ok(None);
                }
                if let Some((target, departure)) = target {
                    if crate::node::channel::governance::departure(&store, room, &target)?
                        != departure
                    {
                        return Ok(None);
                    }
                }
                if let Some(signer) = signer {
                    let locks = crate::node::pending_lock::PendingLocks::load(&store, signer)?;
                    let publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(publication) = publication.as_ref() else {
                        return Ok(None);
                    };
                    if locks
                        .for_room(room)
                        .any(|target| publication.facts.verified.contains_key(&target))
                    {
                        return Ok(None);
                    }
                }
                Ok(Some(step()))
            })
            .ok()
            .flatten()
    }

    /// Only an admitted physical save may retain the preceding committed snapshot.
    pub(crate) fn has_pending_snapshot(&self) -> bool {
        self.publication
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .is_some_and(|publication| publication.pending_snapshot.is_some())
    }

    pub(crate) fn revision(&self) -> u64 {
        self.publication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |publication| publication.revision)
    }
    /// A pinned saved view freezes roots, never permission or lifetime policy. Only these
    /// current read-authority facts may overlay it; pending DAG/sender/render facts cannot.
    fn refresh_pinned_authority(&self, ch: &ChannelState, trusted: Option<&BTreeSet<Digest32>>) {
        let mut publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let Some(publication) = publication.as_mut() else {
            return;
        };
        if publication.pending_snapshot.is_none() {
            return;
        }
        let facts = &mut publication.facts;
        let retention = ch.effective_retention();
        let step_retention = ch.effective_step_retention();
        let classification = ch.legacy_sessions.display_revision();
        let projection_ready = facts.projection_ready
            && facts.retention == retention
            && facts.step_retention == step_retention
            && facts.classification_revision == classification
            && !ch.projection_state.pending
            && ch.projection_state.policy == Some([retention, step_retention, classification]);
        let members = ch.members();
        // This pin belongs to the admitted save, whose unpublished delta never enters
        // ChannelState. A failed write closes writer admission, not the already-committed
        // consent projection. Read its current cache directly; rebuilding governance still
        // fails closed, and its current expiry/membership fences remain mandatory below.
        let consent = if ch.governance_ready {
            ch.governance_semantic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .consent_facts()
        } else {
            None
        };
        let same_consent = match (&facts.consent, &consent) {
            (Some(old), Some(current)) => Arc::ptr_eq(old, current),
            (None, None) => true,
            _ => false,
        };
        let changed = facts.retention != retention
            || facts.step_retention != step_retention
            || facts.lifetimes != ch.lifetimes()
            || facts.classification_revision != classification
            || facts.projection_ready != projection_ready
            || facts.members != members
            || facts.governance_ready != ch.governance_ready
            || facts.governance_until != ch.governance_display.valid_until
            || facts.owed_shown != (ch.governance_ready && ch.owed_decided.shown())
            || !same_consent
            || trusted.is_some_and(|trusted| facts.legacy_cache_trusted.as_ref() != Some(trusted));
        facts.retention = retention;
        facts.step_retention = step_retention;
        facts.classification_revision = classification;
        facts.lifetimes = ch.lifetimes();
        facts.projection_ready = projection_ready;
        facts.members = members;
        facts.consent = consent;
        facts.governance_ready = ch.governance_ready;
        facts.governance_until = ch.governance_display.valid_until;
        facts.owed_shown = ch.governance_ready && ch.owed_decided.shown();
        facts.now_hint = facts.now_hint.max(ch.now_hint);
        if let Some(trusted) = trusted {
            if facts.legacy_cache_trusted.as_ref() != Some(trusted) {
                facts.legacy_cache_trusted = Some(trusted.clone());
            }
        }
        if changed {
            publication.revision = publication.revision.wrapping_add(1).max(1);
        }
    }

    fn release_pending_snapshot(&self, snapshot: &Arc<crate::node::store::Snapshot>) {
        if let Some(publication) = self
            .publication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            if publication
                .pending_snapshot
                .as_ref()
                .is_some_and(|pending| Arc::ptr_eq(pending, snapshot))
            {
                publication.pending_snapshot = None;
            }
        }
    }

    pub(crate) fn revoke(&self) {
        self.publication
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }

    /// The closure must finish its bounded read before returning: no snapshot/key escapes.
    /// Both history and read-only attention select against these same committed roots.
    /// Retention is captured with the publication, never sampled from a pending room delta; the
    /// reader applies it at its own time (`Lifetimes::at`).
    pub(crate) fn with_snapshot<T>(
        &self,
        read: impl FnOnce(&Sek, &entry_store::RenderView<'_>, Lifetimes) -> Result<T>,
    ) -> Result<T> {
        let publication = self.publication.lock().unwrap_or_else(|e| e.into_inner());
        let publication = publication.as_ref().ok_or(Error::AtRestLocked)?;
        let store = self.store.upgrade().ok_or(Error::AtRestLocked)?;
        self.sek.with(|sek| {
            let rendered = publication.render(&store, sek)?;
            if rendered.directory_revision() != publication.directory_revision {
                return Err(Error::StreamRefused(CHANGED));
            }
            let answer = read(sek, &rendered, publication.facts.lifetimes())?;
            // A concurrent lock may have wiped the sole owner between decryptions.
            sek.key_bytes()?;
            Ok(answer)
        })
    }

    /// Examine first under the publication lock. Only a real new expiry crossing takes a
    /// writer, acquired after dropping that lock and before reacquiring it. The callback and
    /// its expiry decision remain inside the same publication fence as the durable crossing.
    fn with_expiry_publication<T>(
        &self,
        requested: u64,
        read: impl FnOnce(&Publication, &Store, &Sek, u64) -> Result<T>,
    ) -> Result<T> {
        let store = self.store.upgrade().ok_or(Error::AtRestLocked)?;
        {
            let mut current = self
                .publication
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let publication = current.as_mut().ok_or(Error::AtRestLocked)?;
            let (now, crossed) = self.sek.with(|sek| {
                let clock = retention_clock::read_snapshot(
                    &store.snapshot()?,
                    sek,
                    &publication.facts.channel,
                )?;
                publication.expiry_observation(&store, sek, requested, clock)
            })?;
            if !crossed {
                publication.facts.now_hint = now;
                return self.sek.with(|sek| {
                    let answer = read(publication, &store, sek, now)?;
                    sek.key_bytes()?;
                    Ok(answer)
                });
            }
        }
        let mut batch = store.batch()?;
        let mut current = self
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let publication = current.as_mut().ok_or(Error::AtRestLocked)?;
        self.sek.with(|sek| {
            let clock = retention_clock::read_batch(&batch, sek, &publication.facts.channel)?;
            let (now, crossed) = publication.expiry_observation(&store, sek, requested, clock)?;
            if crossed {
                retention_clock::observe(&mut batch, sek, &publication.facts.channel, now)?;
                batch.ruled();
                batch.commit()?;
            } else {
                drop(batch);
            }
            publication.facts.now_hint = now;
            let answer = read(publication, &store, sek, now)?;
            sek.key_bytes()?;
            Ok(answer)
        })
    }

    pub(crate) fn observe_retention(&self, now: u64) -> Result<u64> {
        self.with_expiry_publication(now, |_, _, _, at| Ok(at))
    }

    pub(crate) fn with_snapshot_at<T>(
        &self,
        now: u64,
        read: impl FnOnce(&Sek, &entry_store::RenderView<'_>, Lifetimes, u64) -> Result<T>,
    ) -> Result<T> {
        self.with_expiry_publication(now, |publication, store, sek, at| {
            let rendered = publication.render(store, sek)?;
            if rendered.directory_revision() != publication.directory_revision {
                return Err(Error::StreamRefused(CHANGED));
            }
            read(sek, &rendered, publication.facts.lifetimes(), at)
        })
    }

    /// The answer, and what the bodies it carries may not outlive once read (ADR-056 D-5):
    /// whoever writes them out checks it at every write (`ipc::write_bound`).
    pub(crate) fn query(
        &self,
        query: Query,
        bytes: usize,
        now_ms: u64,
    ) -> std::result::Result<(Reply, Option<crate::node::sessionstream::Expiring>), String> {
        let result = self.with_expiry_publication(now_ms, |publication, store, sek, _| {
            #[cfg(feature = "test-knobs")]
            if std::env::var_os("VOX_TEST_HOLD_GOVERNANCE_READ_FILE")
                .is_some_and(|path| std::path::Path::new(&path).exists())
            {
                publication.facts.require_governance_display(now_ms)?;
            }
            let rendered = publication.render(store, sek)?;
            if rendered.directory_revision() != publication.directory_revision {
                return Err(Error::StreamRefused(CHANGED));
            }
            let mut view = View {
                ch: &publication.facts,
                provisional: !publication.facts.governance_current(now_ms),
                rendered,
            };
            let answer = if publication.cache_only {
                view.accepted_cache_answer(query, bytes)
            } else {
                view.saved_answer(query, bytes)
            }
            .map_err(|failure| match failure {
                Failure::Storage(error) => error,
                Failure::Request(why) => Error::Profile(why),
                Failure::Expired => Error::Profile(REMOVING_EXPIRED),
            })?;
            let expiring = view.expiring(&answer, Arc::clone(&self.retention_published))?;
            sek.key_bytes()?;
            Ok((answer, expiring))
        });
        result.map_err(|error| error.to_string())
    }
}

impl ChannelState {
    /// Observe before taking the history publication mutex or a Store writer. A retained
    /// Computer publication lease is the native write boundary and may already be held.
    /// Native preparation uses the room's current committed index, which may be ahead of its
    /// last reader publication. Only an admitted save's explicit MVCC pin selects that view.
    pub(crate) fn observe_retention_now(&mut self, store: &Store, requested: u64) -> Result<u64> {
        if let Some(resource) = self
            .history_read
            .as_ref()
            .filter(|resource| resource.has_pending_snapshot())
        {
            self.now_hint = resource.observe_retention(requested.max(self.now_hint))?;
            return Ok(self.now_hint);
        }
        let snapshot = store.snapshot()?;
        let clock = retention_clock::read_snapshot(&snapshot, &self.sek, &self.channel_id)?;
        let now = requested.max(self.now_hint).max(clock.observed_ms);
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        if read.publication_busy() {
            return Err(Error::StreamRefused(crate::node::api::HISTORY_REFRESHING));
        }
        let crossed = if read.retention_ready() {
            let ttl = self.lifetimes_in_force();
            let public = read.next_retention_expiry(clock.observed_ms, ttl)?;
            let owed = read.next_owed_expiry_after(clock.observed_ms)?;
            let private = session_projection::private_index::next_expiry_after(
                &snapshot,
                &self.sek,
                &self.channel_id,
                clock.observed_ms,
                ttl,
            )?;
            public
                .into_iter()
                .chain(private)
                .chain(owed)
                .min()
                .is_some_and(|at| at <= now)
        } else {
            now > clock.observed_ms
        };
        if !crossed {
            self.now_hint = now;
            return Ok(now);
        }
        drop(read);
        drop(snapshot);
        let mut batch = store.batch()?;
        if !retention_clock::matches_policy(
            &batch,
            &self.sek,
            &self.channel_id,
            self.projection_state.generation,
        )? {
            return Err(Error::StreamRefused(crate::node::api::HISTORY_REFRESHING));
        }
        let clock = retention_clock::observe(&mut batch, &self.sek, &self.channel_id, now)?;
        batch.ruled();
        batch.commit()?;
        self.now_hint = now.max(clock.observed_ms);
        Ok(self.now_hint)
    }

    /// Publish only after the committed mutation has been applied to this room. A pending
    /// authored transaction leaves the preceding publication untouched.
    pub(crate) fn publish_history_read(&mut self, store: Arc<Store>) -> Result<Arc<ReadResource>> {
        self.publish_history_read_inner(store, None, false)
    }
    pub(crate) fn publish_history_read_trusted(
        &mut self,
        store: Arc<Store>,
        trusted: &BTreeSet<Digest32>,
    ) -> Result<Arc<ReadResource>> {
        self.publish_history_read_inner(store, Some(trusted), false)
    }
    fn publish_history_read_inner(
        &mut self,
        store: Arc<Store>,
        trusted: Option<&BTreeSet<Digest32>>,
        retain_snapshot: bool,
    ) -> Result<Arc<ReadResource>> {
        self.now_hint = self.now_hint.max(
            retention_clock::read_snapshot(&store.snapshot()?, &self.sek, &self.channel_id)?
                .observed_ms,
        );
        self.publish_room_snapshot(&store);
        if self.poisoned.get() {
            // A definitive failed write cannot certify whatever roots redb exposes after
            // its error. The actor retains this exact save's pre-preparation MVCC lease
            // until reopen/revoke; poisoned writers cannot grow that retained view.
            // This is not a fallback for an ordinary directory mismatch.
            if let Some(resource) = &self.history_read {
                resource.refresh_pinned_authority(self, trusted);
            }
            return Err(self.save_failure());
        }
        if self.post_pending() {
            if retain_snapshot {
                return Err(Error::Profile(
                    "room publication is busy; retry this operation",
                ));
            }
            let resource = self
                .history_read
                .clone()
                .ok_or(Error::Profile("saved history publication unavailable"))?;
            resource.refresh_pinned_authority(self, trusted);
            return Ok(resource);
        }
        // Admission derives its publication and retained roots from one MVCC generation.
        let pending_snapshot = if retain_snapshot {
            Some(Arc::new(store.snapshot()?))
        } else {
            None
        };
        let mut publication = self.capture_publication(&store, pending_snapshot)?;
        if let Some(trusted) = trusted {
            publication.facts.legacy_cache_trusted = Some(trusted.clone());
        }
        if let Some(resource) = &self.history_read {
            let mut current = resource
                .publication
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            replace_publication(&mut current, publication, trusted.is_some());
            return Ok(resource.clone());
        }
        let resource = Arc::new(ReadResource {
            publication: Mutex::new(Some(publication)),
            sek: self.sek.reader(),
            retention_published: self.retention_published(),
            store: Arc::downgrade(&store),
        });
        self.history_read = Some(resource.clone());
        Ok(resource)
    }
    fn capture_publication(
        &self,
        store: &Arc<Store>,
        pending_snapshot: Option<Arc<crate::node::store::Snapshot>>,
    ) -> Result<Publication> {
        let entries = self.entries.fork_reader();
        let rendered = match &pending_snapshot {
            Some(snapshot) => {
                entries.render_snapshot(Arc::clone(snapshot), &self.sek, &self.channel_id)?
            }
            None => entries.render_view(store, &self.sek, &self.channel_id)?,
        };
        let directory_revision = rendered.directory_revision();
        let cache_only = rendered.legacy_cache_only();
        drop(rendered);
        Ok(Publication {
            facts: ReadFacts::capture(self),
            entries,
            directory_revision,
            cache_only,
            revision: 1,
            pending_snapshot,
        })
    }
    /// Run `switch` with every history reader of this room held out, and publish what it
    /// installed before any of them runs again. `switch` gets the batch it commits in and the
    /// publication's read-time watermark: the latest clock any reader has applied expiry at.
    /// The room lock, which the caller holds, keeps out every other reader, arrival and cleanup;
    /// acquiring the publication's lock drains the reads that hold only it. Lock order: room,
    /// then the Store writer (the batch, begun first), then the publication, as in
    /// `ReadResource::with_removal_fence`; no holder of the publication waits for the writer.
    /// Nothing is published if `switch` fails: readers go on under what was in force.
    pub(crate) fn with_readers_held(
        &mut self,
        store: &Arc<Store>,
        switch: impl FnOnce(&mut Self, crate::node::store::Batch<'_>, u64) -> Result<()>,
    ) -> Result<()> {
        let batch = store.batch()?;
        let resource = self.history_read.clone();
        let mut current = resource.as_ref().map(|resource| {
            resource
                .publication
                .lock()
                .unwrap_or_else(|e| e.into_inner())
        });
        let watermark = current
            .as_deref()
            .and_then(Option::as_ref)
            .map_or(0, |publication| publication.facts.now_hint);
        switch(self, batch, watermark)?;
        if let Some(current) = current.as_deref_mut() {
            if current.is_some() {
                let publication = self.capture_publication(store, None)?;
                replace_publication(current, publication, false);
            }
        }
        drop(current);
        self.publish_room_snapshot(store);
        Ok(())
    }
    pub(crate) fn pin_history_read(&mut self, store: Arc<Store>) -> Result<PendingHistoryRead> {
        let resource = self.publish_history_read_inner(store, None, true)?;
        let snapshot = resource
            .publication
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|publication| publication.pending_snapshot.clone())
            .ok_or(Error::Profile("saved history snapshot unavailable"))?;
        Ok(PendingHistoryRead {
            resource,
            snapshot,
            release_snapshot: true,
        })
    }
    pub(crate) fn history_read_resource(&self) -> Option<Arc<ReadResource>> {
        self.history_read.clone()
    }
}

/// Put `publication` in place of the current one, keeping what readers selected under it and
/// its page cache; `trusted`: `publication` names its own trusted legacy authors.
fn replace_publication(
    current: &mut Option<Publication>,
    mut publication: Publication,
    trusted: bool,
) {
    if let Some(previous) = current.as_mut() {
        if !trusted {
            publication.facts.legacy_cache_trusted = previous.facts.legacy_cache_trusted.clone();
        }
        publication.facts.now_hint = publication.facts.now_hint.max(previous.facts.now_hint);
        publication
            .facts
            .member_hello_epoch
            .set(previous.facts.member_hello_epoch.get());
        publication
            .facts
            .member_hello_expiry
            .set(previous.facts.member_hello_expiry.get());
        let changed = publication.directory_revision != previous.directory_revision
            || publication.cache_only != previous.cache_only
            || !publication.facts.same_publication(&previous.facts);
        publication.revision = if changed {
            previous.revision.wrapping_add(1).max(1)
        } else {
            previous.revision
        };
        previous
            .entries
            .copy_reader_visibility(&publication.entries);
        std::mem::swap(&mut publication.entries, &mut previous.entries);
    }
    *current = Some(publication);
}
