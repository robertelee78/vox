//! Current-version private controls, retained public steps and private receiver replay.
//! Only bounded key/roster metadata crosses the native boundary; history stays in Store.
use super::*;
use crate::atrest::sek::{Sek, WeakSek};
use crate::log::entry::{EntryRead, EntryWrite};
use crate::node::drive::DriveState;

#[derive(Clone, Copy)]
pub(crate) enum UpgradeWait {
    Governance,
    LocalPreparation,
    ControlEntry { author: Digest32, seq: u64 },
    ControlFrontier { author: Digest32, through: u64 },
}

/// Prerequisites use the existing maintenance owner, never a second task/queue convention.
pub(crate) enum Preparation {
    Work(Box<PendingUpgrade>),
    ControlImport,
    PrivateExpiry,
    Waiting(UpgradeWait),
    Complete,
}

enum Work {
    Restore,
    Controls,
    PublicGeneration {
        through: u64,
    },
    FloorReplay,
    Legacy,
    Replay,
    ScheduleReplay {
        replay: Result<bool>,
    },
    Receive {
        wire: Vec<u8>,
        authority: Option<TrustNonce>,
    },
    #[cfg(feature = "authority-candidate")]
    CurrentSources {
        author: Digest32,
        membership: u64,
        head: crate::log::history::HeadTarget,
        sources: Vec<crate::node::sessionstream::current::GenerationSources>,
        authority: TrustNonce,
        restart_unavailable: bool,
    },
    Check {
        wire: Vec<u8>,
        preview: bool,
        current_floor: Option<(u64, u64)>,
    },
    Cached {
        hash: Digest32,
        at: u64,
    },
    Serve(serve::Serving),
    Discover(serve::Discovery),
    Admit(serve::MediaAdmission),
    PullCursor {
        peer: Digest32,
        cursor: Cursor,
        cursors: BTreeMap<Digest32, Cursor>,
        demands: BTreeMap<Digest32, PullDemand>,
        incarnation: Option<Digest32>,
        binding: Digest32,
        authority: TrustNonce,
        authority_generation: Option<u64>,
        automatic: bool,
        notice: Option<String>,
        live: Option<session_gap::LiveBoundary>,
    },
    GapCheckpoint {
        bounds: crate::node::history_demand::Bounds,
        plan: crate::node::history_demand::PrivatePlan,
        authority: TrustNonce,
        authority_generation: u64,
        instance: [u8; 16],
    },
}

#[derive(Clone)]
struct LegacyCursor {
    through: u64,
    after: Option<u64>,
    migrating: bool,
}

type ReceiverQuery = ((Digest32, u64), Option<u64>);
type PullCursorCheckpoint = (
    Digest32,
    Cursor,
    BTreeMap<Digest32, PullDemand>,
    bool,
    Option<String>,
);
pub(crate) type LivePullCursorRequest = (
    Digest32,
    Cursor,
    u64,
    TrustNonce,
    Vec<(Locator, CheckedRecord, Option<Digest32>)>,
    bool,
    Option<(u64, u64)>,
    Option<Digest32>,
    Digest32,
    bool,
    Option<(u64, u64)>,
);

#[derive(Default)]
struct LegacyReceiverInput {
    presence: Option<((Digest32, u64), bool)>,
    iteration: Option<((Digest32, u64), u64, bool)>,
    requested: Option<ReceiverQuery>,
}

pub(crate) struct PendingUpgrade {
    owner: Option<Arc<()>>,
    room: Digest32,
    epoch: u64,
    me: Digest32,
    root: Digest32,
    removal_generation: u64,
    sek: WeakSek,
    pin: Option<history::PendingHistoryRead>,
    index: entry_store::EntryIndex,
    authors: BTreeMap<Digest32, CompositePublicKey>,
    heads: BTreeMap<Digest32, u64>,
    memberships: BTreeMap<Digest32, u64>,
    removed: BTreeSet<Digest32>,
    settled: bool,
    me_left: bool,
    controls_pending: bool,
    drive_input: Option<Zeroizing<Vec<u8>>>,
    drive: DriveState,
    /// Legacy migration asks the original room owner for selected read-only facts.
    receiver_metadata: Option<std::cell::RefCell<LegacyReceiverInput>>,
    receiver_version: receiver_overlay::Stamp,
    drive_committed: bool,
    floor_replay_done: bool,
    progress: private_index::Restart,
    legacy: Option<LegacyCursor>,
    legacy_pending: bool,
    controls_after: Option<Digest32>,
    /// This step's control catch-up (`Work::Controls`) made an author's Session controls current
    /// that were not: permission news (`Saved::controls_ready`).
    controls_ready: bool,
    next_log_id: u64,
    now: u64,
    retention: crate::node::retention::Expiry,
    /// The room's published committed retention generation, which each write of what this
    /// serves checks (`sessionstream::Expiring`).
    retention_published: Arc<std::sync::atomic::AtomicU64>,
    expiry_allowed: bool,
    finish_initial: bool,
    work: Work,
    entries_changed: bool,
    body_changes: u64,
    records: u64,
    news: Vec<String>,
    invalid: Vec<(Digest32, String)>,
    receive_persisting: bool,
    maintenance: bool,
    /// A read-only step (a teller's looking discovery quantum): permission preparation is only
    /// looked at, never stepped, and nothing is written; it holds no publication ownership.
    read_only: bool,
    cursor: Option<PullCursorCheckpoint>,
    incarnation: Option<Digest32>,
    wait: Option<UpgradeWait>,
    gap_changed: bool,
    #[cfg(feature = "authority-candidate")]
    current_sources_changed: bool,
    #[cfg(feature = "authority-candidate")]
    current_sources_restart: bool,
    #[cfg(feature = "authority-candidate")]
    refresh_end: bool,
    #[cfg(feature = "authority-candidate")]
    current_sources_unavailable: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct CheckedRecord {
    hash: Digest32,
    author_id: Digest32,
    chain_id: u64,
    allowed: bool,
    evidence: PullEvidence,
}

pub(crate) struct Saved {
    pub(crate) advance: SessionAdvance,
    pub(crate) wait: Option<UpgradeWait>,
    pub(crate) received: Option<Digest32>,
    pub(crate) session_rendered: usize,
    pub(crate) preview: Option<Option<SessionRow>>,
    pub(crate) checked_wire: Option<Vec<u8>>,
    #[cfg(feature = "authority-candidate")]
    pub(crate) current_sources: bool,
    #[cfg(feature = "authority-candidate")]
    pub(crate) current_sources_changed: bool,
    #[cfg(feature = "authority-candidate")]
    pub(crate) current_source_unavailable: Option<u64>,
    checked_record: Option<CheckedRecord>,
    checked_invalid: bool,
    checked_unknown: bool,
    pub(crate) cached: Option<bool>,
    pub(crate) cursor_committed: bool,
    pub(crate) gap_checkpoint: Option<(
        crate::node::history_demand::Bounds,
        crate::node::history_demand::PrivatePlan,
    )>,
    pub(crate) page: Option<Page>,
    #[cfg(feature = "authority-candidate")]
    pub(crate) end_refresh: Option<Box<serve::EndRefresh>>,
    /// An image request's decision: what the admitted record's body may not outlive, or none.
    pub(crate) admitted: Option<Option<crate::node::sessionstream::Expiring>>,
    /// One discovery quantum's outcome (`serve::Discovered`).
    pub(crate) discovered: Option<serve::Discovered>,
    /// An author's Session controls became current in this step (`Work::Controls` completed
    /// its control frontier): its installer raises permission news, once.
    pub(crate) controls_ready: bool,
}

pub(crate) struct CompletedUpgrade {
    pending: Box<PendingUpgrade>,
    pub(crate) result: Result<Saved>,
}

impl CompletedUpgrade {
    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        self.pending.room == channel.channel_id
            && self.pending.epoch == channel.epoch
            && self
                .pending
                .owner
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(owner, held))
            && channel
                .pending_text
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, owner))
    }
    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        self.pending.pin.take()
    }
}

impl ChannelState {
    /// Read-only prerequisite selection. In particular no continuity_progress or Store::batch here.
    pub(crate) fn prepare_pending_private_upgrade(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
        finish_initial: bool,
    ) -> Result<Preparation> {
        // Initial admission ends before a peer-dependent control receipt is available.
        // Local restore/import/migration still has to finish before publication.
        if finish_initial {
            self.private_sessions.upgrading = false;
        }
        if !self.private_policy_ready(store, now.get())? {
            return Ok(Preparation::Waiting(UpgradeWait::Governance));
        }
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        if self.private_sessions.upgrading {
            return Ok(Preparation::Waiting(UpgradeWait::LocalPreparation));
        }
        self.private_sessions.floor_replay_done = floor_index::source_replay(
            Transaction::Snapshot(&store.snapshot()?),
            &self.sek,
            &self.channel_id,
        )?
        .1;
        #[cfg(feature = "authority-candidate")]
        if self.private_sessions.floor_replay_done {
            let read = self.history_read(store)?;
            for author in self.authors.keys() {
                if let Some((head, source, membership)) =
                    read.current_session_recovery_step(store, author, now)?
                {
                    let authority = store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                        crate::node::trust::TRUST_META_KEY,
                    )?;
                    return Ok(Preparation::Work(self.prepare_private_component(
                        store,
                        owner,
                        now,
                        finish_initial,
                        Work::CurrentSources {
                            author: *author,
                            membership,
                            head,
                            sources: vec![source],
                            authority,
                            restart_unavailable: true,
                        },
                    )?));
                }
            }
        }
        let work = if self.private_sessions.restoring {
            Work::Restore
        } else if self.private_sessions.controls_import {
            return Ok(Preparation::ControlImport);
        } else if !self.private_sessions.floor_replay_done {
            Work::FloorReplay
        } else if cfg!(feature = "authority-candidate")
            && self.private_sessions.pending_active
            && !self.legacy_upgrade_pending()
            && self.candidate_replay_ready(store, now)?
        {
            Work::Replay
        } else if !self.current_session_controls_ready(store)? {
            if self.legacy_private_controls_ready(store)? {
                for author in self.authors.keys() {
                    if !self.current_session_control_ready(store, author)? {
                        return Ok(Preparation::Waiting(UpgradeWait::ControlFrontier {
                            author: *author,
                            through: self.dag.verified_head(author),
                        }));
                    }
                }
                return Ok(Preparation::Waiting(UpgradeWait::Governance));
            }
            Work::Controls
        } else if self.legacy_upgrade_pending() {
            if self.legacy_upgrade_deferred() {
                // It waits on a member's records; the published room resumes it.
                return Ok(Preparation::Waiting(UpgradeWait::Governance));
            }
            if !self.legacy_private_controls_ready(store)? {
                Work::Controls
            } else {
                Work::Legacy
            }
        } else if self.private_sessions.pending_active {
            Work::Replay
        } else {
            // A proof's removal hold (`test-knobs` only) leaves an expired item stored: the
            // room's Session work completes without waiting for its removal, as it would once
            // removed, so other work on the room (a policy change among it) is not held behind
            // it. Reads still wait for the removal (`private_expiry_ready`).
            let held = crate::node::channel::pending_retention::removal_held();
            if !held && !self.private_expiry_ready(store, now.get())? {
                return Ok(Preparation::PrivateExpiry);
            }
            return Ok(Preparation::Complete);
        };
        Ok(Preparation::Work(self.prepare_private_component(
            store,
            owner,
            now,
            finish_initial,
            work,
        )?))
    }

    /// Optional derived upkeep only. Required upgrade preparation deliberately ignores this
    /// baseline: foreground Drive/projection work uses the exact scan until coverage exists.
    pub(crate) fn prepare_pending_public_generation(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<Option<Box<PendingUpgrade>>> {
        if self.private_sessions.upgrading
            || !self.private_policy_ready(store, now.get())?
            || !self.own_public_generation_owed(store)?
        {
            return Ok(None);
        }
        let through = self
            .dag
            .feed(&self.me())
            .map_or(0, crate::log::feed::Feed::max_seq);
        self.prepare_private_component(store, owner, now, false, Work::PublicGeneration { through })
            .map(Some)
    }

    // Look at the next unread record, not the room's other authors. Replay still verifies
    // every record itself and leaves an unready record pending at its original cursor.
    fn candidate_replay_ready(&self, store: &Store, now: crate::time::Ms) -> Result<bool> {
        #[cfg(feature = "authority-candidate")]
        {
            let snapshot = store.snapshot()?;
            let next = private_index::unread_after(
                &snapshot,
                &self.sek,
                &self.channel_id,
                self.private_sessions.pending_after,
            )?;
            let Some(id) = next.filter(|id| *id < self.private_sessions.pending_through) else {
                return Ok(true);
            };
            let saved = self
                .private_at_in(&snapshot, id)?
                .ok_or(Error::MalformedAtRest("unread Session locator missing"))?;
            let header = &saved.record.message.header;
            if saved.row.is_some()
                || !self
                    .drive
                    .receivers
                    .contains_key(&(header.author_id, header.chain_id))
            {
                return Ok(true);
            }
            if self.current_session_control_ready(store, &header.author_id)? {
                return Ok(true);
            }
            let read = self.entries.read(store, &self.sek, &self.channel_id)?;
            Ok(read
                .current_session_sources(&header.author_id, now)?
                .is_some())
        }
        #[cfg(not(feature = "authority-candidate"))]
        {
            let _ = (store, now);
            Ok(false)
        }
    }

    /// Caller retains the exact received flow/trust/room/publication authority until install.
    pub(crate) fn prepare_pending_private_record(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        wire: Vec<u8>,
        now: crate::time::Ms,
        authority: Option<TrustNonce>,
    ) -> Result<Box<PendingUpgrade>> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        self.require_governance_ready(store, now)?;
        if wire.len() > crate::node::sessionstream::MAX_RECORD {
            return Err(Error::SizeLimitExceeded("private Session record"));
        }
        self.prepare_private_component(store, owner, now, false, Work::Receive { wire, authority })
    }

    fn prepare_private_component(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
        finish_initial: bool,
        work: Work,
    ) -> Result<Box<PendingUpgrade>> {
        let mut pending = self.capture_private_component(store, now, finish_initial, work)?;
        pending.pin = Some(self.reserve_pending_write(store, Arc::clone(&owner))?);
        pending.owner = Some(owner);
        Ok(pending)
    }

    fn capture_private_component(
        &self,
        store: &Store,
        now: crate::time::Ms,
        finish_initial: bool,
        work: Work,
    ) -> Result<Box<PendingUpgrade>> {
        let root = self.genesis.creator_pubkey().fingerprint();
        let removal_generation = governance::removal_generation(store, &self.channel_id)?;
        let mut removed = BTreeSet::new();
        if matches!(
            &work,
            Work::Receive { .. }
                | Work::Check { .. }
                | Work::Serve(_)
                | Work::Discover(_)
                | Work::Admit(_)
                | Work::Legacy
                | Work::Replay
                | Work::PullCursor { .. }
                | Work::GapCheckpoint { .. }
        ) {
            let snapshot = store.snapshot()?;
            let view =
                governance::View::pinned(&snapshot, &self.sek, &self.channel_id, root, now.get())?;
            for author in self.authors.keys() {
                if view.is_member_removed(author)? {
                    removed.insert(*author);
                }
            }
            governance::check_removal_generation(
                store,
                &self.sek,
                &self.channel_id,
                removal_generation,
            )?;
        }
        let memberships = self
            .authors
            .keys()
            .filter(|peer| !self.has_left(peer) && !removed.contains(*peer))
            .map(|peer| (*peer, self.admission(peer).0))
            .collect();
        let progress = private_index::Restart {
            complete: !self.private_sessions.restoring,
            after: self.private_sessions.restore_after,
            next: self.private_sessions.next.max(1),
            pending: self.private_sessions.pending_active,
            pending_after: self.private_sessions.pending_after,
            pending_through: self.private_sessions.pending_through,
        };
        let legacy = self
            .private_sessions
            .legacy_work
            .as_ref()
            .map(|work| LegacyCursor {
                through: work.through,
                after: work.after,
                migrating: work.migrating,
            });
        Ok(Box::new(PendingUpgrade {
            owner: None,
            room: self.channel_id,
            epoch: self.epoch,
            me: self.me(),
            root,
            removal_generation,
            sek: self.sek.reader(),
            pin: None,
            index: entry_store::EntryIndex::default(),
            authors: self.authors.clone(),
            heads: self
                .authors
                .keys()
                .map(|author| (*author, self.dag.verified_head(author)))
                .collect(),
            memberships,
            removed,
            settled: self.settled,
            me_left: self.has_left(&self.me()),
            controls_pending: self.private_sessions.controls_import
                || self.private_sessions.restoring,
            drive_input: if matches!(
                &work,
                Work::Restore
                    | Work::Controls
                    | Work::PublicGeneration { .. }
                    | Work::FloorReplay
                    | Work::Legacy
                    | Work::ScheduleReplay {
                        replay: Ok(false) | Err(_)
                    }
                    | Work::Serve(_)
                    | Work::Discover(_)
                    | Work::Admit(_)
                    | Work::PullCursor { .. }
                    | Work::GapCheckpoint { .. }
            ) {
                None
            } else {
                Some(self.drive.to_state())
            },
            drive: DriveState::default(),
            receiver_metadata: matches!(&work, Work::Legacy)
                .then(|| std::cell::RefCell::new(LegacyReceiverInput::default())),
            receiver_version: self.receiver_persistence.drive(),
            drive_committed: false,
            floor_replay_done: self.private_sessions.floor_replay_done,
            progress,
            legacy,
            legacy_pending: !self.private_sessions.legacy_pending.is_empty(),
            controls_after: self.private_sessions.controls_after,
            controls_ready: false,
            maintenance: matches!(
                &work,
                Work::Restore
                    | Work::Controls
                    | Work::PublicGeneration { .. }
                    | Work::FloorReplay
                    | Work::Legacy
                    | Work::Replay
                    | Work::ScheduleReplay { .. }
            ),
            read_only: matches!(&work, Work::Discover(discovery) if discovery.looks()),
            expiry_allowed: match &work {
                Work::ScheduleReplay { replay: Ok(true) } => true,
                Work::Receive { .. } | Work::Replay => {
                    self.private_policy_ready(store, now.get())?
                }
                _ => false,
            },
            next_log_id: self.next_log_id,
            now: now.get().max(
                super::super::retention_clock::read_snapshot(
                    &store.snapshot()?,
                    &self.sek,
                    &self.channel_id,
                )?
                .observed_ms,
            ),
            finish_initial,
            work,
            retention: self.expiry(),
            retention_published: self.retention_published(),
            entries_changed: false,
            body_changes: 0,
            records: 0,
            news: Vec::new(),
            invalid: Vec::new(),
            receive_persisting: false,
            cursor: None,
            incarnation: None,
            wait: None,
            gap_changed: false,
            #[cfg(feature = "authority-candidate")]
            current_sources_changed: false,
            #[cfg(feature = "authority-candidate")]
            current_sources_restart: false,
            #[cfg(feature = "authority-candidate")]
            refresh_end: false,
            #[cfg(feature = "authority-candidate")]
            current_sources_unavailable: None,
        }))
    }

    /// Public-bound upkeep changes only its sealed descriptor. It must not reinstall captured
    /// legacy cursors, private wait state, receiver state or readiness from an optional slice.
    pub(crate) fn finish_pending_public_generation(
        &mut self,
        completed: CompletedUpgrade,
    ) -> Result<Saved> {
        if completed
            .pending
            .owner
            .as_ref()
            .is_some_and(|owner| completed.can_install(self, owner))
        {
            if let Err(error) = &completed.result {
                if !matches!(error, Error::StreamRefused(reason)
                    if *reason == TRUST_CHANGED
                        || *reason == crate::node::history_stream::AUTHORIZATION_CHANGED)
                {
                    self.private_save_failed(error);
                }
            }
            if let Some(owner) = &completed.pending.owner {
                self.release_pending_text(owner, false);
            }
        }
        completed.result
    }

    pub(crate) fn finish_pending_private_upgrade(
        &mut self,
        completed: CompletedUpgrade,
    ) -> Result<Saved> {
        if !completed
            .pending
            .owner
            .as_ref()
            .is_some_and(|owner| completed.can_install(self, owner))
        {
            return completed.result;
        }
        self.finish_legacy_migration(completed)
    }

    /// Shared delta installer; unreserved callers require Source::write_owned's exact owner.
    pub(crate) fn finish_legacy_migration(&mut self, completed: CompletedUpgrade) -> Result<Saved> {
        if completed.pending.room != self.channel_id || completed.pending.epoch != self.epoch {
            return completed.result;
        }
        let CompletedUpgrade {
            pending,
            mut result,
        } = completed;
        let pending = *pending;
        let same_receivers = self.receiver_persistence.drive() == pending.receiver_version;
        if pending.drive_committed {
            if same_receivers {
                let mut drive = pending.drive;
                drive.pending = std::mem::take(&mut self.drive.pending);
                drive.news = std::mem::take(&mut self.drive.news);
                drive.told_unheld = std::mem::take(&mut self.drive.told_unheld);
                drive.change_unsaid = self.drive.change_unsaid;
                self.drive = drive;
            } else {
                result = Err(Error::Profile(
                    "private save receiver basis changed during its reservation",
                ));
            }
        }
        if pending.finish_initial {
            self.private_sessions.upgrading = false;
        }
        self.private_sessions.restoring = !pending.progress.complete;
        self.private_sessions.floor_replay_done = pending.floor_replay_done;
        self.private_sessions.restore_after = pending.progress.after;
        self.private_sessions.next = self.private_sessions.next.max(pending.progress.next);
        self.private_sessions.pending_active = pending.progress.pending;
        self.private_sessions.pending_after = pending.progress.pending_after;
        self.private_sessions.pending_through = pending.progress.pending_through;
        self.private_sessions.legacy_pending.0 = pending.legacy_pending;
        self.private_sessions.legacy_work = pending.legacy.map(|work| LegacyWork {
            through: work.through,
            after: work.after,
            migrating: work.migrating,
        });
        self.private_sessions.controls_after = pending.controls_after;
        if pending.entries_changed {
            self.entries.committed();
        }
        self.dag.install_retention_delta(pending.body_changes, &[]);
        self.drive.news.extend(pending.news);
        self.gen
            .fetch_add(pending.records, std::sync::atomic::Ordering::Relaxed);
        if pending.gap_changed {
            self.note_session_gap_changed();
        }
        if let Some((peer, cursor, demands, _, notice)) = pending.cursor {
            self.private_sessions.cursors.insert(peer, cursor);
            self.private_sessions.demands = demands;
            if let Some(notice) = notice {
                self.set_aside.push(notice);
            }
        }
        if let Some(incarnation) = pending.incarnation {
            self.private_sessions.incarnation = Some(incarnation);
        }
        #[cfg(feature = "authority-candidate")]
        if pending.current_sources_unavailable.is_some() {
            self.set_aside.push(
                "An older Session generation cannot be recovered from the available original controls.".into(),
            );
        }
        #[cfg(feature = "authority-candidate")]
        if pending.current_sources_restart {
            self.reset_private_pulls();
        }
        self.publish_private_tip();
        for (hash, error) in pending.invalid {
            if !self.private_sessions.invalid_noted {
                self.set_aside.push(format!(
                    "invalid unread private Session {}: {error}; further refusals are logged",
                    crate::node::link::b32_encode(&hash)
                ));
                self.private_sessions.invalid_noted = true;
            }
            tracing::warn!(room = ?self.channel_id, ?hash, %error, "discarded invalid unread Session");
        }
        if let Err(error) = &result {
            if !matches!(error, Error::StreamRefused(reason)
                if *reason == TRUST_CHANGED || *reason == crate::node::history_stream::AUTHORIZATION_CHANGED)
                && (pending.maintenance
                    || pending.receive_persisting
                    || matches!(
                        error,
                        Error::Storage { .. }
                            | Error::MalformedAtRest(_)
                            | Error::AtRestLocked
                            | Error::AtRestUnlockFailed
                    ))
            {
                self.private_save_failed(error);
            }
        }
        if let Some(owner) = &pending.owner {
            self.release_pending_text(owner, false);
        }
        result
    }
}

impl PendingUpgrade {
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn allow_end_refresh(&mut self, allowed: bool) {
        self.refresh_end = allowed;
    }

    pub(crate) fn refused(self: Box<Self>, error: Error) -> CompletedUpgrade {
        CompletedUpgrade {
            pending: self,
            result: Err(error),
        }
    }

    pub(crate) fn run(self: Box<Self>, store: &Store) -> CompletedUpgrade {
        self.run_guarded(store, |_| Ok(()))
    }

    pub(crate) fn run_guarded(
        mut self: Box<Self>,
        store: &Store,
        check: impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> CompletedUpgrade {
        let sek = self.sek.clone();
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                sek.with(|sek| {
                if let Some(input) = self.drive_input.take() {
                    self.drive = DriveState::from_state(&input)?;
                }
                let work = std::mem::replace(&mut self.work, Work::Controls);
                let mut preview = None;
                let mut cursor_committed = false;
                let mut gap_checkpoint = None;
                let mut cached = None;
                let mut checked_wire = None;
                let mut checked_record = None;
                let mut checked_invalid = false;
                let mut checked_unknown = false;
                let mut page = None;
                #[cfg(feature = "authority-candidate")]
                let mut end_refresh = None;
                let mut admitted = None;
                let mut discovered = None;
                let (advance, received) = match work {
                    Work::Restore => (self.restore(store, sek)?, None),
                    Work::Controls => (self.controls(store, sek)?, None),
                    Work::PublicGeneration { through } => {
                        (self.public_generation(store, sek, through)?, None)
                    }
                    Work::FloorReplay => (self.floor_sources(store, sek)?, None),
                    Work::Legacy => (self.legacy(store, sek, &check)?, None),
                    Work::Replay => (self.replay(store, sek)?, None),
                    Work::ScheduleReplay { replay } => {
                        let mut next = self.progress.clone();
                        next.pending = true;
                        next.pending_after = None;
                        next.pending_through = next.next;
                        self.progress(store, sek, next)?;
                        (
                            if replay? {
                                self.replay(store, sek)?
                            } else {
                                SessionAdvance::Advanced
                            },
                            None,
                        )
                    }
                    Work::Receive { wire, authority } => {
                        let hash = match self.receive(store, sek, &wire, authority) {
                            Ok(hash) => hash,
                            Err(error) => {
                                if floor_index::preparing(&error) {
                                    self.work = Work::Receive { wire, authority };
                                }
                                return Err(error);
                            }
                        };
                        (SessionAdvance::Advanced, Some(hash))
                    }
                    #[cfg(feature = "authority-candidate")]
                    Work::CurrentSources {
                        author,
                        membership,
                        head,
                        sources,
                        authority,
                        restart_unavailable,
                    } => {
                        let read = self.index.read(store, sek, &self.room)?;
                        let now = crate::time::Ms(self.now);
                        let grant = read.current_grant(&author, now)?;
                        let mut missing: Vec<_> = sources
                            .iter()
                            .filter(|source| {
                                !self
                                    .drive
                                    .receivers
                                    .contains_key(&(author, source.generation))
                            })
                            .map(|source| source.generation)
                            .collect();
                        if let Some(generation) =
                            read.current_session_recovery_generation(&author, now)?
                        {
                            if !self.drive.receivers.contains_key(&(author, generation))
                                && !missing.contains(&generation)
                            {
                                missing.push(generation);
                            }
                        }
                        let mut unavailable = Vec::new();
                        if let floor_index::Step::Done(range) = floor_index::continuity_prepared(
                            store, sek, &self.room, &author, &self.me, membership,
                        )? {
                            for generation in &missing {
                                if read.current_session_continuity_complete(
                                    &author,
                                    &self.me,
                                    self.epoch,
                                    *generation,
                                    membership,
                                    now,
                                )? && !range.is_some_and(|(lo, hi)| {
                                    lo <= (self.epoch, *generation)
                                        && (self.epoch, *generation) <= hi
                                }) {
                                    unavailable.push(*generation);
                                }
                            }
                        }
                        let mut preparation_advanced = false;
                        if let Some(mut bytes) = read.prepare_current_session_recovery(
                            author,
                            membership,
                            head,
                            &sources,
                            &missing,
                            &unavailable,
                            now,
                        )? {
                            let key = super::super::current::session_recovery_slot(&author);
                            let old = read.fence_record(&key, 256 * 1024)?;
                            drop(read);
                            if super::super::current::session_recovery_ready(&bytes)? {
                                let generation =
                                    super::super::current::session_recovery_generation(&bytes)?;
                                let read = self.index.read(store, sek, &self.room)?;
                                let exact = read.current_session_authorized_floor(
                                    &(author, self.me, self.epoch, generation),
                                    membership,
                                    now,
                                )?;
                                drop(read);
                                let authorized = match exact {
                                    Some(floor) => floor_index::Step::Done(Some(floor)),
                                    None => floor_index::authorized_floor_progress(
                                        store,
                                        sek,
                                        &self.room,
                                        self.root,
                                        self.now,
                                        &(author, self.me, self.epoch, generation),
                                        membership,
                                        true,
                                        true,
                                    )?,
                                };
                                match authorized {
                                    floor_index::Step::Done(Some(_)) => {}
                                    floor_index::Step::Done(None) => {
                                        bytes =
                                            super::super::current::unsupported_session_recovery(
                                                &bytes,
                                            )?;
                                    }
                                    floor_index::Step::Unfinished => {
                                        bytes =
                                            super::super::current::defer_session_recovery(&bytes)?;
                                        preparation_advanced = true;
                                    }
                                    // Missing native facts or a changed basis are not
                                    // a denial. Retain the complete population; the
                                    // exact authority gate keeps keys/records blocked.
                                    floor_index::Step::Missing => {}
                                }
                                match floor_index::continuity_progress(
                                    store, sek, &self.room, &author, &self.me, membership,
                                )? {
                                    floor_index::Step::Done(_) => {}
                                    floor_index::Step::Unfinished => {
                                        bytes =
                                            super::super::current::defer_session_recovery(&bytes)?;
                                        preparation_advanced = true;
                                    }
                                    // Missing native facts or a changed basis are not
                                    // a denial. Retain the complete population; the
                                    // exact authority gate keeps keys/records blocked.
                                    floor_index::Step::Missing => {}
                                }
                            }
                            let changed = old.as_deref().is_none_or(|old| old != bytes.as_slice());
                            let completed = super::super::current::session_recovery_ready(&bytes)?
                                && !old
                                    .as_deref()
                                    .map(|bytes| {
                                        super::super::current::session_recovery_ready(bytes)
                                    })
                                    .transpose()?
                                    .unwrap_or(false);
                            let target_generation =
                                super::super::current::session_recovery_generation(&bytes)?;
                            let unavailable = super::super::current::session_recovery_unavailable(
                                &bytes,
                            )? && !old
                                .as_deref()
                                .map(|bytes| -> Result<bool> {
                                    Ok(super::super::current::session_recovery_unavailable(bytes)?
                                        && super::super::current::session_recovery_generation(
                                            bytes,
                                        )? == target_generation)
                                })
                                .transpose()?
                                .unwrap_or(false);
                            if changed {
                                let mut batch = store.batch()?;
                                batch.derived();
                                check(&batch)?;
                                governance::check_removal_generation_in(
                                    &batch,
                                    sek,
                                    &self.room,
                                    self.removal_generation,
                                )?;
                                if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                                    crate::node::trust::TRUST_META_KEY,
                                )? != authority
                                    || self
                                        .index
                                        .view(Transaction::Batch(&batch), sek, &self.room)?
                                        .current_grant(&author, now)?
                                        != grant
                                {
                                    return Err(Error::StreamRefused(TRUST_CHANGED));
                                }
                                let mut write = self.index.write(&mut batch, sek, &self.room)?;
                                write.fence_replace(key, Some(&bytes))?;
                                write.seal()?;
                                batch.touch_history(&self.room, author, None);
                                batch.commit()?;
                                self.index.committed();
                                self.entries_changed = true;
                                self.current_sources_changed = true;
                                self.current_sources_restart = (unavailable && restart_unavailable)
                                    || (completed && missing.is_empty());
                                self.current_sources_unavailable =
                                    unavailable.then_some(target_generation);
                            }
                        }
                        (
                            if self.current_sources_changed || preparation_advanced {
                                SessionAdvance::Advanced
                            } else {
                                SessionAdvance::Waiting
                            },
                            None,
                        )
                    }
                    Work::Check {
                        wire,
                        preview: want_preview,
                        current_floor,
                    } => {
                        let checked = (|| -> Result<()> {
                        let record = Record::read(&wire)?;
                        let author = record.message.header.author_id;
                        checked_unknown = !self.authors.contains_key(&author);
                        let verified = self
                            .authors
                            .get(&author)
                            .is_some_and(|key| record.verify(&self.room, key).is_ok());
                        if !verified {
                            if want_preview {
                                return Err(Error::StreamRefused(
                                    "private Session signature invalid",
                                ));
                            }
                            checked_invalid = true;
                        } else if record.message.header.iteration
                            >= crate::group::state::ROTATE_AFTER_MESSAGES
                        {
                            if want_preview {
                                return Err(Error::MalformedBundle(
                                    "private drive iteration exceeds rotation bound",
                                ));
                            }
                            self.invalid.push((
                                record.hash(),
                                "private drive iteration exceeds rotation bound".into(),
                            ));
                            checked_invalid = true;
                        } else {
                            let snapshot = store.snapshot()?;
                            let view = governance::View::pinned(
                                &snapshot, sek, &self.room, self.root, self.now,
                            )?;
                            let floor_revision = floor_index::author(
                                entry_store::Transaction::Snapshot(&snapshot),
                                sek,
                                &self.room,
                                &author,
                            )?
                            .revision;
                            let evidence = PullEvidence {
                                floor_revision,
                                authority_generation: view.authority_generation(),
                                membership: self.memberships.get(&self.me).copied().unwrap_or(0),
                                release: self
                                    .drive
                                    .receivers
                                    .get(&(author, record.message.header.chain_id))
                                    .map_or([0; 32], |receiver| {
                                        receiver.history_release_binding().1
                                    }),
                                trust: store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                                    crate::node::trust::TRUST_META_KEY,
                                )?,
                            };
                            drop(view);
                            drop(snapshot);
                            let permitted = self.permitted(store, sek, &record);
                            #[cfg(feature = "authority-candidate")]
                            let permitted =
                                if let (Err(error), Some(floor)) = (&permitted, current_floor) {
                                    if ChannelState::authorization_refreshing(error) {
                                        self.remember_current_floor(
                                            store, sek, &record, floor, &check,
                                        )?;
                                        self.permitted(store, sek, &record)
                                    } else {
                                        permitted
                                    }
                                } else {
                                    permitted
                                };
                            let allowed = match permitted {
                                Ok(allowed) => allowed,
                                Err(error) if floor_index::preparing(&error) => return Err(error),
                                // Unproved records stay undisclosed; they do not
                                // pin another Session's signed current selection.
                                Err(error)
                                    if current_floor.is_some()
                                        && ChannelState::authorization_refreshing(&error) =>
                                {
                                    false
                                }
                                Err(error) => return Err(error),
                            };
                            if want_preview {
                                preview = Some(if !allowed {
                                    None
                                } else {
                                    match self.preview(store, sek, &record) {
                                        Ok(row) => row,
                                        Err(Error::SignatureInvalid)
                                        | Err(Error::MalformedBundle(
                                            "group skipped-key cache full",
                                        ))
                                        | Err(Error::MalformedBundle(
                                            "group skip gap exceeds MAX_SKIP",
                                        )) => None,
                                        Err(error) => return Err(error),
                                    }
                                });
                            } else {
                                let header = &record.message.header;
                                checked_record = Some(CheckedRecord {
                                    hash: record.hash(),
                                    author_id: header.author_id,
                                    chain_id: header.chain_id,
                                    allowed,
                                    evidence,
                                });
                            }
                        }
                        Ok(())
                        })();
                        if let Err(error) = checked {
                            if floor_index::preparing(&error) {
                                self.work = Work::Check {
                                    wire,
                                    preview: want_preview,
                                    current_floor,
                                };
                            }
                            return Err(error);
                        }
                        checked_wire = Some(wire);
                        (SessionAdvance::Waiting, None)
                    }
                    Work::Cached { hash, at } => {
                        let checked = (|| -> Result<bool> {
                        let snapshot = store.snapshot()?;
                        Ok(
                            match private_index::find(&snapshot, sek, &self.room, &hash)? {
                                Some(id) => match self.at_in(&snapshot, sek, id)? {
                                    Some(saved) => {
                                        saved.row.is_some()
                                            && !expired(
                                                &saved,
                                                at.max(self.now),
                                                self.retention,
                                                &entry_store::fence_snapshot(
                                                    &snapshot, sek, &self.room,
                                                ),
                                            )?
                                            && self.permitted(store, sek, &saved.record)?
                                    }
                                    None => false,
                                },
                                None => false,
                            },
                        )
                        })();
                        cached = Some(match checked {
                            Ok(cached) => cached,
                            Err(error) => {
                                if floor_index::preparing(&error) {
                                    self.work = Work::Cached { hash, at };
                                }
                                return Err(error);
                            }
                        });
                        (SessionAdvance::Waiting, None)
                    }
                    Work::Serve(serving) => {
                        let served = self.serve(store, sek, serving, &check)?;
                        page = served.page;
                        #[cfg(feature = "authority-candidate")]
                        {
                            end_refresh = served.end;
                        }
                        (SessionAdvance::Waiting, None)
                    }
                    Work::Discover(discovery) => {
                        discovered = Some(self.discover(store, sek, discovery, &check)?);
                        (SessionAdvance::Waiting, None)
                    }
                    Work::Admit(admission) => {
                        admitted = Some(self.admit(store, sek, &admission)?);
                        (SessionAdvance::Waiting, None)
                    }
                    Work::PullCursor {
                        peer,
                        cursor,
                        cursors,
                        demands,
                        incarnation,
                        binding,
                        authority,
                        authority_generation,
                        automatic,
                        notice,
                        live,
                    } => {
                        if self.removed.contains(&peer) || self.removed.contains(&self.me) {
                            return Err(Error::StreamRefused("private Session room unavailable"));
                        }
                        self.save_cursor(
                            store,
                            sek,
                            &cursors,
                            &demands,
                            (incarnation, binding),
                            (Some(authority), authority_generation),
                            live.as_ref(),
                            &check,
                        )?;
                        self.gap_changed = live.as_ref().is_some_and(|live| live.after > 0);
                        self.cursor = Some((peer, cursor, demands, automatic, notice));
                        cursor_committed = true;
                        (SessionAdvance::Advanced, None)
                    }
                    Work::GapCheckpoint {
                        bounds,
                        plan,
                        authority,
                        authority_generation,
                        instance,
                    } => {
                        let mut batch = store.batch()?;
                        batch.derived();
                        check(&batch)?;
                        governance::check_removal_generation_in(
                            &batch,
                            sek,
                            &self.room,
                            self.removal_generation,
                        )?;
                        governance::check_authority_generation_in(
                            &batch,
                            sek,
                            &self.room,
                            self.root,
                            self.now,
                            authority_generation,
                        )?;
                        if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                            crate::node::trust::TRUST_META_KEY,
                        )? != authority
                            || self
                                .index
                                .view(Transaction::Batch(&batch), sek, &self.room)?
                                .sparse_history_instance()
                                != instance
                        {
                            return Err(Error::StreamRefused(TRUST_CHANGED));
                        }
                        let next =
                            session_gap::checkpoint_in(&mut batch, sek, &self.room, bounds, plan)?;
                        self.receive_persisting = true;
                        batch.commit()?;
                        self.receive_persisting = false;
                        self.gap_changed = true;
                        gap_checkpoint = Some(next);
                        (SessionAdvance::Advanced, None)
                    }
                };
                Ok(Saved {
                    advance,
                    wait: self.wait,
                    received,
                    preview,
                    checked_wire,
                    #[cfg(feature = "authority-candidate")]
                    current_sources: true,
                    #[cfg(feature = "authority-candidate")]
                    current_sources_changed: self.current_sources_changed,
                    #[cfg(feature = "authority-candidate")]
                    current_source_unavailable: self.current_sources_unavailable,
                    checked_record,
                    checked_invalid,
                    checked_unknown,
                    cached,
                    cursor_committed,
                    gap_checkpoint,
                    page,
                    #[cfg(feature = "authority-candidate")]
                    end_refresh,
                    admitted,
                    discovered,
                    controls_ready: self.controls_ready,
                    session_rendered: self.news.len(),
                })
            })
            }))
            .unwrap_or_else(|_| {
                self.receive_persisting = true;
                Err(Error::Profile("private upgrade worker stopped"))
            });
        CompletedUpgrade {
            pending: self,
            result,
        }
    }

    fn read_private(
        &self,
        sek: &Sek,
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
            sek,
            SegmentKind::PrivateSession,
            id,
            segment,
        )?)
    }
    fn at(&self, store: &Store, sek: &Sek, id: u64) -> Result<Option<Stored>> {
        self.at_in(&store.snapshot()?, sek, id)
    }
    /// The record at arrival position `id` in this exact snapshot: the one its locator was
    /// selected from, so an expiry between the two reads cannot split them.
    fn at_in(
        &self,
        snapshot: &crate::node::store::Snapshot,
        sek: &Sek,
        id: u64,
    ) -> Result<Option<Stored>> {
        snapshot
            .get_segment_bounded(
                &self.room,
                SegmentKind::PrivateSession,
                id,
                2 * crate::node::sessionstream::MAX_RECORD,
            )?
            .map(|segment| self.read_private(sek, id, &segment))
            .transpose()
    }
    fn progress(&mut self, store: &Store, sek: &Sek, next: private_index::Restart) -> Result<()> {
        let mut batch = store.batch()?;
        batch.derived();
        next.queue(&mut batch, sek, &self.room)?;
        batch.commit()?;
        self.progress = next;
        Ok(())
    }
    fn restore(&mut self, store: &Store, sek: &Sek) -> Result<SessionAdvance> {
        let mut bytes = 0usize;
        for _ in 0..WORK_ROWS {
            let Some((id, segment)) = store.snapshot()?.segment_after(
                &self.room,
                SegmentKind::PrivateSession,
                self.progress.after,
            )?
            else {
                let mut next = self.progress.clone();
                next.complete = true;
                next.pending = true;
                next.pending_after = None;
                next.pending_through = next.next;
                self.progress(store, sek, next)?;
                return Ok(SessionAdvance::Advanced);
            };
            let saved = self.read_private(sek, id, &segment)?;
            let size = saved.record.message.ciphertext.len();
            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            let key = self
                .authors
                .get(&saved.record.message.header.author_id)
                .ok_or(Error::MalformedAtRest("private Session author missing"))?;
            saved.record.verify(&self.room, key)?;
            let mut next = self.progress.clone();
            next.next = next.next.max(
                id.checked_add(1)
                    .ok_or(Error::MalformedAtRest("private Session id exhausted"))?,
            );
            next.after = Some(id);
            if saved.row.is_none() {
                next.pending = true;
                next.pending_after = None;
                next.pending_through = next.next;
            }
            let mut batch = store.batch()?;
            batch.derived();
            private_index::put(&mut batch, sek, &self.room, id, &saved)?;
            next.queue(&mut batch, sek, &self.room)?;
            batch.commit()?;
            self.progress = next;
        }
        Ok(SessionAdvance::Advanced)
    }
    fn floor_sources(&mut self, store: &Store, sek: &Sek) -> Result<SessionAdvance> {
        for _ in 0..WORK_ROWS {
            let snapshot = store.snapshot()?;
            let (after, done) =
                floor_index::source_replay(Transaction::Snapshot(&snapshot), sek, &self.room)?;
            if done {
                self.floor_replay_done = true;
                return Ok(SessionAdvance::Advanced);
            }
            let next = snapshot.segment_after(
                &self.room,
                SegmentKind::LogDb,
                (after != 0).then_some(after),
            )?;
            let Some((id, segment)) = next else {
                drop(snapshot);
                let mut batch = store.batch()?;
                batch.derived();
                floor_index::save_source_replay(&mut batch, sek, &self.room, after, true)?;
                batch.commit()?;
                self.floor_replay_done = true;
                return Ok(SessionAdvance::Advanced);
            };
            let wire = open_segment(sek, SegmentKind::LogDb, id, &segment)?;
            let entry =
                Transaction::Snapshot(&snapshot).stored_entry(sek, &self.room, id, &wire)?;
            let hash = entry.entry_hash();
            let read = self
                .index
                .view(Transaction::Snapshot(&snapshot), sek, &self.room)?;
            let published = read.log_id(&hash)? == Some(id);
            drop(read);
            drop(snapshot);
            let mut batch = store.batch()?;
            batch.derived();
            if published
                && entry
                    .payload
                    .as_deref()
                    .is_some_and(super::super::session_floor::is_session_floor)
            {
                private_index::observe_public(&mut batch, sek, &self.room, &entry, self.epoch)?;
                governance::queue_floor_eligibility_in(&mut batch, sek, &self.room, &entry, id)?;
            }
            floor_index::save_source_replay(&mut batch, sek, &self.room, id, false)?;
            batch.commit()?;
        }
        Ok(SessionAdvance::Advanced)
    }

    fn public_generation(
        &mut self,
        store: &Store,
        sek: &Sek,
        through: u64,
    ) -> Result<SessionAdvance> {
        // One pinned active-body view and one derived transaction per bounded quantum.
        // Each iteration reads its real in-batch cursor; a crash loses the whole slice,
        // never leaves skipped positions or a prefix ahead of its observed bodies.
        let read = self.index.read(store, sek, &self.room)?;
        let mut batch = store.batch()?;
        batch.derived();
        let mut bytes = 0usize;
        let mut advanced = false;
        for _ in 0..WORK_ROWS {
            let fact = private_index::control_in(&batch, sek, &self.room, &self.me)?;
            if fact.public_observed_through >= through {
                break;
            }
            let seq = fact
                .public_observed_through
                .checked_add(1)
                .ok_or(Error::MalformedAtRest("public Drive observation exhausted"))?;
            let Some(entry) = read.public_generation_entry(&self.me, seq)? else {
                self.wait = Some(UpgradeWait::ControlEntry {
                    author: self.me,
                    seq,
                });
                break;
            };
            let size = entry.payload.as_ref().map_or(0, Vec::len);
            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            private_index::observe_public_generation(&mut batch, sek, &self.room, &entry, true)?;
            advanced = true;
        }
        drop(read);
        if advanced {
            batch.commit()?;
        }
        Ok(if !advanced && self.wait.is_some() {
            SessionAdvance::Waiting
        } else {
            SessionAdvance::Advanced
        })
    }

    /// The bounded control catch-up. An author whose control frontier it completes, and whose
    /// Session controls were not current before it (`control_ready`, read once before its first
    /// row here and once at its head), became current in this step: `controls_ready`.
    fn controls(&mut self, store: &Store, sek: &Sek) -> Result<SessionAdvance> {
        let mut bytes = 0usize;
        let mut advanced = false;
        // The author this step is catching up, and whether its controls were current before.
        let mut was: Option<(Digest32, bool)> = None;
        for _ in 0..WORK_ROWS {
            let author = match self.controls_after {
                Some(after) => self
                    .heads
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .next()
                    .map(|(a, _)| *a),
                None => self.heads.keys().next().copied(),
            };
            let Some(author) = author else {
                self.controls_after = None;
                return Ok(SessionAdvance::Advanced);
            };
            let snapshot = store.snapshot()?;
            let fact = private_index::control(&snapshot, sek, &self.room, &author)?;
            let head = self.heads[&author];
            let floor =
                floor_index::author(Transaction::Snapshot(&snapshot), sek, &self.room, &author)?
                    .through;
            let through = fact.through.min(floor);
            if through >= head {
                self.controls_after = Some(author);
                continue;
            }
            let seq = through
                .checked_add(1)
                .ok_or(Error::MalformedAtRest("Session control frontier exhausted"))?;
            let read = self.index.read(store, sek, &self.room)?;
            if was.is_none_or(|(at, _)| at != author) {
                let ready =
                    control_ready(&read, sek, &self.room, &author, head, self.controls_pending)?;
                was = Some((author, ready));
            }
            let entry = read
                .get(&author, seq)?
                .ok_or(Error::MalformedAtRest("Session control entry missing"))?;
            let hash = entry.entry_hash();
            if read.log_id(&hash)?.is_none() {
                self.wait = Some(UpgradeWait::ControlEntry { author, seq });
                return Ok(if advanced {
                    SessionAdvance::Advanced
                } else {
                    SessionAdvance::Waiting
                });
            }
            drop(read);
            let entry = self
                .index
                .order_view(store, sek, &self.room)?
                .entry(&hash)?
                .ok_or(Error::MalformedAtRest(
                    "published Session control entry missing",
                ))?;
            let size = entry.payload.as_ref().map_or(0, Vec::len);
            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            let mut batch = store.batch()?;
            batch.derived();
            private_index::observe_public(&mut batch, sek, &self.room, &entry, self.epoch)?;
            batch.commit()?;
            advanced = true;
            if seq == head {
                self.controls_after = Some(author);
                if was == Some((author, false))
                    && control_ready(
                        &self.index.read(store, sek, &self.room)?,
                        sek,
                        &self.room,
                        &author,
                        head,
                        self.controls_pending,
                    )?
                {
                    self.controls_ready = true;
                }
            }
        }
        Ok(SessionAdvance::Advanced)
    }
    fn legacy_after(
        &self,
        store: &Store,
        sek: &Sek,
        work: &LegacyCursor,
    ) -> Result<Option<(u64, Entry)>> {
        let snapshot = store.snapshot()?;
        let Some((id, sealed)) =
            snapshot.segment_after(&self.room, SegmentKind::LogDb, work.after)?
        else {
            return Ok(None);
        };
        if id >= work.through {
            return Ok(None);
        }
        let wire = open_segment(sek, SegmentKind::LogDb, id, &sealed)?;
        let entry = Transaction::Snapshot(&snapshot).stored_entry(sek, &self.room, id, &wire)?;
        if self
            .index
            .view(Transaction::Snapshot(&snapshot), sek, &self.room)?
            .log_id(&entry.entry_hash())?
            != Some(id)
        {
            return Err(Error::MalformedAtRest(
                "private migration unpublished entry",
            ));
        }
        Ok(Some((id, entry)))
    }
    fn legacy(
        &mut self,
        store: &Store,
        sek: &Sek,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<SessionAdvance> {
        if self.legacy_pending {
            let read = self.index.read(store, sek, &self.room)?;
            for (author, verified) in &self.heads {
                if !control_ready(
                    &read,
                    sek,
                    &self.room,
                    author,
                    *verified,
                    self.controls_pending,
                )? {
                    self.wait = Some(UpgradeWait::ControlFrontier {
                        author: *author,
                        through: *verified,
                    });
                    return Ok(SessionAdvance::Waiting);
                }
            }
            self.legacy_pending = false;
            self.legacy = Some(LegacyCursor {
                through: self.next_log_id,
                after: None,
                migrating: false,
            });
        }
        let Some(mut work) = self.legacy.clone() else {
            return Ok(SessionAdvance::Complete);
        };
        let mut bytes = 0usize;
        for _ in 0..WORK_ROWS {
            let Some((id, entry)) = self.legacy_after(store, sek, &work)? else {
                if !work.migrating {
                    work.migrating = true;
                    work.after = None;
                    self.legacy = Some(work);
                    return Ok(SessionAdvance::Advanced);
                }
                let mut next = self.progress.clone();
                next.pending = true;
                next.pending_after = None;
                next.pending_through = next.next;
                let mut batch = store.batch()?;
                {
                    let mut index = self.index.write(&mut batch, sek, &self.room)?;
                    index.clear_retained_step_marker()?;
                    index.seal()?;
                }
                next.queue(&mut batch, sek, &self.room)?;
                check(&batch)?;
                batch.commit()?;
                self.index.committed();
                self.progress = next;
                self.entries_changed = true;
                self.legacy = None;
                return Ok(SessionAdvance::Advanced);
            };
            let size = entry.payload.as_ref().map_or(0, Vec::len);
            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            if entry
                .payload
                .as_deref()
                .is_some_and(|body| is_step_body(&self.room, body))
            {
                let result = if work.migrating {
                    self.migrate_row(store, sek, entry, check)
                } else {
                    if let Ok(record) = Record::legacy(entry) {
                        let author = record.message.header.author_id;
                        if self
                            .authors
                            .get(&author)
                            .is_some_and(|key| record.verify(&self.room, key).is_ok())
                        {
                            let mut batch = store.batch()?;
                            private_index::observe_control(
                                &mut batch,
                                sek,
                                &self.room,
                                &author,
                                private_index::Control {
                                    generation: Some(record.message.header.chain_id),
                                    ..Default::default()
                                },
                            )?;
                            check(&batch)?;
                            batch.commit()?;
                        }
                    }
                    Ok(())
                };
                if let Err(error) = result {
                    self.legacy = Some(work);
                    if ChannelState::authorization_refreshing(&error)
                        || governance::refreshing(&error)
                    {
                        self.wait = Some(UpgradeWait::Governance);
                        return Ok(SessionAdvance::Waiting);
                    }
                    return Err(error);
                }
            }
            work.after = Some(id);
            self.legacy = Some(work.clone());
        }
        self.legacy = Some(work);
        Ok(SessionAdvance::Advanced)
    }
    fn current_drive(&self, store: &Store, sek: &Sek, author: &Digest32) -> Result<bool> {
        if self.removed.contains(author) || self.removed.contains(&self.me) {
            return Ok(false);
        }
        if *author == self.me {
            return Ok(true);
        }
        if !self.authors.contains_key(author) || self.me_left {
            return Ok(false);
        }
        if self.controls_pending {
            return Err(Error::StreamRefused(CONTROL_REFRESHING));
        }
        let snapshot = store.snapshot()?;
        let transaction = Transaction::Snapshot(&snapshot);
        let fact = private_index::control(&snapshot, sek, &self.room, author)?;
        if fact.through < self.heads.get(author).copied().unwrap_or(0) {
            return Err(Error::StreamRefused(CONTROL_REFRESHING));
        }
        let floor = floor_index::author(transaction, sek, &self.room, author)?;
        if floor.through < self.heads.get(author).copied().unwrap_or(0) {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        let newest = floor.announced.into_iter().chain(fact.generation).max();
        let Some(generation) = newest else {
            return Ok(false);
        };
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        let restored = !view.validated_member_removals(author)?.is_empty()
            || !view.validated_member_removals(&self.me)?.is_empty();
        drop(view);
        drop(snapshot);
        if floor.announced == Some(generation) && restored {
            let membership = self.memberships.get(&self.me).copied().unwrap_or(0);
            return Ok(floor_index::authorized_floor_step(
                store,
                sek,
                &self.room,
                self.root,
                self.now,
                &(*author, self.me, self.epoch, generation),
                membership,
                true,
            )?
            .ok_or(Error::StreamRefused(floor_index::REFRESHING))?
            .is_some());
        }
        if restored {
            return Ok(false);
        }
        if floor.announced == Some(generation) {
            return Ok(floor_index::floor(
                Transaction::Snapshot(&store.snapshot()?),
                sek,
                &self.room,
                &(*author, self.me, self.epoch, generation),
            )?
            .is_some_and(|(membership, _, _)| {
                self.memberships.get(&self.me) == Some(&membership)
            }));
        }
        self.receiver_fact((*author, generation), None)
    }
    fn receiver_fact(&self, slot: (Digest32, u64), iteration: Option<u64>) -> Result<bool> {
        if let Some(input) = &self.receiver_metadata {
            let mut input = input.borrow_mut();
            let query = (slot, iteration);
            let answer = match iteration {
                None => input
                    .presence
                    .filter(|(held, _)| *held == slot)
                    .map(|(_, yes)| yes),
                Some(iteration) => input
                    .iteration
                    .filter(|(held, at, _)| *held == slot && *at == iteration)
                    .map(|(_, _, yes)| yes),
            };
            if let Some(answer) = answer {
                return Ok(answer);
            }
            input.requested = Some(query);
            return Err(Error::Profile("legacy receiver input pending"));
        }
        Ok(self.drive.receivers.get(&slot).is_some_and(|chain| {
            iteration.is_none_or(|iteration| chain.can_open_iteration(iteration))
        }))
    }
    #[cfg(feature = "authority-candidate")]
    fn remember_current_floor(
        &mut self,
        store: &Store,
        sek: &Sek,
        record: &Record,
        signed_floor: (u64, u64),
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        use super::super::session_projection::current_view;
        let h = &record.message.header;
        let Some(receiver) = self.drive.receivers.get(&(h.author_id, h.chain_id)) else {
            return Ok(());
        };
        let membership = self.memberships.get(&self.me).copied().unwrap_or(0);
        let read = self.index.read(store, sek, &self.room)?;
        let Some((boundary, binding)) = read.current_session_floor_binding(
            h,
            &self.me,
            membership,
            receiver.history_release_binding().1,
            crate::time::Ms(self.now),
        )?
        else {
            return Ok(());
        };
        let key = (h.author_id, self.me, h.epoch, h.chain_id);
        if signed_floor != (boundary.1, boundary.2)
            || current_view::remembers_floor(read.transaction(), sek, &self.room, &key, &binding)?
        {
            return Ok(());
        }
        drop(read);
        // Keep the native generation-continuity decision. A current view
        // cannot bridge a denied range merely because a key remains stored.
        let range = floor_index::continuity_progress(
            store,
            sek,
            &self.room,
            &h.author_id,
            &self.me,
            membership,
        )?;
        let range = match range.decided() {
            Ok(range) => range,
            Err(error) if floor_index::refreshing(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if !range.is_some_and(|(lo, hi)| lo <= (h.epoch, h.chain_id) && (h.epoch, h.chain_id) <= hi)
        {
            return Ok(());
        }
        let mut batch = store.batch()?;
        batch.derived();
        check(&batch)?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        current_view::remember_floor(&mut batch, sek, &self.room, &key, &binding)?;
        batch.commit()
    }

    fn permitted(&self, store: &Store, sek: &Sek, record: &Record) -> Result<bool> {
        self.permitted_to(store, sek, record, &self.me)
    }
    fn permitted_to(
        &self,
        store: &Store,
        sek: &Sek,
        record: &Record,
        recipient: &Digest32,
    ) -> Result<bool> {
        if !self.settled || !self.authors.contains_key(recipient) {
            return Ok(false);
        }
        let Some(membership) = self.memberships.get(recipient).copied() else {
            return Ok(false);
        };
        let header = &record.message.header;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        if view.is_member_removed(&header.author_id)? || view.is_member_removed(recipient)? {
            return Ok(false);
        }
        if let Some(entry) = record.legacy_entry() {
            match view.content_eligibility(entry)? {
                governance::ContentEligibility::Eligible => {}
                governance::ContentEligibility::Ineligible => return Ok(false),
                governance::ContentEligibility::Refreshing => {
                    return Err(Error::StreamRefused(floor_index::REFRESHING));
                }
            }
        }
        let restored = !view.validated_member_removals(recipient)?.is_empty();
        drop(view);
        drop(snapshot);
        if header.author_id == *recipient {
            return Ok(true);
        }
        let read = self.index.read(store, sek, &self.room)?;
        let normal_ready = control_ready(
            &read,
            sek,
            &self.room,
            &header.author_id,
            self.heads.get(&header.author_id).copied().unwrap_or(0),
            self.controls_pending,
        )?;
        let key = (header.author_id, *recipient, header.epoch, header.chain_id);
        #[cfg(feature = "authority-candidate")]
        let exact = if !self.controls_pending
            && *recipient == self.me
            && floor_index::source_replay(read.transaction(), sek, &self.room)?.1
        {
            if read.current_session_generation(
                &header.author_id,
                recipient,
                crate::time::Ms(self.now),
            )? == Some((header.epoch, header.chain_id))
            {
                floor_index::floor(read.transaction(), sek, &self.room, &key)?
            } else if let Some(receiver) = self
                .drive
                .receivers
                .get(&(header.author_id, header.chain_id))
            {
                read.current_retained_session_floor(
                    header,
                    recipient,
                    membership,
                    receiver.history_release_binding().1,
                    crate::time::Ms(self.now),
                )?
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(not(feature = "authority-candidate"))]
        let exact = None;
        drop(read);
        if !normal_ready && exact.is_none() {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        // The exact path proves just one generation, never a denied interval
        // or historical continuity. Both paths check the receiver below.
        let boundary = if exact.is_some() {
            exact
        } else {
            floor_index::authorized_floor_progress(
                store,
                sek,
                &self.room,
                self.root,
                self.now,
                &key,
                membership,
                restored,
                !self.read_only,
            )?
            .decided()?
        };
        let Some((old, iteration, _)) = boundary else {
            return Ok(false);
        };
        if old != membership || header.iteration < iteration {
            return Ok(false);
        }
        // Derived continuity may itself acquire the writer: exclusively a native-worker leaf.
        // A read-only step only looks (`continuity_prepared`).
        let range = if self.read_only {
            floor_index::continuity_prepared(
                store,
                sek,
                &self.room,
                &header.author_id,
                recipient,
                membership,
            )?
        } else {
            floor_index::continuity_progress(
                store,
                sek,
                &self.room,
                &header.author_id,
                recipient,
                membership,
            )?
        }
        .decided()?;
        Ok(range.is_some_and(|(lower, upper)| {
            lower <= (header.epoch, header.chain_id) && (header.epoch, header.chain_id) <= upper
        }))
    }
    fn migrate_row(
        &mut self,
        store: &Store,
        sek: &Sek,
        mut entry: Entry,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        if let Some(input) = &self.receiver_metadata {
            *input.borrow_mut() = LegacyReceiverInput::default();
        }
        loop {
            let result = self.migrate_row_prepared(store, sek, &mut entry, check);
            let requested = self
                .receiver_metadata
                .as_ref()
                .and_then(|input| input.borrow_mut().requested.take());
            let Some((slot, iteration)) = requested else {
                return result;
            };
            // The probe dropped every Store transaction before asking the original
            // room owner for one scalar. Retry this row, not its committed prefix.
            let answer =
                crate::node::channel::semantic_projection::SelectedReceiverInput::metadata(
                    slot, iteration,
                )?;
            if let Some(input) = &self.receiver_metadata {
                let mut input = input.borrow_mut();
                match iteration {
                    None => input.presence = Some((slot, answer)),
                    Some(iteration) => input.iteration = Some((slot, iteration, answer)),
                }
            }
        }
    }

    fn migrate_row_prepared(
        &mut self,
        store: &Store,
        sek: &Sek,
        entry: &mut Entry,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        let hash = entry.entry_hash();
        let before = self
            .index
            .read(store, sek, &self.room)?
            .retention(&hash)?
            .ok_or(Error::MalformedAtRest("legacy step retention missing"))?;
        let permitted = if before.cache_id.is_some() || entry.skeleton.author_id == self.me {
            true
        } else if let Ok(record) = Record::legacy(entry.clone()) {
            self.permitted(store, sek, &record)?
        } else {
            false
        };
        let author = entry.skeleton.author_id;
        let current_drive = if before.cache_id.is_some() {
            false
        } else {
            self.current_drive(store, sek, &author)?
        };
        let mut batch = store.batch()?;
        if !super::super::retention_clock::matches_policy(
            &batch,
            sek,
            &self.room,
            self.retention.generation,
        )? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        let tracked = self
            .index
            .view(Transaction::Batch(&batch), sek, &self.room)?
            .retention(&hash)?
            .ok_or(Error::MalformedAtRest("legacy step retention missing"))?;
        let cached = match tracked.cache_id {
            Some(id) => {
                let segment = batch
                    .get_segment(&self.room, SegmentKind::PlaintextCache, id)?
                    .ok_or(Error::MalformedAtRest("legacy Session cache missing"))?;
                let CacheRow::Session(row) = parse_cache(&open_segment(
                    sek,
                    SegmentKind::PlaintextCache,
                    id,
                    &segment,
                )?)?
                else {
                    return Err(Error::MalformedAtRest("legacy Session cache kind"));
                };
                if row.entry_hash != hash || row.author != entry.skeleton.author_id {
                    return Err(Error::MalformedAtRest("legacy Session cache binding"));
                }
                Some(row)
            }
            None => None,
        };
        private_index::observe_public(&mut batch, sek, &self.room, entry, self.epoch)?;
        let record = Record::legacy(entry.clone()).ok().filter(|record| {
            self.authors
                .get(&author)
                .is_some_and(|key| record.verify(&self.room, key).is_ok())
        });
        let mut next = self.progress.next.max(1);
        if private_index::find_in(&batch, sek, &self.room, &hash)?.is_none() {
            let retain = record.is_some()
                && (cached.is_some() || (current_drive && (permitted || author == self.me)));
            if let Some(record) = record.filter(|_| retain) {
                let saved = Stored {
                    record,
                    row: cached,
                    opener: None,
                    first_seen: tracked.first_seen_ms,
                    arrival: tracked.arrival,
                    attention_after: None,
                };
                // What a lengthening keeps expired here is not stored again as a private item,
                // so no stored item is ever covered (`history::State::clean`).
                let fenced = expired(
                    &saved,
                    self.now,
                    crate::node::retention::Expiry {
                        ttl: [0; 2],
                        fence: self.retention.fence,
                        generation: self.retention.generation,
                    },
                    &entry_store::fence_batch(&batch, sek, &self.room),
                )?;
                if !fenced {
                    let id = next;
                    next = id
                        .checked_add(1)
                        .ok_or(Error::SizeLimitExceeded("private Session records"))?;
                    let segment =
                        seal_segment(sek, SegmentKind::PrivateSession, id, &saved.bytes())?;
                    batch.put_segment(&self.room, SegmentKind::PrivateSession, id, &segment)?;
                    private_index::put(&mut batch, sek, &self.room, id, &saved)?;
                }
            }
        }
        let dropped = u64::from(entry.prune_payload());
        {
            let mut index = self.index.write(&mut batch, sek, &self.room)?;
            index.committing(self.next_log_id);
            index.put(entry)?;
            index.set_retention(hash, None)?;
            index.seal()?;
        }
        let age = seal_segment(
            sek,
            SegmentKind::Index,
            tracked.log_id,
            &first_seen_bytes(tracked.first_seen_ms, true, tracked.arrival),
        )?;
        batch.put_segment(&self.room, SegmentKind::Index, tracked.log_id, &age)?;
        if let Some(cache) = tracked.cache_id {
            batch.delete_segment(&self.room, SegmentKind::PlaintextCache, cache)?;
        }
        check(&batch)?;
        batch.commit()?;
        self.progress.next = next;
        self.index.committed();
        self.entries_changed = true;
        self.body_changes += dropped;
        Ok(())
    }
    fn receive(
        &mut self,
        store: &Store,
        sek: &Sek,
        wire: &[u8],
        authority: Option<TrustNonce>,
    ) -> Result<Digest32> {
        self.receive_persisting = false;
        let record = Record::read(wire)?;
        let hash = record.hash();
        self.receive_persisting = true;
        let id = private_index::find(&store.snapshot()?, sek, &self.room, &hash)?;
        let known = id.map(|id| self.at(store, sek, id)).transpose()?.flatten();
        self.receive_persisting = false;
        if known.as_ref().is_some_and(|saved| saved.row.is_some()) {
            return Ok(hash);
        }
        let author = record.message.header.author_id;
        let key = self
            .authors
            .get(&author)
            .ok_or(Error::StreamRefused("private Session author unknown"))?;
        record.verify(&self.room, key)?;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        if view.is_member_removed(&author)? || view.is_member_removed(&self.me)? {
            return Err(Error::StreamRefused("private Session member was removed"));
        }
        let restored = !view.validated_member_removals(&author)?.is_empty()
            || !view.validated_member_removals(&self.me)?.is_empty();
        drop(view);
        drop(snapshot);
        if author == self.me {
            return Ok(hash);
        }
        if !self.permitted(store, sek, &record)? {
            return Err(Error::StreamRefused("private Session has no drive grant"));
        }
        let slot = (author, record.message.header.chain_id);
        let receiver = self.drive.receivers.get(&slot).ok_or(Error::StreamRefused(
            "private Session drive key not received",
        ))?;
        let iteration = record.message.header.iteration;
        let mut next_receiver = ReceiverChain::from_state(&receiver.to_state())?;
        let (plaintext, opener) = if receiver.can_open_iteration(iteration) {
            next_receiver.decrypt_private(&record.message)?
        } else {
            let Some(gap) = iteration.checked_sub(receiver.history_release_binding().0) else {
                return Err(Error::StreamRefused(
                    "private Session history release unavailable",
                ));
            };
            if !restored || gap > crate::pairwise::MAX_SKIP {
                return Err(Error::StreamRefused(
                    "private Session history release unavailable",
                ));
            }
            receiver.decrypt_private_retained(&record.message)?
        };
        let plaintext = Zeroizing::new(plaintext);
        let Decoded::Session(content) = crate::node::content::decode(&plaintext)? else {
            return Err(Error::MalformedBundle("private Session content kind"));
        };
        let row = SessionRow {
            entry_hash: hash,
            author,
            created_millis: content.created_millis,
            session_id: content.session_id,
            body: content.body,
        };
        let mut batch = store.batch()?;
        if !super::super::retention_clock::matches_policy(
            &batch,
            sek,
            &self.room,
            self.retention.generation,
        )? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        batch.ruled();
        if let Some(expected) = authority {
            if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != expected
            {
                return Err(Error::StreamRefused(TRUST_CHANGED));
            }
        }
        self.now = self
            .now
            .max(super::super::retention_clock::read_batch(&batch, sek, &self.room)?.observed_ms);
        let arrival = match &known {
            Some(saved) => super::super::retention_clock::Arrival {
                first_seen_ms: saved.first_seen,
                sequence: saved.arrival,
            },
            None => super::super::retention_clock::arrive(&mut batch, sek, &self.room, self.now)?,
        };
        let saved = Stored {
            record,
            row: Some(row),
            opener: Some(opener),
            first_seen: arrival.first_seen_ms,
            arrival: arrival.sequence,
            attention_after: None,
        };
        if expired(
            &saved,
            self.now,
            self.retention,
            &entry_store::fence_batch(&batch, sek, &self.room),
        )? {
            self.receive_persisting = true;
            super::super::retention_clock::observe(&mut batch, sek, &self.room, self.now)?;
            batch.commit()?;
            self.receive_persisting = false;
            return Ok(hash);
        }
        let id = id.unwrap_or(self.progress.next.max(1));
        let next = id
            .checked_add(1)
            .ok_or(Error::SizeLimitExceeded("private Session records"))?;
        self.receive_persisting = true;
        let drive = self.drive.state_with_receiver(Some((slot, &next_receiver)));
        let segment = seal_segment(sek, SegmentKind::PrivateSession, id, &saved.bytes())?;
        let drive_segment = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &drive)?;

        if let Some(old) = batch.get_segment(&self.room, SegmentKind::PrivateSession, id)? {
            let old = self.read_private(sek, id, &old)?;
            private_index::remove(&mut batch, sek, &self.room, id, &old)?;
        }
        batch.put_segment(&self.room, SegmentKind::PrivateSession, id, &segment)?;
        batch.put_segment(
            &self.room,
            SegmentKind::KeyMaterial,
            SEG_DRIVE,
            &drive_segment,
        )?;
        private_index::put(&mut batch, sek, &self.room, id, &saved)?;
        batch.commit()?;
        self.drive.receivers.insert(slot, next_receiver);
        self.drive_committed = true;
        self.progress.next = self.progress.next.max(next);
        self.records += 1;
        if let Some(row) = saved.row {
            if !crate::node::drive::is_key_changed(&row.session_id) {
                self.news.push(row.session_id);
            }
        }
        self.receive_persisting = true;
        if self.expiry_allowed {
            sweep_private(store, sek, &self.room, self.now, self.retention, |_| {})?;
        }
        self.receive_persisting = false;
        Ok(hash)
    }
    fn replay(&mut self, store: &Store, sek: &Sek) -> Result<SessionAdvance> {
        let mut next = self.progress.clone();
        let mut bytes = 0usize;
        for _ in 0..WORK_ROWS {
            let id = private_index::unread_after(
                &store.snapshot()?,
                sek,
                &self.room,
                next.pending_after,
            )?;
            let Some(id) = id.filter(|id| *id < next.pending_through) else {
                next.pending = false;
                next.pending_after = None;
                next.next = self.progress.next;
                self.progress(store, sek, next)?;
                return Ok(SessionAdvance::Advanced);
            };
            let saved = self
                .at(store, sek, id)?
                .ok_or(Error::MalformedAtRest("unread Session locator missing"))?;
            let size = saved.record.message.ciphertext.len();
            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                break;
            }
            bytes = bytes.saturating_add(size);
            if saved.row.is_none()
                && self.drive.receivers.contains_key(&(
                    saved.record.message.header.author_id,
                    saved.record.message.header.chain_id,
                ))
            {
                if let Err(error) = self.receive(store, sek, &saved.record.wire(), None) {
                    if governance::refreshing(&error)
                        || floor_index::refreshing(&error)
                        || matches!(&error, Error::StreamRefused(reason) if *reason == CONTROL_REFRESHING)
                    {
                        self.wait = Some(
                            if matches!(&error, Error::StreamRefused(reason) if *reason == CONTROL_REFRESHING)
                            {
                                let author = saved.record.message.header.author_id;
                                UpgradeWait::ControlFrontier {
                                    author,
                                    through: self.heads.get(&author).copied().unwrap_or(0),
                                }
                            } else {
                                UpgradeWait::Governance
                            },
                        );
                        return Ok(SessionAdvance::Waiting);
                    }
                    // Candidate authentication/content failures discard only unread wire;
                    // a failed native read/write never masquerades as an invalid record.
                    if self.receive_persisting
                        || matches!(
                            &error,
                            Error::MalformedAtRest(_)
                                | Error::AtRestLocked
                                | Error::AtRestUnlockFailed
                        )
                    {
                        return Err(error);
                    }
                    if let Some(current) = self.at(store, sek, id)? {
                        if current.row.is_none() {
                            let mut batch = store.batch()?;
                            batch.derived();
                            batch.delete_segment(&self.room, SegmentKind::PrivateSession, id)?;
                            private_index::remove(&mut batch, sek, &self.room, id, &current)?;
                            batch.commit()?;
                            self.invalid
                                .push((current.record.hash(), error.to_string()));
                        }
                    }
                }
            }
            next.pending_after = Some(id);
        }
        next.next = self.progress.next;
        self.progress(store, sek, next)?;
        Ok(SessionAdvance::Advanced)
    }
}

impl ChannelState {
    /// A committed key arrival schedules the original durable unread pass before yielding.
    pub(crate) fn prepare_pending_private_replay(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        let replay = (|| {
            Ok(self.private_policy_ready(store, now.get())?
                && !self.private_sessions.upgrading
                && !self.private_sessions.restoring
                && self.private_sessions.legacy_work.is_none()
                && self.private_sessions.legacy_pending.is_empty()
                // Candidate replay checks each actual record in `receive` instead of
                // waiting for unrelated authors before it can examine any record.
                && (cfg!(feature = "authority-candidate")
                    || self.current_session_controls_ready(store)?))
        })();
        self.prepare_private_component(store, owner, now, false, Work::ScheduleReplay { replay })
    }

    #[cfg(feature = "authority-candidate")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_pending_current_sources(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        author: Digest32,
        view: &crate::node::sessionstream::current::View,
        authority: TrustNonce,
        unavailable: &[u64],
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        self.prepare_private_component(
            store,
            owner,
            now,
            false,
            Work::CurrentSources {
                author,
                membership: view.membership,
                head: view
                    .head
                    .as_deref()
                    .copied()
                    .ok_or(Error::StreamRefused("current Session source head missing"))?,
                sources: view
                    .sources
                    .iter()
                    .filter(|source| !unavailable.contains(&source.generation))
                    .cloned()
                    .collect(),
                authority,
                restart_unavailable: false,
            },
        )
    }

    /// Use authorize-only for every live page record before applying its first record;
    /// use preview before each individual apply, with the previous real receiver install.
    pub(crate) fn prepare_pending_private_check(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        wire: Vec<u8>,
        (preview, current_floor): (bool, Option<(u64, u64)>),
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, now)?;
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        if wire.len() > crate::node::sessionstream::MAX_RECORD {
            return Err(Error::SizeLimitExceeded("private Session record"));
        }
        self.prepare_private_component(
            store,
            owner,
            now,
            false,
            Work::Check {
                wire,
                preview,
                current_floor,
            },
        )
    }

    pub(crate) fn prepare_pending_private_cached(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        hash: Digest32,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        self.prepare_private_component(
            store,
            owner,
            now,
            false,
            Work::Cached {
                hash,
                at: self.now_hint,
            },
        )
    }

    pub(crate) fn prepare_pending_private_cursor(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        request: LivePullCursorRequest,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        let (
            peer,
            cursor,
            revision,
            authority,
            blocked,
            gap,
            unknown,
            gap_stamp,
            opening_basis,
            skipped,
            recent_gap,
        ) = request;
        self.require_governance_ready(store, now)?;
        if self.poisoned.get()
            || self.private_sessions.revision != revision
            || !self.private_peer_current(store, &peer)?
        {
            return Err(Error::StreamRefused(
                "private live request or authority changed",
            ));
        }
        let mut cursors = self.private_sessions.cursors.clone();
        cursors.insert(peer, cursor.clone());
        let mut demands = self.private_sessions.demands.clone();
        let new_demand = !blocked.is_empty() || gap || unknown.is_some();
        let rediscover = !demands.contains_key(&peer)
            && demands.values().any(|demand| {
                !demand.marks.is_empty()
                    || demand.range.is_some()
                    || demand.projection.is_some()
                    || demand.unidentified
            });
        let foreign_unknown = demands.values().any(|demand| {
            demand.range.is_some() || demand.projection.is_some() || demand.unidentified
        });
        let incarnation_changed = demands
            .get(&peer)
            .is_some_and(|demand| demand.incarnation != cursor.incarnation);
        if new_demand || incarnation_changed || rediscover {
            let demand = demands.entry(peer).or_insert_with(|| PullDemand {
                incarnation: cursor.incarnation,
                marks: BTreeMap::new(),
                range: None,
                scan_after: None,
                scan_through: None,
                pending: Vec::new(),
                completed_stamp: None,
                active_stamp: None,
                successor_stamp: None,
                unidentified: rediscover && foreign_unknown,
                rediscover,
                projection: None,
                pending_projection: false,
                recent: None,
            });
            if demand.incarnation != cursor.incarnation {
                demand.unidentified |= demand.range.is_some() || demand.projection.is_some();
                demand.rediscover |= !demand.marks.is_empty();
                demand.range = None;
                demand.scan_after = None;
                demand.scan_through = None;
                demand.pending.clear();
                demand.recent = None;
                self.private_sessions.yield_old.remove(&peer);
                demand.completed_stamp = None;
                demand.active_stamp = None;
                demand.successor_stamp = None;
                demand.projection = None;
                demand.pending_projection = false;
                demand.incarnation = cursor.incarnation;
            }
            if let Some((lo, hi)) = unknown {
                demand.extend_range(lo, hi, gap_stamp, true);
            }
            if gap {
                let lo = self
                    .private_recovery_after(&peer, cursor.incarnation)
                    .saturating_add(1)
                    .max(1);
                if lo <= cursor.after {
                    demand.extend_range(lo, cursor.after, gap_stamp, true);
                }
            }
            if let Some((carried_lo, hi)) = recent_gap.filter(|_| gap) {
                let previous = self.private_recovery_after(&peer, cursor.incarnation);
                if previous > 0 {
                    let lo = carried_lo.max(previous.saturating_add(1));
                    if lo <= hi {
                        demand.ready_recent(lo, hi);
                    }
                }
            }
            for (locator, header, projection_wait) in blocked {
                let mark = PullMark {
                    incarnation: cursor.incarnation,
                    position: locator.id,
                    author: header.author_id,
                    chain: header.chain_id,
                    evidence: header.evidence,
                    projection_wait,
                };
                if demand.marks.contains_key(&locator.hash)
                    || demand.marks.len() < PULL_MARKS_PER_DONOR
                {
                    demand.marks.insert(locator.hash, mark);
                } else if projection_wait.is_some() {
                    demand.extend_projection(locator.id, opening_basis);
                } else {
                    demand.extend_range(locator.id, locator.id, gap_stamp, false);
                    if let Some(stamp) = gap_stamp {
                        demand.wait_recent(locator.id, stamp);
                    }
                }
            }
        }
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let live = session_gap::LiveBoundary {
            scope: session_gap::Scope {
                instance: view.history_instance(),
                donor: peer,
                incarnation: cursor.incarnation,
                grant: self.session_gap_grant_in(&view)?,
                pull_grant: self.private_pull_binding(),
            },
            previous: self.private_sessions.cursors.get(&peer).cloned(),
            after: cursor.after,
            skipped,
        };
        let snapshot = view.snapshot();
        let authority_generation = governance::View::pinned(
            snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            now.get(),
        )?
        .authority_generation();
        let work = Work::PullCursor {
            peer,
            cursor,
            cursors,
            demands,
            incarnation: self.private_sessions.incarnation,
            binding: self.private_pull_binding(),
            authority,
            authority_generation: Some(authority_generation),
            automatic: new_demand
                || rediscover
                || incarnation_changed
                || self.private_refetch_evidence_changed(store)?,
            notice: None,
            live: Some(live),
        };
        self.prepare_private_component(store, owner, now, false, work)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_pending_private_auto_cursor(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        peer: Digest32,
        revision: u64,
        authority: TrustNonce,
        selected: &AutoSelection,
        page: &Page,
        missing: Vec<Locator>,
        blocked: Vec<(Locator, CheckedRecord, Option<Digest32>)>,
        resolved: Vec<Digest32>,
        opening_basis: Digest32,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, now)?;
        if self.poisoned.get()
            || self.private_sessions.revision != revision
            || !self.private_peer_current(store, &peer)?
            || selected.query != page.query
            || selected.cursor.incarnation != page.cursor.incarnation
        {
            return Err(Error::StreamRefused("private refetch authority changed"));
        }
        let held = self
            .private_sessions
            .demands
            .get(&peer)
            .ok_or(Error::StreamRefused("private refetch demand missing"))?;
        let current_stamp = self.private_refetch_stamp(store, held)?;
        let attempted_evidence =
            if let PrivateQuery::ArchiveRecords { positions, .. } = &selected.query {
                positions
                    .first()
                    .zip(selected.attempted)
                    .map(|(position, (evidence, projection))| (position.hash, evidence, projection))
            } else {
                None
            };
        let current_basis = if selected.projection {
            self.private_opening_basis(store)?
        } else {
            None
        };
        let mut demands = self.private_sessions.demands.clone();
        for hash in &resolved {
            for demand in demands.values_mut() {
                demand.marks.remove(hash);
            }
        }
        if !resolved.is_empty()
            && blocked.is_empty()
            && demands.values().all(|demand| demand.marks.is_empty())
        {
            for demand in demands.values_mut() {
                demand.rediscover = false;
            }
        }
        let demand = demands
            .get_mut(&peer)
            .ok_or(Error::StreamRefused("private refetch demand missing"))?;
        let recent_origin = selected.recent || demand.recent_pending();
        if selected.projection {
            let projection = demand
                .projection
                .as_mut()
                .ok_or(Error::Profile("private projection range missing"))?;
            if let Some(basis) = current_basis {
                let active = projection.active_basis.unwrap_or(selected.stamp);
                projection.successor_basis = (basis != active).then_some(basis);
            }
        } else if !recent_origin
            && (demand.active_stamp.is_some()
                || matches!(&selected.query, PrivateQuery::ArchiveInventory { .. }))
        {
            let active = demand.active_stamp.unwrap_or(selected.stamp);
            demand.successor_stamp = (current_stamp != active).then_some(current_stamp);
        }
        let mut notice = None;
        match &selected.query {
            PrivateQuery::ArchiveInventory { lo, hi, .. } => {
                if !demand.pending.is_empty() {
                    return Err(Error::Profile(
                        "private refetch inventory crossed pending records",
                    ));
                }
                if selected.recent {
                    let recent = demand.recent.get_or_insert_with(PullRecent::default);
                    if let Some((first, last)) = recent.range {
                        // Only the captured prefix is spent. A late lower arrival and every
                        // higher suffix survive this already-in-flight bounded query.
                        if first == *lo {
                            recent.range = if *hi >= last {
                                None
                            } else {
                                Some((hi.saturating_add(1), last))
                            };
                            // The awakened suffix is unattempted ready work. A blocker
                            // from this prefix must not rewind it under the old wait stamp.
                            recent.wait = None;
                        }
                    }
                    recent.saved_projection = Some(demand.pending_projection);
                    demand.pending_projection = false;
                } else if selected.projection {
                    demand.pending_projection = true;
                    let projection = demand
                        .projection
                        .as_mut()
                        .ok_or(Error::Profile("private projection range missing"))?;
                    projection.active_basis.get_or_insert(selected.stamp);
                    projection
                        .scan_through
                        .get_or_insert(projection.range.1.min(selected.cursor.after));
                    projection.scan_after = Some(*hi);
                    if current_basis == Some(selected.stamp)
                        && projection.range.0 == *lo
                        && page.cursor.after > *lo
                    {
                        let next = page.cursor.after.min(hi.saturating_add(1));
                        projection.range.0 = next.min(projection.range.1.saturating_add(1));
                        notice = Some(format!(
                            "private Session donor {} reports no retained records below position {next}",
                            crate::node::link::b32_encode(&peer),
                        ));
                    }
                } else {
                    demand.pending_projection = false;
                    demand.active_stamp.get_or_insert(selected.stamp);
                    let frontier = if demand.unidentified || demand.rediscover {
                        selected.cursor.after
                    } else {
                        demand
                            .range
                            .map_or(*hi, |(_, end)| end.min(selected.cursor.after))
                    };
                    demand.scan_through.get_or_insert(frontier);
                    demand.scan_after = Some(*hi);
                    if current_stamp == selected.stamp {
                        if let Some((first, last)) = demand.range {
                            if first == *lo && page.cursor.after > first {
                                let next = page.cursor.after.min(hi.saturating_add(1));
                                notice = Some(format!(
                                    "private Session donor {} reports no retained records below position {next}",
                                    crate::node::link::b32_encode(&peer),
                                ));
                                demand.range = (next <= last).then_some((next, last));
                            }
                        }
                    }
                }
                demand.pending = missing;
            }
            PrivateQuery::ArchiveRecords { positions, .. } => {
                for position in positions {
                    demand.pending.retain(|pending| {
                        pending.id != position.id || pending.hash != position.hash
                    });
                }
                if let Some((hash, evidence, projection)) = attempted_evidence {
                    if let Some(mark) = demand.marks.get_mut(&hash) {
                        mark.evidence = evidence;
                        mark.projection_wait = projection;
                    }
                }
                for (locator, header, projection_wait) in blocked {
                    if let Some(mark) = demand.marks.get_mut(&locator.hash) {
                        mark.evidence = header.evidence;
                        mark.projection_wait = projection_wait;
                    } else if demand.marks.len() < PULL_MARKS_PER_DONOR {
                        demand.marks.insert(
                            locator.hash,
                            PullMark {
                                incarnation: selected.cursor.incarnation,
                                position: locator.id,
                                author: header.author_id,
                                chain: header.chain_id,
                                evidence: header.evidence,
                                projection_wait,
                            },
                        );
                    } else if projection_wait.is_some() {
                        demand.extend_projection(locator.id, opening_basis);
                    } else {
                        demand.extend_range(locator.id, locator.id, Some(current_stamp), false);
                        demand.wait_recent(locator.id, current_stamp);
                    }
                }
            }
            PrivateQuery::LiveTail { .. } => {
                return Err(Error::Profile("private refetch query changed"))
            }
            #[cfg(feature = "authority-candidate")]
            PrivateQuery::Current { .. } | PrivateQuery::Reconcile { .. } => {
                return Err(Error::Profile("private refetch query changed"))
            }
        }
        if recent_origin {
            demand.restore_recent_projection();
        } else {
            demand.finish_scan();
        }
        if !recent_origin
            && demand
                .projection
                .as_ref()
                .is_some_and(|projection| projection.range.0 > projection.range.1)
        {
            demand.projection = None;
        }
        let cursors = self.private_sessions.cursors.clone();
        let cursor = cursors
            .get(&peer)
            .cloned()
            .ok_or(Error::StreamRefused("private refetch boundary missing"))?;
        let work = Work::PullCursor {
            peer,
            cursor,
            cursors,
            demands,
            incarnation: self.private_sessions.incarnation,
            binding: self.private_pull_binding(),
            authority,
            authority_generation: Some(selected.authority_generation),
            automatic: true,
            notice,
            live: None,
        };
        self.prepare_private_component(store, owner, now, false, work)
    }

    pub(crate) fn private_auto_in_flight(&self, peer: &Digest32, revision: u64) -> bool {
        self.private_sessions.revision == revision
            && self.private_sessions.automatic.contains_key(peer)
    }

    pub(crate) fn prepare_pending_private_auto_failure(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        request: (Digest32, u64, TrustNonce),
        error: Error,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        let (peer, revision, authority) = request;
        let selected = self
            .private_sessions
            .automatic
            .remove(&peer)
            .ok_or(Error::StreamRefused("private refetch selection missing"))?;
        let PrivateQuery::ArchiveRecords { positions, .. } = &selected.query else {
            return Err(error);
        };
        self.require_governance_ready(store, now)?;
        if self.private_sessions.revision != revision || !self.private_peer_current(store, &peer)? {
            return Err(Error::StreamRefused("private refetch authority changed"));
        }
        let updates = positions
            .first()
            .zip(selected.attempted)
            .map(|(position, (evidence, projection))| (position.hash, evidence, projection));
        let mut demands = self.private_sessions.demands.clone();
        let demand = demands
            .get_mut(&peer)
            .ok_or(Error::Profile("private refetch demand missing"))?;
        let recent_origin = demand.recent_pending();
        for position in positions {
            demand
                .pending
                .retain(|held| held.id != position.id || held.hash != position.hash);
        }
        if let Some((hash, evidence, projection)) = updates {
            if let Some(mark) = demand.marks.get_mut(&hash) {
                mark.evidence = evidence;
                mark.projection_wait = projection;
            }
        }
        if recent_origin {
            demand.restore_recent_projection();
        } else {
            demand.finish_scan();
        }
        self.set_aside.push(format!(
            "private Session donor could not provide retained activity: {error}"
        ));
        let cursors = self.private_sessions.cursors.clone();
        let cursor = cursors
            .get(&peer)
            .cloned()
            .ok_or(Error::StreamRefused("private refetch boundary missing"))?;
        let work = Work::PullCursor {
            peer,
            cursor,
            cursors,
            demands,
            incarnation: self.private_sessions.incarnation,
            binding: self.private_pull_binding(),
            authority,
            authority_generation: Some(selected.authority_generation),
            automatic: true,
            notice: None,
            live: None,
        };
        self.prepare_private_component(store, owner, now, false, work)
    }
}

impl PendingUpgrade {
    fn preview(&self, store: &Store, sek: &Sek, record: &Record) -> Result<Option<SessionRow>> {
        if let Some(id) = private_index::find(&store.snapshot()?, sek, &self.room, &record.hash())?
        {
            if let Some(saved) = self.at(store, sek, id)? {
                if saved.row.is_some() {
                    return Ok(saved.row);
                }
            }
        }
        let author = record.message.header.author_id;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        if view.is_member_removed(&author)? || view.is_member_removed(&self.me)? {
            return Err(Error::StreamRefused("private Session member was removed"));
        }
        let restored = !view.validated_member_removals(&author)?.is_empty()
            || !view.validated_member_removals(&self.me)?.is_empty();
        drop(view);
        drop(snapshot);
        if author == self.me {
            return Ok(None);
        }
        let receiver = self
            .drive
            .receivers
            .get(&(author, record.message.header.chain_id))
            .ok_or(Error::StreamRefused(
                "private Session drive key not received",
            ))?;
        let iteration = record.message.header.iteration;
        let plain = if receiver.can_open_iteration(iteration) {
            let mut next = ReceiverChain::from_state(&receiver.to_state())?;
            Zeroizing::new(next.decrypt_private(&record.message)?.0)
        } else {
            let Some(gap) = iteration.checked_sub(receiver.history_release_binding().0) else {
                return Ok(None);
            };
            if !restored
                || gap > crate::pairwise::MAX_SKIP
                || !self.permitted(store, sek, record)?
            {
                return Ok(None);
            }
            Zeroizing::new(receiver.decrypt_private_retained(&record.message)?.0)
        };
        let Decoded::Session(content) = crate::node::content::decode(&plain)? else {
            return Err(Error::MalformedBundle("private Session content kind"));
        };
        Ok(Some(SessionRow {
            entry_hash: record.hash(),
            author,
            created_millis: content.created_millis,
            session_id: content.session_id,
            body: content.body,
        }))
    }

    #[allow(clippy::too_many_arguments)] // One cursor checkpoint and its original publication check.
    fn save_cursor(
        &mut self,
        store: &Store,
        sek: &Sek,
        cursors: &BTreeMap<Digest32, Cursor>,
        demands: &BTreeMap<Digest32, PullDemand>,
        source: (Option<Digest32>, Digest32),
        authorization: (Option<TrustNonce>, Option<u64>),
        live: Option<&session_gap::LiveBoundary>,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        let (incarnation, binding) = source;
        let (authority, authority_generation) = authorization;
        if cursors.len() > AUTHORS_HARD_LIMIT {
            return Err(Error::MalformedAtRest("private pull peer bound"));
        }
        let mut e = Encoder::new();
        e.array(5)
            .uint(1)
            .bytes(incarnation.as_ref().map_or(&[][..], |v| &v[..]))
            .bytes(&binding)
            .array(cursors.len());
        for (peer, cursor) in cursors {
            e.array(3)
                .bytes(peer)
                .bytes(&cursor.incarnation)
                .uint(cursor.after);
        }
        encode_pull_demands(&mut e, demands)?;
        let segment = seal_segment(
            sek,
            SegmentKind::KeyMaterial,
            SEG_PRIVATE_PULLS,
            &e.finish(),
        )?;
        let mut batch = store.batch()?;
        batch.derived();
        check(&batch)?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        if let Some(expected) = authority_generation {
            governance::check_authority_generation_in(
                &batch, sek, &self.room, self.root, self.now, expected,
            )?;
        }
        if let Some(expected) = authority {
            if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != expected
            {
                return Err(Error::StreamRefused(TRUST_CHANGED));
            }
        }
        batch.put_segment(
            &self.room,
            SegmentKind::KeyMaterial,
            SEG_PRIVATE_PULLS,
            &segment,
        )?;
        if let Some(live) = live {
            if self
                .index
                .view(Transaction::Batch(&batch), sek, &self.room)?
                .sparse_history_instance()
                != live.scope.instance
            {
                return Err(Error::StreamRefused(
                    "the Session gap room instance changed",
                ));
            }
            session_gap::observe_in(&mut batch, sek, &self.room, live)?;
        }
        self.receive_persisting = true;
        batch.commit()?;
        self.receive_persisting = false;
        Ok(())
    }
}

mod page;
pub(crate) use page::{LivePageResult, PageFlow, PagePreparation, PageResult};
mod expiry;
mod serve;
pub(in crate::node::channel) use expiry::sweep_private;
pub(crate) use serve::{Discovered, MediaAdmission, QUANTUM_BYTES};

impl ChannelState {
    /// Exact backfill cadence: one bounded migration turn, not the
    /// restore/import/replay/expiry prerequisite sequence used before private release.
    pub(crate) fn prepare_pending_legacy_migration(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<Option<Box<PendingUpgrade>>> {
        if self.private_sessions.upgrading
            || self.private_sessions.restoring
            || !self.legacy_private_controls_ready(store)?
        {
            return Ok(None);
        }
        self.prepare_private_component(store, owner, now, false, Work::Legacy)
            .map(Some)
    }
}

impl ChannelState {
    /// Source::write_owned adds its one reservation and pin AFTER this short capture.
    pub(crate) fn prepare_legacy_migration(
        &self,
        store: &Store,
        now: crate::time::Ms,
    ) -> Result<Option<Box<PendingUpgrade>>> {
        if self.private_sessions.upgrading
            || self.private_sessions.restoring
            || !self.legacy_private_controls_ready(store)?
        {
            return Ok(None);
        }
        self.capture_private_component(store, now, false, Work::Legacy)
            .map(Some)
    }
}

/// Shared borrowed control-readiness predicate, used by live and native permission views.
pub(super) fn control_ready(
    read: &entry_store::Read<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    verified: u64,
    controls_pending: bool,
) -> Result<bool> {
    if controls_pending {
        return Ok(false);
    }
    if !floor_index::source_replay(read.transaction(), sek, room)?.1 {
        return Ok(false);
    }
    let target = if read.sparse_enabled() {
        if read.history_control_ready(author, crate::log::history::LogScope::Public)? {
            return Ok(true);
        }
        let state = read.sparse_author(author, crate::log::history::LogScope::Public)?;
        match state.and_then(|state| state.committed) {
            Some(head) => {
                read.history_head(&head)?
                    .ok_or(Error::MalformedAtRest("committed history head missing"))?
                    .root
                    .leaves
            }
            None => verified,
        }
    } else {
        verified
    };
    let transaction = read.transaction();
    let control = match transaction {
        Transaction::Snapshot(snapshot) => private_index::control(snapshot, sek, room, author)?,
        Transaction::Batch(batch) => private_index::control_in(batch, sek, room, author)?,
    }
    .through;
    let floor = floor_index::author(transaction, sek, room, author)?.through;
    // In sparse history the committed head is the target, and the author's feed here stops
    // below a position whose body this node never holds: one its author expired before
    // serving it (`BodyNotHeld`). Requiring that feed to reach the head waited for a body that
    // never comes, and after a restart no Session of the room was shown again.
    let fed = (read.sparse_enabled()
        && !crate::node::mp11_mutant(
            "VOX_MUTANT_CONTROL_WAITS_FOR_BODY",
            "Session controls wait for the author's feed to pass a body never served",
        ))
        || verified >= target;
    Ok(fed && control >= target && floor >= target)
}

impl ChannelState {
    pub(super) fn prepare_pending_gap_checkpoint(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        bounds: crate::node::history_demand::Bounds,
        plan: crate::node::history_demand::PrivatePlan,
        authority: TrustNonce,
        now: crate::time::Ms,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, now)?;
        self.private_history_ask(store, bounds, &plan)?;
        let snapshot = store.snapshot()?;
        let authority_generation = governance::View::pinned(
            &snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            now.get(),
        )?
        .authority_generation();
        let instance = self.history_instance(store)?;
        self.prepare_private_component(
            store,
            owner,
            now,
            false,
            Work::GapCheckpoint {
                bounds,
                plan,
                authority,
                authority_generation,
                instance,
            },
        )
    }
}
