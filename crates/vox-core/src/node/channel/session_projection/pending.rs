//! Owned governance and published-view continuations. Store writer admission belongs only
//! to `run`; preparation and exact-owner installation never acquire it.
use super::super::{entry_store, governance, history, ChannelState};
use super::source::SourcePolicy;
use crate::atrest::sek::WeakSek;
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::identity::composite::CompositePublicKey;
use crate::node::store::Store;
use std::collections::BTreeMap;
use std::sync::Arc;

/// What [`ChannelState::governance_public`] reads: readiness, display revision and expiry, and
/// the semantic facts' readiness, build basis and admin clock.
pub(crate) type GovernancePublic = (bool, u64, u64, (bool, Option<(u64, u64)>, Option<u64>));

#[derive(Clone, Copy)]
pub(crate) enum ProjectionWork {
    Governance,
    RoomViews,
    /// Schedule only after the owned private-Session maintenance step returned Complete
    /// and `needs_session_upgrade()` is false, exactly as the former advance_sessions gate.
    /// One step of the Session view, then one bounded upkeep step of the activity index or
    /// the waiting count (ADR-056 D-3.1).
    Sessions,
}

pub(crate) enum ProjectionProgress {
    Governance(governance::GovernanceProgress),
    RoomViews {
        more: bool,
        finished: bool,
    },
    /// `advanced`: the Session view took a step, and a chain that needs its openings runs
    /// another. `upkeep`: the activity index or the waiting count took one; they are kept a
    /// step at a time and never hold a chain (ADR-056 D-3.2).
    Sessions {
        advanced: bool,
        upkeep: bool,
    },
}

/// Only one source basis travels to the native worker; these payloads never coexist.
enum ProjectionInput {
    Governance {
        semantic: governance::SemanticWork,
        display: Option<governance::Display>,
    },
    Sessions(crate::log::dag::Dag),
    RoomViews,
}

pub(crate) struct PendingProjection {
    owner: Option<Arc<()>>,
    room: Digest32,
    epoch: u64,
    sek: WeakSek,
    root: Digest32,
    me: Digest32,
    authors: BTreeMap<Digest32, CompositePublicKey>,
    policy: SourcePolicy,
    now: u64,
    /// The room's shared log/cache allocator as prepared: a row that comes back takes its new
    /// arrival from it in the governance turn (MP-11); the advanced mark is installed after.
    next_log_id: u64,
    paused_views: bool,
    work: ProjectionWork,
    entries: entry_store::EntryIndex,
    input: ProjectionInput,
    history_pin: Option<history::PendingHistoryRead>,
}

pub(crate) struct CompletedProjection {
    pending: PendingProjection,
    entries_changed: bool,
    /// A governance turn took already shown rows away (MP-11).
    retracted: bool,
    pub(crate) result: Result<ProjectionProgress>,
}

impl CompletedProjection {
    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        self.pending.history_pin.take()
    }

    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        channel.channel_id == self.pending.room
            && channel.epoch == self.pending.epoch
            && self
                .pending
                .owner
                .as_ref()
                .is_some_and(|held| Arc::ptr_eq(held, owner))
            && channel
                .pending_text
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, owner))
    }
}

impl ChannelState {
    pub(crate) fn prepare_pending_projection(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        work: ProjectionWork,
        now: crate::time::Ms,
    ) -> Result<PendingProjection> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        // The legacy cache-only check is a committed read. No no-op derived batch
        // (including room-view readiness checks) is allowed in this preparation.
        let paused_views =
            matches!(work, ProjectionWork::RoomViews) && self.legacy_cache_only(store)?;
        self.now_hint = self.now_hint.max(now.get());
        let pin = self.reserve_pending_write(store, Arc::clone(&owner))?;
        Ok(PendingProjection {
            owner: Some(owner),
            room: self.channel_id,
            epoch: self.epoch,
            sek: self.sek.reader(),
            root: self.genesis.creator_pubkey().fingerprint(),
            me: self.me(),
            authors: if matches!(work, ProjectionWork::Governance) {
                self.authors.clone()
            } else {
                BTreeMap::new()
            },
            policy: self.expiry(),
            now: now.get(),
            next_log_id: self.next_log_id,
            work,
            entries: entry_store::EntryIndex::default(),
            history_pin: Some(pin),
            paused_views,
            input: match work {
                ProjectionWork::Governance => ProjectionInput::Governance {
                    semantic: self
                        .governance_semantic
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take_work(),
                    display: Some(governance::Display::genesis(&self.genesis)),
                },
                ProjectionWork::Sessions => {
                    ProjectionInput::Sessions(self.dag.authored_candidate())
                }
                ProjectionWork::RoomViews => ProjectionInput::RoomViews,
            },
        })
    }

    /// The dispatcher additionally checks the retained room pointer and attachment and
    /// retains the original Computer publication lease through this matching install.
    pub(crate) fn finish_pending_projection(
        &mut self,
        store: &Store,
        completed: CompletedProjection,
    ) -> Result<ProjectionProgress> {
        // A committed governance turn may have taken arrivals from the shared allocator (a row
        // that came back, MP-11), whether or not its result installs here.
        if completed.pending.room == self.channel_id {
            self.install_next_log(completed.pending.next_log_id);
        }
        if !completed
            .pending
            .owner
            .as_ref()
            .is_some_and(|owner| completed.can_install(self, owner))
        {
            return completed.result;
        }
        self.install_projection_result(store, completed)
    }

    fn install_projection_result(
        &mut self,
        store: &Store,
        completed: CompletedProjection,
    ) -> Result<ProjectionProgress> {
        if completed.entries_changed {
            self.entries.committed();
        }
        let retraction = if completed.retracted {
            self.rows_retracted(store)
        } else {
            Ok(())
        };
        let CompletedProjection {
            mut pending,
            result,
            ..
        } = completed;
        let result = retraction.and(result).and_then(|progress| {
            let ProjectionProgress::Governance(mut progress) = progress else {
                return Ok(progress);
            };
            let expired = matches!(&pending.input,
                ProjectionInput::Governance { display: Some(display), .. }
                    if display.valid_until != 0 && self.now_hint >= display.valid_until);
            if progress.ready && expired {
                self.governance_ready = false;
                progress.ready = false;
                progress.pending = true;
                return Ok(ProjectionProgress::Governance(progress));
            }
            let ProjectionInput::Governance {
                semantic,
                mut display,
            } = std::mem::replace(&mut pending.input, ProjectionInput::RoomViews)
            else {
                return Err(Error::MalformedAtRest("governance semantic worker missing"));
            };
            let installed = self
                .governance_semantic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .install(semantic);
            if !installed {
                progress.ready = false;
                progress.pending = true;
                return Ok(ProjectionProgress::Governance(progress));
            }
            if progress.ready {
                let display = display
                    .take()
                    .ok_or(Error::MalformedAtRest("governance display worker missing"))?;
                progress.changed =
                    self.governance_display.revision != display.revision || !self.governance_ready;
                self.governance_display = display;
                self.governance_ready = true;
                // Refresh permission-dependent hints from the cached rows, not their
                // already-held positions, even when this fold's effects are unchanged.
                #[cfg(feature = "authority-candidate")]
                if let Some(snapshot) = self.room_snapshot.current() {
                    if let Some(history) = snapshot.history() {
                        for author in history.authors() {
                            store.touch_history(self.channel_id, *author, Default::default());
                        }
                    }
                }
                if progress.changed {
                    self.owed_decided.governance_changed();
                }
            }
            Ok(ProjectionProgress::Governance(progress))
        });
        if let Some(owner) = &pending.owner {
            self.release_pending_text(owner, false);
        }
        if let Err(error) = &result {
            if !matches!(pending.work, ProjectionWork::Governance) || !governance::refreshing(error)
            {
                self.poison(error);
            }
        }
        self.history_publication_changed.notify_waiters();
        result
    }
    /// Source::write_owned reserves and pins after this committed-read-only callback.
    pub(crate) fn prepare_history_governance_projection(
        &self,
        now: crate::time::Ms,
    ) -> Result<PendingProjection> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        Ok(PendingProjection {
            owner: None,
            room: self.channel_id,
            epoch: self.epoch,
            sek: self.sek.reader(),
            root: self.genesis.creator_pubkey().fingerprint(),
            me: self.me(),
            authors: self.authors.clone(),
            policy: self.expiry(),
            now: now.get(),
            next_log_id: self.next_log_id,
            work: ProjectionWork::Governance,
            paused_views: false,
            entries: entry_store::EntryIndex::default(),
            history_pin: None,
            input: ProjectionInput::Governance {
                semantic: self
                    .governance_semantic
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take_work(),
                display: Some(governance::Display::genesis(&self.genesis)),
            },
        })
    }

    /// Only the matching Source::write_owned install callback calls this: Source owns
    /// room-instance/epoch/owner checks and releases its own reservation after install.
    pub(crate) fn finish_history_governance_projection(
        &mut self,
        store: &Store,
        completed: CompletedProjection,
    ) -> Result<()> {
        self.now_hint = self.now_hint.max(completed.pending.now);
        self.install_next_log(completed.pending.next_log_id);
        self.install_projection_result(store, completed).map(|_| ())
    }

    /// The room's governance as readers and serving take it: readiness, the display's revision
    /// and expiry, and the installed semantic facts. Read around an owned operation's install
    /// (`Source::write_owned_reserved`): an installation that changed it changed public state,
    /// which is published even when the operation committed nothing.
    pub(crate) fn governance_public(&self) -> GovernancePublic {
        (
            self.governance_ready,
            self.governance_display.revision,
            self.governance_display.valid_until,
            self.governance_semantic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .installed(),
        )
    }

    /// Whether the Session view is behind the room's inputs, as a reader is told its listing is
    /// provisional: a step of its fold is owed.
    pub(crate) fn session_view_behind(&self, store: &Store) -> Result<bool> {
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let Some(read) =
            super::storage::Read::existing(view.snapshot(), &self.sek, &self.channel_id)?
        else {
            return Ok(true);
        };
        Ok(!read.header.ready
            || read.header.published
                != Some((view.session_revision(), read.header.private_generation))
            || read
                .next(super::storage::Tree::MetadataDirty, None)?
                .is_some())
    }

    /// Whether the activity index or the waiting count owes upkeep: a pass, roots a switch
    /// left, or a count behind the Session groups. It is taken a bounded step at a time,
    /// with no traffic needed (ADR-056 D-3.1).
    pub(crate) fn session_upkeep_owed(&self, store: &Store) -> Result<bool> {
        #[cfg(feature = "authority-candidate")]
        if self.current_session_recovery_owed(store)? {
            return Ok(true);
        }
        let snapshot = store.snapshot()?;
        let Some(read) = super::storage::Read::existing(&snapshot, &self.sek, &self.channel_id)?
        else {
            return Ok(false);
        };
        let activity = &read.header.activity;
        if activity.pass.is_some()
            || activity.retired.is_some()
            || activity.repairs_owed()
            || super::activity_fold::staging::repair(store, &self.channel_id, activity, false)
        {
            return Ok(true);
        }
        let waiting = &activity.waiting;
        Ok(read.header.ready
            && (!waiting.ready
                || waiting.work.is_some()
                || waiting.metadata != read.root(super::storage::Tree::Groups)?))
    }

    /// The shared log/cache allocator's high-water mark after a governance turn that may have
    /// taken arrivals from it (MP-11): never lowered, so no id is used twice.
    pub(in crate::node::channel) fn install_next_log(&mut self, next_log_id: u64) {
        if crate::node::mp11_mutant(
            "VOX_MUTANT_MP11_NO_HIGH_WATER",
            "a governance turn's allocator advance is not installed",
        ) {
            return;
        }
        self.next_log_id = self.next_log_id.max(next_log_id);
    }

    /// A governance turn took shown rows away or brought retained ones back (MP-11), on any
    /// path that runs it: readers folding a fixed range notice, the node says so to its clients
    /// once (`display_news`, said as `Synced` with nothing applied), and the room's newest row
    /// is read again.
    pub(in crate::node::channel) fn rows_retracted(&mut self, store: &Store) -> Result<()> {
        self.remove_display_rows();
        self.display_news = true;
        let row = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?
            .step(None, true, None, true)?;
        self.display_tail = row.map(|(key, _)| key);
        Ok(())
    }
}

impl PendingProjection {
    /// Run in the native blocking pool, outside room/actor/Computer.state. Persisted
    /// fold/build cursors and every original bounded helper remain the sole continuation.
    pub(crate) fn run(mut self, store: &Store) -> CompletedProjection {
        let sek = self.sek.clone();
        let mut retracted = false;

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sek.with(|sek| match self.work {
                ProjectionWork::Governance => {
                    let progress = governance::advance(
                        store,
                        &self.entries,
                        sek,
                        &self.room,
                        &self.authors,
                        &self.root,
                        &self.me,
                        self.now,
                        &mut self.next_log_id,
                        governance::FOLD_BUDGET,
                    )?;
                    retracted = progress.retracted;
                    let mut ready = progress.ready;
                    if ready {
                        let view =
                            governance::View::open(store, sek, &self.room, self.root, self.now)?;
                        let ProjectionInput::Governance { semantic, display } = &mut self.input
                        else {
                            return Err(Error::MalformedAtRest(
                                "governance semantic worker missing",
                            ));
                        };
                        ready = semantic.advance(&view)?;
                        let basis = display
                            .take()
                            .ok_or(Error::MalformedAtRest("governance display basis missing"))?;
                        *display = Some(view.display_from(basis)?);
                    }
                    Ok(ProjectionProgress::Governance(
                        governance::GovernanceProgress {
                            ready,
                            pending: progress.pending || (progress.ready && !ready),
                            changed: false,
                        },
                    ))
                }
                ProjectionWork::RoomViews => {
                    if self.paused_views {
                        return Ok(ProjectionProgress::RoomViews {
                            more: false,
                            finished: false,
                        });
                    }
                    // Completion publishes either derived selector's finished migration.
                    // General's read gate remains independent of public participation.
                    let view = self.entries.render_view(store, sek, &self.room)?;
                    let was_ready = view.room_views_ready()? && view.public_participants_ready()?;
                    let more = self.entries.advance_room_views(store, sek, &self.room)?;
                    Ok(ProjectionProgress::RoomViews {
                        more,
                        finished: !was_ready && !more,
                    })
                }
                ProjectionWork::Sessions => {
                    let ProjectionInput::Sessions(dag) = &self.input else {
                        return Err(Error::MalformedAtRest(
                            "Session projection source basis missing",
                        ));
                    };
                    let metadata = super::build::advance_owned(
                        &self.entries,
                        dag,
                        store,
                        sek,
                        &self.room,
                        self.policy,
                        self.now,
                    )?;
                    // Each takes its one bounded step, so neither waits on the other's work.
                    let activity = super::activity_fold::advance_owned(store, sek, &self.room)?;
                    let waiting = super::waiting::advance_owned(store, sek, &self.room)?;
                    let upkeep = activity || waiting;
                    Ok(ProjectionProgress::Sessions {
                        advanced: metadata,
                        upkeep,
                    })
                }
            })
        }))
        .unwrap_or_else(|_| Err(Error::Profile("room projection worker failed")));
        let entries_changed = self.entries.commit_generation() != 0;
        CompletedProjection {
            pending: self,
            entries_changed,
            retracted,
            result,
        }
    }
}
