//! One bounded governance turn, shared with the actor's ordinary command loop.

use super::*;

#[derive(Default)]
pub(super) struct Maintenance {
    pub pending: bool,
    after: Option<Digest32>,
    pub(super) again: bool,
    /// Rooms whose checked governance fold is current. Other retained room work must not reopen
    /// and re-evaluate the same sealed facts; an exact governance input or authority deadline
    /// removes only its room from this set.
    pub(super) settled: BTreeSet<Digest32>,
    /// Rooms with a reason for a turn that no turn has yet begun on: news for the room
    /// (`wake_room`, an authority deadline, a governance change an append made) or work the
    /// room's last turn left (`leave_more`). The sweep visits only these (ADR-056 D-6.5): news
    /// for one room gives that room a turn and no other, and news for every room (`wake_every`)
    /// makes every room due. A turn the sweep could not give a busy room is taken at that
    /// save's end (`continue_deferred_governance`), and the room stays due until it is taken.
    pub(super) due: BTreeSet<Digest32>,
    /// Due rooms whose lock a reader held when the sweep came to them: the tick gives each its
    /// turn again, and nothing else (ADR-056 D-6.1, the last row).
    locked: BTreeSet<Digest32>,
    pub(super) consent_after: BTreeMap<Digest32, Digest32>,
    pub(super) trust_waiting: BTreeMap<Digest32, Option<governance_save::TrustRetry>>,
    pub(super) deadlines: BTreeMap<Digest32, u64>,
    deadline_order: BTreeSet<(u64, Digest32)>,
    /// Admin changes already committed to the room log whose board roster still owes a
    /// successful projection.  A refresh or Computer-policy handoff is retryable, not a reason
    /// to report that the durable admin change failed.
    pub(super) admin_rosters: BTreeSet<Digest32>,
    /// Each room's admin removal, parked under what it waits for (ADR-056 D-6.4).
    pub(super) removals: BTreeMap<Digest32, Removal>,
    /// Ordinary turns rejected by a superseding policy, fenced to their original attachment.
    pub(super) policy_interrupted:
        BTreeMap<Digest32, (std::sync::Weak<crate::node::channel::RoomLock>, u64)>,
}

impl Maintenance {
    /// Whether bounded governance maintenance is queued. This is current actor state for
    /// `vox status`, not an inference from a room's last published semantic revision.
    pub(super) fn pending(&self) -> bool {
        self.pending || self.again || !self.removals.is_empty()
    }

    /// A completed Computer-policy application releases only work which explicitly retained
    /// that authority handoff. Preserve wakes for rooms already passed by the current sweep.
    pub(super) fn resume_after_computer_policy(&mut self) {
        for room in self.admin_rosters.clone() {
            self.wake_room(room);
        }
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        self.deadline_order.first().map(|(deadline, _)| *deadline)
    }

    pub(super) fn set_deadline(&mut self, room: Digest32, deadline: Option<u64>) {
        if let Some(old) = self.deadlines.remove(&room) {
            self.deadline_order.remove(&(old, room));
        }
        if let Some(deadline) = deadline {
            self.deadlines.insert(room, deadline);
            self.deadline_order.insert((deadline, room));
        }
    }

    pub(super) fn wake_expired(&mut self, now: u64) {
        let mut woke = false;
        while let Some((deadline, room)) = self.deadline_order.first().copied() {
            if deadline > now {
                break;
            }
            self.due.insert(room);
            self.deadline_order.remove(&(deadline, room));
            self.deadlines.remove(&room);
            self.settled.remove(&room);
            if self.trust_waiting.get(&room).is_some_and(Option::is_none) {
                self.trust_waiting.remove(&room);
            }
            // A deadline can expire while a bounded sweep is already beyond this room.  The
            // current sweep cannot observe it, and its completion replaces `pending` with
            // `again`; carry a second sweep explicitly instead of waiting for unrelated work.
            if self.after.is_some_and(|after| room <= after) {
                self.again = true;
            }
            woke = true;
        }
        self.pending |= woke;
    }

    fn retain_deadlines(&mut self, rooms: &BTreeSet<Digest32>) {
        let stale: Vec<_> = self
            .deadlines
            .keys()
            .filter(|room| !rooms.contains(*room))
            .copied()
            .collect();
        for room in stale {
            self.set_deadline(room, None);
        }
    }

    /// Wake the exact room whose governance input changed. This is deliberately separate from
    /// `pending`: render, sparse-history and key-package continuations need actor maintenance but
    /// do not invalidate an already checked governance fold.
    pub(super) fn wake_room(&mut self, room: Digest32) {
        self.due.insert(room);
        self.settled.remove(&room);
        if self.trust_waiting.get(&room).is_some_and(Option::is_none) {
            self.trust_waiting.remove(&room);
        }
        // If the active ordered sweep has already visited this room, its completion replaces
        // `pending` with `again`. Carry the wake across that boundary instead of losing it.
        if self.after.is_some_and(|after| room <= after) {
            self.again = true;
        }
        self.pending = true;
    }

    /// A turn left work for `room` (`more`): the room is due a turn at once (ADR-056 D-6.1),
    /// which a busy room takes at its save's end. Its checked fold stays current.
    pub(super) fn leave_more(&mut self, room: Digest32, more: bool) {
        if more {
            self.due.insert(room);
            if self.after.is_some_and(|after| room <= after) {
                self.again = true;
            }
            self.pending = true;
        }
    }

    /// The one-second tick gives a turn again to each due room whose lock a reader held when
    /// the sweep came to it, and to no other room (ADR-056 D-6.6).
    pub(super) fn retry_locked(&mut self) {
        for room in std::mem::take(&mut self.locked) {
            self.leave_more(room, true);
        }
    }

    /// News for every room (the node's trust, or its computer's policy, changed): each is due
    /// a turn, also one the sweep finds busy on both of its passes.
    pub(super) fn wake_every(&mut self, rooms: impl Iterator<Item = Digest32>) {
        self.due.extend(rooms);
        self.pending = true;
        self.again = true;
    }
}

pub(super) struct Removal {
    pub(super) member: Digest32,
    pub(super) instance: std::sync::Weak<crate::node::channel::RoomLock>,
    pub(super) attachment: u64,
    pub(super) after: Option<Digest32>,
    pub(super) count: usize,
    pub(super) done: bool,
    wait: Wait,
    pub(super) reply: oneshot::Sender<Outcome>,
}

/// What a parked admin removal waits for, and so what resumes it (ADR-056 D-6.1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Wait {
    /// Its room's save: that save's end (`complete_pending_posts`).
    Save,
    /// Its room's fold applying the revocation: that fold's publication (`governance_save`).
    Fold,
    /// The Computer's policy: its application (`resume_interrupted_governance`).
    Policy,
    /// A lock a reader holds briefly: the tick, for this work alone.
    Tick,
}

/// `VOX_MUTANT_D56_REMOVAL=<mutant>` (ADR-056 Proof 5, proofs only): `save-end` and `fold` drop
/// that one resume of a parked admin removal; `unchecked` resumes it without checking again
/// that its room is live and its node may still remove an admin there.
#[cfg(feature = "test-knobs")]
fn removal_mutant(mutant: &str) -> bool {
    static MODE: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
        let mode = std::env::var("VOX_MUTANT_D56_REMOVAL").ok();
        if let Some(mode) = &mode {
            eprintln!("vox: VOX_MUTANT_D56_REMOVAL={mode} engaged");
        }
        mode
    });
    MODE.as_deref() == Some(mutant)
}

/// `VOX_TEST_HOLD_ADMIN_REMOVAL_FILE` (proof apparatus): while the named file exists, an admin
/// removal about to act stays parked as if a reader held its room's lock, and says so once.
#[cfg(feature = "test-knobs")]
fn removal_held() -> bool {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let held = std::env::var_os("VOX_TEST_HOLD_ADMIN_REMOVAL_FILE")
        .is_some_and(|path| std::path::Path::new(&path).exists());
    if held && !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!("vox: admin removal held");
    }
    held
}

impl Node {
    /// Ordinary turns rejected by a superseding policy, and admin removals that waited for the
    /// policy, go on once it is applied.
    pub(super) async fn resume_interrupted_governance(&mut self) {
        for (room, (instance, attachment)) in
            std::mem::take(&mut self.governance_work.policy_interrupted)
        {
            if attachment == self.delivery_epoch
                && self.channels.get(&room).is_some_and(|current| {
                    instance
                        .upgrade()
                        .is_some_and(|old| Arc::ptr_eq(current, &old))
                })
            {
                self.governance_work.wake_room(room);
            }
        }
        let rooms: Vec<_> = self.governance_work.removals.keys().copied().collect();
        for room in rooms {
            self.resume_admin_removal(room, Wait::Policy).await;
        }
    }

    pub(super) async fn begin_admin_removal(
        &mut self,
        room: Digest32,
        member: Digest32,
        reply: oneshot::Sender<Outcome>,
    ) {
        let failure = if self.profile.is_none() {
            Some(Fault::NoIdentity)
        } else if self.governance_work.removals.contains_key(&room) {
            Some(Fault::AdminChangePending)
        } else if !self.channels.contains_key(&room) {
            Some(Fault::ChannelNotOpen)
        } else {
            None
        };
        if let Some(fault) = failure {
            let _ = reply.send(Outcome::Failed(fault));
            return;
        }
        let Some(shared) = self.channels.get(&room) else {
            return;
        };
        // Registered first, then taken up: it runs at once unless its room is saving, and then
        // that save's end takes it up (ADR-056 D-6.2).
        let instance = Arc::downgrade(shared);
        self.governance_work.removals.insert(
            room,
            Removal {
                member,
                instance,
                attachment: self.delivery_epoch,
                after: None,
                count: 0,
                done: false,
                wait: Wait::Save,
                reply,
            },
        );
        self.advance_admin_removal(room).await;
    }

    /// Park `room`'s removal under `wait`. A removal waiting for its fold makes its room due a
    /// turn, whose fold publication resumes it; every other wait has its own end.
    pub(super) fn park_admin_removal(&mut self, room: Digest32, mut work: Removal, wait: Wait) {
        work.wait = wait;
        if wait == Wait::Fold {
            self.governance_work.wake_room(room);
        }
        self.governance_work.removals.insert(room, work);
    }

    /// Park `room`'s removal under the wait a refused save names: a busy room's save, its
    /// fold, or the Computer's policy.
    pub(super) fn park_refused_admin_removal(
        &mut self,
        room: Digest32,
        work: Removal,
        error: &Error,
    ) {
        let wait = if ChannelState::governance_refreshing(error) {
            Wait::Fold
        } else if !matches!(
            error,
            Error::Profile("room publication is busy; retry this operation")
        ) {
            if self.pending_policy.is_none() && self.computer_authority_current() {
                // The policy was applied before this refusal came back: no application is left
                // to resume it.
                Wait::Tick
            } else {
                Wait::Policy
            }
        } else if self.pending_posts.contains_key(&room) {
            Wait::Save
        } else {
            // Busy without a save of this node's: a reader's brief hold of the room's
            // publication.
            Wait::Tick
        };
        self.park_admin_removal(room, work, wait);
    }

    /// `room`'s removal, if it waits for `wait`, goes on: that wait has ended.
    pub(super) async fn resume_admin_removal(&mut self, room: Digest32, wait: Wait) {
        #[cfg(feature = "test-knobs")]
        if (wait == Wait::Save && removal_mutant("save-end"))
            || (wait == Wait::Fold && removal_mutant("fold"))
        {
            return;
        }
        if self
            .governance_work
            .removals
            .get(&room)
            .is_some_and(|work| work.wait == wait)
        {
            self.advance_admin_removal(room).await;
        }
    }

    /// The tick: removals whose room's lock a reader held, and only those.
    pub(super) async fn retry_locked_admin_removals(&mut self) {
        let rooms: Vec<_> = self
            .governance_work
            .removals
            .iter()
            .filter(|(_, work)| work.wait == Wait::Tick)
            .map(|(room, _)| *room)
            .collect();
        for room in rooms {
            self.resume_admin_removal(room, Wait::Tick).await;
        }
    }

    /// A save or an admission may have left `room`'s governance fold work: an entry committed or
    /// admitted waits in the stored fold before anything reading it (a Session row's
    /// eligibility among them) can decide it, an author admitted retires the fold in memory, and
    /// only the room's governance turn folds it.
    /// Its producer marks the room due (ADR-056 D-6.1, D-6.5); nothing else would. A room whose
    /// lock a reader holds is marked due unread: its turn finds what is owed.
    pub(super) fn note_fold_owed(&mut self, room: Digest32) {
        if self.governance_work.due.contains(&room) && !self.governance_work.settled.contains(&room)
        {
            return;
        }
        let Some(profile) = self.profile.as_ref() else {
            return;
        };
        let Some(shared) = self.channels.get(&room) else {
            return;
        };
        // Owed: work queued in the stored fold, or a fold this room's state retired in memory
        // (an author admitted, a bounded fold left incomplete, an authority expired).
        let now = self.now_ms();
        let owed = match shared.try_lock() {
            Ok(channel) => {
                channel.governance_revision(now).is_err()
                    || channel
                        .governance_fold_owed(profile.store())
                        .unwrap_or(false)
            }
            Err(_) => true,
        };
        if owed {
            self.governance_work.wake_room(room);
        }
    }

    /// The node locked: each removal is refused as its node is.
    pub(super) fn retire_admin_removals(&mut self) {
        for (_, work) in std::mem::take(&mut self.governance_work.removals) {
            let _ = work.reply.send(Outcome::Failed(Fault::Locked));
        }
    }

    /// Whether this node may still remove an admin in `channel`, checked again on every resume
    /// before anything is written (ADR-056 D-6.3): the room is live, this node has not left it,
    /// and it is the room's creator, the only one who removes an admin.
    fn admin_removal_standing(&self, channel: &ChannelState) -> Result<(), Fault> {
        #[cfg(feature = "test-knobs")]
        if removal_mutant("unchecked") {
            return Ok(());
        }
        if channel.is_poisoned() {
            return Err(Fault::Storage);
        }
        if channel.ended(self.now_ms().get()).is_some() {
            return Err(Fault::RoomEnded);
        }
        if channel.has_left(&channel.me()) {
            return Err(Fault::RoomLeft);
        }
        if channel.me() != channel.genesis().creator_pubkey().fingerprint() {
            return Err(Fault::NotRoomCreator);
        }
        Ok(())
    }

    /// Take `room`'s removal one step on: at most one certificate is inspected and one
    /// revocation written, or the current fold is asked whether the admin is gone. It acts only
    /// on what holds now (ADR-056 D-6.3): the weak room reference and attachment fence a
    /// close, reopen or lock, and no room secret is kept across a wait.
    async fn advance_admin_removal(&mut self, room: Digest32) {
        let Some(mut work) = self.governance_work.removals.remove(&room) else {
            return;
        };
        if self.pending_posts.contains_key(&room) {
            self.park_admin_removal(room, work, Wait::Save);
            return;
        }
        #[cfg(feature = "test-knobs")]
        if removal_held() {
            self.park_admin_removal(room, work, Wait::Tick);
            return;
        }
        let Some(profile) = self
            .profile
            .as_ref()
            .filter(|profile| profile.is_unlocked())
        else {
            let _ = work.reply.send(Outcome::Failed(Fault::Locked));
            return;
        };
        let shared = match (self.channels.get(&room), work.instance.upgrade()) {
            (Some(current), Some(old))
                if Arc::ptr_eq(current, &old) && work.attachment == self.delivery_epoch =>
            {
                Arc::clone(current)
            }
            _ => {
                let _ = work.reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                return;
            }
        };
        if !self.computer_authority_current() {
            self.park_admin_removal(room, work, Wait::Policy);
            return;
        }
        let Ok(channel) = shared.try_lock() else {
            self.park_admin_removal(room, work, Wait::Tick);
            return;
        };
        if let Err(fault) = self.admin_removal_standing(&channel) {
            let _ = work.reply.send(Outcome::Failed(fault));
            return;
        }
        if work.done {
            match channel.is_admin(profile.store(), &work.member, self.now_ms()) {
                Err(error) if ChannelState::governance_refreshing(&error) => {
                    drop(channel);
                    self.park_admin_removal(room, work, Wait::Fold);
                    return;
                }
                Err(error) => {
                    let _ = work.reply.send(Outcome::Failed(fault_of(&error)));
                    return;
                }
                Ok(true) => {
                    // Another effective certificate may have arrived while the removal was
                    // being folded. Finish only after the current authority says it is gone:
                    // it is revoked from the first certificate again, now.
                    work.after = None;
                    work.done = false;
                }
                Ok(false) => {
                    drop(channel);
                    if let Err(fault) = self.publish_admin_roster(&room).await {
                        // The certificate removal is already durable. Report that truthfully
                        // and retain the board projection as owed work; a failed secondary
                        // publication must not turn a successful removal into a false command
                        // failure.
                        self.governance_work.admin_rosters.insert(room);
                        if matches!(fault, Fault::GovernanceRefreshing) {
                            self.governance_work.leave_more(room, true);
                        }
                        eprintln!(
                            "vox node: removed the room admin; its board roster remains pending: {}",
                            fault.explain()
                        );
                    }
                    self.publish().await;
                    let _ = work.reply.send(Outcome::Done);
                    return;
                }
            }
        }
        drop(channel);
        let native = governance_save::Work::AdminRemoval {
            member: work.member,
            after: work.after,
        };
        let continuation = governance_save::Continuation::admin(shared, work.attachment, work);
        self.begin_pending_maintenance(
            room,
            maintenance_save::Work::Governance(native),
            maintenance_save::Continuation::Governance(continuation),
            None,
        )
        .await;
    }

    /// One room's fixed-size disk work per selection. A cycle retains only its cursor and a
    /// retry bit; ordinary commands and network events remain eligible between turns.
    pub(super) async fn advance_governance_turn(&mut self) {
        if self.profile.is_none() {
            self.governance_work.pending = false;
            self.governance_work.after = None;
            self.governance_work.settled.clear();
            self.governance_work.trust_waiting.clear();
            self.governance_work.deadlines.clear();
            self.governance_work.deadline_order.clear();
            self.governance_work.policy_interrupted.clear();
            return;
        }
        use std::ops::Bound::{Excluded, Unbounded};
        // Only a room due a turn is given one (ADR-056 D-6.5).
        let next = match self.governance_work.after {
            Some(after) => self.governance_work.due.range((Excluded(after), Unbounded)),
            None => self.governance_work.due.range::<Digest32, _>(..),
        }
        .find_map(|room| {
            self.channels
                .get(room)
                .map(|shared| (*room, Arc::clone(shared)))
        });
        let Some((room, shared)) = next else {
            self.governance_work.after = None;
            self.governance_work
                .consent_after
                .retain(|room, _| self.channels.contains_key(room));
            self.governance_work
                .settled
                .retain(|room| self.channels.contains_key(room));
            self.governance_work
                .trust_waiting
                .retain(|room, _| self.channels.contains_key(room));
            self.governance_work
                .admin_rosters
                .retain(|room| self.channels.contains_key(room));
            self.governance_work
                .due
                .retain(|room| self.channels.contains_key(room));
            let rooms = self.channels.keys().copied().collect();
            self.governance_work.retain_deadlines(&rooms);
            self.governance_work.pending = std::mem::take(&mut self.governance_work.again);
            return;
        };
        self.governance_work.after = Some(room);
        self.begin_governance_room_turn(room, shared).await;
    }

    /// The governance turn of `room`, due one: begun now, or owed to the save that holds it.
    pub(super) async fn begin_governance_room_turn(
        &mut self,
        room: Digest32,
        shared: SharedChannel,
    ) {
        // Retain this exact skipped turn on the matching native owner. Its completion, not a
        // physical writer wait, releases the wake for another bounded sweep, and only for a
        // room that is then due one (`continue_deferred_governance`).
        if let Some(pending) = self.pending_posts.get_mut(&room) {
            pending.owe_governance(&shared, self.delivery_epoch);
            return;
        }
        if !self.governance_work.deadlines.contains_key(&room)
            && self
                .governance_work
                .trust_waiting
                .get(&room)
                .is_some_and(Option::is_some)
        {
            let Some(Some(retry)) = self.governance_work.trust_waiting.remove(&room) else {
                unreachable!();
            };
            self.governance_work.due.remove(&room);
            self.begin_pending_maintenance(
                room,
                maintenance_save::Work::Projection(
                    crate::node::channel::session_projection::ProjectionWork::Governance,
                ),
                maintenance_save::Continuation::Governance(retry.continuation),
                retry.reply,
            )
            .await;
            return;
        }
        let Ok(mut channel) = shared.try_lock() else {
            self.governance_work.locked.insert(room);
            return;
        };
        let generation = self.trust_generation;
        if channel.is_poisoned() {
            return;
        }
        // The turn begun below takes up everything this room was due.
        self.governance_work.due.remove(&room);
        if !self.governance_work.trust_waiting.contains_key(&room)
            && !channel.trust_reconciled(generation)
            && self.profile.as_ref().is_some_and(|profile| {
                channel
                    .require_governance_ready(profile.store(), self.now_ms())
                    .is_ok()
            })
        {
            let trusted = self.trust.trusted();
            channel.owe_private_support();
            drop(channel);
            let continuation = governance_save::Continuation::trust(
                shared,
                self.delivery_epoch,
                trusted.clone(),
                generation,
            );
            self.begin_pending_maintenance(
                room,
                maintenance_save::Work::Trust(trust_save::Work(
                    crate::node::channel::pending_trust::TrustWrite::Delete {
                        trusted,
                        withdrawn: None,
                    },
                )),
                maintenance_save::Continuation::Governance(continuation),
                None,
            )
            .await;
            return;
        }
        drop(channel);
        let continuation = governance_save::Continuation::turn(shared, self.delivery_epoch);
        self.begin_pending_maintenance(
            room,
            maintenance_save::Work::Consent(consent_save::Work::ReceiverCleanup),
            maintenance_save::Continuation::Governance(continuation),
            None,
        )
        .await;
    }
}
