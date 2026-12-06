//! Own recovery and settlement advance only from the retained native stage's real result.
use super::*;
use crate::node::channel::pending_text::recovery;
use crate::node::store::Store;

use recovery::Work as Step;
pub(super) use recovery::{Completed, Prepared, Saved};
pub(super) struct Work {
    step: Step,
    now: crate::time::Ms,
}
impl Work {
    pub(super) fn support_refresh(now: crate::time::Ms) -> Self {
        Self {
            step: Step::Refresh,
            now,
        }
    }
    pub(super) fn prepare(
        self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
        _now: crate::time::Ms,
    ) -> crate::error::Result<Option<Prepared>> {
        channel.prepare_pending_recovery_work(store, owner, self.step, self.now)
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Settle,
    CatchUp,
    Presence,
    Shares,
    Fence,
    Receiver,
    Ranges,
    Complete,
    Inspect,
}
enum After {
    Producer,
    Governance(governance_save::Retained),
}
pub(super) struct Continuation {
    instance: SharedChannel,
    attachment: u64,
    lifetime: Option<Arc<maintenance_save::Lifetime>>,
    after: After,
    stage: Stage,
    settle: bool,
    recover: bool,
    back: bool,
    changed: bool,
    completed: bool,
    /// The completion came after this node's own departure: it is back in the room.
    returned: bool,
    receiver_changed: bool,
    now: crate::time::Ms,
}
impl Continuation {
    fn new(
        instance: SharedChannel,
        attachment: u64,
        settle: bool,
        recover: bool,
        after: After,
        lifetime: Option<Arc<maintenance_save::Lifetime>>,
        now: crate::time::Ms,
    ) -> Self {
        Self {
            instance,
            attachment,
            lifetime,
            after,
            stage: if settle { Stage::Settle } else { Stage::Fence },
            settle,
            recover,
            back: false,
            changed: false,
            completed: false,
            returned: false,
            receiver_changed: false,
            now,
        }
    }
    pub(super) fn instance(&self) -> &SharedChannel {
        &self.instance
    }
    pub(super) fn lifetime(&self) -> Option<Arc<maintenance_save::Lifetime>> {
        self.lifetime.as_ref().map(Arc::clone)
    }
    pub(super) fn is_preparation(&self) -> bool {
        false
    }
    fn attached(&self, node: &Node, room: &Digest32) -> bool {
        self.attachment == node.delivery_epoch
            && node
                .channels
                .get(room)
                .is_some_and(|current| Arc::ptr_eq(current, &self.instance))
    }
}

impl Node {
    /// Producer entry point; repeated progress uses the same durable own target, never a timer.
    pub(super) async fn advance_own_recovery(&mut self, room: Digest32) {
        self.begin_owned_recovery(room).await;
    }
    pub(super) async fn begin_owned_recovery(&mut self, room: Digest32) {
        self.begin_recovery_chain(room, false, true).await;
    }
    pub(super) async fn settle_room(&mut self, room: &Digest32) {
        self.begin_recovery_chain(*room, true, false).await;
    }
    pub(super) async fn begin_owned_settlement_recovery(&mut self, room: Digest32) {
        self.begin_recovery_chain(room, true, true).await;
    }
    async fn begin_recovery_chain(&mut self, room: Digest32, settle: bool, recover: bool) {
        if self.locking != 0
            || self
                .profile
                .as_ref()
                .is_none_or(|profile| !profile.is_unlocked() || profile.signer().is_err())
        {
            return;
        }
        if settle {
            // Tried by the tick until an attempt finds no settlement left (ADR-056 D-6.1).
            self.settling.insert(room);
        }
        if self.pending_posts.contains_key(&room) {
            // Settlement waits for this save's end; recovery is the room's next turn's.
            if settle {
                self.settle_parked.insert(room);
            }
            if recover {
                self.governance_work.wake_room(room);
            }
            return;
        }
        let Some(instance) = self.channels.get(&room).cloned() else {
            self.settling.remove(&room);
            return;
        };
        let continuation = Continuation::new(
            instance,
            self.delivery_epoch,
            settle,
            recover,
            After::Producer,
            None,
            self.now_ms(),
        );
        if settle && !recover {
            let (pending, settled) = {
                let channel = continuation.instance.lock().await;
                let Some(profile) = self.profile.as_ref() else {
                    return;
                };
                (
                    channel.settlement_work_pending(profile.store(), continuation.now),
                    channel.is_settled(),
                )
            };
            match pending {
                Ok(true) => {}
                Ok(false) => {
                    // A settled room with nothing left to say has no settlement to retry; an
                    // unsettled one waits for its fetch, and the tick tries it again.
                    if settled {
                        self.settling.remove(&room);
                    }
                    return;
                }
                Err(error) => {
                    self.reject_owned_recovery(room, error, continuation, None);
                    return;
                }
            }
        }
        self.continue_recovery_stage(room, continuation, None).await;
    }
    pub(super) async fn continue_governance_recovery(
        &mut self,
        room: Digest32,
        settle: bool,
        next: governance_save::Retained,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        let instance = Arc::clone(next.instance());
        let lifetime = Arc::clone(&next.lifetime);
        let continuation = Continuation::new(
            instance,
            next.attachment,
            settle,
            true,
            After::Governance(next),
            Some(lifetime),
            self.now_ms(),
        );
        self.continue_recovery_stage(room, continuation, reply)
            .await;
    }

    async fn continue_recovery_stage(
        &mut self,
        room: Digest32,
        continuation: Continuation,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        let step = match continuation.stage {
            Stage::Settle => Step::Settle,
            Stage::CatchUp => Step::CatchUp,
            Stage::Presence => Step::Presence,
            Stage::Shares => Step::Shares,
            Stage::Fence => Step::Fence,
            Stage::Receiver => Step::Receiver,
            Stage::Ranges => Step::Ranges,
            Stage::Complete => Step::Complete,
            Stage::Inspect => Step::Inspect,
        };
        let work = Work {
            step,
            now: continuation.now,
        };
        self.begin_pending_maintenance(
            room,
            maintenance_save::Work::Recovery(work),
            maintenance_save::Continuation::Recovery(continuation),
            reply,
        )
        .await;
    }
    pub(super) fn reject_owned_recovery(
        &mut self,
        room: Digest32,
        error: Error,
        continuation: Continuation,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        if continuation.attached(self, &room) {
            if !ChannelState::receiver_release_cleanup_waiting(&error)
                && !ChannelState::governance_refreshing(&error)
                && !matches!(
                    error,
                    Error::Profile("room publication is busy; retry this operation")
                        | Error::RoomNotSynced
                )
            {
                self.fail_deferred_join_leave_settlement(
                    room,
                    &continuation.instance,
                    fault_of(&error),
                );
            }
            if matches!(
                error,
                Error::AtRestLocked
                    | Error::Profile("current computer trust changed before save")
                    | Error::Profile("current computer trust is unavailable")
            ) {
                self.defer_own_key_policy(room);
            }
            if ChannelState::receiver_release_cleanup_waiting(&error)
                || ChannelState::governance_refreshing(&error)
                || matches!(
                    error,
                    Error::OwnHistoryBehind
                        | Error::Profile("room publication is busy; retry this operation")
                )
            {
                self.governance_work.wake_room(room);
            }
        }
        let closed = self.closed_under(&continuation);
        match continuation.after {
            After::Governance(next) => self.reject_owned_governance(room, error, next, reply),
            After::Producer => {
                if let Some(reply) = reply {
                    let _ = reply.send(Outcome::Failed(fault_of(&error)));
                } else if !closed
                    && !matches!(
                        error,
                        Error::Profile("room publication is busy; retry this operation")
                    )
                {
                    let _ = self.event_tx.send(NodeEvent::NodeNote {
                        note: format!(
                            "room {} recovery did not complete its retained save: {error}; check vox status and the daemon log before reopening this room",
                            crate::node::network::short_id(room)
                        ),
                    });
                }
            }
        }
    }
    /// Whether this node closed `continuation`'s room instance while the stage ran (a leave
    /// wiped its key, `leave_save.rs`): the stage's failure is then the room's departure, not a
    /// fault to report. A locked store (no unlocked identity, or a lock under way) never is.
    fn closed_under(&self, continuation: &Continuation) -> bool {
        self.locking == 0
            && self.profile.as_ref().is_some_and(Profile::is_unlocked)
            && continuation
                .instance
                .try_lock()
                .is_ok_and(|channel| channel.key_wiped())
    }
    pub(super) async fn finish_owned_recovery(
        &mut self,
        room: Digest32,
        result: crate::error::Result<maintenance_save::Saved>,
        lifetime: Arc<maintenance_save::Lifetime>,
        mut continuation: Continuation,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        if !continuation.attached(self, &room) {
            match continuation.after {
                After::Governance(next) => self.reject_owned_governance(
                    room,
                    Error::Profile("room changed during own recovery"),
                    next,
                    reply,
                ),
                After::Producer => {
                    if let Some(reply) = reply {
                        let _ = reply.send(
                            result
                                .map(|_| Outcome::Done)
                                .unwrap_or_else(|error| Outcome::Failed(fault_of(&error))),
                        );
                    }
                }
            }
            return;
        }
        continuation.lifetime = Some(lifetime);
        let saved = match result {
            Ok(maintenance_save::Saved::Recovery(saved)) => saved,
            Ok(maintenance_save::Saved::Unavailable) => {
                self.reject_owned_recovery(
                    room,
                    Error::Profile("own recovery stage unavailable"),
                    continuation,
                    reply,
                );
                return;
            }
            Ok(_) => {
                self.reject_owned_recovery(
                    room,
                    Error::Profile("own recovery result does not match retained stage"),
                    continuation,
                    reply,
                );
                return;
            }
            Err(error) => {
                if matches!(continuation.stage, Stage::Receiver)
                    && matches!(error, Error::OwnHistoryBehind)
                {
                    // No local receiver covers the own sender: nothing is asked of the
                    // network; the feed fence decides at Ranges and Complete.
                    continuation.stage = Stage::Ranges;
                    self.continue_recovery_stage(room, continuation, reply)
                        .await;
                } else if matches!(continuation.stage, Stage::Receiver)
                    && ChannelState::receiver_release_cleanup_waiting(&error)
                {
                    self.governance_work.wake_room(room);
                    continuation.stage = Stage::Inspect;
                    self.continue_recovery_stage(room, continuation, reply)
                        .await;
                } else if matches!(continuation.stage, Stage::Ranges | Stage::Complete)
                    && matches!(error, Error::OwnHistoryBehind)
                {
                    continuation.stage = Stage::Inspect;
                    self.continue_recovery_stage(room, continuation, reply)
                        .await;
                } else if matches!(
                    continuation.stage,
                    Stage::Settle | Stage::CatchUp | Stage::Presence | Stage::Shares
                ) {
                    // **A stage refused only for a busy turn is not a failure to tell** (as a room
                    // this node closed under it is not): the room's one publication slot, or its
                    // governance turn, was taken. While the room still owes this work the tick
                    // takes it up again (`settle_room`); a room with sparse history owes no other
                    // (its chain is Settle and Shares, both what `settlement_work_pending` asks),
                    // so there it was done meanwhile or is no longer due. Said, it put "check vox
                    // status and the daemon log" over whatever the person was being told, a join
                    // among them.
                    let busy = matches!(
                        error,
                        Error::Profile("room publication is busy; retry this operation")
                    ) || ChannelState::governance_refreshing(&error);
                    let retried = busy && {
                        let channel = continuation.instance.lock().await;
                        self.profile.as_ref().is_some_and(|profile| {
                            channel
                                .uses_sparse_history(profile.store())
                                .unwrap_or(false)
                                || channel
                                    .settlement_work_pending(profile.store(), self.now_ms())
                                    .unwrap_or(false)
                        })
                    };
                    if !busy && !self.closed_under(&continuation) {
                        self.fail_deferred_join_leave_settlement(
                            room,
                            &continuation.instance,
                            fault_of(&error),
                        );
                    }
                    if !retried && !self.closed_under(&continuation) {
                        let _ = self.event_tx.send(NodeEvent::NodeNote { note: format!(
                            "room {} settlement did not start a new sender key: {error}; check vox status and the daemon log before reopening this room", crate::node::network::short_id(room)) });
                    }
                    self.finish_settlement_offer(room, &mut continuation);
                    if continuation.recover {
                        continuation.stage = Stage::Fence;
                        self.continue_recovery_stage(room, continuation, reply)
                            .await;
                    } else {
                        self.finish_recovery_chain(room, continuation, reply).await;
                    }
                } else {
                    self.reject_owned_recovery(room, error, continuation, reply);
                }
                return;
            }
        };
        let next = match (continuation.stage, saved) {
            (
                Stage::Settle,
                Saved::Settlement {
                    changed,
                    sparse,
                    eligible,
                },
            ) => {
                continuation.back |= sparse && changed;
                // The room is settled now: what waited for that (`IngressReason::Room`, refused
                // `RoomNotSynced`) goes on from this commit.
                if changed {
                    self.ingress_room_progress(room, session_save::IngressProgress::Room);
                    self.post_save_wake.notify_one();
                }
                if !eligible {
                    self.finish_settlement_offer(room, &mut continuation);
                    Stage::Fence
                } else if sparse {
                    Stage::Shares
                } else {
                    Stage::CatchUp
                }
            }
            (Stage::CatchUp, Saved::CaughtUp) => Stage::Presence,
            (Stage::Presence, Saved::Presence(back)) => {
                continuation.back |= back;
                Stage::Shares
            }
            (Stage::Shares, Saved::Shares(said)) => {
                continuation.back |= said;
                self.finish_settlement_offer(room, &mut continuation);
                Stage::Fence
            }
            (Stage::Fence, Saved::Inactive) => {
                self.finish_recovery_chain(room, continuation, reply).await;
                return;
            }
            (Stage::Fence, Saved::Fence(changed)) => {
                if changed {
                    if let Some(profile) = self.profile.as_ref() {
                        profile.store().touch_history(
                            room,
                            profile.fingerprint(),
                            std::collections::BTreeSet::new(),
                        );
                    }
                }
                continuation.changed |= changed;
                Stage::Receiver
            }
            (Stage::Receiver, Saved::Receiver(changed)) => {
                continuation.receiver_changed |= changed;
                Stage::Ranges
            }
            (Stage::Ranges, Saved::Ranges) => Stage::Complete,
            (Stage::Complete, Saved::Recovered { changed, returned }) => {
                continuation.completed |= changed;
                continuation.returned |= changed && returned;
                let completed = changed;
                // Own history recovered (and the room settled, when this rotation also settled
                // it): what waited for either (`OwnHistoryBehind`, `RoomNotSynced`) goes on.
                if completed {
                    self.ingress_room_progress(room, session_save::IngressProgress::Room);
                    self.post_save_wake.notify_one();
                }
                Stage::Inspect
            }
            (Stage::Inspect, Saved::Inspected(key)) => {
                self.install_recovery_effects(room, &continuation, key);
                self.finish_recovery_chain(room, continuation, reply).await;
                return;
            }
            _ => {
                self.reject_owned_recovery(
                    room,
                    Error::Profile("own recovery completion has another retained stage"),
                    continuation,
                    reply,
                );
                return;
            }
        };
        if matches!(next, Stage::Fence) && !continuation.recover {
            self.finish_recovery_chain(room, continuation, reply).await;
            return;
        }
        continuation.stage = next;
        self.continue_recovery_stage(room, continuation, reply)
            .await;
    }
    fn finish_settlement_offer(&mut self, room: Digest32, continuation: &mut Continuation) {
        if continuation.back {
            self.note_local_governance_append(&room);
            continuation.back = false;
        }
        if continuation.recover {
            continuation.now = self.now_ms();
        }
    }
    async fn finish_recovery_chain(
        &mut self,
        room: Digest32,
        continuation: Continuation,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        match continuation.after {
            After::Governance(next) => self.finish_governance_recovery(room, next, reply).await,
            After::Producer => {
                if let Some(reply) = reply {
                    let _ = reply.send(Outcome::Done);
                }
                if let Some(lifetime) = continuation
                    .lifetime
                    .filter(|_| continuation.settle || continuation.completed)
                {
                    // Recovery mints a new sender generation just like settlement, so its
                    // consent-checked delivery must run even on a recovery-only continuation.
                    Box::pin(self.begin_owned_rekeys_for(
                        room,
                        false,
                        Some(Arc::clone(&lifetime)),
                        consent_release::RekeyAfter::Settlement { lifetime },
                    ))
                    .await;
                }
            }
        }
    }
    fn install_recovery_effects(
        &mut self,
        room: Digest32,
        continuation: &Continuation,
        key: Option<(Digest32, u64, bool)>,
    ) {
        let shared = &continuation.instance;
        // A missing own body (BodyDebt) or a readable own body whose effect has not settled
        // (EffectReady) is not a walked position: the connections' loops owe it, the room's
        // admission settles it, and each admission wakes these stages again (`actor.rs`,
        // after `room_advanced`). A new own receiver makes held posts readable: the room
        // renders them.
        if continuation.receiver_changed {
            self.governance_work.wake_room(room);
        }
        if continuation.completed {
            self.note_local_governance_append(&room);
        }
        match key {
            Some(key) => {
                self.own_recovery_rooms.insert(room, key);
            }
            None => {
                self.own_recovery_rooms.remove(&room);
            }
        }
        if continuation.changed || continuation.completed {
            let note = if continuation.completed && continuation.returned {
                "this node is back in this room: it reads what is written from now on and can write here again"
            } else if continuation.completed {
                "this node recovered its own history; it can write here again"
            } else if shared
                .try_lock()
                .ok()
                .is_some_and(|channel| channel.own_history_forked())
            {
                "this room has conflicting signed history for this node; writes remain frozen, and cached readable data is retained"
            } else {
                "this node is behind its own history; it cannot write here until recovery completes"
            };
            let _ = self.event_tx.send(NodeEvent::NodeNote {
                note: format!("room {}: {note}", crate::node::link::b32_encode(&room)),
            });
        }
    }
}
