//! Leave, close and deletion retain the original command until their real native result.
use super::*;
use crate::atrest::vault::VaultRootSigner;
use crate::identity::composite::RootSigner as _;
use crate::node::channel::pending_text::leave;
use crate::node::store::Store;

#[derive(Clone)]
pub(super) enum JoinSettlement {
    Installed(std::sync::Weak<crate::node::channel::RoomLock>),
    Cleanup(Option<std::sync::Weak<crate::node::channel::RoomLock>>),
    Gone,
    Failed(Fault),
}

/// A non-secret identity for one joining attempt, retained only by that attempt's Leave.
pub(super) struct JoinAttempt {
    pub(super) attachment: u64,
    settled: std::sync::Mutex<Option<JoinSettlement>>,
    worker_failed: std::sync::atomic::AtomicBool,
    initial_settlement_failure: std::sync::Mutex<Option<Fault>>,
}

impl JoinAttempt {
    pub(super) fn new(attachment: u64) -> Self {
        Self {
            attachment,
            settled: std::sync::Mutex::new(None),
            worker_failed: std::sync::atomic::AtomicBool::new(false),
            initial_settlement_failure: std::sync::Mutex::new(None),
        }
    }

    pub(super) fn settle(&self, result: JoinSettlement) {
        let mut settled = self
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if settled.is_none() {
            *settled = Some(result);
        }
    }
}

pub(super) struct JoinTaskCompletion {
    attempt: Arc<JoinAttempt>,
    wake: Arc<tokio::sync::Notify>,
    completed: bool,
}

impl JoinTaskCompletion {
    pub(super) fn new(attempt: Arc<JoinAttempt>, wake: Arc<tokio::sync::Notify>) -> Self {
        Self {
            attempt,
            wake,
            completed: false,
        }
    }

    pub(super) fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for JoinTaskCompletion {
    fn drop(&mut self) {
        if !self.completed {
            self.attempt
                .worker_failed
                .store(true, std::sync::atomic::Ordering::Release);
            self.wake.notify_one();
        }
    }
}

pub(super) struct CapacityWait {
    result: Arc<std::sync::Mutex<Option<std::result::Result<RetirementPermit, Fault>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CapacityWait {
    fn drop(&mut self) {
        self.task.abort();
    }
}
struct PublicationWake {
    task: tokio::task::JoinHandle<()>,
    completed: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for PublicationWake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Only a Leave accepted during a join needs this release edge. Waiting for the
/// first durable settlement owns neither the room nor any secret/save admission.
pub(super) struct InitialSettlementWait {
    completion: Arc<std::sync::Mutex<post_save::Completion<()>>>,
    room_lock_wake: std::sync::Mutex<Option<post_save::PendingRoomLockWake>>,
    publication_wake: std::sync::Mutex<Option<PublicationWake>>,
    authored_wait: std::sync::Mutex<Option<crate::node::channel::pending_text::AuthoredWait>>,
}

impl InitialSettlementWait {
    fn new() -> Self {
        Self {
            completion: Arc::new(std::sync::Mutex::new(post_save::Completion::new())),
            room_lock_wake: std::sync::Mutex::new(None),
            publication_wake: std::sync::Mutex::new(None),
            authored_wait: std::sync::Mutex::new(None),
        }
    }

    fn ready(&self, node: &Node, room: Digest32, attempt: &JoinAttempt) -> bool {
        let settled = attempt
            .settled
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(JoinSettlement::Installed(expected)) = settled.as_ref() else {
            return true;
        };
        let Some(instance) = expected.upgrade().filter(|instance| {
            node.channels
                .get(&room)
                .is_some_and(|current| Arc::ptr_eq(current, instance))
        }) else {
            return true;
        };
        drop(settled);
        let channel = match instance.try_lock() {
            Ok(channel) => channel,
            Err(_) => {
                post_save::PendingRoomLockWake::arm(
                    &mut self
                        .room_lock_wake
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                    &self.completion,
                    &instance,
                    &node.post_save_wake,
                );
                return false;
            }
        };
        // A producer's failure is only an initial-settlement failure after the
        // matching room is actually observed unsettled. Contention is unknown;
        // the existing lock-release wake above retains the fault until we know.
        let mut failed = attempt
            .initial_settlement_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if channel.is_settled() {
            *failed = None;
            let Some(profile) = node.profile.as_ref() else {
                return true;
            };
            // Capacity-draining effects also need the shared publication owner.
            // Subscribe before checking, but take priority only once the complete
            // eligibility/capacity predicate succeeds under this same room lock.
            let wake = channel.history_publication_wake();
            return match channel.leave_publication_busy(profile.store(), node.now_ms()) {
                Ok(false) => {
                    self.authored_wait
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_or_insert_with(|| channel.authored_save_waiting());
                    true
                }
                Err(error) => {
                    *failed = Some(fault_of(&error));
                    true
                }
                Ok(true) => {
                    drop(
                        self.authored_wait
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take(),
                    );
                    let mut pending = self
                        .publication_wake
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if pending.as_ref().is_none_or(|pending| {
                        pending.completed.load(std::sync::atomic::Ordering::Acquire)
                    }) {
                        let advance = Arc::clone(&node.post_save_wake);
                        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let finished = Arc::clone(&completed);
                        let task = tokio::spawn(async move {
                            wake.await;
                            // Publish the release edge before the actor can run again.
                            finished.store(true, std::sync::atomic::Ordering::Release);
                            advance.notify_one();
                        });
                        *pending = Some(PublicationWake { task, completed });
                    }
                    false
                }
            };
        }
        // Settlement is an eligibility gate, not a permission to weaken any other
        // write fence. Existing Leave still reports real history/storage failures.
        failed.is_some()
            || channel.own_history_behind()
            || channel.is_poisoned()
            || channel.ended(node.now_ms().get()).is_some()
    }
}

pub(super) enum Deferred {
    Leave {
        room: Digest32,
        attachment: u64,
        attempt: Option<Arc<JoinAttempt>>,
        instance: Option<SharedChannel>,
        initial_settlement: Option<Box<InitialSettlementWait>>,
    },
    Purge {
        room: Digest32,
        attachment: u64,
        instance: SharedChannel,
        purpose: Option<LeftPurgePurpose>,
        capacity: Option<CapacityWait>,
    },
}

impl Deferred {
    pub(super) fn capture(node: &Node, room: Digest32) -> Self {
        Self::Leave {
            room,
            attachment: node.delivery_epoch,
            attempt: node.join_attempts.get(&room).cloned(),
            instance: node.channels.get(&room).cloned(),
            initial_settlement: node
                .join_attempts
                .contains_key(&room)
                .then(|| Box::new(InitialSettlementWait::new())),
        }
    }
    fn take_authored_wait(&self) -> Option<crate::node::channel::pending_text::AuthoredWait> {
        match self {
            Self::Leave {
                initial_settlement: Some(wait),
                ..
            } => wait
                .authored_wait
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
            _ => None,
        }
    }

    pub(super) fn room(&self) -> Digest32 {
        match self {
            Self::Leave { room, .. } | Self::Purge { room, .. } => *room,
        }
    }

    pub(super) fn cancelled(&self) -> bool {
        match self {
            Self::Purge {
                purpose: Some(purpose),
                ..
            } => purpose.is_closed(),
            _ => false,
        }
    }

    pub(super) fn fail(self, fault: Fault) {
        if let Self::Purge {
            purpose: Some(purpose),
            ..
        } = self
        {
            purpose.fail(fault);
        }
    }

    pub(super) fn runnable(&self, node: &Node) -> bool {
        match self {
            Self::Leave {
                room,
                attachment,
                attempt,
                initial_settlement,
                ..
            } => {
                *attachment != node.delivery_epoch
                    || (attempt
                        .as_ref()
                        .is_none_or(|attempt| match node.join_attempts.get(room) {
                            Some(active) => !Arc::ptr_eq(active, attempt),
                            None => initial_settlement
                                .as_ref()
                                .is_none_or(|wait| wait.ready(node, *room, attempt)),
                        })
                        && !node.own_key_leave_pending.contains_key(room)
                        && !node.own_key_ended_pending.contains_key(room))
            }
            Self::Purge {
                room,
                attachment,
                capacity,
                ..
            } => {
                if *attachment != node.delivery_epoch
                    || node.session_retirement_error.is_some()
                    || node
                        .session_room_removed
                        .as_ref()
                        .is_some_and(mpsc::Sender::is_closed)
                {
                    return true;
                }
                !node.policy_save_pending()
                    && !node
                        .session_rooms_retiring
                        .keys()
                        .any(|pending| pending.room == *room)
                    && node.session_rooms_retiring.len() < 2
                    && capacity.as_ref().is_none_or(|capacity| {
                        capacity.task.is_finished()
                            || capacity
                                .result
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .is_some()
                    })
            }
        }
    }
}
pub(super) use leave::{Completed, Prepared, Saved};
pub(super) struct Work {
    now: crate::time::Ms,
}
impl Work {
    pub(super) fn prepare(
        self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
        _now: crate::time::Ms,
    ) -> crate::error::Result<Option<Prepared>> {
        channel.prepare_pending_leave(store, owner, self.now)
    }
}

pub(super) struct Continuation {
    instance: SharedChannel,
    attachment: u64,
    authority: computer::ComputerAuthority,
    secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    credit: CommandCredit,
    lifetime: Option<Arc<maintenance_save::Lifetime>>,
    deferred: Option<Deferred>,
}
impl Continuation {
    pub(super) fn instance(&self) -> &SharedChannel {
        &self.instance
    }
    pub(super) fn lifetime(&self) -> Option<Arc<maintenance_save::Lifetime>> {
        self.lifetime.as_ref().map(Arc::clone)
    }
    pub(super) fn authority(&self) -> computer::ComputerAuthority {
        self.authority.clone()
    }
    pub(super) fn secret(&self) -> Option<Arc<tokio::sync::OwnedRwLockReadGuard<()>>> {
        Some(Arc::clone(&self.secret))
    }
    pub(super) fn is_preparation(&self) -> bool {
        false
    }
    pub(super) fn take_authored_wait(
        &self,
    ) -> Option<crate::node::channel::pending_text::AuthoredWait> {
        self.deferred
            .as_ref()
            .and_then(Deferred::take_authored_wait)
    }

    fn attached(&self, node: &Node, room: &Digest32) -> bool {
        self.attachment == node.delivery_epoch
            && node
                .channels
                .get(room)
                .is_some_and(|current| Arc::ptr_eq(current, &self.instance))
    }
}

/// The signed departure and its durable withdrawal are already installed. Network delivery
/// owes an acknowledgement, not another authored transaction: keeping a physical publication
/// reader here would make policy admission depend on Store-gated network scheduling.
pub(super) struct CommittedDeparture {
    instance: SharedChannel,
    attachment: u64,
    epoch: u64,
}

impl CommittedDeparture {
    pub(super) async fn current(&self, node: &Node, room: &Digest32) -> bool {
        self.attachment == node.delivery_epoch
            && node
                .channels
                .get(room)
                .is_some_and(|current| Arc::ptr_eq(current, &self.instance))
            && self.instance.lock().await.epoch() == self.epoch
    }
}

type Reply = Option<oneshot::Sender<Outcome>>;
pub(super) type RetirementPermit = mpsc::OwnedPermit<crate::node::session_ingress::Retirement>;
pub(super) type CommandCredit = Option<mpsc::OwnedPermit<(NodeCommand, oneshot::Sender<Outcome>)>>;
enum NativeWork {
    Withdrawal {
        epoch: u64,
        now: u64,
        routes: BTreeMap<Digest32, Vec<std::net::SocketAddr>>,
        awaiting_departure: bool,
    },
    Close,
    ForgetWithdrawal,
    Purge {
        paths: crate::node::paths::Paths,
        name: String,
        retirement: Option<RetirementPermit>,
        /// What this node remembers of its leave or the room's end.
        ended: Option<Box<crate::node::ended_rooms::EndedRoom>>,
        erase_continuity: bool,
    },
}
enum NativeSaved {
    Withdrawal(crate::error::Result<PendingWithdrawal>),
    Close(crate::error::Result<()>),
    ForgottenWithdrawal(crate::error::Result<()>),
    Purge {
        retirement: Option<crate::node::session_ingress::Retirement>,
        /// The ended-rooms record as written with an ended room's purge.
        ended: Option<crate::node::ended_rooms::EndedRooms>,
        result: crate::error::Result<()>,
    },
    Failed(Error),
}
enum After {
    Withdrawal {
        departure: leave::Departure,
        continuation: Continuation,
        lifetime: Arc<maintenance_save::Lifetime>,
    },
    Close,
    Undone {
        purpose: LeftPurgePurpose,
    },
    Purge {
        purpose: Option<LeftPurgePurpose>,
    },
}

struct MetadataOwner {
    room: Digest32,
    instance: Option<SharedChannel>,
    secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    lifetime: Option<Arc<maintenance_save::Lifetime>>,
}

/// One admitted metadata operation, not a queue. It uses the existing post-save wake.
pub(super) struct Pending {
    room: Digest32,
    instance: Option<SharedChannel>,
    attachment: u64,
    secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    lifetime: Option<Arc<maintenance_save::Lifetime>>,
    result: Arc<std::sync::Mutex<Option<NativeSaved>>>,
    task: Option<tokio::task::JoinHandle<()>>,
    after: After,
    reply: Reply,
}
impl Pending {
    pub(super) async fn retire(mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let saved = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        match self.after {
            After::Withdrawal { .. } => {
                // The departure and its withdrawal are durable: the person has left (ADR-023
                // RL-8.1a); delivery resumes when the room is held again (`resume_leave`).
                let outcome = match saved {
                    Some(NativeSaved::Withdrawal(Err(error))) => Outcome::Failed(fault_of(&error)),
                    Some(NativeSaved::Withdrawal(Ok(_))) => Outcome::Done,
                    _ => Outcome::Failed(Fault::Internal),
                };
                if let Some(reply) = self.reply {
                    let _ = reply.send(outcome);
                }
            }
            After::Close => {
                let outcome = match saved {
                    Some(NativeSaved::Close(result)) => {
                        if result.is_ok() {
                            if let Some(instance) = self.instance {
                                instance.lock().await.lock_now();
                            }
                        }
                        result
                            .map(|_| Outcome::Done)
                            .unwrap_or_else(|error| Outcome::Failed(fault_of(&error)))
                    }
                    _ => Outcome::Failed(Fault::Internal),
                };
                if let Some(reply) = self.reply {
                    let _ = reply.send(outcome);
                }
            }
            After::Undone { purpose } => {
                let fault = match saved {
                    Some(NativeSaved::ForgottenWithdrawal(Ok(()))) => Fault::LeaveUndone,
                    Some(NativeSaved::ForgottenWithdrawal(Err(error))) => fault_of(&error),
                    _ => Fault::Internal,
                };
                purpose.fail(fault);
            }
            After::Purge { purpose, .. } => {
                let outcome = match saved {
                    Some(NativeSaved::Purge { result, .. }) => result
                        .map(|_| Outcome::Done)
                        .unwrap_or_else(|error| Outcome::Failed(fault_of(&error))),
                    _ => Outcome::Failed(Fault::Internal),
                };
                match purpose {
                    Some(LeftPurgePurpose::Leave { replies, .. }) => {
                        for reply in replies {
                            let _ = reply.send(outcome);
                        }
                    }
                    Some(LeftPurgePurpose::Join { reply, .. }) => {
                        let _ = reply.send(if outcome.is_done() {
                            Outcome::Failed(Fault::Locked)
                        } else {
                            outcome
                        });
                    }
                    None => {}
                }
            }
        }
    }
}

fn native(
    work: NativeWork,
    room: Digest32,
    store: &Store,
    signer: &VaultRootSigner,
) -> NativeSaved {
    match work {
        NativeWork::Withdrawal {
            epoch,
            now,
            routes,
            awaiting_departure,
        } => NativeSaved::Withdrawal((|| {
            let statement = crate::nat::withdraw::BoardWithdraw::build(
                signer,
                &room,
                epoch,
                crate::nat::withdraw::WithdrawScope::Member,
                now,
            )?;
            let pending = PendingWithdrawal {
                wire: statement.to_wire(),
                routes,
                awaiting_departure,
            };
            // Admission precedes the read: a concurrent canonical metadata writer is never lost.
            let mut batch = store.batch()?;
            let mut withdrawn = match store.get_meta(PENDING_WITHDRAWALS_META_KEY)? {
                Some(bytes) => read_pending_withdrawals(&bytes)?,
                None => BTreeMap::new(),
            };
            withdrawn.insert(room, pending.clone());
            batch.put_meta(
                PENDING_WITHDRAWALS_META_KEY,
                &pending_withdrawals_bytes(&withdrawn)?,
            )?;
            batch.commit()?;
            Ok(pending)
        })()),
        NativeWork::Close => NativeSaved::Close((|| {
            let mut batch = store.batch()?;
            metadata_save::MapChange::Forget(room).queue(store, signer, &mut batch)?;
            batch.commit()
        })()),
        NativeWork::ForgetWithdrawal => NativeSaved::ForgottenWithdrawal((|| {
            let mut batch = store.batch()?;
            let mut withdrawn = match store.get_meta(PENDING_WITHDRAWALS_META_KEY)? {
                Some(bytes) => read_pending_withdrawals(&bytes)?,
                None => BTreeMap::new(),
            };
            if withdrawn.remove(&room).is_some() {
                batch.put_meta(
                    PENDING_WITHDRAWALS_META_KEY,
                    &pending_withdrawals_bytes(&withdrawn)?,
                )?;
                batch.commit()?;
            }
            Ok(())
        })()),
        NativeWork::Purge {
            paths,
            name,
            retirement,
            ended,
            erase_continuity,
        } => {
            paths.remove_room_cursors(&crate::node::link::b32_encode(&room), &name);
            let mut committed_retirement = None;
            let mut noted = None;
            let mut written = None;
            let result = (|| {
                let mut batch = store.batch()?;
                metadata_save::MapChange::Forget(room).queue(store, signer, &mut batch)?;
                let mut consents =
                    crate::node::pending_consent::PendingConsents::load(store, signer)?;
                if consents.forget_room(&room) {
                    consents.queue_save(&mut batch, signer)?;
                }
                let mut locks = crate::node::pending_lock::PendingLocks::load(store, signer)?;
                if locks.clear_room(&room) {
                    locks.queue_save(&mut batch, signer)?;
                }
                let pending = crate::node::session_ingress::queue_remove_room(
                    &mut batch,
                    signer,
                    &room,
                    retirement.is_some(),
                )?;
                if erase_continuity {
                    crate::node::channel::erase_own_continuity(
                        &mut batch,
                        &room,
                        &signer.fingerprint(),
                    )?;
                }
                if let Some(record) = ended {
                    // Remembered with the deletion, so the room's name still answers (#1206);
                    // installed only once the batch is committed.
                    let now = record.noted_ms;
                    written = Some(crate::node::ended_rooms::note(
                        store, &mut batch, signer, *record, now,
                    )?);
                }
                // Purge follows a role receipt (or an alone Leave); release the retained
                // withdrawal atomically with forgetting the room so restart cannot publish
                // it before the departure is heard.
                let mut withdrawn = match store.get_meta(PENDING_WITHDRAWALS_META_KEY)? {
                    Some(bytes) => read_pending_withdrawals(&bytes)?,
                    None => BTreeMap::new(),
                };
                if let Some(pending) = withdrawn.get_mut(&room) {
                    if pending.awaiting_departure {
                        pending.awaiting_departure = false;
                        batch.put_meta(
                            PENDING_WITHDRAWALS_META_KEY,
                            &pending_withdrawals_bytes(&withdrawn)?,
                        )?;
                    }
                }
                batch.commit()?;
                noted = written.take();
                committed_retirement = pending;
                if let (Some(permit), Some(pending)) = (retirement, pending) {
                    // This exact receipt is already durable. Rewrite failure cannot strand it.
                    permit.send(pending);
                }
                #[cfg(feature = "test-knobs")]
                if crate::node::computer::fx28_mutant("leave-skip-rewrite") {
                    return Ok(());
                }
                store.rewrite_fresh()
            })();
            NativeSaved::Purge {
                retirement: committed_retirement,
                ended: noted,
                result,
            }
        }
    }
}

/// A detached durable departure is not an unsent append; the person has left (ADR-023 RL-8.1a),
/// and the room goes on leaving when it is held again (`resume_leave`).
pub(super) fn retire_detached(
    result: crate::error::Result<maintenance_save::Saved>,
    _next: Continuation,
    reply: Reply,
) {
    if let Some(reply) = reply {
        let outcome = match result {
            Ok(maintenance_save::Saved::Leave(_)) => Outcome::Done,
            Ok(_) => Outcome::Failed(Fault::Internal),
            Err(error) => Outcome::Failed(fault_of(&error)),
        };
        let _ = reply.send(outcome);
    }
}

impl Node {
    pub(super) fn defer_owned_leave_preparation(
        &mut self,
        room: Digest32,
        next: Continuation,
        reply: Reply,
    ) {
        let Continuation {
            instance,
            attachment,
            authority,
            secret,
            credit,
            lifetime,
            deferred,
        } = next;
        let deferred = deferred.unwrap_or_else(|| Deferred::Leave {
            room,
            attachment,
            attempt: None,
            instance: Some(instance),
            initial_settlement: None,
        });
        drop(deferred.take_authored_wait());
        // No worker was admitted: release every old lifecycle/publication lease
        // before this original request waits for the existing native owner.
        drop(lifetime);
        drop(secret);
        drop(authority);
        let Some(reply) = reply.filter(|reply| !reply.is_closed()) else {
            return;
        };
        self.deferred_commands
            .push_front(post_save::DeferredCommand {
                command: Some((NodeCommand::LeaveRoom { channel_id: room }, reply)),
                leave: Some(deferred),
                _permit: credit,
            });
    }

    pub(super) fn fail_deferred_join_leave_settlement(
        &self,
        room: Digest32,
        instance: &SharedChannel,
        fault: Fault,
    ) {
        if !self
            .channels
            .get(&room)
            .is_some_and(|current| Arc::ptr_eq(current, instance))
        {
            return;
        }
        for deferred in &self.deferred_commands {
            let Some(Deferred::Leave {
                room: pending_room,
                attachment,
                attempt: Some(attempt),
                ..
            }) = &deferred.leave
            else {
                continue;
            };
            if *pending_room != room || *attachment != self.delivery_epoch {
                continue;
            }
            let settled = attempt
                .settled
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let matching = match settled.as_ref() {
                Some(JoinSettlement::Installed(expected)) => expected
                    .upgrade()
                    .is_some_and(|expected| Arc::ptr_eq(&expected, instance)),
                None => self
                    .join_attempts
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, attempt)),
                _ => false,
            };
            // Retain the real producer failure, not an inference that a busy
            // room is unsettled. InitialSettlementWait classifies it under
            // this exact installed instance's lock before releasing Leave.
            if matching {
                let mut failed = attempt
                    .initial_settlement_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                failed.get_or_insert(fault);
                self.post_save_wake.notify_one();
            }
        }
    }

    pub(super) fn complete_failed_join_workers(&mut self) {
        if self.store_save_pending() {
            return;
        }
        let failed: Vec<_> = self
            .join_attempts
            .iter()
            .filter_map(|(room, attempt)| {
                attempt
                    .worker_failed
                    .swap(false, std::sync::atomic::Ordering::AcqRel)
                    .then_some(*room)
            })
            .collect();
        for room in failed {
            self.begin_metadata_abort_join(room, Fault::Internal, None, None);
        }
    }

    pub(super) async fn resume_deferred_leave(
        &mut self,
        deferred: Deferred,
        command: Option<(NodeCommand, oneshot::Sender<Outcome>)>,
        mut credit: CommandCredit,
    ) {
        match deferred {
            Deferred::Leave {
                room,
                attachment,
                attempt,
                instance,
                initial_settlement,
            } => {
                let Some((_, reply)) = command else { return };
                if reply.is_closed() {
                    return;
                }
                if attachment != self.delivery_epoch {
                    let _ = reply.send(Outcome::Failed(Fault::Locked));
                    return;
                }
                let settlement = attempt.as_ref().and_then(|attempt| {
                    attempt
                        .settled
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                });
                match settlement {
                    Some(JoinSettlement::Failed(fault)) => {
                        let _ = reply.send(Outcome::Failed(fault));
                    }
                    Some(JoinSettlement::Gone) => {
                        let outcome = if self.join_attempts.contains_key(&room)
                            || self.channels.contains_key(&room)
                        {
                            Outcome::Failed(Fault::RoomChangePending)
                        } else {
                            Outcome::Done
                        };
                        let _ = reply.send(outcome);
                    }
                    Some(JoinSettlement::Cleanup(expected)) => {
                        let matching = match expected {
                            Some(expected) => self.channels.get(&room).is_some_and(|current| {
                                expected
                                    .upgrade()
                                    .is_some_and(|expected| Arc::ptr_eq(current, &expected))
                            }),
                            None => !self.channels.contains_key(&room),
                        };
                        if self.join_attempts.contains_key(&room) {
                            let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                        } else if !self.join_name_reservations.contains_key(&room)
                            && !self.join_cleanup.contains_key(&room)
                            && !self.channels.contains_key(&room)
                        {
                            let _ = reply.send(Outcome::Done);
                        } else if !matching {
                            let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                        } else {
                            self.begin_metadata_cancel_accepted(room, reply);
                        }
                    }
                    Some(JoinSettlement::Installed(expected)) => {
                        if self.join_attempts.contains_key(&room)
                            || !self.channels.get(&room).is_some_and(|current| {
                                expected
                                    .upgrade()
                                    .is_some_and(|expected| Arc::ptr_eq(current, &expected))
                            })
                        {
                            let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                        } else {
                            let failed = attempt.as_ref().and_then(|attempt| {
                                *attempt
                                    .initial_settlement_failure
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                            });
                            if let Some(fault) = failed {
                                let _ = reply.send(Outcome::Failed(fault));
                                return;
                            }
                            let deferred = Deferred::Leave {
                                room,
                                attachment,
                                attempt,
                                instance,
                                initial_settlement,
                            };
                            self.begin_own_key_leave(room, reply, credit.take(), Some(deferred))
                                .await;
                        }
                    }
                    None => {
                        let current = match &instance {
                            Some(expected) => self
                                .channels
                                .get(&room)
                                .is_some_and(|current| Arc::ptr_eq(current, expected)),
                            None => {
                                !self.channels.contains_key(&room)
                                    && !self.join_attempts.contains_key(&room)
                            }
                        };
                        if !current {
                            let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                        } else if self.join_name_reservations.contains_key(&room)
                            && self.join_cleanup.contains_key(&room)
                        {
                            self.begin_metadata_cancel_accepted(room, reply);
                        } else {
                            let deferred = Deferred::Leave {
                                room,
                                attachment,
                                attempt,
                                instance,
                                initial_settlement,
                            };
                            self.begin_own_key_leave(room, reply, credit.take(), Some(deferred))
                                .await;
                        }
                    }
                }
            }
            Deferred::Purge {
                room,
                attachment,
                instance,
                mut purpose,
                capacity,
            } => {
                if attachment != self.delivery_epoch {
                    self.refuse_owned_purge(room, purpose, Fault::Locked);
                    return;
                }
                if !self
                    .channels
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &instance))
                {
                    self.refuse_owned_purge(room, purpose, Fault::RoomChangePending);
                    return;
                }
                if self.session_retirement_error.is_some()
                    || self
                        .session_room_removed
                        .as_ref()
                        .is_some_and(mpsc::Sender::is_closed)
                {
                    self.refuse_owned_purge(room, purpose, Fault::SessionCleanupUnavailable);
                    return;
                }
                let retirement = match capacity {
                    Some(capacity) => {
                        let result = capacity
                            .result
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take();
                        match result {
                            Some(Ok(permit)) => Some(permit),
                            Some(Err(fault)) => {
                                self.refuse_owned_purge(room, purpose, fault);
                                return;
                            }
                            None => {
                                self.refuse_owned_purge(
                                    room,
                                    purpose,
                                    Fault::SessionCleanupUnavailable,
                                );
                                return;
                            }
                        }
                    }
                    None => None,
                };
                let mut purpose = purpose.take().unwrap_or(LeftPurgePurpose::Leave {
                    replies: Vec::new(),
                    lifetimes: Vec::new(),
                    credit: None,
                });
                if let LeftPurgePurpose::Leave {
                    credit: original, ..
                } = &mut purpose
                {
                    *original = credit.take();
                }
                self.begin_reserved_left_purge(room, instance, purpose, retirement)
                    .await;
            }
        }
        drop(credit);
    }

    fn defer_owned_purge(
        &mut self,
        room: Digest32,
        instance: SharedChannel,
        mut purpose: Option<LeftPurgePurpose>,
        wait_capacity: bool,
    ) {
        // A durable departure needs no old publication/secret lease while cleanup waits.
        let credit = match &mut purpose {
            Some(LeftPurgePurpose::Leave {
                lifetimes, credit, ..
            }) => {
                lifetimes.clear();
                credit.take()
            }
            _ => None,
        };
        let permit = credit.or_else(|| {
            self.command_sender
                .upgrade()
                .and_then(|sender| sender.try_reserve_owned().ok())
        });
        if permit.is_none() && purpose.as_ref().is_none_or(|purpose| {
            matches!(purpose, LeftPurgePurpose::Leave { replies, .. } if replies.is_empty())
        }) {
            // Background cleanup already has its ordinary room retry; it cannot add an
            // uncredited queue entry while an original caller owns the in-hand admission.
            return;
        }
        let capacity = if wait_capacity {
            self.session_room_removed.as_ref().map(|sender| {
                let sender = sender.clone();
                let result = Arc::new(std::sync::Mutex::new(None));
                let output = Arc::clone(&result);
                let wake = Arc::clone(&self.post_save_wake);
                let mut attachment = self.pairwise_epoch.subscribe();
                let completion = post_save::CompletionFallback::new(output, wake, Err(Fault::SessionCleanupUnavailable));
                let task = tokio::spawn(async move {
                    let saved = tokio::select! {
                        biased;
                        _ = attachment.changed() => Err(Fault::Locked),
                        permit = sender.reserve_owned() => permit.map_err(|_| Fault::SessionCleanupUnavailable),
                    };
                    completion.complete(saved);
                });
                CapacityWait { result, task }
            })
        } else {
            None
        };
        let original_leave = matches!(
            &purpose,
            Some(LeftPurgePurpose::Leave { replies, .. }) if !replies.is_empty()
        );
        let deferred = post_save::DeferredCommand {
            command: None,
            leave: Some(Deferred::Purge {
                room,
                attachment: self.delivery_epoch,
                instance,
                purpose,
                capacity,
            }),
            _permit: permit,
        };
        if original_leave {
            // This is the already-admitted Leave, not a new command. Its cleanup precedes
            // successors and global barriers retained while its native save was running.
            self.deferred_commands.push_front(deferred);
        } else {
            self.deferred_commands.push_back(deferred);
        }
    }

    pub(super) async fn begin_leave(
        &mut self,
        room: Digest32,
        reply: oneshot::Sender<Outcome>,
        original_secret: Option<Arc<tokio::sync::OwnedRwLockReadGuard<()>>>,
        original_lifetime: Option<Arc<maintenance_save::Lifetime>>,
        credit: CommandCredit,
        deferred: Option<Deferred>,
    ) {
        self.history_demand.retire_room(room);
        let Some(instance) = self.channels.get(&room).cloned() else {
            let held = self
                .profile
                .as_ref()
                .and_then(|profile| profile.store().channels().ok())
                .is_some_and(|channels| channels.contains(&room));
            let _ = reply.send(Outcome::Failed(if held {
                Fault::ChannelNotOpen
            } else {
                Fault::UnknownChannel
            }));
            return;
        };
        if self.net.is_none() {
            let _ = reply.send(Outcome::Failed(Fault::NotNetworked));
            return;
        }
        let Some(authority) = original_lifetime
            .as_ref()
            .map(|held| held.authority.clone())
            .or_else(|| self.computer_authority())
        else {
            let _ = reply.send(Outcome::Failed(Fault::ComputerPolicy));
            return;
        };
        if self
            .profile
            .as_ref()
            .is_none_or(|profile| !profile.is_unlocked())
        {
            let _ = reply.send(Outcome::Failed(Fault::Locked));
            return;
        }
        let secret = match original_lifetime
            .as_ref()
            .map(|held| Arc::clone(&held.secret))
            .or(original_secret)
        {
            Some(secret) => secret,
            None => match self.secret_work.clone().try_read_owned() {
                Ok(secret) => Arc::new(secret),
                Err(_) => {
                    let _ = reply.send(Outcome::Failed(Fault::Locked));
                    return;
                }
            },
        };
        let continuation = Continuation {
            instance,
            attachment: self.delivery_epoch,
            authority,
            secret,
            lifetime: original_lifetime,
            credit,
            deferred,
        };
        self.begin_pending_maintenance(
            room,
            maintenance_save::Work::Leave(Work { now: self.now_ms() }),
            maintenance_save::Continuation::Leave(continuation),
            Some(reply),
        )
        .await;
    }

    pub(super) fn reject_owned_leave(
        &mut self,
        _room: Digest32,
        error: Error,
        _next: Continuation,
        reply: Reply,
    ) {
        if let Some(reply) = reply {
            let _ = reply.send(Outcome::Failed(fault_of(&error)));
        }
    }

    pub(super) async fn finish_owned_leave(
        &mut self,
        room: Digest32,
        result: crate::error::Result<maintenance_save::Saved>,
        lifetime: Arc<maintenance_save::Lifetime>,
        next: Continuation,
        reply: Reply,
    ) {
        if !next.attached(self, &room) {
            retire_detached(result, next, reply);
            return;
        }
        let departure = match result {
            Ok(maintenance_save::Saved::Leave(Saved::Installed(saved))) => saved,
            // The room ended before the departure was admitted: no departure was signed, and
            // the leave deletes the ended room as one known ended at once does (ADR-049 LE-7).
            Ok(maintenance_save::Saved::Leave(Saved::Ended)) => {
                self.begin_own_key_left_purge(
                    room,
                    Arc::clone(&next.instance),
                    LeftPurgePurpose::Leave {
                        replies: reply.into_iter().collect(),
                        lifetimes: vec![lifetime],
                        credit: next.credit,
                    },
                )
                .await;
                return;
            }
            Ok(_) => {
                self.reject_owned_leave(
                    room,
                    Error::Profile("departure save has no matching receipt"),
                    next,
                    reply,
                );
                return;
            }
            Err(error) => {
                self.reject_owned_leave(room, error, next, reply);
                return;
            }
        };
        {
            let mut channel = next.instance.lock().await;
            match detail_of(
                &channel,
                &lifetime.store,
                None,
                self.now_ms(),
                &self.display_sequence,
            ) {
                Ok(detail) => {
                    let rows = detail.display_stamp.rows();
                    self.fresh_details
                        .insert(room, (summary_of(&channel, rows), detail));
                }
                Err(error) => detail_failed(&mut channel, &error),
            }
        }
        self.cancel_own_key_room(room);
        let work = NativeWork::Withdrawal {
            epoch: departure.epoch,
            now: self.now_ms().get(),
            routes: self.withdrawal_routes(&room),
            awaiting_departure: departure.needs_ack,
        };
        let instance = Some(Arc::clone(&next.instance));
        let secret = Arc::clone(&next.secret);
        self.begin_leave_metadata(
            MetadataOwner {
                room,
                instance,
                secret,
                lifetime: Some(Arc::clone(&lifetime)),
            },
            work,
            After::Withdrawal {
                departure,
                continuation: next,
                lifetime,
            },
            reply,
        );
    }

    fn begin_leave_metadata(
        &mut self,
        owner: MetadataOwner,
        work: NativeWork,
        after: After,
        reply: Reply,
    ) {
        let MetadataOwner {
            room,
            instance,
            secret,
            lifetime,
        } = owner;
        if self.pending_policy.is_some() && lifetime.is_none() {
            self.reject_leave_metadata(after, reply, Fault::RoomChangePending);
            return;
        }
        let Some(profile) = self
            .profile
            .as_ref()
            .filter(|profile| profile.is_unlocked())
        else {
            self.reject_leave_metadata(after, reply, Fault::Locked);
            return;
        };
        let store = lifetime
            .as_ref()
            .map_or_else(|| profile.store_handle(), |held| Arc::clone(&held.store));
        let signer = match lifetime
            .as_ref()
            .map(|held| Arc::clone(&held.signer))
            .map(Ok)
            .unwrap_or_else(|| profile.signer_arc())
        {
            Ok(signer) => signer,
            Err(error) => {
                self.reject_leave_metadata(after, reply, fault_of(&error));
                return;
            }
        };
        let result = Arc::new(std::sync::Mutex::new(None));
        let output = Arc::clone(&result);
        let wake = Arc::clone(&self.post_save_wake);
        let held_secret = Arc::clone(&secret);
        let held_lifetime = lifetime.as_ref().map(Arc::clone);
        let completion = post_save::CompletionFallback::new(
            output,
            wake,
            NativeSaved::Failed(Error::Profile("native leave metadata completion stopped")),
        );
        let task = tokio::spawn(async move {
            let saved = tokio::task::spawn_blocking(move || {
                let _secret = held_secret;
                let _lifetime = held_lifetime;
                native(work, room, &store, &signer)
            })
            .await;
            let saved = saved.unwrap_or_else(|_| {
                NativeSaved::Failed(Error::Profile("native leave metadata worker stopped"))
            });
            completion.complete(saved);
        });
        let retained = lifetime.is_some() && self.pending_policy.is_some();
        let mut pending = Pending {
            room,
            instance,
            attachment: self.delivery_epoch,
            secret,
            lifetime,
            result,
            task: Some(task),
            after,
            reply,
        };
        if retained {
            // The original departure already owns publication admission. Its causal metadata
            // must not wait in the fresh policy slot behind the writer that reader blocks.
            let completions = Arc::clone(&self.own_key_completions);
            let epoch = completions.lifecycle_epoch();
            tokio::spawn(async move {
                if let Some(task) = pending.task.take() {
                    let _ = task.await;
                }
                completions.complete_lifecycle(epoch, Ready::LeaveMetadata(Box::new(pending)));
            });
        } else {
            self.pending_policy = Some(policy_save::Pending::Leave(pending));
        }
    }

    fn reject_leave_metadata(&mut self, after: After, reply: Reply, fault: Fault) {
        match after {
            After::Purge {
                purpose: Some(purpose),
                ..
            }
            | After::Undone { purpose } => purpose.fail(fault),
            _ => {}
        }
        if let Some(reply) = reply {
            let _ = reply.send(Outcome::Failed(fault));
        }
    }

    pub(super) fn begin_owned_leave_undone(
        &mut self,
        room: Digest32,
        instance: SharedChannel,
        purpose: LeftPurgePurpose,
        secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    ) {
        let lifetime = match &purpose {
            LeftPurgePurpose::Leave { lifetimes, .. } => lifetimes.first().map(Arc::clone),
            _ => None,
        };
        self.begin_leave_metadata(
            MetadataOwner {
                room,
                instance: Some(instance),
                secret,
                lifetime,
            },
            NativeWork::ForgetWithdrawal,
            After::Undone { purpose },
            None,
        );
    }

    pub(super) async fn begin_owned_close(
        &mut self,
        room: Digest32,
        reply: oneshot::Sender<Outcome>,
        original_secret: Option<Arc<tokio::sync::OwnedRwLockReadGuard<()>>>,
    ) {
        self.history_demand.retire_room(room);
        let held = self.channels.contains_key(&room)
            || self.reopening.contains(&room)
            || self.opening_rooms.contains_key(&room)
            || self.preparing_rooms.contains_key(&room)
            || self.publish_waiters.contains_key(&room);
        if !held {
            let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
            return;
        }
        let secret = match original_secret {
            Some(secret) => secret,
            None => match self.secret_work.clone().try_read_owned() {
                Ok(secret) => Arc::new(secret),
                Err(_) => {
                    let _ = reply.send(Outcome::Failed(Fault::Locked));
                    return;
                }
            },
        };
        let instance = self.channels.get(&room).cloned();
        self.begin_leave_metadata(
            MetadataOwner {
                room,
                instance,
                secret,
                lifetime: None,
            },
            NativeWork::Close,
            After::Close,
            Some(reply),
        );
    }

    fn refuse_owned_purge(
        &mut self,
        room: Digest32,
        purpose: Option<LeftPurgePurpose>,
        fault: Fault,
    ) {
        if let Some(purpose) = purpose {
            if self.channels.contains_key(&room) {
                self.sched_rooms.insert(room);
                self.discover_rooms.insert(room);
            }
            purpose.fail(fault);
        }
    }

    pub(super) async fn begin_owned_purge(
        &mut self,
        room: Digest32,
        instance: SharedChannel,
        mut channel: crate::node::channel::OwnedRoomGuard,
        purpose: Option<LeftPurgePurpose>,
        secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
        reserved_retirement: Option<RetirementPermit>,
    ) {
        self.history_demand.retire_room(room);
        if self.session_retirement_error.is_some()
            || self
                .session_room_removed
                .as_ref()
                .is_some_and(mpsc::Sender::is_closed)
        {
            self.refuse_owned_purge(room, purpose, Fault::SessionCleanupUnavailable);
            return;
        }
        if self.pending_policy.is_some()
            && !matches!(&purpose, Some(LeftPurgePurpose::Leave { lifetimes, .. }) if !lifetimes.is_empty())
        {
            drop(channel);
            self.defer_owned_purge(room, instance, purpose, false);
            return;
        }
        if self
            .session_rooms_retiring
            .keys()
            .any(|pending| pending.room == room)
        {
            drop(channel);
            self.defer_owned_purge(room, instance, purpose, false);
            return;
        }
        let Some(profile) = self.profile.as_ref() else {
            self.refuse_owned_purge(room, purpose, Fault::NoIdentity);
            return;
        };
        match crate::node::session_ingress::retirements(profile) {
            Ok(pending)
                if pending.iter().any(|pending| pending.room == room)
                    || (self.session_room_removed.is_some() && pending.len() >= 2) =>
            {
                if self.session_retirement_error.is_some() {
                    self.refuse_owned_purge(room, purpose, Fault::SessionCleanupUnavailable);
                } else {
                    drop(channel);
                    self.defer_owned_purge(room, instance, purpose, false);
                }
                return;
            }
            Err(error) => {
                self.refuse_owned_purge(room, purpose, fault_of(&error));
                return;
            }
            Ok(_) => {}
        }
        let retirement = match reserved_retirement {
            Some(permit) => Some(permit),
            None => match &self.session_room_removed {
                None => None,
                Some(owner) => match owner.clone().try_reserve_owned() {
                    Ok(permit) => Some(permit),
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        drop(channel);
                        self.defer_owned_purge(room, instance, purpose, true);
                        return;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.refuse_owned_purge(room, purpose, Fault::SessionCleanupUnavailable);
                        return;
                    }
                },
            },
        };
        let name = crate::node::resolver::room_shown(channel.name(), &room);
        // An ended or left room is remembered as it goes (#1206), so its name still answers
        // afterwards: who ended it and when, by its own clock; or that this identity left it,
        // at its departure's clock. A purge that precedes a rejoin remembers nothing.
        let me = channel.me();
        let room_ended = channel.ended(self.now_ms().get()).is_some();
        // An End applied in the room erases this author's continuity; a node that had already
        // left clears it only on verified creator End evidence at a later join (ADR-023 RL-8.2,
        // `confirm_creator_end`), never because its hidden copy applied an End. No departure is
        // signed in a room that has ended (ADR-049 LE-7; rechecked where the departure is
        // admitted, `prepare_pending_leave`), so a copy that holds both had left before the End.
        let erase_continuity = room_ended && !channel.has_left(&me);
        let ended = match &purpose {
            Some(LeftPurgePurpose::Join { .. }) => None,
            Some(LeftPurgePurpose::Leave { .. }) if !room_ended => {
                let now = self.now_ms().get();
                Some(Box::new(crate::node::ended_rooms::EndedRoom {
                    channel_id: room,
                    name: channel.name().map(str::to_owned),
                    by: Some(me),
                    ended_ms: channel.last_departure_ms(&me).unwrap_or(now),
                    noted_ms: now,
                }))
            }
            _ => {
                let now = self.now_ms().get();
                let (by, ended_ms) = self
                    .profile
                    .as_ref()
                    .and_then(|profile| channel.end_record(profile.store(), now))
                    .unwrap_or((None, now));
                Some(Box::new(crate::node::ended_rooms::EndedRoom {
                    channel_id: room,
                    name: channel.name().map(str::to_owned),
                    by,
                    ended_ms,
                    noted_ms: now,
                }))
            }
        };
        // Preserve the original purge fence before any native writer can admit a publisher.
        self.cancel_own_key_room(room);
        channel.lock_now();
        drop(channel);
        let lifetime = match &purpose {
            Some(LeftPurgePurpose::Leave { lifetimes, .. }) => lifetimes.first().map(Arc::clone),
            _ => None,
        };
        self.begin_leave_metadata(
            MetadataOwner {
                room,
                instance: Some(instance),
                secret,
                lifetime,
            },
            NativeWork::Purge {
                paths: self.paths.clone(),
                name,
                retirement,
                ended,
                erase_continuity,
            },
            After::Purge { purpose },
            None,
        );
    }

    pub(super) async fn complete_leave_save(&mut self, mut pending: Pending) {
        let saved = pending
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(saved) = saved else {
            self.pending_policy = Some(policy_save::Pending::Leave(pending));
            return;
        };
        let current = pending.attachment == self.delivery_epoch
            && pending.instance.as_ref().is_none_or(|instance| {
                self.channels
                    .get(&pending.room)
                    .is_some_and(|current| Arc::ptr_eq(current, instance))
            });
        if let Some(task) = pending.task.take() {
            let _ = task.await;
        }
        let room = pending.room;
        let _secret = pending.secret;
        let _lifetime = pending.lifetime;
        match (pending.after, saved) {
            (
                After::Withdrawal {
                    departure,
                    continuation,
                    lifetime,
                },
                NativeSaved::Withdrawal(result),
            ) => {
                let withdrawal = match result {
                    Ok(withdrawal) => withdrawal,
                    Err(error) => {
                        self.reject_owned_leave(room, error, continuation, pending.reply);
                        return;
                    }
                };
                if !current || !continuation.attached(self, &room) {
                    // Durable all the same: the room resumes leaving when held again.
                    if let Some(reply) = pending.reply {
                        let _ = reply.send(Outcome::Done);
                    }
                    return;
                }
                self.withdrawn.insert(room, withdrawal.clone());
                if !departure.needs_ack {
                    if let Some(net) = self.net.as_ref() {
                        let _ = net.publish_local(&withdrawal.wire);
                        for board in withdrawal.routes.keys() {
                            if let Some(connection) = net.manager().existing(board) {
                                Self::put_withdraws(&connection, vec![withdrawal.wire.clone()]);
                            }
                        }
                    }
                }
                if !departure.needs_ack {
                    let replies = pending.reply.into_iter().collect();
                    self.begin_own_key_left_purge(
                        room,
                        continuation.instance,
                        LeftPurgePurpose::Leave {
                            replies,
                            lifetimes: vec![lifetime],
                            credit: continuation.credit,
                        },
                    )
                    .await;
                } else {
                    let committed = CommittedDeparture {
                        instance: Arc::clone(&continuation.instance),
                        attachment: continuation.attachment,
                        epoch: departure.epoch,
                    };
                    // Both native workers and their matching actor installs have completed:
                    // the signed Presence(false), then the durable PendingWithdrawal. The person
                    // has left (ADR-023 RL-8.1a): answered now, and the room is held hidden only
                    // to deliver the departure. Retire their physical admission before waiting
                    // for a peer. A later purge is a new local cleanup under then-current
                    // admission, never a replayed leave.
                    drop(continuation);
                    drop(lifetime);
                    drop(_lifetime);
                    drop(_secret);
                    // Hidden, reaching nobody and published before the answer: a `room list`
                    // right after cannot name the room.
                    let departure_ms = self.now_ms().get();
                    self.wait_for_leave(room, departure.generation, departure_ms, Some(committed))
                        .await;
                    if let Some(reply) = pending.reply {
                        let _ = reply.send(Outcome::Done);
                    }
                }
            }
            (After::Close, NativeSaved::Close(result)) => {
                let outcome = match result {
                    Ok(()) if current => self.finish_saved_close(&room).await,
                    Ok(()) => Outcome::Failed(Fault::ChannelNotOpen),
                    Err(error) => Outcome::Failed(fault_of(&error)),
                };
                if let Some(reply) = pending.reply {
                    let _ = reply.send(outcome);
                }
            }
            (
                After::Purge { purpose },
                NativeSaved::Purge {
                    retirement,
                    ended,
                    result,
                },
            ) => {
                if let Some(pending) = self.withdrawn.get_mut(&room) {
                    if result.is_ok() {
                        pending.awaiting_departure = false;
                    }
                }
                if let Some(ended) = ended {
                    self.ended_rooms = ended;
                }
                // Its receipt may already have been acknowledged before this install.
                let waiting = retirement.filter(|retirement| {
                    self.profile.as_ref().is_some_and(|profile| {
                        crate::node::session_ingress::retirements(profile)
                            .is_ok_and(|pending| pending.contains(retirement))
                    })
                });
                if let Some(retirement) = waiting {
                    self.session_rooms_retiring
                        .entry(retirement)
                        .or_insert(None);
                }
                let outcome = if current {
                    self.finish_saved_purge(&room, result).await
                } else {
                    result
                        .map(|_| Outcome::Done)
                        .unwrap_or_else(|error| Outcome::Failed(fault_of(&error)))
                };
                match purpose {
                    Some(LeftPurgePurpose::Join {
                        link,
                        passphrase,
                        reply,
                        deadline,
                    }) => {
                        if outcome.is_done() && current {
                            #[cfg(feature = "test-knobs")]
                            let waiting = if crate::node::computer::fx28_mutant(
                                "rejoin-before-session-retirement",
                            ) {
                                None
                            } else {
                                waiting
                            };
                            if let Some(retirement) = waiting {
                                self.session_rooms_retiring.insert(
                                    retirement,
                                    Some(super::RetiringJoin {
                                        link,
                                        passphrase,
                                        reply,
                                        deadline,
                                    }),
                                );
                            } else {
                                self.begin_join_channel(link, passphrase, reply).await;
                            }
                        } else {
                            let _ = reply.send(if outcome.is_done() {
                                Outcome::Failed(Fault::ChannelNotOpen)
                            } else {
                                outcome
                            });
                        }
                    }
                    Some(LeftPurgePurpose::Leave { replies, .. }) => {
                        for reply in replies {
                            let _ = reply.send(outcome);
                        }
                    }
                    None => {}
                }
            }
            (After::Undone { purpose }, NativeSaved::ForgottenWithdrawal(result)) => {
                let fault = match result {
                    Ok(()) => {
                        if current {
                            self.withdrawn.remove(&room);
                        }
                        Fault::LeaveUndone
                    }
                    Err(error) => fault_of(&error),
                };
                purpose.fail(fault);
            }
            (after, NativeSaved::Failed(error)) => {
                self.reject_leave_metadata(after, pending.reply, fault_of(&error))
            }
            (after, _) => self.reject_leave_metadata(after, pending.reply, Fault::Internal),
        }
    }

    async fn finish_saved_close(&mut self, room: &Digest32) -> Outcome {
        if let Some(net) = self.net.as_ref() {
            net.forget_board_exchange_room(room);
        }
        self.key_package_rooms.remove(room);
        self.key_package_governance_wait.remove(room);
        self.key_package_retry_at.remove(room);
        self.session_upgrade_retry_at.remove(room);
        self.session_control_check_at.remove(room);
        self.cancel_own_key_room(*room);
        self.own_recovery_rooms.remove(room);
        self.governance_work.set_deadline(*room, None);
        self.legacy_cleanup_rooms.remove(room);
        let preparing = self.cancel_room_preparation(room, Fault::ChannelNotOpen);
        let reopening = self.reopening.remove(room);
        self.reopen_failures.remove(room);
        self.retire_parked_private_drive(room, Fault::ChannelNotOpen);
        self.session_ingress_waits.retain(|(id, _), _| id != room);
        let removed = self.channels.remove(room);
        self.serving.withdraw(*room);
        let outcome = match removed {
            Some(shared) => {
                shared.lock().await.lock_now();
                if let Some(net) = self.net.as_ref() {
                    net.membership().clear_channel(room);
                }
                self.on_board.retain(|(r, _)| r != room);
                self.board_routes.retain(|(r, _), _| r != room);
                self.publish_trouble.retain(|(r, _), _| r != room);
                self.anchor_owed.retain(|(r, _), _| r != room);
                let (closed, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.address_waiters)
                    .into_iter()
                    .partition(|(r, _, _)| r == room);
                self.address_waiters = waiting;
                for (_, reply, _) in closed {
                    let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                }
                self.refresh_network_view().await;
                let _ = self
                    .event_tx
                    .send(NodeEvent::ChannelClosed { channel_id: *room });
                Outcome::Done
            }
            None if preparing || reopening => Outcome::Done,
            None => Outcome::Failed(Fault::ChannelNotOpen),
        };
        if outcome.is_done() {
            self.publish().await;
        }
        outcome
    }

    async fn finish_saved_purge(
        &mut self,
        room: &Digest32,
        result: crate::error::Result<()>,
    ) -> Outcome {
        if let Some(net) = self.net.as_ref() {
            net.forget_board_exchange_room(room);
        }
        self.cancel_room_preparation(room, Fault::UnknownChannel);
        self.reopen_failures.remove(room);
        // The room is gone: no departure of it is waited for any more. A join that was waiting
        // on that departure is answered below, not dropped: dropped, its client said the node
        // was shutting down.
        let rejoins: Vec<super::RetiringJoin> = self
            .leave_waiters
            .iter_mut()
            .filter(|waiter| waiter.room == *room)
            .filter_map(|waiter| waiter.rejoin.take())
            .collect();
        #[cfg(feature = "test-knobs")]
        let rejoins = if !rejoins.is_empty()
            && crate::node::computer::fx28_mutant("rejoin-waiter-dropped-on-purge")
        {
            Vec::new()
        } else {
            rejoins
        };
        self.leave_waiters.retain(|waiter| waiter.room != *room);
        self.key_package_rooms.remove(room);
        self.key_package_governance_wait.remove(room);
        self.key_package_retry_at.remove(room);
        self.session_upgrade_retry_at.remove(room);
        self.session_control_check_at.remove(room);
        // What the purged instance's own recovery deferred or waited for after the purge began
        // (its own-key policy wait, its room-release admission) goes with it: the room joined
        // again under this id starts its own.
        self.cancel_own_key_room(*room);
        self.own_recovery_rooms.remove(room);
        self.governance_work.set_deadline(*room, None);
        self.retire_parked_private_drive(room, Fault::ChannelNotOpen);
        self.session_ingress_waits.retain(|(id, _), _| id != room);
        self.channels.remove(room);
        self.serving.withdraw(*room);
        self.reopening.remove(room);
        if let Some(net) = self.net.as_ref() {
            net.membership().clear_channel(room);
        }
        let peers: Vec<Digest32> = self
            .ports
            .keys()
            .filter(|(r, _)| r == room)
            .map(|(_, peer)| *peer)
            .collect();
        for peer in peers {
            self.drop_port(room, &peer);
        }
        self.winding.remove(room);
        self.records_renew_at.remove(room);
        self.publish_failures.retain(|(r, _), _| r != room);
        self.fresh_details.remove(room);
        // Away anchors retain their exact durable withdrawal, including every assigned route.
        self.room_anchors.remove(room);
        if let Some(net) = self.net.as_ref() {
            self.sync_anchor_scopes(net);
        }
        if let Some(reachers) = self.reachers.remove(room) {
            crate::node::tunnel::publish_reachers(&reachers, BTreeSet::new());
        }
        self.app.set_reachers(&self.reachers);
        crate::node::status::SyncBook::forget_room(&self.sync_book, room);
        self.status.receipt_waits.retain(|(r, _), _| r != room);
        self.sched_rooms.remove(room);
        self.discover_rooms.remove(room);
        self.consent_keys.forget_room(room);
        if let Err(error) = result {
            self.refresh_network_view().await;
            self.publish().await;
            // The copy may still be in the store: an ordinary join now would reopen it. The
            // waiting join is told what failed instead.
            let fault = fault_of(&error);
            for join in rejoins {
                let _ = join.reply.send(Outcome::Failed(fault));
            }
            return Outcome::Failed(fault);
        }
        self.deliveries.retain(|(r, _, _), _| r != room);
        self.delivery_reserved.retain(|(r, _, _), _| r != room);
        self.key_waiting.retain(|(r, _), _| r != room);
        self.key_delivery_settling.retain(|(r, _)| r != room);
        // The copy that took them is gone: no taken delivery of it is answered again.
        self.taken_deliveries.retain(|(r, _), _| r != room);
        self.refresh_network_view().await;
        self.publish().await;
        let _ = self
            .event_tx
            .send(NodeEvent::RoomRemoved { channel_id: *room });
        // The left copy is gone, so a join that waited on its departure is an ordinary join now.
        for join in rejoins {
            self.begin_join_channel(join.link, join.passphrase, join.reply)
                .await;
        }
        Outcome::Done
    }
}

/// Original lifecycle results, retained independently of bounded network ingress.
/// Results retain original ownership; recovery's caller and reader stay in preparing_rooms.
/// A lifecycle worker always returns its original owner, including during unwinding.
pub(super) struct LifecycleCompletion {
    completions: Arc<own_attempts::Completions>,
    epoch: u64,
    ready: Option<Ready>,
}

impl LifecycleCompletion {
    pub(super) fn new(
        completions: Arc<own_attempts::Completions>,
        epoch: u64,
        ready: Ready,
    ) -> Self {
        Self {
            completions,
            epoch,
            ready: Some(ready),
        }
    }

    pub(super) fn ready(&mut self) -> Option<&mut Ready> {
        self.ready.as_mut()
    }
}

impl Drop for LifecycleCompletion {
    fn drop(&mut self) {
        if let Some(ready) = self.ready.take() {
            self.completions.complete_lifecycle(self.epoch, ready);
        }
    }
}

pub(super) enum Ready {
    LeaveMetadata(Box<Pending>),
    Untrust {
        _secret: SecretLease,
        owner: Arc<()>,
        admitted: bool,
        journal: Option<crate::node::computer::ComputerJournalWriter>,
        command: NodeCommand,
        reply: oneshot::Sender<Outcome>,
    },
    Leave {
        _secret: SecretLease,
        room: Digest32,
        instance: SharedChannel,
        owner: Arc<()>,
        /// The room was taken after its bounded work retired; `false` when the caller, the
        /// room or the attachment went away first.
        admitted: bool,
        lifetime: std::result::Result<Arc<maintenance_save::Lifetime>, Fault>,
        retired: Option<admission::RetiredRoom>,
        reply: oneshot::Sender<Outcome>,
        credit: CommandCredit,
        deferred: Option<Deferred>,
    },
    Close {
        _secret: SecretLease,
        room: Digest32,
        instance: Option<SharedChannel>,
        owner: Arc<()>,
        admitted: bool,
        retired: Option<admission::RetiredRoom>,
        reply: oneshot::Sender<Outcome>,
    },
    LeftPurge {
        _secret: SecretLease,
        room: Digest32,
        instance: SharedChannel,
        owner: Arc<()>,
        admitted: bool,
        retired: Option<admission::RetiredRoom>,
        admission_fault: Option<Fault>,
        purpose: LeftPurgePurpose,
        retirement: Option<RetirementPermit>,
    },
    EndedPurge {
        _secret: SecretLease,
        room: Digest32,
        instance: SharedChannel,
        owner: Arc<()>,
        admitted: bool,
        retired: Option<admission::RetiredRoom>,
    },
}

impl Ready {
    /// Lock retires the original command, not its already-completed physical work. A late
    /// producer uses the same path after its completion generation has been retired.
    pub(super) fn retire(self) {
        match self {
            Self::LeaveMetadata(pending) => {
                tokio::spawn(pending.retire());
            }
            Self::Untrust { reply, .. } => {
                let _ = reply.send(Outcome::Failed(Fault::Locked));
            }
            Self::Leave {
                lifetime,
                retired,
                reply,
                ..
            } => {
                let fault = retired
                    .as_ref()
                    .and_then(|retired| retired.failure())
                    .map(fault_of)
                    .or_else(|| lifetime.err())
                    .unwrap_or(Fault::Locked);
                let _ = reply.send(Outcome::Failed(fault));
            }
            Self::Close { retired, reply, .. } => {
                let fault = retired
                    .as_ref()
                    .and_then(|retired| retired.failure())
                    .map(fault_of)
                    .unwrap_or(Fault::Locked);
                let _ = reply.send(Outcome::Failed(fault));
            }
            Self::LeftPurge {
                retired,
                admission_fault,
                purpose,
                ..
            } => {
                let fault = retired
                    .as_ref()
                    .and_then(|retired| retired.failure())
                    .map(fault_of)
                    .or(admission_fault)
                    .unwrap_or(Fault::Locked);
                purpose.fail(fault);
            }
            Self::EndedPurge { .. } => {}
        }
    }
}

impl Node {
    pub(super) fn complete_lifecycle(&mut self, ready: Ready) -> Boxed<'_, ()> {
        Box::pin(self.complete_lifecycle_unboxed(ready))
    }

    /// [`Self::complete_lifecycle`], unboxed: see [`Boxed`].
    async fn complete_lifecycle_unboxed(&mut self, ready: Ready) {
        match ready {
            Ready::LeaveMetadata(pending) => self.complete_leave_save(*pending).await,
            Ready::Untrust {
                _secret,
                owner,
                admitted,
                journal,
                command,
                reply,
            } => {
                if !self
                    .own_key_untrust_pending
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &owner))
                {
                    let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                } else {
                    self.own_key_untrust_pending = None;
                    if !reply.is_closed() {
                        if admitted {
                            self.begin_owned_untrust(command, reply, _secret, journal)
                                .await;
                        } else {
                            let _ = reply.send(Outcome::Failed(Fault::RoomChangePending));
                        }
                    }
                }
            }
            Ready::Leave {
                _secret,
                room,
                instance,
                owner,
                admitted,
                lifetime,
                retired,
                reply,
                credit,
                deferred,
            } => {
                if let Some(retired) = retired {
                    if let Err(error) = self.finish_bounded_room_retirement(retired, admitted) {
                        if self
                            .own_key_leave_pending
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &owner))
                        {
                            self.own_key_leave_pending.remove(&room);
                        }
                        if self.publish_waiters.contains_key(&room) {
                            self.publication_pending = true;
                            self.publication_again = true;
                        }
                        let _ = reply.send(Outcome::Failed(fault_of(&error)));
                        return;
                    }
                }
                if !self
                    .own_key_leave_pending
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &owner))
                {
                    let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                } else {
                    self.own_key_leave_pending.remove(&room);
                    if self.publish_waiters.contains_key(&room) {
                        self.publication_pending = true;
                        self.publication_again = true;
                    }
                    if !reply.is_closed() {
                        match lifetime {
                            Err(fault) => {
                                let _ = reply.send(Outcome::Failed(fault));
                            }
                            Ok(lifetime) => {
                                if self
                                    .channels
                                    .get(&room)
                                    .is_some_and(|current| Arc::ptr_eq(current, &instance))
                                {
                                    if admitted {
                                        self.begin_leave(
                                            room,
                                            reply,
                                            Some(_secret),
                                            Some(lifetime),
                                            credit,
                                            deferred,
                                        )
                                        .await;
                                    } else {
                                        let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                                    }
                                } else {
                                    let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                                }
                            }
                        }
                    }
                }
            }
            Ready::Close {
                _secret,
                room,
                instance,
                owner,
                admitted,
                retired,
                reply,
            } => {
                if let Some(retired) = retired {
                    if let Err(error) = self.finish_bounded_room_retirement(retired, admitted) {
                        if self
                            .own_key_leave_pending
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &owner))
                        {
                            self.own_key_leave_pending.remove(&room);
                        }
                        if self.publish_waiters.contains_key(&room) {
                            self.publication_pending = true;
                            self.publication_again = true;
                        }
                        let _ = reply.send(Outcome::Failed(fault_of(&error)));
                        return;
                    }
                }
                if !self
                    .own_key_leave_pending
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &owner))
                {
                    let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                } else {
                    self.own_key_leave_pending.remove(&room);
                    if self.publish_waiters.contains_key(&room) {
                        self.publication_pending = true;
                        self.publication_again = true;
                    }
                    if !reply.is_closed()
                        && instance.as_ref().is_none_or(|instance| {
                            self.channels
                                .get(&room)
                                .is_some_and(|current| Arc::ptr_eq(current, instance))
                                && admitted
                        })
                    {
                        self.begin_owned_close(room, reply, Some(_secret)).await;
                    } else {
                        let _ = reply.send(Outcome::Failed(Fault::ChannelNotOpen));
                    }
                }
            }
            Ready::LeftPurge {
                _secret,
                room,
                instance,
                owner,
                admitted,
                retired,
                admission_fault,
                purpose,
                retirement,
            } => {
                if let Some(retired) = retired {
                    if let Err(error) = self.finish_bounded_room_retirement(retired, admitted) {
                        if self
                            .own_key_ended_pending
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &owner))
                        {
                            self.own_key_ended_pending.remove(&room);
                        }
                        if self
                            .channels
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &instance))
                        {
                            self.sched_rooms.insert(room);
                            self.discover_rooms.insert(room);
                        }
                        purpose.fail(fault_of(&error));
                        return;
                    }
                }
                if let Some(fault) = admission_fault {
                    if self
                        .own_key_ended_pending
                        .get(&room)
                        .is_some_and(|current| Arc::ptr_eq(current, &owner))
                    {
                        self.own_key_ended_pending.remove(&room);
                    }
                    purpose.fail(fault);
                    return;
                }
                if !self
                    .own_key_ended_pending
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &owner))
                {
                    purpose.fail(Fault::ChannelNotOpen);
                } else if admitted {
                    if !self
                        .channels
                        .get(&room)
                        .is_some_and(|current| Arc::ptr_eq(current, &instance))
                    {
                        self.own_key_ended_pending.remove(&room);
                        purpose.fail(Fault::ChannelNotOpen);
                    } else {
                        match Arc::clone(&instance).try_lock_owned() {
                            Err(_) => self.wait_own_key_left_room(
                                room, instance, owner, purpose, _secret, retirement,
                            ),
                            Ok(channel)
                                if !channel.has_left(&channel.me())
                                    && channel.ended(self.now_ms().get()).is_none() =>
                            {
                                drop(channel);
                                self.own_key_ended_pending.remove(&room);
                                self.sched_rooms.insert(room);
                                self.discover_rooms.insert(room);
                                self.begin_owned_leave_undone(room, instance, purpose, _secret);
                            }
                            Ok(channel) => {
                                self.own_key_ended_pending.remove(&room);
                                self.begin_owned_purge(
                                    room,
                                    instance,
                                    channel,
                                    Some(purpose),
                                    _secret,
                                    retirement,
                                )
                                .await;
                            }
                        }
                    }
                } else {
                    self.own_key_ended_pending.remove(&room);
                    if self
                        .channels
                        .get(&room)
                        .is_some_and(|current| Arc::ptr_eq(current, &instance))
                    {
                        self.sched_rooms.insert(room);
                        self.discover_rooms.insert(room);
                    }
                    purpose.fail(Fault::ChannelNotOpen);
                }
            }
            Ready::EndedPurge {
                _secret,
                room,
                instance,
                owner,
                admitted,
                retired,
            } => {
                if let Some(retired) = retired {
                    if let Err(error) = self.finish_bounded_room_retirement(retired, admitted) {
                        if self
                            .own_key_ended_pending
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &owner))
                        {
                            self.own_key_ended_pending.remove(&room);
                        }
                        let _ = self.event_tx.send(NodeEvent::NodeNote {
                            note: format!("ended room cleanup stopped: {error}"),
                        });
                        return;
                    }
                }
                if self
                    .own_key_ended_pending
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &owner))
                {
                    if admitted {
                        if self
                            .channels
                            .get(&room)
                            .is_some_and(|current| Arc::ptr_eq(current, &instance))
                        {
                            match Arc::clone(&instance).try_lock_owned() {
                                Ok(channel) => {
                                    let ended = channel.ended(self.now_ms().get()).is_some();
                                    let pending =
                                        self.publish_waiters.get(&room).is_some_and(|waiting| {
                                            waiting.kind != RoomPublicationKind::Open
                                        });
                                    if ended && !pending && self.winding.contains_key(&room) {
                                        let members: Vec<_> = channel
                                            .members()
                                            .into_iter()
                                            .filter(|peer| *peer != channel.me())
                                            .collect();
                                        let winding = &self.winding[&room];
                                        let handed = members
                                            .iter()
                                            .filter(|peer| {
                                                self.ports.get(&(room, **peer)).is_some_and(
                                                    |port| port.done_gen >= winding.gen,
                                                )
                                            })
                                            .count();
                                        // An end taken from a board has no End entry to
                                        // hand on: nothing to wait for (`tend_lifecycle`).
                                        if handed >= members.len()
                                            || channel.ended_by_board()
                                            || winding.since.elapsed() >= WIND_DOWN
                                        {
                                            self.own_key_ended_pending.remove(&room);
                                            self.winding.remove(&room);
                                            let _ = self.event_tx.send(NodeEvent::RoomEnded {
                                                channel_id: room,
                                                handed,
                                                members: members.len(),
                                            });
                                            self.begin_owned_purge(
                                                room, instance, channel, None, _secret, None,
                                            )
                                            .await;
                                            return;
                                        }
                                    }
                                    drop(channel);
                                    self.own_key_ended_pending.remove(&room);
                                    self.sched_rooms.insert(room);
                                    self.discover_rooms.insert(room);
                                }
                                Err(_) => {
                                    self.wait_own_key_ended_room(room, instance, owner, _secret);
                                }
                            }
                        } else {
                            self.own_key_ended_pending.remove(&room);
                        }
                    } else {
                        self.own_key_ended_pending.remove(&room);
                        self.sched_rooms.insert(room);
                    }
                }
            }
        }
    }
}
