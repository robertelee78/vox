//! Native component saves share the authored-post reservation, result cell and actor wake.
use super::*;
use crate::atrest::vault::VaultRootSigner;
use crate::node::channel::pending_text::{CompletedText, Saved as AppendSaved};
use crate::node::channel::{pending_retention, pending_session, session_projection};
use crate::node::store::Store;

/// Park the deadline-selected ordinary governance turn before publication admission.
#[cfg(feature = "test-knobs")]
fn fx61_governance_hold(node: &Node) -> Option<(String, String, String)> {
    let spec = std::env::var("VOX_TEST_HOLD_FX61_GOVERNANCE").ok()?;
    let fields: Vec<_> = spec.split('\t').collect();
    let [name, arm, engaged, release] = fields.as_slice() else {
        return None;
    };
    if node.paths.profile_dir.file_name()?.to_str()? != *name
        || !std::path::Path::new(arm).exists()
        || !node.pending_posts.is_empty()
        || !node.key_package_rooms.is_empty()
        || node.governance_work.again
        || !node.governance_work.admin_rosters.is_empty()
        || !node.governance_work.removals.is_empty()
        || node.pending_policy.is_some()
        || !node.preparing_rooms.is_empty()
        || node.metadata_save_pending()
        || !node.key_delivery_settling.is_empty()
        || !node.keys_in_flight.is_empty()
        || !node.history_in_flight.is_empty()
    {
        return None;
    }
    Some((arm.to_string(), engaged.to_string(), release.to_string()))
}

/// The original physical publication boundary follows every native child and continuation.
/// Managed policy children retain the same exclusive transition rather than acquiring a reader.
pub(super) struct Lifetime {
    pub(super) authority: computer::ComputerAuthority,
    pub(super) publication: Option<computer::ComputerPublication>,
    pub(super) exclusive: Option<Arc<crate::node::computer::ComputerPublicationTransition>>,
    pub(super) secret: Arc<tokio::sync::OwnedRwLockReadGuard<()>>,
    pub(super) store: Arc<Store>,
    pub(super) signer: Arc<VaultRootSigner>,
}

impl Lifetime {
    /// Revalidate under the boundary already retained by this exact decision.
    pub(super) fn publish<T>(&self, publish: impl FnOnce() -> T) -> Option<T> {
        #[cfg(feature = "test-knobs")]
        if self.publication.is_none()
            && self.exclusive.is_none()
            && (crate::node::computer::fx28_mutant("constructor-stale-commit")
                || crate::node::computer::fx28_mutant("stale-join-authority"))
        {
            return Some(publish());
        }
        #[cfg(feature = "test-knobs")]
        if self.stale_proof() {
            return Some(publish());
        }
        ((self.publication.is_some() || self.exclusive.is_some()) && self.authority.current())
            .then(publish)
    }

    /// Test apparatus: a governance turn's publication taken by a `stale-removal-window`
    /// mutant, which every currency check of this lifetime lets through.
    #[cfg(feature = "test-knobs")]
    fn stale_proof(&self) -> bool {
        self.publication
            .as_ref()
            .is_some_and(|publication| publication.stale_proof)
    }
    #[cfg(not(feature = "test-knobs"))]
    fn stale_proof(&self) -> bool {
        false
    }
}

pub(super) enum Work {
    Projection(session_projection::ProjectionWork),
    Retention(pending_retention::Step),
    RetentionAt {
        step: pending_retention::Step,
        now: crate::time::Ms,
    },
    Checkpoint,
    Session(pending_session::SessionWrite),
    DirectSession(pending_session::SessionWrite),
    Consent(consent_save::Work),
    Trust(trust_save::Work),
    Private(private_save::Work),
    Governance(governance_save::Work),
    Packages(package_save::Work),
    Recovery(recovery_save::Work),
    Leave(leave_save::Work),
    Read(read_save::Work),
    Roster(roster_save::Work),
    KeyPrune(key_prune_save::Work),
    Metadata(metadata_save::Work),
}

pub(super) enum Saved {
    Projection(session_projection::ProjectionProgress),
    Retention(pending_retention::Installed),
    Checkpoint(AppendSaved),
    Session(pending_session::SessionSaved),
    SessionPrelude(pending_session::SessionWrite),
    SessionOutbound {
        package: Option<crate::node::keypackage::KeyPackage>,
        removal_generation: u64,
        reservation: Option<crate::node::prekeys::OneTimeReservation>,
    },
    Consent(consent_save::Effect),
    Trust(crate::node::channel::pending_trust::TrustSaved),
    Private(private_save::Saved),
    Governance(governance_save::Saved),
    Packages(package_save::Saved),
    Recovery(recovery_save::Saved),
    Leave(leave_save::Saved),
    Read(read_save::Saved),
    Roster(roster_save::Saved),
    KeyPrune(key_prune_save::Saved),
    Metadata(metadata_save::Saved),
    /// The selected capsule could not proceed. This is never permission to advance readiness.
    Unavailable,
}

pub(super) enum Continuation {
    Session(session_save::SessionContinuation),
    Private(private_save::Continuation),
    Governance(governance_save::Continuation),
    Preparation(preparation_save::Continuation),
    Packages(package_save::Continuation),
    Recovery(recovery_save::Continuation),
    Consent(consent_release::Continuation),
    Leave(leave_save::Continuation),
    Read(read_save::Continuation),
    Roster(roster_save::Continuation),
    KeyPrune(key_prune_save::Continuation),
    Metadata(metadata_save::Continuation),
    AfterMigration(Box<Migration>),
}

pub(super) struct Migration {
    next: Continuation,
    saved: Saved,
    lifetime: Arc<Lifetime>,
}

impl Continuation {
    fn instance(&self) -> &SharedChannel {
        match self {
            Self::Session(next) => next.instance(),
            Self::Private(next) => next.instance(),
            Self::Governance(next) => next.instance(),
            Self::Preparation(next) => next.instance(),
            Self::Packages(next) => next.instance(),
            Self::Recovery(next) => next.instance(),
            Self::Consent(next) => next.instance(),
            Self::Leave(next) => next.instance(),
            Self::Read(next) => next.instance(),
            Self::Roster(next) => next.instance(),
            Self::KeyPrune(next) => next.instance(),
            Self::Metadata(next) => next.instance(),
            Self::AfterMigration(next) => next.next.instance(),
        }
    }
    fn lifetime(&self) -> Option<Arc<Lifetime>> {
        match self {
            Self::Session(next) => next.lifetime(),
            Self::Private(next) => next.lifetime(),
            Self::Governance(next) => next.lifetime(),
            Self::Preparation(next) => next.lifetime(),
            Self::Packages(next) => next.lifetime(),
            Self::Recovery(next) => next.lifetime(),
            Self::Consent(next) => next.lifetime(),
            Self::Leave(next) => next.lifetime(),
            Self::Read(next) => next.lifetime(),
            Self::Roster(next) => next.lifetime(),
            Self::KeyPrune(next) => next.lifetime(),
            Self::Metadata(next) => next.lifetime(),
            Self::AfterMigration(next) => Some(Arc::clone(&next.lifetime)),
        }
    }
    fn is_preparation(&self) -> bool {
        match self {
            Self::Session(_) => false,
            Self::Private(next) => next.is_preparation(),
            Self::Governance(next) => next.is_preparation(),
            Self::Preparation(next) => next.is_preparation(),
            Self::Packages(next) => next.is_preparation(),
            Self::Recovery(next) => next.is_preparation(),
            Self::Consent(next) => next.is_preparation(),
            Self::Leave(next) => next.is_preparation(),
            Self::Read(next) => next.is_preparation(),
            Self::Roster(next) => next.is_preparation(),
            Self::KeyPrune(next) => next.is_preparation(),
            Self::Metadata(next) => next.is_preparation(),
            Self::AfterMigration(next) => next.next.is_preparation(),
        }
    }

    fn completed(
        self,
        result: crate::error::Result<Saved>,
    ) -> (Self, crate::error::Result<Saved>, bool) {
        match self {
            Self::AfterMigration(next) => {
                let Migration {
                    next,
                    saved: original,
                    ..
                } = *next;
                let result = result.and_then(|saved| match saved {
                    Saved::Private(
                        private_save::Saved::Migration | private_save::Saved::MigrationSkipped,
                    ) => Ok(original),
                    _ => Err(Error::Profile("unexpected legacy migration completion")),
                });
                (next, result, true)
            }
            other => (other, result, false),
        }
    }
}

enum Prepared {
    Projection(Box<session_projection::PendingProjection>),
    Retention(Box<pending_retention::PendingRetention>),
    Checkpoint(Box<pending_retention::PendingCheckpoint>),
    Session(session_save::Prepared),
    Consent(Box<consent_save::Prepared>),
    Trust(trust_save::Prepared),
    Private(private_save::Prepared),
    Governance(governance_save::Prepared),
    Packages(package_save::Prepared),
    Recovery(recovery_save::Prepared),
    Leave(leave_save::Prepared),
    Read(read_save::Prepared),
    Roster(roster_save::Prepared),
    KeyPrune(key_prune_save::Prepared),
    Metadata(metadata_save::Prepared),
    Unavailable,
}

enum Completed {
    Projection(Box<session_projection::CompletedProjection>),
    Retention(Box<pending_retention::CompletedRetention>),
    Checkpoint(Box<CompletedText>),
    Session(session_save::Completed),
    Consent(Box<consent_save::Completed>),
    Trust(trust_save::Completed),
    Private(private_save::Completed),
    Governance(governance_save::Completed),
    Packages(package_save::Completed),
    Recovery(recovery_save::Completed),
    Leave(leave_save::Completed),
    Read(read_save::Completed),
    Roster(roster_save::Completed),
    KeyPrune(key_prune_save::Completed),
    Metadata(metadata_save::Completed),
    Unavailable,
}

impl Work {
    /// `now` is the turn's instant (a governance sweep keeps its own); `fresh` is this node's
    /// clock as the room's lock is taken.
    fn prepare(
        self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
        holders: &BTreeSet<Digest32>,
        now: crate::time::Ms,
        fresh: crate::time::Ms,
    ) -> crate::error::Result<Prepared> {
        if matches!(
            &self,
            Self::Session(_) | Self::DirectSession(_) | Self::Private(_) | Self::Read(_)
        ) && !channel.history_publication_busy(store)?
        {
            channel.observe_retention_now(store, fresh.get())?;
        }
        Ok(match self {
            Self::Projection(work) => Prepared::Projection(Box::new(
                channel.prepare_pending_projection(store, owner, work, now)?,
            )),
            Self::Retention(step) => channel
                .prepare_pending_retention(store, owner, step, now, fresh)?
                .map_or(Prepared::Unavailable, |work| {
                    Prepared::Retention(Box::new(work))
                }),
            Self::RetentionAt { step, now } => channel
                .prepare_pending_retention(store, owner, step, now, fresh)?
                .map_or(Prepared::Unavailable, |work| {
                    Prepared::Retention(Box::new(work))
                }),
            Self::Checkpoint => channel
                .prepare_pending_checkpoint(store, owner, channel.me(), now)?
                .map_or(Prepared::Unavailable, |work| {
                    Prepared::Checkpoint(Box::new(work))
                }),
            Self::Session(work) => Prepared::Session(
                session_save::Work::new(work).prepare(channel, store, owner, holders, now)?,
            ),
            Self::DirectSession(work) => Prepared::Session(
                session_save::Work::direct_append(work)
                    .prepare(channel, store, owner, holders, now)?,
            ),
            Self::Consent(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, |work| {
                    Prepared::Consent(Box::new(work))
                }),
            Self::Trust(work) => Prepared::Trust(work.prepare(channel, store, owner)?),
            Self::Private(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Private),
            Self::Governance(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Governance),
            Self::Packages(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Packages),
            Self::Recovery(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Recovery),
            Self::Leave(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Leave),
            Self::Read(work) => Prepared::Read(work.prepare(channel, store, owner, now)?),
            Self::Roster(work) => Prepared::Roster(work.prepare(channel, store, owner, now)?),
            Self::KeyPrune(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::KeyPrune),
            Self::Metadata(work) => work
                .prepare(channel, store, owner, now)?
                .map_or(Prepared::Unavailable, Prepared::Metadata),
        })
    }
}

impl Prepared {
    fn run(self, store: &Store, signer: &VaultRootSigner) -> Completed {
        match self {
            Self::Projection(work) => Completed::Projection(Box::new(work.run(store))),
            Self::Retention(work) => Completed::Retention(Box::new(work.save(store))),
            Self::Checkpoint(work) => Completed::Checkpoint(Box::new(work.save(store, signer))),
            Self::Session(work) => Completed::Session(work.run(store, signer)),
            Self::Consent(work) => Completed::Consent(Box::new(work.run(store, signer))),
            Self::Trust(work) => Completed::Trust(work.run(store, signer)),
            Self::Private(work) => Completed::Private(work.run(store)),
            Self::Governance(work) => Completed::Governance(work.run(store, signer)),
            Self::Packages(work) => Completed::Packages(work.run(store, signer)),
            Self::Recovery(work) => Completed::Recovery(work.run(store, signer)),
            Self::Leave(work) => Completed::Leave(work.run(store, signer)),
            Self::Read(work) => Completed::Read(work.run(store, signer)),
            Self::Roster(work) => Completed::Roster(work.run(store, signer)),
            Self::KeyPrune(work) => Completed::KeyPrune(work.run(store, signer)),
            Self::Metadata(work) => Completed::Metadata(work.run(store, signer)),
            Self::Unavailable => Completed::Unavailable,
        }
    }
}

struct Receipt {
    result: crate::error::Result<Saved>,
    held: Option<(Digest32, Digest32)>,
}

impl Completed {
    fn mark_package_receipts(&self, continuation: &mut Continuation) {
        match (self, continuation) {
            (Self::Session(done), Continuation::Session(next)) => {
                if done.package_confirmed() {
                    next.mark_confirmed_package();
                } else if done.package_unconfirmed() {
                    next.mark_unconfirmed_package();
                }
            }
            (Self::Session(done), Continuation::Consent(next)) => {
                if done.package_confirmed() {
                    next.mark_confirmed_package();
                } else if done.package_unconfirmed() {
                    next.mark_unconfirmed_package();
                }
            }
            (Self::Consent(done), Continuation::Consent(next)) => {
                if done.package_confirmed() {
                    next.mark_confirmed_package();
                } else if done.package_unconfirmed() {
                    next.mark_unconfirmed_package();
                }
            }
            _ => {}
        }
    }

    fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        match self {
            Self::Projection(done) => done.can_install(channel, owner),
            Self::Retention(done) => done.can_install(channel, owner),
            Self::Checkpoint(done) => done.can_install(channel, owner),
            Self::Session(done) => done.can_install(channel, owner),
            Self::Consent(done) => done.can_install(channel, owner),
            Self::Trust(done) => done.can_install(channel, owner),
            Self::Private(done) => done.can_install(channel, owner),
            Self::Governance(done) => done.can_install(channel, owner),
            Self::Packages(done) => done.can_install(channel, owner),
            Self::Recovery(done) => done.can_install(channel, owner),
            Self::Leave(done) => done.can_install(channel, owner),
            Self::Read(done) => done.can_install(channel, owner),
            Self::Roster(done) => done.can_install(channel, owner),
            Self::KeyPrune(done) => done.can_install(channel, owner),
            Self::Metadata(done) => done.can_install(channel, owner),
            Self::Unavailable => true,
        }
    }
    fn take_history_pin(&mut self) -> Option<crate::node::channel::history::PendingHistoryRead> {
        match self {
            Self::Projection(done) => done.take_history_pin(),
            Self::Retention(done) => done.take_history_pin(),
            Self::Checkpoint(done) => done.take_history_pin(),
            Self::Session(done) => done.take_history_pin(),
            Self::Consent(done) => done.take_history_pin(),
            Self::Trust(done) => done.take_history_pin(),
            Self::Private(done) => done.take_history_pin(),
            Self::Governance(done) => done.take_history_pin(),
            Self::Packages(done) => done.take_history_pin(),
            Self::Recovery(done) => done.take_history_pin(),
            Self::Leave(done) => done.take_history_pin(),
            Self::Read(done) => done.take_history_pin(),
            Self::Roster(done) => done.take_history_pin(),
            Self::KeyPrune(done) => done.take_history_pin(),
            Self::Metadata(done) => done.take_history_pin(),
            Self::Unavailable => None,
        }
    }
    fn finish(self, channel: &mut ChannelState, store: &Store) -> Receipt {
        let mut held = None;
        let result = match self {
            Self::Projection(done) => channel
                .finish_pending_projection(store, *done)
                .map(Saved::Projection),
            Self::Retention(done) => channel
                .finish_pending_retention(store, *done)
                .map(Saved::Retention),
            Self::Checkpoint(done) => channel
                .finish_pending_text(store, *done)
                .map(Saved::Checkpoint),
            Self::Session(done) => done.finish(channel, store).map(Saved::from_session),
            Self::Consent(done) => {
                let receipt = done.finish(channel, store);
                held = receipt.held;
                receipt.result.map(Saved::Consent)
            }
            Self::Trust(done) => done.finish(channel).map(Saved::Trust),
            Self::Private(done) => done.finish(channel, store).map(Saved::Private),
            Self::Governance(done) => done.finish(channel, store).map(Saved::Governance),
            Self::Packages(done) => done.finish(channel, store).map(Saved::Packages),
            Self::Recovery(done) => done.finish(channel, store).map(Saved::Recovery),
            Self::Leave(done) => done.finish(channel, store).map(Saved::Leave),
            Self::Read(done) => Ok(Saved::Read(done.finish(channel, store))),
            Self::Roster(done) => Ok(Saved::Roster(done.finish(channel, store))),
            Self::KeyPrune(done) => done.finish(channel, store).map(Saved::KeyPrune),
            Self::Metadata(done) => done.finish(channel, store).map(Saved::Metadata),
            Self::Unavailable => Ok(Saved::Unavailable),
        };
        Receipt { result, held }
    }
    fn into_result(self) -> crate::error::Result<Saved> {
        match self {
            Self::Projection(done) => done.result.map(Saved::Projection),
            Self::Retention(done) => done.result.map(Saved::Retention),
            Self::Checkpoint(done) => done.result.map(Saved::Checkpoint),
            Self::Session(done) => done.into_result().map(Saved::from_session),
            Self::Consent(done) => done.into_result().map(Saved::Consent),
            Self::Trust(done) => done.into_result().map(Saved::Trust),
            Self::Private(done) => done.into_result().map(Saved::Private),
            Self::Governance(done) => done.into_result().map(Saved::Governance),
            Self::Packages(done) => done.into_result().map(Saved::Packages),
            Self::Recovery(done) => done.into_result().map(Saved::Recovery),
            Self::Leave(done) => done.into_result().map(Saved::Leave),
            Self::Read(done) => Ok(Saved::Read(done.into_result())),
            Self::Roster(done) => Ok(Saved::Roster(done.into_result())),
            Self::KeyPrune(done) => done.into_result().map(Saved::KeyPrune),
            Self::Metadata(done) => done.into_result().map(Saved::Metadata),
            Self::Unavailable => Ok(Saved::Unavailable),
        }
    }
}

impl Saved {
    fn from_session(saved: session_save::Saved) -> Self {
        match saved {
            session_save::Saved::Session(saved) => Self::Session(saved),
            session_save::Saved::Prelude(write) => Self::SessionPrelude(write),
            session_save::Saved::OutboundPackage {
                package,
                removal_generation,
                reservation,
            } => Self::SessionOutbound {
                package,
                removal_generation,
                reservation,
            },
        }
    }
}

type Returned = (Option<Arc<Lifetime>>, crate::error::Result<Completed>);
pub(super) struct Pending {
    instance: SharedChannel,
    pub(super) owner: Arc<()>,
    store: Arc<Store>,
    epoch: u64,
    preparing: bool,
    retention_owed: bool,
    governance_owed: bool,
    result: Arc<std::sync::Mutex<post_save::Completion<Returned>>>,
    task: tokio::task::JoinHandle<()>,
    room_lock_wake: Option<post_save::PendingRoomLockWake>,
    continuation: Continuation,
    reply: Option<oneshot::Sender<Outcome>>,
    leave_reply: Option<Arc<std::sync::Mutex<Option<oneshot::Sender<Outcome>>>>>,
}

impl Pending {
    fn restore_leave_reply(&mut self) {
        if let Some(reply) = &self.leave_reply {
            self.reply = reply
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        }
    }

    fn changes_roster(&self) -> bool {
        let mut next = &self.continuation;
        while let Continuation::AfterMigration(migration) = next {
            next = &migration.next;
        }
        matches!(next, Continuation::Roster(_))
    }

    /// The consent or key delivery this save carries, if it carries one.
    pub(super) fn consent(&self) -> Option<&consent_release::Continuation> {
        let mut next = &self.continuation;
        while let Continuation::AfterMigration(migration) = next {
            next = &migration.next;
        }
        match next {
            Continuation::Consent(next) => Some(next),
            _ => None,
        }
    }

    pub(super) fn owe_governance(&mut self, instance: &SharedChannel, attachment: u64) {
        if attachment == self.epoch && Arc::ptr_eq(instance, &self.instance) {
            self.governance_owed = true;
        }
    }

    pub(super) fn owe_retention(&mut self, instance: &SharedChannel, attachment: u64) {
        if attachment == self.epoch && Arc::ptr_eq(instance, &self.instance) {
            self.retention_owed = true;
        }
    }

    pub(super) fn retention_request(&self) -> Option<(SharedChannel, u64)> {
        self.retention_owed
            .then(|| (Arc::clone(&self.instance), self.epoch))
    }

    /// Retirement cannot abort a native commit or turn its real result into an unsent claim.
    pub(super) async fn retire(mut self) {
        self.room_lock_wake = None;
        let _ = (&mut self.task).await;
        self.restore_leave_reply();
        let returned = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .value
            .take();
        let (_lifetime, result) = match returned {
            Some((lifetime, Ok(done))) => {
                done.mark_package_receipts(&mut self.continuation);
                (lifetime, done.into_result())
            }
            Some((lifetime, Err(error))) => (lifetime, Err(error)),
            None => (None, Err(Error::Profile("native save worker stopped"))),
        };
        let room = {
            let mut channel = self.instance.lock().await;
            channel.release_pending_text(&self.owner, result.is_err());
            channel.note_publication_complete();
            channel.channel_id()
        };
        let (continuation, result, _) = self.continuation.completed(result);
        match continuation {
            Continuation::Governance(next) => {
                governance_save::retire_detached(result, next, self.reply)
            }
            Continuation::Consent(next) => {
                consent_release::retire_detached(result, next, self.reply)
            }
            Continuation::Leave(next) => leave_save::retire_detached(result, next, self.reply),
            Continuation::Read(next) => read_save::retire_detached(result, next, self.reply),
            Continuation::Roster(next) => roster_save::retire_detached(result, next, self.reply),
            Continuation::Metadata(next) => {
                metadata_save::retire_detached(room, result, next, self.reply).await
            }
            _ => {
                if let Some(reply) = self.reply {
                    let _ = reply.send(outcome(&result));
                }
            }
        }
    }
}

fn outcome(result: &crate::error::Result<Saved>) -> Outcome {
    match result {
        Ok(Saved::Session(pending_session::SessionSaved::Appended(hash))) => {
            Outcome::Appended(*hash)
        }
        Ok(Saved::SessionPrelude(_)) => Outcome::Failed(Fault::ChannelNotOpen),
        Ok(Saved::SessionOutbound { .. }) => Outcome::Failed(Fault::ChannelNotOpen),
        Ok(Saved::Consent(consent_save::Effect::Publication {
            result: Err(error), ..
        })) => Outcome::Failed(fault_of(error)),
        Ok(Saved::Unavailable) => Outcome::Failed(Fault::RoomChangePending),
        Ok(Saved::Leave(leave_save::Saved::Detached)) => Outcome::Done,
        Ok(Saved::Read(saved)) => read_save::outcome(saved),
        Ok(Saved::Roster(roster_save::Saved {
            result: Err(error), ..
        })) => Outcome::Failed(fault_of(error)),
        Ok(Saved::KeyPrune(key_prune_save::Saved {
            result: Err(error), ..
        })) => Outcome::Failed(fault_of(error)),
        Ok(_) => Outcome::Done,
        Err(error) => Outcome::Failed(fault_of(error)),
    }
}

impl Node {
    pub(super) fn seat_waits_for_install(&self, event: &NetEvent) -> Option<bool> {
        let room = match event {
            NetEvent::SeatReserve { channel_id, .. } => channel_id,
            NetEvent::SeatAsk { ask, .. } => &ask.channel_id,
            _ => return None,
        };
        let admitted = matches!(
            self.pending_posts.get(room),
            Some(post_save::Pending::Maintenance(pending)) if pending.changes_roster()
        );
        // Background board exchange owns the same room reservation outside pending_posts.
        // A busy room is fenced conservatively, without awaiting it on the actor.
        Some(
            admitted
                || self
                    .channels
                    .get(room)
                    .is_some_and(|room| room.try_lock().map_or(true, |room| room.post_pending())),
        )
    }

    pub(super) fn store_save_pending(&self) -> bool {
        !self.pending_posts.is_empty() || self.node_save_pending()
    }

    /// A pending save other than one room's own native save (`pending_posts`): the node's
    /// startup, policy, metadata, key and Session bookkeeping saves, and a room publication that
    /// holds its authority.
    pub(super) fn node_save_pending(&self) -> bool {
        self.pending_session_bookkeeping.is_some()
            || self.policy_save_pending()
            || self.metadata_save_pending()
            || self.pending_startup.is_some()
            || !self.own_key_leave_pending.is_empty()
            || !self.own_key_ended_pending.is_empty()
            || !self.room_publication_authority.is_empty()
            || self
                .publish_waiters
                .values()
                .any(|waiting| waiting.authority.is_some())
    }

    pub(super) fn fresh_maintenance_allowed(&self) -> bool {
        self.pending_posts.is_empty() && self.room_change_allowed()
    }

    /// Whether a governance turn or a room's publication may begin. Each waits for the node's
    /// saves (`node_save_pending`) and for the computer's publication writer, not for another
    /// room's own save: it skips a room whose own save is pending (`advance_governance_turn`,
    /// `preparation_save::publication_eligible`), so posts that keep one room's save pending
    /// never hold another room's change.
    pub(super) fn room_change_allowed(&self) -> bool {
        !self.node_save_pending()
            && self
                .computer
                .as_ref()
                .is_none_or(|computer| !computer.publication_writer_pending())
    }

    pub(super) async fn begin_pending_maintenance(
        &mut self,
        room: Digest32,
        work: Work,
        continuation: Continuation,
        mut reply: Option<oneshot::Sender<Outcome>>,
    ) -> bool {
        if self.pending_posts.contains_key(&room) {
            if let Continuation::Leave(next) = continuation {
                self.defer_owned_leave_preparation(room, next, reply);
                return false;
            }
            // **A key a member sent waits for its room's save to end** and is then taken
            // (`resume_parked_keys`), as a consent a person waits for does: refused, its sender
            // backed it off for seconds. One per room and sender; a second is refused as before.
            let sender = match &continuation {
                Continuation::Packages(next) if reply.is_none() => next.inbound_key(),
                _ => None,
            };
            if let Some((peer, _)) = sender {
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    self.parked_keys.entry((room, peer))
                {
                    slot.insert((work, continuation));
                    return false;
                }
            }
            self.reject_pending_maintenance(
                room,
                Error::Profile("room publication is busy; retry this operation"),
                continuation,
                reply,
            );
            return false;
        }
        let Some(profile) = self
            .profile
            .as_ref()
            .filter(|profile| profile.is_unlocked())
        else {
            self.reject_pending_maintenance(room, Error::AtRestLocked, continuation, reply);
            return false;
        };
        let store = profile.store_handle();
        let signer = match profile.signer_arc() {
            Ok(signer) => signer,
            Err(error) => {
                self.reject_pending_maintenance(room, error, continuation, reply);
                return false;
            }
        };
        let retained = continuation.lifetime();
        let authority = retained
            .as_ref()
            .map(|held| held.authority.clone())
            .or_else(|| match &continuation {
                Continuation::Leave(next) => Some(next.authority()),
                _ => self.computer_authority(),
            });
        let Some(authority) = authority else {
            self.reject_pending_maintenance(
                room,
                Error::ComputerPolicySuperseded,
                continuation,
                reply,
            );
            return false;
        };
        // Mutant: let only this node's governance turn past the policy currency gate.
        #[cfg(feature = "test-knobs")]
        let stale_turn = matches!(&continuation, Continuation::Governance(next) if next.is_turn())
            && !authority.current()
            && (crate::node::computer::fx28_mutant("stale-removal-window")
                || crate::node::computer::fx28_mutant("stale-removal-window-unchecked"));
        let original_secret = match &continuation {
            Continuation::Private(next) => next.secret(),
            Continuation::Leave(next) => next.secret(),
            _ => None,
        };
        let secret = match retained
            .as_ref()
            .map(|held| Arc::clone(&held.secret))
            .or(original_secret)
        {
            Some(secret) => secret,
            None => match self.secret_work.clone().try_read_owned() {
                Ok(secret) => Arc::new(secret),
                Err(_) => {
                    self.reject_pending_maintenance(room, Error::AtRestLocked, continuation, reply);
                    return false;
                }
            },
        };
        let instance = Arc::clone(continuation.instance());
        let preparing = continuation.is_preparation();
        let current = if preparing {
            self.preparing_rooms
                .get(&room)
                .map(|prepared| &prepared.channel)
        } else {
            self.channels.get(&room)
        };
        if !current.is_some_and(|current| Arc::ptr_eq(current, &instance)) {
            self.reject_pending_maintenance(
                room,
                Error::Profile("room changed before save admission"),
                continuation,
                reply,
            );
            return false;
        }
        let leave_work = matches!(&work, Work::Leave(_));
        if leave_work && reply.as_ref().is_some_and(oneshot::Sender::is_closed) {
            return false;
        }
        let original_waiting = match &continuation {
            Continuation::Leave(next) => next.take_authored_wait(),
            _ => None,
        };
        let current_package = matches!(&work, Work::Packages(work) if work.is_current());
        let own_trust = matches!(&continuation, Continuation::Governance(next) if next.is_trust());
        let cancellation = leave_work.then(|| watch::channel(false));
        let mut leave_cancelled = cancellation.as_ref().map(|(_, changed)| changed.clone());
        let leave_cancel = cancellation.map(|(cancel, _)| cancel);
        let original_leave_reply = if leave_work { reply.take() } else { None };
        let leave_reply = leave_work.then(|| Arc::new(std::sync::Mutex::new(None)));
        let completed_leave_reply = leave_reply.as_ref().map(Arc::clone);
        let mut leave_room_cancel = leave_work.then(|| self.own_key_room_watch(room));
        let owner = Arc::new(());
        let result = Arc::new(std::sync::Mutex::new(post_save::Completion::new()));
        let worker_result = Arc::clone(&result);
        let wake = Arc::clone(&self.post_save_wake);
        let worker_instance = Arc::clone(&instance);
        let worker_owner = Arc::clone(&owner);
        let worker_store = Arc::clone(&store);
        let clock = Arc::clone(&self.millis_clock);
        let preparation_now = match &continuation {
            Continuation::Governance(next) => next.now(),
            _ => None,
        };
        let holders = self.drive_holders();
        let epoch = self.delivery_epoch;
        let mut attachment = self.pairwise_epoch.subscribe();
        #[cfg(feature = "test-knobs")]
        let proof_hold = if std::env::var_os("VOX_TEST_HOLD_FX61_GOVERNANCE").is_some()
            && matches!(&work, Work::Consent(consent_save::Work::ReceiverCleanup))
            && matches!(&continuation, Continuation::Governance(_))
            && instance
                .lock()
                .await
                .governance_revision(crate::time::Ms(clock()))
                .is_err_and(|error| ChannelState::governance_refreshing(&error))
        {
            fx61_governance_hold(self)
        } else {
            None
        };
        let mut worker = tokio::spawn(async move {
            #[cfg(feature = "test-knobs")]
            if let Some((arm, engaged, release)) = proof_hold {
                if let Ok(listener) = tokio::net::UnixListener::bind(&release) {
                    if std::fs::remove_file(&arm).is_ok() {
                        let _ = std::fs::write(
                            format!("{arm}.selected"),
                            if authority.current() {
                                "current"
                            } else {
                                "superseded"
                            },
                        );
                        let _ = std::fs::write(engaged, crate::node::link::b32_encode(&room));
                        let _ = listener.accept().await;
                        let _ = std::fs::write(
                            format!("{arm}.released"),
                            if authority.current() {
                                "current"
                            } else {
                                "superseded"
                            },
                        );
                        let _ = std::fs::remove_file(release);
                    }
                }
            }
            let lifetime = match retained {
                Some(held) => held,
                None => {
                    #[cfg(feature = "test-knobs")]
                    let acquired = if stale_turn {
                        Ok(authority.try_acquire_unchecked_publication_for_proof())
                    } else {
                        authority.try_acquire_publication()
                    };
                    #[cfg(not(feature = "test-knobs"))]
                    let acquired = authority.try_acquire_publication();
                    let publication = match acquired {
                        Ok(Some(publication)) => publication,
                        Ok(None) => {
                            return (
                                None,
                                Err(Error::Profile(
                                    "room publication is busy; retry this operation",
                                )),
                            );
                        }
                        Err(error) => return (None, Err(error)),
                    };
                    Arc::new(Lifetime {
                        authority,
                        publication: Some(publication),
                        exclusive: None,
                        secret,
                        store: worker_store,
                        signer,
                    })
                }
            };
            let held = Arc::clone(&lifetime);
            #[cfg(feature = "test-knobs")]
            let trust_projection = own_trust && matches!(&work, Work::Projection(_));
            let saved = tokio::task::spawn_blocking(move || {
                // `VOX_TEST_HOLD_TRUST_PROJECTION_FILE` (proof apparatus): while the named file
                // exists, a room's part of this node's own trust change stops before the
                // governance projection it refreshes looks at the room, and says so in
                // `<file>.engaged`.
                #[cfg(feature = "test-knobs")]
                if let Some(path) = std::env::var_os("VOX_TEST_HOLD_TRUST_PROJECTION_FILE")
                    .map(std::path::PathBuf::from)
                    .filter(|path| trust_projection && path.exists())
                {
                    let _ = std::fs::write(path.with_extension("engaged"), "projection held");
                    while path.exists() {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
                let input_owner = Arc::clone(&worker_owner);
                // Ruling condition 4: this node's own trust and consent changes (a withdrawal and
                // the key change it owes among them) and Session maintenance get the room's next
                // pending write as a member's own post does (`post_save`): registered as waiting
                // before they first look, until they hold it, so an entry admission operation
                // stands aside (`history_stream::source`); and they wait for an unfinished
                // history publication to end, whose own step goes on meanwhile, rather than
                // being refused by it. So does every step of a room's part of this node's own trust
                // change, the governance projection it refreshes among them. A current initial
                // key uses this same priority to finish an older sparse publication first; its
                // continuation retains the registration between Open and Install.
                let mut waiting = original_waiting.or_else(|| {
                    (own_trust
                        || current_package
                        || matches!(
                            &work,
                            Work::Trust(_)
                                | Work::Consent(_)
                                | Work::Session(_)
                                | Work::DirectSession(_)
                        ))
                    .then(|| worker_instance.blocking_lock().authored_save_waiting())
                });
                let (prepared, input_epoch, input_instance) = loop {
                    let mut channel = worker_instance.blocking_lock();
                    if held.publication.is_some()
                        && !held.authority.current()
                        && !held.stale_proof()
                    {
                        return Err(Error::ComputerPolicySuperseded);
                    }
                    if leave_work
                        && (leave_room_cancel
                            .as_ref()
                            .is_some_and(|cancelled| *cancelled.borrow())
                            || channel.key_wiped())
                    {
                        return Err(Error::AtRestLocked);
                    }
                    if leave_cancelled
                        .as_ref()
                        .is_some_and(|cancelled| *cancelled.borrow())
                    {
                        return Err(Error::Profile("Leave caller closed before save admission"));
                    }
                    if *attachment.borrow() != epoch {
                        return Err(Error::AtRestLocked);
                    }
                    let changed = channel.history_publication_wake();
                    if !channel.post_pending()
                        && (if leave_work {
                            !channel
                                .leave_publication_busy(&held.store, crate::time::Ms(clock()))?
                        } else {
                            waiting.is_none() || !channel.history_publication_busy(&held.store)?
                        })
                    {
                        if leave_work && waiting.is_none() {
                            waiting = Some(channel.authored_save_waiting());
                        }
                        let input_epoch = channel.epoch();
                        let input_instance = channel.generation();
                        let fresh = crate::time::Ms(clock());
                        let prepared = work.prepare(
                            &mut channel,
                            &held.store,
                            worker_owner,
                            &holders,
                            preparation_now.unwrap_or(fresh),
                            fresh,
                        )?;
                        // Registered no longer: the save holds the room's pending write.
                        drop(waiting);
                        break (prepared, input_epoch, input_instance);
                    }
                    // Another native owner may win between causal stages. Keep the selected
                    // work intact and subscribe before releasing its room guard.
                    if leave_work {
                        // Do not block effect/refill writes that discharge the very
                        // obligations whose capacity this request is waiting for.
                        drop(waiting.take());
                    }
                    drop(channel);
                    tokio::runtime::Handle::current().block_on(async {
                        tokio::select! {
                            biased;
                            _ = attachment.changed() => {},
                            _ = async {
                                if let Some(cancelled) = &mut leave_room_cancel {
                                    let _ = cancelled.changed().await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            } => {},
                            _ = async {
                                if let Some(cancelled) = &mut leave_cancelled {
                                    let _ = cancelled.changed().await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            } => {},
                            _ = changed => {},
                        }
                    });
                };
                let input_room = Arc::clone(&worker_instance);
                let input_attachment = attachment.clone();
                let check_attachment = attachment.clone();
                let check_held = Arc::clone(&held);
                let metadata_room = Arc::clone(&worker_instance);
                let metadata_attachment = attachment.clone();
                let metadata_owner = Arc::clone(&input_owner);
                let metadata_instance = Arc::clone(&input_instance);
                let input = crate::node::channel::semantic_projection::SelectedReceiverInput::new(
                    move |slot| {
                        if *input_attachment.borrow() != epoch {
                            return Err(Error::AtRestLocked);
                        }
                        let channel = input_room.blocking_lock();
                        channel.classification_receiver_bytes(
                            slot,
                            &input_owner,
                            input_epoch,
                            &input_instance,
                        )
                    },
                    move |slot, iteration| {
                        if *metadata_attachment.borrow() != epoch {
                            return Err(Error::AtRestLocked);
                        }
                        let channel = metadata_room.blocking_lock();
                        channel.classification_receiver_metadata(
                            slot,
                            iteration,
                            &metadata_owner,
                            input_epoch,
                            &metadata_instance,
                        )
                    },
                    move |_| {
                        if check_held.publication.is_some()
                            && !check_held.authority.current()
                            && !check_held.stale_proof()
                        {
                            return Err(Error::ComputerPolicySuperseded);
                        }
                        if *check_attachment.borrow() != epoch {
                            return Err(Error::AtRestLocked);
                        }
                        Ok(())
                    },
                );
                // Only compact selected-input preparation reacquires the room, after its
                // probe dropped the writer. Native transactions never retain that guard.
                Ok(input.scope(|| prepared.run(&held.store, held.signer.as_ref())))
            })
            .await;
            (
                Some(lifetime),
                match saved {
                    Ok(saved) => saved,
                    Err(_) => Err(Error::Profile("native save worker stopped")),
                },
            )
        });
        let task = tokio::spawn(async move {
            let returned = if let Some(mut reply) = original_leave_reply {
                let returned = tokio::select! {
                    biased;
                    _ = reply.closed() => {
                        if let Some(cancel) = &leave_cancel {
                            cancel.send_replace(true);
                        }
                        worker.await
                    },
                    returned = &mut worker => returned,
                };
                if let Some(completed) = completed_leave_reply {
                    *completed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reply);
                }
                returned
            } else {
                worker.await
            }
            .unwrap_or_else(|_| (None, Err(Error::Profile("native save owner stopped"))));
            worker_result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .value = Some(returned);
            wake.notify_one();
        });
        self.pending_posts.insert(
            room,
            post_save::Pending::Maintenance(Box::new(Pending {
                instance,
                owner,
                store,
                epoch,
                preparing,
                retention_owed: false,
                governance_owed: false,
                result,
                task,
                room_lock_wake: None,
                continuation,
                reply,
                leave_reply,
            })),
        );
        true
    }

    pub(super) async fn complete_pending_maintenance(&mut self, room: Digest32) {
        let Some(post_save::Pending::Maintenance(pending)) = self.pending_posts.get(&room) else {
            return;
        };
        let returned = pending
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .value
            .take();
        let Some((lifetime, returned)) = returned else {
            return;
        };
        let instance = Arc::clone(&pending.instance);
        let Ok(mut channel) = instance.try_lock() else {
            pending
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .value = Some((lifetime, returned));
            if let Some(post_save::Pending::Maintenance(pending)) =
                self.pending_posts.get_mut(&room)
            {
                post_save::PendingRoomLockWake::arm(
                    &mut pending.room_lock_wake,
                    &pending.result,
                    &instance,
                    &self.post_save_wake,
                );
            }
            return;
        };
        let current = pending.epoch == self.delivery_epoch
            && if pending.preparing {
                self.preparing_rooms
                    .get(&room)
                    .is_some_and(|prepared| Arc::ptr_eq(&prepared.channel, &instance))
            } else {
                self.channels
                    .get(&room)
                    .is_some_and(|current| Arc::ptr_eq(current, &instance))
            };
        let Some(post_save::Pending::Maintenance(mut pending)) = self.pending_posts.remove(&room)
        else {
            return;
        };
        pending.restore_leave_reply();
        let mut held = None;
        let installable = current
            && returned
                .as_ref()
                .is_ok_and(|done| done.can_install(&channel, &pending.owner));
        if let Ok(completed) = &returned {
            completed.mark_package_receipts(&mut pending.continuation);
        }
        #[cfg(feature = "authority-candidate")]
        let current_sources_changed = returned.as_ref().is_ok_and(|completed|
            matches!(completed, Completed::Private(done) if done.current_sources_changed()));
        let result = match returned {
            Ok(mut completed) if installable => {
                let pin = completed.take_history_pin();
                let receipt = completed.finish(&mut channel, &pending.store);
                held = receipt.held;
                let publication = channel.publish_history_read(Arc::clone(&pending.store));
                if publication.is_err() {
                    if let Some(pin) = pin {
                        self.failed_post_reads.insert(
                            room,
                            post_save::FailedRead {
                                instance: Arc::downgrade(&instance),
                                store: Arc::clone(&pending.store),
                                _pin: pin,
                            },
                        );
                    }
                }
                #[cfg(feature = "test-knobs")]
                if publication.is_ok() {
                    if let Ok(Saved::Governance(governance_save::Saved::Backfill {
                        render_hold: Some(path),
                        ..
                    })) = &receipt.result
                    {
                        crate::node::channel::engage_render_hold(path);
                    }
                }
                receipt.result
            }
            Ok(completed) => {
                channel.release_pending_text(&pending.owner, false);
                completed.into_result()
            }
            Err(error) => {
                channel.release_pending_text(&pending.owner, true);
                Err(error)
            }
        };
        #[cfg(feature = "authority-candidate")]
        if current_sources_changed {
            // The actual native commit happened even if attachment changed
            // before install or publication failed. Reconsidering reads the
            // committed basis; it grants no permission and completes no debt.
            self.history_frontier.current_access_changed(room);
        }
        // Permission news (every teller decides again what it tells) where an input of what this
        // node may serve a peer can have changed: a legacy projection that advanced (legacy
        // content eligibility; not told apart cheaply) and an administrative removal that
        // appended removals. A trust step (receivers, removal debt, decision marks) changes
        // none: Drive holders and their trust incarnation move only with the keyring
        // (`trust_save` `install_owned_policy`).
        let permission = installable
            && matches!(
                &result,
                Ok(Saved::Governance(
                    governance_save::Saved::Legacy { advanced: true, .. }
                        | governance_save::Saved::AdminRemoval { .. }
                ))
            );
        // Otherwise, whether a trust or governance step changed what this room's old automatic
        // private debt was decided under (`private_refetch_evidence_changed`: the governance
        // authority generation, this node's membership, the keyring incarnation, an author's
        // Session floors, a Drive receiver's release, an opening basis), read in this commit's
        // lock.
        let refetch = if !permission
            && installable
            && matches!(&result, Ok(Saved::Trust(_) | Saved::Governance(_)))
        {
            channel.private_refetch_evidence_changed(&pending.store)
        } else {
            Ok(false)
        };
        channel.note_publication_complete();
        drop(channel);
        // A prune is what frees space: give it back now, not at the next start, once this
        // room's save has let go of the view it kept for readers (RG-13). A private drive's
        // expiry is the same retention deletion, completed as its own kind.
        if installable
            && matches!(
                &result,
                Ok(Saved::Retention(pending_retention::Installed { pruned, .. })
                    | Saved::Private(private_save::Saved::Expired { pruned }))
                    if *pruned > 0
            )
        {
            pending.store.give_back_space();
        }
        if installable
            && matches!(
                &result,
                Ok(Saved::Projection(
                    session_projection::ProjectionProgress::Sessions { advanced, upkeep }
                )) if *advanced || *upkeep
            )
        {
            self.ingress_room_progress(room, session_save::IngressProgress::Projection);
            // A waiting private page's projection advanced: the loops plan their private debt.
            self.history_frontier.private_wake(room);
        }
        // Private news of a trust or governance step, only what changes something for a private
        // teller (`permission`) or asker (`refetch`: old automatic private debt is runnable again
        // although no tip moved, `select_private_refetch`). Rendering backfill, sparse
        // contiguity and provisional cleanup that change neither are no private news; a refresh
        // they end is decided again at the room's next publication, by the teller and the asker.
        if permission {
            self.history_frontier.private_permission(room);
        } else {
            match refetch {
                Ok(true) => self.history_frontier.private_wake(room),
                Ok(false) => {}
                // Refreshing: the step that ends the refresh reads the evidence again.
                Err(error) if matches!(fault_of(&error), Fault::GovernanceRefreshing) => {}
                Err(error) => {
                    let _ = self.event_tx.send(NodeEvent::NodeNote {
                        note: format!(
                            "private Session recovery evidence could not be read: {error}"
                        ),
                    });
                }
            }
        }
        // An author's Session controls became current in this step (`Work::Controls` completed
        // its control frontier; committed whether or not it installs): permission news, once.
        if matches!(
            &result,
            Ok(Saved::Private(private_save::Saved::Upgrade(native))) if native.controls_ready
        ) {
            self.history_frontier.private_permission(room);
        }
        if installable
            && matches!(
                &result,
                Ok(Saved::Governance(governance_save::Saved::Legacy {
                    advanced: true,
                    ..
                })) | Ok(Saved::Governance(governance_save::Saved::Contiguous {
                    pending: false
                })) | Ok(Saved::Governance(governance_save::Saved::Backfill {
                    placed: true,
                    ..
                }))
            )
        {
            self.ingress_room_progress(room, session_save::IngressProgress::Governance);
        }
        if let Some((room, target)) = held {
            self.consent_keys.remove(&room, &target);
        }
        let _ = pending.task.await;
        let (continuation, result, migrated) = pending.continuation.completed(result);
        if !current || (!installable && result.is_ok()) {
            match continuation {
                Continuation::Governance(next) => {
                    governance_save::retire_detached(result, next, pending.reply)
                }
                Continuation::Consent(next) => {
                    consent_release::retire_detached(result, next, pending.reply)
                }
                Continuation::Leave(next) => {
                    leave_save::retire_detached(result, next, pending.reply)
                }
                Continuation::Read(next) => read_save::retire_detached(result, next, pending.reply),
                Continuation::Roster(next) => {
                    roster_save::retire_detached(result, next, pending.reply)
                }
                Continuation::Metadata(next) => {
                    metadata_save::retire_detached(room, result, next, pending.reply).await
                }
                Continuation::Packages(next) if next.is_current() => {
                    self.reject_owned_packages(
                        room,
                        result
                            .err()
                            .unwrap_or(Error::Profile("room changed before key installation")),
                        next,
                        pending.reply,
                    );
                }
                _ => {
                    if let Some(reply) = pending.reply {
                        let _ = reply.send(outcome(&result));
                    }
                }
            }
            return;
        }
        let Some(lifetime) = lifetime else {
            self.reject_pending_maintenance(
                room,
                result.err().unwrap_or(Error::AtRestLocked),
                continuation,
                pending.reply,
            );
            if pending.governance_owed {
                self.continue_deferred_governance(room, &instance, pending.epoch);
            }
            return;
        };
        if !migrated
            && result.as_ref().is_ok_and(
                |saved| matches!(saved, Saved::Governance(saved) if saved.needs_legacy_migration()),
            )
        {
            let saved = match result {
                Ok(saved) => saved,
                Err(_) => unreachable!(),
            };
            let next = Continuation::AfterMigration(Box::new(Migration {
                next: continuation,
                saved,
                lifetime,
            }));
            Box::pin(self.begin_pending_maintenance(
                room,
                Work::Private(private_save::Work::LegacyMigration),
                next,
                pending.reply,
            ))
            .await;
            if pending.governance_owed {
                self.continue_deferred_governance(room, &instance, pending.epoch);
            }
            return;
        }
        // A governance turn takes its own fold; any other save may have left the room's fold
        // work it has to do (`note_fold_owed`).
        let fold_check = !matches!(continuation, Continuation::Governance(_));
        // A Session write ends, or other room work that ran between writes (the governance
        // turn a view step needs first, and whatever that turn's end begins, such as an own
        // recovery step): owed Session work gets its step before the next write. The view
        // step's own end decides whether its run goes on (`finish_owned_preparation`).
        let session_write = match continuation {
            Continuation::Session(_) => Some(true),
            Continuation::Preparation(_) => None,
            _ => Some(false),
        };
        match continuation {
            Continuation::Session(next) => {
                let saved = result.and_then(|saved| match saved {
                    Saved::Session(saved) => Ok(session_save::Saved::Session(saved)),
                    Saved::SessionPrelude(write) => Ok(session_save::Saved::Prelude(write)),
                    Saved::SessionOutbound {
                        package,
                        removal_generation,
                        reservation,
                    } => Ok(session_save::Saved::OutboundPackage {
                        package,
                        removal_generation,
                        reservation,
                    }),
                    Saved::Packages(package_save::Saved::SealedOutbound {
                        package,
                        reservation,
                        removal_generation,
                        ..
                    }) => Ok(session_save::Saved::OutboundPackage {
                        package,
                        removal_generation,
                        reservation,
                    }),
                    Saved::Unavailable => {
                        Err(Error::Profile("Session save is waiting for its room"))
                    }
                    _ => Err(Error::Profile("unexpected Session save completion")),
                });
                self.finish_owned_session(room, saved, lifetime, next, pending.reply)
                    .await;
            }
            Continuation::Private(next) => {
                self.finish_owned_private(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Governance(next) => {
                self.finish_owned_governance(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Preparation(next) => {
                self.finish_owned_preparation(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Packages(next) => {
                self.finish_owned_packages(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Leave(next) => {
                self.finish_owned_leave(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Recovery(next) => {
                self.finish_owned_recovery(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Consent(next) => {
                self.finish_owned_consent(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Read(next) => {
                self.finish_owned_read(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Roster(next) => {
                self.finish_owned_roster(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::KeyPrune(next) => {
                self.finish_owned_key_prune(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::Metadata(next) => {
                self.finish_owned_metadata(room, result, lifetime, next, pending.reply)
                    .await
            }
            Continuation::AfterMigration(_) => unreachable!(),
        }
        if fold_check {
            self.note_fold_owed(room);
        }
        if let Some(after_write) = session_write {
            self.session_step_between_writes(room, after_write).await;
        }
        if pending.governance_owed {
            self.continue_deferred_governance(room, &instance, pending.epoch);
        }
    }

    /// `room`'s save ended: each key that waited for it is taken up again, under the trust
    /// standing now. One that finds the room held again (by a save it or another started)
    /// waits again for that save's end.
    pub(super) async fn resume_parked_keys(&mut self, room: Digest32) {
        let peers: Vec<Digest32> = self
            .parked_keys
            .keys()
            .filter(|(r, _)| *r == room)
            .map(|(_, p)| *p)
            .collect();
        for peer in peers {
            if self.pending_posts.contains_key(&room) {
                return;
            }
            if let Some((work, mut continuation)) = self.parked_keys.remove(&(room, peer)) {
                if let Continuation::Packages(next) = &mut continuation {
                    next.retrust(self.trust.trusted());
                }
                Box::pin(self.begin_pending_maintenance(room, work, continuation, None)).await;
            }
        }
    }

    /// A waiting key ends with its connection (`closed`: its peer and serial) or, for `None`,
    /// with the node's lock: refused as it was before it waited.
    pub(super) fn retire_parked_keys(&mut self, closed: Option<(Digest32, u64)>) {
        let ending: Vec<_> = self
            .parked_keys
            .iter()
            .filter(|(_, (_, next))| {
                closed.is_none()
                    || matches!(next, Continuation::Packages(next) if next.inbound_key() == closed)
            })
            .map(|(key, _)| *key)
            .collect();
        for (room, peer) in ending {
            if let Some((_, continuation)) = self.parked_keys.remove(&(room, peer)) {
                let error = match closed {
                    Some(_) => Error::Profile("the key's connection closed while its room saved"),
                    None => Error::AtRestLocked,
                };
                self.reject_pending_maintenance(room, error, continuation, None);
            }
        }
    }

    fn reject_pending_maintenance(
        &mut self,
        room: Digest32,
        error: Error,
        continuation: Continuation,
        reply: Option<oneshot::Sender<Outcome>>,
    ) {
        match continuation {
            Continuation::Session(next) => self.reject_owned_session(room, error, next, reply),
            Continuation::Private(next) => self.reject_owned_private(room, error, next, reply),
            Continuation::Governance(next) => {
                self.reject_owned_governance(room, error, next, reply)
            }
            Continuation::Preparation(next) => {
                self.reject_owned_preparation(room, error, next, reply)
            }
            Continuation::Packages(next) => self.reject_owned_packages(room, error, next, reply),
            Continuation::Leave(next) => self.reject_owned_leave(room, error, next, reply),
            Continuation::Recovery(next) => self.reject_owned_recovery(room, error, next, reply),
            Continuation::Consent(next) => self.reject_owned_consent(room, error, next, reply),
            Continuation::Read(next) => self.reject_owned_read(room, error, next, reply),
            Continuation::Roster(next) => self.reject_owned_roster(room, error, next, reply),
            Continuation::KeyPrune(next) => self.reject_owned_key_prune(room, error, next, reply),
            Continuation::Metadata(next) => self.reject_owned_metadata(room, error, next, reply),
            Continuation::AfterMigration(next) => {
                self.reject_pending_maintenance(room, error, next.next, reply)
            }
        }
    }
}
