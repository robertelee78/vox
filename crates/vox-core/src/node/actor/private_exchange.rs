//! Revision-3 exchanges use the existing room publication owner and native capsules.
//! No network read holds a room, ring or secret-work lease. A completed mutation is
//! durable before a receipt can leave; unavailable controls remain owed by their source.

use super::*;
use crate::node::channel::{
    pending_package,
    pending_session::{SessionSaved, SessionWrite},
    private_policy::{Body, Control, Offer},
};
use crate::node::history_budget::Lane;
use crate::node::history_stream::Serving;
use crate::node::sessionstream::{self, scoped};
use crate::node::store::{Batch, Store};

struct ArchiveCapture {
    guard: crate::node::actor::history_demand::PrivateGuard,
    plan: Option<crate::node::history_demand::ScopedPrivatePlan>,
    policy: std::cell::Cell<Option<crate::node::channel::private_policy::PolicyStamp>>,
}

#[cfg(not(feature = "authority-candidate"))]
struct DebtCapture {
    debt: crate::node::channel::session_gap::AuthorDebt,
    policy: std::cell::Cell<Option<crate::node::channel::private_policy::PolicyStamp>>,
}

struct Native {
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    archive: Option<ArchiveCapture>,
    #[cfg(not(feature = "authority-candidate"))]
    debt: Option<DebtCapture>,
    removal: u64,
    shared: SharedChannel,
    store: Arc<Store>,
    private: Arc<PrivateServing>,
    signer: Arc<crate::atrest::vault::VaultRootSigner>,
}

impl Native {
    #[cfg(not(feature = "authority-candidate"))]
    fn check_debt_room(&self, channel: &ChannelState) -> crate::error::Result<()> {
        if let Some(debt) = &self.debt {
            let stamp = channel
                .scoped_debt_stamp(&self.store, self.peer, debt.debt)?
                .ok_or(Error::StreamRefused(
                    "private Session recovery authority unavailable",
                ))?;
            debt.policy.set(Some(stamp));
        }
        Ok(())
    }

    fn current(&self) -> crate::error::Result<()> {
        if !self.private.authority.current()
            || self
                .store
                .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )?
                != self.private.incarnation
            || crate::node::channel::governance::removal_generation(&self.store, &self.room)?
                != self.removal
        {
            return Err(Error::StreamRefused("private exchange authority changed"));
        }
        #[cfg(not(feature = "authority-candidate"))]
        if self.debt.is_some() {
            self.check_debt_room(&self.shared.blocking_lock())?;
        }
        if let Some(archive) = &self.archive {
            let channel = self.shared.blocking_lock();
            archive
                .guard
                .check(&channel, &self.store)
                .map_err(Error::AppRefused)?;
            if let Some(plan) = &archive.plan {
                channel.scoped_archive_current(&self.store, self.peer, plan)?;
                let state = channel
                    .scoped_policy(&self.store, plan.author)?
                    .ok_or(Error::StreamRefused("private archive policy unavailable"))?;
                archive.policy.set(Some(state.stamp));
            }
        }
        Ok(())
    }

    fn check(&self, batch: &Batch<'_>) -> crate::error::Result<()> {
        if !self.private.authority.current()
            || batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != self.private.incarnation
            || crate::node::channel::governance::removal_generation_in(batch, &self.room)?
                != self.removal
        {
            return Err(Error::StreamRefused("private exchange authority changed"));
        }
        #[cfg(not(feature = "authority-candidate"))]
        if let Some(debt) = &self.debt {
            let expected = debt.policy.get().ok_or(Error::StreamRefused(
                "private Session recovery authority unavailable",
            ))?;
            if batch.get_segment_nonce(
                &self.room,
                crate::atrest::store::SegmentKind::PrivateControl,
                expected.id,
            )? != Some(expected.nonce)
            {
                return Err(Error::StreamRefused(
                    "private Session recovery authority changed",
                ));
            }
        }
        if let Some(archive) = &self.archive {
            archive
                .guard
                .check_native(&self.store, self.epoch)
                .map_err(Error::AppRefused)?;
            if archive.plan.is_some() {
                let expected = archive
                    .policy
                    .get()
                    .ok_or(Error::StreamRefused("private archive policy unavailable"))?;
                // The writer must never wait for the channel lock: an outgoing
                // scan can hold it while waiting for this same writer.
                if batch.get_segment_nonce(
                    &self.room,
                    crate::atrest::store::SegmentKind::PrivateControl,
                    expected.id,
                )? != Some(expected.nonce)
                {
                    return Err(Error::StreamRefused("private archive policy changed"));
                }
            }
        }
        Ok(())
    }

    fn session(&self, write: SessionWrite) -> crate::error::Result<SessionSaved> {
        self.current()?;
        let owner = Arc::new(());
        let pending = self
            .shared
            .blocking_lock()
            .prepare_pending_session_guarded(
                &self.store,
                Arc::clone(&owner),
                &self.private.holders,
                write,
                crate::time::Ms((self.private.clock)()),
                self.private.incarnation,
            )?;
        let completed = pending.run(&self.store, self.signer.as_ref());
        let result = self
            .shared
            .blocking_lock()
            .finish_pending_session(&self.store, completed);
        self.current()?;
        result
    }

    fn control(&self, wire: Vec<u8>) -> crate::error::Result<()> {
        self.current()?;
        let owner = Arc::new(());
        let pending = self
            .shared
            .blocking_lock()
            .prepare_pending_private_control(
                &self.store,
                Arc::clone(&owner),
                wire,
                self.peer,
                crate::time::Ms((self.private.clock)()),
                self.private.incarnation,
            )?;
        let completed = pending.run_guarded(&self.store, |batch| self.check(batch));
        self.shared
            .blocking_lock()
            .finish_pending_private_upgrade(completed)?;
        self.current()
    }

    fn upgrade(
        &self,
        prepare: impl FnOnce(
            &mut ChannelState,
            Arc<()>,
        ) -> crate::error::Result<
            Box<crate::node::channel::pending_upgrade::PendingUpgrade>,
        >,
    ) -> crate::error::Result<crate::node::channel::pending_upgrade::Saved> {
        self.current()?;
        let owner = Arc::new(());
        let pending = prepare(&mut self.shared.blocking_lock(), owner)?;
        let completed = pending.run_guarded(&self.store, |batch| self.check(batch));
        let result = self
            .shared
            .blocking_lock()
            .finish_pending_private_upgrade(completed);
        self.current()?;
        result
    }
}

/// Admission may wait on the already-existing release edge, but an admitted native
/// operation is never replayed. All leases and budget survive its blocking worker.
async fn native<T: Send + 'static>(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    work: impl FnOnce(&Native) -> crate::error::Result<T> + Send + 'static,
) -> crate::error::Result<T> {
    native_with_archive(
        serving,
        room,
        epoch,
        peer,
        None,
        #[cfg(not(feature = "authority-candidate"))]
        None,
        None,
        work,
    )
    .await
    .and_then(|(value, _budget)| value)
}

pub(crate) type PageBudget = (
    crate::node::history_budget::Job,
    crate::node::history_budget::BufferCharge,
);

#[allow(clippy::too_many_arguments)] // One native owner carries its authority and page budget.
async fn native_with_archive<T: Send + 'static>(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    archive: Option<ArchiveCapture>,
    #[cfg(not(feature = "authority-candidate"))] debt: Option<
        crate::node::channel::session_gap::AuthorDebt,
    >,
    mut carried: Option<PageBudget>,
    work: impl FnOnce(&Native) -> crate::error::Result<T> + Send + 'static,
) -> crate::error::Result<(crate::error::Result<T>, PageBudget)> {
    let supplied = carried.is_some();
    let (context, lease, publication, job, charge) = loop {
        let private = serving.private().ok_or(Error::AtRestLocked)?;
        let entry = serving
            .room(&room)
            .ok_or(Error::StreamRefused("private room unavailable"))?;
        let shared = entry
            .channel
            .upgrade()
            .ok_or(Error::StreamRefused("private room unavailable"))?;
        let store = entry
            .store
            .upgrade()
            .ok_or(Error::StreamRefused("private room unavailable"))?;
        let (job, charge) = match carried.take() {
            Some(owned) => owned,
            None => {
                let job = serving.budget.admit_job(private.node, Lane::Live).await;
                let charge = match job.reserve_or_pressure(sessionstream::PAGE_ENVELOPE) {
                    Ok(charge) => charge,
                    Err(Error::HistoryCapacity(pressure)) => {
                        drop(job);
                        pressure.released().await;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                (job, charge)
            }
        };
        // Consume the FIFO mutex acquisition. Dropping it just to retry try_lock
        // lets queued tellers hand the room around without ever admitting work.
        // No secret/publication lease is held while waiting for the room.
        let channel = shared.lock().await;
        let lease = Arc::clone(&private.secret_work)
            .try_read_owned()
            .map_err(|_| Error::AtRestLocked)?;
        let publication = match private.authority.try_acquire_publication()? {
            Some(publication) => publication,
            None => {
                let released = private.authority.publication_released();
                drop(channel);
                drop(lease);
                if supplied {
                    carried = Some((job, charge));
                } else {
                    drop((job, charge));
                }
                released.await;
                continue;
            }
        };
        let released = channel.history_publication_wake();
        if channel.authored_save_waits() || channel.history_publication_busy(&store)? {
            drop(channel);
            drop((publication, lease));
            if supplied {
                carried = Some((job, charge));
            } else {
                drop((job, charge));
            }
            released.await;
            continue;
        }
        let removal = channel.prepare_scoped_probe(&store, room, epoch, &peer)?;
        drop(channel);
        let signer = private.signer.upgrade().ok_or(Error::AtRestLocked)?;
        break (
            Native {
                room,
                epoch,
                peer,
                archive,
                #[cfg(not(feature = "authority-candidate"))]
                debt: debt.map(|debt| DebtCapture {
                    debt,
                    policy: std::cell::Cell::new(None),
                }),
                removal,
                shared,
                store,
                private,
                signer,
            },
            lease,
            publication,
            job,
            charge,
        );
    };
    let result = tokio::task::spawn_blocking(
        move || -> crate::error::Result<(crate::error::Result<T>, PageBudget)> {
            let (_lease, _publication) = (lease, publication);
            context.current()?;
            let result = work(&context);
            if result.is_ok() {
                context.current()?;
            }
            Ok((result, (job, charge)))
        },
    )
    .await
    .map_err(|_| Error::StreamRefused("private exchange worker stopped"))?;
    // Local directory/ask preparation also uses this owner. Treating those reads as
    // answered requests republishes the room and wakes the same private loop again.
    // Completed incoming operations publish explicitly at their consumer boundary.
    result
}

/// Receipt/Offer fields are consumed by their native owner, never silently ignored.
/// The remaining ask is exactly the selection which the scoped server will sign.
pub(crate) async fn preprocess(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    ask: &mut scoped::Ask,
) -> crate::error::Result<()> {
    let policy_only = matches!(ask.selection, scoped::Selection::Policy);
    let offer = ask.offer.take();
    let held = std::mem::take(&mut ask.held);
    let unopenable = ask.unopenable.take();
    let (room, epoch, author, author_membership, policy) = (
        ask.room,
        ask.epoch,
        ask.author,
        ask.author_membership,
        ask.policy,
    );
    let acknowledged = native(serving, room, epoch, peer, move |native| {
        if native.shared.blocking_lock().scoped_membership(author) != Some(author_membership) {
            return Err(Error::StreamRefused("private author membership changed"));
        }
        if author != native.private.node {
            if offer.is_some() || unopenable.is_some() {
                return Err(Error::StreamRefused(
                    "private key offer requires its author",
                ));
            }
            if !held.is_empty() {
                // Never wait for the writer with the room held, or wait for the
                // room with the writer held. A busy room retries before any write.
                let batch = native.store.batch()?;
                let channel = native
                    .shared
                    .try_lock()
                    .map_err(|_| Error::Profile("private room is busy; retry this operation"))?;
                channel.scoped_relay_held(
                    &native.store,
                    batch,
                    peer,
                    author,
                    author_membership,
                    &held,
                    native.private.incarnation,
                    native.removal,
                )?;
            }
            return Ok((policy, None));
        }
        // A member without Drive cannot make Session preparation, rotation or
        // lifecycle work observable through a private-query wait or refusal.
        if !native.private.holders.contains(&peer) {
            if !policy_only || offer.is_some() || !held.is_empty() || unopenable.is_some() {
                return Err(Error::StreamRefused("private author unavailable"));
            }
            let denied = native
                .shared
                .blocking_lock()
                .scoped_denial_revision(&native.store, peer)?
                .unwrap_or(0);
            if policy > denied {
                return Err(Error::StreamRefused("private author unavailable"));
            }
            return Ok((policy, None));
        }
        // Reconcile the actual keyring even when no Session exists. Bounded lifecycle
        // work may continue later; its already-decided current key intent need not wait.
        native.session(SessionWrite::Drive { ensure: true })?;
        for generation in held {
            let intent = native
                .shared
                .blocking_lock()
                .scoped_intent(peer, generation);
            if let Some(intent) = intent {
                native.session(SessionWrite::PrivateDelivered {
                    member: peer,
                    intent,
                })?;
            }
        }
        let mut refetch = None;
        if let Some(report) = unopenable {
            let intent = native
                .shared
                .blocking_lock()
                .scoped_intent(peer, report.generation);
            if let Some(intent) = intent {
                match native.session(SessionWrite::PrivateUnopenable {
                    member: peer,
                    intent,
                    delivery: report.original,
                })? {
                    SessionSaved::PrivateUnopenable { retired: false } => {
                        refetch = Some(report.original)
                    }
                    SessionSaved::PrivateUnopenable { retired: true } => {}
                    _ => return Err(Error::Profile("private delivery report result mismatch")),
                }
            }
        }
        let mut answer_delivery = None;
        if let Some(wire) = offer {
            let key = {
                let channel = native.shared.blocking_lock();
                channel.scoped_author_key(peer)?
            };
            let offer =
                Offer::read(&wire)?.verify(room, epoch, author, &key, (native.private.clock)())?;
            let release = {
                use crate::node::channel::private_policy::exchange::SpentOfferState;
                let channel = native.shared.blocking_lock();
                match channel.scoped_spent_offer(&native.store, &offer)? {
                    SpentOfferState::NotSpent => {
                        channel.scoped_live_release(peer, refetch.is_some())?
                    }
                    SpentOfferState::Deliverable(generation) => {
                        answer_delivery = Some(generation);
                        None
                    }
                    SpentOfferState::Unavailable => {
                        // A consumed offer is irrelevant when no key needs sealing.
                        // In particular, Held removes its Delivery and intent before
                        // the same request continues with ordinary activity.
                        if channel
                            .scoped_live_release(peer, refetch.is_some())?
                            .is_some()
                        {
                            return Err(Error::StreamRefused(
                                "private prekey offer was already spent",
                            ));
                        }
                        None
                    }
                }
            };
            if let Some((intent, skdm)) = release {
                let bound = intent.mark.generation;
                let context = native.shared.blocking_lock().scoped_join_context()?;
                let ring = native.private.ring.upgrade().ok_or(Error::AtRestLocked)?;
                let ring = ring.blocking_lock();
                let package = crate::node::keypackage::KeyPackage::seal(
                    ring.identity_dh(),
                    offer.bundle(),
                    &context,
                    peer,
                    &skdm,
                )?;
                drop(ring);
                native.session(SessionWrite::PrivatePackage {
                    package,
                    removal_generation: native.removal,
                    intent,
                    offer,
                    refetch_unopenable: refetch,
                })?;
                answer_delivery = Some(bound);
            }
        }
        Ok((policy, answer_delivery))
    })
    .await?;
    serving.holdings.scoped_acknowledged_policy(
        room,
        peer,
        serial,
        author,
        author_membership,
        acknowledged.0,
    );
    ask.answer_delivery = acknowledged.1;
    serving.answered(room, peer);
    Ok(())
}

/// An unadmitted hint is dropped without a request or response. Only an original
/// permission push can bootstrap a holder which has no stored policy yet.
pub(crate) async fn receive_have(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    have: scoped::Have,
) -> crate::error::Result<bool> {
    let copy = have.clone();
    let admitted = native(serving, have.room, have.epoch, peer, move |native| {
        native
            .shared
            .blocking_lock()
            .scoped_received_have(&native.store, peer, &copy)
    })
    .await?;
    if admitted {
        serving.answered(have.room, peer);
        serving.holdings.scoped_have_received(peer, serial, have);
    }
    Ok(admitted)
}

pub(crate) struct Outgoing {
    pub author: Digest32,
    pub control: Vec<u8>,
    pub have: Option<scoped::Have>,
    pub authority: sessionstream::Authority,
}
pub(crate) struct OutgoingPage {
    pub rows: Vec<Outgoing>,
    pub next: Option<Digest32>,
    pub delivery_after: Option<(Digest32, u64)>,
}
pub(crate) struct PreparedAsk {
    pub ask: scoped::Ask,
    pub authority: Option<sessionstream::Authority>,
}
#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy)]
pub(crate) struct DebtPage {
    pub debt: crate::node::channel::session_gap::AuthorDebt,
    pub discovery: bool,
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) struct DebtObservation {
    pub checked: Vec<crate::node::channel::session_gap::AuthorPoint>,
    pub cached: Vec<crate::node::channel::session_gap::AuthorPoint>,
}

pub(crate) struct ReceivedPage {
    pub next: Vec<u8>,
    pub complete: bool,
    pub latest: Option<scoped::Coordinate>,
    /// Selection-only continuation through original records admitted by native
    /// Check. This is not a received/cached coordinate or a coverage assertion.
    pub scanned: Option<scoped::Coordinate>,
    pub unopenable: Option<scoped::Unopenable>,
    /// Exact relay originals already rejected by native key admission. No coverage
    /// or archive completion may be claimed for records using those generations.
    pub unavailable: bool,
    pub missing_keys: bool,
    pub offered_generations: Vec<u64>,
    #[cfg(not(feature = "authority-candidate"))]
    pub debt_refused: bool,
    #[cfg(not(feature = "authority-candidate"))]
    pub debt_registered: bool,
    #[cfg(not(feature = "authority-candidate"))]
    pub installed_generations: Vec<u64>,
    #[cfg(not(feature = "authority-candidate"))]
    pub debt_observation: DebtObservation,
}

pub(crate) async fn outgoing(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    after: Option<Digest32>,
    delivery_after: Option<(Digest32, u64)>,
) -> crate::error::Result<OutgoingPage> {
    loop {
        let step = native(serving, room, epoch, peer, move |native| {
            // The actor owns Drive changes; directory scans must not reserve a write
            // and publish the snapshot which wakes this same scan again.
            let selected = native.shared.blocking_lock().scoped_outgoing(
                &native.store,
                peer,
                &native.private.holders,
                delivery_after.map(|(author, _)| author).or(after),
                delivery_after.is_some(),
                1,
            )?;
            let mut rows = Vec::new();
            let mut delivery_next = None;
            for row in selected.rows {
                let authority = sessionstream::Authority {
                    removal: native.removal,
                    trust: native.private.incarnation,
                    author_policy: Some(row.stamp),
                };
                let deliveries =
                    if row.have.is_some() {
                        let after = delivery_after
                            .filter(|(author, _)| *author == row.author)
                            .map(|(_, at)| at);
                        let mut deliveries = native
                            .shared
                            .blocking_lock()
                            .scoped_delivery_originals(&native.store, row.author, peer, after)?;
                        if deliveries.cleanup {
                            native.current()?;
                            let mut channel = native.shared.blocking_lock();
                            if channel.authored_save_waits()
                                || channel.history_publication_busy(&native.store)?
                            {
                                return Ok(PageStep::Parked(()));
                            }
                            let owner = Arc::new(());
                            let expected_hash = crate::hash::sha256(&row.control);
                            let pending = channel.prepare_pending_delivery_retire(
                                &native.store,
                                Arc::clone(&owner),
                                row.author,
                                peer,
                                after,
                                row.stamp,
                                expected_hash,
                            )?;
                            drop(channel);
                            let completed =
                                pending.run_guarded(&native.store, |batch| native.check(batch));
                            let mut channel = native.shared.blocking_lock();
                            let current = if completed.can_install(&channel, &owner) {
                                channel
                                    .scoped_policy(&native.store, row.author)
                                    .and_then(|state| {
                                        let Some(state) = state else { return Ok(false) };
                                        Ok(state.stamp == row.stamp
                                            && state.control.hash() == expected_hash
                                            && channel.scoped_holders_current(
                                                &native.store,
                                                &state.control,
                                                native.private.node,
                                                peer,
                                            )?)
                                    })
                            } else {
                                Ok(false)
                            };
                            let result = channel.finish_pending_private_upgrade(completed);
                            drop(channel);
                            if !current? {
                                return Err(Error::StreamRefused(
                                    "private delivery cleanup reservation changed",
                                ));
                            }
                            deliveries = result?
                                .delivery_originals
                                .ok_or(Error::Profile("private delivery cleanup result missing"))?;
                            native.current()?;
                        }
                        delivery_next = deliveries.next.map(|at| (row.author, at));
                        deliveries.controls
                    } else {
                        Vec::new()
                    };
                rows.push(Outgoing {
                    author: row.author,
                    control: row.control,
                    have: row.have,
                    authority,
                });
                for control in deliveries {
                    rows.push(Outgoing {
                        author: row.author,
                        control,
                        have: None,
                        authority,
                    });
                }
            }
            Ok(PageStep::Done(OutgoingPage {
                rows,
                next: selected.next,
                delivery_after: delivery_next,
            }))
        })
        .await?;
        match step {
            PageStep::Done(page) => return Ok(page),
            PageStep::Parked(()) => continue,
        }
    }
}

#[allow(clippy::too_many_arguments)] // Existing native authority and wire-selection inputs.
pub(crate) async fn prepare_ask(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    author: Digest32,
    selection: scoped::Selection,
    held_generations: Vec<u64>,
    unopenable: Option<scoped::Unopenable>,
    refetch_offer: bool,
) -> crate::error::Result<PreparedAsk> {
    native(serving, room, epoch, peer, move |native| {
        let channel = native.shared.blocking_lock();
        let author_membership = channel
            .scoped_membership(author)
            .ok_or(Error::StreamRefused("private author unavailable"))?;
        let state = channel.scoped_policy(&native.store, author)?;
        let (policy, authority, eligible) = match &state {
            Some(state) => (
                state.control.revision,
                Some(sessionstream::Authority {
                    removal: native.removal,
                    trust: native.private.incarnation,
                    author_policy: Some(state.stamp),
                }),
                channel.scoped_holders_current(
                    &native.store,
                    &state.control,
                    peer,
                    native.private.node,
                )?,
            ),
            None => (0, None, false),
        };
        if !eligible
            && (peer != author
                || !matches!(selection, scoped::Selection::Policy)
                || unopenable.is_some()
                || !held_generations.is_empty())
        {
            return Err(Error::StreamRefused("private author unavailable"));
        }
        let held = channel.scoped_held(&native.store, author, peer, held_generations)?;
        drop(channel);
        let offer = if peer == author && eligible {
            let ring = native.private.ring.upgrade().ok_or(Error::AtRestLocked)?;
            let mut ring = ring.blocking_lock();
            let now = (native.private.clock)();
            let bundle = if refetch_offer {
                ring.refetch_private_bundle_for(native.signer.as_ref(), author, now)
            } else {
                ring.private_bundle_for(native.signer.as_ref(), author, now)
            };
            if ring.private_needs_save() {
                crate::node::prekeys::save_checked(
                    &native.store,
                    native.signer.as_ref(),
                    &ring,
                    |batch| native.check(batch),
                )?;
            }
            Some(Offer::sign(native.signer.as_ref(), room, epoch, author, bundle?, now)?.wire())
        } else {
            None
        };
        let ask = scoped::Ask {
            room,
            epoch,
            author,
            author_membership,
            policy,
            selection,
            held,
            offer,
            unopenable,
            answer_delivery: None,
        };
        let channel = native.shared.blocking_lock();
        if !ask.may_send_to(
            peer,
            native.private.node,
            state.as_ref().map(|state| &state.control),
            |member| channel.scoped_membership(*member),
        ) {
            return Err(Error::StreamRefused("private request audience changed"));
        }
        Ok(PreparedAsk { ask, authority })
    })
    .await
}

#[derive(Clone)]
struct PageArchive {
    guard: crate::node::actor::history_demand::PrivateGuard,
    plan: crate::node::history_demand::ScopedPrivatePlan,
}

impl PageArchive {
    fn capture(&self) -> ArchiveCapture {
        ArchiveCapture {
            guard: self.guard.clone(),
            plan: Some(self.plan),
            policy: std::cell::Cell::new(None),
        }
    }
}

#[derive(Clone, Copy)]
struct PageBasis {
    removal: u64,
    incarnation: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    node: Digest32,
    author: Digest32,
    author_membership: u64,
}

enum PageStep<I, T> {
    Parked(I),
    Done(T),
}

// The test and prepare share the room lock. A parked input is untouched: no
// reservation, native worker or durable mutation has begun.
fn page_prepare<I, P>(
    native: &Native,
    input: I,
    prepare: impl FnOnce(&mut ChannelState, Arc<()>, I) -> crate::error::Result<P>,
) -> crate::error::Result<PageStep<I, P>> {
    native.current()?;
    let mut channel = native.shared.blocking_lock();
    if channel.authored_save_waits() || channel.history_publication_busy(&native.store)? {
        return Ok(PageStep::Parked(input));
    }
    #[cfg(not(feature = "authority-candidate"))]
    native.check_debt_room(&channel)?;
    let pending = prepare(&mut channel, Arc::new(()), input)?;
    Ok(PageStep::Done(pending))
}

fn page_control(native: &Native, wire: Vec<u8>) -> crate::error::Result<PageStep<Vec<u8>, ()>> {
    let pending = match page_prepare(native, wire, |channel, owner, wire| {
        channel.prepare_pending_private_control(
            &native.store,
            owner,
            wire,
            native.peer,
            crate::time::Ms((native.private.clock)()),
            native.private.incarnation,
        )
    })? {
        PageStep::Parked(wire) => return Ok(PageStep::Parked(wire)),
        PageStep::Done(pending) => pending,
    };
    let completed = pending.run_guarded(&native.store, |batch| native.check(batch));
    native
        .shared
        .blocking_lock()
        .finish_pending_private_upgrade(completed)?;
    native.current()?;
    Ok(PageStep::Done(()))
}

fn page_open_install(
    native: &Native,
    work: pending_package::Work,
) -> crate::error::Result<PageStep<pending_package::Work, (pending_package::Saved, bool)>> {
    let pending = match page_prepare(native, work, |channel, owner, work| {
        channel.prepare_pending_package(&native.store, owner, work)
    })? {
        PageStep::Parked(work) => return Ok(PageStep::Parked(work)),
        PageStep::Done(pending) => pending,
    };
    let completed = pending.run_guarded(
        &native.store,
        native.signer.as_ref(),
        crate::time::Ms((native.private.clock)()),
        |batch| native.check(batch),
    );
    // Open can durably spend a prekey. Finish it and reserve Install under the
    // same room lock so no cancellation or competing writer can intervene.
    let mut channel = native.shared.blocking_lock();
    let opened = channel.finish_pending_package(&native.store, completed);
    let pending = match opened {
        Ok(pending_package::Saved::OpenedPrivate {
            control,
            carrier,
            authority,
            skdm,
        }) => channel.prepare_pending_package(
            &native.store,
            Arc::new(()),
            pending_package::Work::PrivateInstall {
                control,
                carrier,
                authority,
                skdm,
            },
        )?,
        result => {
            drop(channel);
            native.current()?;
            return result.map(|saved| PageStep::Done((saved, false)));
        }
    };
    drop(channel);
    let completed = pending.run_guarded(
        &native.store,
        native.signer.as_ref(),
        crate::time::Ms((native.private.clock)()),
        |batch| native.check(batch),
    );
    let result = native
        .shared
        .blocking_lock()
        .finish_pending_package(&native.store, completed);
    native.current()?;
    result.map(|saved| PageStep::Done((saved, true)))
}

fn page_upgrade<I>(
    native: &Native,
    input: I,
    prepare: impl FnOnce(
        &mut ChannelState,
        Arc<()>,
        I,
    ) -> crate::error::Result<
        Box<crate::node::channel::pending_upgrade::PendingUpgrade>,
    >,
) -> crate::error::Result<PageStep<I, crate::node::channel::pending_upgrade::Saved>> {
    let pending = match page_prepare(native, input, prepare)? {
        PageStep::Parked(input) => return Ok(PageStep::Parked(input)),
        PageStep::Done(pending) => pending,
    };
    let completed = pending.run_guarded(&native.store, |batch| native.check(batch));
    let result = native
        .shared
        .blocking_lock()
        .finish_pending_private_upgrade(completed);
    native.current()?;
    result.map(PageStep::Done)
}

struct PageRunner<'a> {
    serving: &'a Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    basis: PageBasis,
    archive: Option<PageArchive>,
    #[cfg(not(feature = "authority-candidate"))]
    debt: Option<crate::node::channel::session_gap::AuthorDebt>,
    budget: Option<PageBudget>,
}

impl PageRunner<'_> {
    async fn step<I: Send + 'static, T: Send + 'static>(
        &mut self,
        mut input: I,
        label: &'static str,
        work: impl Fn(&Native, I) -> crate::error::Result<PageStep<I, T>> + Copy + Send + 'static,
    ) -> crate::error::Result<T> {
        loop {
            let basis = self.basis;
            let (outcome, budget) = native_with_archive(
                self.serving,
                self.room,
                self.epoch,
                self.peer,
                self.archive.as_ref().map(PageArchive::capture),
                #[cfg(not(feature = "authority-candidate"))]
                self.debt,
                Some(
                    self.budget
                        .take()
                        .ok_or(Error::Profile("private page budget missing"))?,
                ),
                move |native| {
                    if native.removal != basis.removal
                        || native.private.incarnation != basis.incarnation
                        || native.private.node != basis.node
                    {
                        return Err(Error::StreamRefused("private exchange authority changed"));
                    }
                    if native
                        .shared
                        .blocking_lock()
                        .scoped_membership(basis.author)
                        != Some(basis.author_membership)
                    {
                        return Err(Error::StreamRefused("private author membership changed"));
                    }
                    work(native, input)
                },
            )
            .await?;
            self.budget = Some(budget);
            match outcome? {
                PageStep::Done(value) => return Ok(value),
                PageStep::Parked(value) => {
                    #[cfg(feature = "test-knobs")]
                    eprintln!(
                        "vox: private-page phase=park step={label} room={} peer={}",
                        crate::node::link::b32_encode(&self.room),
                        crate::node::link::b32_encode(&self.peer)
                    );
                    #[cfg(not(feature = "test-knobs"))]
                    let _ = label;
                    input = value;
                }
            }
        }
    }

    async fn read<I: Send + 'static, T: Send + 'static>(
        &mut self,
        input: I,
        work: impl FnOnce(&Native, I) -> crate::error::Result<T> + Send + 'static,
    ) -> crate::error::Result<T> {
        let basis = self.basis;
        let (value, budget) = native_with_archive(
            self.serving,
            self.room,
            self.epoch,
            self.peer,
            self.archive.as_ref().map(PageArchive::capture),
            #[cfg(not(feature = "authority-candidate"))]
            self.debt,
            Some(
                self.budget
                    .take()
                    .ok_or(Error::Profile("private page budget missing"))?,
            ),
            move |native| {
                if native.removal != basis.removal
                    || native.private.incarnation != basis.incarnation
                    || native.private.node != basis.node
                {
                    return Err(Error::StreamRefused("private exchange authority changed"));
                }
                if native
                    .shared
                    .blocking_lock()
                    .scoped_membership(basis.author)
                    != Some(basis.author_membership)
                {
                    return Err(Error::StreamRefused("private author membership changed"));
                }
                work(native, input)
            },
        )
        .await?;
        self.budget = Some(budget);
        value
    }
}

#[allow(clippy::too_many_arguments)] // One page carries its native authority and admitted budget.
async fn receive_page_async(
    serving: &Serving,
    peer: Digest32,
    ask: scoped::Ask,
    wire: Vec<u8>,
    quota: usize,
    archive: Option<PageArchive>,
    budget: Option<PageBudget>,
    #[cfg(not(feature = "authority-candidate"))] cached_hint: Option<scoped::Coordinate>,
    #[cfg(not(feature = "authority-candidate"))] debt: Option<DebtPage>,
) -> crate::error::Result<(ReceivedPage, bool)> {
    let (room, epoch, author) = (ask.room, ask.epoch, ask.author);
    let (prelude, budget) = native_with_archive(
        serving,
        room,
        epoch,
        peer,
        archive.as_ref().map(PageArchive::capture),
        #[cfg(not(feature = "authority-candidate"))]
        debt.as_ref().map(|recovery| recovery.debt),
        budget,
        move |native| {
            let page = scoped::Page::read(&ask, &wire)?;
            #[cfg(not(feature = "authority-candidate"))]
            if let Some(recovery) = &debt {
                if ask.author != recovery.debt.author
                    || ask.epoch != recovery.debt.epoch
                    || ask.author_membership != recovery.debt.author_membership
                {
                    return Err(Error::StreamRefused(
                        "private Session recovery authority unavailable",
                    ));
                }
                match &ask.selection {
                    scoped::Selection::Exact(points)
                        if !recovery.discovery && points.as_slice() == [recovery.debt.upper.at] =>
                    {
                        if page.records.len() != 1
                            || crate::node::sessionstream::Record::read(&page.records[0])?.hash()
                                != recovery.debt.upper.hash
                        {
                            return Err(Error::StreamRefused(
                                "private Session recovery original differs",
                            ));
                        }
                    }
                    scoped::Selection::Before(at)
                        if *at
                            == if recovery.discovery {
                                recovery
                                    .debt
                                    .probe
                                    .map_or(recovery.debt.upper.at, |probe| probe.at)
                            } else {
                                recovery.debt.upper.at
                            } => {}
                    _ => {
                        return Err(Error::StreamRefused(
                            "private Session recovery selection differs",
                        ))
                    }
                }
            }
            if page.records.len() > quota {
                return Err(Error::SizeLimitExceeded("private archive page quota"));
            }
            if native.shared.blocking_lock().scoped_membership(author)
                != Some(ask.author_membership)
            {
                return Err(Error::StreamRefused("private author membership changed"));
            }
            if matches!(ask.selection, scoped::Selection::Current { .. }) {
                let key = native.shared.blocking_lock().scoped_author_key(author)?;
                page.verify_current(&ask, native.private.node, &key)?;
            }
            let basis = PageBasis {
                removal: native.removal,
                incarnation: native.private.incarnation,
                node: native.private.node,
                author,
                author_membership: ask.author_membership,
            };
            #[cfg(not(feature = "authority-candidate"))]
            {
                Ok((ask, page, basis, debt))
            }
            #[cfg(feature = "authority-candidate")]
            {
                Ok((ask, page, basis))
            }
        },
    )
    .await?;
    #[cfg(not(feature = "authority-candidate"))]
    let (ask, mut page, basis, debt) = prelude?;
    #[cfg(feature = "authority-candidate")]
    let (ask, mut page, basis) = prelude?;
    let mut runner = PageRunner {
        serving,
        room,
        epoch,
        peer,
        basis,
        archive,
        #[cfg(not(feature = "authority-candidate"))]
        debt: debt.as_ref().map(|recovery| recovery.debt),
        budget: Some(budget),
    };
    let node = basis.node;

    if let Some(policy) = page.policy.take() {
        runner.step(policy, "policy", page_control).await?;
    }
    #[cfg(feature = "authority-candidate")]
    if matches!(ask.selection, scoped::Selection::Current { .. }) && !page.sources.is_empty() {
        let membership = runner
            .read((), |native, ()| {
                Ok(native.shared.blocking_lock().scoped_own_membership())
            })
            .await?;
        let head = page
            .head
            .as_deref()
            .copied()
            .ok_or(Error::StreamRefused("current Session source head missing"))?;
        let sources = std::mem::take(&mut page.sources);
        runner
            .step(
                (author, membership, head, sources),
                "current_sources",
                |native, input| {
                    page_upgrade(
                        native,
                        input,
                        |channel, owner, (author, membership, head, sources)| {
                            channel.prepare_pending_current_sources(
                                &native.store,
                                owner,
                                author,
                                membership,
                                head,
                                &sources,
                                native.private.incarnation,
                                &[],
                                crate::time::Ms((native.private.clock)()),
                            )
                        },
                    )
                },
            )
            .await?;
    }
    let mut unopenable = None;
    let mut skipped = std::collections::BTreeSet::new();
    let mut offered_generations = Vec::new();
    #[cfg(not(feature = "authority-candidate"))]
    let mut installed_generations = Vec::new();
    for wire in page.deliveries {
        let parsed = Control::read(&wire)?;
        let Body::Delivery {
            recipient, mark, ..
        } = &parsed.body
        else {
            return Err(Error::MalformedBundle("private page Delivery kind"));
        };
        let generation = mark.generation;
        let ours = *recipient == node;
        runner.step(wire, "delivery_control", page_control).await?;
        if !ours {
            continue;
        }
        let (work, original_hash) = runner
            .read((parsed, generation), move |native, (parsed, generation)| {
                let original = native.shared.blocking_lock().scoped_original_delivery(
                    &native.store,
                    author,
                    native.private.node,
                    generation,
                )?;
                let control = match original {
                    Some(control) => control,
                    None => {
                        let key = native.shared.blocking_lock().scoped_author_key(author)?;
                        parsed.verify(&room, epoch, &key)?
                    }
                };
                let hash = control.hash();
                Ok((
                    pending_package::Work::PrivateOpen {
                        control,
                        carrier: peer,
                        authority: native.private.incarnation,
                        ring: native.private.ring.upgrade().ok_or(Error::AtRestLocked)?,
                        trusted: native.private.trusted.clone(),
                    },
                    hash,
                ))
            })
            .await?;
        let (saved, installed) = match runner
            .step(work, "delivery_open_install", page_open_install)
            .await
        {
            Err(Error::StreamRefused("private Session original Delivery was rejected"))
                if peer != author =>
            {
                // This exact original was already durably rejected. A relay
                // cannot repair it, and an author may have retired its release.
                // Other generations can proceed, but this page must retain an
                // explicit unavailable result rather than claim archive coverage.
                skipped.insert(generation);
                continue;
            }
            Err(Error::StreamRefused("private Session original Delivery was rejected")) => {
                unopenable = Some(scoped::Unopenable {
                    generation,
                    original: original_hash,
                });
                continue;
            }
            result => result?,
        };
        #[cfg(feature = "authority-candidate")]
        let _ = installed;
        match saved {
            pending_package::Saved::PrivateHeld => {
                offered_generations.push(generation);
                #[cfg(not(feature = "authority-candidate"))]
                if installed {
                    installed_generations.push(generation);
                }
            }
            pending_package::Saved::PrivateUnopenable {
                generation,
                original,
                ..
            } => {
                #[cfg(not(feature = "authority-candidate"))]
                if debt.as_ref().is_some_and(|recovery| recovery.discovery) {
                    skipped.insert(generation);
                }
                unopenable = Some(scoped::Unopenable {
                    generation,
                    original,
                })
            }
            _ => return Err(Error::Profile("private key result mismatch")),
        }
    }
    offered_generations.sort_unstable();
    offered_generations.dedup();
    #[cfg(not(feature = "authority-candidate"))]
    let check_unopenable = debt.as_ref().is_some_and(|recovery| recovery.discovery)
        || (debt.is_none()
            && runner.archive.is_none()
            && matches!(
                ask.selection,
                scoped::Selection::Newest | scoped::Selection::After(_)
            ));
    #[cfg(feature = "authority-candidate")]
    let check_unopenable = false;
    if unopenable.is_some() && !check_unopenable {
        let receipt_due = runner
            .read((author, ask.policy), |native, (author, policy)| {
                Ok(native
                    .shared
                    .blocking_lock()
                    .scoped_policy(&native.store, author)?
                    .is_some_and(|state| state.control.revision != policy))
            })
            .await?;
        return Ok((
            ReceivedPage {
                next: Vec::new(),
                complete: false,
                latest: None,
                scanned: None,
                unopenable,
                unavailable: !skipped.is_empty(),
                missing_keys: false,
                offered_generations,
                #[cfg(not(feature = "authority-candidate"))]
                debt_refused: false,
                #[cfg(not(feature = "authority-candidate"))]
                debt_registered: false,
                #[cfg(not(feature = "authority-candidate"))]
                installed_generations,
                #[cfg(not(feature = "authority-candidate"))]
                debt_observation: DebtObservation {
                    checked: Vec::new(),
                    cached: Vec::new(),
                },
            },
            receipt_due,
        ));
    }
    #[cfg(not(feature = "authority-candidate"))]
    if check_unopenable {
        if let Some(rejected) = unopenable {
            skipped.insert(rejected.generation);
        }
    }
    // Authorize the entire page before applying its first body. Legacy records
    // retain their unchanged public-floor and continuity checks in native Check.
    let mut scanned = None;
    let mut missing_keys = false;
    #[cfg(not(feature = "authority-candidate"))]
    let mut checked_points = Vec::new();
    for (wire, floor) in page.records.iter().zip(&page.floors) {
        let record = crate::node::sessionstream::Record::read(wire)?;
        let current_floor = if matches!(ask.selection, scoped::Selection::Current { .. }) {
            *floor
        } else {
            None
        };
        let checked = runner.step((wire.clone(), *floor, current_floor, author, peer), "check", |native, input| {
            page_upgrade(native, input, |channel, owner, (wire, floor, current_floor, author, peer)| {
                let record = crate::node::sessionstream::Record::read(&wire)?;
                let permission = channel.scoped_record_permission(&native.store, author, peer, &record)?;
                if matches!(
                    (permission, floor),
                    (crate::node::channel::private_policy::Permission::Refused, _)
                        | (crate::node::channel::private_policy::Permission::Permitted, Some(_))
                        | (crate::node::channel::private_policy::Permission::LegacyVerifierRequired, None)
                ) {
                    return Err(Error::StreamRefused("private record policy marker differs"));
                }
                channel.prepare_pending_private_check(
                    &native.store, owner, wire, current_floor, crate::time::Ms((native.private.clock)()),
                )
            })
        }).await?;
        if !checked.record_authorized() {
            return Err(Error::StreamRefused("private record unavailable"));
        }
        let coordinate = scoped::Coordinate::of(&record);
        scanned = Some(scanned.map_or(coordinate, |old: scoped::Coordinate| old.max(coordinate)));
        #[cfg(not(feature = "authority-candidate"))]
        if debt.is_some()
            || (runner.archive.is_none()
                && matches!(
                    ask.selection,
                    scoped::Selection::Newest | scoped::Selection::After(_)
                ))
        {
            checked_points.push(crate::node::channel::session_gap::AuthorPoint {
                at: coordinate,
                hash: record.hash(),
            });
        }
        if author != node
            && !runner
                .read(
                    (author, coordinate.generation),
                    |native, (author, generation)| {
                        Ok(native
                            .shared
                            .blocking_lock()
                            .scoped_holds_drive_generation(author, generation))
                    },
                )
                .await?
        {
            skipped.insert(coordinate.generation);
            missing_keys = true;
        }
    }
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_refused = false;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_registered = false;

    #[cfg(not(feature = "authority-candidate"))]
    if runner.archive.is_none()
        && debt.is_none()
        && matches!(
            ask.selection,
            scoped::Selection::Newest | scoped::Selection::After(_)
        )
        && !checked_points.is_empty()
    {
        checked_points.sort_unstable_by_key(|point| point.at);
        let fast_contiguous = matches!(ask.selection, scoped::Selection::After(at)
        if cached_hint == Some(at)
            && checked_points.first().is_some_and(|first| {
                first.at.epoch == at.epoch && first.at.generation == at.generation
                    && at.iteration.checked_add(1) == Some(first.at.iteration)
            }))
            && skipped.is_empty()
            && checked_points.windows(2).all(|pair| {
                pair[0].at.epoch == pair[1].at.epoch
                    && pair[0].at.generation == pair[1].at.generation
                    && pair[0].at.iteration.checked_add(1) == Some(pair[1].at.iteration)
            });
        if !fast_contiguous {
            let (points, cache) = runner
                .read((author, checked_points), |native, (author, points)| {
                    let cache = native.shared.blocking_lock().scoped_debt_cached_page(
                        &native.store,
                        native.peer,
                        author,
                        &points,
                    )?;
                    Ok((points, cache))
                })
                .await?;
            checked_points = points;
            if let Some(first_new) = cache.iter().position(|available| !available) {
                let first = checked_points[first_new].at;
                let basis = runner
                    .read(
                        (author, first, cached_hint),
                        |native, (author, first, cached_hint)| {
                            native.shared.blocking_lock().scoped_debt_basis(
                                &native.store,
                                native.peer,
                                author,
                                Some(first),
                                cached_hint,
                            )
                        },
                    )
                    .await?;
                let lower = basis.lower.at();
                let adjacent = match basis.lower {
                    crate::node::channel::session_gap::AuthorLower::Cached { .. } => {
                        lower.epoch == first.epoch
                            && lower.generation == first.generation
                            && lower.iteration.checked_add(1) == Some(first.iteration)
                    }
                    crate::node::channel::session_gap::AuthorLower::GrantFloor { .. } => {
                        lower == first
                    }
                };
                let internal_gap = checked_points[first_new..].windows(2).any(|pair| {
                    pair[0].at.epoch != pair[1].at.epoch
                        || pair[0].at.generation != pair[1].at.generation
                        || pair[0].at.iteration.checked_add(1) != Some(pair[1].at.iteration)
                });
                let upper = *checked_points
                    .last()
                    .ok_or(Error::Profile("private recovery page is empty"))?;
                if upper.at >= lower
                    && ((first > lower && !adjacent) || internal_gap || !skipped.is_empty())
                {
                    debt_registered = true;
                    let work = crate::node::channel::pending_upgrade::AuthorDebtWork::Register(
                        basis.debt(upper),
                    );
                    debt_refused = runner
                        .step(work, "debt_register", |native, work| {
                            page_upgrade(native, work, |channel, owner, work| {
                                channel.prepare_pending_author_debt(
                                    &native.store,
                                    owner,
                                    native.peer,
                                    work,
                                )
                            })
                        })
                        .await?
                        .debt_refused;
                }
            }
        }
    }

    #[cfg(not(feature = "authority-candidate"))]
    let discovery_target = debt
        .as_ref()
        .filter(|recovery| recovery.discovery)
        .and_then(|recovery| {
            checked_points
                .iter()
                .filter(|point| {
                    let lower = recovery.debt.lower.at();
                    let allowed = match recovery.debt.lower {
                        crate::node::channel::session_gap::AuthorLower::Cached { .. } => {
                            point.at > lower
                        }
                        crate::node::channel::session_gap::AuthorLower::GrantFloor { .. } => {
                            point.at >= lower
                        }
                    };
                    allowed && !skipped.contains(&point.at.generation)
                })
                .max_by_key(|point| point.at)
                .copied()
        });
    #[cfg(not(feature = "authority-candidate"))]
    if unopenable.is_some() && debt.is_none() {
        let receipt_due = runner
            .read((author, ask.policy), |native, (author, policy)| {
                Ok(native
                    .shared
                    .blocking_lock()
                    .scoped_policy(&native.store, author)?
                    .is_some_and(|state| state.control.revision != policy))
            })
            .await?;
        return Ok((
            ReceivedPage {
                next: Vec::new(),
                complete: false,
                latest: None,
                scanned: None,
                unopenable,
                unavailable: true,
                missing_keys: false,
                offered_generations,
                debt_refused,
                debt_registered,
                installed_generations,
                debt_observation: DebtObservation {
                    checked: Vec::new(),
                    cached: Vec::new(),
                },
            },
            receipt_due,
        ));
    }

    let mut latest = None;
    #[cfg(not(feature = "authority-candidate"))]
    let mut cached_points = Vec::new();
    for wire in page.records {
        let record = crate::node::sessionstream::Record::read(&wire)?;
        let coordinate = scoped::Coordinate::of(&record);
        #[cfg(not(feature = "authority-candidate"))]
        if let Some(recovery) = &debt {
            if recovery.discovery && discovery_target.is_none_or(|point| point.at != coordinate) {
                continue;
            }
            let lower = recovery.debt.lower.at();
            let below = match recovery.debt.lower {
                crate::node::channel::session_gap::AuthorLower::Cached { .. } => {
                    coordinate <= lower
                }
                crate::node::channel::session_gap::AuthorLower::GrantFloor { .. } => {
                    coordinate < lower
                }
            };
            if below || coordinate > recovery.debt.upper.at {
                continue;
            }
        }
        if skipped.contains(&coordinate.generation) {
            continue;
        }
        #[cfg(not(feature = "authority-candidate"))]
        let hash = checked_points
            .iter()
            .find(|point| point.at == coordinate)
            .map_or_else(|| record.hash(), |point| point.hash);
        #[cfg(feature = "authority-candidate")]
        let hash = record.hash();
        #[cfg(not(feature = "authority-candidate"))]
        if debt.is_some() {
            let point = crate::node::channel::session_gap::AuthorPoint {
                at: coordinate,
                hash,
            };
            let present = runner
                .read((author, point), |native, (author, point)| {
                    native.shared.blocking_lock().scoped_debt_original_present(
                        &native.store,
                        author,
                        point,
                    )
                })
                .await?;
            if present {
                let saved = runner
                    .step(hash, "debt_cached", |native, hash| {
                        page_upgrade(native, hash, |channel, owner, hash| {
                            channel.prepare_pending_private_cached(
                                &native.store,
                                owner,
                                hash,
                                crate::time::Ms((native.private.clock)()),
                            )
                        })
                    })
                    .await?;
                if saved.cached != Some(true) {
                    return Err(Error::StreamRefused(
                        "private Session recovery original remains unread",
                    ));
                }
                latest =
                    Some(latest.map_or(coordinate, |old: scoped::Coordinate| old.max(coordinate)));
                cached_points.push(point);
                continue;
            }
        }
        runner
            .step(wire, "record", |native, wire| {
                page_upgrade(native, wire, |channel, owner, wire| {
                    channel.prepare_pending_private_record(
                        &native.store,
                        owner,
                        wire,
                        crate::time::Ms((native.private.clock)()),
                        Some(native.private.incarnation),
                    )
                })
            })
            .await?;
        let retained = runner
            .step(hash, "cached", |native, hash| {
                page_upgrade(native, hash, |channel, owner, hash| {
                    channel.prepare_pending_private_cached(
                        &native.store,
                        owner,
                        hash,
                        crate::time::Ms((native.private.clock)()),
                    )
                })
            })
            .await?;
        if retained.cached != Some(true) {
            return Err(Error::StreamRefused(
                "private record is not durably available",
            ));
        }
        latest = Some(latest.map_or(coordinate, |old: scoped::Coordinate| old.max(coordinate)));
        #[cfg(not(feature = "authority-candidate"))]
        if debt.is_some() {
            cached_points.push(crate::node::channel::session_gap::AuthorPoint {
                at: coordinate,
                hash,
            });
        }
    }
    let receipt_due = runner
        .read((author, ask.policy), |native, (author, policy)| {
            Ok(native
                .shared
                .blocking_lock()
                .scoped_policy(&native.store, author)?
                .is_some_and(|state| state.control.revision != policy))
        })
        .await?;
    if !receipt_due {
        // The successful reply follows the peer's processing of this ask's
        // durably checked Held set. Reoffering the same originals is not a new
        // receipt obligation; otherwise Policy replies starve Current hints.
        offered_generations.retain(|generation| !ask.held.contains(generation));
    }
    Ok((
        ReceivedPage {
            next: page.next,
            complete: page.complete,
            latest,
            scanned,
            unopenable,
            unavailable: !skipped.is_empty(),
            missing_keys,
            offered_generations,
            #[cfg(not(feature = "authority-candidate"))]
            debt_refused,
            #[cfg(not(feature = "authority-candidate"))]
            debt_registered,
            #[cfg(not(feature = "authority-candidate"))]
            installed_generations,
            #[cfg(not(feature = "authority-candidate"))]
            debt_observation: DebtObservation {
                checked: checked_points,
                cached: cached_points,
            },
        },
        receipt_due,
    ))
}

pub(crate) async fn receive_page(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    ask: scoped::Ask,
    wire: Vec<u8>,
    #[cfg(not(feature = "authority-candidate"))] cached_hint: Option<scoped::Coordinate>,
) -> crate::error::Result<ReceivedPage> {
    let (room, author) = (ask.room, ask.author);
    let (received, receipt_due) = receive_page_async(
        serving,
        peer,
        ask,
        wire,
        sessionstream::PAGE_RECORDS,
        None,
        None,
        #[cfg(not(feature = "authority-candidate"))]
        cached_hint,
        #[cfg(not(feature = "authority-candidate"))]
        None,
    )
    .await?;
    if receipt_due {
        serving
            .holdings
            .scoped_policy_receipt_due(room, peer, serial, author);
    }
    serving.answered(room, peer);
    Ok(received)
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) async fn author_debts(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
) -> crate::error::Result<Option<(u64, Vec<crate::node::channel::session_gap::AuthorDebt>)>> {
    let private = serving.private().ok_or(Error::AtRestLocked)?;
    let Some(job) = serving.budget.try_start(private.node, Lane::Live) else {
        return Ok(None);
    };
    let Some(entry) = serving.room(&room) else {
        return Err(Error::StreamRefused("private room unavailable"));
    };
    let shared = entry
        .channel
        .upgrade()
        .ok_or(Error::StreamRefused("private room unavailable"))?;
    let store = entry
        .store
        .upgrade()
        .ok_or(Error::StreamRefused("private room unavailable"))?;
    let Ok(channel) = Arc::clone(&shared).try_lock_owned() else {
        return Ok(None);
    };
    let lease = Arc::clone(&private.secret_work)
        .try_read_owned()
        .map_err(|_| Error::AtRestLocked)?;
    let Some(publication) = private.authority.try_acquire_publication()? else {
        return Ok(None);
    };
    tokio::task::spawn_blocking(move || {
        let (_job, _lease, _publication) = (job, lease, publication);
        if channel.authored_save_waits() || channel.history_publication_busy(&store)? {
            return Ok(None);
        }
        channel.prepare_scoped_probe(&store, room, epoch, &peer)?;
        if !private.authority.current()
            || store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != private.incarnation
        {
            return Err(Error::StreamRefused("private exchange authority changed"));
        }
        channel.scoped_author_debts(&store, peer).map(Some)
    })
    .await
    .map_err(|_| Error::StreamRefused("private exchange worker stopped"))?
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) async fn author_debt_cached(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    debt: crate::node::channel::session_gap::AuthorDebt,
    mut budget: PageBudget,
) -> crate::error::Result<(bool, PageBudget)> {
    loop {
        let (outcome, returned) = native_with_archive(
            serving,
            room,
            epoch,
            peer,
            None,
            Some(debt),
            Some(budget),
            move |native| {
                page_upgrade(native, debt.upper.hash, |channel, owner, hash| {
                    channel.prepare_pending_private_cached(
                        &native.store,
                        owner,
                        hash,
                        crate::time::Ms((native.private.clock)()),
                    )
                })
            },
        )
        .await?;
        budget = returned;
        match outcome? {
            PageStep::Parked(_) => continue,
            PageStep::Done(saved) => return Ok((saved.cached == Some(true), budget)),
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) async fn author_debt_change(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    work: crate::node::channel::pending_upgrade::AuthorDebtWork,
) -> crate::error::Result<()> {
    loop {
        match native(serving, room, epoch, peer, move |native| {
            page_upgrade(native, work, |channel, owner, work| {
                channel.prepare_pending_author_debt(&native.store, owner, peer, work)
            })
        })
        .await?
        {
            PageStep::Parked(_) => continue,
            PageStep::Done(_) => return Ok(()),
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) async fn author_debt_split_point(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    debt: crate::node::channel::session_gap::AuthorDebt,
) -> crate::error::Result<Option<crate::node::channel::session_gap::AuthorPoint>> {
    let candidate = native(serving, room, epoch, peer, move |native| {
        let basis = native.shared.blocking_lock().scoped_debt_basis(
            &native.store,
            peer,
            debt.author,
            Some(debt.upper.at),
            None,
        )?;
        Ok(match basis.lower {
            crate::node::channel::session_gap::AuthorLower::Cached { point }
                if point.at > debt.lower.at() && point.at < debt.upper.at =>
            {
                Some(point)
            }
            _ => None,
        })
    })
    .await?;
    let Some(point) = candidate else {
        return Ok(None);
    };
    loop {
        let (result, _budget) = native_with_archive(
            serving,
            room,
            epoch,
            peer,
            None,
            Some(debt),
            None,
            move |native| {
                page_upgrade(native, point.hash, |channel, owner, hash| {
                    channel.prepare_pending_private_cached(
                        &native.store,
                        owner,
                        hash,
                        crate::time::Ms((native.private.clock)()),
                    )
                })
            },
        )
        .await?;
        match result? {
            PageStep::Parked(_) => continue,
            PageStep::Done(saved) => return Ok((saved.cached == Some(true)).then_some(point)),
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn receive_author_debt_page(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    ask: scoped::Ask,
    wire: Vec<u8>,
    debt: DebtPage,
    job: crate::node::history_budget::Job,
    charge: crate::node::history_budget::BufferCharge,
) -> crate::error::Result<ReceivedPage> {
    let (room, author) = (ask.room, ask.author);
    let (received, receipt_due) = receive_page_async(
        serving,
        peer,
        ask,
        wire,
        sessionstream::PAGE_RECORDS,
        None,
        Some((job, charge)),
        None,
        Some(debt),
    )
    .await?;
    if receipt_due {
        serving
            .holdings
            .scoped_policy_receipt_due(room, peer, serial, author);
    }
    serving.answered(room, peer);
    Ok(received)
}

pub(crate) async fn begin_gap_recovery(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    donor: Digest32,
    selector: [u8; 16],
    guard: crate::node::actor::history_demand::PrivateGuard,
) -> crate::error::Result<crate::node::history_demand::ScopedPrivatePlan> {
    native_with_archive(
        serving,
        room,
        epoch,
        donor,
        Some(ArchiveCapture {
            guard,
            plan: None,
            policy: std::cell::Cell::new(None),
        }),
        #[cfg(not(feature = "authority-candidate"))]
        None,
        None,
        move |native| {
            let mut plan = native.shared.blocking_lock().scoped_archive_plan(
                &native.store,
                donor,
                Some(selector),
            )?;
            let expected = plan
                .legacy_gap
                .ok_or(Error::Profile("legacy recovery marker missing"))?;
            let saved = native.upgrade(|channel, owner| {
                channel.prepare_pending_author_gap_recovery(
                    &native.store,
                    owner,
                    selector,
                    expected.generation,
                    plan.author,
                    None,
                    crate::time::Ms((native.private.clock)()),
                )
            })?;
            plan.legacy_gap = Some(
                saved
                    .author_gap
                    .ok_or(Error::Profile("legacy recovery marker not committed"))?,
            );
            Ok(plan)
        },
    )
    .await
    .and_then(|(plan, _budget)| plan)
}

pub(crate) async fn finish_gap_recovery(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    donor: Digest32,
    plan: crate::node::history_demand::ScopedPrivatePlan,
    reason: &str,
) -> crate::error::Result<()> {
    let Some(marker) = plan.legacy_gap else {
        return Ok(());
    };
    let reason = reason.to_owned();
    native(serving, room, epoch, donor, move |native| {
        native.upgrade(|channel, owner| {
            channel.prepare_pending_author_gap_recovery(
                &native.store,
                owner,
                marker.selector,
                marker.generation,
                plan.author,
                Some(reason),
                crate::time::Ms((native.private.clock)()),
            )
        })?;
        Ok(())
    })
    .await
}

#[allow(clippy::too_many_arguments)] // Preserve the saved capability and its owned byte/job admission.
pub(crate) async fn receive_archive(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    ask: scoped::Ask,
    wire: Vec<u8>,
    guard: crate::node::actor::history_demand::PrivateGuard,
    mut plan: crate::node::history_demand::PrivatePlan,
    bounds: crate::node::history_demand::Bounds,
    job: crate::node::history_budget::Job,
    charge: crate::node::history_budget::BufferCharge,
) -> crate::error::Result<(ReceivedPage, crate::node::history_demand::PrivatePlan)> {
    let captured = plan.scoped.ok_or(Error::StreamRefused(
        "unsupported private history request format",
    ))?;
    if ask.author != captured.author
        || ask.author_membership != captured.author_membership
        || !match (&ask.selection, captured.before) {
            (scoped::Selection::Before(actual), Some(expected)) => *actual == expected,
            (scoped::Selection::Newest, None) => true,
            _ => false,
        }
    {
        return Err(Error::StreamRefused("private archive selection changed"));
    }
    let (room, author) = (ask.room, ask.author);
    let (received, receipt_due) = receive_page_async(
        serving,
        peer,
        ask,
        wire,
        bounds.entries,
        Some(PageArchive {
            guard,
            plan: captured,
        }),
        Some((job, charge)),
        #[cfg(not(feature = "authority-candidate"))]
        None,
        #[cfg(not(feature = "authority-candidate"))]
        None,
    )
    .await?;
    if receipt_due {
        serving
            .holdings
            .scoped_policy_receipt_due(room, peer, serial, author);
    }
    if received.unopenable.is_none() && !received.unavailable {
        plan.inventory_done = true;
    }
    serving.answered(room, peer);
    Ok((received, plan))
}

pub(crate) async fn receive_push(
    serving: &Serving,
    peer: Digest32,
    serial: u64,
    push: scoped::Push,
) -> crate::error::Result<()> {
    let parsed = Control::read(&push.control)?;
    let (room, epoch, author) = (parsed.room, parsed.epoch, parsed.author);
    let permission = matches!(parsed.body, Body::State { .. } | Body::Denial { .. });
    native(serving, room, epoch, peer, move |native| {
        native.control(push.control)
    })
    .await?;
    if permission {
        // The acknowledgement is selected from the actual stored state, not the
        // untrusted revision or a decoded-but-uncommitted push.
        serving
            .holdings
            .scoped_policy_receipt_due(room, peer, serial, author);
    }
    if let Some(have) = push.have {
        receive_have(serving, peer, serial, have).await?;
    }
    serving.answered(room, peer);
    Ok(())
}
