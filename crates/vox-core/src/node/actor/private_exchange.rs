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

struct Native {
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    archive: Option<ArchiveCapture>,
    removal: u64,
    shared: SharedChannel,
    store: Arc<Store>,
    private: Arc<PrivateServing>,
    signer: Arc<crate::atrest::vault::VaultRootSigner>,
}

impl Native {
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

    fn key(&self, work: pending_package::Work) -> crate::error::Result<pending_package::Saved> {
        self.current()?;
        let owner = Arc::new(());
        let pending = self.shared.blocking_lock().prepare_pending_package(
            &self.store,
            Arc::clone(&owner),
            work,
        )?;
        let completed = pending.run_guarded(
            &self.store,
            self.signer.as_ref(),
            crate::time::Ms((self.private.clock)()),
            |batch| self.check(batch),
        );
        let result = self
            .shared
            .blocking_lock()
            .finish_pending_package(&self.store, completed);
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
    native_with_archive(serving, room, epoch, peer, None, None, work).await
}

async fn native_with_archive<T: Send + 'static>(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    archive: Option<ArchiveCapture>,
    mut carried: Option<(
        crate::node::history_budget::Job,
        crate::node::history_budget::BufferCharge,
    )>,
    work: impl FnOnce(&Native) -> crate::error::Result<T> + Send + 'static,
) -> crate::error::Result<T> {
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
    let result = tokio::task::spawn_blocking(move || -> crate::error::Result<T> {
        let (_lease, _publication, _job, _charge) = (lease, publication, job, charge);
        context.current()?;
        let result = work(&context)?;
        context.current()?;
        Ok(result)
    })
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
}

pub(crate) async fn outgoing(
    serving: &Serving,
    room: Digest32,
    epoch: u64,
    peer: Digest32,
    after: Option<Digest32>,
    delivery_after: Option<(Digest32, u64)>,
) -> crate::error::Result<OutgoingPage> {
    native(serving, room, epoch, peer, move |native| {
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
            let deliveries = if row.have.is_some() {
                let after = delivery_after
                    .filter(|(author, _)| *author == row.author)
                    .map(|(_, at)| at);
                let mut deliveries = native.shared.blocking_lock().scoped_delivery_originals(
                    &native.store,
                    None,
                    row.author,
                    peer,
                    after,
                    native.private.incarnation,
                    native.removal,
                )?;
                if deliveries.cleanup {
                    // A normal directory read must not compete with Session writes.
                    // Only actual retirement acquires the writer; reselect under the
                    // room lock after acquiring it, never reuse a stale permission view.
                    let batch = native.store.batch()?;
                    let channel = native.shared.try_lock().map_err(|_| {
                        Error::Profile("private room is busy; retry this operation")
                    })?;
                    deliveries = channel.scoped_delivery_originals(
                        &native.store,
                        Some(batch),
                        row.author,
                        peer,
                        after,
                        native.private.incarnation,
                        native.removal,
                    )?;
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
        Ok(OutgoingPage {
            rows,
            next: selected.next,
            delivery_after: delivery_next,
        })
    })
    .await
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

fn receive_page_native(
    native: &Native,
    ask: scoped::Ask,
    wire: Vec<u8>,
    quota: usize,
) -> crate::error::Result<(ReceivedPage, bool)> {
    let (room, epoch, author, peer) = (ask.room, ask.epoch, ask.author, native.peer);
    let page = scoped::Page::read(&ask, &wire)?;
    if page.records.len() > quota {
        return Err(Error::SizeLimitExceeded("private archive page quota"));
    }
    if native.shared.blocking_lock().scoped_membership(author) != Some(ask.author_membership) {
        return Err(Error::StreamRefused("private author membership changed"));
    }
    if matches!(ask.selection, scoped::Selection::Current { .. }) {
        let key = native.shared.blocking_lock().scoped_author_key(author)?;
        page.verify_current(&ask, native.private.node, &key)?;
    }
    if let Some(policy) = &page.policy {
        native.control(policy.clone())?;
    }
    #[cfg(feature = "authority-candidate")]
    if matches!(ask.selection, scoped::Selection::Current { .. }) && !page.sources.is_empty() {
        let membership = native.shared.blocking_lock().scoped_own_membership();
        let head = page
            .head
            .as_deref()
            .copied()
            .ok_or(Error::StreamRefused("current Session source head missing"))?;
        native.upgrade(|channel, owner| {
            channel.prepare_pending_current_sources(
                &native.store,
                owner,
                author,
                membership,
                head,
                &page.sources,
                native.private.incarnation,
                &[],
                crate::time::Ms((native.private.clock)()),
            )
        })?;
    }
    let mut unopenable = None;
    let mut skipped = std::collections::BTreeSet::new();
    let mut offered_generations = Vec::new();
    for wire in page.deliveries {
        let parsed = Control::read(&wire)?;
        let Body::Delivery {
            recipient, mark, ..
        } = &parsed.body
        else {
            return Err(Error::MalformedBundle("private page Delivery kind"));
        };
        let generation = mark.generation;
        let ours = *recipient == native.private.node;
        native.control(wire)?;
        if !ours {
            continue;
        }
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
        let original_hash = control.hash();
        let saved = match native.key(pending_package::Work::PrivateOpen {
            control,
            carrier: peer,
            authority: native.private.incarnation,
            ring: native.private.ring.upgrade().ok_or(Error::AtRestLocked)?,
            trusted: native.private.trusted.clone(),
        }) {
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
        let saved = match saved {
            pending_package::Saved::OpenedPrivate {
                control,
                carrier,
                authority,
                skdm,
            } => native.key(pending_package::Work::PrivateInstall {
                control,
                carrier,
                authority,
                skdm,
            })?,
            saved => saved,
        };
        match saved {
            pending_package::Saved::PrivateHeld => offered_generations.push(generation),
            pending_package::Saved::PrivateUnopenable {
                generation,
                original,
                ..
            } => {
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
    if unopenable.is_some() {
        let receipt_due = native
            .shared
            .blocking_lock()
            .scoped_policy(&native.store, author)?
            .is_some_and(|state| state.control.revision != ask.policy);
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
            },
            receipt_due,
        ));
    }
    // Authorize the entire page before applying its first body. Legacy records
    // retain their unchanged public-floor and continuity checks in native Check.
    let mut scanned = None;
    let mut missing_keys = false;
    for (wire, floor) in page.records.iter().zip(&page.floors) {
        let record = crate::node::sessionstream::Record::read(wire)?;
        let permission = native.shared.blocking_lock().scoped_record_permission(
            &native.store,
            author,
            peer,
            &record,
        )?;
        if matches!(
            (permission, floor),
            (crate::node::channel::private_policy::Permission::Refused, _)
                | (
                    crate::node::channel::private_policy::Permission::Permitted,
                    Some(_)
                )
                | (
                    crate::node::channel::private_policy::Permission::LegacyVerifierRequired,
                    None
                )
        ) {
            return Err(Error::StreamRefused("private record policy marker differs"));
        }
        let current_floor = if matches!(ask.selection, scoped::Selection::Current { .. }) {
            *floor
        } else {
            None
        };
        let checked = native.upgrade(|channel, owner| {
            channel.prepare_pending_private_check(
                &native.store,
                owner,
                wire.clone(),
                current_floor,
                crate::time::Ms((native.private.clock)()),
            )
        })?;
        if !checked.record_authorized() {
            return Err(Error::StreamRefused("private record unavailable"));
        }
        let coordinate = scoped::Coordinate::of(&record);
        scanned = Some(scanned.map_or(coordinate, |old: scoped::Coordinate| old.max(coordinate)));
        if author != native.private.node
            && !native
                .shared
                .blocking_lock()
                .scoped_holds_drive_generation(author, coordinate.generation)
        {
            skipped.insert(coordinate.generation);
            missing_keys = true;
        }
    }
    let mut latest = None;
    for wire in page.records {
        let record = crate::node::sessionstream::Record::read(&wire)?;
        let coordinate = scoped::Coordinate::of(&record);
        if skipped.contains(&coordinate.generation) {
            continue;
        }
        let hash = record.hash();
        native.upgrade(|channel, owner| {
            channel.prepare_pending_private_record(
                &native.store,
                owner,
                wire,
                crate::time::Ms((native.private.clock)()),
                Some(native.private.incarnation),
            )
        })?;
        let retained = native.upgrade(|channel, owner| {
            channel.prepare_pending_private_cached(
                &native.store,
                owner,
                hash,
                crate::time::Ms((native.private.clock)()),
            )
        })?;
        if retained.cached != Some(true) {
            return Err(Error::StreamRefused(
                "private record is not durably available",
            ));
        }
        latest = Some(latest.map_or(coordinate, |old: scoped::Coordinate| old.max(coordinate)));
    }
    let receipt_due = native
        .shared
        .blocking_lock()
        .scoped_policy(&native.store, author)?
        .is_some_and(|state| state.control.revision != ask.policy);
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
) -> crate::error::Result<ReceivedPage> {
    let (room, epoch, author) = (ask.room, ask.epoch, ask.author);
    let (received, receipt_due) = native(serving, room, epoch, peer, move |native| {
        receive_page_native(native, ask, wire, sessionstream::PAGE_RECORDS)
    })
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
    let (room, epoch, author) = (ask.room, ask.epoch, ask.author);
    let (received, receipt_due) = native_with_archive(
        serving,
        room,
        epoch,
        peer,
        Some(ArchiveCapture {
            guard,
            plan: Some(captured),
            policy: std::cell::Cell::new(None),
        }),
        Some((job, charge)),
        move |native| receive_page_native(native, ask, wire, bounds.entries),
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
