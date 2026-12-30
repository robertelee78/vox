//! The private Session serve, off the actor (ruling (b), build order 6). A peer's Session-stream
//! ask is read and answered on the stream's own task: the room comes from the serving registry,
//! the node's Drive holders, secret-work lease and policy authority from what the actor last
//! published (`PrivateServing`). The author-scoped native serve keeps current policy ahead of
//! every record lookup, the original per-record verifier and expiry, and the room's existing
//! pending-write owner. An excluded recipient's own Denial is the one answer that reserves no
//! pending write (`denial_page`), so it waits on no private append; a relay ask from a peer its
//! author's exact state does not hold is refused the same way, before any private preparation
//! (`relay_authorized`). Every physical answer checks the exact original policy, removal
//! generation and keyring incarnation. Obsolete private frames are refused; public history is
//! independent. The actor's turn is never taken.

use super::*;
use crate::node::history_budget::{BufferCharge, Job, Lane};
use crate::node::history_stream::private::PrivateSink;
use crate::node::history_stream::Serving;
use crate::node::sessionstream::{self, scoped};

/// What the private serve needs of this node, published by the actor while it is unlocked
/// (`Node::publish_private_serving`): who its keyring trusts with Drive (its own records go
/// only to them) together with the exact keyring incarnation that set was derived from, the
/// secret-work lease lock and policy authority. The serve and its every physical write check
/// that incarnation is still the durable one; a newer one is never sampled in its place.
pub(crate) struct PrivateServing {
    pub(super) node: Digest32,
    pub(super) holders: BTreeSet<Digest32>,
    pub(super) trusted: BTreeSet<Digest32>,
    pub(super) incarnation: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    pub(super) secret_work: Arc<tokio::sync::RwLock<()>>,
    pub(super) authority: computer::ComputerAuthority,
    pub(super) clock: crate::time::MillisClock,
    #[cfg(feature = "authority-candidate")]
    pub(super) evidence: super::fence_admission::Local,
    pub(super) signer: std::sync::Weak<crate::atrest::vault::VaultRootSigner>,
    pub(super) ring: std::sync::Weak<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
}

impl Node {
    /// Publish the private serve's inputs; nothing while locked or without policy authority.
    pub(super) fn publish_private_serving(&mut self) {
        let private = self
            .profile
            .as_ref()
            .filter(|profile| profile.is_unlocked())
            .map(Profile::fingerprint)
            .zip(self.computer_authority())
            .map(|(node, authority)| {
                Arc::new(PrivateServing {
                    node,
                    holders: self.drive_holders(),
                    trusted: self.trust.trusted(),
                    incarnation: self.trust_incarnation,
                    secret_work: Arc::clone(&self.secret_work),
                    authority,
                    clock: Arc::clone(&self.millis_clock),
                    #[cfg(feature = "authority-candidate")]
                    evidence: super::fence_admission::Local::new(self),
                    signer: self
                        .profile
                        .as_ref()
                        .and_then(|p| p.signer_arc().ok())
                        .map(|s| Arc::downgrade(&s))
                        .unwrap_or_default(),
                    ring: self
                        .prekeys
                        .as_ref()
                        .map(Arc::downgrade)
                        .unwrap_or_default(),
                })
            });
        self.serving.set_private(private);
    }

    /// Where a connection's loop hands its private pages: this actor's native private admission
    /// (`private_loop_page`).
    pub(super) fn private_sink(&self) -> PrivateSink {
        let tx = self.net_tx.clone();
        Arc::new(move |page| {
            let tx = tx.clone();
            Box::pin(async move {
                let _ = tx.send(NetEvent::PrivateLoopPage(Box::new(page))).await;
            })
        })
    }
}

/// Read one revision-3 Session-stream exchange and answer it, or refuse it. Obsolete
/// global-cursor frames and unknown/denied author queries get the same generic refusal.
/// A static capability probe depends only on public room membership. A peer the published
/// keyring does not trust with Drive, asking its own author, is classified before any private
/// gate and answered by [`denial_page`]; one asking for another member's authorship is held
/// to that author's own Current state first ([`relay_authorized`]). A readable ask is its
/// connection's one loop exchange in the room (`Serving::place`, as a room-history Range is):
/// registered so a retirement ends it, waiting (`page`) and transmitting alike, and answered
/// patiently until its asker leaves.
/// Ending it drops whatever it holds then: its page, the page's charge and the encoded answer.
pub(super) async fn serve(
    net: &Arc<NodeNet>,
    serial: u64,
    peer: Digest32,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let unavailable = || Error::StreamRefused("private Session room unavailable");
    let serving = net.serving();
    let ask = match serving {
        Some(serving) => read_incoming(serving, &mut recv).await,
        None => Err(unavailable()),
    };
    let room = ask
        .as_ref()
        .map_or([0; 32], |(incoming, _)| incoming.room());
    let fence = crate::transport::stream_transport::Fence::new();
    let token = serving
        .filter(|_| ask.is_ok())
        .and_then(|serving| serving.begin(room, peer, serial, Arc::clone(&fence)));
    let answered = match (ask, serving, token) {
        (Err(error), _, _) => Err(error),
        (Ok((ask, input_charge)), Some(serving), Some(token))
            if serving.place(
                room,
                token,
                crate::node::history_stream::Place::Private {
                    have: matches!(&ask, Incoming::Have(_) | Incoming::Push { .. }),
                },
            ) =>
        {
            let left = send.stopped();
            let answer = async {
                match ask {
                    Incoming::Ask(mut ask) => {
                        let private = serving.private();
                        let excluded = private.clone().filter(|private| {
                            ask.author == private.node && !private.holders.contains(&peer)
                        });
                        let (served, store) = match excluded {
                            Some(private) => {
                                drop(input_charge);
                                denial_page(serving, private, peer, serial, ask).await?
                            }
                            None => {
                                // Another member's authorship is held to that author's own
                                // grants, never to this node's: a peer the author's Current
                                // state does not hold is refused before any private gate.
                                if let Some(private) =
                                    private.filter(|private| ask.author != private.node)
                                {
                                    relay_authorized(serving, private, peer, &ask).await?;
                                }
                                super::private_exchange::preprocess(
                                    serving, peer, serial, &mut ask,
                                )
                                .await?;
                                // The large receipt/Offer input has been consumed. Do not
                                // retain its admission while the native page admits work.
                                drop(input_charge);
                                scoped_page(serving, peer, ask).await?
                            }
                        };
                        sessionstream::answer_scoped(
                            &mut send,
                            served.page,
                            &store,
                            served.authority,
                            served.expiring,
                            served.charge,
                        )
                        .await
                    }
                    Incoming::Probe(probe) => {
                        drop(input_charge);
                        let (store, removal) = probe_authorized(serving, peer, probe).await?;
                        sessionstream::write_checked(
                            store.emission(),
                            || {
                                if crate::node::channel::governance::removal_generation(
                                    &store, &room,
                                )? != removal
                                {
                                    return Err(unavailable());
                                }
                                Ok(())
                            },
                            crate::transport::framing::write_frame(
                                &mut send,
                                &scoped::Probe::response(),
                            ),
                        )
                        .await?;
                        send.finish()
                            .map_err(|_| Error::Unreachable("private probe answer closed"))
                    }
                    Incoming::Have(have) => {
                        drop(input_charge);
                        if super::private_exchange::receive_have(serving, peer, serial, have)
                            .await?
                        {
                            crate::transport::framing::write_frame(
                                &mut send,
                                &scoped::Push::settled_response(),
                            )
                            .await?;
                        }
                        send.finish()
                            .map_err(|_| Error::Unreachable("private Have answer closed"))
                    }
                    Incoming::Push { push, .. } => {
                        super::private_exchange::receive_push(serving, peer, serial, push).await?;
                        drop(input_charge);
                        // This only settles the submitted stream. The sender still needs
                        // the recipient's explicit stored-policy/key receipt before Have.
                        crate::transport::framing::write_frame(
                            &mut send,
                            &scoped::Push::settled_response(),
                        )
                        .await?;
                        send.finish()
                            .map_err(|_| Error::Unreachable("private control push closed"))
                    }
                }
            };
            tokio::select! {
                biased;
                () = fence.retired() => Err(unavailable()),
                _ = left => Err(Error::Unreachable("private Session asker left")),
                answered = answer => answered,
            }
        }
        _ => Err(unavailable()),
    };
    match answered {
        Ok(()) => drop(recv),
        Err(_) => crate::transport::streams::refuse(&mut send, &mut recv),
    }
    if let (Some(serving), Some(token)) = (serving, token) {
        serving.end(room, token);
    }
}

enum Incoming {
    Probe(scoped::Probe),
    Ask(scoped::Ask),
    Have(scoped::Have),
    Push { room: Digest32, push: scoped::Push },
}

/// Reserve the entire bounded input envelope before the first large allocation.
/// Essential-control admission is separate from native page jobs; its headroom
/// also permits a receipt to finish while other inputs are waiting for capacity.
/// No room ownership or secret-work lease is held during the network read.
async fn read_incoming(
    serving: &Serving,
    recv: &mut quinn::RecvStream,
) -> crate::error::Result<(Incoming, BufferCharge)> {
    const MAX_INPUT: usize =
        crate::node::channel::private_policy::MAX_CONTROL + sessionstream::PAGE_OVERHEAD;
    const INPUT_ENVELOPE: usize = 4 * MAX_INPUT;
    let node = serving.private().ok_or(Error::AtRestLocked)?.node;
    let charge = loop {
        let job = serving.budget.admit_job(node, Lane::Control).await;
        match job.reserve_or_pressure_with_headroom(INPUT_ENVELOPE, sessionstream::PAGE_ENVELOPE) {
            Ok(charge) => break charge,
            Err(Error::HistoryCapacity(pressure)) => {
                drop(job);
                pressure.released().await;
            }
            Err(error) => return Err(error),
        }
    };
    // read_frame preserves the native FRAME_PATIENCE for the length and body.
    let wire = crate::transport::framing::read_frame(recv, MAX_INPUT)
        .await?
        .ok_or(Error::MalformedBundle("private Session ask missing"))?;
    let mut d = crate::cbor::Decoder::new(&wire);
    let incoming = match (d.array()?, d.uint()?) {
        (3, 3) => scoped::Probe::read(&wire).map(Incoming::Probe),
        (10, 3) => scoped::Ask::read(&wire).map(Incoming::Ask),
        (7, 3) => scoped::Have::read(&wire).map(Incoming::Have),
        (4, 3) => {
            let push = scoped::Push::read(&wire)?;
            let room = crate::node::channel::private_policy::Control::read(&push.control)?.room;
            Ok(Incoming::Push { room, push })
        }
        _ => Err(Error::StreamRefused("obsolete private protocol")),
    }?;
    Ok((incoming, charge))
}

impl Incoming {
    fn room(&self) -> Digest32 {
        match self {
            Self::Probe(probe) => probe.room,
            Self::Ask(ask) => ask.room,
            Self::Have(have) => have.room,
            Self::Push { room, .. } => *room,
        }
    }
}

async fn probe_authorized(
    serving: &Serving,
    peer: Digest32,
    probe: scoped::Probe,
) -> crate::error::Result<(Arc<crate::node::store::Store>, u64)> {
    let refused = || Error::StreamRefused("private Session room unavailable");
    let entry = serving.room(&probe.room).ok_or_else(refused)?;
    let (Some(cell), Some(shared), Some(store)) = (
        entry.snapshot.upgrade(),
        entry.channel.upgrade(),
        entry.store.upgrade(),
    ) else {
        return Err(refused());
    };
    let node = cell
        .current()
        .filter(|snapshot| snapshot.epoch() == probe.epoch)
        .ok_or_else(refused)?
        .me();
    let job = serving.budget.admit_job(node, Lane::Live).await;
    let worker = Arc::clone(&store);
    let removal = tokio::task::spawn_blocking(move || {
        let _job = job;
        shared
            .blocking_lock()
            .prepare_scoped_probe(&worker, probe.room, probe.epoch, &peer)
    })
    .await
    .map_err(|_| Error::StreamRefused("private probe worker stopped"))??;
    Ok((store, removal))
}

/// The edge a native private step that could not run now resumes on (the room's publication
/// released, a policy transition ended, the room's next publication), subscribed before the
/// attempt it lets go of.
pub(crate) type Released = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// The native authorization and expiry travel with their exact prepared bytes.
pub(super) struct ScopedServed {
    pub(super) page: scoped::Page,
    pub(super) authority: sessionstream::Authority,
    pub(super) expiring: Option<sessionstream::Expiring>,
    pub(super) charge: BufferCharge,
}

/// The caller first processes receipt/Offer metadata through private_exchange;
/// the native preparation refuses an unprocessed ask instead of dropping it.
pub(super) async fn scoped_page(
    serving: &Serving,
    peer: Digest32,
    mut ask: scoped::Ask,
) -> crate::error::Result<(ScopedServed, Arc<crate::node::store::Store>)> {
    let lane = match ask.selection {
        scoped::Selection::Policy | scoped::Selection::Current { .. } => Lane::Live,
        _ => Lane::Archive,
    };
    loop {
        let node = serving.private().ok_or(Error::AtRestLocked)?.node;
        let job = serving.budget.admit_job(node, lane).await;
        let mut work = match job.reserve_or_pressure(sessionstream::CURRENT_PAGE_ENVELOPE) {
            Ok(work) => work,
            Err(Error::HistoryCapacity(pressure)) => {
                drop(job);
                pressure.released().await;
                continue;
            }
            Err(error) => return Err(error),
        };
        let page_charge = work
            .split_off(sessionstream::PAGE_ENVELOPE)
            .ok_or(Error::Profile(
                "private scoped page reservation is too small",
            ))?;
        match native(
            serving,
            peer,
            (ask.room, ask.epoch),
            (ask, page_charge),
            (job, work),
        )
        .await?
        {
            Ran::Saved(mut saved, store, trust) => {
                let served = saved
                    .scoped_page
                    .take()
                    .ok_or(Error::Profile("native scoped page receipt missing"))?;
                return Ok((
                    ScopedServed {
                        page: served.page,
                        authority: sessionstream::Authority {
                            removal: served.removal_generation,
                            trust,
                            author_policy: Some(served.policy_stamp),
                        },
                        expiring: served.expiring,
                        charge: served.charge,
                    },
                    store,
                ));
            }
            Ran::Held(released, back) => {
                ask = back;
                released.await;
            }
        }
    }
}

/// An excluded recipient's own original Denial: the one answer a peer this node's published
/// keyring does not trust with Drive receives from its own author. A public-membership read
/// with no private exchange and no pending write, it waits on no private append. The published
/// holders that classified the peer ([`serve`]) fence it with their exact keyring incarnation;
/// the Computer policy lease, the secret-work read lease, the budget and the emission fence are
/// the scoped page's.
pub(super) async fn denial_page(
    serving: &Serving,
    private: Arc<PrivateServing>,
    peer: Digest32,
    serial: u64,
    ask: scoped::Ask,
) -> crate::error::Result<(ScopedServed, Arc<crate::node::store::Store>)> {
    // A member without Drive cannot make Session preparation, rotation or lifecycle work
    // observable through a private-query wait or refusal: a wrong-shaped ask is refused at once.
    if !matches!(ask.selection, scoped::Selection::Policy)
        || !ask.held.is_empty()
        || ask.offer.is_some()
        || ask.unopenable.is_some()
    {
        return Err(Error::StreamRefused("private author unavailable"));
    }
    let refused = || Error::StreamRefused("private Session room unavailable");
    let entry = serving.room(&ask.room).ok_or_else(refused)?;
    let (Some(cell), Some(shared), Some(store)) = (
        entry.snapshot.upgrade(),
        entry.channel.upgrade(),
        entry.store.upgrade(),
    ) else {
        return Err(refused());
    };
    if cell
        .current()
        .is_none_or(|snapshot| snapshot.epoch() != ask.epoch)
    {
        return Err(refused());
    }
    let (room, author, author_membership, policy) =
        (ask.room, ask.author, ask.author_membership, ask.policy);
    let page = loop {
        let job = serving.budget.admit_job(private.node, Lane::Live).await;
        let mut work = match job.reserve_or_pressure(sessionstream::CURRENT_PAGE_ENVELOPE) {
            Ok(work) => work,
            Err(Error::HistoryCapacity(pressure)) => {
                drop(job);
                pressure.released().await;
                continue;
            }
            Err(error) => return Err(error),
        };
        let page_charge = work
            .split_off(sessionstream::PAGE_ENVELOPE)
            .ok_or(Error::Profile(
                "private scoped page reservation is too small",
            ))?;
        let lease = Arc::clone(&private.secret_work)
            .try_read_owned()
            .map_err(|_| Error::AtRestLocked)?;
        // The Computer policy lease is public permission work: its wait stays.
        let publication = match private.authority.try_acquire_publication()? {
            Some(publication) => publication,
            None => {
                let released = private.authority.publication_released();
                drop((lease, job, work, page_charge));
                released.await;
                continue;
            }
        };
        let (nonce, authority) = (private.incarnation, private.authority.clone());
        let worker = Arc::clone(&store);
        let room_lock = Arc::clone(&shared);
        let step = tokio::task::spawn_blocking(move || {
            let (_lease, _publication, _work, _job) = (lease, publication, work, job);
            // The incarnation the published holders were derived from, before and after.
            let current = || -> crate::error::Result<()> {
                if !authority.current()
                    || worker.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                        crate::node::trust::TRUST_META_KEY,
                    )? != nonce
                {
                    return Err(Error::StreamRefused(
                        "private authority changed or request expired",
                    ));
                }
                Ok(())
            };
            current()?;
            // Only the public capture holds the room's lock; the verifier runs off it.
            let facts = room_lock.blocking_lock().capture_scoped_facts(
                &worker,
                room,
                ask.epoch,
                &peer,
                author,
                author_membership,
            )?;
            let page = facts.denial(&worker, ask, peer, page_charge)?;
            current()?;
            Ok(page)
        })
        .await;
        match step {
            Ok(Ok(page)) => break page,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(Error::StreamRefused("private disk worker stopped")),
        }
    };
    let served = ScopedServed {
        page: page.page,
        authority: sessionstream::Authority {
            removal: page.removal_generation,
            trust: private.incarnation,
            author_policy: Some(page.policy_stamp),
        },
        expiring: page.expiring,
        charge: page.charge,
    };
    serving.holdings.scoped_acknowledged_policy(
        room,
        peer,
        serial,
        author,
        author_membership,
        policy,
    );
    serving.answered(room, peer);
    Ok((served, store))
}

/// Another member's authorship: the ask takes the private write path only if the author's exact
/// Current state holds this node as carrier and `peer` as recipient now. The public room facts
/// are captured under the room lock ([`ChannelState::capture_scoped_facts`]) and that state is
/// verified off it with the checks `serve_scoped` makes before any inventory lookup, so a
/// refused ask has reserved no pending write and waited on no private publication; an admitted
/// one takes the unchanged write path, which verifies everything again. The published
/// incarnation fences both reads. The Computer policy lease, the secret-work read lease and the
/// budget are the denial page's; there is no page to reserve for.
pub(super) async fn relay_authorized(
    serving: &Serving,
    private: Arc<PrivateServing>,
    peer: Digest32,
    ask: &scoped::Ask,
) -> crate::error::Result<()> {
    let refused = || Error::StreamRefused("private Session room unavailable");
    let entry = serving.room(&ask.room).ok_or_else(refused)?;
    let (Some(cell), Some(shared), Some(store)) = (
        entry.snapshot.upgrade(),
        entry.channel.upgrade(),
        entry.store.upgrade(),
    ) else {
        return Err(refused());
    };
    if cell
        .current()
        .is_none_or(|snapshot| snapshot.epoch() != ask.epoch)
    {
        return Err(refused());
    }
    let (room, epoch, author, author_membership) =
        (ask.room, ask.epoch, ask.author, ask.author_membership);
    loop {
        let job = serving.budget.admit_job(private.node, Lane::Live).await;
        let lease = Arc::clone(&private.secret_work)
            .try_read_owned()
            .map_err(|_| Error::AtRestLocked)?;
        // The Computer policy lease is public permission work: its wait stays.
        let publication = match private.authority.try_acquire_publication()? {
            Some(publication) => publication,
            None => {
                let released = private.authority.publication_released();
                drop((lease, job));
                released.await;
                continue;
            }
        };
        let (nonce, authority) = (private.incarnation, private.authority.clone());
        let worker = Arc::clone(&store);
        let room_lock = Arc::clone(&shared);
        let authorized = tokio::task::spawn_blocking(move || {
            let (_lease, _publication, _job) = (lease, publication, job);
            // The incarnation the published serving was derived from, before and after.
            let current = || -> crate::error::Result<()> {
                if !authority.current()
                    || worker.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                        crate::node::trust::TRUST_META_KEY,
                    )? != nonce
                {
                    return Err(Error::StreamRefused(
                        "private authority changed or request expired",
                    ));
                }
                Ok(())
            };
            current()?;
            // Only the public capture holds the room's lock; the verifier runs off it.
            let facts = room_lock.blocking_lock().capture_scoped_facts(
                &worker,
                room,
                epoch,
                &peer,
                author,
                author_membership,
            )?;
            facts.relay_holder(&worker, author, peer)?;
            current()
        })
        .await;
        match authorized {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(Error::StreamRefused("private disk worker stopped")),
        }
    }
}

/// A native step's result, or that it cannot run now: the room's publication is held, or the
/// room cannot decide the peer. It resumes on that edge, with a page's ask given back.
// A transient step result consumed at once; `Saved` is the common outcome, so boxing it would
// allocate on every served page.
#[allow(clippy::large_enum_variant)]
enum Ran {
    Saved(
        crate::node::channel::pending_upgrade::Saved,
        Arc<crate::node::store::Store>,
        Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    ),
    Held(Released, scoped::Ask),
}

/// The native private step for `peer` in `room`, with every serve check: the room's publication,
/// the secret-work lease, the trust incarnation of the
/// published holders before and after, and the unchanged native preparation, run off the
/// room's lock. The step holds the policy publication lease and the room's pending-write
/// ownership and installs. It also returns the store and keyring incarnation for physical writes.
async fn native(
    serving: &Serving,
    peer: Digest32,
    (room, epoch): (Digest32, u64),
    (ask, page_charge): (scoped::Ask, BufferCharge),
    (job, charge): (Job, BufferCharge),
) -> crate::error::Result<Ran> {
    let refused = || Error::StreamRefused("private Session room unavailable");
    let private = serving.private().ok_or(Error::AtRestLocked)?;
    let entry = serving.room(&room).ok_or_else(refused)?;
    let (Some(cell), Some(shared), Some(store)) = (
        entry.snapshot.upgrade(),
        entry.channel.upgrade(),
        entry.store.upgrade(),
    ) else {
        return Err(refused());
    };
    // Check room existence and epoch here; native preparation checks membership and policy.
    if cell
        .current()
        .is_none_or(|snapshot| snapshot.epoch() != epoch)
    {
        return Err(refused());
    }
    let lease = Arc::clone(&private.secret_work)
        .try_read_owned()
        .map_err(|_| Error::AtRestLocked)?;
    let publication = match private.authority.try_acquire_publication()? {
        Some(publication) => publication,
        None => {
            return Ok(Ran::Held(private.authority.publication_released(), ask));
        }
    };
    // The incarnation the published holders were derived from, never a newer durable one.
    let (holders, nonce, authority) = (
        private.holders.clone(),
        private.incarnation,
        private.authority.clone(),
    );
    let clock = Arc::clone(&private.clock);
    let worker = Arc::clone(&store);
    let room_id = room;
    let ran = tokio::task::spawn_blocking(move || -> crate::error::Result<Ran> {
        let (_lease, _publication, _charge, _job) = (lease, publication, charge, job);
        let store = worker;
        // The trust incarnation the holders were derived from and the policy the serve began
        // under, at each physical step.
        let current = || -> crate::error::Result<()> {
            if !authority.current()
                || store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )? != nonce
            {
                return Err(Error::StreamRefused(
                    "private authority changed or request expired",
                ));
            }
            Ok(())
        };
        current()?;
        let owner = Arc::new(());
        let pending = {
            let mut room = shared.blocking_lock();
            room.observe_retention_now(&store, clock())?;
            let released = room.history_publication_wake();
            if room.authored_save_waits() || room.history_publication_busy(&store)? {
                return Ok(Ran::Held(released, ask));
            }
            room.prepare_pending_scoped_private_page(
                &store,
                Arc::clone(&owner),
                ask,
                peer,
                &holders,
                page_charge,
            )?
        };
        // The native run, off the room's lock, as the native owner runs it.
        let mut completed = pending.run(&store);
        if completed.result.is_ok() {
            if let Err(error) = current() {
                completed.result = Err(error);
            }
        }
        let mut room = shared.blocking_lock();
        let saved = room.finish_pending_private_upgrade(completed);
        room.release_pending_text(&owner, false);
        drop(room);
        let saved = saved?;
        let mut saved = saved;
        if let Some(scoped) = saved
            .scoped_page
            .as_mut()
            .filter(|served| matches!(served.ask.selection, scoped::Selection::Current { .. }))
        {
            store.with_publication_fence(|| {
                current()?;
                let signer = private.signer.upgrade().ok_or(Error::AtRestLocked)?;
                let locks = crate::node::pending_lock::PendingLocks::load(&store, signer.as_ref())?;
                if locks.for_room(&room_id).next().is_some() {
                    return Err(Error::StreamRefused("current Session publication paused"));
                }
                if store.get_segment_nonce(
                    &room_id,
                    crate::atrest::store::SegmentKind::PrivateControl,
                    scoped.policy_stamp.id,
                )? != Some(scoped.policy_stamp.nonce)
                {
                    return Err(Error::StreamRefused("private author policy changed"));
                }
                scoped.page.sign_current(&scoped.ask, peer, signer.as_ref())
            })?;
        }
        Ok(Ran::Saved(saved, Arc::clone(&store), nonce))
    })
    .await
    .map_err(|_| Error::StreamRefused("private disk worker stopped"))??;
    Ok(ran)
}
