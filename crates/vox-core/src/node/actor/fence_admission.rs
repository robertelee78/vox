//! Bounded optional evidence exchange. The actor supplies the same unlocked lifetime
//! as Session service. A promoted envelope is not a read grant or a history cursor.

use super::{
    ChannelDetail, ChannelState, Digest32, NetEvent, Node, NodeNet, NodeView, PrekeyRing,
    PrivateServing, ServedRoom, Store, VoxConnection,
};
use crate::error::{Error, Result};
use crate::node::channel::fence_store::Pin;
use crate::node::fence_post::{Evidence, Subject};
use crate::node::fencestream::{self, Answer, Ask, Query};
use crate::node::history_budget::Lane;
use crate::node::history_stream::{self, fence, pull::Connection, Place, Serving};
use crate::time::{Clock, Ms};
use std::sync::Arc;

mod refresh;
pub(super) use refresh::refresh;
mod verify;

pub(super) struct Local {
    ring: Option<Arc<tokio::sync::Mutex<PrekeyRing>>>,
    clock: Clock,
    events: tokio::sync::mpsc::Sender<NetEvent>,
    frontier: Arc<history_stream::pull::Frontier>,
    view: tokio::sync::watch::Receiver<NodeView>,
    cache: std::collections::BTreeMap<
        Digest32,
        std::sync::Weak<std::sync::Mutex<crate::node::channel::AuthorityPublication>>,
    >,
}

impl PrivateServing {
    pub(crate) fn forget_original_proofs(&self, room: Option<Digest32>) {
        self.evidence.frontier.forget_original_proofs(room);
    }

    pub(crate) async fn original_proofs_ready(&self, room: Digest32) -> Result<()> {
        self.evidence
            .events
            .send(NetEvent::FenceReceived { room })
            .await
            .map_err(|_| Error::AtRestLocked)
    }
}

impl Local {
    pub(super) fn new(node: &Node) -> Self {
        Self {
            ring: node.prekeys.clone(),
            clock: Arc::clone(&node.clock),
            events: node.net_tx.clone(),
            frontier: Arc::clone(&node.history_frontier),
            view: node.view_tx.subscribe(),
            cache: node.fence_authority_cache(),
        }
    }

    fn reads(&self, author: &Digest32) -> bool {
        self.view
            .borrow()
            .trusted
            .binary_search_by_key(author, |(id, _)| *id)
            .is_ok()
    }
}

impl Node {
    pub(super) fn schedule_changed_fences(&mut self, view: &NodeView) {
        let changed = {
            let last = self.view_tx.borrow();
            let trust_changed = last.trusted != view.trusted;
            view.open_channels
                .iter()
                .filter_map(|room| {
                    let previous = last
                        .open_channels
                        .iter()
                        .find(|r| r.channel_id == room.channel_id);
                    let authorization = trust_changed
                        || previous.is_none_or(|old| {
                            old.history_instance != room.history_instance
                                || old.epoch != room.epoch
                                || old.trust_reconciled_through != room.trust_reconciled_through
                                || old.removal_generation != room.removal_generation
                                || old.members != room.members
                                || old.frozen != room.frozen
                                || old.member_consent != room.member_consent
                                || old.consenting != room.consenting
                                || old.withdrawn != room.withdrawn
                        });
                    let changed = authorization
                        || previous.is_some_and(|old| {
                            old.governance_revision != room.governance_revision
                                || old.own_controls != room.own_controls
                                || old.key_generations != room.key_generations
                                || old.key_packages_pending && !room.key_packages_pending
                                || old.received_key_generations != room.received_key_generations
                                || old.projection_failure.is_some()
                                    && room.projection_failure.is_none()
                        });
                    changed.then_some((room.channel_id, authorization))
                })
                .collect::<Vec<_>>()
        };
        for (room, authorization) in changed {
            if authorization {
                self.history_frontier.forget_original_proofs(Some(room));
            }
            if let Some(identity) = view.identity.as_ref().filter(|_| authorization) {
                fence::changed(identity.fingerprint, room);
            }
            self.schedule_fence_publication(room);
        }
    }

    pub(super) fn fence_transfers(&self, room: &ChannelDetail) -> String {
        let mut supported = 0;
        let mut unsupported = 0;
        let mut pending = 0;
        let mut admitted = 0u64;
        let mut relayed_authorities = 0u64;
        let mut relayed_senders = 0u64;
        let mut discoveries = 0u64;
        let mut pages = 0u64;
        let mut bytes = 0u64;
        let mut waits = String::new();
        let me = self.profile.as_ref().map(|profile| profile.fingerprint());
        let label = |id: &Digest32| {
            if Some(*id) == me {
                "this node".to_owned()
            } else {
                room.members
                    .iter()
                    .filter(|member| Some(**member) != me)
                    .position(|member| member == id)
                    .map_or_else(
                        || "another member".to_owned(),
                        |i| format!("Peer {}", i + 1),
                    )
            }
        };
        if let Some(net) = &self.net {
            for peer in &room.members {
                // A simultaneous dial can replace a connection immediately after
                // admission. Count completed work for this peer, not its socket.
                crate::node::status::SyncBook::with_existing(
                    &self.sync_book,
                    room.channel_id,
                    *peer,
                    |port| {
                        let totals = port.evidence;
                        admitted = admitted.saturating_add(totals.admitted);
                        relayed_authorities =
                            relayed_authorities.saturating_add(totals.relayed_authorities);
                        relayed_senders = relayed_senders.saturating_add(totals.relayed_senders);
                        discoveries = discoveries.saturating_add(totals.discoveries);
                        pages = pages.saturating_add(totals.pages);
                        bytes = bytes.saturating_add(totals.received_bytes);
                    },
                );
                let Some(conn) = net.manager().existing(peer) else {
                    continue;
                };
                let Some(status) = fence::status(conn.serial(), room.channel_id) else {
                    continue;
                };
                match status.support {
                    Some(true) => supported += 1,
                    Some(false) => unsupported += 1,
                    None => {}
                }
                pending += usize::from(status.pending);
                if let Some(reason) = status.probe_failure {
                    waits.push_str(&format!("\n{} capability: {reason}", label(peer)));
                }
                if let Some((asked_room, reason)) = status.inbound_probe_failure {
                    waits.push_str(&format!(
                        "\n{} first inbound capability refusal ({}): {reason}",
                        label(peer),
                        if asked_room == room.channel_id {
                            "this room"
                        } else {
                            "another room"
                        },
                    ));
                }
                if let Some(outcome) = status.last_outcome {
                    waits.push_str(&format!(
                        "\n{} last evidence outcome: {outcome}",
                        label(peer)
                    ));
                }
                if let Some(reason) = status.failure {
                    let subject = match status.failed_subject {
                        Some(Subject::Authority(signer)) => {
                            format!("administrative proof signed by {}", label(&signer))
                        }
                        Some(Subject::AuthorityFor { signer, recipient }) => format!(
                            "administrative proof signed by {} for {}",
                            label(&signer),
                            label(&recipient),
                        ),
                        Some(Subject::Sender { sender, recipient }) => format!(
                            "sender proof from {} for {}",
                            label(&sender),
                            label(&recipient),
                        ),
                        None => "no single proof selected".to_owned(),
                    };
                    waits.push_str(&format!(
                        "\n{} last evidence wait at {} ({subject}; transfers pending={}): {reason}",
                        label(peer),
                        status.failed_stage.unwrap_or("unknown stage"),
                        status.pending,
                    ));
                }
                if let Some(reason) = status.serving_failure {
                    waits.push_str(&format!(
                        "\n{} last provider wait on this node: {reason}",
                        label(peer),
                    ));
                }
            }
        }
        let mut report = format!("connected peers: {supported} supported, {unsupported} unsupported, {pending} with transfers pending; {admitted} artifacts received from current members since node start; via other holders: {relayed_authorities} authority proofs, {relayed_senders} sealed sender proofs; {discoveries} discovery requests, {pages} pages, {bytes} payload bytes");
        report.push_str(&waits);
        report
    }
}

fn refused() -> Error {
    Error::StreamRefused("room evidence unavailable")
}

pub(crate) fn carrier(room: &ChannelState, store: &Store) -> Result<bool> {
    match room.fence_carrier(store) {
        Err(e) if ChannelState::governance_refreshing(&e) => Ok(false),
        result => result,
    }
}

fn current(private: &PrivateServing, store: &Store) -> Result<()> {
    if !private.authority.current()
        || private.evidence.view.has_changed().is_err()
        || store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )? != private.incarnation
    {
        return Err(refused());
    }
    Ok(())
}

fn eligible(room: &ChannelState, store: &Store, member: &Digest32) -> Result<bool> {
    Ok(room.room_peer_current(store, member)? && !room.history_author_frozen(member))
}

/// A full administrative file never leaves its owner. A holder may forward a
/// targeted answer to its subject. Only the originating sender can deposit an
/// opaque recipient envelope with a current administrator for later forwarding.
fn may_serve(
    room: &ChannelState,
    store: &Store,
    peer: &Digest32,
    subject: Subject,
    now: Ms,
) -> Result<bool> {
    let owner = subject.owner();
    if !eligible(room, store, &owner)? {
        return Ok(false);
    }
    match subject {
        Subject::Authority(_) => Ok(false),
        Subject::AuthorityFor { signer, recipient } => Ok((recipient == *peer
            || signer == room.me())
            && eligible(room, store, &recipient)?
            && room.is_admin(store, &signer, now)?),
        Subject::Sender { sender, recipient } => Ok(eligible(room, store, &recipient)?
            && (recipient == *peer || (sender == room.me() && room.is_admin(store, peer, now)?))),
    }
}

struct Prepared {
    answer: Answer,
    pin: Option<Arc<Pin>>,
    instance: [u8; 16],
    binding: Digest32,
    deadline: Option<u64>,
    generation: u64,
}

fn pages(
    room: &ChannelState,
    store: &Store,
    conn: &VoxConnection,
    subject: Subject,
    id: Digest32,
    first: u32,
) -> Result<(Answer, Option<Arc<Pin>>)> {
    let binding = fence::binding(room, store)?;
    let mut slot = conn
        .fence_hold
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.as_ref().is_none_or(|hold| {
        !hold.validity().valid()
            || hold.manifest().id() != id
            || hold.manifest().subject != subject
            || hold.manifest().room != room.channel_id()
            || (subject.owner() != room.me() && hold.binding() != binding)
    }) {
        *slot = room.fence_hold(store, subject, id)?;
    }
    let Some(hold) = slot.as_ref() else {
        return Ok((Answer::Unavailable, None));
    };
    if subject.owner() != room.me() && hold.binding() != binding {
        *slot = None;
        return Ok((Answer::Unavailable, None));
    }
    let start = first as usize;
    let count = hold.manifest().pages.len();
    if start >= count {
        return Err(refused());
    }
    let end = count.min(start + fencestream::MAX_PAGES);
    let mut pages = Vec::with_capacity(end - start);
    for index in start..end {
        pages.push(hold.page(store, index)?.ok_or_else(refused)?);
    }
    let validity = hold.validity();
    if end == count {
        *slot = None;
    }
    Ok((
        Answer::Pages {
            manifest: id,
            first,
            pages,
        },
        Some(validity),
    ))
}

fn response(
    room: &ChannelState,
    store: &Store,
    conn: &Arc<VoxConnection>,
    peer: Digest32,
    query: Query,
    now: Ms,
) -> Result<(Answer, Option<Arc<Pin>>)> {
    if matches!(query, Query::Probe) {
        return if fence::probe_received(room.me(), conn) {
            Ok((Answer::Supported, None))
        } else {
            Err(Error::StreamRefused(
                "provider already received a capability probe on this connection",
            ))
        };
    }
    if !fence::negotiated(conn.serial()) {
        return Err(Error::StreamRefused(
            "provider has not received this connection's capability probe",
        ));
    }
    if let Query::Announce { generation } = query {
        fence::announced(room.me(), conn, room.channel_id(), generation);
        return Ok((Answer::Supported, None));
    }
    if let Err(error) = room.require_governance_ready(store, now) {
        if ChannelState::governance_refreshing(&error) {
            fence::serving_refused(conn, room.channel_id(), &error);
            return Ok((Answer::Unavailable, None));
        }
        return Err(error);
    }
    match query {
        Query::Discover { subjects } => {
            // The peer has left its previous page loop in this room. A fresh
            // discovery must not strand the old pin on an otherwise live socket.
            {
                let mut slot = conn
                    .fence_hold
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if slot
                    .as_ref()
                    .is_some_and(|hold| hold.manifest().room == room.channel_id())
                {
                    *slot = None;
                }
            }
            let mut manifests = Vec::new();
            for subject in subjects {
                if !may_serve(room, store, &peer, subject, now)? {
                    continue;
                }
                if let Some(summary) = room.fence_summary(store, subject)? {
                    if summary.manifest.epoch == room.epoch()
                        && (subject.owner() == room.me()
                            || summary.binding == fence::binding(room, store)?)
                    {
                        manifests.push(summary.manifest);
                    }
                }
            }
            Ok((Answer::Manifests(manifests), None))
        }
        Query::Pages {
            subject,
            manifest,
            first,
        } if may_serve(room, store, &peer, subject, now)? => {
            pages(room, store, conn, subject, manifest, first)
        }
        _ => Ok((Answer::Unavailable, None)),
    }
}

async fn send_answer(
    serving: &Serving,
    conn: Arc<VoxConnection>,
    peer: Digest32,
    ask: Ask,
    send: &mut quinn::SendStream,
) -> Result<()> {
    let entry = serving
        .room(&ask.room)
        .ok_or(Error::StreamRefused("provider room is not open"))?;
    let private = serving.private().ok_or(Error::Profile(
        "provider unlocked serving lifetime is absent",
    ))?;
    let cell = entry
        .snapshot
        .upgrade()
        .ok_or(Error::StreamRefused("provider room snapshot was retired"))?;
    let shared = entry
        .channel
        .upgrade()
        .ok_or(Error::StreamRefused("provider room state was retired"))?;
    let store = entry
        .store
        .upgrade()
        .ok_or(Error::StreamRefused("provider store was retired"))?;
    let (job, charge) = loop {
        let job = serving.budget.admit_job(entry.node, Lane::Live).await;
        match job.reserve_or_pressure(fencestream::ANSWER_ENVELOPE) {
            Ok(charge) => break (job, charge),
            Err(Error::HistoryCapacity(pressure)) => {
                drop(job);
                pressure.released().await;
            }
            Err(e) => return Err(e),
        }
    };
    let lease = Arc::clone(&private.secret_work)
        .try_read_owned()
        .map_err(|_| Error::Profile("provider secret work is busy or retiring"))?;
    let local = Arc::clone(&private);
    let disk = Arc::clone(&store);
    let snapshot = Arc::clone(&cell);
    let id = ask.room;
    let epoch = ask.epoch;
    let (prepared, _charge) = tokio::task::spawn_blocking(move || -> Result<_> {
        let (_lease, _job) = (lease, job);
        let room = shared.blocking_lock();
        current(&local, &disk)?;
        let now = Ms((local.evidence.clock)());
        if room.channel_id() != id || room.me() != local.node {
            return Err(Error::StreamRefused("provider room instance changed"));
        }
        if room.epoch() != epoch {
            return Err(Error::StreamRefused(
                "request epoch differs from provider room epoch",
            ));
        }
        if room.ended(now.get()).is_some() {
            return Err(Error::StreamRefused("provider room has ended"));
        }
        if !eligible(&room, &disk, &peer)? {
            return Err(Error::StreamRefused(
                "requesting peer is not current or is frozen on provider",
            ));
        }
        if !eligible(&room, &disk, &local.node)? {
            return Err(Error::StreamRefused(
                "provider identity is not current or is frozen",
            ));
        }
        let generation = snapshot.current().ok_or_else(refused)?.generation();
        let instance = room.history_instance(&disk)?;
        let binding = fence::binding(&room, &disk)?;
        let (answer, pin) = response(&room, &disk, &conn, peer, ask.query, now)?;
        Ok((
            Prepared {
                answer,
                pin,
                instance,
                binding,
                deadline: room.governance_deadline(),
                generation,
            },
            charge,
        ))
    })
    .await
    .map_err(|_| Error::Profile("room evidence worker stopped"))??;
    let Prepared {
        answer,
        pin,
        instance,
        binding,
        deadline,
        generation,
    } = prepared;
    let carries = matches!(answer, Answer::Pages { .. } | Answer::Manifests(_));
    let still = || {
        current(&private, &store)?;
        let snapshot = cell.current().ok_or_else(refused)?;
        if snapshot.epoch() != epoch {
            return Err(Error::StreamRefused(
                "provider epoch changed before sending evidence",
            ));
        }
        if !snapshot.is_member(&peer)
            || !snapshot.is_member(&private.node)
            || snapshot.is_frozen(&peer)
            || snapshot.is_frozen(&private.node)
        {
            return Err(Error::StreamRefused(
                "provider membership or frozen state changed before sending evidence",
            ));
        }
        if carries && snapshot.generation() != generation {
            return Err(Error::StreamRefused(
                "provider authorization generation changed before sending evidence",
            ));
        }
        if carries && deadline.is_some_and(|d| (private.evidence.clock)() >= d) {
            return Err(Error::StreamRefused(
                "provider governance deadline elapsed before sending evidence",
            ));
        }
        if pin.as_ref().is_some_and(|pin| !pin.valid()) {
            return Err(Error::StreamRefused(
                "provider evidence pin was retired before sending",
            ));
        }
        if history_stream::transfer_generation(&store, private.node, id, instance, epoch)?
            != binding
        {
            return Err(Error::StreamRefused(
                "provider evidence binding changed before sending",
            ));
        }
        Ok(())
    };
    fencestream::answer(send, answer, &store, still).await
}

pub(super) async fn serve(
    net: &Arc<NodeNet>,
    conn: Arc<VoxConnection>,
    peer: Digest32,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let mut observed_room = None;
    let mut observed_probe = false;
    let attempt = async {
        let ask = fencestream::read_ask(&mut recv).await?;
        let room = ask.room;
        observed_room = Some(room);
        observed_probe = matches!(&ask.query, Query::Probe);
        let serving = net.serving().ok_or(Error::StreamRefused(
            "provider serving lifetime is unavailable",
        ))?;
        let lifetime = crate::transport::stream_transport::Fence::new();
        let token = serving
            .begin(room, peer, conn.serial(), Arc::clone(&lifetime))
            .ok_or(Error::StreamRefused(
                "provider room request admission is unavailable",
            ))?;
        let result = if serving.place(room, token, Place::Fence) {
            let left = send.stopped();
            tokio::select! {
                biased;
                () = lifetime.retired() => Err(Error::StreamRefused("provider serving lifetime ended during request")),
                _ = left => Err(Error::StreamRefused("requesting peer closed the evidence stream")),
                result = send_answer(serving,Arc::clone(&conn),peer,ask,&mut send) => result,
            }
        } else {
            Err(Error::StreamRefused(
                "provider evidence lane admission is unavailable",
            ))
        };
        serving.end(room, token);
        result
    };
    if let Err(error) = attempt.await {
        if let Some(room) = observed_room {
            if observed_probe {
                fence::probe_refused(&conn, room, &error);
            }
            if net
                .serving()
                .is_some_and(|serving| serving.room(&room).is_some())
            {
                fence::serving_refused(&conn, room, &error);
            }
        }
        crate::transport::streams::refuse(&mut send, &mut recv);
    }
}

/// The installer owns assembly credit through validation and promotion, releasing
/// it before actor notification. Refused or pending evidence never changes the slot.
pub(crate) async fn admit(
    c: &Connection,
    evidence: Evidence,
    charge: history_stream::pull::RoomCharge,
) -> Result<bool> {
    let local = c.serving.private().ok_or(Error::AtRestLocked)?;
    let worker = verify::Admission::new(c, Arc::clone(&local));
    let subject = evidence.manifest.subject;
    let changed = tokio::task::spawn_blocking(move || {
        let _charge = charge;
        worker.install(evidence)
    })
    .await
    .map_err(|_| Error::Profile("room evidence admission worker stopped"))??;
    fence::admission_observed(c.conn.serial(), c.room, changed);
    if !changed {
        return Ok(false);
    }
    fence::published(c.node, c.room);
    c.frontier.wake();
    if matches!(
        subject,
        Subject::AuthorityFor { .. } | Subject::Authority(_)
    ) || matches!(subject, Subject::Sender { recipient, .. } if recipient == c.node)
    {
        local
            .evidence
            .events
            .send(NetEvent::FenceReceived { room: c.room })
            .await
            .map_err(|_| Error::AtRestLocked)?;
    }
    Ok(true)
}
