//! One optional bounded turn on the existing history pull loop. Capability and the one
//! outstanding optional request belong to the authenticated connection, not to each room.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::task::Poll;

use tokio::sync::watch;

use super::pull::Connection;
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::channel::fence_store::Reclaim;
#[cfg(feature = "authority-candidate")]
use crate::node::channel::room_snapshot::ServedRoom;
use crate::node::channel::ChannelState;
use crate::node::fence_post::{Manifest, Subject, MAX_BYTES};
use crate::node::fencestream::{self, Answer, Ask, Query};
use crate::node::status::SyncBook;
use crate::node::store::Store;
use crate::transport::quic::VoxConnection;

const DISCOVER_SUBJECTS: usize = 8;
type News = (u64, u64, u64); // Membership/credentials, local evidence, peer evidence.
const COMPLETE_ENVELOPE: usize = 4 * MAX_BYTES;
const _: () = assert!(
    COMPLETE_ENVELOPE + fencestream::ANSWER_ENVELOPE
        <= crate::node::history_budget::Lane::Live.buffer_limit()
);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Copy, Default)]
pub(crate) struct TransferStatus {
    pub(crate) support: Option<bool>,
    pub(crate) pending: bool,
    pub(crate) failure: Option<&'static str>,
    pub(crate) failed_stage: Option<&'static str>,
    pub(crate) failed_subject: Option<Subject>,
    pub(crate) probe_failure: Option<&'static str>,
    pub(crate) serving_failure: Option<&'static str>,
    pub(crate) inbound_probe_failure: Option<(Digest32, &'static str)>,
    pub(crate) last_outcome: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct TransferTotals {
    pub(crate) admitted: u64,
    pub(crate) relayed_authorities: u64,
    pub(crate) relayed_senders: u64,
    pub(crate) discoveries: u64,
    pub(crate) pages: u64,
    /// Received page payload bytes; excludes framing and manifest metadata.
    pub(crate) received_bytes: u64,
}

#[derive(Default)]
struct RoomNews {
    credentials: u64,
    awaiting_branch: bool,
    local: u64,
    remote: u64,
    status: TransferStatus,
}

#[derive(Clone, Copy, Default)]
enum Capability {
    #[default]
    New,
    Supported,
    Unavailable,
}

#[derive(Default)]
struct State {
    capability: Capability,
}

struct Link {
    state: tokio::sync::Mutex<State>,
    inbound: Mutex<bool>,
    probe_failure: Mutex<Option<&'static str>>,
    inbound_probe_failure: Mutex<Option<(Digest32, &'static str)>>,
    rooms: Mutex<BTreeMap<Digest32, RoomNews>>,
    changed: watch::Sender<()>,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            state: tokio::sync::Mutex::new(State::default()),
            inbound: Mutex::new(false),
            probe_failure: Mutex::new(None),
            inbound_probe_failure: Mutex::new(None),
            rooms: Mutex::new(BTreeMap::new()),
            changed: watch::channel(()).0,
        }
    }
}

struct Registered {
    node: Digest32,
    conn: Weak<VoxConnection>,
    link: Arc<Link>,
}

// A weak connection never keeps a peer alive. Keep the capability while that connection
// lives, even when its last room loop temporarily ends, so reopening a room cannot reprobe.
static LINKS: LazyLock<Mutex<HashMap<u64, Registered>>> = LazyLock::new(Mutex::default);

fn link(node: Digest32, conn: &Arc<VoxConnection>) -> Arc<Link> {
    let mut links = lock(&LINKS);
    links.retain(|_, registered| {
        registered
            .conn
            .upgrade()
            .is_some_and(|conn| conn.quinn().close_reason().is_none())
    });
    Arc::clone(
        &links
            .entry(conn.serial())
            .or_insert_with(|| Registered {
                node,
                conn: Arc::downgrade(conn),
                link: Arc::new(Link::default()),
            })
            .link,
    )
}

pub(crate) fn status(serial: u64, room: Digest32) -> Option<TransferStatus> {
    let link = lock(&LINKS)
        .get(&serial)
        .map(|registered| Arc::clone(&registered.link))?;
    let mut result = lock(&link.rooms)
        .get(&room)
        .map(|news| news.status)
        .unwrap_or_default();
    result.probe_failure = *lock(&link.probe_failure);
    result.inbound_probe_failure = *lock(&link.inbound_probe_failure);
    Some(result)
}

/// The first inbound capability refusal belongs to the connection, even if the
/// room carrying that probe has not opened yet. No room-indexed state is created.
pub(crate) fn probe_refused(conn: &Arc<VoxConnection>, room: Digest32, error: &Error) {
    let link = link(conn.local_id(), conn);
    lock(&link.inbound_probe_failure).get_or_insert((room, wait_reason(error)));
}

pub(crate) fn admission_observed(serial: u64, room: Digest32, changed: bool) {
    let link = lock(&LINKS)
        .get(&serial)
        .map(|registered| Arc::clone(&registered.link));
    if let Some(link) = link {
        if let Some(news) = lock(&link.rooms).get_mut(&room) {
            news.status.last_outcome = Some(if changed {
                "verified proof admitted"
            } else {
                "verified proof kept the previously held state"
            });
        }
    }
}

/// Local diagnostics only: never sent to the requesting peer. Callers first
/// establish that this is an open local room, so arbitrary room IDs create no state.
pub(crate) fn serving_refused(conn: &Arc<VoxConnection>, room: Digest32, error: &Error) {
    let link = link(conn.local_id(), conn);
    lock(&link.rooms)
        .entry(room)
        .or_default()
        .status
        .serving_failure = Some(wait_reason(error));
}

fn wait_reason(error: &Error) -> &'static str {
    match error {
        Error::Profile(reason)
        | Error::MalformedAtRest(reason)
        | Error::MalformedBundle(reason)
        | Error::MalformedGovernance(reason)
        | Error::StreamRefused(reason)
        | Error::Unreachable(reason) => reason,
        Error::SizeLimitExceeded(_) => "room evidence exceeds its size limit",
        Error::SignatureInvalid => "room evidence signature is invalid",
        Error::PeerRefused(crate::wire::WireError::SessionBusy) => "provider is busy",
        Error::PeerRefused(_) => "provider refused room evidence; see provider status",
        Error::AtRestLocked => "node is locked",
        Error::AtRestUnlockFailed => "sealed evidence could not be opened with held key material",
        Error::Storage { op, .. } => op,
        Error::HistoryCapacity(_) => "room evidence byte budget is busy",
        _ => "room evidence operation failed without a static reason",
    }
}

/// Called only after a complete, authorized atomic publication. No history frame changes.
pub(crate) fn published(node: Digest32, room: Digest32) {
    let links = lock(&LINKS);
    for registered in links.values().filter(|registered| registered.node == node) {
        let mut rooms = lock(&registered.link.rooms);
        let Some(news) = rooms.get_mut(&room) else {
            continue;
        };
        news.local = news.local.max(1).saturating_add(1);
        drop(rooms);
        registered.link.changed.send_replace(());
    }
}

/// A real membership/authority/credential transition, never an ordinary persisted post.
/// This wakes local eligibility and pending verification without advertising a publication.
pub(crate) fn changed(node: Digest32, room: Digest32) {
    let links = lock(&LINKS);
    for registered in links.values().filter(|registered| registered.node == node) {
        let mut rooms = lock(&registered.link.rooms);
        let Some(news) = rooms.get_mut(&room) else {
            continue;
        };
        news.credentials = news.credentials.saturating_add(1);
        drop(rooms);
        registered.link.changed.send_replace(());
    }
}

pub(crate) fn branch_ready(node: Digest32, room: Digest32) {
    let links = lock(&LINKS);
    for registered in links.values().filter(|registered| registered.node == node) {
        let mut rooms = lock(&registered.link.rooms);
        let Some(news) = rooms.get_mut(&room) else {
            continue;
        };
        if std::mem::take(&mut news.awaiting_branch) {
            news.credentials = news.credentials.saturating_add(1);
            drop(rooms);
            registered.link.changed.send_replace(());
        }
    }
}

/// Admit the connection's first inbound probe only. Actor membership/room gates run first.
pub(crate) fn probe_received(node: Digest32, conn: &Arc<VoxConnection>) -> bool {
    let link = link(node, conn);
    let mut received = lock(&link.inbound);
    !std::mem::replace(&mut *received, true)
}

pub(crate) fn negotiated(serial: u64) -> bool {
    lock(&LINKS)
        .get(&serial)
        .is_some_and(|registered| *lock(&registered.link.inbound))
}

/// An opaque announcement is scheduling news, never existence, completeness or authority.
pub(crate) fn announced(
    node: Digest32,
    conn: &Arc<VoxConnection>,
    room: Digest32,
    generation: u64,
) -> bool {
    let link = link(node, conn);
    if !*lock(&link.inbound) {
        return false;
    }
    let mut rooms = lock(&link.rooms);
    let news = rooms.entry(room).or_default();
    if generation == 0 || generation <= news.remote {
        return false;
    }
    news.remote = generation;
    drop(rooms);
    link.changed.send_replace(());
    true
}

pub(crate) fn binding(room: &ChannelState, store: &Store) -> Result<Digest32> {
    super::transfer_generation(
        store,
        room.me(),
        room.channel_id(),
        room.history_instance(store)?,
        room.epoch(),
    )
}

struct Selection {
    resume: bool,
    replacement: Option<Manifest>,
}

enum Discovery {
    Finished(Option<(usize, Subject)>, Option<Manifest>),
    Failed {
        offset: usize,
        subject: Subject,
        error: Error,
    },
}

pub(super) struct Asking {
    link: Arc<Link>,
    /// A running transfer pins its target. Discovery after interruption or unavailability
    /// may select an owner-verified replacement of hidden incoming data, never current data.
    active: Option<Subject>,
    replacement: Option<Manifest>,
    subjects: Vec<Subject>,
    next: usize,
    pass: Option<News>,
    blocked: Option<News>,
    attempt_news: Option<News>,
    stage: &'static str,
    deferred: BTreeMap<Subject, News>,
    told: u64,
    released: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
    pub(super) yielded: bool,
}

impl Asking {
    pub(super) fn new(c: &Connection) -> Self {
        let link = link(c.node, &c.conn);
        lock(&link.rooms).entry(c.room).or_default();
        Self {
            link,
            active: None,
            replacement: None,
            subjects: Vec::new(),
            next: 0,
            pass: None,
            blocked: None,
            attempt_news: None,
            stage: "capability probe",
            deferred: BTreeMap::new(),
            told: 0,
            released: None,
            yielded: false,
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<()> {
        self.link.changed.subscribe()
    }

    /// A busy local owner is retried only after its native release, never after a post or
    /// scheduler wake. The subscription and busy test run under the same room mutex.
    pub(super) async fn ready(&mut self) {
        if let Some(released) = self.released.as_mut() {
            released.await;
            self.released = None;
            return;
        }
        std::future::pending().await
    }

    /// Keep the incoming transfer's existing immediate repair attempt. The same registered
    /// needs also serve stored adoption failures, under the shared exact-proof ask builder.
    pub(super) async fn original_proof(
        &self,
        c: &Connection,
        error: &Error,
    ) -> Result<Option<crate::node::channel::entry_store::sparse::OriginalProof>> {
        if !matches!(
            error,
            Error::Profile(
                "Pending: original source inclusion leaf missing"
                    | "Pending: original source inclusion block missing"
            )
        ) {
            return Ok(None);
        }
        let Some(Subject::Sender { sender, recipient }) = self.active else {
            return Ok(None);
        };
        if recipient != c.node {
            return Ok(None);
        }
        c.with_room(move |room, store, _| {
            if room.history_author_frozen(&sender) {
                return Ok(None);
            }
            Ok(room
                .history_read(store)?
                .pending_original_proofs()?
                .and_then(|pending| pending.into_iter().next()))
        })
        .await
    }

    /// Local Pending is not a failed history connection. Retry only when evidence or its
    /// actual eligibility input changes; repeated Hello/Have buys no attempt.
    pub(super) async fn defer(&mut self, c: &Connection, error: &Error) {
        let attempt_news = self.attempt_news.take();
        self.replacement = None;
        {
            let mut rooms = lock(&self.link.rooms);
            let status = &mut rooms.entry(c.room).or_default().status;
            status.failure = Some(wait_reason(error));
            status.failed_stage = Some(self.stage);
            status.failed_subject = self.active;
        }
        self.pending(c.room, true);
        if matches!(
            error,
            Error::Profile("room publication is busy; retry this operation")
        ) {
            let room = tokio::select! {
                biased;
                () = c.fence.retired() => return,
                room = c.shared.lock() => room,
            };
            let released = room.history_publication_wake();
            // The durable index switch can outlive the foreground post. Wait
            // for its owner as well. A held transfer already has an exact plan:
            // retry that local step, not discovery and the entire download.
            let busy = room.history_publication_busy(&c.store);
            drop(room);
            match busy {
                Ok(true) => {
                    self.released = Some(released);
                    return;
                }
                Ok(false) => {
                    // The owner released between the refusal and subscription.
                    self.link.changed.send_replace(());
                    return;
                }
                Err(_) => {} // Defer until real evidence or credential news.
            }
        }
        let at = attempt_news.unwrap_or_else(|| {
            let mut rooms = lock(&self.link.rooms);
            let news = rooms.entry(c.room).or_default();
            (news.credentials, news.local.max(1), news.remote)
        });
        if let Some(subject) = self.active.take() {
            self.deferred.insert(subject, at);
        } else {
            self.blocked = Some(at);
        }
        // Advance once to another independent subject even when ordinary history is idle.
        self.link.changed.send_replace(());
    }

    fn pending(&self, room: Digest32, pending: bool) {
        lock(&self.link.rooms)
            .entry(room)
            .or_default()
            .status
            .pending = pending;
    }
}

struct Changed(Arc<Link>);
impl Drop for Changed {
    fn drop(&mut self) {
        self.0.changed.send_replace(());
    }
}

fn capability(link: &Link, state: &mut State, value: Capability) {
    state.capability = value;
    let support = match value {
        Capability::New => None,
        Capability::Supported => Some(true),
        Capability::Unavailable => Some(false),
    };
    for news in lock(&link.rooms).values_mut() {
        news.status.support = support;
        if support == Some(false) {
            news.status.pending = false;
        }
    }
}

/// Network input is private and capped to one answer. No room/store lock, worker or shared
/// byte credit survives this await. A refused capability stays unavailable for this connection.
async fn fetch(c: &Connection, ask: &Ask) -> Result<fencestream::Received> {
    tokio::select! {
        biased;
        () = c.fence.retired() => Err(Error::Unreachable("connection ended")),
        received = fencestream::pull(&c.conn, ask) => received,
    }
}

fn refused(error: &Error) -> bool {
    matches!(
        error,
        Error::PeerRefused(_) | Error::StreamRefused(_) | Error::Unreachable(_)
    )
}

async fn subjects(c: &Connection) -> Result<Vec<Subject>> {
    let peer = c.peer;
    c.with_room(move |room, store, _| {
        let me = room.me();
        let members = room.members();
        let mut own = BTreeSet::new();
        let mut carried = BTreeSet::new();
        for member in &members {
            own.insert(Subject::AuthorityFor {
                signer: *member,
                recipient: me,
            });
            if *member != me {
                own.insert(Subject::Sender {
                    sender: *member,
                    recipient: me,
                });
            }
        }
        let private_carrier = crate::node::actor::fence_admission::carrier(room, store)?;
        for recipient in members {
            if recipient != me {
                // Administrative evidence is public to current members. A non-admin may
                // carry the exact recipient-scoped proof without becoming its signer.
                carried.insert(Subject::AuthorityFor {
                    signer: peer,
                    recipient,
                });
                if private_carrier && recipient != peer {
                    carried.insert(Subject::Sender {
                        sender: peer,
                        recipient,
                    });
                }
            }
        }
        // At most three existing reader subjects precede the equal bounded reader/carrier
        // turns. The constant prefix adds no subjects and never discards carrier work.
        let creator = room.genesis().creator_pubkey().fingerprint();
        let mut result = Vec::new();
        for subject in [
            Subject::AuthorityFor {
                signer: creator,
                recipient: me,
            },
            Subject::AuthorityFor {
                signer: peer,
                recipient: me,
            },
            Subject::Sender {
                sender: peer,
                recipient: me,
            },
        ] {
            if own.remove(&subject) {
                result.push(subject);
            }
        }
        let mut own = own.into_iter();
        let mut carried = carried.into_iter();
        loop {
            let (a, b) = (own.next(), carried.next());
            if a.is_none() && b.is_none() {
                break;
            }
            result.extend(a);
            result.extend(b);
        }
        Ok(result)
    })
    .await
}

/// Exactly one probe, announcement, discovery, page answer, or completed-artifact admission.
/// Refusal of this optional flow never parks, retries or changes ordinary history negotiation.
pub(super) async fn turn(c: &Connection, asking: &mut Asking) -> Result<bool> {
    if let Some(released) = asking.released.as_mut() {
        // Public work may remain runnable continuously. Observe the native edge here too,
        // without waiting or treating public progress as permission to retry.
        let ready =
            std::future::poll_fn(|cx| Poll::Ready(released.as_mut().poll(cx).is_ready())).await;
        if !ready {
            return Ok(false);
        }
        asking.released = None;
    }
    let link = Arc::clone(&asking.link);
    let Ok(mut state) = link.state.try_lock() else {
        return Ok(false);
    };
    if matches!(state.capability, Capability::Unavailable) {
        capability(&link, &mut state, Capability::Unavailable);
        return Ok(false);
    }
    if matches!(state.capability, Capability::New) {
        // Spend before awaiting: cancellation or another room cannot buy another probe.
        asking.stage = "capability probe";
        *lock(&link.probe_failure) = Some("capability probe did not complete");
        capability(&link, &mut state, Capability::Unavailable);
        let _changed = Changed(Arc::clone(&link));
        let ask = Ask {
            room: c.room,
            epoch: c.epoch,
            query: Query::Probe,
        };
        match fetch(c, &ask).await {
            Ok(received) => {
                let _charge = c
                    .charge(fencestream::ANSWER_ENVELOPE, fencestream::ANSWER_ENVELOPE)
                    .await?;
                if matches!(received.decode(&ask)?, Answer::Supported) {
                    *lock(&link.probe_failure) = None;
                    capability(&link, &mut state, Capability::Supported);
                } else {
                    *lock(&link.probe_failure) = Some("provider did not confirm capability");
                }
            }
            Err(error) if refused(&error) => {
                *lock(&link.probe_failure) = Some(wait_reason(&error));
            }
            Err(error) => {
                *lock(&link.probe_failure) = Some(wait_reason(&error));
                return Err(error);
            }
        }
        return Ok(true);
    }
    let (credentials, local, remote) = {
        let mut rooms = lock(&link.rooms);
        let news = rooms.entry(c.room).or_default();
        news.status.support = Some(true);
        (news.credentials, news.local.max(1), news.remote)
    };
    let at = (credentials, local, remote);
    if asking.blocked == Some(at) {
        return Ok(false);
    }
    asking.blocked = None;
    if asking.told < local {
        asking.stage = "publication announcement";
        let _changed = Changed(Arc::clone(&link));
        let ask = Ask {
            room: c.room,
            epoch: c.epoch,
            query: Query::Announce { generation: local },
        };
        let received = fetch(c, &ask).await?;
        let _charge = c
            .charge(fencestream::ANSWER_ENVELOPE, fencestream::ANSWER_ENVELOPE)
            .await?;
        if !matches!(received.decode(&ask)?, Answer::Supported) {
            return Err(Error::StreamRefused(
                "room evidence announcement unavailable",
            ));
        }
        asking.told = local;
        return Ok(true);
    }
    // Finish the old pass before acknowledging newer publications. Otherwise
    // a late announcement for an already visited subject is silently lost.
    if asking.pass != Some(at) && asking.active.is_none() && asking.next >= asking.subjects.len() {
        asking.deferred.retain(|_, deferred_at| *deferred_at == at);
        asking.stage = "proof subject selection";
        asking.subjects = subjects(c).await?;
        asking.next = 0;
        asking.pass = Some(at);
    }
    if let Some(manifest) = asking.replacement.take() {
        asking.stage = "incoming proof storage";
        // An old incoming generation is reclaimed only in the existing bounded storage
        // quantum. Do not repeat discovery or retain a network request while doing it.
        let ((manifest, ready, step), _charge) = c
            .with_room_charged(
                fencestream::ANSWER_ENVELOPE,
                fencestream::ANSWER_ENVELOPE,
                move |room, store, _| {
                    let current = binding(room, store)?;
                    let ready = room
                        .fence_replace_incoming(
                            store,
                            &manifest,
                            current,
                            crate::transport::quic::unix_now_ms(),
                        )?
                        .is_some();
                    let step = if ready {
                        Reclaim::Ready
                    } else {
                        match room.fence_reclaim(store, manifest.subject)? {
                            Reclaim::Ready
                                if room.fence_maintenance(
                                    store,
                                    crate::transport::quic::unix_now_ms(),
                                )? =>
                            {
                                Reclaim::More
                            }
                            step => step,
                        }
                    };
                    Ok((manifest, ready, step))
                },
            )
            .await?;
        asking.active = Some(manifest.subject);
        if !ready {
            match step {
                Reclaim::Pinned(release) => asking.released = Some(Box::pin(release.wait())),
                Reclaim::More => {}
                Reclaim::Ready => {
                    return Err(Error::Profile("room evidence storage credits exhausted"))
                }
            }
            asking.replacement = Some(manifest);
        }
        return Ok(true);
    }
    if let Some(subject) = asking.active {
        asking.stage = "saved proof plan";
        let plan = c
            .with_room(move |room, store, _| {
                let Some(plan) = room.fence_plan(store, subject)? else {
                    return Ok(None);
                };
                if plan.binding != binding(room, store)? {
                    room.fence_discard(store, subject, plan.manifest.id())?;
                    return Ok(None);
                }
                Ok(Some(plan))
            })
            .await?;
        let Some(plan) = plan else {
            asking.active = None;
            asking.pending(c.room, !asking.deferred.is_empty());
            return Ok(true);
        };
        let id = plan.manifest.id();
        if plan.missing.is_empty() {
            asking.stage = "proof assembly";
            // Release every small page reservation before taking full-artifact work. The
            // existing foreground lane fits this envelope; no capacity is invented here.
            let (evidence, charge) = c
                .with_room_charged(
                    COMPLETE_ENVELOPE,
                    fencestream::ANSWER_ENVELOPE,
                    move |room, store, _| {
                        if binding(room, store)? != plan.binding {
                            return Err(Error::StreamRefused(
                                "room evidence authorization changed",
                            ));
                        }
                        room.fence_finish(store, subject, id)
                    },
                )
                .await?;
            if let Some(evidence) = evidence {
                // Arm before the verifier takes its snapshots, so a head
                // committed concurrently cannot be lost behind a parked pass.
                {
                    let mut rooms = lock(&link.rooms);
                    let news = rooms.entry(c.room).or_default();
                    asking.attempt_news = Some((news.credentials, news.local.max(1), news.remote));
                    news.awaiting_branch = true;
                }
                asking.stage = "proof validation and admission";
                let result = crate::node::actor::fence_admission::admit(c, evidence, charge).await;
                if result.is_ok() {
                    asking.attempt_news = None;
                }
                if result? {
                    SyncBook::with(&c.book, c.room, c.peer, |port| {
                        let status = &mut port.evidence;
                        status.admitted = status.admitted.saturating_add(1);
                        if subject.owner() != c.peer {
                            match subject {
                                Subject::AuthorityFor { recipient, .. } if recipient == c.node => {
                                    status.relayed_authorities =
                                        status.relayed_authorities.saturating_add(1);
                                }
                                Subject::Sender { recipient, .. } if recipient == c.node => {
                                    status.relayed_senders =
                                        status.relayed_senders.saturating_add(1);
                                }
                                _ => {}
                            }
                        }
                    });
                }
            }
            asking.active = None;
            asking.pending(c.room, !asking.deferred.is_empty());
            return Ok(true);
        }
        let first = plan.missing[0];
        let ask = Ask {
            room: c.room,
            epoch: c.epoch,
            query: Query::Pages {
                subject,
                manifest: id,
                first,
            },
        };
        let _changed = Changed(Arc::clone(&link));
        // Only the connection probe decides capability. A later refusal can
        // be local to one subject, for instance when its generation retired.
        asking.stage = "proof page transfer";
        let received = fetch(c, &ask).await?;
        asking.stage = "proof page validation and storage";
        let (received, _charge) = c
            .with_room_charged(
                fencestream::ANSWER_ENVELOPE,
                fencestream::ANSWER_ENVELOPE,
                move |room, store, _| match received.decode(&ask)? {
                    Answer::Pages { pages, .. } => {
                        let totals = (
                            pages.len() as u64,
                            pages.iter().map(|page| page.len() as u64).sum::<u64>(),
                        );
                        let saved = (|| -> Result<()> {
                            let current = binding(room, store)?;
                            if current != plan.binding {
                                return Err(Error::StreamRefused(
                                    "room evidence authorization changed",
                                ));
                            }
                            for (offset, bytes) in pages.into_iter().enumerate() {
                                let index = first as usize + offset;
                                plan.manifest.check_page(index, &bytes)?;
                                room.fence_put_page(store, subject, id, index, &bytes, current)?;
                            }
                            Ok(())
                        })();
                        Ok(Some((totals, saved)))
                    }
                    Answer::Unavailable => Ok(None),
                    _ => Err(Error::MalformedBundle("fence transfer page response")),
                },
            )
            .await?;
        if let Some(((pages, bytes), saved)) = received {
            SyncBook::with(&c.book, c.room, c.peer, |port| {
                let status = &mut port.evidence;
                status.pages = status.pages.saturating_add(pages);
                status.received_bytes = status.received_bytes.saturating_add(bytes);
            });
            saved?;
        } else {
            // Keep durable progress but do not ask this target again without real news.
            asking.active = None;
            asking.pending(c.room, !asking.deferred.is_empty());
        }
        return Ok(true);
    }
    if asking.next >= asking.subjects.len() {
        return Ok(false);
    }
    let end = (asking.next + DISCOVER_SUBJECTS).min(asking.subjects.len());
    let start = asking.next;
    let candidates: Vec<_> = asking.subjects[start..end]
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, subject)| !asking.deferred.contains_key(subject))
        .collect();
    if candidates.is_empty() {
        asking.next = end;
        return Ok(true);
    }
    // Always discover before restarting saved work. Otherwise an unavailable old plan
    // hides every newer target forever, and resuming a later subject loses earlier offers.
    let mut requested: Vec<_> = candidates.iter().map(|(_, subject)| *subject).collect();
    requested.sort_unstable();
    requested.dedup();
    let ask = Ask {
        room: c.room,
        epoch: c.epoch,
        query: Query::Discover {
            subjects: requested,
        },
    };
    let _changed = Changed(Arc::clone(&link));
    SyncBook::with(&c.book, c.room, c.peer, |port| {
        port.evidence.discoveries = port.evidence.discoveries.saturating_add(1);
    });
    asking.stage = "proof discovery";
    let received = fetch(c, &ask).await?;
    asking.stage = "proof manifest validation and selection";
    // Decode and select the bounded discovery window in one charged room step.
    // No decoded map or page buffer may retain credit across a publication wait.
    let (discovery, _charge) = c
        .with_room_charged(
            fencestream::ANSWER_ENVELOPE,
            fencestream::ANSWER_ENVELOPE,
            move |room, store, _| {
                let mut manifests: BTreeMap<_, _> = match received.decode(&ask)? {
                    Answer::Manifests(manifests) => manifests
                        .into_iter()
                        .map(|manifest| (manifest.subject, manifest))
                        .collect(),
                    Answer::Unavailable => return Ok(Discovery::Finished(None, None)),
                    _ => return Err(Error::MalformedBundle("fence transfer discovery response")),
                };
                let current = binding(room, store)?;
                for (offset, subject) in candidates {
                    let selection = (|| -> Result<Selection> {
                        Ok(if let Some(manifest) = manifests.remove(&subject) {
                            if room
                                .fence_manifest(store, subject)?
                                .is_some_and(|held| held.id() == manifest.id())
                            {
                                Selection {
                                    resume: false,
                                    replacement: None,
                                }
                            } else {
                                // Check the original manifest before touching hidden data;
                                // preserve same-id saved pages from every donor.
                                match room.fence_replace_incoming(
                                    store,
                                    &manifest,
                                    current,
                                    crate::transport::quic::unix_now_ms(),
                                )? {
                                    Some(_) => Selection {
                                        resume: true,
                                        replacement: None,
                                    },
                                    None => Selection {
                                        resume: true,
                                        replacement: Some(manifest),
                                    },
                                }
                            }
                        } else {
                            // A saved target may remain useful without being advertised,
                            // but cannot preempt an earlier candidate in this window.
                            match room.fence_plan(store, subject)? {
                                Some(plan) if plan.binding == current => Selection {
                                    resume: true,
                                    replacement: None,
                                },
                                _ => Selection {
                                    resume: false,
                                    replacement: None,
                                },
                            }
                        })
                    })();
                    let selection = match selection {
                        Ok(selection) => selection,
                        Err(error) => {
                            return Ok(Discovery::Failed {
                                offset,
                                subject,
                                error,
                            })
                        }
                    };
                    if selection.resume {
                        return Ok(Discovery::Finished(
                            Some((offset, subject)),
                            selection.replacement,
                        ));
                    }
                }
                Ok(Discovery::Finished(None, None))
            },
        )
        .await?;
    let (selected, replacement) = match discovery {
        Discovery::Finished(selected, replacement) => (selected, replacement),
        Discovery::Failed {
            offset,
            subject,
            error,
        } => {
            asking.next = start + offset + 1;
            asking.active = Some(subject);
            return Err(error);
        }
    };
    asking.replacement = replacement;
    asking.next = selected.map_or(end, |(offset, _)| start + offset + 1);
    asking.active = selected.map(|(_, subject)| subject);
    asking.pending(
        c.room,
        asking.active.is_some() || !asking.deferred.is_empty(),
    );
    Ok(true)
}
