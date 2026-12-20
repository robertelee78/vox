//! One optional bounded turn on the existing history pull loop. Capability and the one
//! outstanding optional request belong to the authenticated connection, not to each room.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::watch;

use super::pull::Connection;
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::channel::ChannelState;
use crate::node::fence_post::{Manifest, Subject, MAX_BYTES};
use crate::node::fencestream::{self, Answer, Ask, Query};
use crate::node::history_budget::{BufferCharge, Job};
use crate::node::store::Store;
use crate::transport::quic::VoxConnection;

const DISCOVER_SUBJECTS: usize = 8;
type News = (u64, u64, u64); // Verified room generation, local publication, peer publication.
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
    pub(crate) admitted: u64,
}

#[derive(Default)]
struct RoomNews {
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
    rooms: Mutex<BTreeMap<Digest32, RoomNews>>,
    changed: watch::Sender<()>,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            state: tokio::sync::Mutex::new(State::default()),
            inbound: Mutex::new(false),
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
    let result = lock(&link.rooms).get(&room).map(|news| news.status);
    result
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
    super::authorization_generation(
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
    deferred: BTreeMap<Subject, News>,
    told: u64,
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
            deferred: BTreeMap::new(),
            told: 0,
            yielded: false,
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<()> {
        self.link.changed.subscribe()
    }

    /// Local Pending is not a failed history connection. Retry only when one of its actual
    /// inputs changes; repeated Hello/Have or a scheduler wake alone buys no attempt.
    pub(super) fn defer(&mut self, c: &Connection) {
        self.replacement = None;
        let (local, remote) = {
            let mut rooms = lock(&self.link.rooms);
            let news = rooms.entry(c.room).or_default();
            (news.local.max(1), news.remote)
        };
        if let Some(at) = c
            .cell
            .current()
            .map(|snapshot| (snapshot.generation(), local, remote))
        {
            if let Some(subject) = self.active.take() {
                self.deferred.insert(subject, at);
            } else {
                self.blocked = Some(at);
            }
        }
        self.pending(c.room, true);
        // There may be another independent subject behind this one even when ordinary
        // history is already idle. One local edge advances to it; a deferred look emits none.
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

async fn charges(c: &Connection, bytes: usize) -> Result<(Job, BufferCharge)> {
    loop {
        let job = c.job().await?;
        match job.reserve_or_pressure_with_headroom(bytes, fencestream::ANSWER_ENVELOPE) {
            Ok(charge) => return Ok((job, charge)),
            Err(Error::HistoryCapacity(pressure)) => {
                drop(job);
                tokio::select! {
                    biased;
                    () = c.fence.retired() => return Err(Error::Unreachable("connection ended")),
                    () = pressure.released() => {}
                }
            }
            Err(error) => return Err(error),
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
        // Equal bounded turns for this reader and the carrier work; no quadratic recipient
        // roster and no carrier's backlog before all of this reader's own subjects.
        let mut own = own.into_iter();
        let mut carried = carried.into_iter();
        let mut result = Vec::new();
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
        capability(&link, &mut state, Capability::Unavailable);
        let _changed = Changed(Arc::clone(&link));
        let ask = Ask {
            room: c.room,
            epoch: c.epoch,
            query: Query::Probe,
        };
        match fetch(c, &ask).await {
            Ok(received) => {
                let (_job, _charge) = charges(c, fencestream::ANSWER_ENVELOPE).await?;
                if matches!(received.decode(&ask)?, Answer::Supported) {
                    capability(&link, &mut state, Capability::Supported);
                }
            }
            Err(error) if refused(&error) => {}
            Err(error) => return Err(error),
        }
        return Ok(true);
    }
    let (local, remote) = {
        let mut rooms = lock(&link.rooms);
        let news = rooms.entry(c.room).or_default();
        news.status.support = Some(true);
        (news.local.max(1), news.remote)
    };
    if asking.told < local {
        asking.told = local;
        let _changed = Changed(Arc::clone(&link));
        let ask = Ask {
            room: c.room,
            epoch: c.epoch,
            query: Query::Announce { generation: local },
        };
        let received = fetch(c, &ask).await?;
        let (_job, _charge) = charges(c, fencestream::ANSWER_ENVELOPE).await?;
        if !matches!(received.decode(&ask)?, Answer::Supported) {
            return Err(Error::StreamRefused(
                "room evidence announcement unavailable",
            ));
        }
        return Ok(true);
    }
    let generation = c.cell.current().ok_or(Error::AtRestLocked)?.generation();
    let at = (generation, local, remote);
    if asking.blocked == Some(at) {
        return Ok(false);
    }
    asking.blocked = None;
    asking.deferred.retain(|_, deferred_at| *deferred_at == at);
    if asking.pass != Some(at) {
        let subjects = subjects(c).await?;
        // New evidence news cannot repeatedly put a busy sender at the front. Finish this
        // round-robin pass unless its subject set changed or the previous pass was quiet.
        if subjects != asking.subjects || asking.next >= asking.subjects.len() {
            asking.next = 0;
        }
        asking.subjects = subjects;
        asking.pass = Some(at);
    }
    if let Some(manifest) = asking.replacement.take() {
        // An old incoming generation is reclaimed only in the existing bounded storage
        // quantum. Do not repeat discovery or retain a network request while doing it.
        let (_job, _charge) = charges(c, fencestream::ANSWER_ENVELOPE).await?;
        let (manifest, ready, more) = c
            .with_room(move |room, store, _| {
                let current = binding(room, store)?;
                let ready = room
                    .fence_replace_incoming(
                        store,
                        &manifest,
                        current,
                        crate::transport::quic::unix_now_ms(),
                    )?
                    .is_some();
                let more = if ready {
                    false
                } else {
                    room.fence_maintenance(store, crate::transport::quic::unix_now_ms())?
                };
                Ok((manifest, ready, more))
            })
            .await?;
        asking.active = Some(manifest.subject);
        if !ready {
            if !more {
                // A pin or local publication must change before another scan can help.
                return Err(Error::Profile("room evidence awaits incoming reclamation"));
            }
            asking.replacement = Some(manifest);
        }
        return Ok(true);
    }
    if let Some(subject) = asking.active {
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
            // Release every small page reservation before taking full-artifact work. The
            // existing foreground lane fits this envelope; no capacity is invented here.
            let (_job, _charge) = charges(c, COMPLETE_ENVELOPE).await?;
            let evidence = c
                .with_room(move |room, store, _| {
                    if binding(room, store)? != plan.binding {
                        return Err(Error::StreamRefused("room evidence authorization changed"));
                    }
                    room.fence_finish(store, subject, id)
                })
                .await?;
            if let Some(evidence) = evidence {
                crate::node::actor::fence_admission::admit(c, evidence).await?;
                let mut rooms = lock(&link.rooms);
                let status = &mut rooms.entry(c.room).or_default().status;
                status.admitted = status.admitted.saturating_add(1);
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
        let received = fetch(c, &ask).await?;
        let (_job, _charge) = charges(c, fencestream::ANSWER_ENVELOPE).await?;
        match received.decode(&ask)? {
            Answer::Pages { pages, .. } => {
                c.with_room(move |room, store, _| {
                    let current = binding(room, store)?;
                    if current != plan.binding {
                        return Err(Error::StreamRefused("room evidence authorization changed"));
                    }
                    for (offset, bytes) in pages.into_iter().enumerate() {
                        let index = first as usize + offset;
                        plan.manifest.check_page(index, &bytes)?;
                        room.fence_put_page(store, subject, id, index, &bytes, current)?;
                    }
                    Ok(())
                })
                .await?;
            }
            Answer::Unavailable => {
                // Keep durable progress but do not ask this target again without real news.
                asking.active = None;
                asking.pending(c.room, !asking.deferred.is_empty());
            }
            _ => return Err(Error::MalformedBundle("fence transfer page response")),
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
    let received = fetch(c, &ask).await?;
    let (_job, _charge) = charges(c, fencestream::ANSWER_ENVELOPE).await?;
    let selected = match received.decode(&ask)? {
        Answer::Manifests(manifests) => {
            let mut manifests: BTreeMap<_, _> = manifests
                .into_iter()
                .map(|manifest| (manifest.subject, manifest))
                .collect();
            let mut selected = None;
            for (offset, subject) in candidates {
                let offered = manifests.remove(&subject);
                asking.next = start + offset + 1;
                // Process candidates in their original fair order, including fresh offers
                // before a later resumable plan. A failed subject alone is deferred.
                asking.active = Some(subject);
                let selection = c
                    .with_room(move |room, store, _| {
                        let current = binding(room, store)?;
                        if let Some(manifest) = offered {
                            if room
                                .fence_manifest(store, subject)?
                                .is_some_and(|held| held.id() == manifest.id())
                            {
                                return Ok(Selection {
                                    resume: false,
                                    replacement: None,
                                });
                            }
                            // Verifies room, owner and signature before touching hidden incoming
                            // data. Same-id pages remain intact, including another donor's work.
                            return Ok(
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
                                },
                            );
                        }
                        // An unadvertised saved target may still be held under its exact id.
                        // Keep those useful pages, but never let it preempt an earlier offer.
                        Ok(match room.fence_plan(store, subject)? {
                            Some(plan) if plan.binding == current => Selection {
                                resume: true,
                                replacement: None,
                            },
                            _ => Selection {
                                resume: false,
                                replacement: None,
                            },
                        })
                    })
                    .await?;
                if selection.resume {
                    asking.replacement = selection.replacement;
                    selected = Some((offset, subject));
                    break;
                }
                asking.active = None;
            }
            selected
        }
        Answer::Unavailable => None,
        _ => return Err(Error::MalformedBundle("fence transfer discovery response")),
    };
    asking.next = selected.map_or(end, |(offset, _)| start + offset + 1);
    asking.active = selected.map(|(_, subject)| subject);
    asking.pending(
        c.room,
        asking.active.is_some() || !asking.deferred.is_empty(),
    );
    Ok(true)
}
