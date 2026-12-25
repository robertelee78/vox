//! Candidate-only automatic conversion and publication. One coalesced room job uses
//! the existing archive lane; each native turn releases admission, room and store.

use super::authority_candidate::{current, refusal, Live};
use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::{Boundary, Conflicts, VerifiedAuthority};
use crate::governance::sender_statement::SealedSenderArtifact;
use crate::hash::sha256_concat;
use crate::identity::keyagreement::PrekeyBundlePublic;
use crate::node::channel::fence_store::{Reclaim, Release};
use crate::node::channel::governance::candidate::ArtifactBuild;
use crate::node::channel::governance::sender::SenderEvidenceBuild;
use crate::node::channel::{AuthorityPublication, ChannelState};
use crate::node::fence_post::{Manifest, Subject, PAGE_BYTES};
use crate::node::history_budget::{BufferCharge, Job, Lane};
use crate::node::history_stream::Serving;

const QUANTUM: u64 = 128;
const TURN_BYTES: usize = 1024 * 1024;
const WORK_BYTES: usize = 4 * crate::node::fence_post::MAX_BYTES;
const REFRESH_MS: u64 = 60_000;

struct InspectedCut {
    manifest: Digest32,
    revision: Digest32,
    created_ms: u64,
    boundaries: Vec<Boundary>,
    controls: u64,
    max_controls: u64,
    missing_authors: usize,
    sampled_from_ms: u64,
    sampled_to_ms: u64,
}

#[derive(Default)]
struct Report {
    message: String,
    published_ms: Option<u64>,
    observed_ms: u64,
    observed_controls: u64,
    observed_by_author: BTreeMap<Digest32, u64>,
    published_by_author: BTreeMap<Digest32, u64>,
    controls_per_second: f64,
    authority_held: Option<bool>,
    cut: Option<InspectedCut>,
    authority_signatures: u64,
    sender_signatures: u64,
    manifest_signatures: u64,
    promotions: u64,
    last_signed: Option<Digest32>,
    last_promoted: Option<Digest32>,
}

#[derive(Default)]
struct Room {
    dirty: bool,
    running: bool,
    generation: u64,
    report: Arc<std::sync::Mutex<Report>>,
    cache: Arc<std::sync::Mutex<AuthorityPublication>>,
    instance: Option<std::sync::Weak<crate::node::channel::RoomLock>>,
    /// Set by the running job: a sender-input capture was refused while the room's
    /// governance fold was owed, read in the same room turn as the refusal.
    fold_owed: Arc<std::sync::atomic::AtomicBool>,
    /// Such a job finished before that fold settled: its settle publishes once more.
    after_fold: bool,
    /// Written only by this room's single active job, consumed at its completion.
    moved_head: Arc<std::sync::Mutex<Option<Digest32>>>,
    /// The same refused head cannot schedule an unbounded sequence of fresh captures.
    last_moved_head: Option<Digest32>,
}

#[derive(Default)]
pub(super) struct Publications {
    rooms: BTreeMap<Digest32, Room>,
    next: u64,
}

impl Node {
    pub(super) fn schedule_fence_publication(&mut self, room: Digest32) {
        self.fence_publication.rooms.entry(room).or_default().dirty = true;
    }

    pub(super) fn forget_closed_fence_rooms(&mut self) {
        if self.locking > 0 || self.profile.is_none() {
            self.fence_publication.rooms.clear();
            return;
        }
        self.fence_publication
            .rooms
            .retain(|id, _| self.channels.contains_key(id));
    }

    pub(super) fn drive_fence_publication(&mut self) {
        self.forget_closed_fence_rooms();
        if self.locking > 0 || self.profile.is_none() {
            return;
        }
        let pending: Vec<_> = self
            .fence_publication
            .rooms
            .iter()
            .filter(|(_, state)| state.dirty && !state.running)
            .map(|(id, _)| *id)
            .collect();
        for id in pending {
            if let Some(shared) = self.channels.get(&id) {
                let state = self.fence_publication.rooms.entry(id).or_default();
                if state
                    .instance
                    .as_ref()
                    .is_some_and(|previous| !std::ptr::eq(previous.as_ptr(), Arc::as_ptr(shared)))
                {
                    state.cache = Arc::default();
                    state.report = Arc::default();
                    state.after_fold = false;
                    state.last_moved_head = None;
                }
                state.instance = Some(Arc::downgrade(shared));
            }
            let prepared = (|| -> std::result::Result<Work, String> {
                let profile = self.profile.as_ref().ok_or("Pending: node locked")?;
                let live = self.evidence_lifetime(id)?;
                current(&live, id)?;
                let room = self
                    .channels
                    .get(&id)
                    .cloned()
                    .ok_or("Pending: room closed")?;
                let net = self
                    .net
                    .clone()
                    .ok_or("Pending: authenticated connection service unavailable")?;
                let signer = profile.signer_arc().map_err(|error| error.to_string())?;
                let authority = self
                    .computer_authority()
                    .ok_or("Pending: local policy authority unavailable")?;
                Ok(Work {
                    id,
                    room,
                    live,
                    net,
                    signer,
                    authority,
                    me: profile.fingerprint(),
                    store: profile.store_handle(),
                    serving: Arc::clone(&self.serving),
                    secret_work: Arc::clone(&self.secret_work),
                    ring: self
                        .prekeys
                        .clone()
                        .ok_or("Pending: local signed prekeys unavailable")?,
                    incarnation: self.trust_incarnation,
                    drive_holders: self.drive_holders(),
                    clock: Arc::clone(&self.clock),
                    trusted: self
                        .view_tx
                        .borrow()
                        .trusted
                        .iter()
                        .map(|(identity, _)| *identity)
                        .collect(),
                    report: Arc::clone(&self.fence_publication.rooms[&id].report),
                    cache: Arc::clone(&self.fence_publication.rooms[&id].cache),
                    fold_owed: Arc::clone(&self.fence_publication.rooms[&id].fold_owed),
                    moved_head: Arc::clone(&self.fence_publication.rooms[&id].moved_head),
                    capacity: None,
                    blocked: Arc::default(),
                })
            })();
            self.fence_publication.next = self.fence_publication.next.wrapping_add(1);
            let next = self.fence_publication.next;
            let state = self.fence_publication.rooms.entry(id).or_default();
            state.dirty = false;
            let work = match prepared {
                Ok(work) => work,
                Err(why) => {
                    state
                        .report
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .message = why;
                    continue;
                }
            };
            state.running = true;
            state
                .moved_head
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            state
                .fold_owed
                .store(false, std::sync::atomic::Ordering::Release);
            state.generation = next;
            let generation = state.generation;
            let tx = self.net_tx.clone();
            tokio::spawn(async move {
                let blocked = Arc::clone(&work.blocked);
                let moved_head = Arc::clone(&work.moved_head);
                let result = work.run().await;
                let moved_head = moved_head
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .take();
                // The run relinquishes its worker, buffers, signing lifetime and
                // local room before waiting for an existing reader to finish.
                if let Some(release) =
                    Arc::into_inner(blocked).and_then(std::sync::OnceLock::into_inner)
                {
                    release.wait().await;
                    let _ = tx.send(NetEvent::FenceReceived { room: id }).await;
                }
                let _ = tx
                    .send(NetEvent::FencePublicationFinished {
                        room: id,
                        generation,
                        result,
                        moved_head,
                    })
                    .await;
            });
        }
    }

    pub(super) fn finish_fence_publication(
        &mut self,
        room: Digest32,
        generation: u64,
        result: std::result::Result<(), String>,
        moved_head: Option<Digest32>,
    ) {
        let Some(state) = self.fence_publication.rooms.get_mut(&room) else {
            return;
        };
        if !state.running || state.generation != generation {
            return;
        }
        state.running = false;
        let recapture = moved_head.is_some_and(|head| {
            let changed = state.last_moved_head != Some(head);
            state.last_moved_head = Some(head);
            changed
        });
        let fold_owed = state
            .fold_owed
            .swap(false, std::sync::atomic::Ordering::AcqRel);
        if let Err(why) = result {
            state
                .report
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .message = why;
        }
        if fold_owed {
            // The settle may already have come, with no wait to consume: read the fold now.
            // Still owed, or its room busy, it is given a turn and its settle publishes; read
            // current, one rerun follows, which cannot meet this fold owed again.
            let now = self.now_ms();
            let owed = match (
                self.profile.as_ref(),
                self.channels.get(&room).map(|shared| shared.try_lock()),
            ) {
                (Some(profile), Some(Ok(channel))) => {
                    channel.governance_revision(now).is_err()
                        || channel
                            .governance_fold_owed(profile.store())
                            .unwrap_or(true)
                }
                _ => true,
            };
            if owed {
                self.governance_work.wake_room(room);
            }
            if let Some(state) = self.fence_publication.rooms.get_mut(&room) {
                if owed {
                    state.after_fold = true;
                } else {
                    state.dirty = true;
                }
            }
        }
        if recapture {
            if let Some(state) = self.fence_publication.rooms.get_mut(&room) {
                // A pending fold's settlement already owns the next capture.
                if !state.after_fold {
                    state.dirty = true;
                }
            }
        }
        // A change during the job is one follow-on job, never one job per event.
        self.drive_fence_publication();
    }

    /// The room's governance fold settled: whether a publication waited for it.
    pub(super) fn fence_fold_settled(&mut self, room: &Digest32) -> bool {
        self.fence_publication
            .rooms
            .get_mut(room)
            .is_some_and(|state| std::mem::take(&mut state.after_fold))
    }

    pub(super) fn fence_authority_cache(
        &self,
    ) -> BTreeMap<Digest32, std::sync::Weak<std::sync::Mutex<AuthorityPublication>>> {
        self.fence_publication
            .rooms
            .iter()
            .filter(|(id, _)| self.channels.contains_key(*id))
            .map(|(id, state)| (*id, Arc::downgrade(&state.cache)))
            .collect()
    }

    pub(super) fn fence_publication_status(&self, room: &Digest32) -> String {
        let Some(state) = self.fence_publication.rooms.get(room) else {
            return "Pending: automatic evidence conversion has not been scheduled; ordinary verification remains available".into();
        };
        let report = state
            .report
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let age = report
            .published_ms
            .map(|at| self.now_ms().get().saturating_sub(at));
        let debt = report
            .observed_by_author
            .iter()
            .map(|(author, controls)| {
                controls
                    .saturating_sub(report.published_by_author.get(author).copied().unwrap_or(0))
            })
            .max()
            .unwrap_or(0);
        let remaining = QUANTUM.saturating_sub(debt);
        let cut = match &report.cut {
            Some(cut) => format!(
                "persisted authority manifest={} revision={} age={}ms; named-issuer post-cut controls={} max-per-author={}{}; sampled over {}ms, ending {}ms ago",
                crate::node::link::b32_encode(&cut.manifest),
                crate::node::link::b32_encode(&cut.revision),
                self.now_ms().get().saturating_sub(cut.created_ms),
                cut.controls,
                cut.max_controls,
                if cut.missing_authors == 0 { String::new() } else {
                    format!(" (partial: {} author branch(es) unavailable)", cut.missing_authors)
                },
                cut.sampled_to_ms.saturating_sub(cut.sampled_from_ms),
                self.now_ms().get().saturating_sub(cut.sampled_to_ms),
            ),
            None if report.authority_held == Some(true) => "signed administrative manifest held; its cut is not inspected".into(),
            None if report.authority_held == Some(false) => "no available signed administrative base held".into(),
            None => "signed administrative base availability not checked".into(),
        };
        let signed = report
            .last_signed
            .map_or_else(|| "none".into(), |id| crate::node::link::b32_encode(&id));
        let promoted = report
            .last_promoted
            .map_or_else(|| "none".into(), |id| crate::node::link::b32_encode(&id));
        format!("{}; {}; {}; {}; since room open: authority signatures={}, sender signatures={}, manifest signatures={}, new promotions={}, last-signed={}, last-promoted={}; {debt} controls sampled since restart or publication, {remaining} until refresh (not the persisted cut gap); {:.2} controls/s; ordinary suffix verification remains available",
            if report.message.is_empty() { "Pending: initial source/effect conversion" } else { &report.message },
            if state.running { "bounded publication work running behind live work" } else { "publication idle" },
            age.map_or_else(|| "no new publication recorded this open".into(), |age| format!("last new publication {age} ms ago")),
            cut, report.authority_signatures, report.sender_signatures,
            report.manifest_signatures, report.promotions, signed, promoted, report.controls_per_second)
    }
}

#[derive(Clone)]
struct Work {
    id: Digest32,
    me: Digest32,
    room: Arc<crate::node::channel::RoomLock>,
    live: Live,
    net: Arc<NodeNet>,
    store: Arc<Store>,
    signer: Arc<crate::atrest::vault::VaultRootSigner>,
    authority: computer::ComputerAuthority,
    serving: Arc<Serving>,
    secret_work: Arc<tokio::sync::RwLock<()>>,
    ring: Arc<tokio::sync::Mutex<PrekeyRing>>,
    incarnation: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    clock: Clock,
    trusted: BTreeSet<Digest32>,
    drive_holders: BTreeSet<Digest32>,
    report: Arc<std::sync::Mutex<Report>>,
    cache: Arc<std::sync::Mutex<AuthorityPublication>>,
    fold_owed: Arc<std::sync::atomic::AtomicBool>,
    moved_head: Arc<std::sync::Mutex<Option<Digest32>>>,
    capacity: Option<Arc<BufferCharge>>,
    blocked: Arc<std::sync::OnceLock<Release>>,
}

enum NativeTurn<T, F> {
    Complete(T),
    Held(super::private_serve::Released, F),
}

#[derive(Clone)]
enum Inputs {
    Authority(Digest32),
    Selection {
        revision: Digest32,
        digest: Digest32,
    },
    Sender {
        build: Arc<SenderEvidenceBuild>,
        recipient: Digest32,
        prekey: Digest32,
    },
}

impl Inputs {
    fn check(
        &self,
        work: &Work,
        room: &ChannelState,
        store: &Store,
        now: crate::time::Ms,
        token: &VerifiedAuthority,
    ) -> crate::error::Result<()> {
        match self {
            Self::Authority(expected) => {
                room.sender_verified_authority_current(store, token, now)?;
                if room.authority_publication_revision(store, now)? != *expected {
                    return Err(Error::Profile(
                        "Pending: authority inputs changed before publication",
                    ));
                }
            }
            Self::Selection { revision, digest } => {
                let source = room.fence_manifest(store, Subject::Authority(room.me()))?;
                if !room.authority_publication_signer(store, now)?
                    || room.authority_publication_revision(store, now)? != *revision
                    || !source.is_some_and(|m| m.revision == *revision && m.digest == *digest)
                {
                    return Err(Error::Profile("Pending: recipient proof source changed"));
                }
            }
            Self::Sender {
                build,
                recipient,
                prekey,
            } => {
                if !room.sender_evidence_current(store, build, now)? {
                    return Err(Error::Profile(
                        "Pending: sender inputs changed before publication",
                    ));
                }
                let current = work.bundle(token.statement().epoch, *recipient)?;
                if sha256_concat(&[&current.signed_prekey.canonical_body()]) != *prekey {
                    return Err(Error::Profile(
                        "Pending: recipient signed prekey rotated before publication",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Work {
    fn note_head_change(slot: &std::sync::Mutex<Option<Digest32>>, head: Option<Digest32>) {
        if let Some(head) = head {
            *slot.lock().unwrap_or_else(|error| error.into_inner()) = Some(head);
        }
    }

    fn check(&self) -> crate::error::Result<()> {
        current(&self.live, self.id).map_err(|_| {
            Error::Profile("Pending: evidence publication cancelled by room close or lock")
        })?;
        if !self.authority.current()
            || self
                .store
                .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )?
                != self.incarnation
        {
            return Err(Error::Profile(
                "Pending: evidence publication identity or trust incarnation changed",
            ));
        }
        Ok(())
    }

    fn check_publication(&self) -> crate::error::Result<()> {
        self.check()?;
        let locks =
            crate::node::pending_lock::PendingLocks::load(&self.store, self.signer.as_ref())?;
        if locks.for_room(&self.id).next().is_some() {
            return Err(Error::Profile(
                "Pending: evidence publication waits for pending lock",
            ));
        }
        Ok(())
    }

    // Only read-only signing takes this fence. Staging and promotion already
    // acquire the same non-recursive writer through Store::batch.
    async fn signing_turn<T: Send + 'static>(
        &self,
        sign: impl FnOnce(&ChannelState, &Store, crate::time::Ms) -> crate::error::Result<T>
            + Send
            + 'static,
    ) -> std::result::Result<T, String> {
        let work = self.clone();
        self.turn(move |room, store, now| {
            store.with_publication_fence(|| {
                work.check_publication()?;
                sign(room, store, now)
            })
        })
        .await
    }

    async fn admitted(&self) -> std::result::Result<(Job, BufferCharge), String> {
        if let Some(capacity) = &self.capacity {
            self.check().map_err(refusal)?;
            let job = capacity.job();
            let charge = job
                .reserve(0)
                .ok_or_else(|| "Pending: publication buffer ownership unavailable".to_owned())?;
            return Ok((job, charge));
        }
        loop {
            self.check().map_err(refusal)?;
            let job = self.serving.budget.admit_job(self.me, Lane::Archive).await;
            match job.reserve_or_pressure_with_headroom(WORK_BYTES, TURN_BYTES) {
                Ok(charge) => return Ok((job, charge)),
                Err(Error::HistoryCapacity(pressure)) => {
                    drop(job);
                    pressure.released().await;
                }
                Err(error) => return Err(refusal(error)),
            }
        }
    }

    async fn turn<T: Send + 'static>(
        &self,
        mut operation: impl FnOnce(&ChannelState, &Store, crate::time::Ms) -> crate::error::Result<T>
            + Send
            + 'static,
    ) -> std::result::Result<T, String> {
        loop {
            let (job, charge) = self.admitted().await?;
            let lease = Arc::clone(&self.secret_work)
                .try_read_owned()
                .map_err(|_| "Pending: node locking")?;
            let work = self.clone();
            let result = tokio::task::spawn_blocking(move || {
                let (_job, _charge, _lease) = (job, charge, lease);
                work.check()?;
                let room = work.room.blocking_lock();
                let released = room.history_publication_wake();
                if room.authored_save_waits() || room.history_publication_busy(&work.store)? {
                    return Ok(NativeTurn::Held(released, operation));
                }
                operation(&room, &work.store, crate::time::Ms((work.clock)()))
                    .map(NativeTurn::Complete)
            })
            .await
            .map_err(|error| format!("Pending: publication worker stopped: {error}"))?
            .map_err(refusal)?;
            match result {
                NativeTurn::Complete(value) => return Ok(value),
                NativeTurn::Held(released, back) => {
                    operation = back;
                    let mut view = self.live.view.clone();
                    tokio::select! {
                        () = released => {}
                        _ = view.changed() => {}
                    }
                    self.check().map_err(refusal)?;
                }
            }
        }
    }

    fn bundle(&self, epoch: u64, recipient: Digest32) -> crate::error::Result<PrekeyBundlePublic> {
        let bundle = self
            .net
            .board_bundle(&self.id, epoch, &recipient)
            .map(|record| record.prekey_bundle)
            .or_else(|| self.net.board_prejoin_bundle(&self.id, &recipient))
            .ok_or(Error::Profile(
                "Pending: recipient has not provided a verified signed-prekey bundle",
            ))?;
        prekeys::delivery_bundle(
            &bundle,
            (self.clock)(),
            &[],
            prekeys::SpentOneTime::SignedPrekey,
        )
        .map_err(|_| {
            Error::Profile("Pending: recipient signed-prekey bundle is missing, stale or invalid")
        })
    }

    /// Presence discovery reads only bounded exact manifest slots, not held files.
    async fn administrative_manifest(
        &self,
        creator: Digest32,
        members: &[Digest32],
    ) -> std::result::Result<Option<Manifest>, String> {
        let me = self.me;
        let first = self
            .turn(move |room, store, _| {
                for subject in [
                    Subject::Authority(me),
                    Subject::Authority(creator),
                    Subject::AuthorityFor {
                        signer: creator,
                        recipient: me,
                    },
                ] {
                    if let Some(manifest) = room.fence_manifest(store, subject)? {
                        return Ok(Some(manifest));
                    }
                }
                Ok(None)
            })
            .await?;
        if first.is_some() {
            return Ok(first);
        }
        for members in members.chunks(16) {
            let members = members.to_vec();
            let found = self
                .turn(move |room, store, _| {
                    for signer in members {
                        if let Some(manifest) = room.fence_manifest(
                            store,
                            Subject::AuthorityFor {
                                signer,
                                recipient: me,
                            },
                        )? {
                            return Ok(Some(manifest));
                        }
                    }
                    Ok(None)
                })
                .await?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Diagnostic inspection of one retained signed cut, once per changed manifest.
    /// This does not establish authority, reverify a file, or affect permissions.
    async fn observe_cut(&self, manifest: Option<&Manifest>) -> std::result::Result<(), String> {
        let Some(manifest) = manifest else {
            let mut report = self
                .report
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            report.authority_held = Some(false);
            report.cut = None;
            return Ok(());
        };
        let id = manifest.id();
        let cached = {
            let mut report = self
                .report
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            report.authority_held = Some(true);
            report
                .cut
                .as_ref()
                .filter(|cut| cut.manifest == id)
                .map(|cut| cut.boundaries.clone())
        };
        let boundaries = match cached {
            Some(boundaries) => boundaries,
            None => {
                let subject = manifest.subject;
                let bytes = self
                    .turn(move |room, store, _| {
                        Ok(room
                            .fence_load(store, subject)?
                            .filter(|evidence| evidence.manifest.id() == id)
                            .map(|evidence| evidence.bytes))
                    })
                    .await?
                    .ok_or_else(|| {
                        "Pending: authority generation changed during cut inspection".to_owned()
                    })?;
                let room = self.id;
                let epoch = manifest.epoch;
                let (job, charge) = self.admitted().await?;
                tokio::task::spawn_blocking(move || {
                    let (_job, _charge) = (job, charge);
                    let artifact = Artifact::from_wire(&bytes)?;
                    let statement = artifact.statements.last().ok_or(Error::Profile(
                        "Pending: stored authority has no signed cut",
                    ))?;
                    if statement.statement.room != room || statement.statement.epoch != epoch {
                        return Err(Error::Profile(
                            "Unusable: stored authority cut belongs to another room or epoch",
                        ));
                    }
                    Ok(statement.statement.boundaries.clone())
                })
                .await
                .map_err(|error| error.to_string())?
                .map_err(refusal)?
            }
        };
        let sampled_from_ms = (self.clock)();
        let mut sampled_to_ms = sampled_from_ms;
        let mut controls = 0u64;
        let mut max_controls = 0u64;
        let mut missing_authors = 0usize;
        for selected in boundaries.chunks(16) {
            let selected = selected.to_vec();
            let (part, max_part, missing, sampled) = self
                .turn(move |room, store, now| {
                    let read = room.history_read(store)?;
                    let mut controls = 0u64;
                    let mut max_controls = 0u64;
                    let mut missing = 0usize;
                    for boundary in selected {
                        let current = read
                            .sparse_author(
                                &boundary.head.binding.author,
                                crate::log::history::LogScope::Public,
                            )?
                            .and_then(|state| state.committed)
                            .map(|head| read.history_head(&head))
                            .transpose()?
                            .flatten();
                        let Some(current) = current.filter(|head| {
                            head.binding == boundary.head.binding
                                && head.root.leaves >= boundary.head.root.leaves
                                && head.root.controls >= boundary.head.root.controls
                        }) else {
                            missing += 1;
                            continue;
                        };
                        if current.id() != boundary.head.id()
                            && !read.history_head_committed(
                                &boundary.head.id(),
                                boundary.head.binding,
                            )?
                        {
                            missing += 1;
                            continue;
                        }
                        let gap = current.root.controls - boundary.head.root.controls;
                        controls = controls.saturating_add(gap);
                        max_controls = max_controls.max(gap);
                    }
                    Ok((controls, max_controls, missing, now.get()))
                })
                .await?;
            controls = controls.saturating_add(part);
            max_controls = max_controls.max(max_part);
            missing_authors += missing;
            sampled_to_ms = sampled;
            tokio::task::yield_now().await;
        }
        self.report
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .cut = Some(InspectedCut {
            manifest: id,
            revision: manifest.revision,
            created_ms: manifest.created_ms,
            boundaries,
            controls,
            max_controls,
            missing_authors,
            sampled_from_ms,
            sampled_to_ms,
        });
        Ok(())
    }

    async fn checked_artifact(
        &self,
        mut artifact: Artifact,
    ) -> std::result::Result<(Artifact, Arc<VerifiedAuthority>), String> {
        let room = self.id;
        let now = (self.clock)();
        let (job, charge) = self.admitted().await?;
        let (artifact, verified) = tokio::task::spawn_blocking(move || {
            let (_job, _charge) = (job, charge);
            let verified = artifact.verified_authority(room, now, &mut Conflicts::default());
            (artifact, verified)
        })
        .await
        .map_err(|error| error.to_string())?;
        self.check().map_err(refusal)?;
        Ok((artifact, Arc::new(verified.map_err(refusal)?)))
    }

    async fn held_authority(
        &self,
        creator: Digest32,
    ) -> std::result::Result<(Artifact, Arc<VerifiedAuthority>), String> {
        let me = self.me;
        let mut candidates = vec![
            Subject::Authority(me),
            Subject::Authority(creator),
            Subject::AuthorityFor {
                signer: creator,
                recipient: me,
            },
        ];
        let members = self.turn(|room, _, _| Ok(room.members())).await?;
        for members in members.chunks(16) {
            let members = members.to_vec();
            let available = self
                .turn(move |room, store, _| {
                    let mut available = Vec::new();
                    for signer in members {
                        let subject = Subject::AuthorityFor {
                            signer,
                            recipient: me,
                        };
                        if room.fence_manifest(store, subject)?.is_some() {
                            available.push(subject);
                        }
                    }
                    Ok(available)
                })
                .await?;
            candidates.extend(available);
            tokio::task::yield_now().await;
        }
        let mut seen = BTreeSet::new();
        let mut fallback = None;
        let mut reason =
            "Pending: no independently verified creator base is held; ordinary bootstrap required"
                .to_owned();
        for subject in candidates {
            if !seen.insert(subject) {
                continue;
            }
            let bytes = self
                .turn(move |room, store, _| {
                    Ok(room
                        .fence_load(store, subject)?
                        .map(|evidence| evidence.bytes))
                })
                .await?;
            let Some(bytes) = bytes else {
                continue;
            };
            let (job, charge) = self.admitted().await?;
            let decoded = tokio::task::spawn_blocking(move || {
                let (_job, _charge) = (job, charge);
                Artifact::from_wire(&bytes)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(refusal)?;
            let checked = match self.checked_artifact(decoded).await {
                Ok(checked) => checked,
                Err(error) => {
                    reason = error;
                    continue;
                }
            };
            let token = Arc::clone(&checked.1);
            match self
                .turn(move |room, store, now| {
                    room.sender_verified_authority_current(store, &token, now)
                })
                .await
            {
                Ok(()) => return Ok(checked),
                Err(error) => {
                    reason = error;
                    if fallback.is_none() {
                        fallback = Some(checked);
                    }
                }
            }
        }
        // An old valid cut is still useful. A full ordinary verifier may extend
        // its issuer suffix for a sender without minting administrative authority.
        fallback.ok_or(reason)
    }

    async fn publish(
        &self,
        subject: Subject,
        revision: Digest32,
        bytes: Vec<u8>,
        authority: Arc<VerifiedAuthority>,
        inputs: Inputs,
    ) -> std::result::Result<bool, String> {
        let digest = sha256_concat(&[&bytes]);
        let bytes = Arc::new(bytes);
        let me = self.me;
        if self
            .turn(move |room, store, _| {
                Ok(room
                    .fence_manifest(store, subject)?
                    .is_some_and(|manifest| {
                        manifest.owner == me
                            && manifest.revision == revision
                            && manifest.digest == digest
                    }))
            })
            .await?
        {
            return Ok(false);
        }
        let signed = self.clone();
        let data = Arc::clone(&bytes);
        let token = Arc::clone(&authority);
        let guard = inputs.clone();
        let manifest = self
            .signing_turn(move |room, store, now| {
                guard.check(&signed, room, store, now, &token)?;
                let manifest = Manifest::at_revision(
                    signed.id,
                    token.statement().epoch,
                    subject,
                    revision,
                    now.get(),
                    &data,
                    signed.signer.as_ref(),
                )?;
                let mut report = signed
                    .report
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                report.manifest_signatures = report.manifest_signatures.saturating_add(1);
                report.last_signed = Some(manifest.id());
                Ok(manifest)
            })
            .await?;
        let id = manifest.id();
        // A room-wide scan can pass this slot while a reader owns it. Finish
        // this subject first, without scanning unrelated entries at every begin.
        loop {
            let begin = manifest.clone();
            let step = self
                .turn(move |room, store, now| {
                    let step = room.fence_reclaim(store, subject)?;
                    if !matches!(step, Reclaim::Ready) {
                        return Ok(step);
                    }
                    if let Some(plan) = room.fence_plan(store, subject)? {
                        if plan.manifest.id() != id {
                            room.fence_discard(store, subject, plan.manifest.id())?;
                            return Ok(Reclaim::More);
                        }
                    }
                    room.fence_begin(store, &begin, revision, now.get())?;
                    Ok(Reclaim::Ready)
                })
                .await?;
            match step {
                Reclaim::Ready => break,
                Reclaim::More => tokio::task::yield_now().await,
                Reclaim::Pinned(release) => {
                    let _ = self.blocked.set(release);
                    return Err(
                        "Pending: a reader is finishing the previous room evidence transfer".into(),
                    );
                }
            }
        }
        for index in 0..manifest.pages.len() {
            let data = Arc::clone(&bytes);
            self.turn(move |room, store, _| {
                let start = index * PAGE_BYTES;
                let end = (start + PAGE_BYTES).min(data.len());
                room.fence_put_page(store, subject, id, index, &data[start..end], revision)
                    .map(|_| ())
            })
            .await?;
            tokio::task::yield_now().await;
        }
        let published_cut = matches!(subject, Subject::Authority(_))
            .then(|| authority.statement().boundaries.clone());
        let token = authority;
        let final_work = self.clone();
        let promoted = self
            .turn(move |room, store, now| {
                room.fence_promote(store, subject, id, revision, || {
                    final_work.check_publication()?;
                    inputs.check(&final_work, room, store, now, &token)
                })?;
                Ok(now.get())
            })
            .await;
        let promoted_ms = match promoted {
            Ok(at) => at,
            Err(error) => {
                let _ = self
                    .turn(move |room, store, _| room.fence_discard(store, subject, id))
                    .await;
                return Err(error);
            }
        };
        crate::node::history_stream::fence::published(self.me, self.id);
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        report.published_ms = Some(promoted_ms);
        report.published_by_author = report.observed_by_author.clone();
        report.promotions = report.promotions.saturating_add(1);
        report.last_promoted = Some(manifest.id());
        if let Some(boundaries) = published_cut {
            report.authority_held = Some(true);
            report.cut = Some(InspectedCut {
                manifest: manifest.id(),
                revision: manifest.revision,
                created_ms: manifest.created_ms,
                boundaries,
                controls: 0,
                max_controls: 0,
                missing_authors: 0,
                sampled_from_ms: promoted_ms,
                sampled_to_ms: promoted_ms,
            });
        }
        Ok(true)
    }

    async fn run(mut self) -> std::result::Result<(), String> {
        // Continuations own their shared buffer debit for their whole lifetime.
        // Reuse that worker across native slices instead of acquiring a second
        // archive permit while retaining the first. No network wait occurs here.
        let (job, capacity) = self.admitted().await?;
        self.capacity = Some(Arc::new(capacity));
        drop(job);
        super::fence_admission::refresh(&self.serving, &self.room, &self.store, &self.cache)
            .await
            .map_err(refusal)?;
        let promotions_before = self
            .report
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .promotions;
        let me = self.me;
        let (epoch, creator, members, proof_members, revision, counters, prior, can_authority) =
            self.turn(move |room, store, now| {
                let members = room.members();
                let mut proof_members = Vec::new();
                for member in &members {
                    if room.room_peer_current(store, member)? {
                        proof_members.push(*member);
                    }
                }
                Ok((
                    room.join_context()?.epoch,
                    room.genesis().creator_pubkey().fingerprint(),
                    members,
                    proof_members,
                    room.authority_publication_revision(store, now)?,
                    room.authority_publication_controls(store)?,
                    room.fence_manifest(store, Subject::Authority(me))?,
                    room.authority_publication_signer(store, now)?,
                ))
            })
            .await?;
        let controls = counters
            .values()
            .fold(0u64, |sum, count| sum.saturating_add(*count));
        let refresh = {
            let now = (self.clock)();
            let mut report = self
                .report
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if now > report.observed_ms && report.observed_ms != 0 {
                report.controls_per_second =
                    controls.saturating_sub(report.observed_controls) as f64 * 1000.0
                        / (now - report.observed_ms) as f64;
            }
            if report.observed_ms == 0 {
                // Scheduling samples begin here after restart. This is not a
                // claim that the persisted cut covers these controls.
                report.published_by_author = counters.clone();
            }
            report.observed_ms = now;
            report.observed_controls = controls;
            report.observed_by_author = counters;
            prior.as_ref().is_some_and(|manifest| {
                let debt = report
                    .observed_by_author
                    .iter()
                    .map(|(author, controls)| {
                        controls.saturating_sub(
                            report.published_by_author.get(author).copied().unwrap_or(0),
                        )
                    })
                    .max()
                    .unwrap_or(0);
                debt >= QUANTUM
                    || (debt != 0 && now.saturating_sub(manifest.created_ms) >= REFRESH_MS)
            })
        };
        let current_own = prior
            .as_ref()
            .is_some_and(|manifest| manifest.revision == revision && !refresh);
        let mut sender_targets = BTreeMap::new();
        let mut missing = Vec::new();
        let mut missing_authority_recipient = false;
        let mut member_bytes = Vec::with_capacity(proof_members.len() * 32);
        for member in &proof_members {
            member_bytes.extend_from_slice(member);
        }
        let member_digest = sha256_concat(&[&member_bytes]);
        let selective = prior
            .as_ref()
            .filter(|_| current_own && can_authority)
            .map(|manifest| {
                sha256_concat(&[
                    b"vox/authority-recipient-publication/v2",
                    &revision,
                    &manifest.digest,
                    &member_digest,
                ])
            });
        for recipient in members
            .iter()
            .copied()
            .filter(|recipient| *recipient != self.me)
        {
            if let Some(expected) = selective {
                let me = self.me;
                let present = self
                    .turn(move |room, store, _| {
                        Ok(room
                            .fence_manifest(
                                store,
                                Subject::AuthorityFor {
                                    signer: me,
                                    recipient,
                                },
                            )?
                            .is_some_and(|manifest| manifest.revision == expected))
                    })
                    .await?;
                missing_authority_recipient |= !present;
            }
            let bundle = match self.bundle(epoch, recipient) {
                Ok(bundle) => bundle,
                Err(error) => {
                    missing.push(refusal(error));
                    continue;
                }
            };
            let prekey = sha256_concat(&[&bundle.signed_prekey.canonical_body()]);
            let me = self.me;
            let trusted = self.trusted.contains(&recipient);
            let drive = self.drive_holders.contains(&recipient);
            let (expected, present) = self
                .turn(move |room, store, now| {
                    let inputs = room.sender_publication_revision(store, &recipient, now)?;
                    let expected = sha256_concat(&[
                        b"vox/sender-publication/v1",
                        &inputs,
                        &prekey,
                        &[u8::from(trusted), u8::from(drive)],
                    ]);
                    let present = room
                        .fence_manifest(
                            store,
                            Subject::Sender {
                                sender: me,
                                recipient,
                            },
                        )?
                        .is_some_and(|manifest| manifest.revision == expected);
                    Ok((expected, present))
                })
                .await?;
            if !present {
                sender_targets.insert(recipient, (bundle, prekey, expected));
            }
        }
        let held_manifest = if prior.is_none() {
            self.administrative_manifest(creator, &members).await?
        } else {
            None
        };
        let administrative = prior.as_ref().or(held_manifest.as_ref());
        self.observe_cut(administrative).await?;
        let needs_authority = !current_own && can_authority;
        if administrative.is_none() && (!needs_authority || self.me != creator) {
            self.report.lock().unwrap_or_else(|error| error.into_inner()).message = format!(
                "Pending: no signed administrative base is held; waiting for the creator or an eligible holder; {} recipient signed-prekey wait(s); no new generation signed",
                missing.len(),
            );
            return Ok(());
        }
        if !needs_authority && !missing_authority_recipient && sender_targets.is_empty() {
            let message = if let Some(reason) = missing.first() {
                format!(
                    "Waiting for {} recipient signed-prekey input(s): {reason}; other target revisions are unchanged; no new generation signed",
                    missing.len(),
                )
            } else {
                "Stored target revisions are unchanged; no new generation signed or published"
                    .into()
            };
            self.report
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .message = message;
            return Ok(());
        }
        let mut built = None;
        let mut authority_error = None;
        if !current_own && can_authority {
            let base = if self.me == creator {
                None
            } else {
                let me = self.me;
                self.turn(move |room, store, _| {
                    let full = room.fence_load(store, Subject::Authority(creator))?;
                    let selective = if full.is_none() {
                        room.fence_load(
                            store,
                            Subject::AuthorityFor {
                                signer: creator,
                                recipient: me,
                            },
                        )?
                    } else {
                        None
                    };
                    Ok(full.or(selective).map(|evidence| evidence.bytes))
                })
                .await?
            };
            if self.me == creator || base.is_some() {
                let projection = loop {
                    let cache = Arc::clone(&self.cache);
                    let result = self
                        .turn(move |room, store, now| {
                            let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
                            room.advance_authority_publication(store, &mut cache, now)
                        })
                        .await?;
                    if let Some(projection) = result {
                        break projection;
                    }
                    tokio::task::yield_now().await;
                };
                let previous = if self.me == creator && prior.is_some() {
                    self.turn(move |room, store, _| {
                        Ok(room
                            .fence_load(store, Subject::Authority(me))?
                            .map(|evidence| evidence.bytes))
                    })
                    .await?
                } else {
                    None
                };
                let previous = if let Some(previous) = previous {
                    let (job, charge) = self.admitted().await?;
                    Some(
                        tokio::task::spawn_blocking(move || {
                            let (_job, _charge) = (job, charge);
                            Artifact::from_wire(&previous)
                        })
                        .await
                        .map_err(|error| error.to_string())?
                        .map_err(refusal)?,
                    )
                } else {
                    None
                };
                let signer = Arc::clone(&self.signer);
                let moved_head = Arc::clone(&self.moved_head);
                let mut builder = self
                    .turn(move |room, store, now| {
                        if !room.authority_projection_current(store, &projection.authority, now)? {
                            if let Ok(head) = room.authority_projection_head_change(
                                store,
                                &projection.authority,
                                now,
                            ) {
                                Self::note_head_change(&moved_head, head);
                            }
                            return Err(Error::Profile(
                                "Pending: selected publication sources moved",
                            ));
                        }
                        let mut builder = ArtifactBuild::new(
                            room,
                            projection,
                            signer.as_ref(),
                            me,
                            base.as_deref(),
                            now.get(),
                        )?;
                        if let Some(previous) = previous {
                            builder.reuse_previous(previous);
                        }
                        Ok(builder)
                    })
                    .await?;
                loop {
                    let moved_head = Arc::clone(&self.moved_head);
                    let (next, complete) = self
                        .turn(move |room, store, _| {
                            let result = builder.advance(room, store);
                            if result.is_err() {
                                if let Ok(head) =
                                    builder.publication_advance_head_change(room, store)
                                {
                                    Self::note_head_change(&moved_head, head);
                                }
                            }
                            Ok((builder, result?))
                        })
                        .await?;
                    builder = next;
                    if complete {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let signer = Arc::clone(&self.signer);
                let moved_head = Arc::clone(&self.moved_head);
                let artifact = self
                    .signing_turn(move |room, store, now| {
                        let observed_head = builder.publication_head_change(room, store, now);
                        let result = builder.finish(room, store, signer.as_ref(), now);
                        if result.is_err() {
                            if let Ok(head) = observed_head {
                                Self::note_head_change(&moved_head, head);
                            }
                        }
                        result
                    })
                    .await;
                match artifact {
                    Ok(artifact) => {
                        let mut report = self
                            .report
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        report.authority_signatures = report.authority_signatures.saturating_add(1);
                        built = Some(artifact);
                    }
                    Err(error) => authority_error = Some(error),
                }
            } else {
                authority_error = Some("Pending: creator has not supplied an independently verified first base; no automatic successor".into());
            }
        }
        let generated = built.is_some();
        let (mut artifact, verified) = if let Some(artifact) = built {
            self.checked_artifact(artifact).await?
        } else {
            self.held_authority(creator).await?
        };
        let own = can_authority
            && (generated || current_own)
            && artifact
                .statements
                .last()
                .is_some_and(|statement| statement.statement.signer == self.me);
        if own && generated {
            self.publish(
                Subject::Authority(self.me),
                revision,
                artifact.to_wire().map_err(refusal)?,
                Arc::clone(&verified),
                Inputs::Authority(revision),
            )
            .await?;
        }
        let selection_source = if own {
            let full_digest = if current_own {
                prior
                    .as_ref()
                    .map(|manifest| manifest.digest)
                    .ok_or_else(|| {
                        "Pending: complete authority generation unavailable".to_owned()
                    })?
            } else {
                sha256_concat(&[&artifact.to_wire().map_err(refusal)?])
            };
            let selective_revision = sha256_concat(&[
                b"vox/authority-recipient-publication/v2",
                &revision,
                &full_digest,
                &member_digest,
            ]);
            Some((full_digest, selective_revision))
        } else {
            None
        };
        // Adding a delivery target does not require another signed room cut. Derive
        // missing answers only from a tree reproducing the existing signed root.
        if own && (generated || missing_authority_recipient) {
            use crate::governance::authority_tree::{FactKind, Subject as LookupSubject};
            let root = artifact
                .statements
                .first()
                .ok_or("Pending: creator base missing")?
                .statement
                .commitment;
            let targets = proof_members
                .iter()
                .copied()
                .map(|identity| LookupSubject {
                    kind: FactKind::Membership,
                    identity,
                })
                .collect::<Vec<_>>();
            artifact = tokio::task::spawn_blocking(move || {
                artifact.ensure_lookups(root, targets)?;
                Ok::<_, Error>(artifact)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(refusal)?;
        }
        let artifact = Arc::new(artifact);
        let selection = if own && (generated || missing_authority_recipient) {
            let indexed = Arc::clone(&artifact);
            let (job, charge) = self.admitted().await?;
            Some(Arc::new(
                tokio::task::spawn_blocking(move || {
                    let (_job, _charge) = (job, charge);
                    indexed.selection_index()
                })
                .await
                .map_err(|error| error.to_string())?
                .map_err(refusal)?,
            ))
        } else {
            None
        };
        let proof_members = Arc::new(proof_members);
        for recipient in members
            .into_iter()
            .filter(|recipient| *recipient != self.me)
        {
            if let Some((full_digest, selective_revision)) = selection_source {
                let subject = Subject::AuthorityFor {
                    signer: self.me,
                    recipient,
                };
                let unchanged = self
                    .turn(move |room, store, _| {
                        Ok(room
                            .fence_manifest(store, subject)?
                            .is_some_and(|manifest| manifest.revision == selective_revision))
                    })
                    .await?;
                if !unchanged {
                    let artifact = Arc::clone(&artifact);
                    let proof_members = Arc::clone(&proof_members);
                    let selection = Arc::clone(
                        selection
                            .as_ref()
                            .ok_or("Pending: recipient selection index unavailable")?,
                    );
                    let (job, charge) = self.admitted().await?;
                    let bytes = tokio::task::spawn_blocking(move || {
                        let (_job, _charge) = (job, charge);
                        artifact
                            .for_members_indexed(recipient, &proof_members, &selection)?
                            .to_wire()
                    })
                    .await
                    .map_err(|error| error.to_string())?
                    .map_err(refusal)?;
                    self.publish(
                        subject,
                        selective_revision,
                        bytes,
                        Arc::clone(&verified),
                        Inputs::Selection {
                            revision,
                            digest: full_digest,
                        },
                    )
                    .await?;
                }
            }
            let Some((bundle, prekey_id, sender_revision)) = sender_targets.remove(&recipient)
            else {
                continue;
            };
            let subject = Subject::Sender {
                sender: self.me,
                recipient,
            };
            let mut sender_authority = (*verified).clone();
            if sender_authority.membership(&recipient).is_none() {
                let signer = sender_authority.statement().signer;
                let held = self
                    .turn(move |room, store, _| {
                        Ok(room
                            .fence_load(store, Subject::AuthorityFor { signer, recipient })?
                            .map(|evidence| evidence.bytes))
                    })
                    .await?;
                if let Some(bytes) = held {
                    let room = self.id;
                    let now = (self.clock)();
                    let (job, charge) = self.admitted().await?;
                    let answer = tokio::task::spawn_blocking(move || {
                        let (_job, _charge) = (job, charge);
                        Artifact::from_wire(&bytes)?.verified_authority(
                            room,
                            now,
                            &mut Conflicts::default(),
                        )
                    })
                    .await
                    .map_err(|error| error.to_string())?
                    .map_err(refusal)?;
                    // An older recipient answer may still be in flight. It
                    // says nothing about the new cut. Fall through to the
                    // ordinary complete projection, just as for a missing answer.
                    if sender_authority.id() == answer.id()
                        && sender_authority.basis() == answer.basis()
                    {
                        sender_authority
                            .merge_memberships(&answer)
                            .map_err(refusal)?;
                    }
                }
            }
            let has_recipient = sender_authority.membership(&recipient).is_some();
            let token = sender_authority.clone();
            let portable_current = has_recipient
                && self
                    .turn(move |room, store, now| {
                        room.sender_verified_authority_current(store, &token, now)
                    })
                    .await
                    .is_ok();
            let mut build = if portable_current {
                SenderEvidenceBuild::from_verified(
                    recipient,
                    self.trusted.contains(&recipient),
                    self.drive_holders.contains(&recipient),
                    sender_authority,
                )
            } else {
                // Only an independently complete ordinary administrative suffix
                // can extend an older base here. A cut-only node stays pending;
                // no advertised head or numeric cursor is substituted.
                let projection = loop {
                    let cache = Arc::clone(&self.cache);
                    let result = self
                        .turn(move |room, store, now| {
                            let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
                            room.publication_sender_projection(store, &mut cache, now)
                        })
                        .await;
                    match result {
                        Ok(Some(projection)) => break Some(projection),
                        Ok(None) => tokio::task::yield_now().await,
                        Err(error) => {
                            missing.push(error);
                            break None;
                        }
                    }
                };
                let Some(projection) = projection else {
                    continue;
                };
                SenderEvidenceBuild::from_projection(
                    recipient,
                    self.trusted.contains(&recipient),
                    self.drive_holders.contains(&recipient),
                    projection,
                )
            };
            let produced = loop {
                let signer = Arc::clone(&self.signer);
                let step = self
                    .signing_turn(move |room, store, now| {
                        let result =
                            room.advance_sender_evidence(store, &mut build, signer.as_ref(), now);
                        // The same room turn as a refused capture: what its fold still owed.
                        let fold_owed = result.is_err() && room.governance_fold_owed(store)?;
                        Ok((build, result, fold_owed))
                    })
                    .await?;
                build = step.0;
                if step.2 {
                    self.fold_owed
                        .store(true, std::sync::atomic::Ordering::Release);
                }
                match step.1 {
                    Ok(Some(artifact)) => {
                        let mut report = self
                            .report
                            .lock()
                            .unwrap_or_else(|error| error.into_inner());
                        report.sender_signatures = report.sender_signatures.saturating_add(1);
                        break Ok(artifact);
                    }
                    Ok(None) => tokio::task::yield_now().await,
                    Err(error) => break Err(refusal(error)),
                }
            };
            let produced = match produced {
                Ok(produced) => produced,
                Err(error) => {
                    missing.push(error);
                    continue;
                }
            };
            let context = self.turn(|room, _, _| room.join_context()).await?;
            let work = self.clone();
            let (job, charge) = self.admitted().await?;
            let lease = Arc::clone(&self.secret_work)
                .try_read_owned()
                .map_err(|_| "Pending: node locking")?;
            let bytes = tokio::task::spawn_blocking(move || {
                let (_job, _charge, _lease) = (job, charge, lease);
                work.check()?;
                let ring = work.ring.blocking_lock();
                SealedSenderArtifact::seal(
                    &produced,
                    ring.identity_dh(),
                    &bundle,
                    &context,
                    (work.clock)(),
                )?
                .to_wire()
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(refusal)?;
            self.publish(
                subject,
                sender_revision,
                bytes,
                Arc::clone(&verified),
                Inputs::Sender {
                    build: Arc::new(build),
                    recipient,
                    prekey: prekey_id,
                },
            )
            .await?;
        }
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let promoted = report.promotions.saturating_sub(promotions_before);
        report.message = if let Some(error) = authority_error {
            format!("{error}; {promoted} new immutable generation(s) published")
        } else if let Some(error) = missing.first() {
            format!("{promoted} new immutable generation(s) published; {} recipient input(s) pending: {error}", missing.len())
        } else if promoted == 0 {
            "No new immutable generation published; retained evidence was not replaced".into()
        } else {
            format!(
                "{promoted} new immutable generation(s) published at their exact selected heads"
            )
        };
        Ok(())
    }
}
