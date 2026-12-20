//! Candidate-only automatic conversion and publication. One coalesced room job uses
//! the existing archive lane; each native turn releases admission, room and store.

use super::authority_candidate::{current, refusal, Live};
use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::{Conflicts, VerifiedAuthority};
use crate::governance::sender_statement::SealedSenderArtifact;
use crate::hash::sha256_concat;
use crate::identity::keyagreement::PrekeyBundlePublic;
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

#[derive(Default)]
struct Report {
    message: String,
    published_ms: Option<u64>,
    observed_ms: u64,
    observed_controls: u64,
    observed_by_author: BTreeMap<Digest32, u64>,
    published_by_author: BTreeMap<Digest32, u64>,
    controls_per_second: f64,
}

#[derive(Default)]
struct Room {
    dirty: bool,
    running: bool,
    generation: u64,
    report: Arc<std::sync::Mutex<Report>>,
    cache: Arc<std::sync::Mutex<AuthorityPublication>>,
    instance: Option<std::sync::Weak<crate::node::channel::RoomLock>>,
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
                    capacity: None,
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
            state.generation = next;
            let generation = state.generation;
            let tx = self.net_tx.clone();
            tokio::spawn(async move {
                let result = work.run().await;
                let _ = tx
                    .send(NetEvent::FencePublicationFinished {
                        room: id,
                        generation,
                        result,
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
    ) {
        let Some(state) = self.fence_publication.rooms.get_mut(&room) else {
            return;
        };
        if !state.running || state.generation != generation {
            return;
        }
        state.running = false;
        if let Err(why) = result {
            state
                .report
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .message = why;
        }
        // A change during the job is one follow-on job, never one job per event.
        self.drive_fence_publication();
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
        format!("{}; {}; {}; {debt} control changes observed since restart or publication, {remaining} until refresh; {:.2} controls/s; ordinary suffix verification remains available",
            if report.message.is_empty() { "Pending: initial source/effect conversion" } else { &report.message },
            if state.running { "bounded publication work running behind live work" } else { "publication idle" },
            age.map_or_else(|| "no publication recorded".into(), |age| format!("published {age} ms ago")), report.controls_per_second)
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
    report: Arc<std::sync::Mutex<Report>>,
    cache: Arc<std::sync::Mutex<AuthorityPublication>>,
    capacity: Option<Arc<BufferCharge>>,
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
                Manifest::at_revision(
                    signed.id,
                    token.statement().epoch,
                    subject,
                    revision,
                    now.get(),
                    &data,
                    signed.signer.as_ref(),
                )
            })
            .await?;
        let id = manifest.id();
        self.turn(move |room, store, _| {
            if let Some(plan) = room.fence_plan(store, subject)? {
                if plan.manifest.id() != id {
                    room.fence_discard(store, subject, plan.manifest.id())?;
                }
            }
            Ok(())
        })
        .await?;
        // Reclaim only bounded retired/incomplete pages. The last good generation
        // remains readable until the guarded atomic promotion below.
        loop {
            if !self
                .turn(|room, store, now| room.fence_maintenance(store, now.get()))
                .await?
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        let begin = manifest.clone();
        self.turn(move |room, store, now| {
            room.fence_begin(store, &begin, revision, now.get())
                .map(|_| ())
        })
        .await?;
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
        let token = authority;
        let final_work = self.clone();
        let promoted = self
            .turn(move |room, store, now| {
                room.fence_promote(store, subject, id, revision, || {
                    final_work.check_publication()?;
                    inputs.check(&final_work, room, store, now, &token)
                })?;
                Ok(())
            })
            .await;
        if let Err(error) = promoted {
            let _ = self
                .turn(move |room, store, _| room.fence_discard(store, subject, id))
                .await;
            return Err(error);
        }
        crate::node::history_stream::fence::published(self.me, self.id);
        let mut report = self
            .report
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        report.published_ms = Some(manifest.created_ms);
        report.published_by_author = report.observed_by_author.clone();
        Ok(true)
    }

    async fn run(mut self) -> std::result::Result<(), String> {
        // Continuations own their shared buffer debit for their whole lifetime.
        // Reuse that worker across native slices instead of acquiring a second
        // archive permit while retaining the first. No network wait occurs here.
        let (job, capacity) = self.admitted().await?;
        self.capacity = Some(Arc::new(capacity));
        drop(job);
        let me = self.me;
        let (epoch, creator, members, revision, counters, prior, can_authority) = self
            .turn(move |room, store, now| {
                Ok((
                    room.join_context()?.epoch,
                    room.genesis().creator_pubkey().fingerprint(),
                    room.members(),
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
        let mut unchanged = current_own || prior.is_none();
        let mut missing_authority_recipient = false;
        if unchanged {
            let selective = prior.as_ref().map(|manifest| {
                sha256_concat(&[
                    b"vox/authority-recipient-publication/v1",
                    &revision,
                    &manifest.digest,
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
                    if !present {
                        missing_authority_recipient = true;
                        unchanged = false;
                    }
                }
                let bundle = match self.bundle(epoch, recipient) {
                    Ok(bundle) => bundle,
                    Err(_) => {
                        unchanged = false;
                        continue;
                    }
                };
                let prekey = sha256_concat(&[&bundle.signed_prekey.canonical_body()]);
                let me = self.me;
                let trusted = self.trusted.contains(&recipient);
                if !self
                    .turn(move |room, store, now| {
                        let inputs = room.sender_publication_revision(store, &recipient, now)?;
                        let expected = sha256_concat(&[
                            b"vox/sender-publication/v1",
                            &inputs,
                            &prekey,
                            &[u8::from(trusted)],
                        ]);
                        let sender = room
                            .fence_manifest(
                                store,
                                Subject::Sender {
                                    sender: me,
                                    recipient,
                                },
                            )?
                            .is_some_and(|manifest| manifest.revision == expected);
                        Ok(sender)
                    })
                    .await?
                {
                    unchanged = false;
                }
            }
            if unchanged && (prior.is_some() || members.len() > 1) {
                if let Some(prior) = &prior {
                    self.report
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .published_ms = Some(prior.created_ms);
                }
                self.report.lock().unwrap_or_else(|error| error.into_inner()).message =
                    "Published evidence inputs are unchanged; no full generation or signing on open or unrelated activity".into();
                return Ok(());
            }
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
                let mut builder = self
                    .turn(move |room, store, now| {
                        if !room.authority_projection_current(store, &projection.authority, now)? {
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
                    let (next, complete) = self
                        .turn(move |room, store, _| {
                            let complete = builder.advance(room, store)?;
                            Ok((builder, complete))
                        })
                        .await?;
                    builder = next;
                    if complete {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let signer = Arc::clone(&self.signer);
                let artifact = self
                    .signing_turn(move |room, store, now| {
                        builder.finish(room, store, signer.as_ref(), now)
                    })
                    .await;
                match artifact {
                    Ok(artifact) => built = Some(artifact),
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
        let full_digest = if current_own {
            prior
                .as_ref()
                .map(|manifest| manifest.digest)
                .ok_or_else(|| "Pending: complete authority generation unavailable".to_owned())?
        } else {
            sha256_concat(&[&artifact.to_wire().map_err(refusal)?])
        };
        let selective_revision = sha256_concat(&[
            b"vox/authority-recipient-publication/v1",
            &revision,
            &full_digest,
        ]);
        // Adding a delivery target does not require another signed room cut. Derive
        // missing answers only from a tree reproducing the existing signed root.
        if own && missing_authority_recipient && !generated {
            use crate::governance::authority_tree::{FactKind, Subject as LookupSubject};
            let root = artifact
                .statements
                .first()
                .ok_or("Pending: creator base missing")?
                .statement
                .commitment;
            let targets = members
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
        let selection = if own {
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
        let mut missing = Vec::new();
        for recipient in members
            .into_iter()
            .filter(|recipient| *recipient != self.me)
        {
            if own {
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
                    let selection = Arc::clone(
                        selection
                            .as_ref()
                            .ok_or("Pending: recipient selection index unavailable")?,
                    );
                    let (job, charge) = self.admitted().await?;
                    let bytes = tokio::task::spawn_blocking(move || {
                        let (_job, _charge) = (job, charge);
                        artifact
                            .for_identity_indexed(recipient, &selection)?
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
            let bundle = match self.bundle(epoch, recipient) {
                Ok(bundle) => bundle,
                Err(error) => {
                    missing.push(refusal(error));
                    continue;
                }
            };
            let prekey_id = sha256_concat(&[&bundle.signed_prekey.canonical_body()]);
            let subject = Subject::Sender {
                sender: self.me,
                recipient,
            };
            let trusted = self.trusted.contains(&recipient);
            let sender_revision = self
                .turn(move |room, store, now| {
                    let inputs = room.sender_publication_revision(store, &recipient, now)?;
                    Ok(sha256_concat(&[
                        b"vox/sender-publication/v1",
                        &inputs,
                        &prekey_id,
                        &[u8::from(trusted)],
                    ]))
                })
                .await?;
            if self
                .turn(move |room, store, _| {
                    Ok(room
                        .fence_manifest(store, subject)?
                        .is_some_and(|manifest| manifest.revision == sender_revision))
                })
                .await?
            {
                continue;
            }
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
                    sender_authority
                        .merge_memberships(&answer)
                        .map_err(refusal)?;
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
                    projection,
                )
            };
            let produced = loop {
                let signer = Arc::clone(&self.signer);
                let step = self
                    .signing_turn(move |room, store, now| {
                        let result =
                            room.advance_sender_evidence(store, &mut build, signer.as_ref(), now);
                        Ok((build, result))
                    })
                    .await?;
                build = step.0;
                match step.1 {
                    Ok(Some(artifact)) => break Ok(artifact),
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
        let message = if let Some(error) = authority_error {
            format!("{error}; sender publication uses independently verified held authority when available")
        } else if let Some(error) = missing.first() {
            format!("Published complete generations where supported; {} recipient input(s) pending: {error}", missing.len())
        } else if own {
            "Published administrative and recipient-sealed sender evidence is complete at its exact selected heads".into()
        } else {
            "Held independently verified administrative evidence; published own continuous sender registers where supported".into()
        };
        self.report
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .message = message;
        Ok(())
    }
}
