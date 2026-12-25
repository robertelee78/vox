//! Candidate-only read-only evidence work. Native slices relinquish the room;
//! portable verification is independent of local settlement and signing authority.

use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::Conflicts;
use crate::governance::sender_statement::SealedSenderArtifact;
use crate::node::api::GovernancePage;
use crate::node::channel::governance::candidate::{equivalence, ArtifactBuild};
use crate::node::channel::governance::sender::{SenderEvidenceBuild, SenderEvidenceVerify};
use crate::node::channel::{AuthorityDerivation, AuthorityProjection};

type Answer = std::result::Result<crate::node::channel::history::Reply, String>;
pub(super) fn refusal(error: crate::error::Error) -> String {
    match error {
        crate::error::Error::Profile(why)
            if why.starts_with("Pending:")
                || why.starts_with("Unusable:")
                || why.starts_with("Denied:") =>
        {
            why.to_owned()
        }
        crate::error::Error::Profile(why) => format!("Pending: {why}"),
        error => format!("Unusable: {error}"),
    }
}
#[derive(Clone)]
pub(super) struct Live {
    pub(super) view: watch::Receiver<NodeView>,
    resource: Arc<crate::node::channel::history::ReadResource>,
}
pub(super) fn current(live: &Live, room: Digest32) -> std::result::Result<(), String> {
    if live.view.has_changed().is_err() {
        return Err("Pending: the node stopped".into());
    }
    let view = live.view.borrow();
    if view.locked
        || view.locking
        || !view.open_channels.iter().any(|detail| {
            detail.channel_id == room
                && detail
                    .history_read
                    .as_ref()
                    .is_some_and(|resource| Arc::ptr_eq(resource, &live.resource))
        })
    {
        return Err("Pending: the room closed or the node locked".into());
    }
    Ok(())
}

impl Node {
    pub(super) fn evidence_lifetime(&self, id: Digest32) -> std::result::Result<Live, String> {
        let view = self.view_tx.subscribe();
        let resource = view
            .borrow()
            .open_channels
            .iter()
            .find(|detail| detail.channel_id == id)
            .and_then(|detail| detail.history_read.clone())
            .ok_or_else(|| "Pending: room saved-read instance unavailable".to_owned())?;
        Ok(Live { view, resource })
    }

    pub(super) async fn begin_sender_candidate(
        &self,
        id: Digest32,
        peer: Digest32,
        input: Option<Vec<u8>>,
        reply: oneshot::Sender<Answer>,
    ) {
        let prepared = async {
            let live = self.evidence_lifetime(id)?;
            current(&live, id)?;
            let trusted = reads(&live, &peer);
            let drive_trusted = self.drive_holders().contains(&peer);
            if input.is_some() && !trusted {
                return Err("Unusable: this node does not trust the requested sender".to_owned());
            }
            let profile = self.profile.as_ref().ok_or("the node is locked")?;
            let room = self.channels.get(&id).cloned().ok_or("room not open")?;
            let ring = self.prekeys.clone().ok_or("Pending: no local prekeys")?;
            let bundle = if input.is_none() {
                Some(
                    self.delivery_bundle_or_signed(&id, peer)
                        .await
                        .map_err(|_| "Pending: no current verified recipient bundle")?,
                )
            } else {
                None
            };
            Ok(SenderWork {
                live,
                room,
                id,
                peer,
                trusted,
                drive_trusted,
                incarnation: self.trust_incarnation,
                ring,
                bundle,
                input,
                store: profile.store_handle(),
                signer: profile.signer_arc().map_err(|e| e.to_string())?,
                me: profile.fingerprint(),
                clock: Arc::clone(&self.clock),
            })
        }
        .await;
        match prepared {
            Ok(work) => {
                tokio::spawn(async move {
                    let result = work.run().await;
                    let _ =
                        reply.send(result.map(crate::node::channel::history::Reply::Governance));
                });
            }
            Err(why) => {
                let _ = reply.send(Err(why));
            }
        }
    }

    pub(super) fn begin_authority_candidate(
        &self,
        channel_id: Digest32,
        target: Digest32,
        artifact: Option<Vec<u8>>,
        base: Option<Vec<u8>>,
        prior: Option<Vec<u8>>,
        reply: oneshot::Sender<Answer>,
    ) {
        let prepared = (|| {
            let profile = self
                .profile
                .as_ref()
                .ok_or_else(|| "the node is locked".to_owned())?;
            let room = self
                .channels
                .get(&channel_id)
                .cloned()
                .ok_or_else(|| "room not open".to_owned())?;
            let signer = if artifact.is_none() {
                Some(profile.signer_arc().map_err(|e| e.to_string())?)
            } else {
                None
            };
            let live = self.evidence_lifetime(channel_id)?;
            Ok::<_, String>((room, profile.store_handle(), signer, self.now_ms(), live))
        })();
        let (room, store, signer, now, live) = match prepared {
            Ok(v) => v,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        tokio::spawn(async move {
            let result = run(Inputs {
                room,
                store,
                signer,
                channel_id,
                target,
                bytes: artifact,
                base,
                prior,
                now,
                live,
            })
            .await;
            let _ = reply.send(result.map(crate::node::channel::history::Reply::Governance));
        });
    }
}

fn reads(live: &Live, peer: &Digest32) -> bool {
    live.view
        .borrow()
        .trusted
        .binary_search_by_key(peer, |(id, _)| *id)
        .is_ok()
}

/// The signed, sealed file is read-only. Never take a room lock while a
/// prekey operation holds the ring, or keep a room guard across a yield.
struct SenderWork {
    live: Live,
    room: Arc<crate::node::channel::RoomLock>,
    id: Digest32,
    me: Digest32,
    peer: Digest32,
    trusted: bool,
    drive_trusted: bool,
    incarnation: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    store: Arc<Store>,
    signer: Arc<crate::atrest::vault::VaultRootSigner>,
    ring: Arc<tokio::sync::Mutex<PrekeyRing>>,
    bundle: Option<crate::identity::keyagreement::PrekeyBundlePublic>,
    input: Option<Vec<u8>>,
    clock: Clock,
}

impl SenderWork {
    fn check(&self) -> std::result::Result<(), String> {
        current(&self.live, self.id)?;
        if self.trusted != reads(&self.live, &self.peer)
            || self
                .store
                .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )
                .map_err(refusal)?
                != self.incarnation
        {
            return Err("Pending: local trust changed during sender inspection".into());
        }
        Ok(())
    }

    fn turn<T>(
        &self,
        f: impl FnOnce(&crate::node::channel::ChannelState, crate::time::Ms) -> crate::error::Result<T>,
    ) -> std::result::Result<T, String> {
        let room = self.room.blocking_lock();
        self.store
            .with_publication_fence(|| {
                self.check()
                    .map_err(|_| crate::error::Error::Profile("sender inspection cancelled"))?;
                let pending = crate::node::pending_lock::PendingLocks::load(
                    &self.store,
                    self.signer.as_ref(),
                )?;
                if pending.for_room(&self.id).next().is_some() {
                    return Err(crate::error::Error::Profile(
                        "sender evidence waits for pending lock",
                    ));
                }
                f(&room, crate::time::Ms((self.clock)()))
            })
            .map_err(refusal)
    }

    async fn run(mut self) -> std::result::Result<GovernancePage, String> {
        let context = self.room.lock().await.join_context().map_err(refusal)?;
        self.check()?;
        if let Some(bytes) = self.input.take() {
            let ring = Arc::clone(&self.ring);
            let (room, peer, me) = (self.id, self.peer, self.me);
            let clock = Arc::clone(&self.clock);
            let mut work = tokio::task::spawn_blocking(move || {
                let sealed = SealedSenderArtifact::from_wire(&bytes)?;
                let opened = sealed.open(&ring.blocking_lock(), &context, peer, me, clock())?;
                opened
                    .verify_originals(room, peer, me)
                    .map(SenderEvidenceVerify::new)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(refusal)?;
            for _ in 0..4096 {
                let (next, next_work, result) = tokio::task::spawn_blocking(move || {
                    let result = self.turn(|room, now| {
                        room.advance_verify_sender_evidence(&self.store, &mut work, now, false)
                    });
                    (self, work, result)
                })
                .await
                .map_err(|e| e.to_string())?;
                self = next;
                work = next_work;
                self.check()?;
                if let Some(summary) = result? {
                    return Ok(GovernancePage::Sender {
                        artifact: None,
                        summary,
                    });
                }
                tokio::task::yield_now().await;
            }
        } else {
            let mut work = SenderEvidenceBuild::new(self.peer, self.trusted, self.drive_trusted);
            for _ in 0..4096 {
                let (next, next_work, result) = tokio::task::spawn_blocking(move || {
                    let result = self.turn(|room, now| {
                        room.advance_sender_evidence(
                            &self.store,
                            &mut work,
                            self.signer.as_ref(),
                            now,
                        )
                    });
                    (self, work, result)
                })
                .await
                .map_err(|e| e.to_string())?;
                self = next;
                work = next_work;
                self.check()?;
                if let Some(artifact) = result? {
                    let bundle = self
                        .bundle
                        .take()
                        .ok_or("Pending: recipient bundle unavailable")?;
                    return tokio::task::spawn_blocking(move || {
                        let sealed = SealedSenderArtifact::seal(
                            &artifact,
                            self.ring.blocking_lock().identity_dh(),
                            &bundle,
                            &context,
                            (self.clock)(),
                        )
                        .map_err(refusal)?;
                        let bytes = sealed.to_wire().map_err(refusal)?;
                        if !self.turn(|room, now| {
                            room.sender_evidence_current(&self.store, &work, now)
                        })? {
                            return Err("Pending: sender state changed before export".into());
                        }
                        Ok(GovernancePage::Sender {
                            artifact: Some(bytes),
                            summary:
                                "Sealed for the selected recipient. No key or permission installed."
                                    .to_owned(),
                        })
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                }
                tokio::task::yield_now().await;
            }
        }
        Err("Pending: sender evidence work limit reached".into())
    }
}

async fn derive(
    room: Arc<crate::node::channel::RoomLock>,
    store: Arc<Store>,
    now: crate::time::Ms,
    live: &Live,
    id: Digest32,
) -> std::result::Result<AuthorityProjection, String> {
    let mut work = AuthorityDerivation::new();
    for _ in 0..4096 {
        current(live, id)?;
        let room = Arc::clone(&room);
        let store = Arc::clone(&store);
        let (next, result) = tokio::task::spawn_blocking(move || {
            let room = room.blocking_lock();
            let result = room.derive_authority(&store, &mut work, now);
            (work, result)
        })
        .await
        .map_err(|e| format!("Pending: authority reader stopped: {e}"))?;
        work = next;
        match result {
            Ok(Some(projection)) => return Ok(projection),
            Ok(None) => tokio::task::yield_now().await,
            Err(error) => return Err(refusal(error)),
        }
    }
    Err("Pending: bounded authority derivation work exhausted".into())
}

struct Inputs {
    room: Arc<crate::node::channel::RoomLock>,
    store: Arc<Store>,
    signer: Option<Arc<crate::atrest::vault::VaultRootSigner>>,
    channel_id: Digest32,
    target: Digest32,
    bytes: Option<Vec<u8>>,
    base: Option<Vec<u8>>,
    prior: Option<Vec<u8>>,
    now: crate::time::Ms,
    live: Live,
}
async fn run(inputs: Inputs) -> std::result::Result<GovernancePage, String> {
    let Inputs {
        room,
        store,
        signer,
        channel_id,
        target,
        bytes,
        base,
        prior,
        now,
        live,
    } = inputs;
    if let Some(bytes) = bytes {
        // No signer and no local settled projection is acquired before this portable verdict.
        let (artifact, portable, mut conflicts) = tokio::task::spawn_blocking(move || {
            let mut conflicts = Conflicts::default();
            if let Some(prior) = prior {
                let prior = Artifact::from_wire(&prior)
                    .and_then(|mut prior| prior.verified_base(channel_id, &mut conflicts));
                if let Err(error) = prior {
                    return (None, refusal(error), conflicts);
                }
            }
            match Artifact::from_wire(&bytes) {
                Ok(mut artifact) => {
                    let portable =
                        match artifact.portable(channel_id, target, now.get(), &mut conflicts) {
                            Ok(result) => result,
                            Err(error) => refusal(error),
                        };
                    (Some(artifact), portable, conflicts)
                }
                Err(e) => (None, format!("Unusable: {e}"), conflicts),
            }
        })
        .await
        .map_err(|e| format!("authority verification worker stopped: {e}"))?;
        let equivalence = if let Some(mut artifact) = artifact {
            match derive(
                Arc::clone(&room),
                Arc::clone(&store),
                now,
                &live,
                channel_id,
            )
            .await
            {
                Ok(projection) => tokio::task::spawn_blocking(move || {
                    equivalence(
                        &projection,
                        &mut artifact,
                        target,
                        now.get(),
                        &mut conflicts,
                    )
                    .unwrap_or_else(refusal)
                })
                .await
                .map_err(|e| format!("authority comparison worker stopped: {e}"))?,
                Err(why) => why,
            }
        } else {
            "Unusable: malformed artifact has no comparable authority statement".into()
        };
        current(&live, channel_id)?;
        return Ok(GovernancePage::Authority {
            artifact: None,
            portable,
            equivalence,
        });
    }
    let signer = signer.ok_or_else(|| "Pending: no export signing authority".to_owned())?;
    let projection = derive(
        Arc::clone(&room),
        Arc::clone(&store),
        now,
        &live,
        channel_id,
    )
    .await?;
    current(&live, channel_id)?;
    let builder_room = Arc::clone(&room);
    let builder_signer = Arc::clone(&signer);
    let builder_store = Arc::clone(&store);
    let builder_live = live.clone();
    let mut builder = tokio::task::spawn_blocking(move || {
        let room = builder_room.blocking_lock();
        builder_store.with_publication_fence(|| {
            current(&builder_live, channel_id)
                .map_err(|_| crate::error::Error::Profile("authority export cancelled"))?;
            if !room.authority_projection_current(&builder_store, &projection.authority, now)? {
                return Err(crate::error::Error::Profile(
                    "authority export sources changed",
                ));
            }
            let locks = crate::node::pending_lock::PendingLocks::load(
                &builder_store,
                builder_signer.as_ref(),
            )?;
            if locks.for_room(&channel_id).next().is_some() {
                return Err(crate::error::Error::Profile(
                    "authority export waits for pending lock",
                ));
            }
            ArtifactBuild::new(
                &room,
                projection,
                builder_signer.as_ref(),
                target,
                base.as_deref(),
                now.get(),
            )
        })
    })
    .await
    .map_err(|e| format!("authority export worker stopped: {e}"))?
    .map_err(|e| e.to_string())?;
    for _ in 0..4096 {
        current(&live, channel_id)?;
        let worker_room = Arc::clone(&room);
        let worker_store = Arc::clone(&store);
        let (next, result) = tokio::task::spawn_blocking(move || {
            let room = worker_room.blocking_lock();
            let result = builder.advance(&room, &worker_store);
            (builder, result)
        })
        .await
        .map_err(|e| format!("authority support worker stopped: {e}"))?;
        builder = next;
        if result.map_err(|e| e.to_string())? {
            current(&live, channel_id)?;
            let signing_room = Arc::clone(&room);
            let signing_store = Arc::clone(&store);
            let signing_key = Arc::clone(&signer);
            let signing_live = live.clone();
            let mut artifact = tokio::task::spawn_blocking(move || {
                let room = signing_room.blocking_lock();
                signing_store.with_publication_fence(|| {
                    current(&signing_live, channel_id).map_err(|_| {
                        crate::error::Error::Profile("authority export cancelled before signature")
                    })?;
                    let locks = crate::node::pending_lock::PendingLocks::load(
                        &signing_store,
                        signing_key.as_ref(),
                    )?;
                    if locks.for_room(&channel_id).next().is_some() {
                        return Err(crate::error::Error::Profile(
                            "authority export waits for pending lock",
                        ));
                    }
                    builder.finish(&room, &signing_store, signing_key.as_ref(), now)
                })
            })
            .await
            .map_err(|e| format!("authority signing worker stopped: {e}"))?
            .map_err(|e| e.to_string())?;
            let portable = artifact
                .portable(channel_id, target, now.get(), &mut Conflicts::default())
                .map_err(|e| e.to_string())?;
            let bytes = artifact.to_wire().map_err(|e| e.to_string())?;
            current(&live, channel_id)?;
            return Ok(GovernancePage::Authority {
                artifact: Some(bytes),
                portable,
                equivalence:
                    "Established: exported from independently settled original-source projection"
                        .into(),
            });
        }
        tokio::task::yield_now().await;
    }
    Err("Pending: bounded original support work exhausted".into())
}
