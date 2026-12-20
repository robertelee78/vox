//! Candidate-only read-only evidence work. Native slices relinquish the room;
//! portable verification is independent of local settlement and signing authority.

use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::Conflicts;
use crate::node::api::GovernancePage;
use crate::node::channel::governance::candidate::{equivalence, ArtifactBuild};
use crate::node::channel::{AuthorityDerivation, AuthorityProjection};

type Answer = std::result::Result<crate::node::channel::history::Reply, String>;
fn refusal(error: crate::error::Error) -> String {
    match error {
        crate::error::Error::Profile(why)
            if why.starts_with("Pending:") || why.starts_with("Unusable:") =>
        {
            why.to_owned()
        }
        crate::error::Error::Profile(why) => format!("Pending: {why}"),
        error => format!("Unusable: {error}"),
    }
}
#[derive(Clone)]
struct Live {
    view: watch::Receiver<NodeView>,
    resource: Arc<crate::node::channel::history::ReadResource>,
}
fn current(live: &Live, room: Digest32) -> std::result::Result<(), String> {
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
            let view = self.view_tx.subscribe();
            let resource = view
                .borrow()
                .open_channels
                .iter()
                .find(|detail| detail.channel_id == channel_id)
                .and_then(|detail| detail.history_read.clone())
                .ok_or_else(|| "Pending: room saved-read instance unavailable".to_owned())?;
            Ok::<_, String>((
                room,
                profile.store_handle(),
                signer,
                self.now_ms(),
                Live { view, resource },
            ))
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
