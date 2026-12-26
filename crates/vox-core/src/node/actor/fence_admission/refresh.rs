//! Reconsider the exact sealed copies the node already holds. No connection to
//! an offline signer is required. The publisher owns the shared archive credit.

use super::*;
use crate::node::channel::current::Adoption;
use crate::node::channel::{AuthorityPublication, RoomLock};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

enum PreparedAdoption {
    Done(bool),
    Proof(Box<Adoption>),
}

enum AdoptionWrite {
    Done(bool),
    Wait {
        proof: Box<Adoption>,
        released: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
    },
}

struct Sweep {
    serving: Arc<Serving>,
    local: Arc<PrivateServing>,
    room: Arc<RoomLock>,
    store: Arc<Store>,
    id: Digest32,
    binding: Digest32,
}

impl Sweep {
    fn check(&self, room: &ChannelState) -> Result<()> {
        current(&self.local, &self.store)?;
        let active = self
            .serving
            .room(&self.id)
            .and_then(|entry| entry.channel.upgrade());
        if !active.is_some_and(|active| Arc::ptr_eq(&active, &self.room))
            || fence::binding(room, &self.store)? != self.binding
        {
            return Err(refused());
        }
        Ok(())
    }

    /// A removal retires only its own subjects; an unrelated trust edit requires
    /// a new local admission, not another network download or a new signature.
    fn revisit(&self, subject: Subject, id: Digest32) -> Result<bool> {
        let evidence = {
            let _lease = self
                .local
                .secret_work
                .try_read()
                .map_err(|_| Error::AtRestLocked)?;
            let room = self.room.blocking_lock();
            self.check(&room)?;
            let Some(summary) = room.fence_summary(&self.store, subject)? else {
                return Ok(false);
            };
            if summary.manifest.id() != id {
                return Ok(false);
            }
            let now = Ms((self.local.evidence.clock)());
            let recipient = match subject {
                Subject::Authority(_) => return Ok(false),
                Subject::AuthorityFor { recipient, .. } | Subject::Sender { recipient, .. } => {
                    recipient
                }
            };
            if !eligible(&room, &self.store, &subject.owner())?
                || !eligible(&room, &self.store, &recipient)?
            {
                room.fence_retire(&self.store, subject, id)?;
                return Ok(false);
            }
            if summary.binding == self.binding || subject.owner() == room.me() {
                return Ok(false);
            }
            if let Subject::Sender { sender, .. } = subject {
                if (recipient == room.me() && !self.local.evidence.reads(&sender))
                    || (recipient != room.me() && !room.is_admin(&self.store, &room.me(), now)?)
                {
                    room.fence_retire(&self.store, subject, id)?;
                    return Ok(false);
                }
            }
            room.fence_load(&self.store, subject)?.ok_or_else(refused)?
        };
        verify::Admission::revalidate(
            Arc::clone(&self.local),
            Arc::clone(&self.room),
            Arc::clone(&self.store),
            evidence,
        )?;
        Ok(true)
    }
}

pub(in crate::node::actor) async fn refresh(
    serving: &Arc<Serving>,
    shared: &Arc<RoomLock>,
    store: &Arc<Store>,
    cache: &Arc<Mutex<AuthorityPublication>>,
) -> Result<()> {
    let local = serving.private().ok_or(Error::AtRestLocked)?;
    let (id, binding, stamp) = {
        let room = shared.lock().await;
        current(&local, store)?;
        let binding = fence::binding(&room, store)?;
        let mut input = crate::cbor::Encoder::new();
        let members = room.members();
        input.array(2).bytes(&binding).array(members.len());
        for member in members {
            input
                .array(2)
                .bytes(&member)
                .uint(u64::from(room.history_author_frozen(&member)));
        }
        (
            room.channel_id(),
            binding,
            crate::hash::sha256(&input.finish()),
        )
    };
    let sweep = Arc::new(Sweep {
        serving: Arc::clone(serving),
        local,
        room: Arc::clone(shared),
        store: Arc::clone(store),
        id,
        binding,
    });
    let last = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .refreshed;
    if last == Some(stamp) {
        return sweep.adopt(false).await;
    }
    let mut after = None;
    let mut complete = true;
    let mut refreshed = false;
    loop {
        let worker = Arc::clone(&sweep);
        let page = tokio::task::spawn_blocking(move || {
            let _lease = worker
                .local
                .secret_work
                .try_read()
                .map_err(|_| Error::AtRestLocked)?;
            let room = worker.room.blocking_lock();
            worker.check(&room)?;
            room.fence_summaries(&worker.store, after, 16)
        })
        .await
        .map_err(|_| Error::Profile("room evidence inventory worker stopped"))??;
        for hold in page.holds {
            let subject = hold.manifest.subject;
            let id = hold.manifest.id();
            let result = loop {
                let worker = Arc::clone(&sweep);
                let result = tokio::task::spawn_blocking(move || worker.revisit(subject, id))
                    .await
                    .map_err(|_| Error::Profile("room evidence revalidation worker stopped"))?;
                if !matches!(
                    result,
                    Err(Error::Profile(
                        "room publication is busy; retry this operation"
                    ))
                ) {
                    break result;
                }
                let room = sweep.room.lock().await;
                sweep.check(&room)?;
                let released = room.history_publication_wake();
                let busy = room.history_publication_busy(&sweep.store)?;
                drop(room);
                if busy {
                    released.await;
                }
            };
            match result {
                Ok(changed) => refreshed |= changed,
                // A missing dependency leaves this slot hidden under its old
                // binding. Other independent subjects can still be revalidated.
                Err(
                    Error::Profile(_)
                    | Error::StreamRefused(_)
                    | Error::MalformedGovernance(_)
                    | Error::MalformedBundle(_)
                    | Error::SignatureInvalid,
                ) => complete = false,
                Err(error) => return Err(error),
            }
        }
        let Some(next) = page.next else {
            break;
        };
        after = Some(next);
        tokio::task::yield_now().await;
    }
    if complete {
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .refreshed = Some(stamp);
    }
    if refreshed {
        fence::published(sweep.local.node, id);
    }
    sweep.adopt(last.is_none()).await
}

impl Sweep {
    fn prepare_adoption(&self, author: Digest32, reopening: bool) -> Result<PreparedAdoption> {
        let now = Ms((self.local.evidence.clock)());
        let subject = Subject::Sender {
            sender: author,
            recipient: self.local.node,
        };
        let evidence = {
            let _lease = self
                .local
                .secret_work
                .try_read()
                .map_err(|_| Error::AtRestLocked)?;
            let mut room = self.room.blocking_lock();
            self.check(&room)?;
            if room.me() == room.genesis().creator_pubkey().fingerprint()
                || !self.local.evidence.reads(&author)
                || !eligible(&room, &self.store, &author)?
            {
                return Ok(PreparedAdoption::Done(false));
            }
            if room.current_read(&self.store, &author, now)?.is_some() {
                if reopening {
                    room.current_packages_changed(&self.store, &author)?;
                }
                return Ok(PreparedAdoption::Done(reopening));
            }
            let Some(hold) = room.fence_summary(&self.store, subject)? else {
                return Ok(PreparedAdoption::Done(false));
            };
            if hold.binding != self.binding {
                return Ok(PreparedAdoption::Done(false));
            }
            let read = room.history_read(&self.store)?;
            let Some(head) = room.history_head(&self.store, &author)? else {
                return Ok(PreparedAdoption::Done(false));
            };
            if read.control_sources_complete(&head.id(), head.root.leaves)?
                && read.control_effects_complete(&head.id(), head.root.leaves)?
            {
                return Ok(PreparedAdoption::Done(false));
            }
            // Keep an already functioning, fully caught-up participant on
            // the ordinary path for a short extension. A first missing grant
            // is not a previously working read path.
            if let Some((held, _)) = read.history_held_through(&author) {
                if head.root.leaves.saturating_sub(held)
                    <= crate::log::history::MAX_PAGE_ENTRIES as u64
                    && read.control_sources_complete(&head.id(), held)?
                    && read.control_effects_complete(&head.id(), held)?
                    && room.has_sender_key(&author)
                    && room.may_read(&self.store, &author, &room.me())?
                    && read.parked_before(&author)?.is_none()
                    && read.service_deadline_active()?.is_none()
                {
                    return Ok(PreparedAdoption::Done(false));
                }
            }
            room.fence_load(&self.store, subject)?.ok_or_else(refused)?
        };
        verify::for_adoption(
            Arc::clone(&self.local),
            Arc::clone(&self.room),
            Arc::clone(&self.store),
            evidence,
        )
        .map(|proof| PreparedAdoption::Proof(Box::new(proof)))
    }

    fn write_adoption(&self, author: Digest32, proof: Box<Adoption>) -> Result<AdoptionWrite> {
        let _lease = self
            .local
            .secret_work
            .try_read()
            .map_err(|_| Error::AtRestLocked)?;
        let mut room = self.room.blocking_lock();
        self.check(&room)?;
        let _policy = self
            .local
            .authority
            .try_acquire_publication()?
            .ok_or_else(refused)?;
        // The actor owns current trust. ChannelState's prune snapshot can be
        // empty at open or stale after a trust edit. The durable nonce is
        // compared again in the same transaction that seals the grant.
        if !self.local.evidence.reads(&author) {
            return Err(refused());
        }
        if room.history_publication_busy(&self.store)? {
            // Subscribe before releasing the room; the proof stays untouched while
            // the existing owner brings the directory back to idle.
            return Ok(AdoptionWrite::Wait {
                proof,
                released: room.history_publication_wake(),
            });
        }
        if !room.adopt_current(&self.store, *proof, Ms((self.local.evidence.clock)()))? {
            return Ok(AdoptionWrite::Done(false));
        }
        match room.current_packages_changed(&self.store, &author) {
            Ok(()) | Err(Error::SizeLimitExceeded(_)) => Ok(AdoptionWrite::Done(true)),
            Err(error) => Err(error),
        }
    }

    async fn finish_adoption(
        self: &Arc<Self>,
        author: Digest32,
        mut proof: Box<Adoption>,
    ) -> Result<Result<bool>> {
        // Verification is complete before this local writer registers. New served
        // writes yield, while the existing publication's completion remains runnable.
        let _waiting = self.room.lock().await.authored_save_waiting();
        loop {
            let worker = Arc::clone(self);
            let step = tokio::task::spawn_blocking(move || worker.write_adoption(author, proof))
                .await
                .map_err(|_| Error::Profile("current read worker stopped"))?;
            match step {
                Ok(AdoptionWrite::Done(installed)) => return Ok(Ok(installed)),
                Err(error) => return Ok(Err(error)),
                Ok(AdoptionWrite::Wait {
                    proof: pending,
                    released,
                }) => {
                    proof = pending;
                    released.await;
                }
            }
        }
    }

    async fn adopt(self: &Arc<Self>, reopening: bool) -> Result<()> {
        let worker = Arc::clone(self);
        let (members, mut changed) = tokio::task::spawn_blocking(move || {
            let _lease = worker
                .local
                .secret_work
                .try_read()
                .map_err(|_| Error::AtRestLocked)?;
            let mut room = worker.room.blocking_lock();
            worker.check(&room)?;
            let retired = if room.history_publication_busy(&worker.store)? {
                false
            } else {
                room.retire_settled_access(&worker.store, Ms((worker.local.evidence.clock)()))?
            };
            Ok::<_, Error>((room.members(), retired))
        })
        .await
        .map_err(|_| Error::Profile("current room recovery worker stopped"))??;
        for author in members {
            if author == self.local.node {
                continue;
            }
            let result = loop {
                let worker = Arc::clone(self);
                let prepared =
                    tokio::task::spawn_blocking(move || worker.prepare_adoption(author, reopening))
                        .await
                        .map_err(|_| Error::Profile("current read worker stopped"))?;
                let result = match prepared {
                    Ok(PreparedAdoption::Done(installed)) => Ok(installed),
                    Ok(PreparedAdoption::Proof(proof)) => {
                        self.finish_adoption(author, proof).await?
                    }
                    Err(error) => Err(error),
                };
                if !matches!(
                    result,
                    Err(Error::Profile(
                        "room publication is busy; retry this operation"
                    ))
                ) {
                    break result;
                }
                // A proof may arrive while a sparse publication owns the directory.
                // Subscribe under the room lock before checking for its release.
                let room = self.room.lock().await;
                self.check(&room)?;
                let released = room.history_publication_wake();
                let busy = room.history_publication_busy(&self.store)?;
                drop(room);
                if busy {
                    released.await;
                }
            };
            match result {
                Ok(installed) => changed |= installed,
                // A missing sender package or issuer branch has no bearing on
                // a different sender. Retry on new local or transferred evidence.
                Err(
                    Error::Profile(_)
                    | Error::StreamRefused(_)
                    | Error::MalformedGovernance(_)
                    | Error::MalformedBundle(_)
                    | Error::SignatureInvalid
                    | Error::SizeLimitExceeded(_),
                ) => {}
                Err(error) => return Err(error),
            }
        }
        if changed {
            self.local
                .evidence
                .events
                .send(NetEvent::CurrentAccessChanged { room: self.id })
                .await
                .map_err(|_| Error::AtRestLocked)?;
        }
        Ok(())
    }
}
