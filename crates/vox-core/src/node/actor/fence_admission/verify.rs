//! Verification of an already assembled object. None of these receipts enter the
//! ordinary history or key paths. The durable slot is only a source of evidence.

use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::{
    Boundary, Conflicts, IndependentAuthority, Purpose, Verification, VerifiedAuthority,
};
use crate::governance::authority_value::Membership;
use crate::governance::sender_statement::SealedSenderArtifact;
use crate::log::history::{
    ConsistencyVerifier, ConsistentPrefix, HistoryStep, SignedHead, WorkBudget,
};
use crate::node::channel::governance::{candidate, sender::SenderEvidenceVerify};
use crate::node::channel::{AuthorityDerivation, RoomLock};
use crate::node::fence_post::Manifest;

pub(super) struct Admission {
    local: Arc<PrivateServing>,
    room: Arc<RoomLock>,
    store: Arc<Store>,
    id: Digest32,
    epoch: u64,
    /// Only a previously committed generation can be rechecked without its donor.
    source: Source,
}

enum Source {
    Transfer {
        peer: Digest32,
        fence: Arc<crate::transport::stream_transport::Fence>,
    },
    Stored {
        id: Digest32,
    },
}

impl Admission {
    pub(super) fn new(c: &Connection, local: Arc<PrivateServing>) -> Self {
        Self {
            local,
            room: Arc::clone(&c.shared),
            store: Arc::clone(&c.store),
            id: c.room,
            epoch: c.epoch,
            source: Source::Transfer {
                peer: c.peer,
                fence: Arc::clone(&c.fence),
            },
        }
    }

    pub(super) fn revalidate(
        local: Arc<PrivateServing>,
        room: Arc<RoomLock>,
        store: Arc<Store>,
        evidence: Evidence,
    ) -> Result<()> {
        let admission = Self {
            local,
            room,
            store,
            id: evidence.manifest.room,
            epoch: evidence.manifest.epoch,
            source: Source::Stored {
                id: evidence.manifest.id(),
            },
        };
        admission.install(evidence)
    }

    fn retired(&self) -> bool {
        matches!(&self.source, Source::Transfer { fence, .. } if fence.is_retired())
    }

    fn now(&self) -> Ms {
        Ms((self.local.evidence.clock)())
    }

    fn check(&self, room: &ChannelState, manifest: &Manifest) -> Result<()> {
        current(&self.local, &self.store)?;
        if self.retired()
            || self.id != manifest.room
            || self.epoch != manifest.epoch
            || room.channel_id() != self.id
            || room.epoch() != self.epoch
            || room.me() != self.local.node
            || room.ended(self.now().get()).is_some()
            || manifest.owner == room.me()
            || !eligible(room, &self.store, &room.me())?
            || !eligible(room, &self.store, &manifest.owner)?
        {
            return Err(refused());
        }
        if let Source::Transfer { peer, .. } = &self.source {
            if !eligible(room, &self.store, peer)? {
                return Err(refused());
            }
        }
        let from_holder =
            matches!(&self.source, Source::Transfer { peer, .. } if *peer != manifest.owner);
        let recipient = match manifest.subject {
            Subject::Authority(_) => return Err(refused()),
            Subject::AuthorityFor { recipient, .. } => {
                if recipient != room.me() && from_holder {
                    return Err(refused());
                }
                recipient
            }
            Subject::Sender { sender, recipient } => {
                if recipient == room.me() {
                    if !self.local.evidence.reads(&sender) {
                        return Err(refused());
                    }
                } else if from_holder || !room.is_admin(&self.store, &room.me(), self.now())? {
                    return Err(refused());
                }
                recipient
            }
        };
        if !eligible(room, &self.store, &recipient)? {
            return Err(refused());
        }
        Ok(())
    }

    pub(super) fn install(&self, evidence: Evidence) -> Result<()> {
        let _lease = self
            .local
            .secret_work
            .try_read()
            .map_err(|_| Error::AtRestLocked)?;
        let manifest = &evidence.manifest;
        let id = manifest.id();
        let subject = manifest.subject;
        let (instance, binding, key, prior) = {
            let room = self.room.blocking_lock();
            self.check(&room, manifest)?;
            let key = room
                .history_author_key(&manifest.owner)
                .ok_or_else(refused)?;
            (
                room.history_instance(&self.store)?,
                fence::binding(&room, &self.store)?,
                key,
                room.fence_manifest(&self.store, subject)?,
            )
        };
        evidence.check(&key)?;
        let Evidence { manifest, bytes } = evidence;
        let previous = prior.as_ref().map(Manifest::id);
        let compare = match &self.source {
            Source::Stored { id: held } if *held == id && previous == Some(id) => None,
            Source::Stored { .. } => return Err(refused()),
            Source::Transfer { .. } if previous == Some(id) => {
                return Err(Error::Profile("room evidence already received"))
            }
            Source::Transfer { .. } => previous,
        };
        let proof = match subject {
            Subject::Authority(_) => return Err(refused()),
            Subject::AuthorityFor { signer, recipient } => {
                self.authority(&bytes, signer, recipient, compare)?
            }
            Subject::Sender { sender, recipient } => {
                self.sender(&bytes, sender, recipient, compare)?
            }
        };
        drop(bytes);
        let room = self.room.blocking_lock();
        self.check(&room, &manifest)?;
        if room
            .fence_manifest(&self.store, subject)?
            .as_ref()
            .map(Manifest::id)
            != previous
            || room.history_instance(&self.store)? != instance
            || !proof.still_current(&room, &self.store, self.now())?
        {
            return Err(Error::Profile(
                "room evidence inputs moved during verification",
            ));
        }
        let _policy = self
            .local
            .authority
            .try_acquire_publication()?
            .ok_or_else(refused)?;
        room.fence_promote_checked(&self.store, subject, id, binding, |batch| {
            if self.retired()
                || !self.local.authority.current()
                || history_stream::authorization_generation_in(
                    batch,
                    self.local.node,
                    self.id,
                    instance,
                    self.epoch,
                )? != binding
            {
                return Err(refused());
            }
            Ok(())
        })
    }

    fn load(&self, subject: Subject) -> Result<Option<Evidence>> {
        let room = self.room.blocking_lock();
        if room.channel_id() != self.id || room.epoch() != self.epoch || self.retired() {
            return Err(refused());
        }
        room.fence_load(&self.store, subject)
    }

    fn invalidate(&self, subject: Subject, prior: Digest32) -> Result<Checked> {
        let room = self.room.blocking_lock();
        room.fence_invalidate(&self.store, subject, prior)?;
        Err(Error::MalformedGovernance(
            "conflicting room evidence at the same signed boundary",
        ))
    }

    fn authority(
        &self,
        bytes: &[u8],
        signer: Digest32,
        recipient: Digest32,
        prior: Option<Digest32>,
    ) -> Result<Checked> {
        let subject = Subject::AuthorityFor { signer, recipient };
        let mut conflicts = Conflicts::default();
        let mut artifact = Artifact::from_wire(bytes)?;
        let now = self.now().get();
        let token = artifact.verified_authority(self.id, now, &mut conflicts)?;
        if token.statement().signer != signer
            || token.statement().epoch != self.epoch
            || matches!(
                token.membership(&recipient),
                None | Some(Membership::Removed(_))
            )
        {
            return Err(refused());
        }
        if let Some(old_id) = prior {
            let previous = self.load(subject)?.ok_or_else(refused)?;
            if previous.manifest.id() != old_id {
                return Err(refused());
            }
            let old = Artifact::from_wire(&previous.bytes)?;
            for statement in &old.statements {
                let key = old
                    .keys
                    .get(&statement.statement.signer)
                    .ok_or_else(refused)?;
                if conflicts.observe(statement, key)? {
                    return self.invalidate(subject, old_id);
                }
            }
            let old = &old.statements.last().ok_or_else(refused)?.statement;
            if old.id()? == token.id() {
                return Err(Error::Profile("same authority already retained"));
            }
            for earlier in &old.boundaries {
                let later = token
                    .statement()
                    .boundaries
                    .iter()
                    .chain(artifact.endpoints.iter())
                    .find(|b| b.head.binding == earlier.head.binding)
                    .ok_or_else(refused)?;
                if earlier != later {
                    if earlier.head.root.leaves >= later.head.root.leaves {
                        return Err(refused());
                    }
                    let head = artifact.heads.get(&later.head.id()).ok_or_else(refused)?;
                    self.branch(earlier, head)?;
                }
            }
        }
        let settled = {
            let room = self.room.blocking_lock();
            for boundary in &token.statement().boundaries {
                if room.history_author_frozen(&boundary.head.binding.author) {
                    return Err(refused());
                }
            }
            self.settled(&room, &token.statement().boundaries)?
        };
        if !settled {
            // A cut-only reader has independently verified the portable object, not
            // the omitted history. It never gets a full-fold or positive grant receipt.
            return Ok(Checked::Portable(token));
        }
        let full = self.projection()?;
        let base = artifact.verified_base(self.id, &mut conflicts)?;
        let verdict = if token.statement().purpose == Purpose::CreatorBase
            && full.boundaries == token.statement().boundaries
        {
            full.equivalent(
                artifact.statements.first().ok_or_else(refused)?,
                &mut conflicts,
                now,
            )?
        } else {
            let mut receipts = Vec::new();
            for old in &base.statement().boundaries {
                let current = full
                    .endpoints
                    .get(&old.head.binding.author)
                    .ok_or_else(refused)?;
                if old != current {
                    let head = self
                        .room
                        .blocking_lock()
                        .history_head(&self.store, &old.head.binding.author)?
                        .ok_or_else(refused)?;
                    if head.target() != current.head {
                        return Err(refused());
                    }
                    receipts.push(self.branch(old, &head)?);
                }
            }
            full.extend(&base, &receipts, &mut conflicts, now)?;
            if token.statement().purpose == Purpose::CreatorBase {
                // At later settled heads an old base remains the start of a suffix,
                // never a claim about current authorizations.
                return Ok(Checked::Full(full));
            }
            let aligned = self.align_assembly(&full, &token)?;
            let intervals = artifact.verified_consistency(&base)?;
            let intervals: Vec<_> = intervals
                .into_iter()
                .filter(|proof| {
                    base.statement().boundaries.iter().any(|old| {
                        old.head.binding == proof.binding()
                            && old.head.root == proof.prefix()
                            && aligned
                                .endpoints
                                .get(&old.head.binding.author)
                                .is_some_and(|end| end.head.id() == proof.head_id())
                    })
                })
                .collect();
            aligned
                .extend(&base, &intervals, &mut conflicts, now)?
                .verify_assembly(
                    artifact.statements.last().ok_or_else(refused)?,
                    token,
                    &mut conflicts,
                )?
        };
        match verdict {
            Verification::Established(_) => Ok(Checked::Full(full)),
            Verification::Pending(_) => Err(Error::Profile(
                "Pending: assembly requires matching ordinary branch evidence",
            )),
            Verification::Unusable | Verification::Ineligible => Err(refused()),
        }
    }

    /// A post after export moves an issuer head without changing the fold. Compare
    /// the assembly at its signed cut only after proving the exact prefix and that
    /// the extension added *no* controls. Never move the actual accepted heads.
    fn align_assembly(
        &self,
        full: &IndependentAuthority,
        token: &VerifiedAuthority,
    ) -> Result<IndependentAuthority> {
        let mut compared = full.clone();
        for boundary in &mut compared.boundaries {
            let author = boundary.head.binding.author;
            let old = token
                .statement()
                .boundaries
                .iter()
                .find(|b| b.head.binding == boundary.head.binding)
                .ok_or(Error::Profile("Pending: administrative issuer set changed"))?;
            if old == boundary {
                continue;
            }
            if old.head.root.leaves >= boundary.head.root.leaves
                || old.head.root.controls != boundary.head.root.controls
            {
                return Err(Error::Profile(
                    "Pending: missing administrative suffix after assembly",
                ));
            }
            let head = self
                .room
                .blocking_lock()
                .history_head(&self.store, &author)?
                .ok_or_else(refused)?;
            if head.target() != boundary.head {
                return Err(refused());
            }
            self.branch(old, &head)?;
            *boundary = *old;
            compared.endpoints.insert(author, *old);
        }
        Ok(compared)
    }

    fn projection(&self) -> Result<IndependentAuthority> {
        let cache = self
            .local
            .evidence
            .cache
            .get(&self.id)
            .and_then(std::sync::Weak::upgrade);
        let mut work = AuthorityDerivation::new();
        loop {
            if self.retired() {
                return Err(refused());
            }
            let room = self.room.blocking_lock();
            let now = self.now();
            let projection = if let Some(cache) = &cache {
                let mut cache = cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(completed) = cache.completed_authority() {
                    if room.authority_projection_current(&self.store, &completed, now)? {
                        return Ok(completed);
                    }
                }
                room.advance_authority_publication(&self.store, &mut cache, now)?
            } else {
                room.derive_authority(&self.store, &mut work, now)?
            };
            if let Some(projection) = projection {
                return Ok(projection.authority);
            }
        }
    }

    fn settled(&self, room: &ChannelState, boundaries: &[Boundary]) -> Result<bool> {
        let read = room.history_read(&self.store)?;
        for boundary in boundaries {
            let author = &boundary.head.binding.author;
            let Some(head) = room.history_head(&self.store, author)? else {
                return Ok(false);
            };
            if head.root.leaves < boundary.head.root.leaves {
                return Ok(false);
            }
            if head.root.leaves == boundary.head.root.leaves && head.target() != boundary.head {
                return Err(refused());
            }
            if head.root.leaves != 0
                && (!read.control_effects_complete(&head.id(), head.root.leaves)?
                    || !(read.control_sources_complete(&head.id(), head.root.leaves)?
                        || read
                            .history_held_through(author)
                            .is_some_and(|(pos, _)| pos == head.root.leaves)))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Verify an exact old prefix using only the ordinary indexed consistency
    /// path. A larger sequence number alone cannot displace a held generation.
    fn branch(&self, old: &Boundary, current: &SignedHead) -> Result<ConsistentPrefix> {
        let mut support = Artifact::default();
        let (key, proof) = {
            let room = self.room.blocking_lock();
            let key = room
                .history_author_key(&old.head.binding.author)
                .ok_or_else(refused)?;
            let proof = candidate::original_consistency(
                &room.history_read(&self.store)?,
                old.head,
                current,
                &mut support,
            )?;
            (key, proof)
        };
        let HistoryStep::Complete(head) = current.verify(&key, &mut WorkBudget::default())? else {
            return Err(refused());
        };
        let mut verifier = ConsistencyVerifier::new(head, old.head.root, proof)?;
        for _ in 0..256 {
            match verifier.advance(&support, &mut WorkBudget::default())? {
                HistoryStep::Complete(receipt) => return Ok(receipt),
                HistoryStep::Progress(context) => {
                    support.contexts.insert(context.hash(), context);
                }
                HistoryStep::Yielded => {}
                HistoryStep::MissingContext(_) => return Err(refused()),
            }
        }
        Err(Error::Profile("Pending: branch verification incomplete"))
    }

    fn sender(
        &self,
        bytes: &[u8],
        sender: Digest32,
        recipient: Digest32,
        prior: Option<Digest32>,
    ) -> Result<Checked> {
        let envelope = SealedSenderArtifact::from_wire(bytes)?;
        if recipient != self.local.node {
            // Only the originating sender can refresh its own opaque deposit.
            // This node has no decryption key or right to infer consent from it.
            return Ok(Checked::Opaque);
        }
        let context = self.room.blocking_lock().join_context()?;
        let ring = self
            .local
            .evidence
            .ring
            .as_ref()
            .ok_or(Error::AtRestLocked)?;
        let open = |sealed: SealedSenderArtifact| {
            let opened = sealed.open(
                &ring.blocking_lock(),
                &context,
                sender,
                recipient,
                self.now().get(),
            )?;
            opened.verify_originals(self.id, sender, recipient)
        };
        let original = open(envelope)?;
        let statement = original.statement();
        if let Some(old_id) = prior {
            let subject = Subject::Sender { sender, recipient };
            let previous = self.load(subject)?.ok_or_else(refused)?;
            if previous.manifest.id() != old_id {
                return Err(refused());
            }
            let old = open(SealedSenderArtifact::from_wire(&previous.bytes)?)?;
            let earlier = old.statement();
            if earlier.head == statement.head {
                if earlier != statement {
                    return self.invalidate(subject, old_id);
                }
                return Err(Error::Profile("same sender statement already retained"));
            }
            if earlier.head.head.root.leaves >= statement.head.head.root.leaves {
                return Err(refused());
            }
            let head = original
                .artifact()
                .evidence
                .heads
                .get(&statement.head.head.id())
                .ok_or_else(refused)?;
            self.branch(&earlier.head, head)?;
        }
        let (settled, creator) = {
            let room = self.room.blocking_lock();
            (
                self.settled(&room, std::slice::from_ref(&statement.head))?
                    && self.settled(&room, &statement.authority)?,
                room.genesis().creator_pubkey().fingerprint(),
            )
        };
        if settled {
            let mut work = SenderEvidenceVerify::new(original);
            loop {
                if self.retired() {
                    return Err(refused());
                }
                let room = self.room.blocking_lock();
                let now = self.now();
                if room
                    .advance_verify_sender_evidence(&self.store, &mut work, now)?
                    .is_some()
                {
                    return Ok(Checked::Sender {
                        author: sender,
                        revision: room.governance_revision(now)?,
                        head: room
                            .history_head(&self.store, &sender)?
                            .ok_or_else(refused)?
                            .id(),
                    });
                }
            }
        }
        let mut authority = self.load_authority(creator, recipient)?;
        if authority.membership(&sender).is_none() {
            authority.merge_memberships(&self.load_authority(creator, sender)?)?;
        }
        original.verify_portable_authority(&authority)?;
        Ok(Checked::Portable(authority))
    }

    fn load_authority(&self, signer: Digest32, recipient: Digest32) -> Result<VerifiedAuthority> {
        let evidence = self
            .load(Subject::AuthorityFor { signer, recipient })?
            .ok_or(Error::Profile(
                "Pending: missing exact room membership proof",
            ))?;
        Artifact::from_wire(&evidence.bytes)?.verified_authority(
            self.id,
            self.now().get(),
            &mut Conflicts::default(),
        )
    }
}

enum Checked {
    Opaque,
    Portable(VerifiedAuthority),
    Full(IndependentAuthority),
    Sender {
        author: Digest32,
        revision: u64,
        head: Digest32,
    },
}

impl Checked {
    fn still_current(&self, room: &ChannelState, store: &Store, now: Ms) -> Result<bool> {
        match self {
            Self::Opaque => Ok(true),
            Self::Portable(authority) => {
                for boundary in &authority.statement().boundaries {
                    let author = &boundary.head.binding.author;
                    if room.history_author_frozen(author)
                        || room.history_head(store, author)?.is_some_and(|head| {
                            head.root.leaves == boundary.head.root.leaves
                                && head.target() != boundary.head
                        })
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Self::Full(full) => room.authority_projection_current(store, full, now),
            Self::Sender {
                author,
                revision,
                head,
            } => Ok(room.governance_revision(now)? == *revision
                && room
                    .history_head(store, author)?
                    .is_some_and(|signed| signed.id() == *head)),
        }
    }
}
