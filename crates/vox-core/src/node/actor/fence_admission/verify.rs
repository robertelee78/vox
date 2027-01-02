//! Verification of an already assembled object. None of these receipts enter the
//! ordinary history or key paths. The durable slot is only a source of evidence.

use super::*;
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::{
    Boundary, Conflicts, IndependentAuthority, Purpose, Verification, VerifiedAuthority,
};
use crate::governance::authority_value::Membership;
use crate::governance::sender_statement::{
    OriginalSenderEvidence, SealedSenderArtifact, SenderStatement,
};
use crate::log::history::{
    ConsistencyVerifier, ConsistentPrefix, HistoryStep, SignedHead, WorkBudget,
};
use crate::node::channel::current::Adoption;
use crate::node::channel::governance::{candidate, sender::SenderEvidenceVerify};
use crate::node::channel::{AuthorityDerivation, RoomLock};
use crate::node::fence_post::Manifest;

type CheckedControls = Vec<(
    crate::log::history::EntryReference,
    crate::log::history::SignedEntryKind,
)>;

struct AdoptionCandidate {
    authority: VerifiedAuthority,
    artifact: Artifact,
    branches: Vec<ConsistentPrefix>,
    manifests: Vec<(Subject, Digest32)>,
    observed: Vec<(Subject, Digest32)>,
}

/// Verify stored evidence without installing a current-state witness.
pub(in crate::node::actor) fn for_adoption(
    serving: Arc<Serving>,
    local: Arc<PrivateServing>,
    room: Arc<RoomLock>,
    store: Arc<Store>,
    evidence: Evidence,
) -> Result<Option<Adoption>> {
    let admission = Admission {
        serving,
        id: evidence.manifest.room,
        epoch: evidence.manifest.epoch,
        source: Source::Stored {
            id: evidence.manifest.id(),
        },
        local,
        room,
        store,
    };
    let result = admission.adoption(evidence);
    admission.original_proofs_needed(result.as_ref().err());
    result
}

pub(super) struct Admission {
    serving: Arc<Serving>,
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
            serving: Arc::clone(&c.serving),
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
        serving: Arc<Serving>,
        local: Arc<PrivateServing>,
        room: Arc<RoomLock>,
        store: Arc<Store>,
        evidence: Evidence,
    ) -> Result<()> {
        let admission = Self {
            serving,
            local,
            room,
            store,
            id: evidence.manifest.room,
            epoch: evidence.manifest.epoch,
            source: Source::Stored {
                id: evidence.manifest.id(),
            },
        };
        admission.install(evidence).map(|_| ())
    }

    fn select_adoption(
        &self,
        sender: Digest32,
        recipient: Digest32,
        creator: Digest32,
    ) -> Result<AdoptionCandidate> {
        let mut subjects = Vec::new();
        let mut after = None;
        loop {
            let page = self
                .room
                .blocking_lock()
                .fence_summaries(&self.store, after, 64)?;
            for hold in page.holds {
                if let Subject::AuthorityFor {
                    signer,
                    recipient: target,
                } = hold.manifest.subject
                {
                    if target == recipient {
                        subjects.push((signer, hold.manifest.subject, hold.manifest.id()));
                    }
                }
            }
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let observed: Vec<_> = subjects
            .iter()
            .map(|(_, subject, id)| (*subject, *id))
            .collect();
        let mut conflicts = Conflicts::default();
        let mut candidates = Vec::new();
        for (signer, subject, expected) in subjects {
            let Some(proof) = self.load(subject)? else {
                continue;
            };
            if proof.manifest.id() != expected {
                return Err(Error::Profile("Pending: authority evidence moved"));
            }
            let mut artifact = Artifact::from_wire(&proof.bytes)?;
            let authority =
                match artifact.verified_authority(self.id, self.now().get(), &mut conflicts) {
                    Ok(authority) => authority,
                    Err(Error::Profile(reason)) if reason.starts_with("Pending:") => {
                        return Err(Error::Profile(reason));
                    }
                    Err(_) => continue,
                };
            if authority.statement().signer != signer || authority.statement().epoch != self.epoch {
                continue;
            }
            if authority.membership(&recipient).is_none() || authority.membership(&sender).is_none()
            {
                return Err(Error::Profile("Pending: recipient-targeted authority lacks exact sender or recipient membership proof"));
            }
            let branches = artifact.verified_consistency(&authority)?;
            candidates.push(AdoptionCandidate {
                authority,
                artifact,
                branches,
                manifests: vec![(subject, expected)],
                observed: Vec::new(),
            });
        }
        candidates
            .retain(|candidate| !conflicts.suspended(&candidate.authority.statement().signer));
        if candidates.is_empty() {
            return Err(Error::Profile(
                "Pending: exact sender and recipient authority proofs missing",
            ));
        }
        let mut selected = 0;
        for index in 1..candidates.len() {
            match self.compare_adoption(&candidates[selected], &candidates[index])? {
                std::cmp::Ordering::Less => selected = index,
                std::cmp::Ordering::Equal
                    if candidates[index].authority.statement().signer == creator
                        && candidates[selected].authority.statement().signer != creator =>
                {
                    selected = index;
                }
                _ => {}
            }
        }
        let mut chosen = candidates.swap_remove(selected);
        for candidate in &candidates {
            if self.compare_adoption(candidate, &chosen)? == std::cmp::Ordering::Greater {
                return Err(Error::Profile(
                    "Pending: no strongest compatible authority cut",
                ));
            }
        }
        chosen.observed = observed;
        Ok(chosen)
    }

    /// Declining optional adoption grants nothing. The stored envelope's authenticated cut
    /// only narrows the existing ordinary-path waiver; positive use still verifies originals.
    fn ordinary_sender_caught_up(
        &self,
        manifest: &Manifest,
        instance: [u8; 16],
        binding: Digest32,
        statement: &SenderStatement,
    ) -> Result<bool> {
        let sender = statement.sender;
        let room = self.room.blocking_lock();
        self.check(&room, manifest)?;
        if room.history_instance(&self.store)? != instance {
            return Err(Error::StreamRefused("proof adoption room instance changed"));
        }
        if fence::binding(&room, &self.store)? != binding {
            return Err(Error::StreamRefused(
                "proof adoption authorization binding changed",
            ));
        }
        if room
            .fence_manifest(&self.store, manifest.subject)?
            .as_ref()
            .map(Manifest::id)
            != Some(manifest.id())
        {
            return Err(Error::StreamRefused(
                "proof adoption retained manifest changed",
            ));
        }
        if !self.local.evidence.reads(&sender) {
            return Err(Error::StreamRefused(
                "proof adoption sender is not locally trusted",
            ));
        }
        if !eligible(&room, &self.store, &sender)? {
            return Err(Error::StreamRefused(
                "proof adoption sender is not current or is frozen",
            ));
        }
        let Some(head) = room.history_head(&self.store, &sender)? else {
            // No accepted head was already an ordinary-path exit, not an adoption request.
            return Ok(true);
        };
        if head.root.leaves < statement.head.head.root.leaves
            || (head.root.leaves == statement.head.head.root.leaves
                && head.target() != statement.head.head)
        {
            return Ok(false);
        }
        let read = room.history_read(&self.store)?;
        if read.control_sources_complete(&head.id(), head.root.leaves)?
            && read.control_effects_complete(&head.id(), head.root.leaves)?
        {
            return Ok(true);
        }
        // Keep a functioning participant on the ordinary path for a short extension, but
        // compare both the old predicate and the stored cut against this same accepted head.
        if let Some((held, _)) = read.history_held_through(&sender) {
            if head.root.leaves.saturating_sub(held) <= crate::log::history::MAX_PAGE_ENTRIES as u64
                && read.control_sources_complete(&head.id(), held)?
                && read.control_effects_complete(&head.id(), held)?
                && room.has_sender_key(&sender)
                && room.may_read(&self.store, &sender, &room.me())?
                && read.parked_before(&sender)?.is_none()
                && read.service_deadline_active()?.is_none()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn adoption(&self, evidence: Evidence) -> Result<Option<Adoption>> {
        use crate::governance::sender_statement::{AdministrativeEligibility, ConsentValue};

        let _lease = self
            .local
            .secret_work
            .try_read()
            .map_err(|_| Error::AtRestLocked)?;
        let manifest = &evidence.manifest;
        let Subject::Sender { sender, recipient } = manifest.subject else {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        };
        if recipient != self.local.node || sender == recipient || manifest.owner != sender {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        }
        let (key, context, instance, binding, creator) = {
            let room = self.room.blocking_lock();
            self.check(&room, manifest)?;
            if room
                .fence_manifest(&self.store, manifest.subject)?
                .as_ref()
                .map(Manifest::id)
                != Some(manifest.id())
            {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            (
                room.history_author_key(&sender)
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?,
                room.join_context()?,
                room.history_instance(&self.store)?,
                fence::binding(&room, &self.store)?,
                room.genesis().creator_pubkey().fingerprint(),
            )
        };
        evidence.check(&key)?;
        let ring = self
            .local
            .evidence
            .ring
            .as_ref()
            .ok_or(Error::AtRestLocked)?;
        let opened = SealedSenderArtifact::from_wire(&evidence.bytes)?.open(
            &ring.blocking_lock(),
            &context,
            sender,
            recipient,
            self.now().get(),
        )?;
        // open authenticates the owner and exact room/epoch/sender/recipient. Using that
        // statement only to decline adoption avoids repeating the full original closure
        // for an already caught-up ordinary reader on every publication-news pass.
        if self.ordinary_sender_caught_up(manifest, instance, binding, &opened.signed.statement)? {
            return Ok(None);
        }
        let original = opened.verify_originals(self.id, sender, recipient)?;
        let statement = original.statement();
        if !matches!(&statement.value.consent, ConsentValue::Grant { source, .. }
            if statement.value.reset.as_ref().is_none_or(|reset| source.seq > reset.seq))
            || statement.value.termination.is_some()
        {
            return Err(Error::Profile(
                "Pending: sender has no current effective grant",
            ));
        }

        {
            let room = self.room.blocking_lock();
            self.check(&room, manifest)?;
            if room.history_instance(&self.store)? != instance
                || fence::binding(&room, &self.store)? != binding
                || room
                    .fence_manifest(&self.store, manifest.subject)?
                    .as_ref()
                    .map(Manifest::id)
                    != Some(manifest.id())
                || !self.local.evidence.reads(&sender)
                || !eligible(&room, &self.store, &sender)?
            {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            let head = room.history_head(&self.store, &sender)?;
            let accepted = head.as_ref().map_or(0, |head| head.root.leaves);
            if accepted < statement.head.head.root.leaves {
                // A complete old prefix is not a caught-up sender. The verified stored
                // original names the missing cut; promote through the existing ordinary
                // need even when its portable artifact already carries the branch proof.
                self.local
                    .evidence
                    .frontier
                    .adoption_head_needed(self.id, sender, accepted);
            }
        }

        let mut chosen = self.select_adoption(sender, recipient, creator)?;
        let (endpoints, branches) = self.sender_endpoints(&chosen, &original)?;
        let (sender_head, sender_suffix) = self.adoption_head(
            &statement.head,
            &original.artifact().evidence,
            original.branches(),
            true,
        )?;
        let mut heads = vec![(
            statement.head.head.binding.author,
            sender_head,
            statement.head.head.root.controls,
        )];
        for boundary in &endpoints {
            // A newer issuer endpoint supplied by this sender was proved
            // against the chosen base above. Its original is in that envelope,
            // not necessarily in the older administrative file.
            let (artifact, receipts) = if chosen.artifact.heads.contains_key(&boundary.head.id()) {
                (&chosen.artifact, chosen.branches.as_slice())
            } else {
                (&original.artifact().evidence, original.branches())
            };
            let (head, _) = self.adoption_head(boundary, artifact, receipts, false)?;
            heads.push((
                boundary.head.binding.author,
                head,
                boundary.head.root.controls,
            ));
        }
        let verified =
            original.verify_portable_authority_at(&chosen.authority, &endpoints, &branches)?;
        if verified.administrative_eligibility() != AdministrativeEligibility::NotExcluded {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        }
        verified.require_grant_incarnation()?;
        let mut controls = verified.verified_controls().to_vec();
        for control in sender_suffix {
            if !controls.iter().any(|held| held.0 == control.0) {
                controls.push(control);
            }
        }
        let valid_until = chosen.authority.valid_until();
        let room = self.room.blocking_lock();
        self.check(&room, manifest)?;
        if room.history_instance(&self.store)? != instance
            || fence::binding(&room, &self.store)? != binding
            || room
                .fence_manifest(&self.store, manifest.subject)?
                .as_ref()
                .map(Manifest::id)
                != Some(manifest.id())
        {
            return Err(Error::Profile("Pending: sender evidence inputs moved"));
        }
        for (subject, id) in &chosen.manifests {
            if room
                .fence_manifest(&self.store, *subject)?
                .as_ref()
                .map(Manifest::id)
                != Some(*id)
            {
                return Err(Error::Profile("Pending: authority evidence inputs moved"));
            }
        }
        let mut observed = Vec::new();
        let mut after = None;
        loop {
            let page = room.fence_summaries(&self.store, after, 64)?;
            for hold in page.holds {
                if matches!(hold.manifest.subject, Subject::AuthorityFor { recipient: target, .. } if target == recipient)
                {
                    observed.push((hold.manifest.subject, hold.manifest.id()));
                }
            }
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        if observed != chosen.observed {
            return Err(Error::Profile("Pending: authority candidate set moved"));
        }
        for (author, expected, _) in &heads {
            if room.history_author_frozen(author)
                || room
                    .history_head(&self.store, author)?
                    .as_ref()
                    .map(SignedHead::id)
                    != *expected
            {
                return Err(Error::Profile("Pending: accepted evidence head moved"));
            }
        }
        room.adoption_sender_originals(
            &self.store,
            &chosen.authority,
            verified.statement(),
            self.now(),
        )?;
        chosen.manifests.push((manifest.subject, manifest.id()));
        let binding = room
            .history_read(&self.store)?
            .current_binding(&recipient, binding)?;
        Ok(Some(Adoption {
            sender: verified,
            authority: chosen.authority,
            manifests: chosen.manifests,
            controls,
            valid_until,
            heads,
            binding,
        }))
    }

    /// Compare whole issuer sets, proving every changed branch. Incomparable
    /// cuts are never spliced.
    fn adoption_endpoints(candidate: &AdoptionCandidate) -> &[Boundary] {
        if candidate.authority.statement().purpose == Purpose::Assembly {
            &candidate.artifact.endpoints
        } else {
            &candidate.authority.statement().boundaries
        }
    }

    fn compare_adoption(
        &self,
        left: &AdoptionCandidate,
        right: &AdoptionCandidate,
    ) -> Result<std::cmp::Ordering> {
        use std::cmp::Ordering;
        let a = Self::adoption_endpoints(left);
        let b = Self::adoption_endpoints(right);
        let left_only = a
            .iter()
            .any(|old| !b.iter().any(|new| new.head.binding == old.head.binding));
        let right_only = b
            .iter()
            .any(|new| !a.iter().any(|old| old.head.binding == new.head.binding));
        if left_only && right_only {
            return Err(Error::Profile(
                "Pending: incomparable authority issuer sets",
            ));
        }
        if (left_only || right_only) && left.authority.basis() != right.authority.basis() {
            return Err(Error::Profile(
                "Pending: different creator bases require ordinary comparison",
            ));
        }
        let mut direction = if left_only {
            Ordering::Greater
        } else if right_only {
            Ordering::Less
        } else {
            Ordering::Equal
        };
        for old in a {
            let Some(new) = b.iter().find(|new| new.head.binding == old.head.binding) else {
                continue;
            };
            if old == new {
                continue;
            }
            let order = old.head.root.leaves.cmp(&new.head.root.leaves);
            if order == Ordering::Equal || (direction != Ordering::Equal && direction != order) {
                return Err(Error::Profile("Pending: incomparable authority branches"));
            }
            let (prefix, later, artifact) = if order == Ordering::Less {
                (old, new, &right.artifact)
            } else {
                (new, old, &left.artifact)
            };
            let head = artifact
                .heads
                .get(&later.head.id())
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            let receipts = if order == Ordering::Less {
                &right.branches
            } else {
                &left.branches
            };
            if !Self::has_branch(receipts, prefix, head) {
                self.branch(prefix, head)?;
            }
            direction = order;
        }
        Ok(direction)
    }

    /// Locally committed ordinary extensions need an exact branch and, when
    /// controls moved, a complete independently verified harmless suffix.
    fn has_branch(receipts: &[ConsistentPrefix], old: &Boundary, later: &SignedHead) -> bool {
        receipts.iter().any(|receipt| {
            receipt.binding() == old.head.binding
                && receipt.prefix() == old.head.root
                && receipt.head_id() == later.id()
                && receipt.root() == later.root
        })
    }

    /// The issuer can have posted (or consented to another reader) since the
    /// last administrative publication. Extend only over exact original
    /// branches whose entire intervening control set has no administrative effect.
    fn sender_endpoints(
        &self,
        chosen: &AdoptionCandidate,
        original: &crate::governance::sender_statement::OriginalSenderEvidence,
    ) -> Result<(Vec<Boundary>, Vec<ConsistentPrefix>)> {
        let mut endpoints = Self::adoption_endpoints(chosen).to_vec();
        let mut branches = chosen.branches.clone();
        for required in &original.statement().authority {
            let target = endpoints
                .iter_mut()
                .find(|p| p.head.binding == required.head.binding)
                .ok_or(Error::Profile("Pending: sender issuer boundary missing"))?;
            if *target == *required {
                continue;
            }
            if required.head.root.leaves > target.head.root.leaves {
                let head = original
                    .artifact()
                    .evidence
                    .heads
                    .get(&required.head.id())
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if !Self::has_branch(original.branches(), target, head)
                    && !self.both_accepted(target, head)?
                {
                    self.branch_with_sources(target, head, Some(&original.artifact().evidence))?;
                }
                if required.head.root.controls != target.head.root.controls
                    && !original.covers_pair_suffix(target, required)
                {
                    self.adoption_suffix(target, head, false)?;
                }
                *target = *required;
            } else {
                let head = chosen
                    .artifact
                    .heads
                    .get(&target.head.id())
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if !Self::has_branch(&branches, required, head)
                    && !Self::has_branch(original.branches(), required, head)
                {
                    branches.push(self.branch_with_sources(
                        required,
                        head,
                        Some(&chosen.artifact),
                    )?);
                }
            }
        }
        Ok((endpoints, branches))
    }

    fn adoption_head(
        &self,
        boundary: &Boundary,
        artifact: &Artifact,
        receipts: &[ConsistentPrefix],
        sender: bool,
    ) -> Result<(Option<Digest32>, CheckedControls)> {
        let current = {
            let room = self.room.blocking_lock();
            if room.history_author_frozen(&boundary.head.binding.author) {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            room.history_head(&self.store, &boundary.head.binding.author)?
        };
        let Some(current) = current else {
            return Ok((None, Vec::new()));
        };
        if current.target() == boundary.head {
            return Ok((Some(current.id()), Vec::new()));
        }
        if current.root.leaves == boundary.head.root.leaves {
            return Err(Error::Profile("Unusable: conflicting exact signed head"));
        }
        let controls = if current.root.leaves > boundary.head.root.leaves {
            if !Self::has_branch(receipts, boundary, &current)
                && !self.both_accepted(boundary, &current)?
            {
                self.branch_with_sources(boundary, &current, Some(artifact))?;
            }
            if current.root.controls != boundary.head.root.controls {
                self.adoption_suffix(boundary, &current, sender)?
            } else {
                Vec::new()
            }
        } else {
            self.local.evidence.frontier.adoption_head_needed(
                self.id,
                boundary.head.binding.author,
                current.root.leaves,
            );
            let prefix = Boundary {
                head: current.target(),
                terminal: [0; 32],
                acknowledged: [0; 32],
            };
            let later = artifact
                .heads
                .get(&boundary.head.id())
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            if !Self::has_branch(receipts, &prefix, later) {
                self.branch_with_sources(&prefix, later, Some(artifact))?;
            }
            Vec::new()
        };
        Ok((Some(current.id()), controls))
    }

    fn adoption_suffix(
        &self,
        old: &Boundary,
        current: &SignedHead,
        sender: bool,
    ) -> Result<
        Vec<(
            crate::log::history::EntryReference,
            crate::log::history::SignedEntryKind,
        )>,
    > {
        use crate::log::history::SignedEntryKind;
        let from = old
            .head
            .root
            .leaves
            .checked_add(1)
            .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
        let author = old.head.binding.author;
        let room = self.room.blocking_lock();
        let read = room.history_read(&self.store)?;
        if read
            .controls_covered_from(&author, from)?
            .is_none_or(|end| end < current.root.leaves)
        {
            return Err(Error::Profile(
                "Pending: ordinary control suffix coverage missing",
            ));
        }
        let mut next = from;
        let mut controls = Vec::new();
        while let Some(seq) = read.history_next_control_from(&author, next)? {
            if seq > current.root.leaves {
                break;
            }
            let (_, header) =
                read.history_validated_header(&author, seq)?
                    .ok_or(Error::Profile(
                        "Pending: verified suffix control header missing",
                    ))?;
            let kind = header
                .skeleton
                .v2
                .as_ref()
                .ok_or(Error::Profile(
                    "Pending: suffix signed control kind missing",
                ))?
                .kind;
            let administrative_effect = if kind == SignedEntryKind::Governance && !sender {
                use crate::governance::entry::{GovBody, GovEntry};
                let original = read
                    .history_entry(&header.entry_hash())?
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                !matches!(
                    GovEntry::body_bound_to(&original)?,
                    GovBody::ConsentGrant(_) | GovBody::ConsentRevocation(_)
                )
            } else {
                kind == SignedEntryKind::Governance
            };
            if !kind.is_control()
                || administrative_effect
                || kind == SignedEntryKind::Termination
                || (sender && kind == SignedEntryKind::KeyPackage)
            {
                return Err(Error::Profile(
                    "Pending: relevant original control after signed cut",
                ));
            }
            if !read.history_effect_finished(&header.entry_hash())? {
                return Err(Error::Profile(
                    "Pending: suffix control dependencies not settled",
                ));
            }
            controls.push((
                crate::log::history::EntryReference {
                    author,
                    seq,
                    hash: header.entry_hash(),
                },
                kind,
            ));
            next = seq
                .checked_add(1)
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
        }
        if current.root.controls.checked_sub(old.head.root.controls) != Some(controls.len() as u64)
        {
            return Err(Error::Profile(
                "Pending: suffix control coverage disagrees with signed heads",
            ));
        }
        Ok(controls)
    }

    fn retired(&self) -> bool {
        matches!(&self.source, Source::Transfer { fence, .. } if fence.is_retired())
    }

    fn now(&self) -> Ms {
        Ms((self.local.evidence.clock)())
    }

    fn check(&self, room: &ChannelState, manifest: &Manifest) -> Result<()> {
        current(&self.local, &self.store)?;
        if self.retired() {
            return Err(Error::StreamRefused("proof verification lifetime retired"));
        }
        if self.id != manifest.room || room.channel_id() != self.id {
            return Err(Error::StreamRefused(
                "proof verification room does not match",
            ));
        }
        if self.epoch != manifest.epoch || room.epoch() != self.epoch {
            return Err(Error::StreamRefused(
                "proof verification epoch does not match",
            ));
        }
        if room.me() != self.local.node {
            return Err(Error::StreamRefused(
                "proof verification local identity changed",
            ));
        }
        if room.ended(self.now().get()).is_some() {
            return Err(Error::StreamRefused("proof verification room has ended"));
        }
        if manifest.owner == room.me() {
            return Err(Error::StreamRefused(
                "proof verification received its own authored proof",
            ));
        }
        if !eligible(room, &self.store, &room.me())? {
            return Err(Error::StreamRefused(
                "proof verification local member is not current or is frozen",
            ));
        }
        if !eligible(room, &self.store, &manifest.owner)? {
            return Err(Error::StreamRefused(
                "proof verification owner is not current or is frozen",
            ));
        }
        if let Source::Transfer { peer, .. } = &self.source {
            if !eligible(room, &self.store, peer)? {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
        }
        let from_holder =
            matches!(&self.source, Source::Transfer { peer, .. } if *peer != manifest.owner);
        let recipient = match manifest.subject {
            Subject::Authority(_) => {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())))
            }
            Subject::AuthorityFor { recipient, .. } => {
                if recipient != room.me() && from_holder {
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                }
                recipient
            }
            Subject::Sender { sender, recipient } => {
                if recipient == room.me() {
                    if !self.local.evidence.reads(&sender) {
                        return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                    }
                } else if from_holder || !room.is_admin(&self.store, &room.me(), self.now())? {
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                }
                recipient
            }
        };
        if !eligible(room, &self.store, &recipient)? {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        }
        Ok(())
    }

    pub(super) fn install(&self, evidence: Evidence) -> Result<bool> {
        let result = self.install_checked(evidence);
        self.original_proofs_needed(result.as_ref().err());
        result
    }

    fn original_proofs_needed(&self, error: Option<&Error>) {
        if !matches!(
            error,
            None | Some(Error::Profile(
                "Pending: original source inclusion leaf missing"
                    | "Pending: original source inclusion block missing"
            ))
        ) {
            return;
        }
        let room = self.room.blocking_lock();
        if self.retired()
            || room.channel_id() != self.id
            || room.epoch() != self.epoch
            || current(&self.local, &self.store).is_err()
        {
            return;
        }
        let pending = room
            .history_read(&self.store)
            .and_then(|read| read.pending_original_proofs());
        if let Ok(pending) = pending {
            self.serving.original_proofs_needed(
                self.id,
                &self.room,
                &self.local.evidence.frontier,
                pending,
            );
        }
    }

    fn install_checked(&self, evidence: Evidence) -> Result<bool> {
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
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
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
            Source::Stored { .. } => {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())))
            }
            Source::Transfer { .. } if previous == Some(id) => {
                return Err(Error::Profile("room evidence already received"))
            }
            Source::Transfer { .. } => previous,
        };
        let mut equal_sender = false;
        let proof = match subject {
            Subject::Authority(_) => {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())))
            }
            Subject::AuthorityFor { signer, recipient } => {
                self.authority(&bytes, signer, recipient, compare)?
            }
            Subject::Sender { sender, recipient } => {
                self.sender(&bytes, sender, recipient, compare, &mut equal_sender)?
            }
        };
        drop(bytes);
        let room = self.room.blocking_lock();
        self.check(&room, &manifest)?;
        let current = room.fence_summary(&self.store, subject)?;
        if current.as_ref().map(|held| held.manifest.id()) != previous {
            return Err(Error::Profile(
                "room evidence predecessor moved during verification",
            ));
        }
        if room.history_instance(&self.store)? != instance {
            return Err(Error::Profile(
                "room evidence instance moved during verification",
            ));
        }
        if !proof.still_current(&room, &self.store, self.now())? {
            return Err(Error::Profile(
                "room evidence authority or sender inputs moved during verification",
            ));
        }
        // A proven stale authority basis never replaces the retained Sender state.
        // Only identical typed state permits a cache-envelope tie; neither signed
        // time nor manifest identity orders branches or grants permission.
        let retain_current = matches!(&proof, Checked::KeepPrior)
            || (equal_sender
                && current
                    .as_ref()
                    .zip(previous)
                    .is_some_and(|(held, held_id)| {
                        held.binding == binding
                            && (manifest.created_ms, id) <= (held.manifest.created_ms, held_id)
                    }));
        let _policy = self
            .local
            .authority
            .try_acquire_publication()?
            .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
        let guard = |batch: &crate::node::store::Batch<'_>| {
            if self.retired()
                || !self.local.authority.current()
                || history_stream::transfer_generation_in(
                    batch,
                    self.local.node,
                    self.id,
                    instance,
                    self.epoch,
                )? != binding
            {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            Ok(())
        };
        if retain_current {
            room.fence_discard_checked(&self.store, subject, id, guard)?;
            Ok(false)
        } else {
            room.fence_promote_checked(&self.store, subject, id, binding, guard)?;
            Ok(true)
        }
    }

    fn load(&self, subject: Subject) -> Result<Option<Evidence>> {
        let room = self.room.blocking_lock();
        if room.channel_id() != self.id || room.epoch() != self.epoch || self.retired() {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        }
        if let Some(old_id) = prior {
            let previous = self
                .load(subject)?
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            if previous.manifest.id() != old_id {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            let mut old = Artifact::from_wire(&previous.bytes)?;
            for statement in &old.statements {
                let key = old
                    .keys
                    .get(&statement.statement.signer)
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if conflicts.observe(statement, key)? {
                    return self.invalidate(subject, old_id);
                }
            }
            let old_statement_id = old
                .statements
                .last()
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?
                .statement
                .id()?;
            if old_statement_id == token.id() {
                let old_token = old.verified_authority(self.id, now, &mut conflicts)?;
                if old_token
                    .memberships
                    .iter()
                    .any(|(identity, answer)| token.membership(identity) != Some(answer))
                {
                    return Err(Error::Profile(
                        "Pending: refreshed authority omits a retained membership answer",
                    ));
                }
            }
            let old_statement = &old
                .statements
                .last()
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?
                .statement;
            for earlier in &old_statement.boundaries {
                let later = token
                    .statement()
                    .boundaries
                    .iter()
                    .chain(artifact.endpoints.iter())
                    .find(|b| b.head.binding == earlier.head.binding)
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if earlier != later {
                    if earlier.head.root.leaves >= later.head.root.leaves {
                        return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                    }
                    let head = artifact
                        .heads
                        .get(&later.head.id())
                        .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                    if !self.both_accepted(earlier, head)? {
                        self.branch_with_sources(earlier, head, Some(&artifact))?;
                    }
                }
            }
        }
        let settled = {
            let room = self.room.blocking_lock();
            for boundary in &token.statement().boundaries {
                if room.history_author_frozen(&boundary.head.binding.author) {
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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
                artifact
                    .statements
                    .first()
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?,
                &mut conflicts,
                now,
            )?
        } else {
            let mut receipts = Vec::new();
            for old in &base.statement().boundaries {
                let current = full
                    .endpoints
                    .get(&old.head.binding.author)
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if old != current {
                    let head = self
                        .room
                        .blocking_lock()
                        .history_head(&self.store, &old.head.binding.author)?
                        .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                    if head.target() != current.head {
                        return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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
                    artifact
                        .statements
                        .last()
                        .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?,
                    token,
                    &mut conflicts,
                )?
        };
        match verdict {
            Verification::Established(_) => Ok(Checked::Full(full)),
            Verification::Pending(_) => Err(Error::Profile(
                "Pending: assembly requires matching ordinary branch evidence",
            )),
            Verification::Unusable | Verification::Ineligible => {
                Err(Error::StreamRefused(concat!("proof verifier:", line!())))
            }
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
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            if head.target() != boundary.head {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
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

    // Committed heads share the verified consistency chain. The local proof
    // cache need not also retain every intermediate range of that chain.
    fn both_accepted(&self, earlier: &Boundary, head: &SignedHead) -> Result<bool> {
        let room = self.room.blocking_lock();
        let read = room.history_read(&self.store)?;
        Ok(earlier.head.binding == head.binding
            && earlier.head.root.leaves < head.root.leaves
            && read.history_head_accepted(&earlier.head.id(), head.binding)?
            && read.history_head_accepted(&head.id(), head.binding)?
            && !room.history_author_frozen(&head.binding.author))
    }

    /// Verify an exact old prefix using only the ordinary indexed consistency
    /// path. A larger sequence number alone cannot displace a held generation.
    fn branch(&self, old: &Boundary, current: &SignedHead) -> Result<ConsistentPrefix> {
        self.branch_with_sources(old, current, None)
    }

    fn branch_with_sources(
        &self,
        old: &Boundary,
        current: &SignedHead,
        sources: Option<&Artifact>,
    ) -> Result<ConsistentPrefix> {
        let mut support = Artifact::default();
        let (key, proof) = {
            let room = self.room.blocking_lock();
            let key = room
                .history_author_key(&old.head.binding.author)
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            let read = room.history_read(&self.store)?;
            if let Some(receipt) = read.history_prefix_receipt(
                &current.id(),
                &old.head.binding.author,
                old.head.root.leaves,
            )? {
                if receipt.prefix() == old.head.root
                    && receipt.root() == current.root
                    && receipt.binding() == old.head.binding
                {
                    return Ok(receipt);
                }
            }
            let proof = candidate::consistency_with_sources(
                &read,
                old.head,
                current,
                &mut support,
                sources,
            )?;
            (key, proof)
        };
        let HistoryStep::Complete(head) = current.verify(&key, &mut WorkBudget::default())? else {
            return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
        };
        let mut verifier = ConsistencyVerifier::new(head, old.head.root, proof)?;
        for _ in 0..256 {
            match verifier.advance(&support, &mut WorkBudget::default())? {
                HistoryStep::Complete(receipt) => return Ok(receipt),
                HistoryStep::Progress(context) => {
                    support.contexts.insert(context.hash(), context);
                }
                HistoryStep::Yielded => {}
                HistoryStep::MissingContext(_) => {
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())))
                }
            }
        }
        Err(Error::Profile("Pending: branch verification incomplete"))
    }

    /// A replay can name older administrative prefixes without changing any
    /// sender-owned state. Prove that narrow case before discarding only its copy.
    fn stale_sender_basis(
        &self,
        incoming: &OriginalSenderEvidence,
        retained: &OriginalSenderEvidence,
    ) -> Result<bool> {
        let new = incoming.statement();
        let old = retained.statement();
        if !same_sender_state(new, old) || new.authority.len() != old.authority.len() {
            return Ok(false);
        }
        let mut decreased = false;
        for (new, old) in new.authority.iter().zip(&old.authority) {
            if new.head.binding != old.head.binding
                || new.head.root.leaves > old.head.root.leaves
                || (new.head.root.leaves == old.head.root.leaves && new != old)
            {
                return Ok(false);
            }
            decreased |= new != old;
        }
        if !decreased {
            return Ok(false);
        }

        let unproven = || Error::Profile("Pending: stale sender authority prefix is unproven");
        for (new, old) in new.authority.iter().zip(&old.authority) {
            if self
                .room
                .blocking_lock()
                .history_author_frozen(&old.head.binding.author)
            {
                return Ok(false);
            }
            if new == old {
                continue;
            }
            let head = retained
                .artifact()
                .evidence
                .heads
                .get(&old.head.id())
                .ok_or_else(unproven)?;
            if !Self::has_branch(retained.branches(), new, head)
                && !self.both_accepted(new, head)?
            {
                match self.branch_with_sources(new, head, Some(&retained.artifact().evidence)) {
                    Ok(_) => {}
                    Err(Error::MalformedBundle("consistency root mismatch")) => return Ok(false),
                    Err(Error::Profile(_) | Error::StreamRefused(_)) => return Err(unproven()),
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(true)
    }

    fn sender(
        &self,
        bytes: &[u8],
        sender: Digest32,
        recipient: Digest32,
        prior: Option<Digest32>,
        equal_sender: &mut bool,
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
            let previous = self
                .load(subject)?
                .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
            if previous.manifest.id() != old_id {
                return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
            }
            let old = open(SealedSenderArtifact::from_wire(&previous.bytes)?)?;
            let earlier = old.statement();
            if earlier.head == statement.head {
                if earlier != statement {
                    if self.stale_sender_basis(&original, &old)? {
                        return Ok(Checked::KeepPrior);
                    }
                    return self.invalidate(subject, old_id);
                }
                *equal_sender = true;
            } else {
                if earlier.head.head.root.leaves >= statement.head.head.root.leaves {
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                }
                let head = original
                    .artifact()
                    .evidence
                    .heads
                    .get(&statement.head.head.id())
                    .ok_or_else(|| Error::StreamRefused(concat!("proof verifier:", line!())))?;
                if !self.both_accepted(&earlier.head, head)?
                    && !Self::has_branch(original.branches(), &earlier.head, head)
                {
                    self.branch_with_sources(
                        &earlier.head,
                        head,
                        Some(&original.artifact().evidence),
                    )?;
                }
            }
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
                    return Err(Error::StreamRefused(concat!("proof verifier:", line!())));
                }
                let room = self.room.blocking_lock();
                let now = self.now();
                if room
                    .advance_verify_sender_evidence(&self.store, &mut work, now, true)?
                    .is_some()
                {
                    return Ok(Checked::Sender {
                        author: sender,
                        revision: room.governance_revision(now)?,
                        head: room
                            .history_head(&self.store, &sender)?
                            .ok_or_else(|| {
                                Error::StreamRefused(concat!("proof verifier:", line!()))
                            })?
                            .id(),
                    });
                }
            }
        }
        let chosen = self.select_adoption(sender, recipient, creator)?;
        let (endpoints, branches) = self.sender_endpoints(&chosen, &original)?;
        original.verify_portable_authority_at(&chosen.authority, &endpoints, &branches)?;
        Ok(Checked::Portable(chosen.authority))
    }
}

/// Exhaustive borrowed comparison: administrative coordinates are the only
/// excluded field, not sender controls, incarnation, key boundaries or Session state.
fn same_sender_state(left: &SenderStatement, right: &SenderStatement) -> bool {
    let SenderStatement {
        room,
        epoch,
        sender,
        recipient,
        authority: _,
        head,
        predecessor,
        sender_incarnation,
        recipient_incarnation,
        value,
    } = left;
    let SenderStatement {
        room: other_room,
        epoch: other_epoch,
        sender: other_sender,
        recipient: other_recipient,
        authority: _,
        head: other_head,
        predecessor: other_predecessor,
        sender_incarnation: other_sender_incarnation,
        recipient_incarnation: other_recipient_incarnation,
        value: other_value,
    } = right;
    (
        room,
        epoch,
        sender,
        recipient,
        head,
        predecessor,
        sender_incarnation,
        recipient_incarnation,
        value,
    ) == (
        other_room,
        other_epoch,
        other_sender,
        other_recipient,
        other_head,
        other_predecessor,
        other_sender_incarnation,
        other_recipient_incarnation,
        other_value,
    )
}

enum Checked {
    Opaque,
    KeepPrior,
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
            Self::Opaque | Self::KeepPrior => Ok(true),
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
