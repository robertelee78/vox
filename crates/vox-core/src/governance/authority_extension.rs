//! Extending a verified creator base using the ordinary, independently settled
//! projection. A delegate signs references, never a replacement creator base.

use std::collections::BTreeMap;

use super::authority_cut::{
    Boundary, Conflicts, IndependentAuthority, Pending, Purpose, SignedStatement, Statement,
    Verification, VerifiedAuthority,
};
use super::authority_tree::{FactKind, Lookup, Subject};
use super::authority_value::{Membership, Value};
use super::entry::{GovBody, GovEntry};
use crate::cbor::Encoder;
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::log::entry::Entry;
use crate::log::history::{ConsistentPrefix, IncludedHeader, LogScope, VerifiedControlRange};

fn pending(reason: &'static str) -> Error {
    Error::Profile(reason)
}

/// The first position not covered by the creator. Only the original history
/// verifier's receipt can establish that a later root extends this exact branch.
fn after_base(
    start: Option<&Boundary>,
    target: &Boundary,
    consistency: Option<&ConsistentPrefix>,
) -> Result<u64> {
    let Some(start) = start else {
        // Newly appointed issuer: do not skip an earlier act by guessing when
        // the new certificate took effect. The ordinary verifier handles it.
        return Ok(1);
    };
    let old = &start.head;
    let new = &target.head;
    if old.binding != new.binding || old.tail_epoch != new.tail_epoch {
        return Err(Error::MalformedGovernance("authority interval binding"));
    }
    if old.root.leaves > new.root.leaves {
        return Err(pending(
            "Pending: original history has not reached the base",
        ));
    }
    if old.root.leaves == new.root.leaves {
        if start != target {
            return Err(Error::MalformedGovernance("conflicting authority boundary"));
        }
    } else {
        let receipt = consistency.ok_or(pending("Pending: issuer branch proof missing"))?;
        if receipt.binding() != new.binding
            || receipt.prefix() != old.root
            || receipt.root() != new.root
            || receipt.head_id() != new.id()
        {
            return Err(Error::MalformedGovernance(
                "authority interval branch proof",
            ));
        }
    }
    Ok(old.root.leaves + 1)
}

/// Check an ordinary suffix for one issuer. Coverage says which headers were
/// authenticated, not whether their effects apply. The caller still needs the
/// original bodies, causal contexts and the independent governance evaluation.
pub fn ordinary_interval(
    start: Option<&Boundary>,
    target: &Boundary,
    consistency: Option<&ConsistentPrefix>,
    pages: &[VerifiedControlRange],
) -> Result<()> {
    check_pages(after_base(start, target, consistency)?, target, pages)
}

/// A first appointment can exclude the part of the delegate's feed already
/// witnessed by the creator at appointment. This proves only interval coverage.
/// The caller must establish the first appointment from the complete creator
/// suffix, including its own branch proof, and verify the original certificate.
pub fn appointed_interval(
    base: &VerifiedAuthority,
    absence: &Lookup,
    appointment: &Entry,
    certificate: &IncludedHeader,
    tip: &IncludedHeader,
    target: &Boundary,
    pages: &[VerifiedControlRange],
) -> Result<()> {
    let root = base.statement();
    let delegate = target.head.binding.author;
    let subject = Subject {
        kind: FactKind::Issuer,
        identity: delegate,
    };
    if absence.verify(subject, root.commitment)?.is_some() {
        return Err(Error::MalformedGovernance("not a first issuer appointment"));
    }
    from_appointment(root, appointment, certificate, tip, target, pages)
}

/// Evidence terminating the old delegation at an original creator revocation.
/// This is separate from a membership removal, which only a readmission lifts.
pub struct Restoration<'a> {
    /// Creator-base lookup for the inactive issuer.
    pub issuer: &'a Lookup,
    /// Nested cutoff keyed by the original revocation hash.
    pub cutoff: &'a Lookup,
    /// Original revocation including the signed payload.
    pub revoked: &'a Entry,
    /// Inclusion of that revocation under the creator's original base boundary.
    pub inclusion: &'a IncludedHeader,
    /// Creator branch continuity through the subsequent appointment.
    pub consistency: &'a ConsistentPrefix,
}

/// Cover the delegate's interval from a new appointment after an unreversed
/// creator cutoff at the base. As for `appointed_interval`, the caller verifies
/// the creator's complete suffix to identify the first qualifying appointment.
pub fn restored_interval(
    base: &VerifiedAuthority,
    restoration: Restoration<'_>,
    appointment: &Entry,
    certificate: &IncludedHeader,
    tip: &IncludedHeader,
    target: &Boundary,
    pages: &[VerifiedControlRange],
) -> Result<()> {
    let root = base.statement();
    let creator = root
        .boundaries
        .iter()
        .find(|b| b.head.binding.author == root.signer)
        .ok_or(pending("Pending: creator boundary missing"))?;
    let Restoration {
        issuer,
        cutoff,
        revoked,
        inclusion,
        consistency,
    } = restoration;
    let subject = Subject {
        kind: FactKind::Issuer,
        identity: target.head.binding.author,
    };
    let bytes = issuer
        .verify(subject, root.commitment)?
        .ok_or(pending("Pending: previous issuer evidence missing"))?;
    let Value::Issuer {
        certificate: Some(previous),
        standing: false,
        cutoffs,
        ..
    } = Value::from_wire(FactKind::Issuer, bytes)?
    else {
        return Err(Error::MalformedGovernance(
            "unexpected standing before restoration",
        ));
    };
    let subject = Subject {
        kind: FactKind::Cutoff,
        identity: revoked.entry_hash(),
    };
    let bytes = cutoff
        .verify(subject, cutoffs)?
        .ok_or(pending("Pending: original revocation proof missing"))?;
    let Value::Cutoff {
        removal: false,
        source,
        certificate: Some(named),
        restoration: None,
    } = Value::from_wire(FactKind::Cutoff, bytes)?
    else {
        return Err(Error::MalformedGovernance(
            "not an outstanding creator revocation",
        ));
    };
    revoked.verify_payload_binding()?;
    let GovBody::AdminRevocation(act) = GovEntry::body_bound_to(revoked)? else {
        return Err(Error::MalformedGovernance(
            "expected original creator revocation",
        ));
    };
    if previous != named
        || previous.author != root.signer
        || previous.hash != act.body.revoked_delegation_hash
        || source.author != root.signer
        || source.seq != revoked.skeleton.seq
        || source.hash != revoked.entry_hash()
        || revoked.skeleton.epoch != root.epoch
        || inclusion.head_id() != creator.head.id()
        || inclusion.header().entry().entry_hash() != source.hash
        || consistency.binding() != creator.head.binding
        || consistency.prefix() != creator.head.root
        || consistency.head_id() != certificate.head_id()
        || consistency.root() != certificate.root()
    {
        return Err(Error::MalformedGovernance(
            "wrong restoration branch or cutoff",
        ));
    }
    from_appointment(root, appointment, certificate, tip, target, pages)
}

fn from_appointment(
    root: &Statement,
    appointment: &Entry,
    certificate: &IncludedHeader,
    tip: &IncludedHeader,
    target: &Boundary,
    pages: &[VerifiedControlRange],
) -> Result<()> {
    let delegate = target.head.binding.author;
    if root.purpose != Purpose::CreatorBase
        || root.room != target.head.binding.room
        || root.epoch != target.head.tail_epoch
        || target.head.binding.scope != LogScope::Public
        || root.signer == delegate
        || root
            .boundaries
            .iter()
            .any(|b| b.head.binding.author == delegate)
    {
        return Err(Error::MalformedGovernance(
            "unexpected issuer appointment boundary",
        ));
    }
    let creator = root
        .boundaries
        .iter()
        .find(|b| b.head.binding.author == root.signer)
        .ok_or(pending("Pending: creator boundary missing"))?;
    if certificate.binding() != creator.head.binding
        || appointment.skeleton.epoch != root.epoch
        || appointment.skeleton.seq <= creator.head.root.leaves
        || appointment.entry_hash() != certificate.header().entry().entry_hash()
    {
        return Err(Error::MalformedGovernance(
            "appointment outside creator suffix",
        ));
    }
    appointment.verify_payload_binding()?;
    let GovBody::AdminCert(cert) = GovEntry::body_bound_to(appointment)? else {
        return Err(Error::MalformedGovernance("expected original appointment"));
    };
    if cert.body.issuer_id != root.signer || cert.body.delegate_id() != delegate {
        return Err(Error::MalformedGovernance("wrong delegate appointment"));
    }
    let witnessed = appointment
        .skeleton
        .v2
        .as_ref()
        .and_then(|header| header.seen.iter().find(|r| r.author == delegate))
        .ok_or(pending(
            "Pending: appointment does not witness a delegate position",
        ))?;
    let original = tip.header().entry();
    if tip.binding() != target.head.binding
        || tip.root() != target.head.root
        || tip.head_id() != target.head.id()
        || original.skeleton.seq != witnessed.seq
        || original.entry_hash() != witnessed.hash
    {
        return Err(Error::MalformedGovernance(
            "appointment witness on another branch",
        ));
    }
    check_pages(witnessed.seq + 1, target, pages)
}

fn check_pages(mut next: u64, target: &Boundary, pages: &[VerifiedControlRange]) -> Result<()> {
    let head = &target.head;
    let id = head.id();
    for page in pages {
        if page.binding() != head.binding || page.head_id() != id || page.root() != head.root {
            return Err(Error::MalformedGovernance("mixed authority interval heads"));
        }
        if page.lo() > next {
            return Err(pending("Pending: issuer interval has a gap"));
        }
        if page.lo() != next || page.hi() > head.root.leaves {
            return Err(Error::MalformedGovernance(
                "overlapping authority intervals",
            ));
        }
        next = page.hi() + 1;
    }
    if next != head.root.leaves + 1 {
        return Err(pending("Pending: incomplete issuer interval"));
    }
    Ok(())
}

/// A full reader's comparison, borrowing its own immutable settled view. This
/// is not portable authority and cannot be obtained from a delegate signature.
pub struct AuthorityExtension<'a> {
    current: &'a IndependentAuthority,
    base_id: Digest32,
}

impl IndependentAuthority {
    /// Require all older issuer branches, including delegates that have since
    /// lost standing. New issuers are evaluated by the ordinary fold from their
    /// original sources; their names must not be selected by the assembler.
    pub fn extend(
        &self,
        base: &VerifiedAuthority,
        consistency: &[ConsistentPrefix],
        conflicts: &mut Conflicts,
        now: u64,
    ) -> Result<AuthorityExtension<'_>> {
        let root = base.statement();
        if root.purpose != Purpose::CreatorBase
            || root.room != self.room
            || root.epoch != self.epoch
            || root.signer != self.creator
            || conflicts.suspended(&self.creator)
        {
            return Err(Error::MalformedGovernance("unusable authority base"));
        }
        if self.valid_until != 0 && now >= self.valid_until {
            return Err(pending(
                "Pending: refresh expired administrative projection",
            ));
        }
        if !self.issuers.get(&self.creator).is_some_and(|i| i.standing) {
            return Err(pending("Pending: creator authority unavailable"));
        }
        if root
            .fork_inputs
            .iter()
            .any(|f| self.fork_inputs.binary_search(f).is_err())
        {
            return Err(pending("Pending: original fork evidence not yet applied"));
        }
        if consistency.len() > root.boundaries.len() {
            return Err(Error::MalformedGovernance("extra issuer branch proofs"));
        }
        let mut receipts = BTreeMap::new();
        for receipt in consistency {
            if receipts.insert(receipt.binding().author, receipt).is_some() {
                return Err(Error::MalformedGovernance("duplicate issuer branch proof"));
            }
        }
        for old in &root.boundaries {
            let author = old.head.binding.author;
            let target = self.endpoints.get(&author).ok_or(pending(
                "Pending: missing independently settled issuer endpoint",
            ))?;
            after_base(Some(old), target, receipts.remove(&author))?;
        }
        if !receipts.is_empty() {
            return Err(Error::MalformedGovernance("unrelated issuer branch proof"));
        }
        self.check_prior_facts(base, conflicts, now)?;
        if root.boundaries == self.boundaries
            && root.fork_inputs == self.fork_inputs
            && (root.commitment != self.facts_root || root.facts_count != self.facts_count)
        {
            return Err(Error::MalformedGovernance(
                "authority base contradicts original facts",
            ));
        }
        Ok(AuthorityExtension {
            current: self,
            base_id: base.id(),
        })
    }
}

impl IndependentAuthority {
    fn covered_by_base(
        &self,
        base: &VerifiedAuthority,
        source: &crate::log::history::EntryReference,
    ) -> bool {
        // extend() already checked each exact old descriptor against the independently
        // accepted current branch. These are normal-fold sources on that branch, not hints.
        base.statement().boundaries.iter().any(|boundary| {
            boundary.head.binding.author == source.author && source.seq <= boundary.head.root.leaves
        })
    }

    /// A newer compatible target cannot hide a source the reader already knows belonged
    /// to the older cut. Check facts, not just the transport's list of endpoints.
    fn check_prior_facts(
        &self,
        base: &VerifiedAuthority,
        conflicts: &mut Conflicts,
        now: u64,
    ) -> Result<()> {
        let root = base.statement();
        let expired = base.lookups.iter().any(|((commitment, _), value)| {
            *commitment == root.commitment && matches!(value,
                Some(Value::Issuer { expiry, standing: true, .. }) if *expiry != 0 && now >= *expiry)
        });
        for (subject, bytes) in self.facts.entries() {
            let value = Value::from_wire(subject.kind, bytes)?;
            if subject.kind == FactKind::Membership {
                match self.membership(subject.identity)? {
                    Membership::Removed(removals) => {
                        for (hash, original) in removals {
                            if !self.covered_by_base(base, &original.source) {
                                continue;
                            }
                            let claimed = base
                                .membership(&subject.identity)
                                .ok_or(pending("Pending: older signed exclusion lookup missing"))?;
                            if !matches!(claimed, Membership::Removed(sources) if sources.get(&hash) == Some(&original))
                            {
                                conflicts.contradict(root.signer);
                                return Err(Error::MalformedGovernance("authority base omits an independently established prior removal"));
                            }
                        }
                    }
                    Membership::Readmitted(cut)
                        if self.covered_by_base(base, &cut)
                            && root.fork_inputs == self.fork_inputs =>
                    {
                        let claimed = base
                            .membership(&subject.identity)
                            .ok_or(pending("Pending: older signed body-cut lookup missing"))?;
                        if *claimed != Membership::Readmitted(cut) {
                            conflicts.contradict(root.signer);
                            return Err(Error::MalformedGovernance(
                                "authority base contradicts an original prior readmission cut",
                            ));
                        }
                    }
                    _ => {}
                }
            } else if let Value::Policy { source, .. } = &value {
                if !expired
                    && root.fork_inputs == self.fork_inputs
                    && self.covered_by_base(base, source)
                {
                    let claimed = base
                        .lookups
                        .get(&(root.commitment, subject))
                        .ok_or(pending("Pending: older signed policy lookup missing"))?;
                    if claimed.as_ref() != Some(&value) {
                        conflicts.contradict(root.signer);
                        return Err(Error::MalformedGovernance(
                            "authority base contradicts an original prior policy",
                        ));
                    }
                }
            } else if let Value::Issuer {
                certificate,
                cutoffs,
                ..
            } = value
            {
                if certificate
                    .as_ref()
                    .is_some_and(|source| self.covered_by_base(base, source))
                {
                    let claimed = base
                        .lookups
                        .get(&(root.commitment, subject))
                        .ok_or(pending("Pending: older creator delegation lookup missing"))?;
                    if !matches!(claimed, Some(Value::Issuer { .. })) {
                        conflicts.contradict(root.signer);
                        return Err(Error::MalformedGovernance(
                            "authority base omits an original prior issuer",
                        ));
                    }
                }
                let Some(tree) = self.nested.get(&cutoffs) else {
                    return Err(pending(
                        "Pending: independent current issuer cutoff sources missing",
                    ));
                };
                for (cutoff_subject, bytes) in tree.entries() {
                    let cutoff = Value::from_wire(cutoff_subject.kind, bytes)?;
                    let Value::Cutoff {
                        source,
                        restoration: None,
                        ..
                    } = &cutoff
                    else {
                        continue;
                    };
                    if expired || !self.covered_by_base(base, source) {
                        continue;
                    }
                    let claimed = base
                        .lookups
                        .get(&(root.commitment, subject))
                        .ok_or(pending("Pending: older signed issuer lookup missing"))?;
                    let Some(Value::Issuer {
                        cutoffs: claimed_root,
                        ..
                    }) = claimed
                    else {
                        conflicts.contradict(root.signer);
                        return Err(Error::MalformedGovernance(
                            "authority base omits a prior issuer exclusion",
                        ));
                    };
                    if *claimed_root == cutoffs {
                        continue;
                    }
                    let claimed_cutoff =
                        base.lookups
                            .get(&(*claimed_root, cutoff_subject))
                            .ok_or(pending(
                                "Pending: older original issuer cutoff lookup missing",
                            ))?;
                    if claimed_cutoff.as_ref() != Some(&cutoff) {
                        conflicts.contradict(root.signer);
                        return Err(Error::MalformedGovernance(
                            "authority base contradicts an original issuer cutoff",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

impl AuthorityExtension<'_> {
    /// An ordinary suffix needs no extra completeness owner: the only signed
    /// statement referenced is the original creator base. The current endpoints
    /// and all current exclusion decisions come from the independent reader.
    pub fn assembly(&self, signer: Digest32) -> Result<Statement> {
        let current = self.current;
        if !current.issuers.get(&signer).is_some_and(|i| i.standing) {
            return Err(Error::MalformedGovernance("ineligible authority assembler"));
        }
        let mut refs = Encoder::new();
        refs.array(1).bytes(&self.base_id);
        Ok(Statement {
            purpose: Purpose::Assembly,
            room: current.room,
            epoch: current.epoch,
            signer,
            creator_base: Some(self.base_id),
            interval_start: None,
            boundaries: current.boundaries.clone(),
            commitment: sha256_concat(&[b"vox/authority-assembly-inputs/v1", &refs.finish()]),
            facts_count: 0,
            fork_inputs: current.fork_inputs.clone(),
        })
    }

    /// Check the delegate against the original fold, not against the assembly's
    /// own list. A comparison at different heads is inconclusive, not a split.
    pub fn verify_assembly(
        &self,
        signed: &SignedStatement,
        mut derived: VerifiedAuthority,
        conflicts: &mut Conflicts,
    ) -> Result<Verification> {
        let s = &signed.statement;
        let Some(issuer) = self.current.issuers.get(&s.signer) else {
            return Ok(Verification::Pending(Pending::IssuerEvidence));
        };
        if s.room != self.current.room
            || s.epoch != self.current.epoch
            || s.purpose != Purpose::Assembly
            || s.creator_base != Some(self.base_id)
            || conflicts.suspended(&self.current.creator)
            || conflicts.observe(signed, &issuer.key)?
        {
            return Ok(Verification::Unusable);
        }
        if !issuer.standing {
            return Ok(Verification::Ineligible);
        }
        if s.boundaries != self.current.boundaries || s.fork_inputs != self.current.fork_inputs {
            return Ok(Verification::Pending(Pending::IssuerEvidence));
        }
        if *s != self.assembly(s.signer)? {
            return Ok(Verification::Unusable);
        }
        if derived.id() != s.id()? || derived.statement() != s {
            return Ok(Verification::Unusable);
        }
        for (target, answer) in &derived.memberships {
            if self.current.membership(*target)? != *answer {
                conflicts.contradict(s.signer);
                return Ok(Verification::Unusable);
            }
        }
        derived.basis = self.current.id();
        Ok(Verification::Established(Box::new(derived)))
    }
}
