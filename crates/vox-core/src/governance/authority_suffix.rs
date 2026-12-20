//! Ordinary post-base administrative evidence. Counted history coverage identifies
//! inputs; original signed acts and the existing causal authority resolver decide effects.

use super::authority_artifact::Artifact;
use super::authority_cut::{Boundary, SignedStatement, VerifiedAuthority};
use super::authority_extension::{
    appointed_interval, ordinary_interval, restored_interval, Restoration,
};
use super::authority_tree::{FactKind, FactTree, Subject};
use super::authority_value::Value;
use super::capability::{Capability, CapabilitySet};
use super::entry::{GovBody, GovEntry};
use super::evaluator::{authority_after_base, source_order};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::log::history::{ConsistentPrefix, EntryReference, IncludedHeader, SignedEntryKind};
use std::collections::{BTreeMap, BTreeSet};

fn pending(why: &'static str) -> Error {
    Error::Profile(why)
}
fn invalid(why: &'static str) -> Error {
    Error::MalformedGovernance(why)
}

fn claim(
    artifact: &mut Artifact,
    root: Digest32,
    kind: FactKind,
    identity: Digest32,
) -> Result<Option<Value>> {
    let subject = Subject { kind, identity };
    artifact.ensure_lookup(root, subject)?;
    let proof = artifact
        .lookup(root, subject)
        .ok_or(pending("Pending: original owner lookup missing"))?;
    proof
        .verify(subject, root)?
        .map(|bytes| Value::from_wire(kind, bytes))
        .transpose()
}
fn nested(artifact: &Artifact, root: Digest32) -> Result<Vec<(Subject, Value)>> {
    let mut reconstructed = FactTree::new();
    let mut values = Vec::new();
    for (r, proof) in &artifact.lookups {
        if *r != root {
            continue;
        }
        if let Some(bytes) = proof.verify(proof.subject(), root)? {
            reconstructed.insert(proof.subject(), bytes.to_vec())?;
            values.push((
                proof.subject(),
                Value::from_wire(proof.subject().kind, bytes)?,
            ));
        }
    }
    if reconstructed.root() != root {
        return Err(pending("Pending: complete current cutoff support missing"));
    }
    Ok(values)
}

/// Completed source set on exact consistent public branches. No networking, source
/// mutation, local trust replacement or invented feed coordinates occurs here.
struct Sources<'a> {
    artifact: &'a Artifact,
    entries: Vec<GovEntry>,
    by_hash: BTreeMap<Digest32, usize>,
    old: BTreeSet<Digest32>,
    settled_revocations: BTreeSet<Digest32>,
    eligible_certificates: BTreeSet<Digest32>,
    removals: BTreeMap<Digest32, Digest32>,
    readmissions: BTreeMap<Digest32, (Digest32, Vec<Digest32>)>,
    root: Digest32,
    now: u64,
}
impl Sources<'_> {
    fn entry(&self, hash: &Digest32) -> Result<&GovEntry> {
        self.by_hash
            .get(hash)
            .map(|index| &self.entries[*index])
            .ok_or(pending("Pending: original administrative source missing"))
    }
    fn before(&self, earlier: &GovEntry, later: &GovEntry) -> Result<bool> {
        if earlier.entry_hash == later.entry_hash {
            return Ok(false);
        }
        if earlier.author_id == later.author_id {
            return Ok(earlier.seq < later.seq);
        }
        let original = &self
            .artifact
            .sources
            .get(&later.entry_hash)
            .ok_or(pending("Pending: deciding original source missing"))?
            .entry;
        let pre = original
            .skeleton
            .v2
            .as_ref()
            .ok_or(invalid("administrative source needs signed context"))?
            .pre_context;
        let context = self
            .artifact
            .contexts
            .get(&pre)
            .ok_or(pending("Pending: deciding original context missing"))?;
        Ok(context.coordinates.iter().any(|coordinate| {
            coordinate.author == earlier.author_id && coordinate.seq >= earlier.seq
        }))
    }
    fn capabilities(&self, author: Digest32, action: Option<Digest32>) -> Result<CapabilitySet> {
        Ok(authority_after_base(
            self.root,
            &self.entries,
            &self.settled_revocations,
            &self.eligible_certificates,
            self.now,
            action,
        )?
        .remove(&author)
        .unwrap_or_default())
    }
    fn covered(&self, removal: Digest32, action: Option<&GovEntry>) -> Result<bool> {
        for (hash, (_, covered)) in &self.readmissions {
            if covered.binary_search(&removal).is_ok()
                && action
                    .map(|action| self.before(self.entry(hash)?, action))
                    .transpose()?
                    .unwrap_or(true)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn member(&self, author: Digest32, action: Option<&GovEntry>) -> Result<bool> {
        for (hash, target) in &self.removals {
            if *target == author
                && (self.old.contains(hash)
                    || action
                        .map(|action| self.before(self.entry(hash)?, action))
                        .transpose()?
                        .unwrap_or(true))
                && !self.covered(*hash, action)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn present(&self, author: Digest32, action: Option<&GovEntry>) -> Result<bool> {
        let mut latest = None;
        for entry in &self.entries {
            let GovBody::Presence(presence) = &entry.body else {
                continue;
            };
            if entry.author_id == author
                && (self.old.contains(&entry.entry_hash)
                    || action
                        .map(|action| self.before(entry, action))
                        .transpose()?
                        .unwrap_or(true))
                && latest.is_none_or(|(seq, _)| seq < entry.seq)
            {
                latest = Some((entry.seq, presence.body.here));
            }
        }
        Ok(latest.is_none_or(|(_, here)| here))
    }
    fn root_cutoffs(&self, issuer: Digest32, action: &GovEntry) -> Result<bool> {
        for (hash, target) in &self.removals {
            if *target != issuer {
                continue;
            }
            let removal = self.entry(hash)?;
            if removal.author_id == self.root
                && !self.before(action, removal)?
                && !self.covered(*hash, Some(action))?
            {
                return Ok(false);
            }
        }
        for revoke in &self.entries {
            let GovBody::AdminRevocation(body) = &revoke.body else {
                continue;
            };
            if revoke.author_id != self.root || self.before(action, revoke)? {
                continue;
            }
            let named = self.entry(&body.body.revoked_delegation_hash)?;
            let GovBody::AdminCert(cert) = &named.body else {
                return Err(invalid("revocation does not name original certificate"));
            };
            if cert.body.delegate_id() != issuer {
                continue;
            }
            let mut restored = false;
            for certificate in &self.entries {
                if let GovBody::AdminCert(cert) = &certificate.body {
                    if certificate.author_id == self.root
                        && cert.body.delegate_id() == issuer
                        && self.before(revoke, certificate)?
                        && self.before(certificate, action)?
                    {
                        restored = true;
                        break;
                    }
                }
            }
            if !restored {
                return Ok(false);
            }
        }
        Ok(true)
    }
    fn nonexpiring_certificate(&self, issuer: Digest32, action: &GovEntry) -> Result<bool> {
        let mut latest = None;
        for entry in &self.entries {
            let GovBody::AdminCert(cert) = &entry.body else {
                continue;
            };
            if entry.author_id == self.root
                && cert.body.delegate_id() == issuer
                && self.before(entry, action)?
                && latest
                    .as_ref()
                    .is_none_or(|old: &&GovEntry| old.seq < entry.seq)
            {
                latest = Some(entry);
            }
        }
        Ok(latest.is_some_and(
            |entry| matches!(&entry.body, GovBody::AdminCert(cert) if cert.body.expiry_ms == 0),
        ))
    }
    fn fold_membership(&mut self) -> Result<()> {
        // Only new decisions are folded. Creator-owned base completeness has already
        // settled original pre-cut exclusions/readmissions, never local split state.
        for hash in source_order(&self.entries)? {
            if self.old.contains(&hash) {
                continue;
            }
            let entry = self.entry(&hash)?.clone();
            match &entry.body {
                GovBody::MemberRemoval(body) => {
                    let valid = body.epoch == 0
                        && body.target_id != self.root
                        && if body.issuer_id == self.root {
                            true
                        } else {
                            self.capabilities(body.issuer_id, Some(hash))?
                                .grants(&Capability::Policy)
                                && self.nonexpiring_certificate(body.issuer_id, &entry)?
                                && self.root_cutoffs(body.issuer_id, &entry)?
                                && self.member(body.issuer_id, Some(&entry))?
                                && self.present(body.issuer_id, Some(&entry))?
                        };
                    if valid {
                        self.removals.insert(hash, body.target_id);
                    }
                }
                GovBody::MemberReadmission(body) => {
                    if body.issuer_id != self.root || body.target_id == self.root || body.epoch != 0
                    {
                        continue;
                    }
                    let mut valid = true;
                    for removal in &body.removal_entry_hashes {
                        let Some(target) = self.removals.get(removal) else {
                            valid = false;
                            break;
                        };
                        if *target != body.target_id
                            || !self.before(self.entry(removal)?, &entry)?
                        {
                            valid = false;
                            break;
                        }
                    }
                    if valid {
                        self.readmissions
                            .insert(hash, (body.target_id, body.removal_entry_hashes.clone()));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn receipt<'a>(
    receipts: &'a [ConsistentPrefix],
    old: &Boundary,
    target: &Boundary,
) -> Option<&'a ConsistentPrefix> {
    receipts.iter().find(|proof| {
        proof.binding() == target.head.binding
            && proof.head_id() == target.head.id()
            && proof.prefix() == old.head.root
    })
}
fn original<'a>(
    artifact: &'a Artifact,
    coordinate: &EntryReference,
) -> Result<&'a crate::log::entry::Entry> {
    let source = artifact
        .sources
        .get(&coordinate.hash)
        .ok_or(pending("Pending: original interval dependency missing"))?;
    if source.entry.skeleton.author_id != coordinate.author
        || source.entry.skeleton.seq != coordinate.seq
    {
        return Err(invalid("interval original dependency binding"));
    }
    Ok(&source.entry)
}

/// Verify ordinary complete intervals and current assembler eligibility from the
/// independently rooted base plus original controls. No issuer attests its own standing.
pub(super) fn verify(
    artifact: &mut Artifact,
    base: &VerifiedAuthority,
    assembly: &SignedStatement,
    now: u64,
) -> Result<()> {
    let creator = base.statement().signer;
    let root = base.statement().commitment;
    let receipts = artifact.verified_consistency(base)?;
    let pages = artifact.verified_controls()?;
    let endpoints = artifact.endpoints.clone();
    let mut included: BTreeMap<Digest32, IncludedHeader> = BTreeMap::new();
    let mut suffix = BTreeSet::new();
    for page in &pages {
        for header in page.headers() {
            let entry = header.entry();
            if entry
                .skeleton
                .v2
                .as_ref()
                .is_some_and(|v2| v2.kind == SignedEntryKind::Governance)
            {
                let hash = entry.entry_hash();
                let evidence = artifact.source(&hash)?;
                if evidence.head_id() != page.head_id() {
                    return Err(invalid(
                        "ordinary administrative source is not on interval target",
                    ));
                }
                let actual = &artifact.sources[&hash].entry;
                GovEntry::body_bound_to(actual)?;
                suffix.insert(hash);
                included.insert(hash, evidence);
            }
        }
    }
    let creator_target = endpoints
        .iter()
        .find(|target| target.head.binding.author == creator)
        .ok_or(pending("Pending: creator interval endpoint missing"))?;
    let old_creator = base
        .statement()
        .boundaries
        .iter()
        .find(|b| b.head.binding.author == creator)
        .ok_or(pending("Pending: verified creator boundary missing"))?;
    let creator_pages: Vec<_> = pages
        .iter()
        .filter(|p| p.binding().author == creator)
        .cloned()
        .collect();
    ordinary_interval(
        Some(old_creator),
        creator_target,
        receipt(&receipts, old_creator, creator_target),
        &creator_pages,
    )?;
    let mut required: BTreeSet<_> = base
        .statement()
        .boundaries
        .iter()
        .map(|b| b.head.binding.author)
        .collect();
    let mut appointments = BTreeMap::new();
    for hash in &suffix {
        let entry = &artifact.sources[hash].entry;
        if entry.skeleton.author_id == creator {
            if let GovBody::AdminCert(cert) = GovEntry::body_bound_to(entry)? {
                let delegate = cert.body.delegate_id();
                required.insert(delegate);
                if appointments.get(&delegate).is_none_or(|old: &Digest32| {
                    artifact.sources[old].entry.skeleton.seq > entry.skeleton.seq
                }) {
                    appointments.insert(delegate, *hash);
                }
            }
        }
    }
    if endpoints
        .iter()
        .any(|e| !required.contains(&e.head.binding.author))
    {
        return Err(invalid(
            "unsigned carrier introduced an unrelated issuer endpoint",
        ));
    }
    for author in required {
        let target = endpoints
            .iter()
            .find(|e| e.head.binding.author == author)
            .ok_or(pending("Pending: required issuer interval missing"))?;
        let selected: Vec<_> = pages
            .iter()
            .filter(|p| p.head_id() == target.head.id())
            .cloned()
            .collect();
        if let Some(old) = base
            .statement()
            .boundaries
            .iter()
            .find(|b| b.head.binding.author == author)
        {
            ordinary_interval(
                Some(old),
                target,
                receipt(&receipts, old, target),
                &selected,
            )?;
        } else {
            let hash = appointments
                .get(&author)
                .ok_or(pending("Pending: first creator appointment missing"))?;
            let appointment = artifact.sources[hash].entry.clone();
            let certificate = included
                .get(hash)
                .ok_or(pending("Pending: original appointment inclusion missing"))?;
            if certificate.head_id() != creator_target.head.id() {
                return Err(invalid("appointment not on complete creator interval"));
            }
            let tip = appointment
                .skeleton
                .v2
                .as_ref()
                .and_then(|v2| v2.seen.iter().find(|r| r.author == author));
            let Some(tip) = tip else {
                ordinary_interval(None, target, None, &selected)?;
                continue;
            };
            let tip_header = artifact.source(&tip.hash)?;
            let issuer_subject = Subject {
                kind: FactKind::Issuer,
                identity: author,
            };
            artifact.ensure_lookup(root, issuer_subject)?;
            let issuer = artifact
                .lookup(root, issuer_subject)
                .ok_or(pending("Pending: base issuer lookup missing"))?;
            if issuer.verify(issuer_subject, root)?.is_none() {
                appointed_interval(
                    base,
                    issuer,
                    &appointment,
                    certificate,
                    &tip_header,
                    target,
                    &selected,
                )?;
            } else {
                let Some(Value::Issuer {
                    cutoffs,
                    standing: false,
                    ..
                }) = claim(artifact, root, FactKind::Issuer, author)?
                else {
                    return Err(invalid("new issuer was already standing in base"));
                };
                let cuts = nested(artifact, cutoffs)?;
                let (cutoff_subject, source) = cuts
                    .iter()
                    .find_map(|(subject, value)| match value {
                        Value::Cutoff {
                            removal: false,
                            source,
                            restoration: None,
                            ..
                        } if source.author == creator => Some((*subject, source.clone())),
                        _ => None,
                    })
                    .ok_or(pending(
                        "Pending: original creator restoration cutoff missing",
                    ))?;
                let revoked = original(artifact, &source)?.clone();
                let inclusion = artifact.source(&source.hash)?;
                let consistency = receipt(&receipts, old_creator, creator_target)
                    .ok_or(pending("Pending: creator restoration branch missing"))?;
                let issuer = artifact
                    .lookup(root, issuer_subject)
                    .ok_or(pending("Pending: original restored issuer lookup missing"))?;
                let cutoff = artifact
                    .lookup(cutoffs, cutoff_subject)
                    .ok_or(pending("Pending: original creator cutoff lookup missing"))?;
                restored_interval(
                    base,
                    Restoration {
                        issuer,
                        cutoff,
                        revoked: &revoked,
                        inclusion: &inclusion,
                        consistency,
                    },
                    &appointment,
                    certificate,
                    &tip_header,
                    target,
                    &selected,
                )?;
            }
        }
    }
    // Every current selected endpoint has its own exact SignedHead and terminal proof.
    for target in &endpoints {
        let terminal = artifact.source(&target.terminal)?;
        if terminal.head_id() != target.head.id()
            || terminal.header().entry().skeleton.seq != target.head.root.leaves
        {
            return Err(invalid(
                "ordinary interval terminal differs from selected target",
            ));
        }
        if !artifact.contexts.contains_key(&target.acknowledged)
            || !artifact.contexts.contains_key(&target.head.root.frontier)
        {
            return Err(pending("Pending: interval endpoint context missing"));
        }
    }
    let mut old = BTreeSet::new();
    let mut needed = suffix.clone();
    let mut settled_revocations = BTreeSet::new();
    let mut eligible_certificates = BTreeSet::new();
    let mut removals = BTreeMap::new();
    let mut roots = vec![root];
    let mut visited = BTreeSet::new();
    while let Some(commitment) = roots.pop() {
        if !visited.insert(commitment) {
            continue;
        }
        for (r, proof) in &artifact.lookups {
            if *r != commitment {
                continue;
            }
            if let Some(bytes) = proof.verify(proof.subject(), commitment)? {
                let value = Value::from_wire(proof.subject().kind, bytes)?;
                needed.extend(value.sources().into_iter().map(|source| source.hash));
                roots.extend(value.nested_roots().into_iter().flatten());
            }
        }
    }
    for hash in &suffix {
        if let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&artifact.sources[hash].entry)? {
            if cert.body.issuer_id == creator {
                eligible_certificates.insert(*hash);
            }
        }
    }
    for author in artifact.keys.keys().copied().collect::<Vec<_>>() {
        if let Some(Value::Issuer {
            certificate,
            cutoffs,
            presence,
            ..
        }) = claim(artifact, root, FactKind::Issuer, author)?
        {
            if let Some(source) = certificate {
                eligible_certificates.insert(source.hash);
            }
            if let Some(source) = presence {
                old.insert(source.hash);
            }
            for (_, value) in nested(artifact, cutoffs)? {
                if let Value::Cutoff {
                    removal: false,
                    source,
                    restoration: None,
                    ..
                } = value
                {
                    settled_revocations.insert(source.hash);
                    old.insert(source.hash);
                }
            }
        }
        if let Some(Value::Membership {
            removed: true,
            removals: set,
            ..
        }) = claim(artifact, root, FactKind::Membership, author)?
        {
            for (_, value) in nested(artifact, set)? {
                if let Value::Removal { source, .. } = value {
                    removals.insert(source.hash, author);
                    old.insert(source.hash);
                }
            }
        }
    }
    // A supplied but unreferenced source cannot become an administrative input merely
    // because an unsigned carrier placed it in the container.
    let dependencies: Vec<_> = suffix
        .iter()
        .filter_map(
            |hash| match GovEntry::body_bound_to(&artifact.sources[hash].entry).ok()? {
                GovBody::AdminRevocation(body) => Some(body.body.revoked_delegation_hash),
                _ => None,
            },
        )
        .collect();
    needed.extend(dependencies);
    let source_entries: Vec<_> = needed
        .iter()
        .filter_map(|hash| artifact.sources.get(hash))
        .filter_map(|source| {
            GovEntry::body_bound_to(&source.entry)
                .ok()
                .map(|body| (source.entry.clone(), body))
        })
        .collect();
    let mut entries = Vec::new();
    for (entry, body) in &source_entries {
        let pre = entry
            .skeleton
            .v2
            .as_ref()
            .ok_or(invalid("source lacks signed preceding context"))?
            .pre_context;
        let context = artifact
            .contexts
            .get(&pre)
            .ok_or(pending("Pending: source original context missing"))?;
        let predecessors = source_entries
            .iter()
            .filter(|(candidate, _)| {
                candidate.skeleton.author_id == entry.skeleton.author_id
                    && candidate.skeleton.seq < entry.skeleton.seq
                    || context.coordinates.iter().any(|coordinate| {
                        coordinate.author == candidate.skeleton.author_id
                            && coordinate.seq >= candidate.skeleton.seq
                    })
            })
            .map(|(candidate, _)| candidate.entry_hash())
            .collect();
        entries.push(GovEntry {
            body: body.clone(),
            entry_hash: entry.entry_hash(),
            author_id: entry.skeleton.author_id,
            seq: entry.skeleton.seq,
            claimed_ms: entry.skeleton.claimed_ms,
            causal_predecessors: predecessors,
        });
        if !suffix.contains(&entry.entry_hash()) {
            old.insert(entry.entry_hash());
        }
    }
    let by_hash = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.entry_hash, index))
        .collect();
    let mut state = Sources {
        artifact,
        entries,
        by_hash,
        old,
        settled_revocations,
        eligible_certificates,
        removals,
        readmissions: BTreeMap::new(),
        root: creator,
        now,
    };
    state.fold_membership()?;
    let signer = assembly.statement.signer;
    if !state
        .capabilities(signer, None)?
        .grants(&Capability::Policy)
        || !state.member(signer, None)?
        || !state.present(signer, None)?
    {
        return Err(invalid(
            "assembly signer lacks independently derived current standing",
        ));
    }
    for proof in &artifact.forks {
        if proof.author_id == signer {
            return Err(invalid(
                "assembly signer lost standing to original fork proof",
            ));
        }
    }
    Ok(())
}
