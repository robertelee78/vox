//! Standalone read-only authority candidate artifacts. This container is not an
//! authenticated transport, a producer, an adopted witness or a second sync engine.

use super::authority_cut::{
    Boundary, BoundaryEvidence, Conflicts, PortableBase, Purpose, SignedStatement,
    VerifiedAuthority,
};
use super::authority_tree::{FactKind, Lookup, Subject, MAX_LOOKUP_BYTES};
use super::authority_value::Value;
use super::entry::{GovBody, GovEntry};
use super::genesis::Genesis;
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32, COMPOSITE_PUB_LEN};
use crate::identity::composite::CompositePublicKey;
use crate::log::entry::Entry;
use crate::log::history::{
    ConsistencyProof, ConsistencyVerifier, ConsistentPrefix, ContextSource, ControlContext,
    ControlRangeProof, ControlRangeVerifier, HistoryStep, IncludedHeader, InclusionProof,
    InclusionVerifier, SignedHead, VerifiedControlRange, VerifiedHeader, WorkBudget,
    MAX_CONTEXT_BYTES, MAX_FRAME_BYTES, MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES,
};
use std::collections::{BTreeMap, BTreeSet};

/// Checked total file cap, independent from FP-4's per-frame/answer credit.
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
/// Each object list is finite before allocating; larger support stays explicitly Pending.
pub const MAX_ARTIFACT_OBJECTS: usize = 8192;
fn invalid(why: &'static str) -> Error {
    if why.starts_with("Pending:") {
        Error::Profile(why)
    } else {
        Error::MalformedGovernance(why)
    }
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("authority artifact digest"))
}
fn count(d: &mut Decoder<'_>) -> Result<usize> {
    let n = d.array()?;
    if n > MAX_ARTIFACT_OBJECTS {
        Err(Error::SizeLimitExceeded("authority artifact objects"))
    } else {
        Ok(n)
    }
}
fn bounded<'a>(d: &mut Decoder<'a>, max: usize) -> Result<&'a [u8]> {
    let b = d.bytes()?;
    if b.len() > max {
        Err(Error::SizeLimitExceeded("authority artifact object"))
    } else {
        Ok(b)
    }
}

/// Original signed source under its author's own selected signed head.
#[derive(Clone)]
pub struct SourceEvidence {
    /// Exact original entry, with signed body when needed for the fact.
    pub entry: Entry,
    /// Exact own-signed head identity, not a donor's arrival coordinate.
    pub head: Digest32,
    /// Existing canonical proof format and verification rules.
    pub inclusion: InclusionProof,
}

/// Bounded candidate file carrying original evidence and keyed current lookups.
#[derive(Default)]
pub struct Artifact {
    /// Original pinned-room self-signature, not a replacement trust anchor.
    pub genesis: Option<Genesis>,
    /// Creator base first, followed by eligible own-issuer statements and optional assembly.
    pub statements: Vec<SignedStatement>,
    /// Original author keys; their identity hashes are independently checked.
    pub keys: BTreeMap<Digest32, CompositePublicKey>,
    /// Original own-signed heads, keyed by stable signed-head body identity.
    pub heads: BTreeMap<Digest32, SignedHead>,
    /// Original source/terminal entries with their own inclusion proof.
    pub sources: BTreeMap<Digest32, SourceEvidence>,
    /// Immutable original content-addressed context objects.
    pub contexts: BTreeMap<Digest32, ControlContext>,
    /// Current lookup answers keyed by their owner's exact commitment and subject.
    pub lookups: Vec<(Digest32, Lookup)>,
    /// Original signed proof pairs, never signer's uncheckable fork allegations.
    pub forks: Vec<crate::log::dag::ForkProof>,
    /// Exact old-to-current branch proofs, keyed by the current own-signed head.
    pub consistency: Vec<(Digest32, Digest32, ConsistencyProof)>,
    /// Complete ordinary post-base control intervals. Coverage never grants authority.
    pub controls: Vec<ControlRangeProof>,
    /// Ordinary suffix targets, including an issuer that lost standing after the base.
    /// Their own SignedHeads/inclusions prove branches, not current eligibility.
    pub endpoints: Vec<Boundary>,
}
impl ContextSource for Artifact {
    fn context(&self, hash: &Digest32) -> Result<Option<ControlContext>> {
        Ok(self.contexts.get(hash).cloned())
    }
}

impl Artifact {
    /// Deterministic container encoding; all authority remains in original signed objects.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(12).uint(1);
        e.bytes(
            &self
                .genesis
                .as_ref()
                .ok_or(invalid("authority artifact genesis missing"))?
                .to_wire(),
        );
        e.array(self.statements.len());
        for s in &self.statements {
            e.bytes(&s.to_wire()?);
        }
        e.array(self.keys.len());
        for (id, key) in &self.keys {
            e.array(2).bytes(id).bytes(&key.to_bytes());
        }
        e.array(self.heads.len());
        for head in self.heads.values() {
            e.bytes(&head.to_wire());
        }
        e.array(self.sources.len());
        for source in self.sources.values() {
            let mut proof = Encoder::new();
            source.inclusion.encode(&mut proof);
            e.array(3)
                .bytes(&source.entry.to_wire())
                .bytes(&source.head)
                .bytes(&proof.finish());
        }
        e.array(self.contexts.len());
        for context in self.contexts.values() {
            e.bytes(&context.to_wire()?);
        }
        e.array(self.lookups.len());
        for (root, lookup) in &self.lookups {
            e.array(2).bytes(root).bytes(&lookup.to_wire());
        }
        e.array(self.forks.len());
        for proof in &self.forks {
            e.array(2)
                .bytes(&proof.existing.header_wire())
                .bytes(&proof.conflicting.header_wire());
        }
        e.array(self.consistency.len());
        for (old, head, proof) in &self.consistency {
            e.array(3).bytes(old).bytes(head).bytes(&proof.to_bytes()?);
        }
        e.array(self.controls.len());
        for proof in &self.controls {
            e.bytes(&proof.to_bytes()?);
        }
        e.array(self.endpoints.len());
        for endpoint in &self.endpoints {
            endpoint.encode(&mut e);
        }
        let bytes = e.finish();
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(Error::SizeLimitExceeded("authority artifact bytes"));
        }
        Ok(bytes)
    }
    /// Decode checked finite containers, with original object-specific bounds before copies.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return Err(Error::SizeLimitExceeded("authority artifact bytes"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 12 || d.uint()? != 1 {
            return Err(invalid("authority artifact format"));
        }
        let genesis = Some(Genesis::from_wire(bounded(&mut d, MAX_HEADER_BYTES)?)?);
        let mut statements = Vec::new();
        for _ in 0..count(&mut d)? {
            statements.push(SignedStatement::from_wire(bounded(
                &mut d,
                super::authority_cut::MAX_STATEMENT_BYTES,
            )?)?);
        }
        let mut keys = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            if d.array()? != 2 {
                return Err(invalid("authority key arity"));
            }
            let id = digest(&mut d)?;
            let bytes: &[u8; COMPOSITE_PUB_LEN] = d
                .bytes()?
                .try_into()
                .map_err(|_| invalid("authority key length"))?;
            let key = CompositePublicKey::from_bytes(bytes)?;
            if id != key.fingerprint() || keys.insert(id, key).is_some() {
                return Err(invalid("authority key identity/duplicate"));
            }
        }
        let mut heads = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            let head = SignedHead::from_wire(bounded(&mut d, MAX_HEADER_BYTES)?)?;
            if heads.insert(head.id(), head).is_some() {
                return Err(invalid("authority duplicate head"));
            }
        }
        let mut sources = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            if d.array()? != 3 {
                return Err(invalid("authority source arity"));
            }
            let entry = Entry::from_wire(bounded(&mut d, MAX_PAYLOAD_BYTES + MAX_HEADER_BYTES)?)?;
            let head = digest(&mut d)?;
            let mut proof = Decoder::new(bounded(&mut d, MAX_HEADER_BYTES)?);
            let inclusion = InclusionProof::decode(&mut proof)?;
            proof.finish()?;
            let hash = entry.entry_hash();
            if sources
                .insert(
                    hash,
                    SourceEvidence {
                        entry,
                        head,
                        inclusion,
                    },
                )
                .is_some()
            {
                return Err(invalid("authority duplicate original source"));
            }
        }
        let mut contexts = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            let context = ControlContext::from_wire(bounded(&mut d, MAX_CONTEXT_BYTES)?)?;
            if contexts.insert(context.hash(), context).is_some() {
                return Err(invalid("authority duplicate context"));
            }
        }
        let mut lookups = Vec::new();
        for _ in 0..count(&mut d)? {
            if d.array()? != 2 {
                return Err(invalid("authority lookup arity"));
            }
            let root = digest(&mut d)?;
            let proof = Lookup::from_wire(bounded(&mut d, MAX_LOOKUP_BYTES)?)?;
            if lookups
                .iter()
                .any(|(r, p): &(Digest32, Lookup)| *r == root && p.subject() == proof.subject())
            {
                return Err(invalid("authority duplicate lookup"));
            }
            lookups.push((root, proof));
        }
        let mut forks = Vec::new();
        for _ in 0..count(&mut d)? {
            if d.array()? != 2 {
                return Err(invalid("authority fork arity"));
            }
            let existing = Entry::from_wire(bounded(&mut d, MAX_HEADER_BYTES)?)?;
            let conflicting = Entry::from_wire(bounded(&mut d, MAX_HEADER_BYTES)?)?;
            if existing.skeleton.author_id != conflicting.skeleton.author_id
                || existing.skeleton.seq != conflicting.skeleton.seq
                || existing.entry_hash() == conflicting.entry_hash()
            {
                return Err(invalid("authority original fork pair"));
            }
            forks.push(crate::log::dag::ForkProof {
                author_id: existing.skeleton.author_id,
                seq: existing.skeleton.seq,
                existing,
                conflicting,
            });
        }
        let mut consistency = Vec::new();
        for _ in 0..count(&mut d)? {
            if d.array()? != 3 {
                return Err(invalid("authority consistency arity"));
            }
            consistency.push((
                digest(&mut d)?,
                digest(&mut d)?,
                ConsistencyProof::from_bytes(bounded(&mut d, MAX_FRAME_BYTES)?)?,
            ));
        }
        let mut controls = Vec::new();
        for _ in 0..count(&mut d)? {
            controls.push(ControlRangeProof::from_bytes(bounded(
                &mut d,
                MAX_FRAME_BYTES,
            )?)?);
        }
        let n = count(&mut d)?;
        if n > crate::log::history::MAX_CONTEXT_AUTHORS {
            return Err(Error::SizeLimitExceeded("authority interval endpoints"));
        }
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            endpoints.push(Boundary::decode(&mut d)?);
        }
        if endpoints
            .windows(2)
            .any(|pair| pair[0].head.binding.author >= pair[1].head.binding.author)
        {
            return Err(invalid("authority interval endpoint order"));
        }
        d.finish()?;
        Ok(Self {
            genesis,
            statements,
            keys,
            heads,
            sources,
            contexts,
            lookups,
            forks,
            consistency,
            controls,
            endpoints,
        })
    }
    /// Exact keyed proof lookup; missing support is Pending at the caller, not absence.
    pub fn lookup(&self, root: Digest32, subject: Subject) -> Option<&Lookup> {
        self.lookups
            .iter()
            .find(|(r, p)| *r == root && p.subject() == subject)
            .map(|(_, p)| p)
    }
    /// Reconstruct a lookup only when the supplied current leaves reproduce the
    /// exact signed root. A partial set cannot manufacture an absence proof.
    pub fn ensure_lookup(&mut self, root: Digest32, subject: Subject) -> Result<()> {
        if self.lookup(root, subject).is_some() {
            return Ok(());
        }
        let mut tree = super::authority_tree::FactTree::new();
        for (commitment, proof) in &self.lookups {
            if *commitment == root {
                if let Some(value) = proof.verify(proof.subject(), root)? {
                    tree.insert(proof.subject(), value.to_vec())?;
                }
            }
        }
        if tree.root() != root {
            return Err(invalid(
                "Pending: requested keyed proof unavailable in partial current tree",
            ));
        }
        self.lookups.push((root, tree.lookup(subject)));
        Ok(())
    }

    fn verified_head(&self, id: &Digest32) -> Result<crate::log::history::VerifiedHead> {
        let head = self
            .heads
            .get(id)
            .ok_or(invalid("Pending: own signed interval head missing"))?;
        let key = self
            .keys
            .get(&head.binding.author)
            .ok_or(invalid("Pending: interval identity missing"))?;
        match head.verify(key, &mut WorkBudget::default())? {
            HistoryStep::Complete(head) => Ok(head),
            _ => Err(invalid("Pending: interval signature credit unavailable")),
        }
    }

    fn consistency_receipt(
        &mut self,
        old_id: Digest32,
        head_id: Digest32,
        proof: ConsistencyProof,
    ) -> Result<ConsistentPrefix> {
        let head = self.verified_head(&head_id)?;
        let old = self.verified_head(&old_id)?;
        if old.head().binding != head.head().binding {
            return Err(invalid("unrelated authority branch proof"));
        }
        let mut verifier = ConsistencyVerifier::new(head, old.head().root, proof)?;
        for _ in 0..256 {
            match verifier.advance(self, &mut WorkBudget::default())? {
                HistoryStep::Complete(receipt) => return Ok(receipt),
                HistoryStep::Progress(context) => {
                    self.contexts.insert(context.hash(), context);
                }
                HistoryStep::MissingContext(_) => {
                    return Err(invalid("Pending: interval branch context missing"))
                }
                HistoryStep::Yielded => {}
            }
        }
        Err(invalid("Pending: branch verification work incomplete"))
    }

    fn same_branch_through(
        &mut self,
        source: &IncludedHeader,
        boundary: &crate::log::history::HeadTarget,
    ) -> Result<()> {
        if source.binding() != boundary.binding
            || source.header().entry().skeleton.seq > boundary.root.leaves
        {
            return Err(invalid(
                "original administrative source is beyond its exact cut",
            ));
        }
        if source.head_id() == boundary.id() {
            return Ok(());
        }
        let (old, new) = if source.root().leaves < boundary.root.leaves {
            (source.head_id(), boundary.id())
        } else {
            (boundary.id(), source.head_id())
        };
        let proof = self
            .consistency
            .iter()
            .find(|(a, b, _)| *a == old && *b == new)
            .map(|(_, _, proof)| proof.clone())
            .ok_or(invalid(
                "Pending: original administrative source branch proof missing",
            ))?;
        let receipt = self.consistency_receipt(old, new, proof)?;
        let expected_prefix = if old == source.head_id() {
            source.root()
        } else {
            boundary.root
        };
        if receipt.prefix() != expected_prefix {
            return Err(invalid(
                "original administrative source branch differs from cut",
            ));
        }
        Ok(())
    }

    fn source_at_cut(
        &mut self,
        statement: &super::authority_cut::Statement,
        coordinate: &crate::log::history::EntryReference,
    ) -> Result<()> {
        let included = self.source(&coordinate.hash)?;
        if included.header().entry().skeleton.author_id != coordinate.author
            || included.header().entry().skeleton.seq != coordinate.seq
        {
            return Err(invalid(
                "original fact coordinate differs from included header",
            ));
        }
        if let Some(boundary) = statement
            .boundaries
            .iter()
            .find(|b| b.head.binding.author == coordinate.author)
        {
            return self.same_branch_through(&included, &boundary.head);
        }
        // A revoked-at-base issuer has no live boundary. Its original creator
        // cutoff, not issuer silence, must witness the exact accepted branch.
        let subject = Subject {
            kind: FactKind::Issuer,
            identity: coordinate.author,
        };
        let Some(Value::Issuer { cutoffs, .. }) = self.value(statement.commitment, subject)? else {
            return Err(invalid(
                "Pending: original fact issuer has no creator-owned cutoff",
            ));
        };
        let candidates: Vec<_> = self
            .lookups
            .iter()
            .filter(|(root, _)| *root == cutoffs)
            .map(|(_, proof)| proof.clone())
            .collect();
        for proof in candidates {
            let Some(bytes) = proof.verify(proof.subject(), cutoffs)? else {
                continue;
            };
            let Value::Cutoff {
                removal: false,
                source,
                restoration: None,
                ..
            } = Value::from_wire(FactKind::Cutoff, bytes)?
            else {
                continue;
            };
            if source.author != statement.signer {
                continue;
            }
            let cutoff = self
                .sources
                .get(&source.hash)
                .ok_or(invalid("Pending: original creator cutoff missing"))?
                .entry
                .clone();
            let pre = cutoff
                .skeleton
                .v2
                .as_ref()
                .ok_or(invalid("creator cutoff has no signed context"))?
                .pre_context;
            let context = self
                .contexts
                .get(&pre)
                .ok_or(invalid("Pending: creator cutoff original context missing"))?;
            let Some(witness) = context
                .coordinates
                .iter()
                .find(|r| r.author == coordinate.author)
                .cloned()
            else {
                continue;
            };
            if witness.seq < coordinate.seq {
                continue;
            }
            let witnessed = self.source(&witness.hash)?;
            if witnessed.binding() == included.binding()
                && witnessed.header().entry().skeleton.seq == witness.seq
            {
                let head = self
                    .heads
                    .get(&witnessed.head_id())
                    .ok_or(invalid("Pending: creator cutoff branch SignedHead missing"))?
                    .target();
                self.same_branch_through(&included, &head)?;
                return Ok(());
            }
        }
        Err(invalid("Pending: original source does not terminate at an independently witnessed creator cutoff"))
    }

    /// Reconstruct original branch receipts; a selector or serialized local receipt cannot
    /// enter this result. Every proof is checked by the existing ordinary history verifier.
    pub fn verified_consistency(
        &mut self,
        base: &VerifiedAuthority,
    ) -> Result<Vec<ConsistentPrefix>> {
        let proofs = self.consistency.clone();
        let mut verified = Vec::new();
        for (old_id, head_id, proof) in proofs {
            let head = self.verified_head(&head_id)?;
            let old = self.verified_head(&old_id)?;
            if old.head().binding != head.head().binding
                || old.head().binding.room != base.statement().room
            {
                return Err(invalid("unrelated authority branch proof"));
            }
            let mut verifier = ConsistencyVerifier::new(head, old.head().root, proof)?;
            let mut complete = None;
            for _ in 0..256 {
                match verifier.advance(self, &mut WorkBudget::default())? {
                    HistoryStep::Complete(receipt) => {
                        complete = Some(receipt);
                        break;
                    }
                    HistoryStep::Progress(context) => {
                        self.contexts.insert(context.hash(), context);
                    }
                    HistoryStep::MissingContext(_) => {
                        return Err(invalid("Pending: interval branch context missing"))
                    }
                    HistoryStep::Yielded => {}
                }
            }
            verified.push(complete.ok_or(invalid("Pending: branch verification work incomplete"))?);
        }
        Ok(verified)
    }

    /// Verify complete ordinary counted control intervals. Original bodies and causal
    /// governance evaluation remain mandatory after this coverage result.
    pub fn verified_controls(&mut self) -> Result<Vec<VerifiedControlRange>> {
        let proofs = self.controls.clone();
        let mut verified = Vec::new();
        for proof in proofs {
            let head = self.verified_head(&proof.head_id)?;
            let key = self
                .keys
                .get(&head.head().binding.author)
                .ok_or(invalid("Pending: interval control identity missing"))?
                .clone();
            let mut verifier = ControlRangeVerifier::new(head, proof)?;
            let mut complete = None;
            for _ in 0..256 {
                match verifier.advance(&key, self, &mut WorkBudget::default())? {
                    HistoryStep::Complete(receipt) => {
                        complete = Some(receipt);
                        break;
                    }
                    HistoryStep::Progress(context) => {
                        self.contexts.insert(context.hash(), context);
                    }
                    HistoryStep::MissingContext(_) => {
                        return Err(invalid("Pending: interval control context missing"))
                    }
                    HistoryStep::Yielded => {}
                }
            }
            verified
                .push(complete.ok_or(invalid("Pending: control verification work incomplete"))?);
        }
        Ok(verified)
    }

    /// Existing signature/inclusion verifier, with finite slices and no remote fetch.
    pub fn source(&mut self, hash: &Digest32) -> Result<IncludedHeader> {
        let source = self
            .sources
            .get(hash)
            .ok_or(invalid("Pending: original source missing"))?
            .clone();
        let head = self
            .heads
            .get(&source.head)
            .ok_or(invalid("Pending: own signed head missing"))?
            .clone();
        let key = self
            .keys
            .get(&source.entry.skeleton.author_id)
            .ok_or(invalid("Pending: source identity missing"))?;
        if source.entry.skeleton.channel_id != head.binding.room
            || source.entry.skeleton.epoch != head.tail_epoch
        {
            return Err(invalid("authority original source room/epoch"));
        }
        source.entry.verify(key)?;
        if source.entry.payload.is_some() {
            source.entry.verify_payload_binding()?;
            if let Ok(body) = GovEntry::body_bound_to(&source.entry) {
                body.verify(key)?;
            }
        }
        let header = Entry::header_from_wire(&source.entry.header_wire())?.0;
        let mut budget = WorkBudget::default();
        let verified_head = match head.verify(key, &mut budget)? {
            HistoryStep::Complete(v) => v,
            _ => return Err(invalid("authority signature work")),
        };
        let verified_header = match VerifiedHeader::verify(&header, head.binding, key, &mut budget)?
        {
            HistoryStep::Complete(v) => v,
            _ => return Err(invalid("authority header work")),
        };
        let mut verifier =
            InclusionVerifier::new(verified_head, verified_header, source.inclusion)?;
        for _ in 0..256 {
            let mut budget = WorkBudget::default();
            match verifier.advance(self, &mut budget)? {
                HistoryStep::Complete(included) => return Ok(included),
                HistoryStep::Progress(context) => {
                    self.contexts.insert(context.hash(), context);
                }
                HistoryStep::MissingContext(_) => {
                    return Err(invalid("Pending: original context missing"))
                }
                HistoryStep::Yielded => {}
            }
        }
        Err(Error::SizeLimitExceeded("authority inclusion work"))
    }
    fn value(&self, root: Digest32, subject: Subject) -> Result<Option<Value>> {
        let proof = self
            .lookup(root, subject)
            .ok_or(invalid("Pending: keyed fact evidence missing"))?;
        proof
            .verify(subject, root)?
            .map(|bytes| Value::from_wire(subject.kind, bytes))
            .transpose()
    }
    fn original(
        &self,
        coordinate: &crate::log::history::EntryReference,
    ) -> Result<crate::governance::entry::GovBody> {
        let evidence = self
            .sources
            .get(&coordinate.hash)
            .ok_or(invalid("Pending: original effective act missing"))?;
        if evidence.entry.skeleton.author_id != coordinate.author
            || evidence.entry.skeleton.seq != coordinate.seq
        {
            return Err(invalid("authority original effective coordinate"));
        }
        GovEntry::body_bound_to(&evidence.entry)
    }

    fn value_sources(
        &self,
        root: Digest32,
        subject: Subject,
        value: &Value,
        creator: Digest32,
    ) -> Result<()> {
        match value {
            Value::Issuer {
                certificate,
                capabilities,
                expiry,
                presence,
                ..
            } => {
                if subject.identity == creator {
                    if certificate.is_some()
                        || *expiry != 0
                        || *capabilities != super::capability::CapabilitySet::admin()
                    {
                        return Err(invalid("authority genesis issuer source mismatch"));
                    }
                } else {
                    let certificate = certificate.as_ref().ok_or(invalid(
                        "Pending: issuer original creator certificate missing",
                    ))?;
                    match self.original(certificate)? {
                        GovBody::AdminCert(cert)
                            if cert.body.issuer_id == creator
                                && cert.body.delegate_id() == subject.identity
                                && cert.body.capability_set == *capabilities
                                && cert.body.expiry_ms == *expiry => {}
                        _ => {
                            return Err(invalid(
                                "authority issuer differs from original creator certificate",
                            ))
                        }
                    }
                }
                if let Some(source) = presence {
                    if !matches!(self.original(source)?, GovBody::Presence(p) if p.body.author_id == subject.identity)
                    {
                        return Err(invalid("authority issuer Presence original binding"));
                    }
                }
            }
            Value::Membership {
                removed,
                removals,
                readmissions,
                body_cut,
            } => {
                if *removed {
                    let proof = self
                        .lookups
                        .iter()
                        .find(|(r, p)| *r == *removals && p.subject().kind == FactKind::Removal)
                        .ok_or(invalid(
                            "Pending: effective original removal support missing",
                        ))?;
                    let Some(bytes) = proof.1.verify(proof.1.subject(), *removals)? else {
                        return Err(invalid("authority removed state without removal"));
                    };
                    let Value::Removal { source, .. } = Value::from_wire(FactKind::Removal, bytes)?
                    else {
                        return Err(invalid("authority removal schema"));
                    };
                    if !matches!(self.original(&source)?, GovBody::MemberRemoval(r) if r.target_id == subject.identity)
                    {
                        return Err(invalid(
                            "authority membership differs from original removal",
                        ));
                    }
                } else {
                    let source = body_cut
                        .as_ref()
                        .ok_or(invalid("authority readmission lacks body cut"))?;
                    let GovBody::MemberReadmission(body) = self.original(source)? else {
                        return Err(invalid("authority body cut original kind"));
                    };
                    if body.issuer_id != creator || body.target_id != subject.identity {
                        return Err(invalid("authority creator-only readmission"));
                    }
                    let value = self
                        .value(
                            *readmissions,
                            Subject {
                                kind: FactKind::Readmission,
                                identity: source.hash,
                            },
                        )?
                        .ok_or(invalid(
                            "Pending: original covering readmission proof missing",
                        ))?;
                    if !matches!(value, Value::Readmission { source: ref s, .. } if s == source) {
                        return Err(invalid("authority body cut/readmission mismatch"));
                    }
                }
            }
            Value::Policy { kind, source } => {
                let body = self.original(source)?;
                let valid = match (kind, body) {
                    (FactKind::Name, GovBody::RoomName(_))
                    | (FactKind::Retention, GovBody::PolicyUpdate(_))
                    | (FactKind::Anchors, GovBody::RoomAnchors(_)) => true,
                    (FactKind::End, GovBody::Lifecycle(lifecycle)) => {
                        matches!(lifecycle.body.kind, super::lifecycle::LifecycleKind::End)
                    }
                    (FactKind::Idle, GovBody::Lifecycle(lifecycle)) => matches!(
                        lifecycle.body.kind,
                        super::lifecycle::LifecycleKind::IdleEnd(_)
                    ),
                    _ => false,
                };
                if !valid {
                    return Err(invalid(
                        "authority policy differs from original signed kind",
                    ));
                }
            }
            Value::Cutoff {
                removal,
                source,
                certificate,
                restoration,
            } => {
                if subject.identity != source.hash {
                    return Err(invalid("authority cutoff source key"));
                }
                if *removal {
                    let GovBody::MemberRemoval(body) = self.original(source)? else {
                        return Err(invalid("authority removal cutoff original kind"));
                    };
                    let Some(Value::Membership {
                        removed: true,
                        removals,
                        ..
                    }) = self.value(
                        root,
                        Subject {
                            kind: FactKind::Membership,
                            identity: body.target_id,
                        },
                    )?
                    else {
                        return Err(invalid("authority cutoff contradicts Membership"));
                    };
                    let Some(Value::Removal {
                        source: member_source,
                        ..
                    }) = self.value(
                        removals,
                        Subject {
                            kind: FactKind::Removal,
                            identity: source.hash,
                        },
                    )?
                    else {
                        return Err(invalid("Pending: Membership original removal missing"));
                    };
                    if member_source != *source || restoration.is_some() {
                        return Err(invalid("authority cutoff/Membership source mismatch"));
                    }
                } else {
                    let GovBody::AdminRevocation(body) = self.original(source)? else {
                        return Err(invalid("authority revocation original kind"));
                    };
                    if certificate.as_ref().map(|r| r.hash)
                        != Some(body.body.revoked_delegation_hash)
                    {
                        return Err(invalid("authority revocation named certificate mismatch"));
                    }
                    if let Some(restoration) = restoration {
                        if restoration.author != creator {
                            return Err(invalid("authority delegation restoration not creator"));
                        }
                    }
                }
            }
            Value::Removal { source, witnessed } => {
                if subject.identity != source.hash {
                    return Err(invalid("authority removal source key"));
                }
                let GovBody::MemberRemoval(body) = self.original(source)? else {
                    return Err(invalid("authority removal original kind"));
                };
                let entry = &self.sources[&source.hash].entry;
                let original = entry
                    .skeleton
                    .v2
                    .as_ref()
                    .and_then(|v2| v2.seen.iter().find(|r| r.author == body.target_id));
                if original != witnessed.as_ref() {
                    return Err(invalid("authority witnessed target tip mismatch"));
                }
            }
            Value::Readmission { source, covered } => {
                if subject.identity != source.hash {
                    return Err(invalid("authority readmission source key"));
                }
                let GovBody::MemberReadmission(body) = self.original(source)? else {
                    return Err(invalid("authority readmission original kind"));
                };
                if body.issuer_id != creator {
                    return Err(invalid("authority readmission not creator"));
                }
                let mut original = super::authority_tree::FactTree::new();
                for hash in body.removal_entry_hashes {
                    original.insert(
                        Subject {
                            kind: FactKind::Covered,
                            identity: hash,
                        },
                        Value::Covered(hash).to_wire()?,
                    )?;
                }
                if original.root() != *covered {
                    return Err(invalid("authority covered removals differ from original"));
                }
            }
            Value::Covered(hash) => {
                if subject.identity != *hash {
                    return Err(invalid("authority covered source key"));
                }
            }
            Value::Presence(source) => {
                if !matches!(self.original(source)?, GovBody::Presence(p) if p.body.author_id == subject.identity)
                {
                    return Err(invalid("authority issuer own Presence binding"));
                }
            }
        }
        Ok(())
    }

    /// Standalone portable verdict: authenticates the creator independently, all own heads,
    /// exact boundaries, required closure, original fact sources and requested key/absence.
    /// It explicitly does NOT claim equality with unseen ordinary history.
    pub fn verified_base(
        &mut self,
        pinned_room: Digest32,
        conflicts: &mut Conflicts,
    ) -> Result<VerifiedAuthority> {
        let candidate = self
            .statements
            .first()
            .ok_or(invalid("Pending: creator statement missing"))?
            .clone();
        let genesis = self
            .genesis
            .as_ref()
            .ok_or(invalid("Pending: genesis missing"))?;
        let base = PortableBase::authenticate(genesis, pinned_room, &candidate, conflicts)?;
        let root = candidate.statement.commitment;
        let boundaries = candidate.statement.boundaries.clone();
        for boundary in &boundaries {
            let included = self.source(&boundary.terminal)?;
            let head = self
                .heads
                .get(&boundary.head.id())
                .ok_or(invalid("Pending: own boundary head missing"))?;
            let key = self
                .keys
                .get(&boundary.head.binding.author)
                .ok_or(invalid("Pending: boundary key missing"))?;
            let preceding = self
                .contexts
                .get(&boundary.acknowledged)
                .ok_or(invalid("Pending: preceding context missing"))?;
            let joined = self
                .contexts
                .get(&boundary.head.root.frontier)
                .ok_or(invalid("Pending: joined context missing"))?;
            base.boundary(
                boundary,
                &BoundaryEvidence {
                    head,
                    terminal: &included,
                    preceding,
                    joined,
                    key,
                },
            )?;
            for coordinate in joined
                .coordinates
                .iter()
                .chain(preceding.coordinates.iter())
            {
                // Only administrative issuers require administrative boundary closure. An
                // ordinary sender coordinate continues to FP-3 and grants no authority here.
                let issuer_subject = Subject {
                    kind: FactKind::Issuer,
                    identity: coordinate.author,
                };
                let issuer = self.value(root, issuer_subject)?;
                let Some(Value::Issuer { cutoffs, .. }) = issuer else {
                    continue;
                };
                if let Some(cover) = boundaries
                    .iter()
                    .find(|b| b.head.binding.author == coordinate.author)
                {
                    if coordinate.seq > cover.head.root.leaves {
                        return Err(invalid("Pending: issuer closure above boundary"));
                    }
                    let original = self
                        .sources
                        .get(&coordinate.hash)
                        .ok_or(invalid("Pending: branch coordinate proof missing"))?;
                    if original.entry.skeleton.author_id != coordinate.author
                        || original.entry.skeleton.seq != coordinate.seq
                        || original.head != cover.head.id()
                    {
                        return Err(invalid("authority closure coordinate binding"));
                    }
                } else {
                    let unrestored = self.lookups.iter().filter(|(r, _)| *r == cutoffs).any(|(_, proof)| {
                        proof.verify(proof.subject(), cutoffs).ok().flatten().and_then(|bytes| Value::from_wire(FactKind::Cutoff, bytes).ok()).is_some_and(|value| matches!(value, Value::Cutoff { removal: false, restoration: None, source, .. } if source.author == candidate.statement.signer))
                    });
                    if !unrestored {
                        return Err(invalid(
                            "Pending: missing issuer boundary or unrestored creator cutoff",
                        ));
                    }
                }
            }
        }
        let mut visited = BTreeSet::new();
        let mut roots = vec![root];
        while let Some(commitment) = roots.pop() {
            if !visited.insert(commitment) {
                continue;
            }
            let claims: Vec<_> = self
                .lookups
                .iter()
                .filter(|(r, _)| *r == commitment)
                .map(|(_, proof)| proof.clone())
                .collect();
            for proof in claims {
                if let Some(bytes) = proof.verify(proof.subject(), commitment)? {
                    let value = Value::from_wire(proof.subject().kind, bytes)?;
                    self.value_sources(root, proof.subject(), &value, candidate.statement.signer)?;
                    roots.extend(value.nested_roots().into_iter().flatten());
                    for source in value.sources() {
                        self.source_at_cut(&candidate.statement, &source)?;
                        let original = self
                            .sources
                            .get(&source.hash)
                            .ok_or(invalid("Pending: effective original source missing"))?;
                        if original.entry.skeleton.author_id != source.author
                            || original.entry.skeleton.seq != source.seq
                        {
                            return Err(invalid("authority original coordinate mismatch"));
                        }
                    }
                }
            }
        }
        let mut witnessed_forks = Vec::new();
        for proof in &self.forks {
            let key = self
                .keys
                .get(&proof.author_id)
                .ok_or(invalid("Pending: fork identity missing"))?;
            proof.existing.verify(key)?;
            proof.conflicting.verify(key)?;
            let a = proof.existing.entry_hash();
            let b = proof.conflicting.entry_hash();
            let id = sha256_concat(&[&a.min(b), &a.max(b)]);
            if candidate.statement.fork_inputs.binary_search(&id).is_err() {
                if !self
                    .statements
                    .iter()
                    .any(|s| s.statement.fork_inputs.binary_search(&id).is_ok())
                {
                    return Err(invalid("authority undeclared fork input"));
                }
                continue;
            }
            if proof.author_id == candidate.statement.signer {
                return Err(invalid(
                    "authority base signer lost authority to original fork proof",
                ));
            }
            witnessed_forks.push(id);
        }
        witnessed_forks.sort_unstable();
        witnessed_forks.dedup();
        if witnessed_forks != candidate.statement.fork_inputs {
            return Err(invalid("Pending: declared original fork proof missing"));
        }
        Ok(base.verified)
    }

    /// Establish a complete portable authority boundary, including independently checked
    /// original ordinary suffixes for an assembly. This is the token future consumers may
    /// use; `PortableBase::authenticate` alone can never produce it.
    pub fn verified_authority(
        &mut self,
        pinned_room: Digest32,
        now: u64,
        conflicts: &mut Conflicts,
    ) -> Result<VerifiedAuthority> {
        let base = self.verified_base(pinned_room, conflicts)?;
        let Some(assembly) = self
            .statements
            .last()
            .filter(|statement| statement.statement.purpose == Purpose::Assembly)
            .cloned()
        else {
            return Ok(base);
        };
        let signer = assembly.statement.signer;
        if assembly.statement.creator_base != Some(base.id())
            || assembly.statement.room != base.statement().room
            || assembly.statement.epoch != base.statement().epoch
        {
            return Err(invalid("authority assembly refers to another base"));
        }
        let key = self
            .keys
            .get(&signer)
            .ok_or(invalid("Pending: assembly signer key missing"))?;
        if conflicts.observe(&assembly, key)? {
            return Err(invalid("authority assembly signer suspended"));
        }
        super::authority_suffix::verify(self, &base, &assembly, now)?;
        let mut ids: Vec<_> = self.statements[..self.statements.len() - 1]
            .iter()
            .map(|statement| statement.statement.id())
            .collect::<Result<_>>()?;
        ids.sort_unstable();
        ids.dedup();
        let mut e = Encoder::new();
        e.array(ids.len());
        for id in ids {
            e.bytes(&id);
        }
        if assembly.statement.commitment
            != sha256_concat(&[b"vox/authority-assembly-inputs/v1", &e.finish()])
        {
            return Err(invalid("authority assembly references mismatch"));
        }
        Ok(VerifiedAuthority {
            id: assembly.statement.id()?,
            basis: base.basis(),
            statement: assembly.statement,
        })
    }

    /// Verify original creator-base evidence independently, then any separately owned
    /// extension. The returned text never equates the creator's completeness assertion
    /// with unseen-history equivalence.
    pub fn portable(
        &mut self,
        pinned_room: Digest32,
        target: Digest32,
        now: u64,
        conflicts: &mut Conflicts,
    ) -> Result<String> {
        self.verified_authority(pinned_room, now, conflicts)?;
        let candidate = self
            .statements
            .first()
            .ok_or(invalid("Pending: creator statement missing"))?
            .clone();
        let genesis = self
            .genesis
            .as_ref()
            .ok_or(invalid("Pending: genesis missing"))?;
        let base = PortableBase::authenticate(genesis, pinned_room, &candidate, conflicts)?;
        let root = base.statement().commitment;
        let subject = Subject {
            kind: FactKind::Membership,
            identity: target,
        };
        self.ensure_lookup(root, subject)?;
        let present = base
            .lookup(
                subject,
                self.lookup(root, subject)
                    .ok_or(invalid("Pending: requested exclusion lookup missing"))?,
            )?
            .is_some();
        Ok(format!("Established: creator-authenticated {} for requested identity; original-head evidence checked, not unseen-history equivalence", if present { "current value" } else { "keyed absence" }))
    }
}
