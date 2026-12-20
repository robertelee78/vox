//! ADR-059 independently rooted administrative statements. Authentication, portable
//! fact verification and equivalence with a settled ordinary fold are separate verdicts.

use super::authority_tree::{FactKind, Lookup, Subject};
use super::authority_value::Value;
use super::genesis::Genesis;
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::log::history::{
    ControlContext, EntryReference, HeadTarget, IncludedHeader, LogScope, SignedHead,
    MAX_CONTEXT_AUTHORS,
};
use crate::wire::{frame, parse_frame, signing_input, StructTag};
use std::collections::{BTreeMap, BTreeSet};

/// Checked before allocating any statement-owned collection. FP-4 frames stay 256 KiB.
pub const MAX_STATEMENT_BYTES: usize = 1024 * 1024;
fn invalid(why: &'static str) -> Error {
    Error::MalformedGovernance(why)
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("authority digest length"))
}
fn option(e: &mut Encoder, value: Option<Digest32>) {
    e.array(usize::from(value.is_some()));
    if let Some(value) = value {
        e.bytes(&value);
    }
}
fn read_option(d: &mut Decoder<'_>) -> Result<Option<Digest32>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(digest(d)?)),
        _ => Err(invalid("authority option")),
    }
}

/// Non-interchangeable administrative completeness owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Purpose {
    /// Genesis creator alone covers past administrative omissions across issuers.
    CreatorBase,
    /// An issuer covers only its own complete administrative interval.
    IssuerChanges,
    /// An independently eligible admin assembles verified statement identities only.
    Assembly,
}
impl Purpose {
    fn tag(self) -> StructTag {
        match self {
            Self::CreatorBase => StructTag::AuthorityBase,
            Self::IssuerChanges => StructTag::AuthorityIssuer,
            Self::Assembly => StructTag::AuthorityAssembly,
        }
    }
    fn from_tag(tag: StructTag) -> Result<Self> {
        match tag {
            StructTag::AuthorityBase => Ok(Self::CreatorBase),
            StructTag::AuthorityIssuer => Ok(Self::IssuerChanges),
            StructTag::AuthorityAssembly => Ok(Self::Assembly),
            _ => Err(invalid("authority statement tag")),
        }
    }
}

/// Exact branch-bound feed coordinate; numeric dominance alone proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    /// Existing room/public-scope/author/epoch selector with complete signed descriptor.
    pub head: HeadTarget,
    /// Exact original signed terminal entry hash at the selected position.
    pub terminal: Digest32,
    /// Terminal entry's signed preceding context, distinct from joined head frontier.
    pub acknowledged: Digest32,
}
impl Boundary {
    pub(crate) fn encode(&self, e: &mut Encoder) {
        e.array(3);
        self.head.encode(e);
        e.bytes(&self.terminal).bytes(&self.acknowledged);
    }
    pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 3 {
            return Err(invalid("authority boundary arity"));
        }
        Ok(Self {
            head: HeadTarget::decode(d)?,
            terminal: digest(d)?,
            acknowledged: digest(d)?,
        })
    }
}

/// Explicit owner completeness assertion. A base commitment is not a membership roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    /// Owner-specific signature domain and allowed conclusions.
    pub purpose: Purpose,
    /// Independently pinned genesis hash, also the room identity.
    pub room: Digest32,
    /// Existing current room epoch, matched by every boundary and source.
    pub epoch: u64,
    /// Statement owner, never the unsigned carrier.
    pub signer: Digest32,
    /// Separate verified creator base, absent only for a creator base itself.
    pub creator_base: Option<Digest32>,
    /// Exact base boundary or original appointment for an issuer interval.
    pub interval_start: Option<EntryReference>,
    /// Strictly author-sorted required issuer boundaries, not an admission roster.
    pub boundaries: Vec<Boundary>,
    /// Base/issuer keyed facts, or an assembly's digest of verified statement identities.
    pub commitment: Digest32,
    /// Signed scheduling/completeness assertion only, never an absence proof or allocation size.
    pub facts_count: u64,
    /// Strictly sorted identities of original fork proofs used by the producer.
    pub fork_inputs: Vec<Digest32>,
}
impl Statement {
    /// Validate closed purpose, shape, order and scope; this establishes no authority.
    pub fn validate(&self) -> Result<()> {
        if self.boundaries.is_empty()
            || self.boundaries.len() > MAX_CONTEXT_AUTHORS
            || self.fork_inputs.len() > MAX_CONTEXT_AUTHORS
            || (self.purpose == Purpose::CreatorBase) != self.creator_base.is_none()
            || (self.purpose == Purpose::IssuerChanges) != self.interval_start.is_some()
            || (self.purpose == Purpose::Assembly && self.facts_count != 0)
        {
            return Err(invalid("authority statement shape"));
        }
        if self.purpose == Purpose::IssuerChanges
            && (self.boundaries.len() != 1 || self.boundaries[0].head.binding.author != self.signer)
        {
            return Err(invalid("issuer covers another author's interval"));
        }
        if let Some(start) = &self.interval_start {
            start.validate()?;
            if start.author != self.signer && self.boundaries[0].head.binding.author != self.signer
            {
                return Err(invalid("authority interval owner"));
            }
        }
        let mut previous = None;
        for boundary in &self.boundaries {
            boundary.head.root.validate()?;
            if boundary.head.binding.room != self.room
                || boundary.head.binding.scope != LogScope::Public
                || boundary.head.tail_epoch != self.epoch
                || boundary.head.root.leaves == 0
                || previous.is_some_and(|author| author >= boundary.head.binding.author)
            {
                return Err(invalid("authority boundary binding/order"));
            }
            previous = Some(boundary.head.binding.author);
        }
        if self.fork_inputs.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(invalid("authority fork-input order"));
        }
        Ok(())
    }
    fn encode_fields(&self, e: &mut Encoder) {
        e.uint(1)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.signer);
        option(e, self.creator_base);
        e.array(usize::from(self.interval_start.is_some()));
        if let Some(start) = &self.interval_start {
            start.encode(e);
        }
        e.array(self.boundaries.len());
        for boundary in &self.boundaries {
            boundary.encode(e);
        }
        e.bytes(&self.commitment)
            .uint(self.facts_count)
            .array(self.fork_inputs.len());
        for proof in &self.fork_inputs {
            e.bytes(proof);
        }
    }
    /// Exact canonical signed body, independent of signature randomness and carrier bytes.
    pub fn canonical_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut e = Encoder::new();
        e.array(10);
        self.encode_fields(&mut e);
        let bytes = e.finish();
        if bytes.len() + COMPOSITE_SIG_LEN + 16 > MAX_STATEMENT_BYTES {
            return Err(Error::SizeLimitExceeded("authority statement bytes"));
        }
        Ok(bytes)
    }
    /// Domain-separated stable statement identity.
    pub fn id(&self) -> Result<Digest32> {
        Ok(sha256_concat(&[&signing_input(
            self.purpose.tag(),
            &self.canonical_body()?,
        )]))
    }
    fn decode_fields(purpose: Purpose, d: &mut Decoder<'_>) -> Result<Self> {
        if d.uint()? != 1 {
            return Err(invalid("authority statement version"));
        }
        let room = digest(d)?;
        let epoch = d.uint()?;
        let signer = digest(d)?;
        let creator_base = read_option(d)?;
        let interval_start = match d.array()? {
            0 => None,
            1 => Some(EntryReference::decode(d)?),
            _ => return Err(invalid("authority interval start")),
        };
        let count = d.array()?;
        if count == 0 || count > MAX_CONTEXT_AUTHORS {
            return Err(Error::SizeLimitExceeded("authority boundary count"));
        }
        let mut boundaries = Vec::with_capacity(count);
        for _ in 0..count {
            boundaries.push(Boundary::decode(d)?);
        }
        let commitment = digest(d)?;
        let facts_count = d.uint()?;
        let count = d.array()?;
        if count > MAX_CONTEXT_AUTHORS {
            return Err(Error::SizeLimitExceeded("authority fork inputs"));
        }
        let mut fork_inputs = Vec::with_capacity(count);
        for _ in 0..count {
            fork_inputs.push(digest(d)?);
        }
        let statement = Self {
            purpose,
            room,
            epoch,
            signer,
            creator_base,
            interval_start,
            boundaries,
            commitment,
            facts_count,
            fork_inputs,
        };
        statement.validate()?;
        Ok(statement)
    }
}

/// Signature-bearing candidate. Its own statement cannot establish signer standing.
#[derive(Clone, Debug)]
pub struct SignedStatement {
    /// Owner's explicit claim and exact boundaries.
    pub statement: Statement,
    signature: Box<CompositeSignature>,
}
impl SignedStatement {
    /// Sign immutable completed evidence without appending, publishing or adopting it.
    pub fn sign(statement: Statement, signer: &dyn RootSigner) -> Result<Self> {
        if statement.signer != signer.fingerprint() {
            return Err(invalid("authority signer mismatch"));
        }
        let signature = Box::new(signer.sign(&signing_input(
            statement.purpose.tag(),
            &statement.canonical_body()?,
        ))?);
        Ok(Self {
            statement,
            signature,
        })
    }
    /// Authenticate both existing identity components, not signer authority or completeness.
    pub fn authenticate(&self, key: &CompositePublicKey) -> Result<()> {
        if key.fingerprint() != self.statement.signer {
            return Err(invalid("authority signer/key mismatch"));
        }
        key.verify(
            &signing_input(
                self.statement.purpose.tag(),
                &self.statement.canonical_body()?,
            ),
            &self.signature,
        )
    }
    /// Existing framed canonical signed-struct convention.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        self.statement.validate()?;
        let mut e = Encoder::new();
        e.array(11);
        self.statement.encode_fields(&mut e);
        e.bytes(&self.signature.to_bytes());
        let wire = frame(self.statement.purpose.tag(), &e.finish());
        if wire.len() > MAX_STATEMENT_BYTES {
            return Err(Error::SizeLimitExceeded("authority statement bytes"));
        }
        Ok(wire)
    }
    /// Decode after fixed bounds; no untrusted counts determine unchecked allocation.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(Error::SizeLimitExceeded("authority statement bytes"));
        }
        let framed = parse_frame(bytes)?;
        let purpose = Purpose::from_tag(framed.tag)?;
        let mut d = Decoder::new(framed.body);
        if d.array()? != 11 {
            return Err(invalid("signed authority arity"));
        }
        let statement = Statement::decode_fields(purpose, &mut d)?;
        let sig: &[u8; COMPOSITE_SIG_LEN] = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("authority signature length"))?;
        let signature = Box::new(CompositeSignature::from_bytes(sig)?);
        d.finish()?;
        Ok(Self {
            statement,
            signature,
        })
    }
}

/// Explicit refusal classes; missing evidence is never an established absence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pending {
    /// Missing independently verified creator base.
    CreatorBase,
    /// A required issuer interval, branch or own signed head is missing/advanced.
    IssuerEvidence,
    /// Missing original effective entry or its exact proof.
    OriginalEvidence,
    /// Missing authenticated context or causal closure.
    Context,
    /// An independently established delegation deadline expired.
    Expired,
}
/// Portable or local equivalence result, never inferred from connectivity or packaging.
pub enum Verification {
    /// Exact independently admitted authority identity.
    Established(Box<VerifiedAuthority>),
    /// More original/ordinary proof is needed, not a negative rights conclusion.
    Pending(Pending),
    /// Witnessed contradictory original evidence, retained separately from feed forks.
    Unusable,
    /// Independently established current evidence says the signer has no standing.
    Ineligible,
}

/// Authority admitted against an independent basis. It grants no sender consent, keys or trust.
#[derive(Clone, Debug)]
pub struct VerifiedAuthority {
    pub(crate) statement: Statement,
    pub(crate) id: Digest32,
    pub(crate) basis: Digest32,
    pub(crate) memberships: BTreeMap<Digest32, super::authority_value::Membership>,
    pub(crate) lookups: BTreeMap<(Digest32, Subject), Option<Value>>,
    #[cfg(feature = "authority-candidate")]
    pub(crate) deadline: u64,
}
impl VerifiedAuthority {
    #[cfg(feature = "authority-candidate")]
    /// First expiry affecting this independently verified authority, or zero.
    pub(crate) fn valid_until(&self) -> u64 {
        self.deadline
    }
    /// Stable statement identity.
    pub fn id(&self) -> Digest32 {
        self.id
    }
    /// Independent authority lineage used to admit this statement.
    pub fn basis(&self) -> Digest32 {
        self.basis
    }
    /// A separately proved signed exclusion/body cut for one subject. Missing proof is
    /// `None`, never an unrestricted or positively admitted member.
    pub fn membership(&self, target: &Digest32) -> Option<&super::authority_value::Membership> {
        self.memberships.get(target)
    }

    /// Merge independently verified keyed answers only at the identical signed
    /// boundary and lineage. This cannot splice incomparable cuts or assert absence.
    pub fn merge_memberships(&mut self, other: &Self) -> Result<()> {
        if self.id != other.id || self.basis != other.basis || self.statement != other.statement {
            return Err(invalid(
                "cannot merge membership proofs from different authority cuts",
            ));
        }
        for (identity, membership) in &other.memberships {
            if self
                .memberships
                .get(identity)
                .is_some_and(|held| held != membership)
            {
                return Err(invalid(
                    "conflicting verified membership at the same authority cut",
                ));
            }
        }
        for (identity, membership) in &other.memberships {
            self.memberships
                .entry(*identity)
                .or_insert_with(|| membership.clone());
        }
        Ok(())
    }

    /// Exact admitted statement; no legacy cursor is advanced by this value.
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
}

/// Original signed incompatibilities are evidence, not a synthetic feed-fork allegation.
#[derive(Default)]
pub struct Conflicts {
    assertions: BTreeMap<(Digest32, Purpose, Digest32), SignedStatement>,
    evidence: BTreeMap<Digest32, (SignedStatement, SignedStatement)>,
    suspended: BTreeSet<Digest32>,
}
impl Conflicts {
    /// Whether this owner is suspended by witnessed authenticated statements.
    pub fn suspended(&self, signer: &Digest32) -> bool {
        self.suspended.contains(signer)
    }
    /// Original signature-bearing contradictions retained for this owner.
    pub fn evidence(&self, signer: &Digest32) -> Option<&(SignedStatement, SignedStatement)> {
        self.evidence.get(signer)
    }
    /// Retain original contradictory signed evidence only after signature verification.
    pub fn observe(
        &mut self,
        candidate: &SignedStatement,
        key: &CompositePublicKey,
    ) -> Result<bool> {
        candidate.authenticate(key)?;
        let s = &candidate.statement;
        let mut e = Encoder::new();
        e.array(2).array(s.boundaries.len());
        for boundary in &s.boundaries {
            boundary.encode(&mut e);
        }
        e.array(usize::from(s.interval_start.is_some()));
        if let Some(start) = &s.interval_start {
            start.encode(&mut e);
        }
        let key = (
            s.signer,
            s.purpose,
            sha256_concat(&[b"vox/authority-boundaries/v1", &e.finish()]),
        );
        if let Some(old) = self.assertions.get(&key) {
            // An assembly only names independently verified owners. Different valid
            // reference sets/bases at the same cut assert no incompatible third-party
            // facts, and must not manufacture a signer inconsistency.
            if s.purpose != Purpose::Assembly
                && (old.statement.commitment != s.commitment
                    || old.statement.facts_count != s.facts_count)
            {
                self.evidence
                    .entry(s.signer)
                    .or_insert_with(|| (old.clone(), candidate.clone()));
                self.suspended.insert(s.signer);
            }
        } else {
            if self.assertions.len() == 4 * MAX_CONTEXT_AUTHORS {
                return Err(Error::SizeLimitExceeded("retained authority assertions"));
            }
            self.assertions.insert(key, candidate.clone());
        }
        Ok(self.suspended(&s.signer))
    }
    /// Stronger witnessed original evidence contradicts an owner's signed conclusion.
    pub fn contradict(&mut self, signer: Digest32) {
        self.suspended.insert(signer);
    }
}

/// Independently authenticated own-head and inclusion receipts. Only the existing history
/// verifier can produce IncludedHeader; a wire receipt or unsigned selector cannot do so.
pub struct BoundaryEvidence<'a> {
    /// Exact owner-signed head (verified again under the independent key).
    pub head: &'a SignedHead,
    /// Original terminal inclusion from the existing history proof verifier.
    pub terminal: &'a IncludedHeader,
    /// Authenticated original terminal preceding context.
    pub preceding: &'a ControlContext,
    /// Joined root frontier object, hash-bound by the signed descriptor.
    pub joined: &'a ControlContext,
    /// Independent composite author key.
    pub key: &'a CompositePublicKey,
}

/// Portable creator-base authority rooted in independently pinned genesis. Local source
/// equivalence is intentionally not implied by this first-reader completeness trust.
pub struct PortableBase {
    statement: Statement,
    pub(crate) creator: CompositePublicKey,
}
impl PortableBase {
    /// Establish the CREATOR's authority from genesis first, then authenticate its claim.
    /// Boundary and fact conclusions remain Pending until their own evidence is checked.
    pub fn authenticate(
        genesis: &Genesis,
        pinned_room: Digest32,
        candidate: &SignedStatement,
        conflicts: &mut Conflicts,
    ) -> Result<Self> {
        if genesis.channel_id() != pinned_room {
            return Err(invalid("authority genesis/room mismatch"));
        }
        genesis.verify()?;
        let s = &candidate.statement;
        // The existing room contract has genesis epoch zero: V030-32 removed
        // its sole epoch-changing operation. Do not accept a signer's invented epoch.
        if s.epoch != 0 {
            return Err(invalid(
                "authority statement is not the existing room epoch",
            ));
        }
        let creator = genesis.creator_pubkey();
        if s.room != pinned_room
            || s.purpose != Purpose::CreatorBase
            || s.signer != creator.fingerprint()
        {
            return Err(invalid("only pinned genesis creator signs a root base"));
        }
        if conflicts.observe(candidate, creator)? {
            return Err(invalid("authority signer suspended"));
        }
        Ok(Self {
            statement: s.clone(),
            creator: creator.clone(),
        })
    }
    /// Borrow the authenticated owner assertion. This alone verifies no boundary or fact.
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    /// Verify one exact boundary's own signature, terminal inclusion and both contexts.
    pub fn boundary(&self, boundary: &Boundary, evidence: &BoundaryEvidence<'_>) -> Result<()> {
        if !self.statement().boundaries.contains(boundary)
            || evidence.head.target() != boundary.head
            || evidence.key.fingerprint() != boundary.head.binding.author
            || evidence.terminal.head_id() != boundary.head.id()
            || evidence.terminal.header().entry().entry_hash() != boundary.terminal
            || evidence.terminal.header().entry().skeleton.seq != boundary.head.root.leaves
            || evidence.preceding.hash() != boundary.acknowledged
            || evidence.joined.hash() != boundary.head.root.frontier
        {
            return Err(invalid("authority exact boundary evidence"));
        }
        let entry = evidence.terminal.header().entry();
        if entry
            .skeleton
            .v2
            .as_ref()
            .is_none_or(|v2| v2.pre_context != boundary.acknowledged)
            || evidence.preceding.room != self.statement().room
            || evidence.joined.room != self.statement().room
            || evidence.preceding.scope != LogScope::Public
            || evidence.joined.scope != LogScope::Public
        {
            return Err(invalid("authority boundary context binding"));
        }
        evidence.preceding.validate()?;
        evidence.joined.validate()?;
        // Exact body/domain matches the existing SignedHead authentication policy.
        evidence.key.verify(
            &signing_input(StructTag::LogHead, &evidence.head.canonical_body()),
            &evidence.head.signature,
        )
    }
    /// Authenticate one exact keyed claim. Source and closure checks are separate and mandatory
    /// before adoption; this result is not a local-history equivalence verdict.
    pub fn lookup(&self, subject: Subject, lookup: &Lookup) -> Result<Option<Value>> {
        lookup
            .verify(subject, self.statement().commitment)?
            .map(|bytes| Value::from_wire(subject.kind, bytes))
            .transpose()
    }
    /// Check an admin's standing independently from CREATOR-owned issuer and membership proofs.
    /// A delegate's assembly cannot supply its own positive standing assertion.
    pub fn delegate(
        &self,
        signer: Digest32,
        issuer: &Lookup,
        membership: &Lookup,
        now: u64,
    ) -> Result<bool> {
        if signer == self.creator.fingerprint() {
            return Ok(true);
        }
        let Some(Value::Issuer {
            capabilities,
            expiry,
            standing,
            ..
        }) = self.lookup(
            Subject {
                kind: FactKind::Issuer,
                identity: signer,
            },
            issuer,
        )?
        else {
            return Ok(false);
        };
        if !standing
            || !capabilities.grants(&super::capability::Capability::Policy)
            || (expiry != 0 && now >= expiry)
        {
            return Ok(false);
        }
        Ok(!matches!(
            self.lookup(
                Subject {
                    kind: FactKind::Membership,
                    identity: signer
                },
                membership
            )?,
            Some(Value::Membership { removed: true, .. })
        ))
    }
}

#[derive(Clone)]
pub(crate) struct Issuer {
    pub key: CompositePublicKey,
    pub standing: bool,
}
/// Completed independent ordinary fold. Its fields are crate-private: peer claims cannot mint it.
#[derive(Clone)]
pub struct IndependentAuthority {
    pub(crate) room: Digest32,
    pub(crate) epoch: u64,
    pub(crate) creator: Digest32,
    pub(crate) boundaries: Vec<Boundary>,
    /// Original independently settled branch endpoints, including now-revoked issuers.
    pub(crate) endpoints: BTreeMap<Digest32, Boundary>,
    pub(crate) issuers: BTreeMap<Digest32, Issuer>,
    pub(crate) facts_root: Digest32,
    pub(crate) facts_count: u64,
    pub(crate) basis: Digest32,
    pub(crate) valid_until: u64,
    pub(crate) fork_inputs: Vec<Digest32>,
    pub(crate) facts: std::sync::Arc<super::authority_tree::FactTree>,
    pub(crate) nested: std::sync::Arc<BTreeMap<Digest32, super::authority_tree::FactTree>>,
}
impl IndependentAuthority {
    /// Identity of independently committed source/effect inputs.
    pub fn id(&self) -> Digest32 {
        self.basis
    }
    /// Read one signed-administration answer from the independently completed ordinary
    /// fold. This does not include local fork exclusions and never grants admission.
    pub fn membership(&self, target: Digest32) -> Result<super::authority_value::Membership> {
        let subject = super::authority_tree::Subject {
            kind: FactKind::Membership,
            identity: target,
        };
        let value = self
            .facts
            .get(subject)
            .map(|bytes| Value::from_wire(FactKind::Membership, bytes))
            .transpose()?;
        super::authority_value::Membership::from_fact(value, |root| {
            let tree = self.nested.get(&root).ok_or(Error::Profile(
                "Pending: signed membership source set unavailable",
            ))?;
            tree.entries()
                .map(|(subject, bytes)| {
                    Ok((
                        subject.kind,
                        subject.identity,
                        Value::from_wire(subject.kind, bytes)?,
                    ))
                })
                .collect()
        })
    }

    /// Derive a completed original-source-equivalent base, never an unverified assembly.
    pub fn statement(&self, signer: Digest32) -> Result<Statement> {
        if signer != self.creator || !self.issuers.get(&signer).is_some_and(|i| i.standing) {
            return Err(invalid(
                "only independently eligible creator may derive root base",
            ));
        }
        Ok(Statement {
            purpose: Purpose::CreatorBase,
            room: self.room,
            epoch: self.epoch,
            signer,
            creator_base: None,
            interval_start: None,
            boundaries: self.boundaries.clone(),
            commitment: self.facts_root,
            facts_count: self.facts_count,
            fork_inputs: self.fork_inputs.clone(),
        })
    }
    /// Compare at EXACT independently settled heads; a claimed root is never its own proof.
    pub fn equivalent(
        &self,
        candidate: &SignedStatement,
        conflicts: &mut Conflicts,
        now: u64,
    ) -> Result<Verification> {
        let s = &candidate.statement;
        s.validate()?;
        if s.room != self.room || s.epoch != self.epoch {
            return Err(invalid("authority comparison room/epoch"));
        }
        let Some(issuer) = self.issuers.get(&s.signer) else {
            return Ok(Verification::Pending(Pending::IssuerEvidence));
        };
        if conflicts.observe(candidate, &issuer.key)? {
            return Ok(Verification::Unusable);
        }
        if self.valid_until != 0 && now >= self.valid_until {
            return Ok(Verification::Pending(Pending::Expired));
        }
        if !issuer.standing || (s.purpose == Purpose::CreatorBase && s.signer != self.creator) {
            return Ok(Verification::Ineligible);
        }
        if s.boundaries != self.boundaries || s.fork_inputs != self.fork_inputs {
            return Ok(Verification::Pending(Pending::IssuerEvidence));
        }
        if s.purpose != Purpose::CreatorBase {
            return Ok(Verification::Pending(Pending::CreatorBase));
        }
        if s.commitment != self.facts_root || s.facts_count != self.facts_count {
            conflicts.contradict(s.signer);
            return Ok(Verification::Unusable);
        }
        Ok(Verification::Established(Box::new(VerifiedAuthority {
            statement: s.clone(),
            id: s.id()?,
            basis: self.basis,
            #[cfg(feature = "authority-candidate")]
            deadline: self.valid_until,
            lookups: BTreeMap::new(),
            memberships: candidate
                .statement
                .boundaries
                .iter()
                .map(|boundary| {
                    let author = boundary.head.binding.author;
                    self.membership(author).map(|answer| (author, answer))
                })
                .collect::<Result<_>>()?,
        })))
    }
}
