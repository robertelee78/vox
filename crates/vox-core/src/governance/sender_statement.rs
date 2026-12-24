//! Recipient-private ADR-059 FP-3 evidence. A sender owns only its own consent
//! assertion; administrator inputs and durable local rights remain independent.

use super::authority_artifact::Artifact;
use super::authority_cut::{Boundary, IndependentAuthority, VerifiedAuthority};
use super::authority_value::Membership;
use super::entry::{GovBody, GovEntry};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::identity::keyagreement::X25519IdentityKey;
use crate::identity::PrekeyBundlePublic;
use crate::join::session::JoinContext;
use crate::log::history::{
    ConsistencyVerifier, ConsistentPrefix, EntryReference, HistoryStep, LogScope, SignedEntryKind,
    WorkBudget, MAX_CONTEXT_AUTHORS,
};
use crate::node::prekeys::{delivery_bundle, PrekeyRing, SpentOneTime};
use crate::pairwise::init_message::InitialMessage;
use crate::pairwise::message::Message;
use crate::pairwise::session::Session;
use crate::pairwise::{OtpReuseTracker, ResponderPrekeys};
use crate::wire::{frame, parse_frame, signing_input, StructTag};
use zeroize::Zeroizing;

/// Leaves room for the established PQXDH opening and ratchet framing in a 1 MiB answer.
pub const MAX_SENDER_ARTIFACT_BYTES: usize = 1024 * 1024 - 16 * 1024;
/// FP-4's total answer credit also bounds this candidate-only file.
pub const MAX_SEALED_SENDER_BYTES: usize = 1024 * 1024;
/// One boundary per possible administrative issuer plus the bounded current sender sources.
pub const MAX_SENDER_SOURCES: usize = MAX_CONTEXT_AUTHORS + 16 + MAX_SESSION_SOURCES;
/// Maximum recipient-specific Session control originals in one sealed sender answer.
pub const MAX_SESSION_SOURCES: usize = 64;
const MAX_SIGNED_SENDER_BYTES: usize = MAX_SENDER_ARTIFACT_BYTES;
const MAX_INITIAL_BYTES: usize = 16 * 1024;

fn invalid(why: &'static str) -> Error {
    Error::MalformedGovernance(why)
}
fn pending(why: &'static str) -> Error {
    Error::Profile(why)
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("sender digest length"))
}
fn bounded<'a>(d: &mut Decoder<'a>, max: usize) -> Result<&'a [u8]> {
    let bytes = d.bytes()?;
    if bytes.len() > max {
        return Err(Error::SizeLimitExceeded("sender evidence object"));
    }
    Ok(bytes)
}
fn coordinate(e: &mut Encoder, value: &Option<EntryReference>) {
    e.array(usize::from(value.is_some()));
    if let Some(value) = value {
        value.encode(e);
    }
}
fn read_coordinate(d: &mut Decoder<'_>) -> Result<Option<EntryReference>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(EntryReference::decode(d)?)),
        _ => Err(invalid("sender optional coordinate")),
    }
}
fn iteration(d: &mut Decoder<'_>) -> Result<u32> {
    u32::try_from(d.uint()?).map_err(|_| invalid("sender iteration overflow"))
}

/// Return and creator readmission are independent original boundaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MembershipIncarnation {
    /// First signed return after the latest departure, not a later repeated `here`.
    pub presence: Option<EntryReference>,
    /// Latest signed departure, if one has occurred.
    pub departure: Option<EntryReference>,
    /// Independently established creator readmission, if applicable.
    pub readmission: Option<EntryReference>,
}
impl MembershipIncarnation {
    fn encode(&self, e: &mut Encoder) {
        e.array(3);
        coordinate(e, &self.presence);
        coordinate(e, &self.departure);
        coordinate(e, &self.readmission);
    }
    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 3 {
            return Err(invalid("sender incarnation arity"));
        }
        Ok(Self {
            presence: read_coordinate(d)?,
            departure: read_coordinate(d)?,
            readmission: read_coordinate(d)?,
        })
    }
    fn validate(&self, owner: Digest32) -> Result<()> {
        for source in [&self.presence, &self.departure].into_iter().flatten() {
            source.validate()?;
            if source.author != owner {
                return Err(invalid("sender incarnation owner"));
            }
        }
        if let Some(source) = &self.readmission {
            source.validate()?;
        }
        if let (Some(here), Some(left)) = (&self.presence, &self.departure) {
            if here.seq <= left.seq {
                return Err(invalid("sender return precedes departure"));
            }
        }
        Ok(())
    }
}

/// Explicit authenticated current value. Absence is never positive consent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentValue {
    /// The owner asserts no recipient consent register at this head.
    Absent,
    /// Original signed grant and the hash of the already sealed key delivery.
    Grant {
        /// Original signed grant in this sender's feed.
        source: EntryReference,
        /// Commitment to the sealed key delivery, never the key itself.
        skdm_ref: Digest32,
    },
    /// Original signed denial/revocation. No separate unsigned denial format exists.
    Denied {
        /// Original signed revocation for this recipient.
        source: EntryReference,
    },
}
impl ConsentValue {
    fn encode(&self, e: &mut Encoder) {
        match self {
            Self::Absent => {
                e.array(1).uint(0);
            }
            Self::Grant { source, skdm_ref } => {
                e.array(3).uint(1);
                source.encode(e);
                e.bytes(skdm_ref);
            }
            Self::Denied { source } => {
                e.array(2).uint(2);
                source.encode(e);
            }
        }
    }
    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        match (d.array()?, d.uint()?) {
            (1, 0) => Ok(Self::Absent),
            (3, 1) => Ok(Self::Grant {
                source: EntryReference::decode(d)?,
                skdm_ref: digest(d)?,
            }),
            (2, 2) => Ok(Self::Denied {
                source: EntryReference::decode(d)?,
            }),
            _ => Err(invalid("sender consent kind/arity")),
        }
    }
    fn source(&self) -> Option<&EntryReference> {
        match self {
            Self::Absent => None,
            Self::Grant { source, .. } | Self::Denied { source } => Some(source),
        }
    }
}

/// Original current-generation Session controls for this recipient.
/// These locators prove neither historical completeness nor Drive permission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionSources {
    /// Original signed declaration of private Session support.
    pub support: EntryReference,
    /// Original sender and recipient floor statements, in signed feed order.
    pub floors: Vec<EntryReference>,
    /// Exact original Drive key transport to this recipient, not key material.
    pub package: Option<EntryReference>,
}

/// All sender-owned conclusions are authenticated directly, not hidden in an assembly digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderValue {
    /// Latest pair register or authenticated absence; later reset/leave can invalidate a grant.
    pub consent: ConsentValue,
    /// Latest original epoch-zero `here`, which resets sender consent.
    pub reset: Option<EntryReference>,
    /// Latest original revocation for this recipient, including one before a regrant.
    pub withdrawal: Option<EntryReference>,
    /// Latest original sender presence, including departure.
    pub presence: Option<EntryReference>,
    /// Original signed end-of-feed, if terminal.
    pub termination: Option<EntryReference>,
    /// Current sender-key generation at the named head; no chain key is carried.
    pub generation: u64,
    /// Current next iteration, checked before narrowing from existing wider counters.
    pub iteration: u32,
    /// Earliest forward-only released generation/iteration for the effective grant.
    pub entitlement: Option<(u64, u32)>,
    /// Sender-observed maximum return/removal cut for this recipient incarnation.
    pub boundary: Option<(u64, u32)>,
    /// Original current Session controls for this recipient, when available.
    pub session: Option<SessionSources>,
}
impl SenderValue {
    fn encode(&self, e: &mut Encoder) {
        e.array(10);
        self.consent.encode(e);
        for value in [
            &self.reset,
            &self.withdrawal,
            &self.presence,
            &self.termination,
        ] {
            coordinate(e, value);
        }
        e.uint(self.generation).uint(u64::from(self.iteration));
        for value in [self.entitlement, self.boundary] {
            e.array(usize::from(value.is_some()));
            if let Some((generation, iteration)) = value {
                e.array(2).uint(generation).uint(u64::from(iteration));
            }
        }
        e.array(usize::from(self.session.is_some()));
        if let Some(session) = &self.session {
            e.array(3);
            session.support.encode(e);
            e.array(session.floors.len());
            for floor in &session.floors {
                floor.encode(e);
            }
            coordinate(e, &session.package);
        }
    }
    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 10 {
            return Err(invalid("sender value arity"));
        }
        let consent = ConsentValue::decode(d)?;
        let reset = read_coordinate(d)?;
        let withdrawal = read_coordinate(d)?;
        let presence = read_coordinate(d)?;
        let termination = read_coordinate(d)?;
        let generation = d.uint()?;
        let current_iteration = iteration(d)?;
        let entitlement = read_key_boundary(d)?;
        let boundary = read_key_boundary(d)?;
        let session = match d.array()? {
            0 => None,
            1 => {
                let arity = d.array()?;
                if arity != 2 && arity != 3 {
                    return Err(invalid("sender Session sources arity"));
                }
                let support = EntryReference::decode(d)?;
                let count = d.array()?;
                if count >= MAX_SESSION_SOURCES {
                    return Err(Error::SizeLimitExceeded("sender Session sources"));
                }
                let mut floors = Vec::with_capacity(count);
                for _ in 0..count {
                    floors.push(EntryReference::decode(d)?);
                }
                let package = if arity == 3 {
                    read_coordinate(d)?
                } else {
                    None
                };
                Some(SessionSources {
                    support,
                    floors,
                    package,
                })
            }
            _ => return Err(invalid("sender Session sources arity")),
        };
        Ok(Self {
            consent,
            reset,
            withdrawal,
            presence,
            termination,
            generation,
            iteration: current_iteration,
            entitlement,
            boundary,
            session,
        })
    }
}
fn read_key_boundary(d: &mut Decoder<'_>) -> Result<Option<(u64, u32)>> {
    match d.array()? {
        0 => Ok(None),
        1 if d.array()? == 2 => Ok(Some((d.uint()?, iteration(d)?))),
        _ => Err(invalid("sender key boundary arity")),
    }
}

/// One sender's complete recipient-specific state at one exact accepted branch boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SenderStatement {
    /// Independently pinned genesis/room identity.
    pub room: Digest32,
    /// Existing room epoch, never a new sender-statement epoch.
    pub epoch: u64,
    /// Only this identity can attest this value.
    pub sender: Digest32,
    /// Only this identity may receive the private evidence.
    pub recipient: Digest32,
    /// Applied administrative branch coordinates, not a manifest or assembly identity.
    pub authority: Vec<Boundary>,
    /// Exact sender-signed head, terminal hash and signed preceding context.
    pub head: Boundary,
    /// Original immediately preceding sender entry, absent only at position one.
    pub predecessor: Option<EntryReference>,
    /// Original sender leave/return and independent creator readmission.
    pub sender_incarnation: MembershipIncarnation,
    /// Original recipient leave/return and independent creator readmission.
    pub recipient_incarnation: MembershipIncarnation,
    /// Authenticated current value or absence for precisely this recipient.
    pub value: SenderValue,
}
impl SenderStatement {
    /// Closed shape/identity constraints; no live-store eligibility is established here.
    pub fn validate(&self) -> Result<()> {
        if self.epoch != 0
            || self.sender == self.recipient
            || self.authority.is_empty()
            || self.authority.len() > MAX_CONTEXT_AUTHORS
            || self.head.head.binding.author != self.sender
        {
            return Err(invalid("sender statement identity/shape"));
        }
        let mut previous = None;
        for boundary in &self.authority {
            self.validate_boundary(boundary)?;
            let author = boundary.head.binding.author;
            if previous.is_some_and(|old| old >= author) {
                return Err(invalid("sender authority order/duplicate"));
            }
            previous = Some(author);
        }
        self.validate_boundary(&self.head)?;
        match &self.predecessor {
            None if self.head.head.root.leaves == 1 => {}
            Some(source)
                if source.author == self.sender
                    && source.seq.checked_add(1) == Some(self.head.head.root.leaves) =>
            {
                source.validate()?;
            }
            _ => return Err(invalid("sender predecessor coordinate")),
        }
        self.sender_incarnation.validate(self.sender)?;
        self.recipient_incarnation.validate(self.recipient)?;
        for source in [
            self.value.consent.source(),
            self.value.reset.as_ref(),
            self.value.withdrawal.as_ref(),
            self.value.presence.as_ref(),
            self.value.termination.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            source.validate()?;
            if source.author != self.sender || source.seq > self.head.head.root.leaves {
                return Err(invalid("sender value source owner/boundary"));
            }
        }
        if let Some(session) = &self.value.session {
            if session.floors.len() != 2 {
                return Err(invalid("sender current Session floor count"));
            }
            let mut previous = 0;
            for source in std::iter::once(&session.support)
                .chain(&session.floors)
                .chain(&session.package)
            {
                source.validate()?;
                if source.author != self.sender || source.seq > self.head.head.root.leaves {
                    return Err(invalid("sender Session source owner/boundary"));
                }
            }
            for source in &session.floors {
                if source.seq <= previous {
                    return Err(invalid("sender Session source order"));
                }
                previous = source.seq;
            }
        }
        if !matches!(self.value.consent, ConsentValue::Grant { .. })
            && self.value.entitlement.is_some()
        {
            return Err(invalid("sender entitlement without grant"));
        }
        match &self.value.consent {
            ConsentValue::Denied { source } if self.value.withdrawal.as_ref() != Some(source) => {
                return Err(invalid("sender denial differs from latest withdrawal"));
            }
            ConsentValue::Grant { source, .. }
                if self
                    .value
                    .withdrawal
                    .as_ref()
                    .is_some_and(|cut| cut.seq >= source.seq) =>
            {
                return Err(invalid("sender pair register precedes withdrawal"));
            }
            _ => {}
        }
        if self
            .value
            .entitlement
            .is_some_and(|floor| floor > (self.value.generation, self.value.iteration))
        {
            return Err(invalid("sender entitlement beyond key boundary"));
        }
        if self
            .value
            .boundary
            .is_some_and(|cut| cut > (self.value.generation, self.value.iteration))
        {
            return Err(invalid("sender recipient cut beyond current key boundary"));
        }
        Ok(())
    }
    fn validate_boundary(&self, boundary: &Boundary) -> Result<()> {
        boundary.head.root.validate()?;
        if boundary.head.binding.room != self.room
            || boundary.head.binding.scope != LogScope::Public
            || boundary.head.tail_epoch != self.epoch
            || boundary.head.root.leaves == 0
        {
            return Err(invalid("sender boundary scope/epoch"));
        }
        Ok(())
    }
    /// Canonical fixed-order signed body, independent of transport pages and administrator packaging.
    pub fn canonical_body(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut e = Encoder::new();
        e.array(11)
            .uint(1)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.sender)
            .bytes(&self.recipient);
        e.array(self.authority.len());
        for boundary in &self.authority {
            boundary.encode(&mut e);
        }
        self.head.encode(&mut e);
        coordinate(&mut e, &self.predecessor);
        self.sender_incarnation.encode(&mut e);
        self.recipient_incarnation.encode(&mut e);
        self.value.encode(&mut e);
        let bytes = e.finish();
        if bytes.len() + COMPOSITE_SIG_LEN + 32 > MAX_SIGNED_SENDER_BYTES {
            return Err(Error::SizeLimitExceeded("sender signed value"));
        }
        Ok(bytes)
    }
    fn from_body(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 11 || d.uint()? != 1 {
            return Err(invalid("sender statement version/arity"));
        }
        let room = digest(&mut d)?;
        let epoch = d.uint()?;
        let sender = digest(&mut d)?;
        let recipient = digest(&mut d)?;
        let count = d.array()?;
        if count == 0 || count > MAX_CONTEXT_AUTHORS {
            return Err(Error::SizeLimitExceeded("sender authority count"));
        }
        let mut authority = Vec::with_capacity(count);
        for _ in 0..count {
            authority.push(Boundary::decode(&mut d)?);
        }
        let head = Boundary::decode(&mut d)?;
        let predecessor = read_coordinate(&mut d)?;
        let sender_incarnation = MembershipIncarnation::decode(&mut d)?;
        let recipient_incarnation = MembershipIncarnation::decode(&mut d)?;
        let value = SenderValue::decode(&mut d)?;
        d.finish()?;
        let value = Self {
            room,
            epoch,
            sender,
            recipient,
            authority,
            head,
            predecessor,
            sender_incarnation,
            recipient_incarnation,
            value,
        };
        value.validate()?;
        Ok(value)
    }
    /// Domain-separated stable statement identity, not the identity of an administrative assembly.
    pub fn id(&self) -> Result<Digest32> {
        Ok(sha256_concat(&[&signing_input(
            StructTag::SenderStatement,
            &self.canonical_body()?,
        )]))
    }
}

/// Existing composite identity signature policy over the complete typed value.
#[derive(Clone, Debug)]
pub struct SignedSenderStatement {
    /// The authenticated owner's exact recipient-specific assertion.
    pub statement: SenderStatement,
    signature: Box<CompositeSignature>,
}
impl SignedSenderStatement {
    /// Sign only as the exact sender; this confers no administrative authority.
    pub fn sign(statement: SenderStatement, signer: &dyn RootSigner) -> Result<Self> {
        if signer.fingerprint() != statement.sender {
            return Err(invalid("sender signer mismatch"));
        }
        let signature = Box::new(signer.sign(&signing_input(
            StructTag::SenderStatement,
            &statement.canonical_body()?,
        ))?);
        Ok(Self {
            statement,
            signature,
        })
    }
    /// Authenticate both identity components and the sender/recipient-bound value.
    pub fn authenticate(&self, key: &CompositePublicKey) -> Result<()> {
        if key.fingerprint() != self.statement.sender {
            return Err(invalid("sender signer/key mismatch"));
        }
        key.verify(
            &signing_input(
                StructTag::SenderStatement,
                &self.statement.canonical_body()?,
            ),
            &self.signature,
        )
    }
    /// Candidate-only canonical framed signature container.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(2)
            .bytes(&self.statement.canonical_body()?)
            .bytes(&self.signature.to_bytes());
        let bytes = frame(StructTag::SenderStatement, &e.finish());
        if bytes.len() > MAX_SIGNED_SENDER_BYTES {
            return Err(Error::SizeLimitExceeded("sender signature container"));
        }
        Ok(bytes)
    }
    /// Decode strict canonical fields and fixed signature length; verification remains explicit.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SIGNED_SENDER_BYTES {
            return Err(Error::SizeLimitExceeded("sender signature container"));
        }
        let framed = parse_frame(bytes)?;
        if framed.tag != StructTag::SenderStatement {
            return Err(invalid("sender signature tag"));
        }
        let mut d = Decoder::new(framed.body);
        if d.array()? != 2 {
            return Err(invalid("sender signature arity"));
        }
        let statement = SenderStatement::from_body(bounded(&mut d, MAX_SIGNED_SENDER_BYTES)?)?;
        let bytes: &[u8; COMPOSITE_SIG_LEN] = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("sender signature length"))?;
        let signature = Box::new(CompositeSignature::from_bytes(bytes)?);
        d.finish()?;
        Ok(Self {
            statement,
            signature,
        })
    }
}

/// Bounded original evidence. Administrative assertions in this carrier are not trusted.
pub struct SenderArtifact {
    /// Sender-owned complete recipient value.
    pub signed: SignedSenderStatement,
    /// Reused original heads, keys, contexts, inclusions and branch proofs.
    pub evidence: Artifact,
}
impl SenderArtifact {
    /// Plaintext exists only inside the node and the intended recipient's opened envelope.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        self.bounds()?;
        let evidence = Zeroizing::new(self.evidence.to_wire()?);
        let mut e = Encoder::for_secrets();
        e.array(3)
            .uint(1)
            .bytes(&self.signed.to_wire()?)
            .bytes(&evidence);
        let bytes = e.finish();
        if bytes.len() > MAX_SENDER_ARTIFACT_BYTES {
            return Err(Error::SizeLimitExceeded("sender artifact"));
        }
        Ok(bytes)
    }
    /// Bounded container, retaining original-source-specific strict decoding.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SENDER_ARTIFACT_BYTES {
            return Err(Error::SizeLimitExceeded("sender artifact"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(invalid("sender artifact version/arity"));
        }
        let signed = SignedSenderStatement::from_wire(bounded(&mut d, MAX_SIGNED_SENDER_BYTES)?)?;
        let evidence = Artifact::from_wire(bounded(&mut d, MAX_SENDER_ARTIFACT_BYTES)?)?;
        d.finish()?;
        let artifact = Self { signed, evidence };
        artifact.bounds()?;
        Ok(artifact)
    }
    fn bounds(&self) -> Result<()> {
        if self.evidence.sources.len() > MAX_SENDER_SOURCES
            || self.evidence.heads.len() > MAX_SENDER_SOURCES
            || self.evidence.keys.len() > MAX_SENDER_SOURCES
            || self.evidence.consistency.len() > MAX_SENDER_SOURCES
        {
            return Err(Error::SizeLimitExceeded("sender proof objects"));
        }
        // Only explicitly signed Session control locators may carry non-governance bodies.
        // In particular no key package, chat body or unrelated private plaintext belongs here.
        for (hash, source) in &self.evidence.sources {
            if source.entry.payload.is_some() {
                let session = self.signed.statement.value.session.as_ref();
                let listed = session.is_some_and(|s| {
                    s.support.hash == *hash || s.floors.iter().any(|f| f.hash == *hash)
                });
                if !listed {
                    GovEntry::body_bound_to(&source.entry)?;
                }
            }
        }
        Ok(())
    }
    /// All expensive original signature/proof work happens here, outside the room lock.
    /// No live-store or local-rights verdict is inferred from this receipt.
    pub fn verify_originals(
        mut self,
        room: Digest32,
        sender: Digest32,
        recipient: Digest32,
    ) -> Result<OriginalSenderEvidence> {
        self.bounds()?;
        let statement = self.signed.statement.clone();
        statement.validate()?;
        if statement.room != room || statement.sender != sender || statement.recipient != recipient
        {
            return Err(invalid("sender expected room/identity mismatch"));
        }
        let genesis = self
            .evidence
            .genesis
            .as_ref()
            .ok_or(pending("Pending: sender genesis missing"))?;
        if genesis.channel_id() != room {
            return Err(invalid("sender genesis mismatch"));
        }
        genesis.verify()?;
        let key = self
            .evidence
            .keys
            .get(&sender)
            .ok_or(pending("Pending: sender identity missing"))?;
        self.signed.authenticate(key)?;
        for boundary in &statement.authority {
            verify_boundary(&mut self.evidence, boundary, room, statement.epoch)?;
        }
        let terminal = verify_boundary(&mut self.evidence, &statement.head, room, statement.epoch)?;
        let skeleton = &terminal.skeleton;
        if skeleton.end_of_feed != statement.value.termination.is_some() {
            return Err(invalid("sender terminal omission"));
        }
        if let Some(previous) = &statement.predecessor {
            check_source(
                &mut self.evidence,
                previous,
                Some(statement.head.head.id()),
                room,
                statement.epoch,
            )?;
            if skeleton.prev_hash != previous.hash {
                return Err(invalid("sender exact predecessor mismatch"));
            }
        } else if skeleton.prev_hash != [0; 32] {
            return Err(invalid("sender initial predecessor"));
        }
        let mut branches = Vec::with_capacity(self.evidence.consistency.len());
        for (old, new, proof) in self.evidence.consistency.clone() {
            let old_head = verified_head(&self.evidence, &old)?;
            let new_head = verified_head(&self.evidence, &new)?;
            if old_head.head().binding != new_head.head().binding
                || old_head.head().binding.room != room
            {
                return Err(invalid("sender unrelated branch proof"));
            }
            let mut verifier = ConsistencyVerifier::new(new_head, old_head.head().root, proof)?;
            let mut complete = None;
            for _ in 0..256 {
                match verifier.advance(&self.evidence, &mut WorkBudget::default())? {
                    HistoryStep::Complete(receipt) => {
                        complete = Some(receipt);
                        break;
                    }
                    HistoryStep::Progress(context) => {
                        self.evidence.contexts.insert(context.hash(), context);
                    }
                    HistoryStep::MissingContext(_) => {
                        return Err(pending("Pending: sender branch context missing"))
                    }
                    HistoryStep::Yielded => {}
                }
            }
            branches.push(complete.ok_or(pending("Pending: sender branch work incomplete"))?);
        }
        verify_value_sources(&mut self.evidence, &statement)?;
        let mut controls = Vec::new();
        if let Some(session) = &statement.value.session {
            let mut package: Option<crate::log::entry::Entry> = None;
            for (at, kind) in std::iter::once((&session.support, SignedEntryKind::PrivateSupport))
                .chain(
                    session
                        .floors
                        .iter()
                        .map(|at| (at, SignedEntryKind::SessionFloor)),
                )
            {
                let entry = check_source(
                    &mut self.evidence,
                    at,
                    Some(statement.head.head.id()),
                    room,
                    statement.epoch,
                )?;
                if entry.skeleton.v2.as_ref().is_none_or(|v| v.kind != kind) {
                    return Err(invalid("sender Session original kind"));
                }
                let payload = entry
                    .payload
                    .as_deref()
                    .ok_or(invalid("sender Session body"))?;
                let body = payload
                    .strip_prefix(crate::group::wire::GROUP_MSG_SIGN_DOMAIN.as_bytes())
                    .ok_or(invalid("sender Session domain"))?;
                let mut d = Decoder::new(body);
                match kind {
                    SignedEntryKind::PrivateSupport => {
                        if d.array()? != 3
                            || d.text()? != "vox/private-session-stream/v1"
                            || d.bytes()? != room
                            || d.bytes()? != sender
                        {
                            return Err(invalid("sender Session support binding"));
                        }
                    }
                    SignedEntryKind::SessionFloor => {
                        if d.array()? != 9
                            || d.text()? != "vox/session-floor/v1"
                            || d.bytes()? != room
                            || d.bytes()? != sender
                        {
                            return Err(invalid("sender Session floor binding"));
                        }
                        let target = digest(&mut d)?;
                        if target != sender && target != recipient {
                            return Err(invalid("sender Session floor recipient"));
                        }
                        if d.uint()? != statement.epoch {
                            return Err(invalid("sender Session floor epoch"));
                        }
                        d.uint()?;
                        d.uint()?;
                        let first = d.uint()?;
                        d.uint()?;
                        if first > at.seq.saturating_add(1) {
                            return Err(invalid("sender Session floor position"));
                        }
                    }
                    _ => unreachable!(),
                }
                d.finish()?;
                controls.push((at.clone(), kind));
                if let Some((previous, kind, _)) =
                    session_context_source(&mut self.evidence, &statement, &entry)?
                {
                    if !controls.iter().any(|(held, _)| held == &previous) {
                        controls.push((previous, kind));
                    }
                }
            }
            if let Some(at) = &session.package {
                let original = check_source(
                    &mut self.evidence,
                    at,
                    Some(statement.head.head.id()),
                    room,
                    statement.epoch,
                )?;
                let grant = statement
                    .value
                    .consent
                    .source()
                    .ok_or(invalid("sender Session package without grant"))?;
                if at.seq <= grant.seq
                    || original.skeleton.v2.as_ref().is_none_or(|v| {
                        v.kind != SignedEntryKind::KeyPackage || v.recipient != Some(recipient)
                    })
                {
                    return Err(invalid("sender Session package recipient/kind"));
                }
                if !controls.iter().any(|(held, _)| held == at) {
                    controls.push((at.clone(), SignedEntryKind::KeyPackage));
                }
                package = Some(original);
            }
            // One additional context-only original for the package to this
            // recipient. No recursion and no authority for installing it.
            if let Some(package) = package {
                if let Some((previous, kind, _)) =
                    session_context_source(&mut self.evidence, &statement, &package)?
                {
                    if !controls.iter().any(|(held, _)| held == &previous) {
                        controls.push((previous, kind));
                    }
                }
            }
        }
        let frontier = self
            .evidence
            .contexts
            .get(&statement.head.head.root.frontier)
            .ok_or(pending("Pending: sender frontier missing"))?
            .coordinates
            .iter()
            .find(|coordinate| coordinate.author == sender)
            .cloned();
        let consent = match &statement.value.consent {
            ConsentValue::Absent => None,
            ConsentValue::Grant { source, .. } | ConsentValue::Denied { source } => Some(source),
        };
        for coordinate in [
            consent,
            statement.value.reset.as_ref(),
            statement.value.withdrawal.as_ref(),
            statement.value.presence.as_ref(),
            statement.value.termination.as_ref(),
            statement.sender_incarnation.presence.as_ref(),
            statement.sender_incarnation.departure.as_ref(),
            frontier.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let entry = check_source(
                &mut self.evidence,
                coordinate,
                Some(statement.head.head.id()),
                room,
                statement.epoch,
            )?;
            let kind = entry
                .skeleton
                .v2
                .as_ref()
                .ok_or(invalid("sender control lacks signed kind"))?
                .kind;
            if !kind.is_control() {
                return Err(invalid("sender frontier or value source is not a control"));
            }
            if !controls.iter().any(|(held, _)| held == coordinate) {
                controls.push((coordinate.clone(), kind));
            }
        }
        if let ConsentValue::Grant { source, .. } = &statement.value.consent {
            if let Some(reset) = &statement.value.reset {
                let context = self
                    .evidence
                    .sources
                    .get(&source.hash)
                    .and_then(|s| s.entry.skeleton.v2.as_ref())
                    .map(|v| v.pre_context);
                if let Some(context) = context {
                    if let Some(at) = preceding_other_grant(
                        &mut self.evidence,
                        &statement,
                        context,
                        source.seq,
                        reset,
                    )? {
                        if !controls.iter().any(|(held, _)| held == &at) {
                            controls.push((at, SignedEntryKind::Governance));
                        }
                    }
                }
            }
            let hash = self
                .evidence
                .sources
                .get(&source.hash)
                .ok_or(invalid("sender grant original missing"))?
                .entry
                .skeleton
                .prev_hash;
            if source.seq > 1
                && self.evidence.sources.get(&hash).is_some_and(|e| {
                    e.entry.skeleton.v2.as_ref().is_some_and(|v| {
                        v.kind == SignedEntryKind::KeyPackage && v.recipient == Some(recipient)
                    })
                })
            {
                let locator = EntryReference {
                    author: sender,
                    seq: source.seq - 1,
                    hash,
                };
                let package = check_source(
                    &mut self.evidence,
                    &locator,
                    Some(statement.head.head.id()),
                    room,
                    statement.epoch,
                )?;
                if let (Some(reset), Some(v2)) =
                    (&statement.value.reset, package.skeleton.v2.as_ref())
                {
                    if let Some(at) = preceding_other_grant(
                        &mut self.evidence,
                        &statement,
                        v2.pre_context,
                        locator.seq,
                        reset,
                    )? {
                        if !controls.iter().any(|(held, _)| held == &at) {
                            controls.push((at, SignedEntryKind::Governance));
                        }
                    }
                }
                if !controls.iter().any(|(held, _)| held == &locator) {
                    controls.push((locator, SignedEntryKind::KeyPackage));
                }
            }
        }
        let id = statement.id()?;
        Ok(OriginalSenderEvidence {
            artifact: self,
            branches,
            controls,
            id,
        })
    }
    /// Convenience composition; callers holding the room lock use the two explicit phases.
    pub fn verify(
        self,
        room: Digest32,
        sender: Digest32,
        recipient: Digest32,
        authority: &IndependentAuthority,
        now: u64,
    ) -> Result<VerifiedSenderStatement> {
        self.verify_originals(room, sender, recipient)?
            .verify_authority(authority, now)
    }
}

fn verify_boundary(
    evidence: &mut Artifact,
    boundary: &Boundary,
    room: Digest32,
    epoch: u64,
) -> Result<crate::log::entry::Entry> {
    let terminal = check_source(
        evidence,
        &EntryReference {
            author: boundary.head.binding.author,
            seq: boundary.head.root.leaves,
            hash: boundary.terminal,
        },
        Some(boundary.head.id()),
        room,
        epoch,
    )?;
    if terminal
        .skeleton
        .v2
        .as_ref()
        .is_none_or(|v2| v2.pre_context != boundary.acknowledged)
        || evidence
            .heads
            .get(&boundary.head.id())
            .is_none_or(|head| head.target() != boundary.head)
    {
        return Err(invalid("sender exact terminal/context mismatch"));
    }
    for hash in [boundary.acknowledged, boundary.head.root.frontier] {
        let context = evidence
            .contexts
            .get(&hash)
            .ok_or(pending("Pending: sender boundary context missing"))?;
        if context.hash() != hash || context.room != room || context.scope != LogScope::Public {
            return Err(invalid("sender boundary context binding"));
        }
        context.validate()?;
    }
    Ok(terminal)
}
fn verified_head(evidence: &Artifact, id: &Digest32) -> Result<crate::log::history::VerifiedHead> {
    let head = evidence
        .heads
        .get(id)
        .ok_or(pending("Pending: sender branch head missing"))?;
    let key = evidence
        .keys
        .get(&head.binding.author)
        .ok_or(pending("Pending: sender branch identity missing"))?;
    match head.verify(key, &mut WorkBudget::default())? {
        HistoryStep::Complete(head) => Ok(head),
        _ => Err(pending("Pending: sender signature credit unavailable")),
    }
}
fn check_source(
    evidence: &mut Artifact,
    source: &EntryReference,
    head: Option<Digest32>,
    room: Digest32,
    epoch: u64,
) -> Result<crate::log::entry::Entry> {
    let included = evidence.source(&source.hash)?;
    let entry = evidence
        .sources
        .get(&source.hash)
        .ok_or(pending("Pending: sender original source missing"))?
        .entry
        .clone();
    if entry.skeleton.author_id != source.author
        || entry.skeleton.seq != source.seq
        || entry.entry_hash() != source.hash
        || entry.skeleton.channel_id != room
        || entry.skeleton.epoch != epoch
        || included.binding().scope != LogScope::Public
        || head.is_some_and(|head| included.head_id() != head)
    {
        return Err(invalid("sender original source coordinate/branch"));
    }
    Ok(entry)
}
/// The same bounded typed support rule applies at the grant and its exact initial
/// package. Missing originals grant no coordinate and leave ordinary checks pending.
fn preceding_other_grant(
    evidence: &mut Artifact,
    statement: &SenderStatement,
    context: Digest32,
    before: u64,
    reset: &EntryReference,
) -> Result<Option<EntryReference>> {
    let Some(pre) = evidence.contexts.get(&context) else {
        return Ok(None);
    };
    if pre.hash() != context || pre.room != statement.room || pre.scope != LogScope::Public {
        return Err(invalid("sender preceding grant context binding"));
    }
    let preceding = pre
        .coordinates
        .iter()
        .find(|at| at.author == statement.sender && at.seq > reset.seq && at.seq < before)
        .filter(|at| evidence.sources.contains_key(&at.hash))
        .cloned();
    let Some(at) = preceding else {
        return Ok(None);
    };
    let entry = check_source(
        evidence,
        &at,
        Some(statement.head.head.id()),
        statement.room,
        statement.epoch,
    )?;
    Ok(
        matches!(GovEntry::body_bound_to(&entry), Ok(GovBody::ConsentGrant(grant))
        if grant.body.author_id == statement.sender
            && grant.body.epoch == statement.epoch
            && grant.body.target_id != statement.recipient)
        .then_some(at),
    )
}

/// Optional classification of an exact own predecessor. Missing evidence
/// leaves ordinary verification in place; it cannot invalidate the chat grant.
fn session_context_source(
    evidence: &mut Artifact,
    statement: &SenderStatement,
    entry: &crate::log::entry::Entry,
) -> Result<Option<(EntryReference, SignedEntryKind, crate::log::entry::Entry)>> {
    let Some(v2) = &entry.skeleton.v2 else {
        return Ok(None);
    };
    let Some(context) = evidence.contexts.get(&v2.pre_context) else {
        return Ok(None);
    };
    if context.hash() != v2.pre_context
        || context.room != statement.room
        || context.scope != LogScope::Public
    {
        return Err(invalid("sender Session preceding context binding"));
    }
    let Some(previous) = context
        .coordinates
        .iter()
        .find(|at| at.author == statement.sender && at.seq < entry.skeleton.seq)
        .filter(|at| evidence.sources.contains_key(&at.hash))
        .cloned()
    else {
        return Ok(None);
    };
    let original = check_source(
        evidence,
        &previous,
        Some(statement.head.head.id()),
        statement.room,
        statement.epoch,
    )?;
    if v2.kind == SignedEntryKind::PrivateSupport
        && matches!(
            GovEntry::body_bound_to(&original),
            Ok(GovBody::ConsentGrant(grant))
                if grant.body.author_id == statement.sender
                    && grant.body.target_id != statement.recipient
                    && grant.body.epoch == statement.epoch
        )
    {
        // This exact public predecessor grants someone else, not this
        // recipient. Classify its coordinate only; fold no consent effects.
        return Ok(Some((previous, SignedEntryKind::Governance, original)));
    }
    // Signed kind establishes only that this source is not administrative
    // authority or Read consent. Installation and historical access still need
    // their native original floor, recipient and continuity checks. An empty
    // ContextUpdate is classified by its own kind: its coordinate, never the
    // context it advanced.
    let Some(kind) = original
        .skeleton
        .v2
        .as_ref()
        .map(|v| v.kind)
        .filter(|kind| {
            matches!(
                kind,
                SignedEntryKind::SessionFloor
                    | SignedEntryKind::PrivateSupport
                    | SignedEntryKind::KeyPackage
                    | SignedEntryKind::ContextUpdate
            )
        })
    else {
        return Ok(None);
    };
    Ok(Some((previous, kind, original)))
}

fn original(
    evidence: &mut Artifact,
    statement: &SenderStatement,
    source: &EntryReference,
    owner: Digest32,
) -> Result<GovBody> {
    if source.author != owner {
        return Err(invalid("sender original source owner"));
    }
    let head = (owner == statement.sender).then_some(statement.head.head.id());
    let entry = check_source(evidence, source, head, statement.room, statement.epoch)?;
    GovEntry::body_bound_to(&entry)
}
fn verify_value_sources(evidence: &mut Artifact, s: &SenderStatement) -> Result<()> {
    match &s.value.consent {
        ConsentValue::Absent => {}
        ConsentValue::Grant { source, skdm_ref } => {
            let GovBody::ConsentGrant(grant) = original(evidence, s, source, s.sender)? else {
                return Err(invalid("sender grant source kind"));
            };
            if grant.body.target_id != s.recipient || grant.body.skdm_ref != *skdm_ref {
                return Err(invalid("sender original grant target/key binding"));
            }
        }
        ConsentValue::Denied { source } => {
            verify_revocation(evidence, s, source)?;
        }
    }
    if let Some(source) = &s.value.withdrawal {
        verify_revocation(evidence, s, source)?;
    }
    if let Some(source) = &s.value.reset {
        let GovBody::Presence(presence) = original(evidence, s, source, s.sender)? else {
            return Err(invalid("sender reset source kind"));
        };
        if !presence.body.here || presence.body.epoch != 0 {
            return Err(invalid("sender reset source value"));
        }
    }
    if let Some(source) = &s.value.presence {
        if !matches!(
            original(evidence, s, source, s.sender)?,
            GovBody::Presence(_)
        ) {
            return Err(invalid("sender presence source kind"));
        }
    }
    if let Some(source) = &s.value.termination {
        let entry = check_source(evidence, source, Some(s.head.head.id()), s.room, s.epoch)?;
        if !entry.skeleton.end_of_feed
            || source.hash != s.head.terminal
            || entry
                .skeleton
                .v2
                .as_ref()
                .is_none_or(|v2| v2.kind != SignedEntryKind::Termination)
        {
            return Err(invalid("sender termination source"));
        }
    }
    for (owner, incarnation) in [
        (s.sender, &s.sender_incarnation),
        (s.recipient, &s.recipient_incarnation),
    ] {
        for (source, here) in [
            (&incarnation.presence, true),
            (&incarnation.departure, false),
        ] {
            if let Some(source) = source {
                let GovBody::Presence(presence) = original(evidence, s, source, owner)? else {
                    return Err(invalid("sender incarnation source kind"));
                };
                if presence.body.here != here {
                    return Err(invalid("sender incarnation source value"));
                }
            }
        }
        if let Some(source) = &incarnation.readmission {
            let entry = check_source(evidence, source, None, s.room, s.epoch)?;
            let GovBody::MemberReadmission(readmission) = GovEntry::body_bound_to(&entry)? else {
                return Err(invalid("sender readmission source kind"));
            };
            if readmission.target_id != owner {
                return Err(invalid("sender readmission target"));
            }
        }
    }
    Ok(())
}
fn verify_revocation(
    evidence: &mut Artifact,
    s: &SenderStatement,
    source: &EntryReference,
) -> Result<()> {
    let GovBody::ConsentRevocation(revocation) = original(evidence, s, source, s.sender)? else {
        return Err(invalid("sender denial/withdrawal source kind"));
    };
    if revocation.body.target_id != s.recipient {
        return Err(invalid("sender withdrawal target"));
    }
    Ok(())
}

/// Opaque original-proof receipt. It cannot be minted from peer selectors or local cursors.
pub struct OriginalSenderEvidence {
    artifact: SenderArtifact,
    branches: Vec<ConsistentPrefix>,
    controls: Vec<(EntryReference, SignedEntryKind)>,
    id: Digest32,
}
impl OriginalSenderEvidence {
    /// The signed current value, still awaiting independent authority and local-rights checks.
    pub fn statement(&self) -> &SenderStatement {
        &self.artifact.signed.statement
    }
    /// Original carrier for a later independently authorized exact forward; never reconstructed.
    pub fn artifact(&self) -> &SenderArtifact {
        &self.artifact
    }
    /// After proving that `earlier` is a prefix, a sender who is also an
    /// issuer can account for its own new pair register without requiring
    /// this reader to have replayed that register first. Every counted act
    /// was checked at this exact head by verify_value_sources. An unclassified
    /// control (even one) leaves the ordinary suffix proof mandatory.
    pub(crate) fn covers_pair_suffix(&self, earlier: &Boundary, later: &Boundary) -> bool {
        let statement = self.statement();
        if later != &statement.head
            || earlier.head.binding != later.head.binding
            || earlier.head.root.leaves >= later.head.root.leaves
        {
            return false;
        }
        let mut count = 0;
        for (at, kind) in &self.controls {
            if at.seq <= earlier.head.root.leaves {
                continue;
            }
            let pair = statement.value.consent.source() == Some(at)
                || statement.value.withdrawal.as_ref() == Some(at);
            if !pair && *kind != SignedEntryKind::KeyPackage {
                return false;
            }
            count += 1;
        }
        later
            .head
            .root
            .controls
            .checked_sub(earlier.head.root.controls)
            == Some(count)
    }

    /// Original branch proofs verified while opening this exact artifact.
    pub(crate) fn branches(&self) -> &[ConsistentPrefix] {
        &self.branches
    }
    /// Cheap comparison only. No source loading or signature/inclusion verification occurs here.
    pub fn verify_authority(
        self,
        authority: &IndependentAuthority,
        now: u64,
    ) -> Result<VerifiedSenderStatement> {
        self.verify_authority_with_branches(authority, now, &[])
    }
    /// A full local verifier may supply already verified old-to-current branch receipts.
    /// An offline sender cannot include evidence of an administrative head created later.
    pub fn verify_authority_with_branches(
        self,
        authority: &IndependentAuthority,
        now: u64,
        local_branches: &[ConsistentPrefix],
    ) -> Result<VerifiedSenderStatement> {
        if self.statement().room != authority.room || self.statement().epoch != authority.epoch {
            return Err(invalid("sender independent authority room/epoch"));
        }
        if authority.valid_until != 0 && now >= authority.valid_until {
            return Err(pending("Pending: sender administrative authority expired"));
        }
        self.compare_boundaries(&authority.boundaries, local_branches)?;
        let sender = authority.membership(self.statement().sender)?;
        let recipient = authority.membership(self.statement().recipient)?;
        self.finish(&sender, &recipient)
    }
    /// The FP-4 equivalent, accepting only separately verified FP-2 administrator inputs.
    pub fn verify_portable_authority(
        self,
        authority: &VerifiedAuthority,
    ) -> Result<VerifiedSenderStatement> {
        self.verify_portable_authority_with_branches(authority, &[])
    }

    /// Compare with independently verified ordinary branch extensions as well as
    /// the sender's original receipts. A receipt never establishes membership.
    pub(crate) fn verify_portable_authority_with_branches(
        self,
        authority: &VerifiedAuthority,
        local_branches: &[ConsistentPrefix],
    ) -> Result<VerifiedSenderStatement> {
        self.verify_portable_authority_at(
            authority,
            &authority.statement().boundaries,
            local_branches,
        )
    }

    /// Endpoints are admitted only by the caller's verified complete issuer
    /// intervals; this also permits a since-revoked issuer's exact endpoint.
    pub(crate) fn verify_portable_authority_at(
        self,
        authority: &VerifiedAuthority,
        endpoints: &[Boundary],
        local_branches: &[ConsistentPrefix],
    ) -> Result<VerifiedSenderStatement> {
        if self.statement().room != authority.statement().room
            || self.statement().epoch != authority.statement().epoch
        {
            return Err(invalid("sender portable authority room/epoch"));
        }
        self.compare_boundaries(endpoints, local_branches)?;
        let sender = authority
            .membership(&self.statement().sender)
            .ok_or(pending(
                "Pending: sender administrative membership evidence missing",
            ))?;
        let recipient = authority
            .membership(&self.statement().recipient)
            .ok_or(pending(
                "Pending: recipient administrative membership evidence missing",
            ))?;
        self.finish(sender, recipient)
    }
    fn compare_boundaries(
        &self,
        current: &[Boundary],
        local_branches: &[ConsistentPrefix],
    ) -> Result<()> {
        for required in &self.statement().authority {
            let current = current
                .iter()
                .find(|head| head.head.binding == required.head.binding)
                .ok_or(pending(
                    "Pending: sender administrative issuer boundary missing",
                ))?;
            if current == required {
                continue;
            }
            if current.head.root.leaves <= required.head.root.leaves
                || !self.branches.iter().chain(local_branches).any(|receipt| {
                    receipt.head_id() == current.head.id()
                        && receipt.binding() == required.head.binding
                        && receipt.prefix() == required.head.root
                        && receipt.root() == current.head.root
                })
            {
                return Err(pending(
                    "Pending: sender administrative branch has no compatible extension",
                ));
            }
        }
        Ok(())
    }
    fn finish(
        self,
        sender: &Membership,
        recipient: &Membership,
    ) -> Result<VerifiedSenderStatement> {
        for (membership, incarnation) in [
            (sender, &self.statement().sender_incarnation),
            (recipient, &self.statement().recipient_incarnation),
        ] {
            match membership {
                Membership::Removed(_) => {}
                Membership::Readmitted(cut) if incarnation.readmission.as_ref() == Some(cut) => {}
                Membership::Unrestricted if incarnation.readmission.is_none() => {}
                _ => return Err(pending("Pending: sender membership incarnation changed")),
            }
        }
        let authority = self.statement().authority.clone();
        let administrative_eligibility = match (
            matches!(sender, Membership::Removed(_)),
            matches!(recipient, Membership::Removed(_)),
        ) {
            (false, false) => AdministrativeEligibility::NotExcluded,
            (true, false) => AdministrativeEligibility::SenderRemoved,
            (false, true) => AdministrativeEligibility::RecipientRemoved,
            (true, true) => AdministrativeEligibility::BothRemoved,
        };
        Ok(VerifiedSenderStatement {
            originals: self,
            authority,
            administrative_eligibility,
        })
    }
}

/// Administrative exclusion outcome, never a positive admission or key entitlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdministrativeEligibility {
    /// No signed administrative exclusion; sender consent and local fences still apply.
    NotExcluded,
    /// This proof cannot authorize anything from the sender.
    SenderRemoved,
    /// This proof cannot authorize anything for the recipient.
    RecipientRemoved,
    /// Neither endpoint is eligible under the independent administrative evidence.
    BothRemoved,
}

/// Portable proof only, not permission to display, release/install a key, send or adopt a cut.
pub struct VerifiedSenderStatement {
    originals: OriginalSenderEvidence,
    authority: Vec<Boundary>,
    administrative_eligibility: AdministrativeEligibility,
}
impl VerifiedSenderStatement {
    /// All conclusions remain bound to this exact sender head and recipient.
    pub fn statement(&self) -> &SenderStatement {
        self.originals.statement()
    }
    /// Stable sender-owned identity.
    pub fn id(&self) -> Digest32 {
        self.originals.id
    }
    /// Exact independently checked administrative dependencies.
    pub fn authority(&self) -> &[Boundary] {
        &self.authority
    }
    /// A removed endpoint is explicit and never represented as positive eligibility.
    pub fn administrative_eligibility(&self) -> AdministrativeEligibility {
        self.administrative_eligibility
    }
    /// Preserve verified bytes for later serving under separate live authorization.
    pub fn artifact(&self) -> &SenderArtifact {
        self.originals.artifact()
    }
    /// Original sender-owned controls verified under this statement's exact head.
    pub(crate) fn verified_controls(&self) -> &[(EntryReference, SignedEntryKind)] {
        &self.originals.controls
    }

    /// A current grant must actually acknowledge the recipient's return and
    /// readmission, not merely name the same incarnation in the outer statement.
    pub(crate) fn require_grant_incarnation(&self) -> Result<()> {
        let statement = self.statement();
        let ConsentValue::Grant { source, .. } = &statement.value.consent else {
            return Err(pending("Pending: current sender grant missing"));
        };
        let cuts = [
            statement.recipient_incarnation.presence.as_ref(),
            statement.recipient_incarnation.readmission.as_ref(),
        ];
        if cuts.iter().all(|cut| cut.is_none()) {
            return Ok(());
        }
        let evidence = &self.originals.artifact.evidence;
        let entry = &evidence
            .sources
            .get(&source.hash)
            .ok_or(pending("Pending: original grant source missing"))?
            .entry;
        let pre = entry
            .skeleton
            .v2
            .as_ref()
            .ok_or(invalid("sender grant has no signed preceding context"))?
            .pre_context;
        let context = evidence
            .contexts
            .get(&pre)
            .ok_or(pending("Pending: sender grant preceding context missing"))?;
        if context.hash() != pre
            || context.room != statement.room
            || context.scope != LogScope::Public
        {
            return Err(invalid("sender grant preceding context binding"));
        }
        context.validate()?;
        for cut in cuts.into_iter().flatten() {
            if !context
                .coordinates
                .iter()
                .any(|coordinate| coordinate == cut)
            {
                return Err(pending(
                    "Pending: grant needs exact recipient incarnation ancestry",
                ));
            }
        }
        Ok(())
    }
}

// The room and epoch already belong to the caller's trusted context. Carry only
// the public values needed to reconstruct the library's exact InitialMessage;
// never serialize its cleartext room identifier. No transcript or cryptographic
// input changes: reconstruction precedes the ordinary Session::accept.
fn encode_opening(initial: &InitialMessage) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(5)
        .uint(u64::from(initial.suite_id))
        .uint(initial.signed_prekey_id)
        .bytes(&initial.ik_a)
        .bytes(&initial.ek_a)
        .bytes(&initial.kem_ct);
    e.finish()
}
fn decode_opening(bytes: &[u8], ctx: &JoinContext) -> Result<InitialMessage> {
    let mut d = Decoder::new(bytes);
    if d.array()? != 5 {
        return Err(invalid("sender public opening arity"));
    }
    let suite_id = u16::try_from(d.uint()?).map_err(|_| invalid("sender public opening suite"))?;
    if suite_id != ctx.suite_id {
        return Err(invalid("sender public opening context suite mismatch"));
    }
    let signed_prekey_id = d.uint()?;
    let ik_a = digest(&mut d)?;
    let ek_a = digest(&mut d)?;
    let kem_ct = d
        .bytes()?
        .try_into()
        .map_err(|_| invalid("sender public opening KEM ciphertext"))?;
    d.finish()?;
    Ok(InitialMessage {
        suite_id,
        channel_id: ctx.channel_id,
        epoch: ctx.epoch,
        ik_a,
        ek_a,
        signed_prekey_id,
        one_time_prekey_id: None,
        kem_ct,
    })
}

/// A reusable offline envelope. It uses the existing signed-prekey PQXDH path;
/// it never reserves, consumes, serializes or clones private prekey material.
///
/// The clear opening contains the suite, recipient signed-prekey identifier,
/// initiator public identity-DH key, ephemeral public key and KEM ciphertext.
/// These public values can be correlated with published bundles: this is not an
/// unlinkability claim. Room, sender and recipient identifiers and every signed
/// evidence object are inside the encrypted payload, never copied to its header.
#[derive(Clone, Debug)]
pub struct SealedSenderArtifact {
    initial: Vec<u8>,
    sealed: Vec<u8>,
}
impl SealedSenderArtifact {
    /// Verify the complete published bundle and signed cadence, then select the existing
    /// no-reservation signed-prekey path (prekeys::delivery_bundle, package_save::RenewHello).
    pub fn seal(
        artifact: &SenderArtifact,
        identity_dh: &X25519IdentityKey,
        bundle: &PrekeyBundlePublic,
        ctx: &JoinContext,
        now: u64,
    ) -> Result<Self> {
        let statement = &artifact.signed.statement;
        statement.validate()?;
        if statement.room != ctx.channel_id
            || statement.epoch != ctx.epoch
            || CompositePublicKey::from_bytes(&bundle.root_pub)?.fingerprint()
                != statement.recipient
        {
            return Err(invalid("sender seal room/recipient mismatch"));
        }
        let spent: Vec<_> = bundle
            .one_time_prekey
            .as_ref()
            .map(|key| key.prekey_id)
            .into_iter()
            .collect();
        let bundle = delivery_bundle(bundle, now, &spent, SpentOneTime::SignedPrekey)
            .map_err(|_| pending("Pending: recipient signed prekey bundle unavailable or stale"))?;
        let plaintext = Zeroizing::new(artifact.to_wire()?);
        let (initial, mut session) = Session::initiate(
            identity_dh,
            &bundle,
            &ctx.channel_id,
            ctx.epoch,
            ctx.suite_id,
            ctx.floor,
        )?;
        let sealed = session.encrypt(&plaintext)?.to_wire();
        Ok(Self {
            initial: encode_opening(&initial),
            sealed,
        })
    }
    /// Read the recipient's legitimate held signed prekey only; never consume/persist an OTP.
    /// Opening authenticates the owner's signature; original and live verification stay explicit.
    pub fn open(
        &self,
        ring: &PrekeyRing,
        ctx: &JoinContext,
        sender: Digest32,
        recipient: Digest32,
        now: u64,
    ) -> Result<SenderArtifact> {
        let initial = decode_opening(&self.initial, ctx)?;
        let signed_prekey = ring
            .signed_prekey_for(initial.signed_prekey_id)
            .ok_or(pending(
                "Pending: sender envelope signed prekey no longer held",
            ))?;
        let prekeys = ResponderPrekeys {
            identity_dh_key: ring.identity_dh(),
            signed_prekey,
            one_time_prekey: None,
        };
        let mut session = Session::accept(
            &initial,
            &prekeys,
            &ctx.channel_id,
            ctx.epoch,
            &mut OtpReuseTracker::new(),
            ctx.floor,
        )?;
        let plaintext = Zeroizing::new(session.decrypt(&Message::from_wire(&self.sealed)?, now)?);
        let artifact = SenderArtifact::from_wire(&plaintext)?;
        let statement = &artifact.signed.statement;
        if statement.room != ctx.channel_id
            || statement.epoch != ctx.epoch
            || statement.sender != sender
            || statement.recipient != recipient
        {
            return Err(invalid("sender envelope inner identity mismatch"));
        }
        let key = artifact
            .evidence
            .keys
            .get(&sender)
            .ok_or(pending("Pending: sender envelope identity missing"))?;
        artifact.signed.authenticate(key)?;
        Ok(artifact)
    }
    /// Only recipient-bound ciphertext leaves a node.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(3).uint(2).bytes(&self.initial).bytes(&self.sealed);
        let bytes = frame(StructTag::SealedSenderStatement, &e.finish());
        if bytes.len() > MAX_SEALED_SENDER_BYTES {
            return Err(Error::SizeLimitExceeded("sealed sender artifact"));
        }
        Ok(bytes)
    }
    /// Strict version and finite public opening/ciphertext before any allocation.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SEALED_SENDER_BYTES {
            return Err(Error::SizeLimitExceeded("sealed sender artifact"));
        }
        let framed = parse_frame(bytes)?;
        if framed.tag != StructTag::SealedSenderStatement {
            return Err(invalid("sealed sender tag"));
        }
        let mut d = Decoder::new(framed.body);
        if d.array()? != 3 || d.uint()? != 2 {
            return Err(invalid("sealed sender format"));
        }
        let initial = bounded(&mut d, MAX_INITIAL_BYTES)?.to_vec();
        let sealed = bounded(&mut d, MAX_SEALED_SENDER_BYTES)?.to_vec();
        d.finish()?;
        Ok(Self { initial, sealed })
    }
}
