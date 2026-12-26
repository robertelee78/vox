//! Local, operation-scoped receipts over the exact FP-4 objects. Nothing here
//! changes the history prefix, acknowledges an old body, or supplies a key.

use super::entry_store::{Read, Transaction, View};
use super::fence_store::{active, Records};
use super::{governance, ChannelState, Store};
use crate::atrest::sek::Sek;
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::authority_cut::VerifiedAuthority;
use crate::governance::authority_value::Membership;
use crate::governance::sender_statement::{
    AdministrativeEligibility, ConsentValue, SessionSources, VerifiedSenderStatement,
    MAX_SESSION_SOURCES,
};
use crate::hash::{sha256, sha256_concat, Digest32};
use crate::log::entry::Entry;
use crate::log::history::{
    ControlContext, EntryReference, HeadTarget, LogScope, SignedEntryKind, SignedHead,
    MAX_CONTEXT_AUTHORS, MAX_PAGE_ENTRIES,
};
use crate::node::fence_post::Subject;
use crate::time::Ms;

const MAX_RECORD: usize = 256 * 1024;

use crate::node::sessionstream::current::GenerationSources;

/// A single bounded native-transport operation, not entitlement. Its cursor
/// crosses only authenticated control enumeration and individually admitted
/// floor originals. Query nonces deliberately do not reset this work.
struct SessionRecovery {
    grant: Digest32,
    floor: (u64, u32),
    membership: u64,
    head: HeadTarget,
    source: GenerationSources,
    lower_generation: u64,
    lower: u64,
    checked: u64,
    pending: Option<EntryReference>,
    ready: bool,
    unavailable: bool,
}
impl SessionRecovery {
    fn bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(10)
            .uint(1)
            .bytes(&self.grant)
            .array(2)
            .uint(self.floor.0)
            .uint(u64::from(self.floor.1))
            .uint(self.membership);
        self.head.encode(&mut e);
        self.source.put(&mut e);
        e.uint(self.checked);
        e.array(usize::from(self.pending.is_some()));
        if let Some(at) = &self.pending {
            at.encode(&mut e);
        }
        e.uint(u64::from(self.ready) | (u64::from(self.unavailable) << 1));
        e.array(2).uint(self.lower_generation).uint(self.lower);
        e.finish()
    }
    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 10 || d.uint()? != 1 {
            return Err(invalid());
        }
        let grant = digest(&mut d)?;
        if d.array()? != 2 {
            return Err(invalid());
        }
        let floor = (d.uint()?, u32::try_from(d.uint()?).map_err(|_| invalid())?);
        let membership = d.uint()?;
        let head = HeadTarget::decode(&mut d)?;
        let source = GenerationSources::read(&mut d)?;
        let checked = d.uint()?;
        let pending = match d.array()? {
            0 => None,
            1 => Some(EntryReference::decode(&mut d)?),
            _ => return Err(invalid()),
        };
        let (ready, unavailable) = match d.uint()? {
            0 => (false, false),
            1 => (true, false),
            2 => (false, true),
            3 => (true, true),
            _ => return Err(invalid()),
        };
        if d.array()? != 2 {
            return Err(invalid());
        }
        let lower_generation = d.uint()?;
        let lower = d.uint()?;
        if source.first == 0
            || lower == 0
            || lower > source.first.min(source.own.seq)
            || lower_generation > source.generation
        {
            return Err(invalid());
        }
        d.finish()?;
        Ok(Self {
            grant,
            floor,
            membership,
            head,
            source,
            lower_generation,
            lower,
            checked,
            pending,
            ready,
            unavailable,
        })
    }
    fn load(input: &impl Access, w: &Witness) -> Result<Option<Self>> {
        let Some(bytes) = input.record(&slot(10, &w.grant.sender), MAX_RECORD)? else {
            return Ok(None);
        };
        let work = Self::read(&bytes)?;
        if work.grant != w.grant.grant.hash
            || work.floor != w.grant.floor
            || work.head.binding != w.grant.head.binding
            || work.head.tail_epoch != w.grant.epoch
            || !input.committed(&w.grant.sender, &work.head.id())?
        {
            return Ok(None);
        }
        Ok(Some(work))
    }
    fn floors(&self) -> impl Iterator<Item = EntryReference> + '_ {
        [self.source.own.clone(), self.source.recipient.clone()]
            .into_iter()
            .chain(self.pending.clone())
    }
}

/// The verification worker returns the exact storage inputs it compared. No
/// network-supplied slot or sequence number alone can construct this receipt.
pub(crate) struct Adoption {
    pub(crate) sender: VerifiedSenderStatement,
    pub(crate) authority: VerifiedAuthority,
    pub(crate) manifests: Vec<(Subject, Digest32)>,
    pub(crate) controls: Vec<(EntryReference, SignedEntryKind)>,
    pub(crate) valid_until: u64,
    pub(crate) heads: Vec<(Digest32, Option<Digest32>, u64)>,
    pub(crate) binding: Digest32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) sender: Digest32,
    pub(crate) recipient: Digest32,
    pub(crate) epoch: u64,
    pub(crate) generation: u64,
    pub(crate) iteration: u32,
    previous: Digest32,
    pub(crate) floor: (u64, u32),
    pub(crate) grant: EntryReference,
    pub(crate) skdm_ref: Digest32,
    pub(crate) basis: Digest32,
    pub(crate) head: HeadTarget,
}

/// The exact encrypted initial package authenticated by a live current grant.
/// This receipt carries no log locator and does not admit its source or context.
#[derive(Clone)]
pub(crate) struct CurrentKeySource {
    grant: Grant,
    reference: EntryReference,
    body: crate::node::history_stream::pull::CurrentBody,
}

impl CurrentKeySource {
    pub(crate) fn grant(&self) -> &Grant {
        &self.grant
    }

    pub(crate) fn entry(&self) -> &Entry {
        self.body.entry()
    }

    pub(crate) fn reference(&self) -> &EntryReference {
        &self.reference
    }
}

/// A native v2 package plus its current-only authority and charged original.
pub(crate) struct CurrentInitialPackage {
    source: Box<CurrentKeySource>,
    package: crate::node::keypackage::KeyPackage,
}

impl CurrentInitialPackage {
    pub(crate) fn into_parts(self) -> (Box<CurrentKeySource>, crate::node::keypackage::KeyPackage) {
        (self.source, self.package)
    }
}

fn invalid() -> Error {
    Error::MalformedAtRest("current read witness binding")
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?.try_into().map_err(|_| invalid())
}
pub(super) fn session_recovery_ready(bytes: &[u8]) -> Result<bool> {
    let work = SessionRecovery::read(bytes)?;
    Ok(work.ready && !work.unavailable)
}

pub(super) fn session_recovery_unavailable(bytes: &[u8]) -> Result<bool> {
    Ok(SessionRecovery::read(bytes)?.unavailable)
}

pub(super) fn session_recovery_generation(bytes: &[u8]) -> Result<u64> {
    Ok(SessionRecovery::read(bytes)?.source.generation)
}

pub(super) fn unsupported_session_recovery(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut work = SessionRecovery::read(bytes)?;
    work.unavailable = true;
    Ok(work.bytes())
}

pub(super) fn defer_session_recovery(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut work = SessionRecovery::read(bytes)?;
    work.ready = false;
    Ok(work.bytes())
}

pub(super) fn session_recovery_slot(author: &Digest32) -> [u8; 64] {
    slot(10, author)
}

fn slot(kind: u8, author: &Digest32) -> [u8; 64] {
    let mut key = [0; 64];
    key[0] = kind;
    key[1..33].copy_from_slice(author);
    key
}

pub(crate) fn basis_key(room: &Digest32) -> String {
    format!("room-current-basis/{}", crate::node::link::b32_encode(room))
}

pub(crate) fn service_key(room: &Digest32) -> String {
    format!(
        "room-current-service/{}",
        crate::node::link::b32_encode(room)
    )
}

pub(super) fn inventory_slot(recipient: &Digest32) -> [u8; 64] {
    slot(8, recipient)
}

fn inventory_binding(
    input: &impl Records,
    recipient: &Digest32,
    transfer: Digest32,
) -> Result<Digest32> {
    let stamp = input
        .record(&inventory_slot(recipient), 32)?
        .ok_or_else(invalid)?;
    Ok(sha256_concat(&[
        b"vox/current-issuers/v1",
        &transfer,
        &stamp,
    ]))
}

// Public relay uses the independently established issuer projection, never
// the sender's grant to *this* reader. No payload or sender key is copied.
fn service_record(proof: &Adoption, owner: Digest32, members: &[Digest32]) -> Result<Vec<u8>> {
    let mut e = Encoder::new();
    let s = proof.sender.statement();
    let admin=proof.manifests.iter().find(|(subject,_)|matches!(subject,
        Subject::AuthorityFor{signer,recipient} if *signer==proof.authority.statement().signer && *recipient==s.recipient
    )).ok_or_else(invalid)?;
    e.array(9)
        .uint(1)
        .uint(proof.valid_until)
        .bytes(&owner)
        .bytes(&s.recipient)
        .uint(s.epoch)
        .bytes(&proof.binding);
    e.array(2);
    admin.0.encode(&mut e);
    e.bytes(&admin.1);
    // The worker records the sender first, then all checked issuer endpoints.
    let issuers = proof
        .heads
        .get(1..)
        .filter(|heads| !heads.is_empty())
        .ok_or_else(invalid)?;
    e.array(issuers.len());
    for (author, id, count) in issuers {
        e.array(3)
            .bytes(author)
            .bytes(&id.ok_or_else(invalid)?)
            .uint(*count);
    }
    e.array(members.len());
    for who in members {
        e.array(2).bytes(who);
        match proof.authority.membership(who) {
            Some(Membership::Unrestricted) => {
                e.array(1).uint(1);
            }
            Some(Membership::Removed(_)) => {
                e.array(1).uint(2);
            }
            Some(Membership::Readmitted(cut)) => {
                e.array(2).uint(3);
                cut.encode(&mut e);
            }
            None => {
                e.array(1).uint(0);
            }
        }
    }
    Ok(e.finish())
}

impl Read<'_> {
    pub(crate) fn current_binding(
        &self,
        recipient: &Digest32,
        transfer: Digest32,
    ) -> Result<Digest32> {
        inventory_binding(self, recipient, transfer)
    }

    /// The ordinary verifier may finish while a shortcut is in use. Once
    /// every issuer is independently current, the shortcut must no longer
    /// fence service or prevent learning a later removal/readmission.
    fn service_settled(&self, bytes: &[u8], now: Ms) -> Result<bool> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 9 || d.uint()? != 1 {
            return Err(invalid());
        }
        let _expires = d.uint()?;
        let owner = digest(&mut d)?;
        let _me = digest(&mut d)?;
        let epoch = d.uint()?;
        let _binding = digest(&mut d)?;
        if d.array()? != 2 {
            return Err(invalid());
        }
        let _subject = Subject::decode(&mut d)?;
        let _id = digest(&mut d)?;
        for _ in 0..d.array()? {
            if d.array()? != 3 {
                return Err(invalid());
            }
            let who = digest(&mut d)?;
            let anchor = digest(&mut d)?;
            let _count = d.uint()?;
            let Some(head) = self.target(&who)? else {
                return Ok(false);
            };
            if head.tail_epoch != epoch
                || !self.committed(&who, &anchor)?
                || !self.control_sources_complete(&head.id(), head.root.leaves)?
                || !self.control_effects_complete(&head.id(), head.root.leaves)?
            {
                return Ok(false);
            }
        }
        let Transaction::Snapshot(snapshot) = self.transaction() else {
            unreachable!()
        };
        match governance::View::pinned(snapshot, self.sek(), self.channel(), owner, now.get()) {
            Ok(_) => Ok(true),
            Err(e) if governance::refreshing(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }
    pub(crate) fn service_deadline_active(&self) -> Result<Option<u64>> {
        let Some(bytes) = self.fence_record(&slot(7, self.channel()), MAX_RECORD)? else {
            return Ok(None);
        };
        let mut d = Decoder::new(&bytes);
        if d.array()? != 9 || d.uint()? != 1 {
            return Err(invalid());
        }
        Ok(Some(d.uint()?))
    }
    pub(crate) fn service_deadline(&self) -> Result<u64> {
        Ok(self.service_deadline_active()?.unwrap_or_default())
    }

    pub(crate) fn current_service(
        &self,
        peer: &Digest32,
        entry: Option<&Entry>,
        now: Ms,
    ) -> Result<governance::ContentEligibility> {
        self.current_service_for(peer, entry, now, false)
    }

    fn current_service_for(
        &self,
        peer: &Digest32,
        entry: Option<&Entry>,
        now: Ms,
        unrestricted_only: bool,
    ) -> Result<governance::ContentEligibility> {
        use governance::{
            ContentEligibility::{Eligible, Ineligible, Refreshing},
            RecipientCut,
        };
        let Some(bytes) = self.fence_record(&slot(7, self.channel()), MAX_RECORD)? else {
            return Ok(if unrestricted_only {
                Refreshing
            } else {
                Eligible
            });
        };
        let mut d = Decoder::new(&bytes);
        if d.array()? != 9 || d.uint()? != 1 {
            return Err(invalid());
        }
        let expiry = d.uint()?;
        let owner = digest(&mut d)?;
        let me = digest(&mut d)?;
        let epoch = d.uint()?;
        let binding = digest(&mut d)?;
        if d.array()? != 2 {
            return Err(invalid());
        }
        let subject = Subject::decode(&mut d)?;
        let id = digest(&mut d)?;
        let (nonce, removal) = match self.transaction() {
            Transaction::Batch(batch) => (
                batch.get_meta_prefix(crate::node::trust::TRUST_META_KEY)?,
                governance::removal_generation_in(batch, self.channel())?,
            ),
            Transaction::Snapshot(snapshot) => (
                snapshot.get_meta_prefix(crate::node::trust::TRUST_META_KEY)?,
                snapshot
                    .get_meta_prefix::<8>(&governance::removal_generation_key(self.channel()))?
                    .map(u64::from_be_bytes)
                    .unwrap_or(0),
            ),
        };
        if (expiry != 0 && now.get() >= expiry)
            || !active(self, subject, id)?
            || binding
                != inventory_binding(
                    self,
                    &me,
                    crate::node::history_stream::generation_from_nonce(
                        me,
                        *self.channel(),
                        self.sparse_history_instance(),
                        epoch,
                        nonce,
                        removal,
                    ),
                )?
        {
            return Ok(Refreshing);
        }
        for _ in 0..d.array()? {
            if d.array()? != 3 {
                return Err(invalid());
            }
            let who = digest(&mut d)?;
            let anchor = digest(&mut d)?;
            let count = d.uint()?;
            if !self.committed(&who, &anchor)?
                || self
                    .target(&who)?
                    .is_none_or(|h| h.root.controls != count || h.tail_epoch != epoch)
            {
                return Ok(Refreshing);
            }
        }
        let mut recipient = RecipientCut::Refreshing;
        let mut author = RecipientCut::Refreshing;
        for _ in 0..d.array()? {
            if d.array()? != 2 {
                return Err(invalid());
            }
            let who = digest(&mut d)?;
            let cut = match (d.array()?, d.uint()?) {
                (1, 0) => RecipientCut::Refreshing,
                (1, 1) => RecipientCut::Unrestricted,
                (1, 2) => RecipientCut::Removed,
                (2, 3) => RecipientCut::After(EntryReference::decode(&mut d)?),
                _ => return Err(invalid()),
            };
            if who == *peer {
                recipient = cut;
            } else if entry.is_some_and(|e| e.skeleton.author_id == who) {
                author = cut;
            }
        }
        d.finish()?;
        if unrestricted_only
            && (me != *peer
                || !matches!(recipient, RecipientCut::Unrestricted)
                || !matches!(author, RecipientCut::Unrestricted))
        {
            return Ok(Refreshing);
        }
        match recipient {
            RecipientCut::Removed => return Ok(Ineligible),
            RecipientCut::Refreshing => return Ok(Refreshing),
            _ => {}
        }
        let Some(entry) = entry else {
            return Ok(Eligible);
        };
        if entry.skeleton.author_id != *peer {
            match &author {
                RecipientCut::Removed => return Ok(Ineligible),
                RecipientCut::Refreshing => return Ok(Refreshing),
                RecipientCut::After(at) => {
                    let Some(v) = entry.skeleton.v2.as_ref() else {
                        return Ok(Refreshing);
                    };
                    let Some(pre) = self.history_context(&v.pre_context)? else {
                        return Ok(Refreshing);
                    };
                    if !pre.coordinates.contains(at) {
                        return Ok(Refreshing);
                    }
                }
                RecipientCut::Unrestricted => {}
            }
        }
        if matches!(recipient, RecipientCut::Unrestricted) {
            return Ok(Eligible);
        }
        let view = match match self.transaction() {
            Transaction::Snapshot(snapshot) => {
                governance::View::pinned(snapshot, self.sek(), self.channel(), owner, now.get())
            }
            Transaction::Batch(batch) => {
                governance::View::in_batch(batch, self.sek(), self.channel(), owner, now.get())
            }
        } {
            Ok(view) => view,
            Err(e) if governance::refreshing(&e) => return Ok(Refreshing),
            Err(e) => return Err(e),
        };
        view.body_eligibility_after(&recipient, peer, entry)
    }
}

/// The held slots, the signing generation and the exact committed branches
/// against which this node made its decision. Versions are local sealed data.
pub(crate) struct Witness {
    grant: Grant,
    owner: Digest32,
    expires: u64,
    instance: [u8; 16],
    binding: Digest32,
    manifests: Vec<(Subject, Digest32)>,
    heads: Vec<(Digest32, Digest32, u64)>,
    controls: Vec<(EntryReference, SignedEntryKind)>,
    returns: Vec<EntryReference>,
    // An independently held earlier grant can cover the rotation interval
    // before the same recipient's grant is reissued in the new generation.
    rotation: Option<EntryReference>,
    first_live: u64,
    session: Option<SessionSources>,
    session_package: Option<EntryReference>,
}

impl Witness {
    fn encode(&self) -> Result<Vec<u8>> {
        let g = &self.grant;
        let mut e = Encoder::new();
        e.array(23)
            .uint(3)
            .bytes(&self.owner)
            .bytes(&self.instance)
            .bytes(&self.binding)
            .bytes(&g.recipient)
            .uint(g.generation)
            .uint(u64::from(g.iteration))
            .bytes(&g.previous)
            .uint(g.floor.0)
            .uint(u64::from(g.floor.1));
        g.grant.encode(&mut e);
        e.bytes(&g.skdm_ref).bytes(&g.basis);
        g.head.encode(&mut e);
        e.uint(self.expires)
            .uint(self.first_live)
            .array(self.manifests.len());
        for (subject, id) in &self.manifests {
            e.array(2);
            subject.encode(&mut e);
            e.bytes(id);
        }
        e.array(self.heads.len());
        for (author, head, controls) in &self.heads {
            e.array(3).bytes(author).bytes(head).uint(*controls);
        }
        e.array(self.controls.len());
        for (position, kind) in &self.controls {
            e.array(2);
            position.encode(&mut e);
            e.uint(*kind as u64);
        }
        e.array(self.returns.len());
        for position in &self.returns {
            position.encode(&mut e);
        }
        e.array(usize::from(self.rotation.is_some()));
        if let Some(rotation) = &self.rotation {
            rotation.encode(&mut e);
        }
        e.array(usize::from(self.session.is_some()));
        if let Some(session) = &self.session {
            e.array(3);
            session.support.encode(&mut e);
            e.array(session.floors.len());
            for floor in &session.floors {
                floor.encode(&mut e);
            }
            e.array(usize::from(session.package.is_some()));
            if let Some(package) = &session.package {
                package.encode(&mut e);
            }
        }
        e.array(usize::from(self.session_package.is_some()));
        if let Some(package) = &self.session_package {
            package.encode(&mut e);
        }
        let bytes = e.finish();
        if bytes.len() > MAX_RECORD {
            return Err(Error::SizeLimitExceeded("current read witness"));
        }
        Ok(bytes)
    }

    fn load(read: &impl Records, author: &Digest32) -> Result<Option<Self>> {
        let Some(bytes) = read.record(&slot(4, author), MAX_RECORD)? else {
            return Ok(None);
        };
        let mut d = Decoder::new(&bytes);
        let arity = d.array()?;
        let version = d.uint()?;
        if !matches!((arity, version), (21, 1) | (22, 2) | (23, 3)) {
            return Err(invalid());
        }
        let owner = digest(&mut d)?;
        let instance = d.bytes()?.try_into().map_err(|_| invalid())?;
        let binding = digest(&mut d)?;
        let recipient = digest(&mut d)?;
        let generation = d.uint()?;
        let iteration = u32::try_from(d.uint()?).map_err(|_| invalid())?;
        let previous = digest(&mut d)?;
        let floor = (d.uint()?, u32::try_from(d.uint()?).map_err(|_| invalid())?);
        let grant = EntryReference::decode(&mut d)?;
        let skdm_ref = digest(&mut d)?;
        let basis = digest(&mut d)?;
        let head = HeadTarget::decode(&mut d)?;
        let expires = d.uint()?;
        let first_live = d.uint()?;
        if head.binding.author != *author
            || grant.author != *author
            || head.binding.scope != LogScope::Public
            || grant.seq > head.root.leaves
            || first_live == 0
            || recipient == *author
        {
            return Err(invalid());
        }
        let mut manifests = Vec::new();
        for _ in 0..d.array()? {
            if d.array()? != 2 || manifests.len() > MAX_CONTEXT_AUTHORS {
                return Err(invalid());
            }
            manifests.push((Subject::decode(&mut d)?, digest(&mut d)?));
        }
        let mut heads = Vec::new();
        for _ in 0..d.array()? {
            if d.array()? != 3 || heads.len() > MAX_CONTEXT_AUTHORS {
                return Err(invalid());
            }
            heads.push((digest(&mut d)?, digest(&mut d)?, d.uint()?));
        }
        let mut controls = Vec::new();
        for _ in 0..d.array()? {
            if d.array()? != 2 {
                return Err(invalid());
            }
            controls.push((
                EntryReference::decode(&mut d)?,
                SignedEntryKind::decode(d.uint()?)?,
            ));
        }
        let mut returns = Vec::new();
        for _ in 0..d.array()? {
            returns.push(EntryReference::decode(&mut d)?);
        }
        let rotation = match d.array()? {
            0 => None,
            1 => Some(EntryReference::decode(&mut d)?),
            _ => return Err(invalid()),
        };
        let session = if version == 1 {
            None
        } else {
            match d.array()? {
                0 => None,
                1 => {
                    let arity = d.array()?;
                    if arity != 2 && arity != 3 {
                        return Err(invalid());
                    }
                    let support = EntryReference::decode(&mut d)?;
                    let count = d.array()?;
                    if count >= MAX_SESSION_SOURCES {
                        return Err(invalid());
                    }
                    let mut floors = Vec::with_capacity(count);
                    for _ in 0..count {
                        floors.push(EntryReference::decode(&mut d)?);
                    }
                    let package = if arity == 3 {
                        match d.array()? {
                            0 => None,
                            1 => Some(EntryReference::decode(&mut d)?),
                            _ => return Err(invalid()),
                        }
                    } else {
                        None
                    };
                    Some(SessionSources {
                        support,
                        floors,
                        package,
                    })
                }
                _ => return Err(invalid()),
            }
        };
        let session_package = if version < 3 {
            None
        } else {
            match d.array()? {
                0 => None,
                1 => Some(EntryReference::decode(&mut d)?),
                _ => return Err(invalid()),
            }
        };
        d.finish()?;
        Ok(Some(Self {
            rotation,
            session,
            session_package,
            grant: Grant {
                sender: *author,
                recipient,
                epoch: head.tail_epoch,
                generation,
                iteration,
                previous,
                floor,
                grant,
                skdm_ref,
                basis,
                head,
            },
            owner,
            instance,
            binding,
            expires,
            manifests,
            heads,
            controls,
            returns,
            first_live,
        }))
    }

    fn live(&self, input: &impl Access, now: Ms) -> Result<bool> {
        let g = &self.grant;
        let (tx, sek, room, instance) = input.parts();
        if *room != g.head.binding.room
            || instance != self.instance
            || (self.expires != 0 && now.get() >= self.expires)
        {
            return Ok(false);
        }
        let (nonce, removal) = match tx {
            Transaction::Batch(batch) => (
                batch.get_meta_prefix(crate::node::trust::TRUST_META_KEY)?,
                governance::removal_generation_in(batch, room)?,
            ),
            Transaction::Snapshot(snapshot) => (
                snapshot.get_meta_prefix(crate::node::trust::TRUST_META_KEY)?,
                snapshot
                    .get_meta_prefix::<8>(&governance::removal_generation_key(room))?
                    .map(u64::from_be_bytes)
                    .unwrap_or(0),
            ),
        };
        if inventory_binding(
            input,
            &g.recipient,
            crate::node::history_stream::generation_from_nonce(
                g.recipient,
                *room,
                instance,
                g.epoch,
                nonce,
                removal,
            ),
        )? != self.binding
        {
            return Ok(false);
        }
        for &(subject, id) in &self.manifests {
            if !active(input, subject, id)? {
                return Ok(false);
            }
        }
        for &(author, accepted, controls) in &self.heads {
            let Some(head) = input.target(&author)? else {
                return Ok(false);
            };
            // The captured endpoint was on this exact accepted chain. Every
            // ordinary successor must extend it; a changed control total needs
            // its actual suffix checked, never a numeric extrapolation.
            if head.binding.room != *room
                || head.tail_epoch != g.epoch
                || head.root.controls != controls
                || !input.committed(&author, &accepted)?
            {
                return Ok(false);
            }
        }
        let view = match tx {
            Transaction::Snapshot(snapshot) => {
                governance::View::pinned(snapshot, sek, room, self.owner, now.get())
            }
            Transaction::Batch(batch) => {
                governance::View::in_batch(batch, sek, room, self.owner, now.get())
            }
        };
        let view = match view {
            Ok(v) => v,
            Err(e) if governance::refreshing(&e) => return Ok(false),
            Err(e) => return Err(e),
        };
        if view.is_member_removed(&g.sender)?
            || view.is_member_removed(&g.recipient)?
            || view
                .consent_reset(&g.sender)?
                .is_some_and(|seq| seq >= g.grant.seq)
            || view
                .latest_revocation(&g.sender, &g.recipient)?
                .is_some_and(|(seq, epoch, generation)| {
                    epoch == g.epoch && (seq >= g.grant.seq || generation > g.floor.0)
                })
        {
            return Ok(false);
        }
        Ok(true)
    }
}

fn parked(input: &impl Access, author: &Digest32) -> Result<Option<u64>> {
    if let Some(w) = Witness::load(input, author)? {
        let latest = input.target(author)?.map_or(0, |h| h.root.leaves);
        return Ok(Some(
            w.first_live
                .max(latest.saturating_sub(MAX_PAGE_ENTRIES as u64 - 1)),
        ));
    }
    input
        .record(&slot(9, author), 8)?
        .map(|bytes| {
            Ok(u64::from_be_bytes(
                bytes.as_slice().try_into().map_err(|_| invalid())?,
            ))
        })
        .transpose()
}

trait Access: Records {
    fn parts(&self) -> (Transaction<'_, '_>, &Sek, &Digest32, [u8; 16]);
    fn target(&self, author: &Digest32) -> Result<Option<SignedHead>>;
    fn committed(&self, author: &Digest32, id: &Digest32) -> Result<bool>;
    fn witness(&self, author: &Digest32, now: Ms) -> Result<Option<Witness>>
    where
        Self: Sized,
    {
        let Some(w) = Witness::load(self, author)? else {
            return Ok(None);
        };
        Ok(w.live(self, now)?.then_some(w))
    }
}

impl Access for Read<'_> {
    fn parts(&self) -> (Transaction<'_, '_>, &Sek, &Digest32, [u8; 16]) {
        (
            self.transaction(),
            self.sek(),
            self.channel(),
            self.sparse_history_instance(),
        )
    }
    fn target(&self, author: &Digest32) -> Result<Option<SignedHead>> {
        let Some(state) = self.sparse_author(author, LogScope::Public)? else {
            return Ok(None);
        };
        if state.observed_conflict.is_some() || self.history_termination(author)?.is_some() {
            return Ok(None);
        }
        if let Some(id) = self.history_unresolved_head(author)? {
            if !self.history_head_accepted(
                &id,
                crate::log::history::TreeBinding {
                    room: *self.channel(),
                    author: *author,
                    scope: LogScope::Public,
                },
            )? {
                return Ok(None);
            }
        }
        state
            .committed
            .map(|id| self.history_head(&id))
            .transpose()
            .map(Option::flatten)
    }
    fn committed(&self, author: &Digest32, id: &Digest32) -> Result<bool> {
        self.history_head_committed(
            id,
            crate::log::history::TreeBinding {
                room: *self.channel(),
                author: *author,
                scope: LogScope::Public,
            },
        )
    }
}

impl Access for View<'_, '_> {
    fn parts(&self) -> (Transaction<'_, '_>, &Sek, &Digest32, [u8; 16]) {
        let (tx, sek, room) = self.current_parts();
        (tx, sek, room, self.sparse_history_instance())
    }
    fn target(&self, author: &Digest32) -> Result<Option<SignedHead>> {
        self.current_target(author)
    }
    fn committed(&self, author: &Digest32, id: &Digest32) -> Result<bool> {
        self.current_committed(author, id)
    }
}

impl View<'_, '_> {
    pub(crate) fn current_grant(&self, author: &Digest32, now: Ms) -> Result<Option<Grant>> {
        Ok(self.witness(author, now)?.map(|w| w.grant))
    }
    pub(crate) fn current_session_sources(
        &self,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<(HeadTarget, Vec<EntryReference>)>> {
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        let Some(session) = &w.session else {
            return Ok(None);
        };
        let mut refs: Vec<_> = std::iter::once(session.support.clone())
            .chain(session.floors.iter().cloned())
            .collect();
        if let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| !work.unavailable) {
            refs.extend(work.floors());
        }
        Ok(Some((w.grant.head, refs)))
    }
    pub(crate) fn parked_before(&self, author: &Digest32) -> Result<Option<u64>> {
        parked(self, author)
    }
}

impl Read<'_> {
    pub(crate) fn current_grant(&self, author: &Digest32, now: Ms) -> Result<Option<Grant>> {
        Ok(self.witness(author, now)?.map(|w| w.grant))
    }

    /// Exact original controls, still requiring ordinary sparse admission and effect folding.
    pub(crate) fn current_session_sources(
        &self,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<(HeadTarget, Vec<EntryReference>)>> {
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        let Some(session) = &w.session else {
            return Ok(None);
        };
        let mut refs: Vec<_> = std::iter::once(session.support.clone())
            .chain(session.floors.iter().cloned())
            .collect();
        if let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| !work.unavailable) {
            refs.extend(work.floors());
        }
        Ok(Some((w.grant.head, refs)))
    }

    /// A retained witness, including one awaiting a fresh compatible proof.
    /// The separate archive parked marker survives retirement and is not access state.
    pub(crate) fn has_current_witness(&self, author: &Digest32) -> Result<bool> {
        Ok(Witness::load(self, author)?.is_some())
    }

    /// Operation readiness only: individual floor authorization, continuity and Drive checks
    /// remain the native private-session verifier's responsibility.
    pub(crate) fn current_session_evidence(
        &self,
        author: &Digest32,
        recipient: &Digest32,
        now: Ms,
    ) -> Result<bool> {
        Ok(self
            .current_session_generation(author, recipient, now)?
            .is_some())
    }

    fn current_original_floor(
        &self,
        w: &Witness,
        key: &crate::node::drive::SessionFloorKey,
    ) -> Result<Option<(crate::node::drive::SessionFloorBoundary, u64, Digest32)>> {
        let Some((boundary, seq, hash)) = super::session_projection::floor_index::original_floor(
            self.transaction(),
            self.sek(),
            self.channel(),
            key,
        )?
        else {
            return Ok(None);
        };
        if key.0 == key.1
            && !super::session_projection::floor_index::self_indexed(
                self.transaction(),
                self.sek(),
                self.channel(),
                key,
            )?
        {
            return Ok(None);
        }
        let Some((head, header)) = self.history_validated_header(&key.0, seq)? else {
            return Ok(None);
        };
        if header.entry_hash() != hash
            || header.skeleton.epoch != key.2
            || header.skeleton.v2.as_ref().is_none_or(|v| {
                v.scope != LogScope::Public || v.kind != SignedEntryKind::SessionFloor
            })
            || seq > w.grant.head.root.leaves
            || !self.history_head_committed(&head, w.grant.head.binding)?
        {
            return Ok(None);
        }
        let Some(entry) = self.history_entry(&hash)? else {
            return Ok(None);
        };
        let Some(floor) = entry
            .payload
            .as_deref()
            .and_then(super::session_floor::Floor::read)
        else {
            return Ok(None);
        };
        Ok((floor.room == *self.channel()
            && (floor.author, floor.recipient, floor.epoch, floor.generation) == *key
            && (floor.membership, floor.iteration, floor.first_seq) == boundary)
            .then_some((boundary, seq, hash)))
    }

    /// Authorize one exact original floor for a never-removed pair. This is
    /// the same invariant used for the latest Session originals, applied to
    /// a named historical generation rather than a global governance-source
    /// scan. It proves neither generation completeness nor continuity.
    pub(crate) fn current_session_authorized_floor(
        &self,
        key: &crate::node::drive::SessionFloorKey,
        membership: u64,
        now: Ms,
    ) -> Result<Option<crate::node::drive::SessionFloorBoundary>> {
        let Some((epoch, latest)) = self.current_session_generation(&key.0, &key.1, now)? else {
            return Ok(None);
        };
        if key.2 != epoch || key.3 > latest {
            return Ok(None);
        }
        let Some(w) = self.witness(&key.0, now)? else {
            return Ok(None);
        };
        let own_key = (key.0, key.0, key.2, key.3);
        let Some((_, _, own_hash)) = self.current_original_floor(&w, &own_key)? else {
            return Ok(None);
        };
        let Some((boundary, _, hash)) = self.current_original_floor(&w, key)? else {
            return Ok(None);
        };
        if boundary.0 != membership {
            return Ok(None);
        }
        let view = match self.transaction() {
            Transaction::Snapshot(snapshot) => {
                governance::View::pinned(snapshot, self.sek(), self.channel(), w.owner, now.get())?
            }
            Transaction::Batch(batch) => {
                governance::View::in_batch(batch, self.sek(), self.channel(), w.owner, now.get())?
            }
        };
        if !view.never_removed(&key.0)? || !view.never_removed(&key.1)? {
            return Ok(None);
        }
        for hash in [own_hash, hash] {
            let Some(entry) = self.history_entry(&hash)? else {
                return Ok(None);
            };
            // A negative original always wins. For a never-removed pair
            // strict-past membership is invariant even while an unrelated
            // governance source is still incomplete.
            if view.floor_recipient_eligibility(&entry)?
                == governance::ContentEligibility::Ineligible
            {
                return Ok(None);
            }
        }
        Ok(Some(boundary))
    }

    /// Native continuity cannot infer an absent middle generation from a sparse
    /// FloorSelf subset. A small fully materialized numeric range is cheap;
    /// otherwise only the completed no-omission control operation qualifies it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn current_session_continuity_complete(
        &self,
        author: &Digest32,
        recipient: &Digest32,
        epoch: u64,
        generation: u64,
        membership: u64,
        now: Ms,
    ) -> Result<bool> {
        let Some(latest) = self.current_session_generation(author, recipient, now)? else {
            return Ok(false);
        };
        if latest == (epoch, generation) {
            return Ok(true);
        }
        if epoch != latest.0 || generation > latest.1 {
            return Ok(false);
        }
        let Some(w) = self.witness(author, now)? else {
            return Ok(false);
        };
        if latest.1 - generation < 64 {
            let mut complete = true;
            for at in generation..=latest.1 {
                let own = self.current_original_floor(&w, &(*author, *author, epoch, at))?;
                let target = self.current_original_floor(&w, &(*author, *recipient, epoch, at))?;
                match (own, target) {
                    (Some(((_, _, start), _, _)), Some(((m, from, first), _, _)))
                        if m == membership
                            && (at == generation || (from == 0 && first <= start)) => {}
                    _ => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                return Ok(true);
            }
        }
        Ok(SessionRecovery::load(self, &w)?.is_some_and(|work| {
            work.ready
                && work.membership == membership
                && work.lower_generation <= generation
                && generation <= latest.1
                && work.head.root.controls == w.grant.head.root.controls
                && work.head.root.frontier == w.grant.head.root.frontier
        }))
    }

    pub(crate) fn current_session_recovery_range(
        &self,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<(u64, u64)>> {
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        Ok(SessionRecovery::load(self, &w)?
            .filter(|work| !work.ready && !work.unavailable)
            .map(|work| (work.lower, work.head.root.leaves)))
    }

    /// A ready-to-run local continuation; missing network originals leave the
    /// maintenance owner free. History/source publication supplies the wake.
    pub(crate) fn current_session_recovery_step(
        &self,
        store: &Store,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<(HeadTarget, GenerationSources, u64)>> {
        if self.fence_record(&slot(10, author), MAX_RECORD)?.is_none() {
            return Ok(None);
        }
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| !work.unavailable) else {
            return Ok(None);
        };
        if work.ready {
            let Some(_) = self.current_session_authorized_floor(
                &(
                    *author,
                    w.grant.recipient,
                    w.grant.epoch,
                    work.source.generation,
                ),
                work.membership,
                now,
            )?
            else {
                // Missing exact authority is network/basis work, not a
                // runnable local quantum and never an unsupported verdict.
                return Ok(None);
            };
            let continuity = super::session_projection::floor_index::continuity_prepared(
                store,
                self.sek(),
                self.channel(),
                author,
                &w.grant.recipient,
                work.membership,
            )?;
            if matches!(
                continuity,
                super::session_projection::floor_index::Step::Done(_)
            ) {
                let unsupported = match work.source.package.as_ref() {
                    Some(package) => match self
                        .history_entry(&package.hash)?
                        .filter(|entry| entry.payload.is_some())
                    {
                        Some(entry) => self.current_floor_unsupported(&entry, &w, &work)?,
                        None => false,
                    },
                    None => false,
                };
                if !unsupported {
                    return Ok(None);
                }
            }
        }
        if self
            .controls_covered_from(author, work.lower)?
            .is_none_or(|end| end < work.head.root.leaves)
        {
            return Ok(None);
        }
        if let Some(pending) = &work.pending {
            if super::session_projection::floor_index::source_at(
                self.transaction(),
                self.sek(),
                self.channel(),
                author,
                pending.seq,
            )? != Some(pending.hash)
            {
                let Some(entry) = self
                    .history_entry(&pending.hash)?
                    .filter(|entry| entry.payload.is_some())
                else {
                    return Ok(None);
                };
                if !self.current_floor_unsupported(&entry, &w, &work)? {
                    return Ok(None);
                }
            }
        }
        Ok(Some((work.head, work.source, work.membership)))
    }

    pub(crate) fn current_session_recovery_generation(
        &self,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<u64>> {
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        Ok(SessionRecovery::load(self, &w)?.map(|work| work.source.generation))
    }

    /// A local inability to use the shortcut, not a policy exclusion. Leave
    /// the ordinary key wait dormant so new native facts can retry it.
    pub(crate) fn current_session_recovery_unsupported(
        &self,
        entry: &Entry,
        now: Ms,
    ) -> Result<bool> {
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(false);
        };
        Ok(SessionRecovery::load(self, &w)?.is_some_and(|work| {
            work.unavailable
                && work
                    .source
                    .package
                    .as_ref()
                    .is_some_and(|at| at.seq == entry.skeleton.seq && at.hash == entry.entry_hash())
        }))
    }

    pub(crate) fn current_session_recovery_excluded(
        &self,
        store: &Store,
        entry: &Entry,
        now: Ms,
    ) -> Result<bool> {
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(false);
        };
        let Some(work) =
            SessionRecovery::load(self, &w)?.filter(|work| {
                work.ready
                    && !work.unavailable
                    && work.source.package.as_ref().is_some_and(|at| {
                        at.seq == entry.skeleton.seq && at.hash == entry.entry_hash()
                    })
            })
        else {
            return Ok(false);
        };
        if !self.current_session_continuity_complete(
            &w.grant.sender,
            &w.grant.recipient,
            w.grant.epoch,
            work.source.generation,
            work.membership,
            now,
        )? {
            return Ok(false);
        }
        Ok(
            matches!(super::session_projection::floor_index::continuity_prepared(
            store, self.sek(), self.channel(), &w.grant.sender, &w.grant.recipient,
            work.membership,
        )?, super::session_projection::floor_index::Step::Done(range)
            if !range.is_some_and(|(lo, hi)|
                lo <= (w.grant.epoch, work.source.generation)
                    && (w.grant.epoch, work.source.generation) <= hi)),
        )
    }

    pub(crate) fn current_session_recovery_blocked(
        &self,
        store: &Store,
        entry: &Entry,
        now: Ms,
    ) -> Result<bool> {
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(false);
        };
        let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| {
            work.source
                .package
                .as_ref()
                .is_some_and(|at| at.seq == entry.skeleton.seq && at.hash == entry.entry_hash())
        }) else {
            return Ok(false);
        };
        if work.unavailable
            || !work.ready
            || !self.current_session_continuity_complete(
                &w.grant.sender,
                &w.grant.recipient,
                w.grant.epoch,
                work.source.generation,
                work.membership,
                now,
            )?
        {
            return Ok(true);
        }
        if self
            .current_session_authorized_floor(
                &(
                    w.grant.sender,
                    w.grant.recipient,
                    w.grant.epoch,
                    work.source.generation,
                ),
                work.membership,
                now,
            )?
            .is_none()
        {
            return Ok(true);
        }
        // Do not spend a one-time opening on an unknown or excluded native
        // continuity range. The source operation prepares this off-lock.
        let range = match super::session_projection::floor_index::continuity_prepared(
            store,
            self.sek(),
            self.channel(),
            &w.grant.sender,
            &w.grant.recipient,
            work.membership,
        )?
        .decided()
        {
            Ok(range) => range,
            Err(error) if super::session_projection::floor_index::refreshing(&error) => {
                return Ok(true)
            }
            Err(error) => return Err(error),
        };
        Ok(!range.is_some_and(|(lo, hi)| {
            lo <= (w.grant.epoch, work.source.generation)
                && (w.grant.epoch, work.source.generation) <= hi
        }))
    }

    pub(crate) fn current_session_recovery_target(
        &self,
        entry: &Entry,
        now: Ms,
    ) -> Result<Option<(u64, u64)>> {
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(None);
        };
        Ok(SessionRecovery::load(self, &w)?
            .filter(|work| {
                work.source
                    .package
                    .as_ref()
                    .is_some_and(|at| at.seq == entry.skeleton.seq && at.hash == entry.entry_hash())
            })
            .map(|work| (w.grant.epoch, work.source.generation)))
    }

    /// The historical grant-bound exception is Drive-only. The opened body
    /// and native receiver still have to match this complete binding.
    pub(crate) fn current_session_recovery_expected(
        &self,
        entry: &Entry,
        now: Ms,
    ) -> Result<Option<(u64, u64, u64)>> {
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(None);
        };
        let Some(work) =
            SessionRecovery::load(self, &w)?.filter(|work| {
                work.ready
                    && !work.unavailable
                    && work.source.package.as_ref().is_some_and(|at| {
                        at.seq == entry.skeleton.seq && at.hash == entry.entry_hash()
                    })
            })
        else {
            return Ok(None);
        };
        if entry.skeleton.epoch != w.grant.epoch
            || entry.skeleton.seq > w.grant.head.root.leaves
            || entry.skeleton.v2.as_ref().is_none_or(|v| {
                v.scope != LogScope::Public
                    || v.kind != SignedEntryKind::KeyPackage
                    || v.recipient != Some(w.grant.recipient)
            })
            || !self.current_session_continuity_complete(
                &w.grant.sender,
                &w.grant.recipient,
                w.grant.epoch,
                work.source.generation,
                work.membership,
                now,
            )?
        {
            return Ok(None);
        }
        Ok(Some((
            w.grant.epoch,
            work.source.generation,
            work.membership,
        )))
    }

    /// In-memory result binding for one actual native opening. It carries no
    /// key and becomes stale if this exact operation or live grant changes.
    pub(crate) fn current_session_recovery_opening(
        &self,
        store: &Store,
        entry: &Entry,
        now: Ms,
    ) -> Result<Option<Digest32>> {
        if self
            .current_session_recovery_expected(entry, now)?
            .is_none()
            || self.current_session_recovery_blocked(store, entry, now)?
        {
            return Ok(None);
        }
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(None);
        };
        let Some(work) = SessionRecovery::load(self, &w)? else {
            return Ok(None);
        };
        Ok(Some(sha256_concat(&[
            b"vox/current-native-open-result/v1",
            &w.grant.basis,
            &work.bytes(),
            &entry.entry_hash(),
        ])))
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn current_session_recovery_failed(
        &self,
        store: &Store,
        entry: &Entry,
        opening: Digest32,
        now: Ms,
    ) -> Result<Option<(Grant, Vec<u8>, Vec<u8>)>> {
        if self.current_session_recovery_opening(store, entry, now)? != Some(opening) {
            return Ok(None);
        }
        let Some(w) = self.witness(&entry.skeleton.author_id, now)? else {
            return Ok(None);
        };
        let Some(mut work) = SessionRecovery::load(self, &w)? else {
            return Ok(None);
        };
        let old = work.bytes();
        work.unavailable = true;
        Ok(Some((w.grant, old, work.bytes())))
    }

    /// Exact release locator only. The native installer separately checks its
    /// recipient, body generation, original floor, membership and continuity.
    pub(crate) fn current_session_recovery_package(
        &self,
        entry: &Entry,
        generation: u64,
        membership: u64,
        now: Ms,
    ) -> Result<bool> {
        Ok(self
            .current_session_recovery_expected(entry, now)?
            .is_some_and(|(_, selected, member)| selected == generation && member == membership))
    }

    /// A held original with a known, authenticated control that neither the
    /// ordinary verifier nor this cut can discharge is unsupported here. A
    /// missing body, context or header is still ordinary network work.
    fn current_floor_unsupported(
        &self,
        entry: &Entry,
        w: &Witness,
        work: &SessionRecovery,
    ) -> Result<bool> {
        let Some(header) = entry.skeleton.v2.as_ref() else {
            return Ok(false);
        };
        let Some(context) = self.history_context(&header.pre_context)? else {
            return Ok(false);
        };
        for at in &context.coordinates {
            if self.current_coordinate(at)? {
                continue;
            }
            if at.author == w.grant.sender
                && at.seq >= work.lower
                && at.seq <= work.head.root.leaves
                && self
                    .history_control_header(&at.author, at.seq)?
                    .is_some_and(|header| header.entry_hash() == at.hash)
            {
                return Ok(true);
            }
            // A foreign author with no cut may simply be midway through
            // ordinary source/effect publication. That is never terminal.
            if at.author != w.grant.sender {
                let Some(other) = self.witness(&at.author, wall())? else {
                    continue;
                };
                if self.control_sources_complete(&other.grant.head.id(), at.seq)?
                    && self.control_effects_complete(&other.grant.head.id(), at.seq)?
                {
                    continue;
                }
            }
            if let Some((head, header)) = self.history_validated_header(&at.author, at.seq)? {
                let binding = crate::log::history::TreeBinding {
                    room: *self.channel(),
                    author: at.author,
                    scope: LogScope::Public,
                };
                if header.entry_hash() == at.hash
                    && header
                        .skeleton
                        .v2
                        .as_ref()
                        .is_some_and(|v| v.kind.is_control())
                    && self.history_head_committed(&head, binding)?
                {
                    return Ok(true);
                }
            }
            if let Some(included) = self.history_included_header(&at.author, at.seq)? {
                let binding = included.binding();
                if binding.room == *self.channel()
                    && binding.scope == LogScope::Public
                    && self.history_head_committed(&included.head_id(), binding)?
                    && included.header().entry().entry_hash() == at.hash
                    && included
                        .header()
                        .entry()
                        .skeleton
                        .v2
                        .as_ref()
                        .is_some_and(|v| v.kind.is_control())
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// One native quantum. Returning locators never publishes a floor effect or
    /// advances any ordinary source/effect/receipt prefix.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_current_session_recovery(
        &self,
        author: Digest32,
        membership: u64,
        page_head: HeadTarget,
        sources: &[GenerationSources],
        missing: &[u64],
        unavailable: &[u64],
        now: Ms,
    ) -> Result<Option<Vec<u8>>> {
        let Some(w) = self.witness(&author, now)? else {
            return Ok(None);
        };
        if page_head.binding != w.grant.head.binding
            || page_head.tail_epoch != w.grant.epoch
            || !self.history_head_committed(&page_head.id(), page_head.binding)?
            || sources.len() > crate::node::sessionstream::PAGE_RECORDS
            || sources.iter().any(|source| {
                source.first == 0
                    || [&source.own, &source.recipient]
                        .into_iter()
                        .chain(source.package.as_ref())
                        .any(|at| {
                            at.author != author || at.seq == 0 || at.seq > page_head.root.leaves
                        })
            })
        {
            return Ok(None);
        }
        // The statement can name an authenticated prefix without that exact
        // head having its own local commitment row. Persist the independently
        // committed endpoint, never invent a commitment for that prefix.
        // Equal control count AND frontier restrict this to a content-only
        // extension; the witness still supplies all permission boundaries.
        let Some(endpoint) = self.target(&author)? else {
            return Ok(None);
        };
        let endpoint = endpoint.target();
        if endpoint.binding != w.grant.head.binding
            || endpoint.tail_epoch != w.grant.epoch
            || endpoint.root.leaves < w.grant.head.root.leaves
            || endpoint.root.leaves < page_head.root.leaves
            || endpoint.root.controls != w.grant.head.root.controls
            || endpoint.root.frontier != w.grant.head.root.frontier
            || !self.history_head_committed(&endpoint.id(), endpoint.binding)?
        {
            return Ok(None);
        }
        let Some(latest) = self.current_session_generation(&author, &w.grant.recipient, now)?
        else {
            return Ok(None);
        };
        let old = SessionRecovery::load(self, &w)?.filter(|work| work.membership == membership);
        let mut selected = None;
        for source in sources {
            if old
                .as_ref()
                .is_some_and(|work| work.unavailable && work.source == *source)
            {
                continue;
            }
            if source.generation < latest.1
                && !unavailable.contains(&source.generation)
                && (missing.contains(&source.generation)
                    || !self.current_session_continuity_complete(
                        &author,
                        &w.grant.recipient,
                        w.grant.epoch,
                        source.generation,
                        membership,
                        now,
                    )?)
            {
                selected = Some(source);
                break;
            }
        }
        // A later current page must not overwrite an earlier key still owed.
        let mut work = match old {
            Some(work)
                if !work.unavailable
                    && (!work.ready
                        || (missing.contains(&work.source.generation)
                            && !unavailable.contains(&work.source.generation))
                        || selected
                            .is_some_and(|source| source.generation == work.source.generation)) =>
            {
                work
            }
            previous => {
                let Some(source) = selected else {
                    return Ok(None);
                };
                let floor_start = source.first.min(source.own.seq).min(source.recipient.seq);
                let lower = source
                    .package
                    .as_ref()
                    .map_or(floor_start, |package| floor_start.min(package.seq));
                let mut next = SessionRecovery {
                    grant: w.grant.grant.hash,
                    floor: w.grant.floor,
                    membership,
                    head: endpoint,
                    source: source.clone(),
                    lower_generation: source.generation,
                    lower,
                    checked: lower.saturating_sub(1),
                    pending: None,
                    ready: false,
                    unavailable: false,
                };
                if let Some(previous) = previous.filter(|previous| {
                    previous.ready
                        && previous.lower_generation <= source.generation
                        && previous.lower <= lower
                        && previous.head.root.controls == next.head.root.controls
                        && previous.head.root.frontier == next.head.root.frontier
                }) {
                    // Changing the needed package does not discard an already
                    // proved superset of this generation's floor population.
                    next.lower_generation = previous.lower_generation;
                    next.lower = previous.lower;
                    next.checked = previous.checked;
                    next.ready = true;
                }
                next
            }
        };
        // Same accepted branch: retain completed work, extend only the new
        // control suffix. A fresh ask nonce or refreshed proof is not a reset.
        if endpoint.root.leaves > work.head.root.leaves {
            work.head = endpoint;
            work.ready = false;
        }
        let lo = work.lower;
        let hi = work.head.root.leaves;
        if self
            .controls_covered_from(&author, lo)?
            .is_none_or(|end| end < hi)
        {
            return Ok(Some(work.bytes()));
        }
        for _ in 0..64 {
            let next = self.history_next_control_from(&author, work.checked.saturating_add(1))?;
            let Some(seq) = next.filter(|seq| *seq <= hi) else {
                work.checked = hi;
                work.pending = None;
                work.ready = true;
                break;
            };
            let header = self
                .history_control_header(&author, seq)?
                .ok_or_else(invalid)?;
            if header
                .skeleton
                .v2
                .as_ref()
                .is_some_and(|v| v.kind == SignedEntryKind::SessionFloor)
            {
                let at = EntryReference {
                    author,
                    seq,
                    hash: header.entry_hash(),
                };
                let original = self.history_validated_header(&author, seq)?;
                let entry = self.history_entry(&at.hash)?;
                let indexed = super::session_projection::floor_index::source_at(
                    self.transaction(),
                    self.sek(),
                    self.channel(),
                    &author,
                    seq,
                )?;
                let branch = match &original {
                    Some((head, _)) => self.history_head_committed(head, w.grant.head.binding)?,
                    None => false,
                };
                if indexed != Some(at.hash) {
                    work.unavailable = match entry.as_ref().filter(|entry| entry.payload.is_some())
                    {
                        Some(entry) => self.current_floor_unsupported(entry, &w, &work)?,
                        None => false,
                    };
                    work.pending = (!work.unavailable).then_some(at);
                    work.ready = false;
                    break;
                }
                if !branch
                    || original
                        .as_ref()
                        .is_none_or(|(_, entry)| entry.entry_hash() != at.hash)
                    || entry.as_ref().is_none_or(|entry| {
                        entry
                            .payload
                            .as_deref()
                            .and_then(super::session_floor::Floor::read)
                            .is_none()
                    })
                {
                    // An indexed but unsupported original is a decided local
                    // inability to use this shortcut, not more runnable work.
                    work.unavailable = true;
                    work.ready = false;
                    work.pending = None;
                    break;
                }
            }
            work.pending = None;
            work.checked = seq;
        }
        if work.ready {
            let own = self.current_original_floor(
                &w,
                &(author, author, w.grant.epoch, work.source.generation),
            )?;
            let target = self.current_original_floor(
                &w,
                &(
                    author,
                    w.grant.recipient,
                    w.grant.epoch,
                    work.source.generation,
                ),
            )?;
            let missing = if own.is_none() {
                Some(work.source.own.clone())
            } else if target.is_none() {
                Some(work.source.recipient.clone())
            } else {
                None
            };
            if let Some(at) = missing {
                work.unavailable = super::session_projection::floor_index::source_at(
                    self.transaction(),
                    self.sek(),
                    self.channel(),
                    &author,
                    at.seq,
                )? == Some(at.hash);
                work.pending = (!work.unavailable).then_some(at);
                // A new package target does not revoke a previously proved
                // population below it; target entitlement remains separate.
                if !work.unavailable {
                    work.ready = false;
                }
            } else {
                work.unavailable = own
                    .is_none_or(|((_, _, first), _, _)| first != work.source.first)
                    || target.is_none_or(|((member, _, _), _, _)| member != membership);
            }
            if work.unavailable && work.lower_generation == work.source.generation {
                // This was the lower-bound witness itself, not a later
                // package target inside an independently proved superset.
                work.ready = false;
            }
        }
        if work.ready {
            if let Some(package) = &work.source.package {
                if let Some(entry) = self
                    .history_entry(&package.hash)?
                    .filter(|entry| entry.payload.is_some())
                {
                    work.unavailable |= self.current_floor_unsupported(&entry, &w, &work)?;
                }
            } else if missing.contains(&work.source.generation) {
                work.unavailable = true;
            }
        }
        Ok(Some(work.bytes()))
    }

    pub(crate) fn current_session_recovery_hint(&self, entry: &Entry, w: &Witness) -> Result<bool> {
        let Some(work) = SessionRecovery::load(self, w)?.filter(|work| !work.unavailable) else {
            return Ok(false);
        };
        let hash = entry.entry_hash();
        let selected = work.floors().chain(work.source.package.clone()).any(|at| {
            at.author == entry.skeleton.author_id && at.seq == entry.skeleton.seq && at.hash == hash
        });
        Ok(selected)
    }

    /// Revalidate one previously held generation against its original floor
    /// and this reader's live current access. A signed Current page can record
    /// this binding, but cannot supply a missing receiver or an inferred floor.
    pub(crate) fn current_session_floor_binding(
        &self,
        header: &crate::group::message::MessageHeader,
        recipient: &Digest32,
        membership: u64,
        release: Digest32,
        now: Ms,
    ) -> Result<Option<(crate::node::drive::SessionFloorBoundary, Digest32)>> {
        if !self.current_session_continuity_complete(
            &header.author_id,
            recipient,
            header.epoch,
            header.chain_id,
            membership,
            now,
        )? {
            return Ok(None);
        }
        let Some(w) = self.witness(&header.author_id, now)? else {
            return Ok(None);
        };
        let key = (header.author_id, *recipient, header.epoch, header.chain_id);
        let Some(boundary) = self.current_session_authorized_floor(&key, membership, now)? else {
            return Ok(None);
        };
        let Some((_, _, hash)) = self.current_original_floor(&w, &key)? else {
            return Ok(None);
        };
        if header.iteration < boundary.1 {
            return Ok(None);
        }
        let binding = sha256_concat(&[
            b"vox/current-retained-floor-receipt/v1",
            self.channel(),
            &w.grant.head.root.frontier,
            &w.grant.grant.hash,
            &hash,
            &release,
            &membership.to_be_bytes(),
        ]);
        Ok(Some((boundary, binding)))
    }

    pub(crate) fn current_retained_session_floor(
        &self,
        header: &crate::group::message::MessageHeader,
        recipient: &Digest32,
        membership: u64,
        release: Digest32,
        now: Ms,
    ) -> Result<Option<crate::node::drive::SessionFloorBoundary>> {
        let Some((boundary, binding)) =
            self.current_session_floor_binding(header, recipient, membership, release, now)?
        else {
            return Ok(None);
        };
        let key = (header.author_id, *recipient, header.epoch, header.chain_id);
        Ok(super::session_projection::current_view::remembers_floor(
            self.transaction(),
            self.sek(),
            self.channel(),
            &key,
            &binding,
        )?
        .then_some(boundary))
    }

    /// The only Drive generation the sparse Session shortcut may cover.
    pub(crate) fn current_session_generation(
        &self,
        author: &Digest32,
        recipient: &Digest32,
        now: Ms,
    ) -> Result<Option<(u64, u64)>> {
        let Some(w) = self.witness(author, now)? else {
            return Ok(None);
        };
        if w.grant.recipient != *recipient {
            return Ok(None);
        }
        let Some(session) = &w.session else {
            return Ok(None);
        };
        let tx = self.transaction();
        let control = match tx {
            Transaction::Snapshot(snapshot) => super::session_projection::private_index::control(
                snapshot,
                self.sek(),
                self.channel(),
                author,
            )?,
            Transaction::Batch(batch) => super::session_projection::private_index::control_in(
                batch,
                self.sek(),
                self.channel(),
                author,
            )?,
        };
        if control.support != Some(session.support.hash) {
            return Ok(None);
        }
        let view = match tx {
            Transaction::Snapshot(snapshot) => {
                governance::View::pinned(snapshot, self.sek(), self.channel(), w.owner, now.get())
            }
            Transaction::Batch(batch) => {
                governance::View::in_batch(batch, self.sek(), self.channel(), w.owner, now.get())
            }
        };
        let view = match view {
            Ok(view) => view,
            Err(error) if governance::refreshing(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        // A latest-only inventory cannot prove restoration across older floors.
        if !view.never_removed(author)? || !view.never_removed(recipient)? {
            return Ok(None);
        }
        // The ordinary governance fold may still be behind on an unrelated
        // parent. These originals were independently included under this
        // author's signed head. Require their actual published sparse source
        // on the same accepted branch, never just the folded floor number.
        let original = |at: &EntryReference| -> Result<Option<Entry>> {
            let Some((head, header)) = self.history_validated_header(author, at.seq)? else {
                return Ok(None);
            };
            if header.entry_hash() != at.hash
                || !self.history_head_committed(&head, w.grant.head.binding)?
            {
                return Ok(None);
            }
            self.history_entry(&at.hash)
        };
        let Some(support) = original(&session.support)? else {
            return Ok(None);
        };
        if support.entry_hash() != session.support.hash
            || support.skeleton.seq != session.support.seq
            || support.skeleton.author_id != *author
            || support.payload.as_deref()
                != Some(super::private_session::support_body(self.channel(), author).as_slice())
        {
            return Ok(None);
        }
        let mut latest_self: Option<((u64, u64), Entry)> = None;
        let mut latest_recipient: Option<((u64, u64), Entry)> = None;
        for at in &session.floors {
            if super::session_projection::floor_index::source_at(
                tx,
                self.sek(),
                self.channel(),
                author,
                at.seq,
            )? != Some(at.hash)
            {
                return Ok(None);
            }
            let Some(entry) = original(at)? else {
                return Ok(None);
            };
            let Some(floor) = entry
                .payload
                .as_deref()
                .and_then(super::session_floor::Floor::read)
            else {
                return Ok(None);
            };
            if entry.entry_hash() != at.hash
                || entry.skeleton.author_id != *author
                || entry.skeleton.seq != at.seq
                || floor.room != *self.channel()
                || floor.author != *author
                || floor.epoch != w.grant.epoch
            {
                return Ok(None);
            }
            let key = (*author, floor.recipient, floor.epoch, floor.generation);
            if super::session_projection::floor_index::floor(tx, self.sek(), self.channel(), &key)?
                != Some((floor.membership, floor.iteration, floor.first_seq))
            {
                return Ok(None);
            }
            if floor.recipient == *author
                && !super::session_projection::floor_index::self_indexed(
                    tx,
                    self.sek(),
                    self.channel(),
                    &key,
                )?
            {
                return Ok(None);
            }
            let generation = (floor.epoch, floor.generation);
            let selected = if floor.recipient == *author {
                &mut latest_self
            } else if floor.recipient == *recipient {
                &mut latest_recipient
            } else {
                return Ok(None);
            };
            if selected.as_ref().is_none_or(|(old, _)| generation >= *old) {
                *selected = Some((generation, entry));
            }
        }
        let (Some((generation, own)), Some((target, recipient_floor))) =
            (latest_self, latest_recipient)
        else {
            return Ok(None);
        };
        if generation != target {
            return Ok(None);
        }
        for entry in [&own, &recipient_floor] {
            // For two never-removed parties the strict-past membership
            // decision is invariant. A negative original still wins.
            if view.floor_recipient_eligibility(entry)?
                == governance::ContentEligibility::Ineligible
            {
                return Ok(None);
            }
        }
        Ok(Some(generation))
    }

    pub(crate) fn parked_before(&self, author: &Digest32) -> Result<Option<u64>> {
        parked(self, author)
    }
    pub(super) fn current_window(
        &self,
        author: &Digest32,
        sources: &mut Vec<u64>,
    ) -> Result<(Option<u64>, Option<u64>)> {
        sources.clear();
        let Some(w) = self.witness(author, wall())? else {
            return Ok((None, None));
        };
        if let Some(session) = &w.session {
            sources.push(session.support.seq);
            sources.extend(session.floors.iter().map(|at| at.seq));
            // A Drive release can precede its current floors, below the
            // parked archive window. These exact context-only package
            // locators are scheduling hints, not key authority. The planner
            // also requires this peer's recipient-filtered body listing;
            // native admission and installation still check the recipient.
            sources.extend(w.session_package.as_ref().map(|at| at.seq));
            if let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| !work.unavailable) {
                sources.extend(work.floors().map(|at| at.seq));
                sources.extend(work.source.package.as_ref().map(|at| at.seq));
            }
        }
        let package = w.controls.iter().find_map(|(at, kind)| {
            (*kind == SignedEntryKind::KeyPackage
                && at.hash == w.grant.previous
                && at.author == *author
                && at.seq.checked_add(1) == Some(w.grant.grant.seq))
            .then_some(at.seq)
        });
        Ok((Some(w.grant.head.root.leaves), package))
    }

    pub(crate) fn current_coordinate(&self, coordinate: &EntryReference) -> Result<bool> {
        if let Some((head, entry)) =
            self.history_validated_header(&coordinate.author, coordinate.seq)?
        {
            if entry.entry_hash() != coordinate.hash
                || !entry
                    .skeleton
                    .v2
                    .as_ref()
                    .is_some_and(|v| v.kind.is_control())
            {
                return Ok(false);
            }
            if self.control_sources_complete(&head, coordinate.seq)?
                && self.control_effects_complete(&head, coordinate.seq)?
            {
                return Ok(true);
            }
        }
        let Some(w) = self.witness(&coordinate.author, wall())? else {
            return Ok(false);
        };
        if w.controls.iter().any(|(at, kind)| {
            at == coordinate && kind.is_control() && *kind != SignedEntryKind::Termination
        }) {
            return Ok(true);
        }
        let Some(work) = SessionRecovery::load(self, &w)?.filter(|work| !work.unavailable) else {
            return Ok(false);
        };
        // At most one own predecessor per exact signed original, just as
        // in the bounded sender statement. Never follow a predecessor's
        // context recursively or classify administrative authority here.
        let mut predecessor = false;
        if coordinate.seq < work.lower {
            for source in [&work.source.own, &work.source.recipient]
                .into_iter()
                .chain(work.source.package.as_ref())
            {
                if coordinate.seq >= source.seq || source.seq > work.head.root.leaves {
                    continue;
                }
                let Some(included) = self.history_included_header(&source.author, source.seq)?
                else {
                    continue;
                };
                let entry = included.header().entry();
                let Some(header) = entry.skeleton.v2.as_ref() else {
                    continue;
                };
                let package = work.source.package.as_ref() == Some(source);
                if entry.entry_hash() != source.hash
                    || entry.skeleton.epoch != w.grant.epoch
                    || header.scope != LogScope::Public
                    || header.kind
                        != if package {
                            SignedEntryKind::KeyPackage
                        } else {
                            SignedEntryKind::SessionFloor
                        }
                    || header.recipient != package.then_some(w.grant.recipient)
                    || !self.history_head_committed(&included.head_id(), w.grant.head.binding)?
                {
                    continue;
                }
                let Some(context) = self.history_context(&header.pre_context)? else {
                    continue;
                };
                if context.hash() == header.pre_context
                    && context.room == *self.channel()
                    && context.scope == LogScope::Public
                    && context
                        .coordinates
                        .iter()
                        .find(|at| at.author == source.author)
                        == Some(coordinate)
                {
                    predecessor = true;
                    break;
                }
            }
        }
        // No other coordinate outside the operation's exact interval is
        // classified; bodies and governing controls remain ordinary work.
        if (!predecessor && coordinate.seq < work.lower) || coordinate.seq > work.head.root.leaves {
            return Ok(false);
        }
        let included = self.history_included_header(&coordinate.author, coordinate.seq)?;
        if let Some(included) = included {
            if self.history_head_committed(&included.head_id(), w.grant.head.binding)? {
                let entry = included.header().entry();
                if entry.entry_hash() == coordinate.hash
                    && entry.skeleton.v2.as_ref().is_some_and(|v| {
                        matches!(
                            v.kind,
                            SignedEntryKind::SessionFloor
                                | SignedEntryKind::PrivateSupport
                                | SignedEntryKind::KeyPackage
                        )
                    })
                {
                    return Ok(true);
                }
            }
        }
        if predecessor
            || self
                .controls_covered_from(&coordinate.author, coordinate.seq)?
                .is_none()
        {
            return Ok(false);
        }
        Ok(self
            .history_control_header(&coordinate.author, coordinate.seq)?
            .is_some_and(|entry| {
                entry.entry_hash() == coordinate.hash
                    && entry.skeleton.v2.as_ref().is_some_and(|v| {
                        matches!(
                            v.kind,
                            SignedEntryKind::SessionFloor
                                | SignedEntryKind::PrivateSupport
                                | SignedEntryKind::KeyPackage
                        )
                    })
            }))
    }

    pub(crate) fn current_reference(&self, hash: &Digest32) -> Result<Option<EntryReference>> {
        let Some(bytes) = self.fence_record(&slot(6, hash), 128)? else {
            return Ok(None);
        };
        let mut d = Decoder::new(&bytes);
        let r = EntryReference::decode(&mut d)?;
        d.finish()?;
        if r.hash != *hash {
            return Err(invalid());
        }
        Ok(self.current_coordinate(&r)?.then_some(r))
    }

    fn current_frontier(&self, author: &Digest32) -> Result<Option<ControlContext>> {
        let Some(w) = self.witness(author, wall())? else {
            return Ok(None);
        };
        let bytes = self
            .fence_record(&slot(5, author), MAX_RECORD)?
            .ok_or_else(invalid)?;
        let context = ControlContext::from_wire(&bytes)?;
        if context.hash() != w.grant.head.root.frontier
            || context.room != *self.channel()
            || context.scope != LogScope::Public
        {
            return Err(invalid());
        }
        Ok(Some(context))
    }

    pub(crate) fn current_writer_frontiers(&self) -> Result<Vec<ControlContext>> {
        let mut frontiers = Vec::new();
        let Transaction::Snapshot(snapshot) = self.transaction() else {
            unreachable!()
        };
        if snapshot
            .get_meta_prefix::<32>(&basis_key(self.channel()))?
            .is_none()
        {
            return Ok(frontiers);
        }
        let mut after = None;
        while let Some((author, _)) = self.history_author_after(after)? {
            after = Some(author);
            if let Some(frontier) = self.current_frontier(&author)? {
                frontiers.push(frontier);
            } else if Witness::load(self, &author)?.is_some() {
                let head = self
                    .target(&author)?
                    .ok_or(Error::Profile(governance::REFRESHING))?;
                if !self.control_sources_complete(&head.id(), head.root.leaves)?
                    || !self.control_effects_complete(&head.id(), head.root.leaves)?
                {
                    return Err(Error::Profile(governance::REFRESHING));
                }
            }
        }
        Ok(frontiers)
    }

    fn operation(&self, entry: &Entry, now: Ms) -> Result<Option<Witness>> {
        let s = &entry.skeleton;
        let Some(v2) = &s.v2 else {
            return Ok(None);
        };
        if v2.scope != LogScope::Public
            || s.channel_id != *self.channel()
            || !matches!(
                v2.kind,
                SignedEntryKind::Content
                    | SignedEntryKind::KeyPackage
                    | SignedEntryKind::ContextUpdate
                    | SignedEntryKind::SessionFloor
                    | SignedEntryKind::PrivateSupport
            )
        {
            return Ok(None);
        }
        let Some(w) = self.witness(&s.author_id, now)? else {
            return Ok(None);
        };
        let g = &w.grant;
        if g.epoch != s.epoch
            || (v2.kind == SignedEntryKind::KeyPackage && v2.recipient != Some(g.recipient))
        {
            return Ok(None);
        }
        if matches!(
            v2.kind,
            SignedEntryKind::SessionFloor | SignedEntryKind::PrivateSupport
        ) {
            let exact = self.current_session_recovery_hint(entry, &w)?
                || w.session.as_ref().is_some_and(|session| {
                    let at = EntryReference {
                        author: s.author_id,
                        seq: s.seq,
                        hash: entry.entry_hash(),
                    };
                    match v2.kind {
                        SignedEntryKind::PrivateSupport => session.support == at,
                        SignedEntryKind::SessionFloor => session.floors.contains(&at),
                        _ => false,
                    }
                });
            return Ok(exact.then_some(w));
        }
        let initial = v2.kind == SignedEntryKind::KeyPackage
            && s.seq.checked_add(1) == Some(g.grant.seq)
            && entry.entry_hash() == g.previous;
        let rotating = v2.kind == SignedEntryKind::Content
            && s.seq < g.grant.seq
            && w.rotation.as_ref().is_some_and(|cut| s.seq > cut.seq);
        let recovery_package = v2.kind == SignedEntryKind::KeyPackage
            && self
                .current_session_recovery_expected(entry, now)?
                .is_some();
        let session_package = v2.kind == SignedEntryKind::KeyPackage
            && (recovery_package
                || w.session_package.as_ref().is_some_and(|at| {
                    at.author == s.author_id && at.seq == s.seq && at.hash == entry.entry_hash()
                }));
        if !initial
            && ((!rotating && !recovery_package && s.seq <= g.grant.seq)
                || (!session_package && s.seq < w.first_live))
        {
            return Ok(None);
        }
        let Some(pre) = self.history_context(&v2.pre_context)? else {
            return Ok(None);
        };
        if pre.room != s.channel_id || pre.scope != v2.scope || pre.hash() != v2.pre_context {
            return Err(invalid());
        }
        if !initial && !recovery_package {
            let Some(own) = pre.coordinates.iter().find(|r| r.author == g.sender) else {
                return Ok(None);
            };
            let allowed = if rotating {
                w.rotation.as_ref().is_some_and(|reset| {
                    own == reset
                        || (own.seq > reset.seq
                            && own.seq < s.seq
                            && w.controls
                                .iter()
                                .any(|(r, kind)| r == own && *kind == SignedEntryKind::Governance))
                })
            } else {
                own.seq >= g.grant.seq
                    && w.controls
                        .iter()
                        .any(|(r, kind)| r == own && kind.is_control())
            };
            if !allowed {
                return Ok(None);
            }
        }
        for cut in &w.returns {
            let Some(at) = pre.coordinates.iter().find(|r| r.author == cut.author) else {
                return Ok(None);
            };
            if at != cut
                && (at.seq <= cut.seq
                    || !self.current_coordinate(at)?
                    || !self.current_coordinate(cut)?)
            {
                return Ok(None);
            }
        }
        Ok(Some(w))
    }

    pub(crate) fn current_parent(
        &self,
        entry: &Entry,
        parent: &governance::SparseParent,
    ) -> Result<bool> {
        let Some(w) = self.operation(entry, wall())? else {
            return Ok(false);
        };
        let header = parent.header();
        if header.skeleton.author_id != w.grant.sender {
            // A floor or key release may also name a different member's
            // message as a parent. Only that member's own live witness can
            // establish its prefix. The ordinary validator still checks
            // inclusion, the parent link and every frontier coordinate.
            let Some(other) = self.witness(&header.skeleton.author_id, wall())? else {
                return Ok(false);
            };
            let anchor = &other.grant.head;
            let prefix = parent.prefix();
            return Ok(header.skeleton.epoch == other.grant.epoch
                && prefix.leaves == header.skeleton.seq
                && self.history_head_committed(&parent.head_id(), anchor.binding)?
                && (prefix == anchor.root
                    || (prefix.leaves > anchor.root.leaves
                        && prefix.controls == anchor.root.controls
                        && prefix.frontier == anchor.root.frontier)));
        }
        if header.entry_hash() != entry.skeleton.prev_hash
            || header.skeleton.seq.checked_add(1) != Some(entry.skeleton.seq)
        {
            return Ok(false);
        }
        let prefix = parent.prefix();
        if prefix.leaves != header.skeleton.seq
            || !self.history_head_committed(&parent.head_id(), w.grant.head.binding)?
        {
            return Ok(false);
        }
        let recovery_hint = self.current_session_recovery_hint(entry, &w)?;
        if entry.skeleton.v2.as_ref().is_some_and(|v| {
            matches!(
                v.kind,
                SignedEntryKind::SessionFloor | SignedEntryKind::PrivateSupport
            ) || (v.kind == SignedEntryKind::KeyPackage
                && v.recipient == Some(w.grant.recipient)
                && (recovery_hint
                    || w.session_package.as_ref().is_some_and(|at| {
                        at.author == entry.skeleton.author_id
                            && at.seq == entry.skeleton.seq
                            && at.hash == entry.entry_hash()
                    })))
        }) {
            return Ok(prefix.leaves < w.grant.head.root.leaves);
        }
        if entry.entry_hash() == w.grant.previous
            && entry.skeleton.seq.checked_add(1) == Some(w.grant.grant.seq)
        {
            return Ok(true);
        }
        if entry.skeleton.seq < w.grant.grant.seq
            && entry.skeleton.v2.as_ref().is_some_and(|v| {
                v.kind == SignedEntryKind::Content && v.pre_context == prefix.frontier
            })
        {
            return Ok(w
                .rotation
                .as_ref()
                .is_some_and(|at| prefix.leaves >= at.seq));
        }
        if prefix.leaves == w.grant.head.root.leaves {
            return Ok(prefix == w.grant.head.root);
        }
        if prefix.leaves > w.grant.head.root.leaves {
            if prefix.controls == w.grant.head.root.controls {
                return Ok(true);
            }
            let Some(context) = self.history_context(&prefix.frontier)? else {
                return Ok(false);
            };
            let Some(tip) = context
                .coordinates
                .iter()
                .find(|r| r.author == w.grant.sender)
            else {
                return Ok(false);
            };
            return Ok(w.controls.iter().any(|(at, kind)| {
                at == tip && kind.is_control() && at.seq > w.grant.head.root.leaves
            }));
        }
        // The parent and grant are both authenticated on the selected branch.
        // Earlier content is never admitted merely because it is below a cut.
        Ok(prefix.leaves >= w.grant.grant.seq && prefix.frontier == w.grant.head.root.frontier)
    }

    /// Continuity of a dominated parent coordinate, not its authority or
    /// effects. The later endpoint is exact in this operation's live witness.
    pub(crate) fn current_continuity(
        &self,
        entry: &Entry,
        earlier: &EntryReference,
        later: &EntryReference,
    ) -> Result<bool> {
        let Some(w) = self.operation(entry, wall())? else {
            return Ok(false);
        };
        if earlier.author != w.grant.sender
            || later.author != earlier.author
            || earlier.seq >= later.seq
            || later.seq > w.grant.head.root.leaves
            || !w.controls.iter().any(|(at, kind)| {
                at == later && kind.is_control() && *kind != SignedEntryKind::Termination
            })
        {
            return Ok(false);
        }
        let Some(included) = self.history_included_header(&earlier.author, earlier.seq)? else {
            return Ok(false);
        };
        let header = included.header().entry();
        Ok(header.entry_hash() == earlier.hash
            && header.skeleton.channel_id == *self.channel()
            && header.skeleton.author_id == earlier.author
            && header.skeleton.seq == earlier.seq
            && header.skeleton.epoch == w.grant.epoch
            && header.skeleton.v2.as_ref().is_some_and(|v| {
                v.scope == LogScope::Public
                    && v.kind.is_control()
                    && v.kind != SignedEntryKind::Termination
            })
            && self.history_head_committed(&included.head_id(), w.grant.head.binding)?)
    }

    pub(crate) fn current_dependency(
        &self,
        entry: &Entry,
        coordinate: &EntryReference,
    ) -> Result<bool> {
        let now = wall();
        let Some(witness) = self.operation(entry, now)? else {
            return Ok(false);
        };
        if self.current_coordinate(coordinate)? {
            return Ok(true);
        }
        self.current_chat_dependency(entry, coordinate, &witness, now)
    }

    /// FP-2 proves neither principal has an administrative cut; FP-3 owns this
    /// author's recipient state. A foreign prefix cannot change that chat relation.
    /// Inclusion proves only the exact coordinate, never prefix completeness.
    fn current_chat_dependency(
        &self,
        entry: &Entry,
        coordinate: &EntryReference,
        witness: &Witness,
        now: Ms,
    ) -> Result<bool> {
        let grant = &witness.grant;
        // Effect evaluation uses the published Header object. It must judge the
        // same bound body as admission, never grant a stop from a bodyless header.
        let published = if entry.payload.is_none() {
            self.history_entry(&entry.entry_hash())?
        } else {
            None
        };
        let entry = published.as_ref().unwrap_or(entry);
        if !entry
            .skeleton
            .v2
            .as_ref()
            .is_some_and(|v2| v2.kind == SignedEntryKind::Content && v2.scope == LogScope::Public)
            || entry.skeleton.seq <= grant.grant.seq
            || coordinate.author == grant.sender
            || !witness.returns.is_empty()
            || !self.current_chat_body(entry, grant)
            || self.current_service_for(&grant.recipient, Some(entry), now, true)?
                != governance::ContentEligibility::Eligible
        {
            return Ok(false);
        }
        let Some(foreign) = self.witness(&coordinate.author, now)? else {
            return Ok(false);
        };
        if foreign.grant.epoch != grant.epoch || coordinate.seq > foreign.grant.head.root.leaves {
            return Ok(false);
        }
        // target() refuses observed conflicts, termination and unresolved branches.
        let Some(target) = self.target(&coordinate.author)? else {
            return Ok(false);
        };
        if target.root.leaves < coordinate.seq
            || !self.history_head_committed(&target.id(), foreign.grant.head.binding)?
        {
            return Ok(false);
        }
        let included = self.history_included_header(&coordinate.author, coordinate.seq)?;
        let enumerated = if included.is_none() {
            self.history_control_header(&coordinate.author, coordinate.seq)?
        } else {
            None
        };
        let control = match included.as_ref() {
            Some(included) => {
                if !self.history_head_committed(&included.head_id(), foreign.grant.head.binding)? {
                    return Ok(false);
                }
                included.header().entry()
            }
            None => match enumerated.as_ref() {
                Some(control) => control,
                None => return Ok(false),
            },
        };
        Ok(control.skeleton.channel_id == *self.channel()
            && control.skeleton.author_id == coordinate.author
            && control.skeleton.seq == coordinate.seq
            && control.skeleton.epoch == grant.epoch
            && control.entry_hash() == coordinate.hash
            && control.skeleton.v2.as_ref().is_some_and(|v2| {
                v2.scope == LogScope::Public
                    && v2.kind.is_control()
                    && v2.kind != SignedEntryKind::Termination
            }))
    }

    fn current_chat_body(&self, entry: &Entry, grant: &Grant) -> bool {
        let Some(payload) = entry.payload.as_deref() else {
            return false;
        };
        if entry.skeleton.payload_len != payload.len() as u64
            || entry.skeleton.payload_hash != sha256(payload)
        {
            return false;
        }
        let Ok(header) = crate::group::GroupMessage::header_from_wire(payload) else {
            return false;
        };
        header.channel_id == *self.channel()
            && header.epoch == grant.epoch
            && header.author_id == grant.sender
            && header.chain_id == grant.generation
            && (header.chain_id, header.iteration) >= (grant.floor.0, u64::from(grant.floor.1))
    }

    /// Authorize only the initial chat-key delivery named by the current grant.
    /// The verified reference came from FP-3 signature and inclusion checks.
    /// Ordinary source admission, its predecessor and display remain separate.
    pub(crate) fn current_initial_package(
        &self,
        body: crate::node::history_stream::pull::CurrentBody,
        recipient: Digest32,
        now: Ms,
    ) -> Result<Option<CurrentInitialPackage>> {
        let entry = body.entry();
        let skeleton = &entry.skeleton;
        let Some(v2) = &skeleton.v2 else {
            return Ok(None);
        };
        if v2.kind != SignedEntryKind::KeyPackage
            || v2.recipient != Some(recipient)
            || v2.scope != LogScope::Public
            || skeleton.channel_id != *self.channel()
        {
            return Ok(None);
        }
        let reference = EntryReference {
            author: skeleton.author_id,
            seq: skeleton.seq,
            hash: entry.entry_hash(),
        };
        let initial = |witness: &Witness| {
            let grant = &witness.grant;
            grant.sender == skeleton.author_id
                && grant.recipient == recipient
                && grant.epoch == skeleton.epoch
                && skeleton.seq.checked_add(1) == Some(grant.grant.seq)
                && reference.hash == grant.previous
                && witness
                    .controls
                    .iter()
                    .any(|(at, kind)| at == &reference && *kind == SignedEntryKind::KeyPackage)
        };
        let witness = match self.operation(entry, now)? {
            Some(witness) => witness,
            None => {
                // A matching stored reference is discovery only. Retry only while its
                // witness is not live; a live witness's context/return-cut refusal must
                // release the ordinary route rather than park it on every publication.
                if self.witness(&skeleton.author_id, now)?.is_none()
                    && Witness::load(self, &skeleton.author_id)?
                        .as_ref()
                        .is_some_and(initial)
                {
                    return Err(Error::Profile(governance::REFRESHING));
                }
                return Ok(None);
            }
        };
        if !initial(&witness) {
            return Ok(None);
        }
        let Some(payload) = entry.payload.as_deref() else {
            return Ok(None);
        };
        if skeleton.payload_len != payload.len() as u64 || skeleton.payload_hash != sha256(payload)
        {
            return Ok(None);
        }
        let Ok(package) = crate::node::keypackage::KeyPackage::from_wire(payload) else {
            return Ok(None);
        };
        if !package.opens() || package.recipient != recipient {
            return Ok(None);
        }
        Ok(Some(CurrentInitialPackage {
            source: Box::new(CurrentKeySource {
                grant: witness.grant,
                reference,
                body,
            }),
            package,
        }))
    }

    pub(crate) fn current_body(&self, entry: &Entry, now: Ms) -> Result<Option<Grant>> {
        let Some(w) = self.operation(entry, now)? else {
            return Ok(None);
        };
        let g = w.grant;
        let s = &entry.skeleton;
        let Some((head, accepted)) = self.history_validated_header(&s.author_id, s.seq)? else {
            return Ok(None);
        };
        if accepted.entry_hash() != entry.entry_hash()
            || !self.history_head_committed(&head, g.head.binding)?
        {
            return Ok(None);
        }
        let Some(v2) = &s.v2 else {
            return Ok(None);
        };
        if entry.payload.is_none() {
            return Ok(None);
        }
        match v2.kind {
            SignedEntryKind::Content => {
                if !self.current_chat_body(entry, &g) {
                    return Ok(None);
                }
            }
            SignedEntryKind::KeyPackage if v2.recipient == Some(g.recipient) => {}
            _ => return Ok(None),
        }
        Ok(Some(g))
    }
}

pub(super) fn wall() -> Ms {
    Ms(crate::transport::quic::unix_now_ms())
}

impl ChannelState {
    /// Discovery may use one verified remote author without claiming that
    /// the room's other Session control frontiers are complete.
    pub(crate) fn current_session_bootstrap_ready(
        &self,
        store: &Store,
        missing: Digest32,
        now: Ms,
    ) -> Result<bool> {
        let me = self.me();
        if missing == me {
            return Ok(false);
        }
        let read = self.history_read(store)?;
        let mut previous = None;
        for (author, _) in self.drive.receivers.keys() {
            if *author == me || *author == missing || previous == Some(author) {
                continue;
            }
            previous = Some(author);
            if read.current_session_evidence(author, &me, now)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn current_session_recovery_owed(&self, store: &Store) -> Result<bool> {
        let read = self.history_read(store)?;
        for author in self.authors.keys() {
            if read
                .current_session_recovery_step(store, author, wall())?
                .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn retire_settled_access(&mut self, store: &Store, now: Ms) -> Result<bool> {
        let key = basis_key(&self.channel_id);
        let Some(basis) = store.get_meta_prefix::<32>(&key)? else {
            return Ok(false);
        };
        let read = self.history_read(store)?;
        let service = slot(7, &self.channel_id);
        let Some(bytes) = read.fence_record(&service, MAX_RECORD)? else {
            return Ok(false);
        };
        if !read.service_settled(&bytes, now)? {
            return Ok(false);
        }
        let mut settled = Vec::new();
        let mut after = None;
        while let Some((author, _)) = read.history_author_after(after)? {
            after = Some(author);
            if let Some(w) = Witness::load(&read, &author)? {
                // A proven splitter can never complete the withheld branch.
                // Its permanent ordinary exclusion supersedes the read shortcut.
                if !self.dag.is_frozen(&author) {
                    if !read.history_control_ready(&author, LogScope::Public)? {
                        return Ok(false);
                    }
                    let Some(head) = read.target(&author)? else {
                        return Ok(false);
                    };
                    if !read.control_sources_complete(&head.id(), head.root.leaves)? {
                        return Ok(false);
                    }
                }
                let first = read.parked_before(&author)?.unwrap_or(w.first_live);
                settled.push((author, w, first));
            }
        }
        drop(read);
        let next = sha256_concat(&[b"vox/current-settled/v1", &basis]);
        self.fence_write(store, |write, _| {
            write.fence_guard(|batch| {
                if batch.get_meta_prefix::<32>(&key)? != Some(basis) {
                    return Err(Error::Profile(governance::REFRESHING));
                }
                Ok(())
            })?;
            for (author, w, first) in &settled {
                for (at, _) in &w.controls {
                    if at.author == *author {
                        write.fence_replace(slot(6, &at.hash), None)?;
                    }
                }
                write.fence_replace(slot(5, author), None)?;
                write.fence_replace(slot(4, author), None)?;
                // A complete control walk does not settle missing bodies.
                write.fence_replace(slot(9, author), Some(&first.to_be_bytes()))?;
                write.change_access(&key, &next, *author)?;
            }
            write.fence_replace(service, None)
        })?;
        self.entries.committed();
        self.read_mark_scan = None;
        self.read_mark_complete = None;
        self.publish_room_snapshot(store);
        Ok(true)
    }

    /// Installation is intentionally separate from receipt of the last network
    /// page. Reopening after either commit can finish from the local slots.
    pub(crate) fn adopt_current(
        &mut self,
        store: &Store,
        mut proof: Adoption,
        now: Ms,
    ) -> Result<bool> {
        let s = proof.sender.statement();
        let author = s.sender;
        if self.ended(now.get()).is_some()
            || s.room != self.channel_id
            || s.epoch != self.epoch
            || s.recipient != self.me()
            || author == self.me()
            || self.has_left(&author)
            || self.has_left(&self.me())
            || self.dag.is_frozen(&author)
            || self.dag.is_frozen(&self.me())
            || s.value.termination.is_some()
            || proof.sender.administrative_eligibility() != AdministrativeEligibility::NotExcluded
            || proof.valid_until != proof.authority.valid_until()
        {
            return Ok(false);
        }
        let ConsentValue::Grant { source, skdm_ref } = &s.value.consent else {
            return Ok(false);
        };
        let Some(floor) = s.value.entitlement else {
            return Ok(false);
        };
        if s.value.boundary.is_some_and(|cut| floor.0 <= cut.0)
            || s.value.reset.as_ref().is_some_and(|r| r.seq >= source.seq)
            || s.value
                .withdrawal
                .as_ref()
                .is_some_and(|r| r.seq >= source.seq)
        {
            return Ok(false);
        }
        let mut returns = Vec::new();
        for incarnation in [&s.sender_incarnation, &s.recipient_incarnation] {
            if incarnation.departure.is_some() && incarnation.presence.is_none() {
                return Ok(false);
            }
            returns.extend(
                incarnation
                    .presence
                    .iter()
                    .chain(&incarnation.readmission)
                    .cloned(),
            );
        }
        let artifact = &proof.sender.artifact().evidence;
        let original = artifact.sources.get(&source.hash).ok_or_else(invalid)?;
        let frontier = artifact
            .contexts
            .get(&s.head.head.root.frontier)
            .ok_or_else(invalid)?;
        let read = self.history_read(store)?;
        let Some(current) = read.target(&author)? else {
            return Err(Error::Profile(
                "Pending: sender's accepted branch is unresolved",
            ));
        };
        if current.root.leaves < s.head.head.root.leaves
            || (read.control_sources_complete(&current.id(), current.root.leaves)?
                && read.control_effects_complete(&current.id(), current.root.leaves)?)
        {
            return Ok(false);
        }
        let mut heads = Vec::new();
        for (who, expected, controls) in &mut proof.heads {
            let Some(head) = read.target(who)? else {
                return Err(Error::Profile(
                    "Pending: issuer's accepted branch is unresolved",
                ));
            };
            if self.dag.is_frozen(who)
                || Some(head.id()) != *expected
                || head.root.controls < *controls
            {
                return Ok(false);
            }
            *controls = head.root.controls;
            heads.push((*who, head.id(), *controls));
        }
        let owner = self.genesis().creator_pubkey().fingerprint();
        let service = service_record(&proof, owner, &self.members())?;
        self.adoption_sender_originals(store, &proof.authority, s, now)?;
        let grant = Grant {
            sender: author,
            recipient: s.recipient,
            epoch: s.epoch,
            generation: s.value.generation,
            iteration: s.value.iteration,
            previous: original.entry.skeleton.prev_hash,
            floor,
            grant: source.clone(),
            skdm_ref: *skdm_ref,
            basis: sha256_concat(&[
                b"vox/current-read/v1",
                &proof.sender.id(),
                &proof.authority.id(),
                &proof.binding,
            ]),
            head: s.head.head,
        };
        let prior = Witness::load(&read, &author)?;
        // A sibling's frontier may still name the preceding signed control.
        // Keep that exact tip across a refresh of the same accepted branch;
        // never import its older consent, key material, or historical cursors.
        let mut rotation = None;
        let previous = prior.as_ref().filter(|old| {
            old.grant.recipient == s.recipient
                && old.grant.epoch == s.epoch
                && old.instance == read.sparse_history_instance()
                && old.returns == returns
        });
        if let Some(old) = previous {
            let anchor = old
                .heads
                .iter()
                .find(|(who, _, _)| *who == author)
                .ok_or_else(invalid)?;
            if !read.committed(&author, &anchor.1)? {
                return Ok(false);
            }
            let bytes = read
                .fence_record(&slot(5, &author), MAX_RECORD)?
                .ok_or_else(invalid)?;
            let prior_context = ControlContext::from_wire(&bytes)?;
            if prior_context.hash() != old.grant.head.root.frontier {
                return Err(invalid());
            }
            if let Some((tip, kind)) = old
                .controls
                .iter()
                .find(|(at, _)| at.author == author && prior_context.coordinates.contains(at))
            {
                if !proof.controls.iter().any(|(at, _)| at == tip) {
                    proof.controls.push((tip.clone(), *kind));
                }
            }
        }
        if let (Some(old), Some(reset)) = (previous, &s.value.reset) {
            // Do not extend an old authorization across a withdrawal, a
            // membership transition, or a newly granted entitlement.
            if old.grant.floor==floor && old.grant.grant.seq<reset.seq && reset.seq<source.seq
                && s.value.withdrawal.as_ref().is_none_or(|withdrawal|withdrawal.seq<old.grant.grant.seq)
                && old.grant.generation.checked_add(1)==Some(s.value.generation)
                && s.value.presence.as_ref()==Some(reset)
                && artifact.sources.get(&reset.hash).is_some_and(|source|matches!(
                    crate::governance::entry::GovEntry::body_bound_to(&source.entry),
                    Ok(crate::governance::entry::GovBody::Presence(p)) if p.body.here && p.body.chain_id==s.value.generation))
            {
                rotation=Some(reset.clone());
            } else if old.grant.grant==*source && old.grant.generation==grant.generation
                && old.grant.floor==floor && old.rotation.as_ref()==Some(reset) {
                rotation=old.rotation.clone();
            }
        }
        // An unchanged grant can predate a long stretch of ordinary posts.
        // Size the live window from the verified extension, not the grant date.
        let first_live = current
            .root
            .leaves
            .saturating_sub(MAX_PAGE_ENTRIES as u64 - 1)
            .max(rotation.as_ref().map_or(source.seq, |at| at.seq));
        let session_package = s
            .value
            .session
            .as_ref()
            .and_then(|session| session.package.clone());
        let witness = Witness {
            rotation,
            session: s.value.session.clone(),
            session_package,
            grant,
            owner,
            expires: proof.valid_until,
            instance: read.sparse_history_instance(),
            binding: proof.binding,
            manifests: proof.manifests,
            heads,
            controls: proof.controls,
            returns,
            first_live,
        };
        if prior.as_ref().is_some_and(|w| {
            w.grant.head.root.leaves > witness.grant.head.root.leaves
                || w.grant.generation > witness.grant.generation
                || w.grant.grant.seq > source.seq
                || w.grant.floor > floor
        }) || !witness.live(&read, now)?
        {
            return Err(Error::Profile(
                "Pending: current grant no longer agrees with local evidence",
            ));
        }
        let bytes = witness.encode()?;
        if prior.as_ref().map(Witness::encode).transpose()?.as_ref() == Some(&bytes) {
            return Ok(false);
        }
        let context = frontier.to_wire()?;
        drop(read);
        let key = basis_key(&self.channel_id);
        self.fence_write(store, |write, _| {
            let next = write.fence_guard(|batch| {
                let view = self.entries.in_batch(batch, &self.sek, &self.channel_id)?;
                if !witness.live(&view, now)? {
                    return Err(Error::Profile(governance::REFRESHING));
                }
                let prior = batch.get_meta_prefix::<32>(&key)?.unwrap_or_default();
                Ok(sha256_concat(&[
                    b"vox/current-transition/v1",
                    &prior,
                    &bytes,
                ]))
            })?;
            if let Some(old) = &prior {
                for (at, _) in &old.controls {
                    if at.author == author {
                        write.fence_replace(slot(6, &at.hash), None)?;
                    }
                }
            }
            for (at, _) in &witness.controls {
                if at.author == author {
                    let mut e = Encoder::new();
                    at.encode(&mut e);
                    write.fence_replace(slot(6, &at.hash), Some(&e.finish()))?;
                }
            }
            write.fence_replace(slot(7, &self.channel_id), Some(&service))?;
            write.fence_replace(slot(5, &author), Some(&context))?;
            write.fence_replace(slot(4, &author), Some(&bytes))?;
            write.change_access(&key, &next, author)?;
            write.lower_backfill(author, first_live)
        })?;
        self.entries.committed();
        self.read_mark_scan = None;
        self.read_mark_complete = None;
        self.publish_room_snapshot(store);
        Ok(true)
    }

    pub(crate) fn current_read(
        &self,
        store: &Store,
        author: &Digest32,
        now: Ms,
    ) -> Result<Option<Grant>> {
        if self.ended(now.get()).is_some()
            || self.has_left(author)
            || self.has_left(&self.me())
            || self.dag.is_frozen(author)
            || self.dag.is_frozen(&self.me())
        {
            return Ok(None);
        }
        Ok(self
            .history_read(store)?
            .current_grant(author, now)?
            .filter(|grant| grant.recipient == self.me() && grant.epoch == self.epoch))
    }
}
