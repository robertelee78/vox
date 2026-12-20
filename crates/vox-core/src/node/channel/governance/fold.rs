//! Checked authority and display effects. Historical inputs and intermediate
//! decisions stay in sealed records; a turn opens only its current entry/query.

use super::authority::{self, Grant, RootCutoff, Scope};
use super::canonical::{rank_from, rank_key};
use super::context::CachedQuery;
use super::facts::{hash_key, Cursor, Table, Write};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::entry::{GovBody, GovEntry};
use crate::governance::lifecycle::LifecycleKind;
use crate::hash::Digest32;
use crate::log::entry::{Entry, EntryRead};

const AUTHORITY: u64 = 0;
const CLEAR: u64 = 1;
const ACTIONS: u64 = 2;
const HEAD: u64 = 3;
const DONE: u64 = 4;
// One-time reconstruction of the fingerprint that format-1 cursors did not carry.
const BASELINE_EFFECTS: u64 = 5;
const BASELINE_AUTHORITY: u64 = 6;
const MEMBERSHIP: u64 = 7;
const FORK_AUTHORITY: u64 = 8;

pub(super) const NAME: u64 = 1;
pub(super) const MESSAGES: u64 = 2;
pub(super) const STEPS: u64 = 3;
pub(super) const END: u64 = 4;
pub(super) const IDLE: u64 = 5;
pub(super) const ANCHORS: u64 = 6;

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}
fn option(e: &mut Encoder, value: Option<Digest32>) {
    match value {
        Some(value) => {
            e.array(1).bytes(&value);
        }
        None => {
            e.array(0);
        }
    }
}
fn read_option(d: &mut Decoder<'_>) -> Result<Option<Digest32>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(
            d.bytes()?
                .try_into()
                .map_err(|_| invalid("governance fold hash"))?,
        )),
        _ => Err(invalid("governance fold hash arity")),
    }
}

pub(super) fn kind_key(kind: u64, rank: u64) -> [u8; 64] {
    let mut key = [0; 64];
    key[..8].copy_from_slice(&kind.to_be_bytes());
    key[8..16].copy_from_slice(&rank.to_be_bytes());
    key
}
fn notice_key(clock: u64, hash: &Digest32) -> [u8; 64] {
    let mut key = rank_key(clock);
    key[8..40].copy_from_slice(hash);
    key
}
fn pair(left: &Digest32, right: &Digest32) -> [u8; 64] {
    let mut key = hash_key(left);
    key[32..].copy_from_slice(right);
    key
}

fn xor_projection(projection: &mut Digest32, domain: &[u8], key: &[u8], value: &[u8]) {
    let mut bytes = Vec::with_capacity(domain.len() + key.len() + value.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(key);
    bytes.extend_from_slice(value);
    let token = crate::hash::sha256(&bytes);
    for (held, token) in projection.iter_mut().zip(token) {
        *held ^= token;
    }
}

fn effect_token(projection: &mut Digest32, entry: &Entry) {
    xor_projection(
        projection,
        b"vox/governance-projection/effect/v1",
        &[],
        &entry.entry_hash(),
    );
}

fn admin_token(projection: &mut Digest32, target: &Digest32, grant: Grant, deny: u64) {
    // Denied certificate history is diagnostic input, not an active roster projection. An
    // unauthorized signed certificate therefore cannot revise the room merely by naming a new
    // target.
    if !grant.present {
        return;
    }
    let mut e = Encoder::new();
    grant.write_projection(&mut e);
    e.uint(deny);
    xor_projection(
        projection,
        b"vox/governance-projection/admin/v1",
        target,
        &e.finish(),
    );
}

fn previous_effect(writer: &Write<'_, '_>, kind: u64) -> Result<Option<Entry>> {
    writer
        .last(Table::EffectKinds, Some(kind_key(kind + 1, 0)))?
        .filter(|(key, _)| key[..8] == kind.to_be_bytes())
        .map(|(_, log)| writer.entry(log))
        .transpose()
}

/// Compare the value a person sees, not its sequence, signer, signature or receipt. An
/// authenticated same-value action stays in the immutable source log but does not become another
/// effect/notice or a new projection revision.
fn same_effect(previous: &GovBody, next: &GovBody, kind: u64) -> bool {
    match (previous, next, kind) {
        (GovBody::RoomName(a), GovBody::RoomName(b), NAME) => a.body.name == b.body.name,
        (GovBody::PolicyUpdate(a), GovBody::PolicyUpdate(b), MESSAGES) => {
            a.body.ttl_ms == b.body.ttl_ms
        }
        (GovBody::StepPolicyUpdate(a), GovBody::StepPolicyUpdate(b), STEPS) => a.ttl_ms == b.ttl_ms,
        (GovBody::Lifecycle(_), GovBody::Lifecycle(_), END) => true,
        (GovBody::Lifecycle(a), GovBody::Lifecycle(b), IDLE) => a.body.kind == b.body.kind,
        (GovBody::RoomAnchors(a), GovBody::RoomAnchors(b), ANCHORS) => {
            a.body.anchors == b.body.anchors
        }
        _ => false,
    }
}

struct State {
    phase: u64,
    ordered: u64,
    generation: u64,
    now: u64,
    deadline: u64,
    from: u64,
    after_rank: u64,
    log: u64,
    query: Option<CachedQuery>,
    grant: Option<Grant>,
    cutoff: Option<RootCutoff>,
    membership: Option<super::member_fold::DelegatedMembership>,
    membership_checked: bool,
    after_revoke: Option<Digest32>,
    target: Option<Digest32>,
    after_cert: Option<Digest32>,
    deny: u64,
    head_grant: Option<Grant>,
    projection: Digest32,
    /// An interrupted format-1 fold may have changed output before its last publication.
    force_publication: bool,
    /// A format-1 cursor predates the semantic projection fingerprint. Its partially
    /// folded state cannot be resumed with a guessed fingerprint.
    legacy: bool,
}
impl State {
    fn note_deadline(&mut self, grant: Grant) {
        if grant.present && grant.expiry > self.now {
            self.deadline = if self.deadline == 0 {
                grant.expiry
            } else {
                self.deadline.min(grant.expiry)
            };
        }
    }
    fn new(writer: &Write<'_, '_>, now: u64) -> Self {
        let auth = writer.authority_generation() != writer.authority_folded();
        Self {
            phase: if auth { AUTHORITY } else { CLEAR },
            ordered: writer.ordered(),
            generation: writer.authority_generation(),
            now,
            deadline: 0,
            from: if auth {
                1
            } else {
                writer.ordered_from().max(1)
            },
            after_rank: 0,
            log: 0,
            query: None,
            grant: None,
            cutoff: None,
            membership: None,
            membership_checked: false,
            after_revoke: None,
            target: None,
            after_cert: None,
            deny: 1,
            head_grant: None,
            projection: writer.projection(),
            force_publication: false,
            legacy: false,
        }
    }
    fn load(writer: &Write<'_, '_>) -> Result<Option<Self>> {
        let Some(bytes) = writer.cursor(Cursor::Evaluation)? else {
            return Ok(None);
        };
        let mut d = Decoder::new(&bytes);
        let (arity, version) = (d.array()?, d.uint()?);
        if !matches!(
            (arity, version),
            (16, 1) | (17, 2) | (18, 3) | (19, 4) | (21, 5)
        ) {
            return Err(invalid("governance fold cursor format"));
        }
        let phase = d.uint()?;
        let ordered = d.uint()?;
        let generation = d.uint()?;
        let now = d.uint()?;
        let deadline = d.uint()?;
        let from = d.uint()?;
        let after_rank = d.uint()?;
        let log = d.uint()?;
        let query = match d.array()? {
            0 => None,
            1 => Some(CachedQuery::read(&mut d)?),
            _ => return Err(invalid("governance fold query arity")),
        };
        let grant = read_grant(&mut d)?;
        let after_revoke = read_option(&mut d)?;
        let target = read_option(&mut d)?;
        let after_cert = read_option(&mut d)?;
        let deny = d.uint()?;
        let head_grant = read_grant(&mut d)?;
        let projection = if version >= 2 {
            d.bytes()?
                .try_into()
                .map_err(|_| invalid("governance fold projection"))?
        } else {
            // The caller restarts this validated legacy cursor from the sealed index before
            // using or publishing its projection; it never resumes the partial old fold.
            writer.projection()
        };
        let force_publication = if version >= 3 {
            match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("governance fold force publication")),
            }
        } else {
            false
        };
        let cutoff = if version >= 4 {
            match d.array()? {
                0 => None,
                1 => Some(RootCutoff::read(&mut d)?),
                _ => return Err(invalid("governance fold cutoff arity")),
            }
        } else {
            None
        };
        let membership = if version >= 5 {
            match d.array()? {
                0 => None,
                1 => Some(super::member_fold::DelegatedMembership::read(&mut d)?),
                _ => return Err(invalid("governance membership arity")),
            }
        } else {
            None
        };
        let membership_checked = if version >= 5 {
            match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("governance membership boolean")),
            }
        } else {
            false
        };
        d.finish()?;
        if phase > FORK_AUTHORITY
            || (version == 1 && phase > DONE)
            || from == 0
            || generation == 0
            || !(1..=5).contains(&deny)
        {
            return Err(invalid("governance fold cursor bounds"));
        }
        Ok(Some(Self {
            phase,
            ordered,
            generation,
            now,
            deadline,
            from,
            after_rank,
            log,
            query,
            grant,
            cutoff,
            membership,
            membership_checked,
            after_revoke,
            target,
            after_cert,
            deny,
            head_grant,
            projection,
            force_publication,
            legacy: version == 1,
        }))
    }
    fn save(&self, writer: &mut Write<'_, '_>) -> Result<()> {
        let mut e = Encoder::new();
        e.array(21)
            .uint(5)
            .uint(self.phase)
            .uint(self.ordered)
            .uint(self.generation)
            .uint(self.now)
            .uint(self.deadline)
            .uint(self.from)
            .uint(self.after_rank)
            .uint(self.log);
        match &self.query {
            Some(query) => {
                e.array(1);
                query.write(&mut e);
            }
            None => {
                e.array(0);
            }
        }
        write_grant(&mut e, self.grant);
        option(&mut e, self.after_revoke);
        option(&mut e, self.target);
        option(&mut e, self.after_cert);
        e.uint(self.deny);
        write_grant(&mut e, self.head_grant);
        e.bytes(&self.projection);
        e.uint(u64::from(self.force_publication));
        match &self.cutoff {
            Some(cutoff) => {
                e.array(1);
                cutoff.write(&mut e);
            }
            None => {
                e.array(0);
            }
        }
        match &self.membership {
            Some(membership) => {
                e.array(1);
                membership.write(&mut e);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(u64::from(self.membership_checked));
        writer.save_cursor(Cursor::Evaluation, &e.finish())
    }
    fn clear_query(&mut self) {
        self.log = 0;
        self.query = None;
        self.grant = None;
        self.cutoff = None;
        self.membership = None;
        self.membership_checked = false;
        self.after_revoke = None;
    }
    /// ADR-056 D-2: the published order moved under this unpublished fold, first changing
    /// rank `cut`, at the same authority generation. What the fold did on ranks before `cut`
    /// is what a fold of the new order does there, so it is kept; only ranks from `cut` are
    /// folded again. An action reads its own entry, causal scopes, this generation's
    /// authority and the effects before it, so actions are exact from `cut`. Authority
    /// decisions also read concurrent ones, so an authority walk past `cut` starts again from
    /// rank 1, as a new generation would (`State::new`).
    fn reordered(mut self, writer: &mut Write<'_, '_>, cut: u64, now: u64) -> Result<Self> {
        match self.phase {
            AUTHORITY if cut <= self.after_rank => {
                let mut next = State::new(writer, now);
                next.force_publication = self.force_publication;
                return Ok(next);
            }
            AUTHORITY | FORK_AUTHORITY => {}
            MEMBERSHIP => super::member_fold::reordered(writer, cut)?,
            CLEAR => self.from = self.from.min(cut),
            ACTIONS if cut > self.after_rank => {}
            ACTIONS | HEAD => {
                // Effects from `cut` are cleared and folded again; the admin heads that
                // follow every action are worked out again after them.
                self.clear_query();
                self.from = cut;
                self.phase = CLEAR;
                self.target = None;
                self.head_grant = None;
                self.after_cert = None;
                self.deny = 1;
            }
            _ => return Err(invalid("governance fold reordered phase")),
        }
        self.ordered = writer.ordered();
        Ok(self)
    }
    fn query(
        &mut self,
        writer: &mut Write<'_, '_>,
        root: &Digest32,
        scope: Scope,
        target: Digest32,
    ) -> Result<Option<Grant>> {
        if let Some(grant) = self.grant {
            return Ok(Some(grant));
        }
        let query = self
            .query
            .get_or_insert_with(|| CachedQuery::new(scope, target));
        let grant = query.advance(writer, root, self.now, self.generation)?;
        if let Some(grant) = grant {
            self.grant = Some(grant);
            self.query = None;
        }
        Ok(grant)
    }
}
fn write_grant(e: &mut Encoder, grant: Option<Grant>) {
    match grant {
        Some(grant) => {
            e.array(1);
            grant.write(e);
        }
        None => {
            e.array(0);
        }
    }
}
fn read_grant(d: &mut Decoder<'_>) -> Result<Option<Grant>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(Grant::read(d)?)),
        _ => Err(invalid("governance optional grant arity")),
    }
}

pub(super) fn advance(
    writer: &mut Write<'_, '_>,
    input: &super::super::entry_store::Read<'_>,
    root: &Digest32,
    now: u64,
) -> Result<bool> {
    if !writer.causal_settled()? || !writer.order_ready() {
        return Ok(false);
    }
    writer.expire_authority(now)?;
    let baseline = |writer: &Write<'_, '_>, force_publication| {
        let mut state = State::new(writer, now);
        state.phase = BASELINE_EFFECTS;
        state.projection = [0; 32];
        state.force_publication = force_publication;
        state
    };
    let loaded = State::load(writer)?;
    // The first rank the published order changed since this fold last looked, when it moved.
    let cut = if loaded
        .as_ref()
        .is_none_or(|state| state.ordered != writer.ordered())
    {
        super::canonical::take_published(writer)?
    } else {
        0
    };
    let mut state = match loaded {
        Some(state) if state.legacy => {
            // Format 1 did not record the fingerprint of its partially applied work. Start
            // by reconstructing the actual derived output in bounded steps. The old generation
            // is held unready until the subsequent full fold completes.
            writer.authority_changed()?;
            baseline(writer, state.phase != DONE)
        }
        Some(state)
            if matches!(state.phase, BASELINE_EFFECTS | BASELINE_AUTHORITY)
                && (state.generation != writer.authority_generation()
                    || state.ordered != writer.ordered()) =>
        {
            // The derived inputs changed between bounded steps. Restart only the scan rather
            // than combine fingerprints from different views.
            baseline(writer, state.force_publication)
        }
        Some(state)
            if state.generation == writer.authority_generation()
                && state.ordered == writer.ordered() =>
        {
            state
        }
        Some(state)
            if state.generation == writer.authority_generation()
                && state.phase != DONE
                && cut != 0 =>
        {
            state.reordered(writer, cut, now)?
        }
        Some(state) => {
            let mut next = State::new(writer, now);
            next.force_publication = state.force_publication;
            next
        }
        None => State::new(writer, now),
    };
    // A suffix fold retains the published prefix's genuine expiry dependency. Merge it
    // for resumed cursors too: an interrupted older fold may not yet carry that minimum.
    // A new authority generation recomputes from scratch instead of inheriting old grants.
    if writer.authority_folded() == state.generation {
        let published = writer.authority_deadline();
        if published != 0 {
            state.deadline = if state.deadline == 0 {
                published
            } else {
                state.deadline.min(published)
            };
        }
    }
    // A suffix can make a retained dependency redundant. Its genuine expiry still causes
    // the full rebuild below to remove it, without a new provenance index or history scan.
    // Expiry changes historical authorization too. No decision at an old wall
    // time may be published after a relevant deadline passed during paged work.
    if state.deadline != 0 && now >= state.deadline {
        writer.authority_changed()?;
        let force_publication = state.force_publication;
        state = State::new(writer, now);
        state.force_publication = force_publication;
    }
    match state.phase {
        AUTHORITY => authority_step(writer, root, &mut state)?,
        FORK_AUTHORITY => fork_authority_step(writer, root, &mut state)?,
        MEMBERSHIP => {
            if let Some(deadline) = super::member_fold::advance(writer, root)? {
                if deadline != 0 {
                    state.deadline = if state.deadline == 0 {
                        deadline
                    } else {
                        state.deadline.min(deadline)
                    };
                }
                state.phase = CLEAR;
                state.after_rank = 0;
            }
        }
        CLEAR => clear_step(writer, &mut state)?,
        ACTIONS => action_step(writer, input, root, &mut state)?,
        HEAD => head_step(writer, root, &mut state)?,
        DONE => return Ok(true),
        BASELINE_EFFECTS => {
            if let Some((key, log)) =
                writer.first(Table::Effects, Some(rank_key(state.after_rank)))?
            {
                effect_token(&mut state.projection, &writer.entry(log)?);
                state.after_rank = rank_from(&key)?;
            } else {
                state.phase = BASELINE_AUTHORITY;
                state.target = None;
            }
        }
        BASELINE_AUTHORITY => {
            let after = state.target.map(|target| hash_key(&target));
            if let Some((key, record)) = writer.first(Table::CurrentAuthority, after)? {
                let target: Digest32 = key[..32]
                    .try_into()
                    .map_err(|_| invalid("governance baseline author"))?;
                if key[32..].iter().any(|byte| *byte != 0) {
                    return Err(invalid("governance baseline author key"));
                }
                let (grant, deny) = current_authority_record(writer, record)?;
                admin_token(&mut state.projection, &target, grant, deny);
                state.target = Some(target);
            } else {
                // Format 1 had no comparable fingerprint. Record the actual baseline and
                // defer any partial-fold invalidation until the rebuilt output is published.
                writer.rebaseline_projection(state.projection)?;
                let force_publication = state.force_publication;
                state = State::new(writer, now);
                state.force_publication = force_publication;
            }
        }
        _ => return Err(invalid("governance fold phase")),
    }
    state.save(writer)?;
    Ok(state.phase == DONE)
}

fn authority_step(writer: &mut Write<'_, '_>, root: &Digest32, state: &mut State) -> Result<()> {
    if state.log == 0 {
        let Some((key, log)) =
            writer.first(Table::AuthorityOrder, Some(rank_key(state.after_rank)))?
        else {
            // Head projections are rebuilt in the same generation before public
            // authority reads become ready; actions can already use these facts.
            writer.authority_published(state.generation, state.deadline)?;
            state.phase = FORK_AUTHORITY;
            state.after_rank = 0;
            return Ok(());
        };
        state.after_rank = rank_from(&key)?;
        state.log = log;
    }
    let entry = writer.entry(state.log)?;
    let hash = entry.entry_hash();
    let body = GovEntry::body_bound_to(&entry)?;
    match body {
        GovBody::AdminCert(cert) => {
            let Some(grant) = state.query(writer, root, Scope(Some(hash)), cert.body.issuer_id)?
            else {
                return Ok(());
            };
            let key = hash_key(&hash);
            let old = writer.get(Table::IssuerRoles, &key)?;
            let mut e = Encoder::new();
            e.array(3).uint(1).uint(state.generation);
            grant.write(&mut e);
            let record = writer.save_record(old, &e.finish())?;
            writer.put(Table::IssuerRoles, key, Some(record))?;
        }
        GovBody::AdminRevocation(rev) => {
            // Rule F2 C: a revocation keeps its effect after a fork proof of its issuer; it is
            // authorized only through its own signed scope, as every revocation is.
            let authorization = if rev.body.epoch == 0
                && writer.get(Table::Incomplete, &hash_key(&hash))?.is_none()
            {
                let Some(grant) =
                    state.query(writer, root, Scope(Some(hash)), rev.body.issuer_id)?
                else {
                    return Ok(());
                };
                grant.admin.then_some(grant)
            } else {
                None
            };
            if let Some(named_log) =
                writer.get(Table::Hashes, &hash_key(&rev.body.revoked_delegation_hash))?
            {
                let named = writer.entry(named_log)?;
                if let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&named)? {
                    // Only an authorized revocation outside the named certificate's
                    // strict past takes that certificate away. Keep a generation stamp:
                    // replay/expiry can change the issuer's historical authority.
                    let outside_named_past =
                        !Scope(Some(named.entry_hash())).contains(writer, &entry)?;
                    if let Some(grant) = authorization.filter(|_| outside_named_past) {
                        state.note_deadline(grant);
                        #[cfg(feature = "authority-candidate")]
                        authority::index_revocation(
                            writer,
                            state.generation,
                            &cert.body.delegate_id(),
                            &entry,
                            state.log,
                        )?;
                        writer.put(
                            Table::NamedRevoked,
                            hash_key(&named.entry_hash()),
                            Some(state.generation),
                        )?;
                    }
                    writer.put(
                        Table::Revocations,
                        pair(&cert.body.delegate_id(), &hash),
                        Some(state.log),
                    )?;
                }
            }
            authority::save_revocation(writer, &hash, state.generation, authorization.is_some())?;
        }
        _ => return Err(invalid("governance authority order kind")),
    }
    state.clear_query();
    Ok(())
}

/// Exclusionary creator revocations on verified alternate branches remain
/// effective even though no other fork-branch governance gains authority.
fn fork_authority_step(
    writer: &mut Write<'_, '_>,
    root: &Digest32,
    state: &mut State,
) -> Result<()> {
    let after = state.target.map(|hash| hash_key(&hash));
    let Some((key, log)) = writer.first(Table::ForkRevocations, after)? else {
        state.target = None;
        state.phase = MEMBERSHIP;
        return Ok(());
    };
    let hash: Digest32 = key[..32]
        .try_into()
        .map_err(|_| invalid("fork revocation hash"))?;
    state.target = Some(hash);
    let entry = writer.entry(log)?;
    let GovBody::AdminRevocation(revocation) = GovEntry::body_bound_to(&entry)? else {
        return Err(invalid("fork revocation kind"));
    };
    let mut authorized = false;
    if entry.skeleton.author_id == *root
        && revocation.body.issuer_id == *root
        && revocation.body.epoch == 0
    {
        if let Some(named_log) = writer.get(
            Table::Hashes,
            &hash_key(&revocation.body.revoked_delegation_hash),
        )? {
            let named = writer.entry(named_log)?;
            if let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&named)? {
                authorized = !Scope(Some(named.entry_hash())).contains(writer, &entry)?;
                if authorized {
                    #[cfg(feature = "authority-candidate")]
                    authority::index_revocation(
                        writer,
                        state.generation,
                        &cert.body.delegate_id(),
                        &entry,
                        log,
                    )?;
                    writer.put(
                        Table::NamedRevoked,
                        hash_key(&named.entry_hash()),
                        Some(state.generation),
                    )?;
                }
                writer.put(
                    Table::Revocations,
                    pair(&cert.body.delegate_id(), &hash),
                    Some(log),
                )?;
            }
        }
    }
    authority::save_revocation(writer, &hash, state.generation, authorized)
}

fn effect_kind(body: &GovBody) -> Option<u64> {
    match body {
        GovBody::RoomName(_) => Some(NAME),
        GovBody::PolicyUpdate(p) if p.body.ttl_ms.is_some() => Some(MESSAGES),
        GovBody::StepPolicyUpdate(_) => Some(STEPS),
        GovBody::RoomAnchors(_) => Some(ANCHORS),
        GovBody::Lifecycle(l) => Some(match l.body.kind {
            LifecycleKind::End => END,
            LifecycleKind::IdleEnd(_) => IDLE,
        }),
        _ => None,
    }
}

fn clear_step(writer: &mut Write<'_, '_>, state: &mut State) -> Result<()> {
    let Some((key, log)) = writer.at_or_after(Table::Effects, rank_key(state.from))? else {
        state.phase = ACTIONS;
        state.after_rank = state.from - 1;
        return Ok(());
    };
    let entry = writer.entry(log)?;
    let hash = entry.entry_hash();
    let kind =
        effect_kind(&GovEntry::body_bound_to(&entry)?).ok_or(invalid("governance effect kind"))?;
    effect_token(&mut state.projection, &entry);
    writer.put(Table::EffectKinds, kind_key(kind, rank_from(&key)?), None)?;
    writer.put(Table::Effects, key, None)?;
    if let Some(record) = writer.get(Table::NoticeByHash, &hash_key(&hash))? {
        let bytes = writer.record(record)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 2 || d.uint()? != 1 {
            return Err(invalid("governance notice locator format"));
        }
        let clock = d.uint()?;
        d.finish()?;
        writer.put(Table::Notices, notice_key(clock, &hash), None)?;
        writer.put(Table::NoticeByHash, hash_key(&hash), None)?;
        writer.delete_record(record)?;
    }
    Ok(())
}

fn action_step(
    writer: &mut Write<'_, '_>,
    input: &super::super::entry_store::Read<'_>,
    root: &Digest32,
    state: &mut State,
) -> Result<()> {
    if state.log == 0 {
        let Some((key, log)) =
            writer.first(Table::ActionOrder, Some(rank_key(state.after_rank)))?
        else {
            if writer.head_ready() {
                // Current admins can be unchanged while a late action's strict-past grant
                // contributes a new expiry. Publish it with the completed projection so the
                // existing room deadline wake cannot lose that historical authorization edge.
                writer.authority_published(state.generation, state.deadline)?;
                writer.projection_published(state.projection, state.force_publication)?;
                state.force_publication = false;
                writer.evaluation_published(state.ordered)?;
                state.phase = DONE;
            } else {
                state.phase = HEAD;
            }
            state.after_rank = 0;
            return Ok(());
        };
        state.after_rank = rank_from(&key)?;
        state.log = log;
    }
    let entry = writer.entry(state.log)?;
    let hash = entry.entry_hash();
    let body = GovEntry::body_bound_to(&entry)?;
    let mut action_grant = None;
    let Some(kind) = effect_kind(&body) else {
        state.clear_query();
        return Ok(());
    };
    if !writer.fork_safe(&entry)? || writer.get(Table::Incomplete, &hash_key(&hash))?.is_some() {
        state.clear_query();
        return Ok(());
    }
    if entry.skeleton.author_id != *root {
        let cutoff = state
            .cutoff
            .get_or_insert_with(|| RootCutoff::new(hash, entry.skeleton.author_id));
        match cutoff.advance(writer, root, state.generation)? {
            None => return Ok(()),
            Some(false) => {
                state.clear_query();
                return Ok(());
            }
            Some(true) => {}
        }
        if !state.membership_checked {
            let membership = state.membership.get_or_insert_with(|| {
                super::member_fold::DelegatedMembership::new(hash, entry.skeleton.author_id)
            });
            match membership.advance(writer, state.generation)? {
                None => return Ok(()),
                Some(false) => {
                    state.clear_query();
                    return Ok(());
                }
                Some(true) => {
                    state.membership = None;
                    state.membership_checked = true;
                }
            }
        }
    }
    let authorized = match kind {
        IDLE => entry.skeleton.author_id == *root,
        END if entry.skeleton.author_id == *root => true,
        _ => {
            if kind != END && body.channel_and_epoch().1 != 0 {
                state.clear_query();
                return Ok(());
            }
            let Some(grant) =
                state.query(writer, root, Scope(Some(hash)), entry.skeleton.author_id)?
            else {
                return Ok(());
            };
            if !grant.grants_policy() {
                state.clear_query();
                return Ok(());
            }
            match next_concurrent_revoke(writer, &entry, state.after_revoke, state.generation)? {
                Concurrent::Pending(hash) => {
                    state.after_revoke = Some(hash);
                    return Ok(());
                }
                Concurrent::Revoked => {
                    state.clear_query();
                    return Ok(());
                }
                Concurrent::Clear => {
                    action_grant = Some(grant);
                    true
                }
            }
        }
    };
    if authorized {
        let duplicate = previous_effect(writer, kind)?
            .map(|previous| GovEntry::body_bound_to(&previous))
            .transpose()?
            .is_some_and(|previous| same_effect(&previous, &body, kind));
        if !duplicate {
            if let Some(grant) = action_grant {
                state.note_deadline(grant);
            }
            let effect_key = rank_key(state.after_rank);
            effect_token(&mut state.projection, &entry);
            writer.put(Table::Effects, effect_key, Some(state.log))?;
            writer.put(
                Table::EffectKinds,
                kind_key(kind, state.after_rank),
                Some(state.log),
            )?;
            if kind == NAME || kind == MESSAGES {
                let clock = input
                    .clock(&hash)?
                    .ok_or(invalid("governance notice order missing"))?;
                writer.put(Table::Notices, notice_key(clock, &hash), Some(state.log))?;
                let old = writer.get(Table::NoticeByHash, &hash_key(&hash))?;
                let mut e = Encoder::new();
                e.array(2).uint(1).uint(clock);
                let record = writer.save_record(old, &e.finish())?;
                writer.put(Table::NoticeByHash, hash_key(&hash), Some(record))?;
            }
        }
    }
    state.clear_query();
    Ok(())
}

enum Concurrent {
    Pending(Digest32),
    Clear,
    Revoked,
}
fn next_concurrent_revoke(
    writer: &Write<'_, '_>,
    entry: &Entry,
    after: Option<Digest32>,
    generation: u64,
) -> Result<Concurrent> {
    let Some((hash, log)) = authority::next_revocation(writer, &entry.skeleton.author_id, after)?
    else {
        return Ok(Concurrent::Clear);
    };
    let rev = writer.entry(log)?;
    if !Scope(Some(entry.entry_hash())).contains(writer, &rev)?
        && !Scope(Some(hash)).contains(writer, entry)?
        && authority::authorized_revoke(writer, &hash, generation)?
    {
        return Ok(Concurrent::Revoked);
    }
    Ok(Concurrent::Pending(hash))
}

fn head_step(writer: &mut Write<'_, '_>, root: &Digest32, state: &mut State) -> Result<()> {
    if state.target.is_none() {
        let Some((key, _)) = writer.first(Table::AllCerts, None)? else {
            writer.authority_published(state.generation, state.deadline)?;
            writer.head_published(state.generation)?;
            writer.projection_published(state.projection, state.force_publication)?;
            state.force_publication = false;
            writer.evaluation_published(state.ordered)?;
            state.phase = DONE;
            return Ok(());
        };
        state.target = Some(
            key[..32]
                .try_into()
                .map_err(|_| invalid("governance delegate"))?,
        );
    }
    let target = state.target.ok_or(invalid("governance head target"))?;
    if state.head_grant.is_none() {
        let Some(grant) = state.query(writer, root, Scope(None), target)? else {
            return Ok(());
        };
        state.note_deadline(grant);
        state.head_grant = Some(grant);
        state.clear_query();
    }
    let grant = state.head_grant.ok_or(invalid("governance head grant"))?;
    if !grant.present && !classify_denial(writer, state, &target)? {
        return Ok(());
    }
    let key = hash_key(&target);
    let old = writer.get(Table::CurrentAuthority, &key)?;
    if let Some(record) = old {
        let (old_grant, old_deny) = current_authority_record(writer, record)?;
        admin_token(&mut state.projection, &target, old_grant, old_deny);
    }
    admin_token(&mut state.projection, &target, grant, state.deny);
    let mut e = Encoder::new();
    e.array(4).uint(1).uint(state.generation);
    grant.write(&mut e);
    e.uint(state.deny);
    let record = writer.save_record(old, &e.finish())?;
    writer.put(Table::CurrentAuthority, key, Some(record))?;
    writer.put(
        Table::ActiveAdmins,
        key,
        (grant.present && target != *root).then_some(record),
    )?;
    let mut after = hash_key(&target);
    after[32..].fill(u8::MAX);
    match writer.first(Table::AllCerts, Some(after))? {
        Some((key, _)) => {
            state.target = Some(
                key[..32]
                    .try_into()
                    .map_err(|_| invalid("governance delegate cursor"))?,
            )
        }
        None => {
            writer.authority_published(state.generation, state.deadline)?;
            writer.head_published(state.generation)?;
            writer.projection_published(state.projection, state.force_publication)?;
            state.force_publication = false;
            writer.evaluation_published(state.ordered)?;
            state.phase = DONE;
        }
    }
    state.head_grant = None;
    state.after_cert = None;
    state.deny = 1;
    state.clear_query();
    Ok(())
}

fn current_authority_record(writer: &Write<'_, '_>, record: u64) -> Result<(Grant, u64)> {
    let bytes = writer.record(record)?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 4 || d.uint()? != 1 {
        return Err(invalid("governance current authority format"));
    }
    let _generation = d.uint()?;
    let grant = Grant::read(&mut d)?;
    let deny = d.uint()?;
    d.finish()?;
    if !(1..=5).contains(&deny) {
        return Err(invalid("governance current authority denial"));
    }
    Ok((grant, deny))
}

fn classify_denial(writer: &Write<'_, '_>, state: &mut State, target: &Digest32) -> Result<bool> {
    if state.log == 0 {
        let row = match state.after_cert {
            Some(hash) => writer.first(Table::AllCerts, Some(pair(target, &hash)))?,
            None => writer.at_or_after(Table::AllCerts, hash_key(target))?,
        }
        .filter(|(key, _)| key[..32] == target[..]);
        let Some((key, log)) = row else {
            return Ok(true);
        };
        state.after_cert = Some(
            key[32..]
                .try_into()
                .map_err(|_| invalid("governance denial cursor"))?,
        );
        state.log = log;
    }
    let entry = writer.entry(state.log)?;
    let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&entry)? else {
        return Err(invalid("governance denial kind"));
    };
    if let Some((hash, log)) = authority::next_revocation(writer, target, state.after_revoke)? {
        state.after_revoke = Some(hash);
        let rev = writer.entry(log)?;
        if !Scope(Some(entry.entry_hash())).contains(writer, &rev)?
            && authority::authorized_revoke(writer, &hash, state.generation)?
        {
            state.deny = 5;
            state.clear_query();
            return Ok(true);
        }
        return Ok(false);
    }
    if cert.body.expiry_ms != 0 && cert.body.expiry_ms <= state.now {
        state.deny = state.deny.max(4);
    } else if cert.body.epoch == 0 {
        let record = writer
            .get(Table::IssuerRoles, &hash_key(&entry.entry_hash()))?
            .ok_or(invalid("governance issuer decision missing"))?;
        let bytes = writer.record(record)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 3 || d.uint()? != 1 || d.uint()? != state.generation {
            return Err(invalid("governance issuer decision stale"));
        }
        let issuer = Grant::read(&mut d)?;
        d.finish()?;
        if issuer.present && !cert.body.capability_set.is_within(&issuer.capabilities()) {
            state.deny = state.deny.max(3);
        }
    }
    state.clear_query();
    Ok(false)
}
