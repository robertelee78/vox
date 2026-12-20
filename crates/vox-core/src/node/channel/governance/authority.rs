//! Output-specific authority queries over sealed facts. No complete causal scope
//! or recursive authority map is materialized, including while deciding revokes.

use super::facts::{hash_key, position, Table, Write};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::capability::{Capability, CapabilitySet};
use crate::governance::entry::{GovBody, GovEntry};
use crate::hash::Digest32;
use crate::log::entry::Entry;

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}

/// `None` is the head; `Some(entry)` is its strict causal past.
#[derive(Clone, Copy, Default)]
pub(super) struct Scope(pub Option<Digest32>);

impl Scope {
    pub(super) fn contains(self, writer: &Write<'_, '_>, entry: &Entry) -> Result<bool> {
        match self.0 {
            None => Ok(true),
            Some(scope) => writer.causal_contains(&scope, entry),
        }
    }
}

/// Presence is distinct from an empty granted set, as in the existing evaluator.
#[derive(Clone, Copy, Default)]
pub(super) struct Grant {
    pub present: bool,
    pub admin: bool,
    pub policy: bool,
    pub expiry: u64,
    /// Exact original governing certificate; genesis has none.
    pub source: Option<Digest32>,
}

impl Grant {
    pub(super) fn root() -> Self {
        Self {
            present: true,
            admin: true,
            policy: false,
            expiry: 0,
            source: None,
        }
    }
    pub(super) fn capabilities(self) -> CapabilitySet {
        let mut set = CapabilitySet::new();
        if self.admin {
            set.insert(Capability::Admin);
        }
        if self.policy {
            set.insert(Capability::Policy);
        }
        set
    }
    pub(super) fn grants_policy(self) -> bool {
        self.admin || self.policy
    }
    pub(super) fn write(self, e: &mut Encoder) {
        e.array(3)
            .uint(
                u64::from(self.present)
                    | (u64::from(self.admin) << 1)
                    | (u64::from(self.policy) << 2),
            )
            .uint(self.expiry);
        option(e, self.source);
    }
    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        let arity = d.array()?;
        if !matches!(arity, 2 | 3) {
            return Err(invalid("governance grant arity"));
        }
        let bits = d.uint()?;
        let expiry = d.uint()?;
        let source = if arity == 3 { read_option(d)? } else { None };
        if bits > 7 || (bits & 1 == 0 && (bits != 0 || expiry != 0)) {
            return Err(invalid("governance grant bounds"));
        }
        Ok(Self {
            present: bits & 1 != 0,
            admin: bits & 2 != 0,
            policy: bits & 4 != 0,
            expiry,
            source,
        })
    }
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
                .map_err(|_| invalid("authority query hash"))?,
        )),
        _ => Err(invalid("authority query hash arity")),
    }
}

/// At most one candidate certificate and one revocation are opened by a step.
/// This record is saved with its caller's evaluation cursor between turns.
#[derive(Clone)]
pub(super) struct Query {
    scope: Scope,
    target: Digest32,
    before: Option<u64>,
    candidate: Option<u64>,
    after_revoke: Option<Digest32>,
}

impl Query {
    pub(super) fn new(scope: Scope, target: Digest32) -> Self {
        Self {
            scope,
            target,
            before: None,
            candidate: None,
            after_revoke: None,
        }
    }

    pub(super) fn write(&self, e: &mut Encoder) {
        e.array(5);
        option(e, self.scope.0);
        e.bytes(&self.target);
        match self.before {
            Some(value) => {
                e.array(1).uint(value);
            }
            None => {
                e.array(0);
            }
        }
        match self.candidate {
            Some(value) => {
                e.array(1).uint(value);
            }
            None => {
                e.array(0);
            }
        }
        option(e, self.after_revoke);
    }

    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 5 {
            return Err(invalid("authority query arity"));
        }
        let scope = Scope(read_option(d)?);
        let target = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("authority query target"))?;
        let mut number = || match d.array()? {
            0 => Ok(None),
            1 => Ok(Some(d.uint()?)),
            _ => Err(invalid("authority query number arity")),
        };
        let before = number()?;
        let candidate = number()?;
        let after_revoke = read_option(d)?;
        if candidate == Some(0) || (candidate.is_none() && after_revoke.is_some()) {
            return Err(invalid("authority query bounds"));
        }
        Ok(Self {
            scope,
            target,
            before,
            candidate,
            after_revoke,
        })
    }

    /// Only creator-issued certs can confer authority (#319). Their same-author
    /// order is total. The latest in-scope, unexpired creator certificate is the
    /// only possible governing candidate: if a revoke kills it, that revoke also
    /// kills every earlier candidate. Noncreator certs still participate in the
    /// separate stable-denial classification; they are not silently made valid.
    pub(super) fn advance(
        &mut self,
        writer: &Write<'_, '_>,
        root: &Digest32,
        now_ms: u64,
        generation: u64,
    ) -> Result<Option<Grant>> {
        if self.target == *root {
            return Ok(Some(Grant::root()));
        }
        if self.candidate.is_none() {
            let before = match self.before {
                Some(seq) => position(&self.target, seq),
                None => {
                    let mut key = hash_key(&self.target);
                    key[32..].fill(u8::MAX);
                    key
                }
            };
            let Some((key, log)) = writer
                .last(Table::CreatorCerts, Some(before))?
                .filter(|(key, _)| key[..32] == self.target[..])
            else {
                return Ok(Some(Grant::default()));
            };
            if key[40..].iter().any(|b| *b != 0) {
                return Err(invalid("authority certificate position"));
            }
            let entry = writer.entry(log)?;
            self.before = Some(entry.skeleton.seq);
            let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&entry)? else {
                return Err(invalid("authority certificate locator kind"));
            };
            if cert.body.issuer_id != *root
                || cert.body.delegate_id() != self.target
                || entry.skeleton.author_id != *root
            {
                return Err(invalid("authority certificate locator binding"));
            }
            if cert.body.epoch != 0
                || !writer.fork_safe(&entry)?
                || writer
                    .get(Table::Incomplete, &hash_key(&entry.entry_hash()))?
                    .is_some()
                || (cert.body.expiry_ms != 0 && cert.body.expiry_ms <= now_ms)
                || !self.scope.contains(writer, &entry)?
            {
                return Ok(None);
            }
            self.candidate = Some(log);
            self.after_revoke = None;
            return Ok(None);
        }
        let log = self
            .candidate
            .ok_or(invalid("authority candidate missing"))?;
        let candidate = writer.entry(log)?;
        let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&candidate)? else {
            return Err(invalid("authority candidate kind"));
        };
        match next_revocation(writer, &self.target, self.after_revoke)? {
            None => Ok(Some(Grant {
                present: true,
                admin: cert
                    .body
                    .capability_set
                    .iter()
                    .any(|c| *c == Capability::Admin),
                policy: cert
                    .body
                    .capability_set
                    .iter()
                    .any(|c| *c == Capability::Policy),
                expiry: cert.body.expiry_ms,
                source: Some(candidate.entry_hash()),
            })),
            Some((hash, revoke_log)) => {
                self.after_revoke = Some(hash);
                let revoke = writer.entry(revoke_log)?;
                if writer.get(Table::Incomplete, &hash_key(&hash))?.is_some()
                    || !self.scope.contains(writer, &revoke)?
                {
                    return Ok(None);
                }
                let GovBody::AdminRevocation(body) = GovEntry::body_bound_to(&revoke)? else {
                    return Err(invalid("authority revoke locator kind"));
                };
                let Some(named) =
                    writer.get(Table::Hashes, &hash_key(&body.body.revoked_delegation_hash))?
                else {
                    return Err(invalid("authority revoke target missing"));
                };
                let named = writer.entry(named)?;
                if !self.scope.contains(writer, &named)? {
                    return Ok(None);
                }
                if authorized_revoke(writer, &hash, generation)?
                    && !Scope(Some(candidate.entry_hash())).contains(writer, &revoke)?
                {
                    return Ok(Some(Grant::default()));
                }
                Ok(None)
            }
        }
    }
}

pub(super) fn next_revocation(
    writer: &Write<'_, '_>,
    target: &Digest32,
    after: Option<Digest32>,
) -> Result<Option<(Digest32, u64)>> {
    let mut key = hash_key(target);
    let row = match after {
        Some(after) => {
            key[32..].copy_from_slice(&after);
            writer.first(Table::Revocations, Some(key))?
        }
        None => writer.at_or_after(Table::Revocations, key)?,
    };
    row.filter(|(key, _)| key[..32] == target[..])
        .map(|(key, log)| {
            Ok((
                key[32..]
                    .try_into()
                    .map_err(|_| invalid("authority revoke cursor"))?,
                log,
            ))
        })
        .transpose()
}

pub(super) fn authorized_revoke(
    writer: &Write<'_, '_>,
    hash: &Digest32,
    generation: u64,
) -> Result<bool> {
    let record = writer
        .get(Table::RevocationDecisions, &hash_key(hash))?
        .ok_or(invalid("governance revocation decision not ready"))?;
    let bytes = writer.record(record)?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 3 || d.uint()? != 1 || d.uint()? != generation {
        return Err(invalid("governance revocation decision stale"));
    }
    let authorized = match d.uint()? {
        0 => false,
        1 => true,
        _ => return Err(invalid("governance revocation decision boolean")),
    };
    d.finish()?;
    Ok(authorized)
}

pub(super) fn save_revocation(
    writer: &mut Write<'_, '_>,
    hash: &Digest32,
    generation: u64,
    authorized: bool,
) -> Result<()> {
    let key = hash_key(hash);
    let old = writer.get(Table::RevocationDecisions, &key)?;
    let mut e = Encoder::new();
    e.array(3)
        .uint(1)
        .uint(generation)
        .uint(u64::from(authorized));
    let record = writer.save_record(old, &e.finish())?;
    writer.put(Table::RevocationDecisions, key, Some(record))?;
    if authorized {
        let log = writer
            .evidence_locator(hash)?
            .ok_or(invalid("fence revocation source missing"))?;
        let entry = writer.entry(log)?;
        let GovBody::AdminRevocation(revocation) = GovEntry::body_bound_to(&entry)? else {
            return Err(invalid("fence revocation original kind"));
        };
        let named_log = writer
            .evidence_locator(&revocation.body.revoked_delegation_hash)?
            .ok_or(invalid("fence revocation certificate missing"))?;
        let GovBody::AdminCert(named) = GovEntry::body_bound_to(&writer.entry(named_log)?)? else {
            return Err(invalid("fence revocation certificate kind"));
        };
        let mut index = hash_key(&named.body.delegate_id());
        index[32..].copy_from_slice(&entry.skeleton.author_id);
        let previous = writer.get(Table::FenceRevocations, &index)?;
        let replaces = if let Some(previous) = previous {
            let bytes = writer.record(previous)?;
            let mut d = Decoder::new(&bytes);
            if d.array()? != 3 || d.uint()? != 1 {
                return Err(invalid("fence revocation index"));
            }
            let old_generation = d.uint()?;
            let old_log = d.uint()?;
            d.finish()?;
            old_generation != generation
                || writer.entry(old_log)?.skeleton.seq <= entry.skeleton.seq
        } else {
            true
        };
        if replaces {
            let mut e = Encoder::new();
            e.array(3).uint(1).uint(generation).uint(log);
            let record = writer.save_record(previous, &e.finish())?;
            writer.put(Table::FenceRevocations, index, Some(record))?;
        }
    }
    Ok(())
}

/// A persisted, bounded scan of root cutoffs and their causal restorations.
#[derive(Clone)]
pub(super) struct RootCutoff {
    action: Digest32,
    author: Digest32,
    phase: u64,
    after: Option<Digest32>,
    cutoff: Option<Digest32>,
    restore_after: Option<Digest32>,
    cert_after: Option<u64>,
}

impl RootCutoff {
    pub(super) fn new(action: Digest32, author: Digest32) -> Self {
        Self {
            action,
            author,
            phase: 0,
            after: None,
            cutoff: None,
            restore_after: None,
            cert_after: None,
        }
    }

    pub(super) fn write(&self, e: &mut Encoder) {
        e.array(7)
            .bytes(&self.action)
            .bytes(&self.author)
            .uint(self.phase);
        option(e, self.after);
        option(e, self.cutoff);
        option(e, self.restore_after);
        match self.cert_after {
            Some(seq) => {
                e.array(1).uint(seq);
            }
            None => {
                e.array(0);
            }
        }
    }

    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 7 {
            return Err(invalid("root cutoff cursor arity"));
        }
        let action = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("root cutoff action"))?;
        let author = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("root cutoff author"))?;
        let phase = d.uint()?;
        let after = read_option(d)?;
        let cutoff = read_option(d)?;
        let restore_after = read_option(d)?;
        let cert_after = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(invalid("root cutoff certificate cursor")),
        };
        if phase > 4 || (matches!(phase, 1 | 3) != cutoff.is_some()) {
            return Err(invalid("root cutoff cursor bounds"));
        }
        Ok(Self {
            action,
            author,
            phase,
            after,
            cutoff,
            restore_after,
            cert_after,
        })
    }

    /// `None` means more bounded work; `Some(false)` rejects the act.
    pub(super) fn advance(
        &mut self,
        writer: &Write<'_, '_>,
        root: &Digest32,
        generation: u64,
    ) -> Result<Option<bool>> {
        if self.author == *root {
            return Ok(Some(true));
        }
        let action_log = writer
            .evidence_locator(&self.action)?
            .ok_or(invalid("root cutoff action missing"))?;
        let action = writer.entry(action_log)?;
        match self.phase {
            0 => {
                let Some((hash, log)) =
                    member_row(writer, Table::MemberRemovals, &self.author, self.after)?
                else {
                    self.phase = 2;
                    self.after = None;
                    return Ok(None);
                };
                self.after = Some(hash);
                let removal = writer.entry(log)?;
                if removal.skeleton.author_id != *root
                    || writer.get(Table::MemberDecisions, &hash_key(&hash))? != Some(generation)
                    || Scope(Some(hash)).contains(writer, &action)?
                {
                    return Ok(None);
                }
                self.cutoff = Some(hash);
                self.restore_after = None;
                self.phase = 1;
                Ok(None)
            }
            1 => {
                let cutoff = self.cutoff.ok_or(invalid("root removal cutoff missing"))?;
                let Some((hash, log)) = member_row(
                    writer,
                    Table::MemberReadmissions,
                    &self.author,
                    self.restore_after,
                )?
                else {
                    return Ok(Some(false));
                };
                self.restore_after = Some(hash);
                if writer.get(Table::MemberDecisions, &hash_key(&hash))? != Some(generation) {
                    return Ok(None);
                }
                let readmission = writer.entry(log)?;
                let GovBody::MemberReadmission(body) = GovEntry::body_bound_to(&readmission)?
                else {
                    return Err(invalid("root readmission locator kind"));
                };
                let cutoff_log = writer
                    .evidence_locator(&cutoff)?
                    .ok_or(invalid("root removal cutoff locator"))?;
                if readmission.skeleton.author_id == *root
                    && body.removal_entry_hashes.binary_search(&cutoff).is_ok()
                    && Scope(Some(hash)).contains(writer, &writer.entry(cutoff_log)?)?
                    && Scope(Some(self.action)).contains(writer, &readmission)?
                {
                    self.phase = 0;
                    self.cutoff = None;
                    self.restore_after = None;
                }
                Ok(None)
            }
            2 => {
                let Some((hash, log)) = next_revocation(writer, &self.author, self.after)? else {
                    self.phase = 4;
                    return Ok(Some(true));
                };
                self.after = Some(hash);
                let revoke = writer.entry(log)?;
                if revoke.skeleton.author_id != *root
                    || writer
                        .get(Table::RevocationDecisions, &hash_key(&hash))?
                        .is_none()
                    || !authorized_revoke(writer, &hash, generation)?
                    || Scope(Some(hash)).contains(writer, &action)?
                {
                    return Ok(None);
                }
                self.cutoff = Some(hash);
                self.cert_after = None;
                self.phase = 3;
                Ok(None)
            }
            3 => {
                let cutoff = self
                    .cutoff
                    .ok_or(invalid("root revocation cutoff missing"))?;
                let row = match self.cert_after {
                    Some(seq) => {
                        writer.first(Table::CreatorCerts, Some(position(&self.author, seq)))?
                    }
                    None => writer.at_or_after(Table::CreatorCerts, hash_key(&self.author))?,
                };
                let Some((_, log)) = row.filter(|(key, _)| key[..32] == self.author[..]) else {
                    return Ok(Some(false));
                };
                let cert = writer.entry(log)?;
                self.cert_after = Some(cert.skeleton.seq);
                let GovBody::AdminCert(body) = GovEntry::body_bound_to(&cert)? else {
                    return Err(invalid("root restoration certificate kind"));
                };
                let cutoff_log = writer
                    .evidence_locator(&cutoff)?
                    .ok_or(invalid("root revocation cutoff locator"))?;
                if cert.skeleton.author_id == *root
                    && writer.fork_safe(&cert)?
                    && body.body.epoch == 0
                    && body.body.issuer_id == *root
                    && body.body.delegate_id() == self.author
                    && Scope(Some(cert.entry_hash()))
                        .contains(writer, &writer.entry(cutoff_log)?)?
                    && Scope(Some(self.action)).contains(writer, &cert)?
                {
                    self.phase = 2;
                    self.cutoff = None;
                    self.cert_after = None;
                }
                Ok(None)
            }
            4 => Ok(Some(true)),
            _ => Err(invalid("root cutoff phase")),
        }
    }
}

fn member_row(
    writer: &Write<'_, '_>,
    table: Table,
    target: &Digest32,
    after: Option<Digest32>,
) -> Result<Option<(Digest32, u64)>> {
    let mut key = hash_key(target);
    let row = if let Some(after) = after {
        key[32..].copy_from_slice(&after);
        writer.first(table, Some(key))?
    } else {
        writer.at_or_after(table, key)?
    };
    row.filter(|(key, _)| key[..32] == target[..])
        .map(|(key, log)| {
            Ok((
                key[32..]
                    .try_into()
                    .map_err(|_| invalid("member cutoff locator"))?,
                log,
            ))
        })
        .transpose()
}
