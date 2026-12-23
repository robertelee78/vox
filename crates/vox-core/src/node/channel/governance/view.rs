//! Bounded named-index reconstruction of current semantic governance facts. Historical notices
//! and durable authority checks use ephemeral checked readers; none survives a turn.

use super::authority::Grant;
use super::facts::{hash_key, Read, Table};
use super::fold::{self, kind_key};
use crate::atrest::sek::Sek;
use crate::cbor::Decoder;
use crate::error::{Error, Result};
use crate::governance::entry::{GovBody, GovEntry};
use crate::governance::evaluator::{DenyReason, Lifecycle};
use crate::governance::genesis::{ChannelPolicy, Genesis};
use crate::hash::Digest32;
use crate::log::entry::Entry;
use crate::nat::bootstrap::BootstrapSet;
use crate::node::store::Store;

pub(in crate::node::channel) const REFRESHING: &str =
    "room governance is refreshing; try again when it is ready";
pub(in crate::node::channel) const PAGE_ROWS: usize = 64;

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}
fn pair(left: &Digest32, right: &Digest32) -> [u8; 64] {
    let mut key = hash_key(left);
    key[32..].copy_from_slice(right);
    key
}

// A blocking task can be rejected or cancelled when its runtime shuts down. If that happens,
// its captured value must still leave the caller's critical section before it is destroyed.
struct Retire<T: Send + 'static>(Option<T>);

impl<T: Send + 'static> Retire<T> {
    fn release(mut self) {
        drop(self.0.take());
    }
}

impl<T: Send + 'static> Drop for Retire<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take() {
            drop(std::thread::spawn(move || drop(value)));
        }
    }
}

fn retire_native<T: Send + 'static>(value: T) {
    let retired = Retire(Some(value));
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        drop(runtime.spawn_blocking(move || retired.release()));
    } else {
        drop(retired);
    }
}

/// No historical event list, no snapshot and no Store reference survives in the
/// Channel's last-good display. Names and bootstrap addresses have wire bounds.
#[derive(Clone, Debug)]
pub(in crate::node::channel) struct Display {
    pub name: Option<String>,
    pub policy: ChannelPolicy,
    pub step_ttl_ms: u64,
    pub step_policy_signed: bool,
    pub lifecycle: Lifecycle,
    pub anchors: Option<BootstrapSet>,
    pub revision: u64,
    pub valid_until: u64,
}
impl Display {
    pub(in crate::node::channel) fn genesis(genesis: &Genesis) -> Self {
        Self {
            name: None,
            policy: genesis.body.policy,
            step_ttl_ms: crate::governance::step_policy::DEFAULT_STEP_TTL_MS,
            step_policy_signed: false,
            lifecycle: Lifecycle::default(),
            anchors: None,
            revision: 0,
            valid_until: 0,
        }
    }
}

/// A room's current consent facts held in memory (ADR-038 FX-22): each author/target's
/// granted or revoked sequence, each author's reset, and each pair's latest revocation. This same
/// projection serves saved readers and user pagination, including off-roster identities.
/// Reconstruction is bounded per turn, rather than narrowing the identities callers may query.
/// Persistent ordered trees keep snapshots immutable without copying the full projection:
/// cloning this value shares roots, and mutation copies only the affected search paths.
/// The nested target maps also share roots when an author-map node is copied.
#[derive(Clone, Default)]
pub(in crate::node::channel) struct ConsentFacts {
    consent: imbl::OrdMap<Digest32, imbl::OrdMap<Digest32, Consent>>,
    resets: imbl::OrdMap<Digest32, u64>,
    /// Each revoked pair's latest revocation: `(sequence, epoch, new_chain_id)`.
    revoked: imbl::OrdMap<[u8; 64], (u64, u64, u64)>,
}

impl Drop for ConsentFacts {
    fn drop(&mut self) {
        if !self.consent.is_empty() || !self.resets.is_empty() || !self.revoked.is_empty() {
            retire_native((
                std::mem::take(&mut self.consent),
                std::mem::take(&mut self.resets),
                std::mem::take(&mut self.revoked),
            ));
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::node::channel) enum Consent {
    Granted(u64),
    Revoked(u64),
}

impl ConsentFacts {
    pub(in crate::node::channel) fn set_consent(
        &mut self,
        author: Digest32,
        target: Digest32,
        state: Option<Consent>,
    ) {
        match state {
            Some(state) => {
                self.consent
                    .entry(author)
                    .or_default()
                    .insert(target, state);
            }
            None => {
                if let Some(readers) = self.consent.get_mut(&author) {
                    readers.remove(&target);
                    if readers.is_empty() {
                        self.consent.remove(&author);
                    }
                }
            }
        }
    }

    pub(in crate::node::channel) fn set_reset(&mut self, author: Digest32, seq: Option<u64>) {
        match seq {
            Some(seq) => {
                self.resets.insert(author, seq);
            }
            None => {
                self.resets.remove(&author);
            }
        }
    }

    pub(in crate::node::channel) fn set_latest_revocation(
        &mut self,
        author: Digest32,
        target: Digest32,
        revocation: Option<(u64, u64, u64)>,
    ) {
        match revocation {
            Some(revocation) => {
                self.revoked.insert(pair(&author, &target), revocation);
            }
            None => {
                self.revoked.remove(&pair(&author, &target));
            }
        }
    }

    /// Apply one newly committed current-input fact without consulting storage. Older arrivals
    /// cannot replace a newer fact, exactly as `facts::Write::latest` behaves.
    pub(in crate::node::channel) fn observe(&mut self, author: Digest32, seq: u64, body: &GovBody) {
        match body {
            GovBody::ConsentGrant(grant) if grant.body.epoch == 0 => {
                let target = grant.body.target_id;
                let readers = self.consent.entry(author).or_default();
                let replace = readers.get(&target).is_none_or(|state| match state {
                    Consent::Granted(held) | Consent::Revoked(held) => *held < seq,
                });
                if replace {
                    readers.insert(target, Consent::Granted(seq));
                }
            }
            GovBody::ConsentRevocation(revoke) => {
                let target = revoke.body.target_id;
                let key = pair(&author, &target);
                if self
                    .revoked
                    .get(&key)
                    .is_none_or(|(held, _, _)| *held < seq)
                {
                    self.revoked
                        .insert(key, (seq, revoke.body.epoch, revoke.body.new_chain_id));
                }
                if revoke.body.epoch == 0 {
                    let readers = self.consent.entry(author).or_default();
                    let replace = readers.get(&target).is_none_or(|state| match state {
                        Consent::Granted(held) | Consent::Revoked(held) => *held < seq,
                    });
                    if replace {
                        readers.insert(target, Consent::Revoked(seq));
                    }
                }
            }
            GovBody::Presence(presence) if presence.body.here && presence.body.epoch == 0 => {
                let reset = self.resets.entry(author).or_default();
                *reset = (*reset).max(seq);
            }
            _ => {}
        }
    }

    /// Whether the reader holds a current grant after the author's reset.
    pub(in crate::node::channel) fn can_read(&self, reader: &Digest32, author: &Digest32) -> bool {
        self.grant_sequence(author, reader).is_some()
    }

    /// Whether the author's latest consent to `target` on the log is a signed withdrawal, not a
    /// grant set aside by the author's own reset (its statement that it is back).
    pub(in crate::node::channel) fn withdrew(&self, author: &Digest32, target: &Digest32) -> bool {
        matches!(
            self.consent
                .get(author)
                .and_then(|readers| readers.get(target)),
            Some(Consent::Revoked(_))
        )
    }

    /// The current granted sequence, after applying the author's reset.
    pub(in crate::node::channel) fn grant_sequence(
        &self,
        author: &Digest32,
        target: &Digest32,
    ) -> Option<u64> {
        match self
            .consent
            .get(author)
            .and_then(|readers| readers.get(target))
        {
            Some(Consent::Granted(seq)) if *seq > self.resets.get(author).copied().unwrap_or(0) => {
                Some(*seq)
            }
            _ => None,
        }
    }

    /// The latest authenticated revocation for this pair, if any: `(epoch, new_chain_id)`, the
    /// author's generation from which the target was cut off.
    pub(in crate::node::channel) fn latest_revocation(
        &self,
        author: &Digest32,
        target: &Digest32,
    ) -> Option<(u64, u64)> {
        self.revoked
            .get(&pair(author, target))
            .map(|(_, epoch, cut)| (*epoch, *cut))
    }
}

/// Folded current values, not index rows or retained source bodies. Off-roster identities keep
/// their exact lookup and pagination semantics; only reconstruction work is page-bounded.
#[derive(Default)]
pub(in crate::node::channel) struct SemanticFacts {
    authority: std::collections::BTreeMap<Digest32, Grant>,
    shares: std::collections::BTreeMap<(Digest32, Digest32), Option<super::super::Share>>,
    fingerprints: std::collections::BTreeMap<(Digest32, Digest32), Digest32>,
    consent: std::sync::Arc<ConsentFacts>,
    admin_clock: Option<u64>,
}

impl Drop for SemanticFacts {
    fn drop(&mut self) {
        if !self.authority.is_empty() || !self.shares.is_empty() || !self.fingerprints.is_empty() {
            retire_native((
                std::mem::take(&mut self.authority),
                std::mem::take(&mut self.shares),
                std::mem::take(&mut self.fingerprints),
            ));
        }
    }
}

#[derive(Default)]
pub(in crate::node::channel) struct SemanticState {
    source: Option<(u64, u64)>,
    /// What the installed facts were read from (`semantic_inputs`).
    inputs: Option<(Digest32, Digest32)>,
    ready: bool,
    facts: SemanticFacts,
    building: Option<SemanticBuild>,
    serial: u64,
    /// A worker holds the build (`take_work`); consent inputs mirrored meanwhile wait here
    /// for it (`install`).
    out: bool,
    missed: Vec<(Digest32, u64, GovBody)>,
}

struct SemanticBuild {
    source: (u64, u64),
    /// What it reads (`semantic_inputs`): the part no mirrored input changes, and the whole.
    inputs: (Digest32, Digest32),
    phase: usize,
    after: Option<[u8; 64]>,
    facts: SemanticFacts,
}

/// Owned rebuild continuation. Preparation moves only partial semantic maps; the published
/// last-good values remain available in the room throughout native worker execution.
pub(in crate::node::channel) struct SemanticWork {
    serial: u64,
    source: Option<(u64, u64)>,
    inputs: Option<(Digest32, Digest32)>,
    building: Option<SemanticBuild>,
    ready: bool,
    completed: bool,
    /// The installed facts stand for a new `source` without being read again.
    restamped: bool,
    admin_clock: Option<Option<u64>>,
}

/// Everything the semantic facts read: the rows of their tables and of the fork boundaries,
/// and the authority generation the current-authority rows are stamped with. A table's root
/// is new whenever its rows change. Entries are named by their log locators and never change.
/// Returned as the part no mirrored input changes (authority, shares, fork boundaries) and
/// the whole. Every write to the consent tables is a committed current input, which
/// `observe_consent` applies to the facts and to the build as `facts::Write::current_input`
/// applies it to the rows: latest sequence wins.
fn semantic_inputs(view: &View<'_>) -> (Digest32, Digest32) {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"vox/governance-semantic-inputs/v1");
    hash.update(view.facts.authority_generation().to_be_bytes());
    for table in [Table::CurrentAuthority, Table::Shares, Table::ForkBoundary] {
        hash.update(view.facts.root(table).to_be_bytes());
    }
    let authority: Digest32 = hash.clone().finalize().into();
    for table in [Table::Consent, Table::ConsentReset, Table::EverRevoked] {
        hash.update(view.facts.root(table).to_be_bytes());
    }
    (authority, hash.finalize().into())
}

impl SemanticState {
    pub(in crate::node::channel) fn invalidate(&mut self) -> Result<()> {
        self.serial = self
            .serial
            .checked_add(1)
            .ok_or(invalid("governance semantic input generation exhausted"))?;
        Ok(())
    }

    /// Withdraw public authority but retain the last completed basis for comparison after
    /// canonical work settles. Sequence-only receipts fence workers without retiring it.
    /// The build in hand is kept (ADR-056 D-2): a consent change is mirrored into it, and a
    /// change to anything else it read discards it at its next turn (`SemanticWork::advance`).
    pub(in crate::node::channel) fn retire(&mut self) -> Result<()> {
        self.invalidate()?;
        self.ready = false;
        Ok(())
    }

    pub(in crate::node::channel) fn observe_consent(
        &mut self,
        author: Digest32,
        seq: u64,
        body: &GovBody,
    ) -> Result<()> {
        self.invalidate()?;
        let changes_consent = match body {
            GovBody::ConsentGrant(grant) => grant.body.epoch == 0,
            GovBody::ConsentRevocation(_) => true,
            GovBody::Presence(presence) => presence.body.here && presence.body.epoch == 0,
            _ => false,
        };
        if !changes_consent {
            return Ok(());
        }
        std::sync::Arc::make_mut(&mut self.facts.consent).observe(author, seq, body);
        if let Some(build) = &mut self.building {
            std::sync::Arc::make_mut(&mut build.facts.consent).observe(author, seq, body);
        } else if self.out {
            self.missed.push((author, seq, body.clone()));
        }
        Ok(())
    }

    pub(in crate::node::channel) fn consent_facts(&self) -> Option<std::sync::Arc<ConsentFacts>> {
        self.source
            .filter(|_| self.ready)
            .map(|_| std::sync::Arc::clone(&self.facts.consent))
    }

    /// What an installation changes of these facts as readers take them: readiness, the basis
    /// the installed facts were built from, and the admin clock ([`Self::install`]).
    pub(in crate::node::channel) fn installed(&self) -> (bool, Option<(u64, u64)>, Option<u64>) {
        (self.ready, self.source, self.facts.admin_clock)
    }

    pub(in crate::node::channel) fn take_work(&mut self) -> SemanticWork {
        let building = self.building.take();
        self.out = building.is_some();
        self.missed.clear();
        SemanticWork {
            serial: self.serial,
            source: self.source,
            inputs: self.inputs,
            building,
            ready: false,
            completed: false,
            restamped: false,
            admin_clock: None,
        }
    }

    pub(in crate::node::channel) fn matches(&self, work: &SemanticWork) -> bool {
        self.serial == work.serial
    }

    pub(in crate::node::channel) fn install(&mut self, mut work: SemanticWork) -> bool {
        let out = std::mem::take(&mut self.out);
        let missed = std::mem::take(&mut self.missed);
        if !self.matches(&work) {
            // An input arrived while a worker held the build: the build comes back with the
            // consent inputs mirrored meanwhile, and its next turn judges the rest.
            if out && self.building.is_none() {
                if let Some(mut build) = work.building.take() {
                    for (author, seq, body) in &missed {
                        std::sync::Arc::make_mut(&mut build.facts.consent)
                            .observe(*author, *seq, body);
                    }
                    self.building = Some(build);
                }
            }
            return false;
        }
        if work.completed {
            let Some(mut build) = work.building.take() else {
                return false;
            };
            std::mem::swap(&mut self.facts, &mut build.facts);
            self.source = work.source;
            self.inputs = work.inputs;
        } else if work.restamped {
            self.source = work.source;
            self.inputs = work.inputs;
        }
        if let Some(clock) = work.admin_clock {
            self.facts.admin_clock = clock;
        }
        self.ready = work.ready;
        self.building = work.building;
        true
    }

    pub(in crate::node::channel) fn advance(&mut self, view: &View<'_>) -> Result<bool> {
        let mut work = self.take_work();
        let ready = work.advance(view)?;
        self.install(work);
        Ok(ready)
    }

    pub(in crate::node::channel) fn current(
        &self,
        revision: u64,
        deadline: u64,
    ) -> Result<&SemanticFacts> {
        if !self.ready || self.source != Some((revision, deadline)) {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(&self.facts)
    }
}

impl SemanticWork {
    /// Named current-index slots only, never historical log replay. A turn retains folded
    /// values and a scalar cursor and inspects at most one production page in total.
    pub(in crate::node::channel) fn advance(&mut self, view: &View<'_>) -> Result<bool> {
        self.ready = false;
        let source = (view.revision(), view.facts.deadline());
        let inputs = semantic_inputs(view);
        self.admin_clock = Some(view.admin_clock());
        if self.source == Some(source) {
            // The display did not move: a consent change that moved a table root without
            // changing a semantic value (an equal grant again) was mirrored into these facts as
            // it committed (`observe_consent`); they stand for the new inputs.
            if self
                .inputs
                .is_some_and(|held| held.0 == inputs.0 && held.1 != inputs.1)
            {
                self.inputs = Some(inputs);
                self.restamped = true;
            }
            self.ready = true;
            return Ok(true);
        }
        // ADR-056 D-2: the display moved (a rename, a policy) but nothing these facts read did:
        // the installed facts are exactly what a new build would read, so they stand for it.
        if self.source.is_some() && self.inputs == Some(inputs) {
            self.source = Some(source);
            self.restamped = true;
            self.ready = true;
            return Ok(true);
        }
        match &mut self.building {
            // The work in hand is kept while nothing it read changed but the consent tables:
            // every consent change was mirrored into it as it committed (`observe_consent`,
            // or `install` for one met while a worker held it), so the build now stands for
            // the new display and inputs. A change to authority, shares or fork boundaries
            // starts the build again.
            Some(build) if build.inputs.0 == inputs.0 => {
                build.source = source;
                build.inputs = inputs;
            }
            _ => {
                let mut facts = SemanticFacts::default();
                facts.admin_clock = view.admin_clock();
                self.building = Some(SemanticBuild {
                    source,
                    inputs,
                    phase: 0,
                    after: None,
                    facts,
                });
            }
        }
        let build = self
            .building
            .as_mut()
            .ok_or(invalid("governance semantic build"))?;
        let tables = [
            Table::CurrentAuthority,
            Table::Shares,
            Table::Consent,
            Table::ConsentReset,
            Table::EverRevoked,
        ];
        let mut inspected = 0;
        while build.phase < tables.len() && inspected < PAGE_ROWS {
            let Some((key, log)) = view.facts.first(tables[build.phase], build.after)? else {
                build.phase += 1;
                build.after = None;
                continue;
            };
            inspected += 1;
            build.after = Some(key);
            let author: Digest32 = key[..32]
                .try_into()
                .map_err(|_| invalid("governance semantic author"))?;
            let target: Digest32 = key[32..]
                .try_into()
                .map_err(|_| invalid("governance semantic target"))?;
            match build.phase {
                0 => {
                    if target != [0; 32] {
                        return Err(invalid("governance authority key padding"));
                    }
                    let grant = view.authority(&author)?.0;
                    if grant.present && author != view.root {
                        build.facts.authority.insert(author, grant);
                    }
                }
                1 => {
                    let share = view.share_record(log, &author, &target)?;
                    if let Some(share) = &share {
                        let fingerprint = crate::governance::share::service_fingerprint(
                            view.room,
                            &author,
                            &share.name,
                        );
                        build
                            .facts
                            .fingerprints
                            .insert((author, fingerprint), target);
                    }
                    build.facts.shares.insert((author, target), share);
                }
                2 => {
                    std::sync::Arc::make_mut(&mut build.facts.consent).set_consent(
                        author,
                        target,
                        view.consent_state(&author, &target)?,
                    );
                }
                3 => {
                    if target != [0; 32] {
                        return Err(invalid("governance reset key padding"));
                    }
                    std::sync::Arc::make_mut(&mut build.facts.consent)
                        .set_reset(author, view.consent_reset(&author)?);
                }
                4 => {
                    std::sync::Arc::make_mut(&mut build.facts.consent).set_latest_revocation(
                        author,
                        target,
                        view.latest_revocation(&author, &target)?,
                    );
                }
                _ => return Err(invalid("governance semantic phase")),
            }
        }
        if build.phase != tables.len() {
            return Ok(false);
        }
        self.source = Some(build.source);
        self.inputs = Some(build.inputs);
        // The same owned maps become the completed result; never reserve a second
        // inline SemanticFacts payload or allocate another capsule at this boundary.
        self.completed = true;
        self.ready = true;
        Ok(true)
    }
}

impl SemanticFacts {
    pub(in crate::node::channel) fn admin_clock(&self) -> Option<u64> {
        self.admin_clock
    }

    pub(in crate::node::channel) fn is_admin(&self, target: &Digest32, root: &Digest32) -> bool {
        target == root
            || self
                .authority
                .get(target)
                .is_some_and(|grant| grant.present)
    }

    pub(in crate::node::channel) fn grants_policy(
        &self,
        target: &Digest32,
        root: &Digest32,
    ) -> bool {
        target == root
            || self
                .authority
                .get(target)
                .is_some_and(|grant| grant.present && grant.grants_policy())
    }

    pub(in crate::node::channel) fn share_exact(
        &self,
        host: &Digest32,
        name: &str,
    ) -> Result<Option<super::super::Share>> {
        let hash = crate::hash::sha256(name.as_bytes());
        let share = self.shares.get(&(*host, hash)).and_then(Option::as_ref);
        if share.is_some_and(|share| share.name != name) {
            return Err(invalid("governance share name binding"));
        }
        Ok(share.cloned())
    }

    pub(in crate::node::channel) fn share_selector(
        &self,
        host: &Digest32,
        selector: &str,
    ) -> Result<Option<super::super::Share>> {
        if let Some(share) = self.share_exact(host, selector)? {
            return Ok(Some(share));
        }
        let Ok(fingerprint) = crate::node::link::b32_decode(selector, "service fingerprint") else {
            return Ok(None);
        };
        let Some(name) = self.fingerprints.get(&(*host, fingerprint)) else {
            return Ok(None);
        };
        Ok(self.shares.get(&(*host, *name)).and_then(Clone::clone))
    }

    pub(in crate::node::channel) fn admins(
        &self,
        after: Option<Digest32>,
        limit: usize,
    ) -> TargetPage {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut rows = Vec::new();
        for (target, _) in self
            .authority
            .range((after.map_or(Unbounded, Excluded), Unbounded))
        {
            rows.push(*target);
            if rows.len() == limit.clamp(1, PAGE_ROWS) {
                return TargetPage {
                    rows,
                    next: Some(*target),
                };
            }
        }
        TargetPage { rows, next: None }
    }

    pub(in crate::node::channel) fn shares(
        &self,
        after: Option<(Digest32, Digest32)>,
        limit: usize,
    ) -> SharePage {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut rows = Vec::new();
        for (inspected, (key, share)) in self
            .shares
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .enumerate()
        {
            if let Some(share) = share {
                rows.push(share.clone());
            }
            if inspected + 1 == limit.clamp(1, PAGE_ROWS) {
                return SharePage {
                    rows,
                    next: Some(*key),
                };
            }
        }
        SharePage { rows, next: None }
    }

    pub(in crate::node::channel) fn consenters(
        &self,
        author: &Digest32,
        after: Option<Digest32>,
        limit: usize,
    ) -> TargetPage {
        use std::ops::Bound::{Excluded, Unbounded};
        let Some(readers) = self.consent.consent.get(author) else {
            return TargetPage {
                rows: Vec::new(),
                next: None,
            };
        };
        let mut rows = Vec::new();
        for (inspected, (target, _)) in readers
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .enumerate()
        {
            if self.consent.can_read(target, author) {
                rows.push(*target);
            }
            if inspected + 1 == limit.clamp(1, PAGE_ROWS) {
                return TargetPage {
                    rows,
                    next: Some(*target),
                };
            }
        }
        TargetPage { rows, next: None }
    }
}

pub(in crate::node::channel) struct View<'a> {
    facts: Read<'a>,
    root: Digest32,
    room: &'a Digest32,
}
impl<'a> View<'a> {
    pub(in crate::node::channel) fn revision(&self) -> u64 {
        self.facts.revision()
    }

    pub(in crate::node::channel) fn authority_generation(&self) -> u64 {
        self.facts.authority_generation()
    }

    /// Issuing a removal never falls back past a certificate carrying an expiry.
    pub(super) fn require_member_removal_certificate(&self, target: &Digest32) -> Result<()> {
        if target == &self.root {
            return Ok(());
        }
        let mut before = hash_key(target);
        before[32..].fill(u8::MAX);
        let row = self
            .facts
            .last(Table::CreatorCerts, Some(before))?
            .filter(|(key, _)| key[..32] == target[..]);
        let Some((_, log)) = row else {
            return Err(Error::Profile("room policy authority required"));
        };
        let entry = self.facts.entry(log)?;
        let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&entry)? else {
            return Err(invalid("member removal certificate kind"));
        };
        if cert.body.issuer_id != self.root
            || cert.body.delegate_id() != *target
            || entry.skeleton.author_id != self.root
        {
            return Err(invalid("member removal certificate binding"));
        }
        if cert.body.expiry_ms != 0 {
            return Err(Error::Profile(
                "this admin delegation has an expiry and cannot remove members; ask the room creator",
            ));
        }
        Ok(())
    }

    /// Whether the current checked fold accepted this exact member fact.
    pub(in crate::node::channel) fn member_governance_applied(
        &self,
        hash: &Digest32,
    ) -> Result<bool> {
        Ok(self.facts.get(Table::MemberDecisions, &hash_key(hash))?
            == Some(self.facts.authority_generation()))
    }

    /// Validated removal log hashes, in bytewise order.
    pub(in crate::node::channel) fn validated_member_removals(
        &self,
        target: &Digest32,
    ) -> Result<Vec<Digest32>> {
        let mut next = self
            .facts
            .at_or_after(Table::MemberRemovals, pair(target, &[0; 32]))?;
        let mut hashes = Vec::new();
        while let Some((key, log)) = next {
            if key[..32] != target[..] {
                break;
            }
            next = self.facts.first(Table::MemberRemovals, Some(key))?;
            let hash: Digest32 = key[32..]
                .try_into()
                .map_err(|_| invalid("member removal hash"))?;
            if self.member_governance_applied(&hash)? {
                let entry = self.facts.entry(log)?;
                if entry.entry_hash() != hash {
                    return Err(invalid("member removal locator"));
                }
                hashes.push(hash);
            }
        }
        Ok(hashes)
    }

    /// Read the observation boundary belonging to an exact validated removal.
    #[allow(clippy::type_complexity)]
    pub(in crate::node::channel) fn sender_cut(
        &self,
        hash: &Digest32,
        target: &Digest32,
        sender: &Digest32,
    ) -> Result<Option<(u64, Option<(u64, u64)>)>> {
        if !self.member_governance_applied(hash)? {
            return Ok(None);
        }
        let Some(id) = self.facts.get(Table::SenderRemovalCuts, &hash_key(hash))? else {
            return Ok(None);
        };
        let bytes = self.facts.record(id)?;
        let mut d = Decoder::new(&bytes);
        let arity = d.array()?;
        let version = d.uint()?;
        if !matches!((version, arity), (1, 5) | (2, 6))
            || d.bytes()? != target
            || d.bytes()? != sender
        {
            return Err(invalid("sender removal cut binding"));
        }
        let chain = d.uint()?;
        let _iteration = d.uint()?;
        let entitlement = if version == 2 {
            match d.array()? {
                0 => None,
                2 => Some((d.uint()?, d.uint()?)),
                _ => return Err(invalid("sender removal entitlement")),
            }
        } else {
            None
        };
        d.finish()?;
        Ok(Some((chain, entitlement)))
    }

    /// The cut `sender` took at `target`'s current return (R3), validated against the
    /// authenticated target-authored Presence and incarnation, never against member decisions:
    /// the record's return is the target's own `here` Presence for this room, its departure is
    /// the latest the target stated before that return, and no departure is held after it.
    /// `None` when the target shows no current return here, or the record is another
    /// incarnation's or another sender's.
    pub(in crate::node::channel) fn return_cut(
        &self,
        target: &Digest32,
        sender: &Digest32,
    ) -> Result<Option<super::facts::ReturnCut>> {
        let Some(id) = self.facts.get(
            Table::SenderRemovalCuts,
            &super::facts::return_cut_key(target),
        )?
        else {
            return Ok(None);
        };
        let cut = super::facts::ReturnCut::parse(&self.facts.record(id)?, target)?;
        if cut.sender != *sender {
            return Ok(None);
        }
        let Some(log) = self.facts.locator(&cut.back)? else {
            return Ok(None);
        };
        let entry = self.facts.entry(log)?;
        let Ok(GovBody::Presence(presence)) = GovEntry::body_bound_to(&entry) else {
            return Ok(None);
        };
        let seq = entry.skeleton.seq;
        if entry.entry_hash() != cut.back
            || entry.skeleton.author_id != *target
            || presence.body.author_id != *target
            || presence.body.channel_id != *self.room
            || !presence.body.here
            || super::channel::leave_before(&self.facts, target, seq)?.unwrap_or(0) != cut.departure
            || super::channel::leave_after(&self.facts, target, seq)?
        {
            return Ok(None);
        }
        Ok(Some(cut))
    }

    pub(in crate::node::channel) fn is_member_removed(&self, target: &Digest32) -> Result<bool> {
        Ok(self.facts.get(Table::CurrentRemoved, &hash_key(target))?
            == Some(self.facts.authority_generation()))
    }
    /// Page one authority-validated source for the named incarnation. The
    /// caller keeps its cursor and never turns an unvalidated fact into a gate.
    pub(in crate::node::channel) fn member_fact_after(
        &self,
        target: &Digest32,
        readmission: bool,
        after: Option<Digest32>,
    ) -> Result<Option<(Digest32, Option<crate::log::entry::Entry>)>> {
        let table = if readmission {
            Table::MemberReadmissions
        } else {
            Table::MemberRemovals
        };
        let mut key = hash_key(target);
        let row = if let Some(after) = after {
            key[32..].copy_from_slice(&after);
            self.facts.first(table, Some(key))?
        } else {
            self.facts.at_or_after(table, key)?
        };
        let Some((key, log)) = row.filter(|(key, _)| key[..32] == target[..]) else {
            return Ok(None);
        };
        let hash: Digest32 = key[32..]
            .try_into()
            .map_err(|_| invalid("member fact hash"))?;
        let entry = if self.facts.get(Table::MemberDecisions, &hash_key(&hash))?
            == Some(self.facts.authority_generation())
        {
            Some(self.facts.entry(log)?)
        } else {
            None
        };
        Ok(Some((hash, entry)))
    }

    pub(in crate::node::channel) fn causal_contains(
        &self,
        scope: &Digest32,
        ancestor: &crate::log::entry::Entry,
    ) -> Result<Option<bool>> {
        self.facts.causal_contains(
            scope,
            &crate::log::history::EntryReference {
                author: ancestor.skeleton.author_id,
                seq: ancestor.skeleton.seq,
                hash: ancestor.entry_hash(),
            },
        )
    }
    pub(in crate::node::channel) fn source(
        &self,
        hash: &Digest32,
    ) -> Result<Option<crate::log::entry::Entry>> {
        if self.facts.get(Table::Complete, &hash_key(hash))?.is_none()
            || self
                .facts
                .get(Table::Incomplete, &hash_key(hash))?
                .is_some()
        {
            return Ok(None);
        }
        if let Some(log) = self.facts.get(Table::SourceHashes, &hash_key(hash))? {
            return self.facts.entry(log).map(Some);
        }
        let Some(id) = self.facts.get(Table::ForkExclusions, &hash_key(hash))? else {
            return Ok(None);
        };
        self.facts.entry(id | super::facts::FORK_LOCATOR).map(Some)
    }

    /// One exact indexed decision; an unprojected or stale entry is retryable.
    pub(in crate::node::channel) fn content_eligibility(
        &self,
        entry: &crate::log::entry::Entry,
    ) -> Result<super::channel::ContentEligibility> {
        use super::channel::ContentEligibility::{Eligible, Ineligible, Refreshing};
        if entry.skeleton.channel_id != *self.room {
            return Err(invalid("content eligibility room"));
        }
        let hash = hash_key(&entry.entry_hash());
        if self.facts.get(Table::SourceHashes, &hash)?.is_none()
            || self.facts.get(Table::Complete, &hash)?.is_none()
            || self.facts.get(Table::Pending, &hash)?.is_some()
            || self.facts.get(Table::Incomplete, &hash)?.is_some()
        {
            return Ok(Refreshing);
        }
        // An author with no accepted removal has the same strict-past decision, `true`, at
        // every authority generation (`PastMembership::advance`): an unrelated removal's
        // eligibility replay is not awaited for it, once current facts say it has none.
        if self.never_removed(&entry.skeleton.author_id)? {
            return Ok(Eligible);
        }
        if self.facts.get(Table::EligibilityPending, &hash)?.is_some() {
            return Ok(Refreshing);
        }
        let Some(record) = self.facts.get(Table::EligibilityDecisions, &hash)? else {
            return Ok(Refreshing);
        };
        let bytes = self.facts.record(record)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(invalid("eligibility decision format"));
        }
        let generation = d.uint()?;
        let eligible = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("eligibility decision boolean")),
        };
        d.finish()?;
        if generation != self.facts.authority_generation() {
            return Ok(Refreshing);
        }
        Ok(if eligible { Eligible } else { Ineligible })
    }
    /// A floor's recipient has its own causal removal/readmission history. The
    /// enclosing signed entry, not the folded maximum, binds this decision.
    pub(in crate::node::channel) fn floor_recipient_eligibility(
        &self,
        entry: &crate::log::entry::Entry,
    ) -> Result<super::channel::ContentEligibility> {
        use super::channel::ContentEligibility::{Eligible, Ineligible, Refreshing};
        match self.content_eligibility(entry)? {
            Eligible => {}
            other => return Ok(other),
        }
        let Some(floor) = entry
            .payload
            .as_deref()
            .and_then(super::super::session_floor::Floor::read)
            .filter(|floor| {
                floor.room == *self.room
                    && floor.author == entry.skeleton.author_id
                    && floor.epoch == entry.skeleton.epoch
            })
        else {
            return Err(invalid("Session floor source binding"));
        };
        // Likewise a recipient with no accepted removal: only a once-removed recipient's
        // floor waits for its current-generation decision.
        if self.never_removed(&floor.recipient)? {
            return Ok(Eligible);
        }
        let Some(record) = self.facts.get(
            Table::FloorRecipientDecisions,
            &hash_key(&entry.entry_hash()),
        )?
        else {
            return Ok(Refreshing);
        };
        let bytes = self.facts.record(record)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(invalid("floor recipient decision format"));
        }
        let generation = d.uint()?;
        let eligible = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("floor recipient decision boolean")),
        };
        d.finish()?;
        if generation != self.facts.authority_generation() {
            return Ok(Refreshing);
        }
        Ok(if eligible { Eligible } else { Ineligible })
    }

    /// Whether any authenticated removal of `target` has been accepted here (#1171), or a fork
    /// proof of that member is recorded (rule F2 B's derived exclusion, which has no removal row).
    fn removal_row(&self, target: &Digest32) -> Result<bool> {
        Ok(self
            .facts
            .at_or_after(Table::MemberRemovals, hash_key(target))?
            .is_some_and(|(key, _)| key[..32] == target[..])
            || self.fork_boundary(target)?.is_some())
    }

    /// Rule F2: the boundary of `author`'s recorded fork proof, from which nothing that member signed
    /// counts here.
    fn fork_boundary(&self, author: &Digest32) -> Result<Option<u64>> {
        self.facts.get(Table::ForkBoundary, &hash_key(author))
    }

    /// `target` has no accepted removal, decided only on current folded facts: every received
    /// source row is observed (so a received removal already has its row) and the canonical
    /// membership fold is settled at the current authority generation. Otherwise `false`, and
    /// the caller keeps its generation-stamped path.
    pub(in crate::node::channel) fn never_removed(&self, target: &Digest32) -> Result<bool> {
        Ok(self.facts.current_ready()? && self.facts.settled() && !self.removal_row(target)?)
    }

    /// Distinguish an unavailable fold from a settled, permanently
    /// unsupported latest-only Session shortcut.
    #[cfg(feature = "authority-candidate")]
    pub(in crate::node::channel) fn session_floor_eligibility(
        &self,
        author: &Digest32,
        recipient: &Digest32,
    ) -> Result<super::ContentEligibility> {
        use super::ContentEligibility::{Eligible, Ineligible, Refreshing};

        if !self.facts.current_ready()? || !self.facts.settled() {
            return Ok(Refreshing);
        }
        Ok(
            if self.removal_row(author)? || self.removal_row(recipient)? {
                Ineligible
            } else {
                Eligible
            },
        )
    }

    /// The once-removed recipient's projected history-body cut (#1171). A target with no
    /// authenticated removal row needs no room-wide readiness: its ordinary history stays
    /// whole. Once any removal row exists, only a current-generation projected row decides;
    /// a missing or stale row is Refreshing, never evidence that the target was not removed.
    pub(in crate::node::channel) fn recipient_cut(
        &self,
        target: &Digest32,
        now: u64,
    ) -> Result<RecipientCut> {
        if !self.removal_row(target)? {
            return Ok(RecipientCut::Unrestricted);
        }
        if !self.facts.ready(now)? {
            return Ok(RecipientCut::Refreshing);
        }
        let Some(record) = self.facts.get(Table::RecipientCuts, &hash_key(target))? else {
            return Ok(RecipientCut::Refreshing);
        };
        let (generation, state) = read_recipient_cut(&self.facts.record(record)?)?;
        if generation != self.facts.authority_generation() {
            return Ok(RecipientCut::Refreshing);
        }
        Ok(match state {
            RecipientCutState::NotRemoved => RecipientCut::Unrestricted,
            RecipientCutState::Removed => RecipientCut::Removed,
            // `VOX_TEST_FX62_MUTANT=readmission-backfill`: the readmission body cut (#1171) is
            // lifted with the rest of the readmission boundary (`pending_text/consent.rs`).
            #[cfg(feature = "test-knobs")]
            RecipientCutState::After(_)
                if std::env::var("VOX_TEST_FX62_MUTANT").as_deref()
                    == Ok("readmission-backfill") =>
            {
                static ENGAGED: std::sync::Once = std::sync::Once::new();
                ENGAGED.call_once(|| {
                    eprintln!(
                        "test-knobs: readmission-backfill mutant engaged: a readmitted member's bodies are unrestricted"
                    );
                });
                RecipientCut::Unrestricted
            }
            RecipientCutState::After(hash) => {
                let Some(log) = self
                    .facts
                    .get(Table::MemberReadmissions, &pair(target, &hash))?
                else {
                    return Ok(RecipientCut::Refreshing);
                };
                if !self.member_governance_applied(&hash)? {
                    return Ok(RecipientCut::Refreshing);
                }
                let entry = self.facts.entry(log)?;
                if entry.entry_hash() != hash {
                    return Err(invalid("recipient cut locator"));
                }
                RecipientCut::After(crate::log::history::EntryReference {
                    author: entry.skeleton.author_id,
                    seq: entry.skeleton.seq,
                    hash,
                })
            }
        })
    }

    /// Whether `recipient` may newly receive or render this body (#1171). Its own entries,
    /// governance, controls and Session floors are unrestricted; ordinary content and key
    /// packages need the exact cut readmission in their signed causal past. An entry whose
    /// causal facts are not yet complete here is Refreshing, never permission.
    pub(in crate::node::channel) fn body_eligibility_after(
        &self,
        cut: &RecipientCut,
        recipient: &Digest32,
        entry: &Entry,
    ) -> Result<super::channel::ContentEligibility> {
        use super::channel::ContentEligibility::{Eligible, Ineligible, Refreshing};
        if !body_restricted(entry, recipient) {
            return Ok(Eligible);
        }
        Ok(match cut {
            RecipientCut::Unrestricted => Eligible,
            RecipientCut::Removed => Ineligible,
            RecipientCut::Refreshing => Refreshing,
            RecipientCut::After(readmission) => match self.contains_cut(entry, readmission)? {
                Some(true) => Eligible,
                Some(false) => Ineligible,
                None => Refreshing,
            },
        })
    }

    /// Strict causal containment of the cut readmission. A body still unindexed here (a fresh
    /// arrival) is decided only by its own author chain while that chain has no known fork, or
    /// positively by a control's receipt-checked signed parent that already contains the cut;
    /// otherwise it waits. An ordinary Content entry's `seen` are unchecked ordering hints
    /// (ADR-053 M0) and never count here, whatever they name.
    fn contains_cut(
        &self,
        entry: &Entry,
        cut: &crate::log::history::EntryReference,
    ) -> Result<Option<bool>> {
        if let Some(known) = self.facts.causal_contains(&entry.entry_hash(), cut)? {
            return Ok(Some(known));
        }
        let unforked = self
            .facts
            .get(Table::ForkBoundary, &hash_key(&cut.author))?
            .is_none();
        if unforked && entry.skeleton.author_id == cut.author {
            return Ok(Some(entry.skeleton.seq > cut.seq));
        }
        let Some(v2) = entry.skeleton.v2.as_ref() else {
            return Ok(None);
        };
        for parent in super::sparse::checked_seen(v2) {
            if parent.hash == cut.hash
                || (unforked && parent.author == cut.author && parent.seq > cut.seq)
                || self.facts.causal_contains(&parent.hash, cut)? == Some(true)
            {
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    pub(in crate::node::channel) fn content_eligible(
        &self,
        entry: &crate::log::entry::Entry,
    ) -> Result<bool> {
        use super::channel::ContentEligibility::{Eligible, Ineligible, Refreshing};
        match self.content_eligibility(entry)? {
            Eligible => Ok(true),
            Ineligible => Ok(false),
            Refreshing => Err(Error::Profile(REFRESHING)),
        }
    }

    /// Inspect at most one page of current-target slots.
    pub(in crate::node::channel) fn removed_page(
        &self,
        after: Option<Digest32>,
    ) -> Result<(Vec<Digest32>, Option<Digest32>)> {
        let mut cursor = after.map(|target| hash_key(&target));
        let mut last = None;
        let mut rows = Vec::new();
        for _ in 0..PAGE_ROWS {
            let Some((key, generation)) = self.facts.first(Table::CurrentRemoved, cursor)? else {
                return Ok((rows, None));
            };
            if key[32..].iter().any(|byte| *byte != 0) {
                return Err(invalid("member removal target key"));
            }
            let target: Digest32 = key[..32].try_into().map_err(|_| invalid("member target"))?;
            last = Some(target);
            cursor = Some(key);
            if generation == self.facts.authority_generation() {
                rows.push(target);
            }
        }
        Ok((rows, last))
    }

    pub(in crate::node::channel) fn open(
        store: &Store,
        sek: &'a Sek,
        room: &'a Digest32,
        root: Digest32,
        now: u64,
    ) -> Result<Self> {
        let facts = Read::open(store, sek, room)?;
        if !facts.ready(now)? {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(Self { facts, root, room })
    }

    pub(in crate::node::channel) fn pinned(
        snapshot: &'a crate::node::store::Snapshot,
        sek: &'a Sek,
        room: &'a Digest32,
        root: Digest32,
        now: u64,
    ) -> Result<Self> {
        let facts = Read::from_snapshot(snapshot, sek, room)?;
        if !facts.ready(now)? {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(Self { facts, root, room })
    }

    pub(in crate::node::channel) fn in_batch(
        batch: &'a crate::node::store::Batch<'a>,
        sek: &'a Sek,
        room: &'a Digest32,
        root: Digest32,
        now: u64,
    ) -> Result<Self> {
        let facts = Read::from_batch(batch, sek, room)?;
        if !facts.ready(now)? {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(Self { facts, root, room })
    }

    /// A recipient-body reader (#1171). It applies no room-wide readiness gate here:
    /// `recipient_cut` requires current facts only for a target with a removal row. A room
    /// with no derived index yet has indexed no removal and yields `None`.
    pub(in crate::node::channel) fn recipient(
        store: &Store,
        sek: &'a Sek,
        room: &'a Digest32,
        root: Digest32,
    ) -> Result<Option<Self>> {
        Ok(Read::open_existing(store, sek, room)?.map(|facts| Self { facts, root, room }))
    }

    /// Single-writer consent/presence/share facts do not depend on the admin
    /// fold. Their source receipt barrier must still be complete.
    pub(in crate::node::channel) fn current(
        store: &Store,
        sek: &'a Sek,
        room: &'a Digest32,
        root: Digest32,
    ) -> Result<Self> {
        let facts = Read::open(store, sek, room)?;
        if !facts.current_ready()? {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(Self { facts, root, room })
    }

    /// The exact current single-writer Presence source, not the last-good display or an
    /// inventory claim. The canonical facts reader retains its normal freshness/binding checks.
    pub(in crate::node::channel) fn presence_sender_generation(
        &self,
        author: &Digest32,
    ) -> Result<Option<u64>> {
        let Some(log) = self.facts.get(Table::Presence, &hash_key(author))? else {
            return Ok(None);
        };
        let entry = self.facts.entry(log)?;
        match GovEntry::body_bound_to(&entry)? {
            GovBody::Presence(presence)
                if entry.skeleton.author_id == *author
                    && presence.body.author_id == *author
                    && presence.body.channel_id == entry.skeleton.channel_id
                    && presence.body.epoch == entry.skeleton.epoch =>
            {
                Ok(Some(presence.body.chain_id))
            }
            _ => Err(invalid("own recovery presence source binding")),
        }
    }

    pub(in crate::node::channel) fn admin_clock(&self) -> Option<u64> {
        self.facts.admin_clock()
    }

    /// Preserve the existing remove-admin selection: every certificate naming
    /// this target that no effective authorized revocation has removed. Return
    /// at most one page, including progress through already revoked statements.
    pub(in crate::node::channel) fn certificates(
        &self,
        target: &Digest32,
        after: Option<Digest32>,
        limit: usize,
    ) -> Result<TargetPage> {
        let mut cursor = after;
        let mut rows = Vec::new();
        for _ in 0..limit.clamp(1, PAGE_ROWS) {
            let row = match cursor {
                Some(hash) => self
                    .facts
                    .first(Table::AllCerts, Some(pair(target, &hash)))?,
                None => self.facts.at_or_after(Table::AllCerts, hash_key(target))?,
            }
            .filter(|(key, _)| key[..32] == target[..]);
            let Some((key, log)) = row else {
                return Ok(TargetPage { rows, next: None });
            };
            let hash = key[32..]
                .try_into()
                .map_err(|_| invalid("governance certificate cursor"))?;
            let entry = self.facts.entry(log)?;
            let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&entry)? else {
                return Err(invalid("governance certificate kind"));
            };
            if cert.body.delegate_id() != *target || entry.entry_hash() != hash {
                return Err(invalid("governance certificate binding"));
            }
            cursor = Some(hash);
            if self.facts.get(Table::NamedRevoked, &hash_key(&hash))?
                != Some(self.facts.authority_generation())
            {
                rows.push(hash);
            }
        }
        Ok(TargetPage { rows, next: cursor })
    }

    fn share_record(
        &self,
        log: u64,
        host: &Digest32,
        name_hash: &Digest32,
    ) -> Result<Option<super::super::Share>> {
        let entry = self.facts.entry(log)?;
        let GovBody::ServiceShare(share) = GovEntry::body_bound_to(&entry)? else {
            return Err(invalid("governance share kind"));
        };
        if entry.skeleton.author_id != *host
            || share.body.author_id != *host
            || crate::hash::sha256(share.body.name.as_bytes()) != *name_hash
        {
            return Err(invalid("governance share binding"));
        }
        // Rule F2 B: a proved forker's share from its boundary on is not in force here.
        let quarantined = self
            .fork_boundary(host)?
            .is_some_and(|boundary| entry.skeleton.seq >= boundary);
        Ok(
            (share.body.shared && !quarantined).then_some(super::super::Share {
                host: *host,
                name: share.body.name,
                udp: share.body.udp,
                kind: share.body.kind,
            }),
        )
    }

    pub(in crate::node::channel) fn display(&self, genesis: &Genesis) -> Result<Display> {
        self.display_from(Display::genesis(genesis))
    }

    pub(in crate::node::channel) fn display_from(&self, mut display: Display) -> Result<Display> {
        display.revision = self.facts.revision();
        display.valid_until = self.facts.deadline();
        for kind in [
            fold::NAME,
            fold::MESSAGES,
            fold::STEPS,
            fold::END,
            fold::IDLE,
            fold::ANCHORS,
        ] {
            let Some(entry) = self.effect(kind, kind == fold::END)? else {
                continue;
            };
            match GovEntry::body_bound_to(&entry)? {
                GovBody::RoomName(name) if kind == fold::NAME => {
                    display.name = Some(name.body.name)
                }
                GovBody::PolicyUpdate(policy) if kind == fold::MESSAGES => {
                    display.policy.ttl_ms = policy
                        .body
                        .ttl_ms
                        .ok_or(invalid("governance retention effect missing"))?;
                }
                GovBody::StepPolicyUpdate(policy) if kind == fold::STEPS => {
                    display.step_ttl_ms = policy.ttl_ms;
                    display.step_policy_signed = true;
                }
                GovBody::Lifecycle(lifecycle) if kind == fold::END => {
                    if !matches!(
                        lifecycle.body.kind,
                        crate::governance::lifecycle::LifecycleKind::End
                    ) {
                        return Err(invalid("governance end effect kind"));
                    }
                    display.lifecycle.ended_by = Some(entry.entry_hash());
                }
                GovBody::Lifecycle(lifecycle) if kind == fold::IDLE => {
                    let crate::governance::lifecycle::LifecycleKind::IdleEnd(ms) =
                        lifecycle.body.kind
                    else {
                        return Err(invalid("governance idle effect kind"));
                    };
                    display.lifecycle.idle_end_ms = Some(ms);
                }
                GovBody::RoomAnchors(anchors) if kind == fold::ANCHORS => {
                    display.anchors = Some(anchors.body.anchors)
                }
                _ => return Err(invalid("governance display effect kind")),
            }
        }
        Ok(display)
    }

    fn effect(&self, kind: u64, first: bool) -> Result<Option<Entry>> {
        let row = if first {
            self.facts
                .at_or_after(Table::EffectKinds, kind_key(kind, 0))?
        } else {
            self.facts
                .last(Table::EffectKinds, Some(kind_key(kind + 1, 0)))?
        };
        row.filter(|(key, _)| key[..8] == kind.to_be_bytes())
            .map(|(_, log)| self.facts.entry(log))
            .transpose()
    }

    #[cfg(feature = "authority-candidate")]
    pub(super) fn authority_facts(&self) -> &Read<'_> {
        &self.facts
    }

    #[cfg(feature = "authority-candidate")]
    pub(super) fn authority_grant(&self, target: &Digest32) -> Result<Grant> {
        self.authority(target).map(|(grant, _)| grant)
    }

    #[cfg(feature = "authority-candidate")]
    pub(super) fn authority_effect(&self, kind: u64, first: bool) -> Result<Option<Entry>> {
        self.effect(kind, first)
    }

    fn authority(&self, target: &Digest32) -> Result<(Grant, DenyReason)> {
        if target == &self.root {
            return Ok((Grant::root(), DenyReason::NotAdmin));
        }
        let Some(record) = self.facts.get(Table::CurrentAuthority, &hash_key(target))? else {
            return Ok((Grant::default(), DenyReason::NotAdmin));
        };
        let bytes = self.facts.record(record)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 4 || d.uint()? != 1 || d.uint()? != self.facts.authority_generation() {
            return Err(invalid("governance current authority stale"));
        }
        let grant = Grant::read(&mut d)?;
        let deny = match d.uint()? {
            1 => DenyReason::NotAdmin,
            2 => DenyReason::CapabilityNotHeld,
            3 => DenyReason::OverAttenuated,
            4 => DenyReason::Expired,
            5 => DenyReason::Revoked,
            _ => return Err(invalid("governance current denial")),
        };
        d.finish()?;
        Ok((grant, deny))
    }

    pub(in crate::node::channel) fn can_end(&self, target: &Digest32) -> Result<bool> {
        let grant = self.authority(target)?.0;
        Ok(grant.present && (grant.admin || grant.policy))
    }

    /// The exact current consent slot, before applying the author's reset. Used only by the
    /// bounded semantic projection rebuild.
    pub(in crate::node::channel) fn consent_state(
        &self,
        author: &Digest32,
        target: &Digest32,
    ) -> Result<Option<Consent>> {
        let Some(log) = self.facts.get(Table::Consent, &pair(author, target))? else {
            return Ok(None);
        };
        let entry = self.facts.entry(log)?;
        if entry.skeleton.author_id != *author {
            return Err(invalid("governance consent author"));
        }
        match GovEntry::body_bound_to(&entry)? {
            GovBody::ConsentGrant(grant)
                if grant.body.target_id == *target
                    && grant.body.author_id == *author
                    && grant.body.epoch == 0 =>
            {
                // Rule F2 B: a proved forker's grant from its boundary on confers nothing here;
                // the register keeps only its latest statement, so no older grant stands in.
                if self
                    .fork_boundary(author)?
                    .is_some_and(|boundary| entry.skeleton.seq >= boundary)
                {
                    return Ok(None);
                }
                Ok(Some(Consent::Granted(entry.skeleton.seq)))
            }
            GovBody::ConsentRevocation(revoke)
                if revoke.body.author_id == *author
                    && revoke.body.target_id == *target
                    && revoke.body.epoch == 0 =>
            {
                Ok(Some(Consent::Revoked(entry.skeleton.seq)))
            }
            _ => Err(invalid("governance consent locator binding")),
        }
    }

    pub(in crate::node::channel) fn consent_reset(&self, author: &Digest32) -> Result<Option<u64>> {
        self.facts
            .get(Table::ConsentReset, &hash_key(author))?
            .map(|log| self.facts.entry(log).map(|entry| entry.skeleton.seq))
            .transpose()
    }

    /// The pair's latest authenticated revocation: `(sequence, epoch, new_chain_id)`.
    pub(in crate::node::channel) fn latest_revocation(
        &self,
        author: &Digest32,
        target: &Digest32,
    ) -> Result<Option<(u64, u64, u64)>> {
        let Some(log) = self.facts.get(Table::EverRevoked, &pair(author, target))? else {
            return Ok(None);
        };
        let entry = self.facts.entry(log)?;
        match GovEntry::body_bound_to(&entry)? {
            GovBody::ConsentRevocation(revoke)
                if entry.skeleton.author_id == *author
                    && revoke.body.author_id == *author
                    && revoke.body.target_id == *target =>
            {
                Ok(Some((
                    entry.skeleton.seq,
                    revoke.body.epoch,
                    revoke.body.new_chain_id,
                )))
            }
            _ => Err(invalid("governance revoked locator binding")),
        }
    }

    /// Newest-first disk continuation returned in chronological order. Caller
    /// supplies the same exact published revision when asking for older rows.
    pub(in crate::node::channel) fn notices(
        &self,
        before: Option<(u64, Digest32)>,
        revision: Option<u64>,
        limit: usize,
    ) -> Result<NoticePage> {
        self.notices_between(before, None, false, revision, limit)
    }

    pub(in crate::node::channel) fn notices_between(
        &self,
        cursor: Option<(u64, Digest32)>,
        end: Option<(u64, Digest32)>,
        forward: bool,
        revision: Option<u64>,
        limit: usize,
    ) -> Result<NoticePage> {
        if revision.is_some_and(|revision| revision != self.facts.revision()) {
            return Err(Error::Profile(
                "room notices changed; reload the visible page",
            ));
        }
        let first_name = self
            .effect(fold::NAME, true)?
            .map(|entry| entry.entry_hash());
        let mut before_key = cursor.map(|(clock, hash)| {
            let mut key = [0; 64];
            key[..8].copy_from_slice(&clock.to_be_bytes());
            key[8..40].copy_from_slice(&hash);
            key
        });
        let mut rows = Vec::new();
        let mut next = None;
        for _ in 0..limit.clamp(1, PAGE_ROWS) {
            let candidate = if forward {
                self.facts.first(Table::Notices, before_key)?
            } else {
                self.facts.last(Table::Notices, before_key)?
            };
            let Some((key, log)) = candidate else {
                if !forward {
                    rows.reverse();
                }
                return Ok(NoticePage {
                    rows,
                    next: None,
                    revision: self.facts.revision(),
                });
            };
            if key[40..].iter().any(|byte| *byte != 0) {
                return Err(invalid("governance notice order padding"));
            }
            let clock = u64::from_be_bytes(
                key[..8]
                    .try_into()
                    .map_err(|_| invalid("governance notice clock"))?,
            );
            let hash: Digest32 = key[8..40]
                .try_into()
                .map_err(|_| invalid("governance notice hash"))?;
            if forward && end.is_some_and(|end| (clock, hash) >= end) {
                return Ok(NoticePage {
                    rows,
                    next: None,
                    revision: self.facts.revision(),
                });
            }
            let entry = self.facts.entry(log)?;
            if entry.entry_hash() != hash {
                return Err(invalid("governance notice locator binding"));
            }
            let what = match GovEntry::body_bound_to(&entry)? {
                GovBody::RoomName(name) => {
                    if first_name == Some(hash) {
                        format!("named the room {}", name.body.name)
                    } else {
                        format!("renamed the room to {}", name.body.name)
                    }
                }
                GovBody::PolicyUpdate(policy) => {
                    let ttl = policy
                        .body
                        .ttl_ms
                        .ok_or(invalid("governance notice retention missing"))?;
                    if ttl == 0 {
                        "set the room's retention to forever: from now on no message is removed for its age".to_owned()
                    } else {
                        let d = crate::node::retention::describe(ttl / 1_000);
                        format!(
                            "set the room's retention to {d}: messages older than {d} are removed from now on"
                        )
                    }
                }
                _ => return Err(invalid("governance notice kind")),
            };
            rows.push((
                clock,
                super::super::RoomNotice {
                    entry_hash: hash,
                    author: entry.skeleton.author_id,
                    created_millis: entry.skeleton.claimed_ms,
                    after: None,
                    what,
                },
            ));
            next = Some((clock, hash));
            before_key = Some(key);
        }
        if !forward {
            rows.reverse();
        }
        Ok(NoticePage {
            rows,
            next,
            revision: self.facts.revision(),
        })
    }
}

/// A recipient's history-body cut under the current checked fold (#1171).
pub(in crate::node::channel) enum RecipientCut {
    /// No authenticated removal of this target: ordinary history stays whole.
    Unrestricted,
    /// A validated removal has no covering creator readmission.
    Removed,
    /// The exact signed identity of the creator readmission every newly received body must
    /// causally contain.
    After(crate::log::history::EntryReference),
    /// The projection or its fold is not current here.
    Refreshing,
}

/// The one room-wide row in `RecipientCuts`: its nonzero tail can never equal a target key.
pub(super) const ROOM_CUT_KEY: [u8; 64] = {
    let mut key = [0; 64];
    key[63] = 1;
    key
};

/// One target's projected cut, stamped with the fold generation that wrote it.
#[derive(PartialEq, Eq)]
pub(super) enum RecipientCutState {
    NotRemoved,
    Removed,
    After(Digest32),
}

pub(super) fn write_recipient_cut(generation: u64, state: &RecipientCutState) -> Vec<u8> {
    let mut e = crate::cbor::Encoder::new();
    e.array(4).uint(1).uint(generation);
    match state {
        RecipientCutState::NotRemoved => {
            e.uint(0).array(0);
        }
        RecipientCutState::Removed => {
            e.uint(1).array(0);
        }
        RecipientCutState::After(hash) => {
            e.uint(2).array(1).bytes(hash);
        }
    }
    e.finish()
}

pub(super) fn read_recipient_cut(bytes: &[u8]) -> Result<(u64, RecipientCutState)> {
    let mut d = Decoder::new(bytes);
    if d.array()? != 4 || d.uint()? != 1 {
        return Err(invalid("recipient cut format"));
    }
    let generation = d.uint()?;
    let kind = d.uint()?;
    let cut = match d.array()? {
        0 => None,
        1 => Some(
            d.bytes()?
                .try_into()
                .map_err(|_| invalid("recipient cut hash"))?,
        ),
        _ => return Err(invalid("recipient cut option")),
    };
    d.finish()?;
    let state = match (kind, cut) {
        (0, None) => RecipientCutState::NotRemoved,
        (1, None) => RecipientCutState::Removed,
        (2, Some(hash)) => RecipientCutState::After(hash),
        _ => return Err(invalid("recipient cut state")),
    };
    Ok((generation, state))
}

/// Bodies a once-removed recipient may not newly receive without the cut: ordinary content
/// and key packages authored by another member. Governance, controls, Session floors and
/// step policies keep their existing policies; a body-less skeleton carries nothing.
fn body_restricted(entry: &Entry, recipient: &Digest32) -> bool {
    use crate::log::history::SignedEntryKind;
    if entry.skeleton.author_id == *recipient {
        return false;
    }
    match entry.skeleton.v2.as_ref() {
        Some(v2) => matches!(
            v2.kind,
            SignedEntryKind::Content | SignedEntryKind::KeyPackage
        ),
        None => entry.payload.as_deref().is_some_and(|payload| {
            crate::node::keypackage::KeyPackage::is_key_package(payload)
                || (matches!(
                    super::super::classify_payload(payload),
                    Ok(crate::log::entry::EntryKind::Content)
                ) && !super::super::session_floor::is_session_floor(payload)
                    && !crate::governance::step_policy::is_step_policy(payload))
        }),
    }
}

impl super::super::ChannelState {
    /// Whether `recipient` may newly receive (provider) or render (receiver) each body
    /// (#1171). A never-removed recipient, its own entries and unrestricted kinds need no
    /// governance read; anything else is decided by the projected cut, Refreshing until current.
    pub(in crate::node::channel) fn recipient_bodies_eligibility(
        &self,
        store: &Store,
        recipient: &Digest32,
        entries: &[Entry],
    ) -> Result<Vec<super::channel::ContentEligibility>> {
        use super::channel::ContentEligibility::Eligible;
        if entries
            .iter()
            .all(|entry| !body_restricted(entry, recipient))
        {
            return Ok(vec![Eligible; entries.len()]);
        }
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        recipient_eligibility_at(
            store,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
            recipient,
            entries,
        )
    }

    pub(crate) fn recipient_body_eligibility(
        &self,
        store: &Store,
        recipient: &Digest32,
        entry: &Entry,
    ) -> Result<super::channel::ContentEligibility> {
        if !body_restricted(entry, recipient) {
            return Ok(super::channel::ContentEligibility::Eligible);
        }
        Ok(self.recipient_bodies_eligibility(store, recipient, std::slice::from_ref(entry))?[0])
    }
}

/// [`super::super::ChannelState::recipient_bodies_eligibility`] for one body under a room's key,
/// identity and clock, as a served read holds them in the room's published snapshot.
#[allow(clippy::too_many_arguments)] // the room's key, identity and clock, as read by serving
pub(in crate::node::channel) fn recipient_body_eligibility_at(
    store: &Store,
    sek: &Sek,
    room: &Digest32,
    creator: Digest32,
    now: u64,
    recipient: &Digest32,
    entry: &Entry,
) -> Result<super::channel::ContentEligibility> {
    if !body_restricted(entry, recipient) {
        return Ok(super::channel::ContentEligibility::Eligible);
    }
    Ok(recipient_eligibility_at(
        store,
        sek,
        room,
        creator,
        now,
        recipient,
        std::slice::from_ref(entry),
    )?[0])
}

#[allow(clippy::too_many_arguments)] // the room's key, identity and clock, as read by serving
fn recipient_eligibility_at(
    store: &Store,
    sek: &Sek,
    room: &Digest32,
    creator: Digest32,
    now: u64,
    recipient: &Digest32,
    entries: &[Entry],
) -> Result<Vec<super::channel::ContentEligibility>> {
    use super::channel::ContentEligibility::{Eligible, Ineligible, Refreshing};
    let packages = entries
        .iter()
        .any(|entry| body_restricted(entry, recipient) && is_key_package(entry));
    // No validated removal or return has ever been applied here and no key package is asked
    // about: nothing to read per body.
    if super::removal_generation(store, room)? == 0 && !packages {
        return Ok(vec![Eligible; entries.len()]);
    }
    let Some(view) = View::recipient(store, sek, room, creator)? else {
        return Ok(vec![Eligible; entries.len()]);
    };
    let cut = view.recipient_cut(recipient, now)?;
    let membership = if packages {
        Some(view.key_membership(recipient)?)
    } else {
        None
    };
    entries
        .iter()
        .map(|entry| {
            let eligibility = view.body_eligibility_after(&cut, recipient, entry)?;
            if eligibility != Eligible
                || !body_restricted(entry, recipient)
                || !is_key_package(entry)
            {
                return Ok(eligibility);
            }
            // A room-key package for a member that left is never opened or served to it; one
            // for a member that came back must contain its return (R4). Content is not cut.
            Ok(match &membership {
                None | Some(KeyMembership::NeverLeft) => Eligible,
                Some(KeyMembership::Departed) => Ineligible,
                Some(KeyMembership::Returned(back)) => match view.contains_cut(entry, back)? {
                    Some(true) => Eligible,
                    // `VOX_TEST_FWD_MUTANT=package-unbound` undoes R4's binding: a package
                    // sealed before the return is opened and served as if bound to it.
                    #[cfg(feature = "test-knobs")]
                    Some(false) | None
                        if std::env::var("VOX_TEST_FWD_MUTANT").as_deref()
                            == Ok("package-unbound") =>
                    {
                        eprintln!(
                            "test-knobs: package-unbound mutant engaged: a key package without \
                             the return is eligible"
                        );
                        Eligible
                    }
                    Some(false) => Ineligible,
                    None => Refreshing,
                },
            })
        })
        .collect()
}

fn is_key_package(entry: &Entry) -> bool {
    match entry.skeleton.v2.as_ref() {
        Some(v2) => v2.kind == crate::log::history::SignedEntryKind::KeyPackage,
        None => entry
            .payload
            .as_deref()
            .is_some_and(crate::node::keypackage::KeyPackage::is_key_package),
    }
}

/// A member's standing for room keys from its own held signed Presence (R4).
enum KeyMembership {
    /// No departure of it is held here.
    NeverLeft,
    /// Its latest held Presence after its latest departure is not a return.
    Departed,
    /// Its return: the earliest `here` after its latest departure.
    Returned(crate::log::history::EntryReference),
}

impl View<'_> {
    fn key_membership(&self, member: &Digest32) -> Result<KeyMembership> {
        if super::channel::leave_before(&self.facts, member, u64::MAX)?.is_none() {
            return Ok(KeyMembership::NeverLeft);
        }
        let Some((seq, _)) = super::channel::held_return(&self.facts, member)? else {
            return Ok(KeyMembership::Departed);
        };
        let log = self
            .facts
            .get(Table::Positions, &super::facts::position(member, seq))?
            .ok_or(invalid("return presence not held"))?;
        Ok(KeyMembership::Returned(
            crate::log::history::EntryReference {
                author: *member,
                seq,
                hash: self.facts.entry(log)?.entry_hash(),
            },
        ))
    }
}

impl View<'_> {
    /// The recipient-body decision on an already checked View, adding no store read beyond
    /// its projected row lookups.
    pub(in crate::node::channel) fn recipient_body_eligibility(
        &self,
        recipient: &Digest32,
        entry: &Entry,
        now: u64,
    ) -> Result<super::channel::ContentEligibility> {
        if !body_restricted(entry, recipient) {
            return Ok(super::channel::ContentEligibility::Eligible);
        }
        let cut = self.recipient_cut(recipient, now)?;
        self.body_eligibility_after(&cut, recipient, entry)
    }

    /// The room's latest readmission cut, which a fresh local Content, KeyPackage or
    /// ContextUpdate entry must name as a required ancestor (#1171). A room with no applied
    /// removal, or none indexed, needs nothing. Otherwise only a current-generation row on a
    /// ready fold answers; anything stale or missing is the existing retryable REFRESHING.
    pub(in crate::node::channel) fn room_cut(
        store: &Store,
        sek: &Sek,
        room: &Digest32,
        now: u64,
    ) -> Result<Option<Digest32>> {
        if super::removal_generation(store, room)? == 0 {
            return Ok(None);
        }
        let Some(facts) = Read::open_existing(store, sek, room)? else {
            return Ok(None);
        };
        if facts.first(Table::MemberRemovals, None)?.is_none() {
            return Ok(None);
        }
        if !facts.ready(now)? {
            return Err(Error::Profile(REFRESHING));
        }
        let Some(record) = facts.get(Table::RecipientCuts, &ROOM_CUT_KEY)? else {
            return Err(Error::Profile(REFRESHING));
        };
        let (generation, state) = read_recipient_cut(&facts.record(record)?)?;
        if generation != facts.authority_generation() {
            return Err(Error::Profile(REFRESHING));
        }
        Ok(match state {
            RecipientCutState::After(hash) => Some(hash),
            RecipientCutState::NotRemoved | RecipientCutState::Removed => None,
        })
    }
}

pub(in crate::node::channel) struct TargetPage {
    pub rows: Vec<Digest32>,
    pub next: Option<Digest32>,
}
pub(in crate::node::channel) struct NoticePage {
    pub rows: Vec<(u64, super::super::RoomNotice)>,
    pub next: Option<(u64, Digest32)>,
    pub revision: u64,
}

pub(in crate::node::channel) struct SharePage {
    pub rows: Vec<super::super::Share>,
    pub next: Option<(Digest32, Digest32)>,
}
