//! Read-only, bounded derivation from the ordinary settled governance sources.
//! No advertised head, display cache or positive roster becomes authority here.

use super::super::ChannelState;
use super::facts::{hash_key, Read, Table};
use super::view::{read_recipient_cut, RecipientCutState, View};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::authority_cut::{Boundary, IndependentAuthority, Issuer};
use crate::governance::authority_tree::{FactKind, FactTree, Subject};
use crate::governance::authority_value::Value;
use crate::governance::entry::{GovBody, GovEntry};
use crate::hash::{sha256_concat, Digest32};
use crate::log::entry::Entry;
use crate::log::history::{ControlContext, EntryReference, LogScope, SignedHead};
use crate::node::store::Store;
use std::collections::BTreeMap;

const ROWS: usize = 64;
fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}
fn reference(entry: &Entry) -> EntryReference {
    EntryReference {
        author: entry.skeleton.author_id,
        seq: entry.skeleton.seq,
        hash: entry.entry_hash(),
    }
}

struct IssuerInput {
    certificate: Option<EntryReference>,
    capabilities: crate::governance::CapabilitySet,
    expiry: u64,
    presence: Option<EntryReference>,
    here: bool,
    granted: bool,
    cutoffs: FactTree,
}

/// One request-owned derivation cursor. A call advances at most 64 source/current slots.
/// Only folded values and immutable original sources survive; no store snapshot is retained.
#[derive(Default)]
pub struct AuthorityDerivation {
    inputs: Option<Digest32>,
    phase: u8,
    after: Option<[u8; 64]>,
    issuers: BTreeMap<Digest32, IssuerInput>,
    revokes: BTreeMap<(Digest32, Digest32), Entry>,
    removals: BTreeMap<Digest32, FactTree>,
    tree: FactTree,
    nested: BTreeMap<Digest32, FactTree>,
    sources: BTreeMap<Digest32, Entry>,
    boundaries: Vec<Boundary>,
    endpoints: BTreeMap<Digest32, Boundary>,
    heads: BTreeMap<Digest32, SignedHead>,
    contexts: BTreeMap<Digest32, ControlContext>,
    issuer_after: Option<Digest32>,
}

/// Completed independently derived current facts for FP-3/4 and the candidate CLI.
/// This object neither publishes evidence nor adopts a current-state shortcut.
pub struct AuthorityProjection {
    /// Opaque independent ordinary source/effect basis.
    pub authority: IndependentAuthority,
    /// Full-reader identity keys used to authenticate original sources.
    pub keys: BTreeMap<Digest32, crate::identity::composite::CompositePublicKey>,
    /// Original portable proofs; derived fork exclusions never become administrative leaves.
    pub forks: Vec<crate::log::dag::ForkProof>,
    /// Current administrative facts, not local trust or fork-derived exclusions.
    pub facts: std::sync::Arc<FactTree>,
    /// Current nested original-source sets addressed by their commitments.
    pub nested: std::sync::Arc<BTreeMap<Digest32, FactTree>>,
    /// Necessary original signed source entries, never synthesized feed rows.
    pub sources: BTreeMap<Digest32, Entry>,
    /// Original own-signed exact selected heads.
    pub heads: BTreeMap<Digest32, SignedHead>,
    /// Original content-addressed authenticated control-context objects.
    pub contexts: BTreeMap<Digest32, ControlContext>,
}

impl AuthorityDerivation {
    /// Start a request-owned read-only derivation.
    pub fn new() -> Self {
        Self::default()
    }
    fn source(&mut self, entry: Entry) -> EntryReference {
        let coordinate = reference(&entry);
        self.sources.entry(coordinate.hash).or_insert(entry);
        coordinate
    }
    fn nested(&mut self, tree: FactTree) -> Digest32 {
        let root = tree.root();
        self.nested.entry(root).or_insert(tree);
        root
    }
    fn issuer(&mut self, view: &View<'_>, author: Digest32, root: Digest32) -> Result<()> {
        let facts = view.authority_facts();
        let grant = view.authority_grant(&author)?;
        let certificate = if author == root {
            None
        } else {
            let entry = if let Some(source) = grant.source {
                view.source(&source)?
                    .ok_or(Error::Profile(super::view::REFRESHING))?
            } else {
                let mut before = hash_key(&author);
                before[32..].fill(255);
                let Some((key, log)) = facts.last(Table::CreatorCerts, Some(before))? else {
                    return Ok(());
                };
                if key[..32] != author {
                    return Ok(());
                }
                facts.entry(log)?
            };
            Some(self.source(entry))
        };
        let (capabilities, expiry) = if let Some(source) = &certificate {
            let GovBody::AdminCert(cert) = GovEntry::body_bound_to(&self.sources[&source.hash])?
            else {
                return Err(invalid("authority certificate source kind"));
            };
            if cert.body.issuer_id != root || cert.body.delegate_id() != author {
                return Err(invalid("authority certificate source binding"));
            }
            (cert.body.capability_set, cert.body.expiry_ms)
        } else {
            (crate::governance::CapabilitySet::admin(), 0)
        };
        let presence = facts
            .get(Table::Presence, &hash_key(&author))?
            .map(|log| facts.entry(log))
            .transpose()?;
        let here = match presence.as_ref().map(GovEntry::body_bound_to).transpose()? {
            Some(GovBody::Presence(p)) => p.body.here,
            None => true,
            _ => return Err(invalid("authority original Presence kind")),
        };
        let presence = presence.map(|entry| self.source(entry));
        self.issuers.insert(
            author,
            IssuerInput {
                certificate,
                capabilities,
                expiry,
                presence,
                here,
                granted: grant.present && grant.grants_policy(),
                cutoffs: FactTree::new(),
            },
        );
        Ok(())
    }
}

impl ChannelState {
    /// Recheck the independent source generation AND exact selected heads before signing
    /// or releasing read-only evidence. A routine head move cannot silently mix generations.
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn authority_projection_current(
        &self,
        store: &Store,
        authority: &IndependentAuthority,
        now: crate::time::Ms,
    ) -> Result<bool> {
        if self.poisoned.get() || self.has_left(&self.me()) {
            return Ok(false);
        }
        let view = self.checked_governance(store, now.get())?;
        if authority.room != self.channel_id
            || authority.epoch != self.epoch
            || authority.basis != view.authority_inputs(self.epoch)
        {
            return Ok(false);
        }
        let read = self.history_read(store)?;
        for boundary in &authority.boundaries {
            if read
                .sparse_author(&boundary.head.binding.author, LogScope::Public)?
                .and_then(|state| state.committed)
                != Some(boundary.head.id())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Advance one bounded read-only current-authority derivation. A changed relevant
    /// source/effect projection restarts the partial work; no partial generation is returned.
    pub fn derive_authority(
        &self,
        store: &Store,
        work: &mut AuthorityDerivation,
        now: crate::time::Ms,
    ) -> Result<Option<AuthorityProjection>> {
        let view = self.checked_governance(store, now.get()).map_err(|error| {
            if super::refreshing(&error) {
                Error::Profile("Pending: ordinary governance source/effect fold not settled")
            } else {
                error
            }
        })?;
        let root = self.genesis.creator_pubkey().fingerprint();
        let input = view.authority_inputs(self.epoch);
        if work.inputs != Some(input) {
            *work = AuthorityDerivation::new();
            work.inputs = Some(input);
            work.issuer(&view, root, root)?;
        }
        for _ in 0..ROWS {
            match work.phase {
                0 => {
                    let Some((key, _)) = view
                        .authority_facts()
                        .first(Table::CurrentAuthority, work.after)?
                    else {
                        work.phase = 1;
                        work.after = None;
                        continue;
                    };
                    work.after = Some(key);
                    let author = key[..32]
                        .try_into()
                        .map_err(|_| invalid("authority issuer identity"))?;
                    work.issuer(&view, author, root)?;
                }
                1 => {
                    let facts = view.authority_facts();
                    let Some((key, record)) = facts.first(Table::FenceRevocations, work.after)?
                    else {
                        work.phase = 2;
                        work.after = None;
                        continue;
                    };
                    work.after = Some(key);
                    let bytes = facts.record(record)?;
                    let mut d = Decoder::new(&bytes);
                    if d.array()? != 3 || d.uint()? != 1 {
                        return Err(invalid("fence current revocation format"));
                    }
                    let generation = d.uint()?;
                    let log = d.uint()?;
                    d.finish()?;
                    if generation != facts.authority_generation() {
                        continue;
                    }
                    let entry = facts.entry(log)?;
                    if !revocation_authorized(facts, &entry.entry_hash())? {
                        continue;
                    }
                    let target: Digest32 = key[..32]
                        .try_into()
                        .map_err(|_| invalid("authority revocation target"))?;
                    let Some(issuer) = work.issuers.get(&target) else {
                        continue;
                    };
                    let Some(certificate) = &issuer.certificate else {
                        continue;
                    };
                    if facts.causal_contains(&certificate.hash, &reference(&entry))? == Some(true) {
                        continue;
                    }
                    let slot = (target, entry.skeleton.author_id);
                    if work
                        .revokes
                        .get(&slot)
                        .is_none_or(|old| old.skeleton.seq < entry.skeleton.seq)
                    {
                        work.revokes.insert(slot, entry);
                    }
                }
                2 => {
                    let Some((key, log)) = view
                        .authority_facts()
                        .first(Table::FenceRemovals, work.after)?
                    else {
                        work.phase = 3;
                        work.after = None;
                        continue;
                    };
                    work.after = Some(key);
                    let target: Digest32 = key[..32]
                        .try_into()
                        .map_err(|_| invalid("authority removal target"))?;
                    let entry = view.authority_facts().entry(log)?;
                    if !view.member_governance_applied(&entry.entry_hash())? {
                        return Err(Error::Profile("Pending: signed removal source has not settled at this authority generation"));
                    }
                    let witnessed = entry
                        .skeleton
                        .v2
                        .as_ref()
                        .and_then(|v2| v2.seen.iter().find(|r| r.author == target))
                        .cloned();
                    let source = work.source(entry);
                    work.removals.entry(target).or_default().insert(
                        Subject {
                            kind: FactKind::Removal,
                            identity: source.hash,
                        },
                        Value::Removal {
                            source: source.clone(),
                            witnessed,
                        }
                        .to_wire()?,
                    )?;
                }
                3 => {
                    let Some((key, record)) = view
                        .authority_facts()
                        .first(Table::FenceMembershipCuts, work.after)?
                    else {
                        work.phase = 4;
                        work.after = None;
                        continue;
                    };
                    work.after = Some(key);
                    let target: Digest32 = key[..32]
                        .try_into()
                        .map_err(|_| invalid("authority membership target"))?;
                    let (generation, cut) =
                        read_recipient_cut(&view.authority_facts().record(record)?)?;
                    if generation != view.authority_generation() {
                        return Err(Error::Profile(super::view::REFRESHING));
                    }
                    let (removed, body_cut, readmissions) = match cut {
                        RecipientCutState::NotRemoved => continue,
                        RecipientCutState::Removed => (true, None, FactTree::new()),
                        RecipientCutState::After(hash) => {
                            let entry = view
                                .source(&hash)?
                                .ok_or(Error::Profile(super::view::REFRESHING))?;
                            let GovBody::MemberReadmission(body) = GovEntry::body_bound_to(&entry)?
                            else {
                                return Err(invalid("authority creator readmission source"));
                            };
                            if body.issuer_id != root || body.target_id != target {
                                return Err(invalid("authority readmission source binding"));
                            }
                            let mut covered = FactTree::new();
                            for hash in body.removal_entry_hashes {
                                covered.insert(
                                    Subject {
                                        kind: FactKind::Covered,
                                        identity: hash,
                                    },
                                    Value::Covered(hash).to_wire()?,
                                )?;
                            }
                            let covered = work.nested(covered);
                            let source = work.source(entry);
                            let mut readmissions = FactTree::new();
                            readmissions.insert(
                                Subject {
                                    kind: FactKind::Readmission,
                                    identity: source.hash,
                                },
                                Value::Readmission {
                                    source: source.clone(),
                                    covered,
                                }
                                .to_wire()?,
                            )?;
                            (false, Some(source), readmissions)
                        }
                    };
                    let removals = if removed {
                        work.removals
                            .remove(&target)
                            .ok_or(invalid("signed removal lacks original evidence"))?
                    } else {
                        FactTree::new()
                    };
                    let removals = work.nested(removals);
                    let readmissions = work.nested(readmissions);
                    work.tree.insert(
                        Subject {
                            kind: FactKind::Membership,
                            identity: target,
                        },
                        Value::Membership {
                            removed,
                            removals,
                            readmissions,
                            body_cut,
                        }
                        .to_wire()?,
                    )?;
                }
                4 => {
                    let index = work.after.map_or(0, |key| key[0] as usize);
                    let policies = [
                        (super::fold::NAME, FactKind::Name),
                        (super::fold::MESSAGES, FactKind::Retention),
                        (super::fold::END, FactKind::End),
                        (super::fold::IDLE, FactKind::Idle),
                        (super::fold::ANCHORS, FactKind::Anchors),
                    ];
                    if index == policies.len() {
                        work.phase = 5;
                        work.after = None;
                        continue;
                    }
                    let (effect, kind) = policies[index];
                    let mut after = [0; 64];
                    after[0] = (index + 1) as u8;
                    work.after = Some(after);
                    if let Some(entry) = view.authority_effect(effect, kind == FactKind::End)? {
                        let source = work.source(entry);
                        work.tree.insert(
                            Subject {
                                kind,
                                identity: [0; 32],
                            },
                            Value::Policy { kind, source }.to_wire()?,
                        )?;
                    }
                }
                5 => {
                    let next = match work.issuer_after {
                        Some(after) => work
                            .revokes
                            .range((after, [255; 32])..)
                            .find(|((target, _), _)| *target > after),
                        None => work.revokes.iter().next(),
                    };
                    let Some((&(target, _), _)) = next else {
                        work.phase = 6;
                        work.issuer_after = None;
                        continue;
                    };
                    work.issuer_after = Some(target);
                    let revokes: Vec<_> = work
                        .revokes
                        .range((target, [0; 32])..=(target, [255; 32]))
                        .map(|(_, entry)| entry.clone())
                        .collect();
                    for entry in revokes {
                        let GovBody::AdminRevocation(revoke) = GovEntry::body_bound_to(&entry)?
                        else {
                            return Err(invalid("authority revocation original kind"));
                        };
                        let named = view
                            .source(&revoke.body.revoked_delegation_hash)?
                            .ok_or(Error::Profile(super::view::REFRESHING))?;
                        let certificate = work.source(named);
                        let source = work.source(entry);
                        work.issuers
                            .get_mut(&target)
                            .ok_or(invalid("authority cutoff issuer missing"))?
                            .cutoffs
                            .insert(
                                Subject {
                                    kind: FactKind::Cutoff,
                                    identity: source.hash,
                                },
                                Value::Cutoff {
                                    removal: false,
                                    source,
                                    certificate: Some(certificate),
                                    restoration: None,
                                }
                                .to_wire()?,
                            )?;
                    }
                }
                6 => {
                    let next = match work.issuer_after {
                        Some(after) => work
                            .issuers
                            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                            .next(),
                        None => work.issuers.iter().next(),
                    };
                    let Some((&author, _)) = next else {
                        work.phase = 7;
                        work.issuer_after = None;
                        continue;
                    };
                    work.issuer_after = Some(author);
                    let issuer = work
                        .issuers
                        .get_mut(&author)
                        .ok_or(invalid("authority issuer source missing"))?;
                    let cutoffs = std::mem::take(&mut issuer.cutoffs);
                    let revoked = cutoffs.subjects().any(|subject| {
                        cutoffs.lookup(subject).verify(subject, cutoffs.root()).ok().flatten()
                            .and_then(|bytes| Value::from_wire(FactKind::Cutoff, bytes).ok())
                            .is_some_and(|value| matches!(value, Value::Cutoff { removal: false, source, restoration: None, .. } if source.author == root))
                    });
                    let cutoffs = work.nested(cutoffs);
                    let issuer = &work.issuers[&author];
                    let membership = work.tree.lookup(Subject {
                        kind: FactKind::Membership,
                        identity: author,
                    });
                    let removed = membership
                        .verify(
                            Subject {
                                kind: FactKind::Membership,
                                identity: author,
                            },
                            work.tree.root(),
                        )?
                        .map(|bytes| Value::from_wire(FactKind::Membership, bytes))
                        .transpose()?
                        .is_some_and(|value| {
                            matches!(value, Value::Membership { removed: true, .. })
                        });
                    let standing =
                        issuer.granted && issuer.here && !removed && !self.dag.is_frozen(&author);
                    work.tree.insert(
                        Subject {
                            kind: FactKind::Issuer,
                            identity: author,
                        },
                        Value::Issuer {
                            certificate: issuer.certificate.clone(),
                            capabilities: issuer.capabilities.clone(),
                            expiry: issuer.expiry,
                            cutoffs,
                            presence: issuer.presence.clone(),
                            standing,
                        }
                        .to_wire()?,
                    )?;
                    // Revoked-at-base issuers terminate at the creator cutoff. Removed,
                    // departed and expired but unrevoked issuers still require their head.
                    let read = self.history_read(store)?;
                    if revoked && author != root {
                        if let Some(head) = read
                            .sparse_author(&author, LogScope::Public)?
                            .and_then(|state| state.committed)
                            .map(|id| read.history_head(&id))
                            .transpose()?
                            .flatten()
                        {
                            if let Some(terminal) =
                                read.history_position_header(&author, head.root.leaves)?
                            {
                                if let Some(v2) = &terminal.skeleton.v2 {
                                    let contiguous = read.history_held_through(&author)
                                        == Some((head.root.leaves, terminal.entry_hash()));
                                    if !read
                                        .control_effects_complete(&head.id(), head.root.leaves)?
                                        || (!read.control_sources_complete(
                                            &head.id(),
                                            head.root.leaves,
                                        )? && !contiguous)
                                    {
                                        continue;
                                    }
                                    work.endpoints.insert(
                                        author,
                                        Boundary {
                                            head: head.target(),
                                            terminal: terminal.entry_hash(),
                                            acknowledged: v2.pre_context,
                                        },
                                    );
                                }
                            }
                        }
                        continue;
                    }
                    let state =
                        read.sparse_author(&author, LogScope::Public)?
                            .ok_or(Error::Profile(
                                "Pending: issuer has no accepted public history",
                            ))?;
                    let head = read
                        .history_head(&state.committed.ok_or(Error::Profile(
                            "Pending: issuer has no committed signed head",
                        ))?)?
                        .ok_or(Error::Profile(
                            "Pending: committed issuer SignedHead unavailable",
                        ))?;
                    let terminal = read
                        .history_position_header(&author, head.root.leaves)?
                        .ok_or(Error::Profile(
                            "Pending: issuer original terminal header unavailable",
                        ))?;
                    // The ordinary contiguous role-complete prefix is stronger source
                    // evidence than a separate control-walk receipt. Local append settlement
                    // records the former and its effect prefix, not a remote source-walk
                    // receipt. Check the exact signed terminal, never Feed::max_seq or an
                    // advertised head; a parked or partial gap cannot satisfy this equality.
                    let contiguous = read.history_held_through(&author)
                        == Some((head.root.leaves, terminal.entry_hash()));
                    if !read.control_sources_complete(&head.id(), head.root.leaves)? && !contiguous
                    {
                        return Err(Error::Profile(
                            "Pending: issuer ordinary source prefix incomplete",
                        ));
                    }
                    if !read.control_effects_complete(&head.id(), head.root.leaves)? {
                        return Err(Error::Profile(
                            "Pending: issuer ordinary control effect prefix incomplete",
                        ));
                    }
                    let acknowledged = terminal
                        .skeleton
                        .v2
                        .as_ref()
                        .ok_or(invalid("authority requires signed history"))?
                        .pre_context;
                    for hash in [acknowledged, head.root.frontier] {
                        let context = read.history_context(&hash)?.ok_or(Error::Profile(
                            "Pending: issuer original boundary context unavailable",
                        ))?;
                        work.contexts.insert(hash, context);
                    }
                    let boundary = Boundary {
                        head: head.target(),
                        terminal: terminal.entry_hash(),
                        acknowledged,
                    };
                    work.endpoints.insert(author, boundary);
                    work.boundaries.push(boundary);
                    work.heads.insert(author, head);
                }
                7 => {
                    let mut issuers = BTreeMap::new();
                    for (&author, input) in &work.issuers {
                        let key = self
                            .authors
                            .get(&author)
                            .ok_or(invalid("authority issuer key missing"))?
                            .clone();
                        let lookup = work.tree.lookup(Subject {
                            kind: FactKind::Issuer,
                            identity: author,
                        });
                        let standing = match lookup.verify(
                            Subject {
                                kind: FactKind::Issuer,
                                identity: author,
                            },
                            work.tree.root(),
                        )? {
                            Some(bytes) => matches!(
                                Value::from_wire(FactKind::Issuer, bytes)?,
                                Value::Issuer { standing: true, .. }
                            ),
                            None => false,
                        };
                        let _ = input;
                        issuers.insert(author, Issuer { key, standing });
                    }
                    let mut fork_inputs: Vec<_> = self
                        .dag
                        .fork_proofs()
                        .into_iter()
                        .map(|proof| super::super::room_snapshot::fork_listing(proof).0)
                        .collect();
                    fork_inputs.sort_unstable();
                    fork_inputs.dedup();
                    let facts = std::sync::Arc::new(std::mem::take(&mut work.tree));
                    let nested = std::sync::Arc::new(std::mem::take(&mut work.nested));
                    let authority = IndependentAuthority {
                        room: self.channel_id,
                        epoch: self.epoch,
                        creator: root,
                        boundaries: std::mem::take(&mut work.boundaries),
                        endpoints: std::mem::take(&mut work.endpoints),
                        issuers,
                        facts_root: facts.root(),
                        facts_count: facts.len() as u64,
                        basis: input,
                        valid_until: view.authority_facts().deadline(),
                        fork_inputs,
                        facts: std::sync::Arc::clone(&facts),
                        nested: std::sync::Arc::clone(&nested),
                    };
                    let projection = AuthorityProjection {
                        authority,
                        keys: self.authors.clone(),
                        forks: self.dag.fork_proofs().into_iter().cloned().collect(),
                        facts,
                        nested,
                        sources: std::mem::take(&mut work.sources),
                        heads: std::mem::take(&mut work.heads),
                        contexts: std::mem::take(&mut work.contexts),
                    };
                    *work = AuthorityDerivation::new();
                    return Ok(Some(projection));
                }
                _ => return Err(invalid("authority derivation phase")),
            }
        }
        Ok(None)
    }
}

fn revocation_authorized(facts: &Read<'_>, hash: &Digest32) -> Result<bool> {
    let Some(record) = facts.get(Table::RevocationDecisions, &hash_key(hash))? else {
        return Err(Error::Profile(super::view::REFRESHING));
    };
    let bytes = facts.record(record)?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 3 || d.uint()? != 1 || d.uint()? != facts.authority_generation() {
        return Err(Error::Profile(super::view::REFRESHING));
    }
    let value = match d.uint()? {
        0 => false,
        1 => true,
        _ => return Err(invalid("authority revocation decision")),
    };
    d.finish()?;
    Ok(value)
}

impl View<'_> {
    fn authority_inputs(&self, epoch: u64) -> Digest32 {
        let mut e = Encoder::new();
        e.array(10).uint(epoch).uint(self.authority_generation());
        for table in [
            Table::CurrentAuthority,
            Table::FenceRevocations,
            Table::Presence,
            Table::FenceRemovals,
            Table::FenceMembershipCuts,
            Table::Effects,
            Table::ForkBoundary,
            Table::MemberDecisions,
        ] {
            e.uint(self.authority_facts().root(table));
        }
        sha256_concat(&[b"vox/authority-independent-inputs/v1", &e.finish()])
    }
}
