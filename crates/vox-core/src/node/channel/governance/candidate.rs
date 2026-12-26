//! Candidate-only bounded read-only export. Delegates carry the original creator
//! base and complete ordinary suffix evidence; they never mint another root assertion.

use super::super::entry_store::Read;
use super::super::{AuthorityProjection, ChannelState};
use crate::error::{Error, Result};
use crate::governance::authority_artifact::{Artifact, SourceEvidence, MAX_ARTIFACT_OBJECTS};
use crate::governance::authority_cut::{
    Boundary, Conflicts, IndependentAuthority, SignedStatement, Statement, Verification,
    VerifiedAuthority,
};
use crate::governance::authority_tree::{FactKind, Subject};
use crate::governance::authority_value::{Membership, Value};
use crate::governance::entry::{GovBody, GovEntry};
use crate::hash::Digest32;
use crate::identity::composite::RootSigner;
use crate::log::entry::Entry;
use crate::log::history::{
    consistency_ranges, inclusion_ranges, join_descriptors, leaf_descriptor, split,
    ConsistencyProof, ContextSource, ControlContext, ControlRangeProof, ControlToken, Descriptor,
    HistoryStep, InclusionProof, LogScope, SignedEntryKind, SignedHead, TreeRange, WorkBudget,
    MAX_CONTROL_HEADERS, MAX_PROOF_TOKENS, MAX_TREE_DEPTH,
};
use crate::node::store::Store;
use std::collections::{BTreeMap, BTreeSet};

fn pending(why: &'static str) -> Error {
    Error::Profile(why)
}

struct Contexts<'a, 'b> {
    read: &'a Read<'b>,
    kept: &'a BTreeMap<Digest32, ControlContext>,
}
impl ContextSource for Contexts<'_, '_> {
    fn context(&self, hash: &Digest32) -> Result<Option<ControlContext>> {
        self.kept
            .get(hash)
            .cloned()
            .map(Some)
            .map_or_else(|| self.read.history_context(hash), Ok)
    }
}

/// Reconstruct only a missing current-edge descriptor from authenticated indexed blocks.
/// A missing block/leaf stops; this never walks a historical interval to invent a range.
fn range(
    read: &Read<'_>,
    head: &crate::log::history::HeadTarget,
    selected: TreeRange,
    contexts: &mut BTreeMap<Digest32, ControlContext>,
    visits: &mut usize,
    missing: &mut Option<TreeRange>,
) -> Result<Descriptor> {
    *visits += 1;
    if *visits > 4 * MAX_TREE_DEPTH + 4 {
        return Err(pending(
            "Pending: bounded original range reconstruction incomplete",
        ));
    }
    if selected.start == 1 && selected.leaves == head.root.leaves {
        return Ok(head.root);
    }
    if let Some(value) = read
        .history_range(head.binding, selected.start, selected.leaves)?
        .or(read.history_proof_range(&head.id(), head.binding, selected.start, selected.leaves)?)
    {
        return Ok(value);
    }
    if selected.leaves == 1 {
        let (source, entry) =
            match read.history_validated_header(&head.binding.author, selected.start)? {
                Some(source) => source,
                None => {
                    let included = match read.history_inclusion_receipt(
                        &head.id(),
                        &head.binding.author,
                        selected.start,
                    )? {
                        Some(exact) => exact,
                        None => read
                            .history_included_header(&head.binding.author, selected.start)?
                            .ok_or_else(|| {
                                *missing = Some(selected);
                                pending("Pending: original source inclusion leaf missing")
                            })?,
                    };
                    (included.head_id(), included.header().entry().clone())
                }
            };
        if source != head.id() && !read.history_head_committed(&source, head.binding)? {
            return Err(pending(
                "Pending: original inclusion leaf branch unavailable",
            ));
        }
        let source = Contexts {
            read,
            kept: contexts,
        };
        return match leaf_descriptor(head.binding, &entry, &source, &mut WorkBudget::default())? {
            HistoryStep::Complete((value, context)) => {
                contexts.insert(context.hash(), context);
                Ok(value)
            }
            _ => Err(pending("Pending: original inclusion leaf context missing")),
        };
    }
    // Adjacent leaves of a just-advanced head can precede publication
    // of their parent block. Rebuild only a bounded pair; never scan an archive.
    if selected.leaves.is_power_of_two() && selected.leaves > 2 {
        *missing = Some(selected);
        return Err(pending("Pending: original source inclusion block missing"));
    }
    let left_size = split(selected.leaves)?;
    let left = range(
        read,
        head,
        TreeRange {
            start: selected.start,
            leaves: left_size,
        },
        contexts,
        visits,
        missing,
    )?;
    let right = range(
        read,
        head,
        TreeRange {
            start: selected.start + left_size,
            leaves: selected.leaves - left_size,
        },
        contexts,
        visits,
        missing,
    )?;
    match join_descriptors(
        head.binding,
        left,
        right,
        &Contexts {
            read,
            kept: contexts,
        },
        &mut WorkBudget::default(),
    )? {
        HistoryStep::Complete((value, context)) => {
            contexts.insert(context.hash(), context);
            Ok(value)
        }
        _ => Err(pending("Pending: original inclusion range context missing")),
    }
}
fn keep_context(
    read: &Read<'_>,
    contexts: &mut BTreeMap<Digest32, ControlContext>,
    hash: Digest32,
) -> Result<()> {
    if contexts.contains_key(&hash) {
        return Ok(());
    }
    let value = read
        .history_context(&hash)?
        .ok_or(pending("Pending: original proof context missing"))?;
    contexts.insert(hash, value);
    Ok(())
}

struct Interval {
    target: Boundary,
    next: Option<u64>,
    // Older sources are pinned to the heads that proved them. A revoked
    // issuer can have such sources without a live base boundary.
    prefixes: BTreeSet<Digest32>,
}

/// A request-owned export continuation. Each turn emits one ordinary control page
/// or at most sixteen original source proofs. No store snapshot survives a turn.
pub(crate) struct ArtifactBuild {
    artifact: Artifact,
    pending: BTreeMap<Digest32, Entry>,
    after: Option<Digest32>,
    authority: IndependentAuthority,
    base: Option<VerifiedAuthority>,
    unsigned: Option<Statement>,
    intervals: Vec<Interval>,
    interval: usize,
    prepared_sources: bool,
    previous: Option<Artifact>,
    reuse_after: Option<Digest32>,
    reuse_intervals: BTreeMap<Digest32, Interval>,
}
impl ArtifactBuild {
    pub(crate) fn new(
        channel: &ChannelState,
        projection: AuthorityProjection,
        signer: &dyn RootSigner,
        target: Digest32,
        base: Option<&[u8]>,
        _now: u64,
    ) -> Result<Self> {
        let creator = channel.genesis.creator_pubkey().fingerprint();
        let (mut artifact, verified_base, unsigned) = if signer.fingerprint() == creator
            && base.is_none()
        {
            (
                Artifact {
                    genesis: Some(channel.genesis.clone()),
                    ..Artifact::default()
                },
                None,
                Some(projection.authority.statement(signer.fingerprint())?),
            )
        } else {
            let bytes = base.ok_or(pending(
                "Pending: an admin needs a separately verified creator base",
            ))?;
            let mut artifact = Artifact::from_wire(bytes)?;
            let verified = comparison_base(&projection, &mut artifact, &mut Conflicts::default())?;
            artifact.ensure_lookup(
                verified.statement().commitment,
                Subject {
                    kind: FactKind::Membership,
                    identity: target,
                },
            )?;
            artifact.statements.truncate(1);
            artifact.consistency.clear();
            artifact.controls.clear();
            (artifact, Some(verified), None)
        };
        artifact.keys.extend(projection.keys);
        artifact.heads.extend(
            projection
                .heads
                .values()
                .map(|head| (head.id(), head.clone())),
        );
        artifact.contexts.extend(projection.contexts);
        if verified_base.is_none() {
            artifact.forks = projection.forks;
            let root = projection.facts.root();
            for subject in projection.facts.subjects() {
                artifact
                    .lookups
                    .push((root, projection.facts.lookup(subject)));
            }
            for identity in artifact.keys.keys().copied().chain(std::iter::once(target)) {
                for kind in [FactKind::Issuer, FactKind::Membership] {
                    let subject = Subject { kind, identity };
                    if artifact.lookup(root, subject).is_none() {
                        artifact
                            .lookups
                            .push((root, projection.facts.lookup(subject)));
                    }
                }
            }
            for (root, tree) in projection.nested.iter() {
                for subject in tree.subjects() {
                    artifact.lookups.push((*root, tree.lookup(subject)));
                }
            }
        } else {
            for proof in projection.forks {
                if !artifact
                    .forks
                    .iter()
                    .any(|p| p.author_id == proof.author_id && p.seq == proof.seq)
                {
                    artifact.forks.push(proof);
                }
            }
        }
        if artifact.lookups.len() > MAX_ARTIFACT_OBJECTS {
            return Err(Error::SizeLimitExceeded("authority current lookup support"));
        }
        let mut required = BTreeMap::new();
        if let Some(base) = &verified_base {
            for boundary in base
                .statement()
                .boundaries
                .iter()
                .chain(projection.authority.boundaries.iter())
            {
                let author = boundary.head.binding.author;
                let endpoint = projection.authority.endpoints.get(&author).ok_or(pending(
                    "Pending: required issuer has no independently complete endpoint",
                ))?;
                let first = base
                    .statement()
                    .boundaries
                    .iter()
                    .find(|old| old.head.binding.author == author)
                    .map(|old| old.head.root.leaves + 1);
                required.insert(
                    author,
                    Interval {
                        target: *endpoint,
                        next: first,
                        prefixes: BTreeSet::new(),
                    },
                );
            }
        }
        if let Some(base) = &verified_base {
            for boundary in &base.statement().boundaries {
                if let Some(interval) = required.get_mut(&boundary.head.binding.author) {
                    if boundary.head.root.leaves == interval.target.head.root.leaves
                        && boundary != &interval.target
                    {
                        return Err(pending(
                            "Unusable: original issuer branch contradicts creator base",
                        ));
                    }
                    interval.prefixes.insert(boundary.head.id());
                }
            }
            for source in artifact.sources.values() {
                if let Some(interval) = required.get_mut(&source.entry.skeleton.author_id) {
                    interval.prefixes.insert(source.head);
                }
            }
        }
        artifact.endpoints = required.values().map(|interval| interval.target).collect();
        Ok(Self {
            artifact,
            pending: projection.sources,
            after: None,
            authority: projection.authority,
            base: verified_base,
            unsigned,
            intervals: {
                let mut intervals: Vec<_> = required.into_values().collect();
                intervals.sort_by_key(|interval| {
                    (
                        interval.target.head.binding.author != creator,
                        interval.target.head.binding.author,
                    )
                });
                intervals
            },
            interval: 0,
            prepared_sources: false,
            previous: None,
            reuse_after: None,
            reuse_intervals: BTreeMap::new(),
        })
    }

    /// Reuse original verified inclusion objects from the last immutable creator
    /// generation. Only new current sources need fresh inclusions; one bounded
    /// consistency path per old source head connects them to the selected new cut.
    pub(crate) fn reuse_previous(&mut self, previous: Artifact) {
        if self.base.is_none() {
            self.previous = Some(previous);
        }
    }

    fn reuse_turn(&mut self) -> Result<()> {
        let Some(previous) = &self.previous else {
            return Ok(());
        };
        for _ in 0..16 {
            let next = match self.reuse_after {
                Some(after) => self
                    .pending
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .next(),
                None => self.pending.iter().next(),
            };
            let Some((hash, original)) = next else {
                self.previous = None;
                self.intervals = std::mem::take(&mut self.reuse_intervals)
                    .into_values()
                    .collect();
                return Ok(());
            };
            self.reuse_after = Some(*hash);
            let Some(source) = previous.sources.get(hash) else {
                continue;
            };
            if source.entry.entry_hash() != original.entry_hash() {
                continue;
            }
            let Some(target) = self
                .authority
                .boundaries
                .iter()
                .find(|boundary| boundary.head.binding.author == original.skeleton.author_id)
                .copied()
            else {
                continue;
            };
            let Some(head) = previous.heads.get(&source.head) else {
                continue;
            };
            if head.binding != target.head.binding || head.root.leaves > target.head.root.leaves {
                continue;
            }
            self.artifact.heads.insert(head.id(), head.clone());
            let mut contexts: Vec<_> = source
                .inclusion
                .siblings
                .iter()
                .map(|sibling| sibling.frontier)
                .collect();
            contexts.push(head.root.frontier);
            if let Some(v2) = &source.entry.skeleton.v2 {
                contexts.push(v2.pre_context);
            }
            for hash in contexts {
                let context = previous.contexts.get(&hash).ok_or(pending(
                    "Pending: retained original inclusion context unavailable",
                ))?;
                self.artifact.contexts.insert(hash, context.clone());
            }
            self.artifact.sources.insert(*hash, source.clone());
            let interval = self
                .reuse_intervals
                .entry(target.head.binding.author)
                .or_insert_with(|| Interval {
                    target,
                    next: Some(target.head.root.leaves + 1),
                    prefixes: BTreeSet::new(),
                });
            if head.id() != target.head.id() {
                interval.prefixes.insert(head.id());
            }
        }
        Ok(())
    }

    fn interval_page(&mut self, read: &Read<'_>) -> Result<bool> {
        let Some(interval) = self.intervals.get_mut(self.interval) else {
            return Ok(true);
        };
        let binding = interval.target.head.binding;
        let head = read
            .history_head(&interval.target.head.id())?
            .ok_or(pending(
                "Pending: original interval endpoint SignedHead missing",
            ))?;
        self.artifact.heads.insert(head.id(), head.clone());
        // One exact prefix per turn. In particular the creator's context
        // can name an older control even when the new appointment sees a
        // different (content) tip. Both are bound to the selected branch.
        while let Some(old_id) = interval.prefixes.pop_first() {
            if old_id == head.id() {
                continue;
            }
            let old = self
                .artifact
                .heads
                .get(&old_id)
                .ok_or(pending("Pending: original issuer source head missing"))?;
            if old.binding != binding || old.root.leaves >= head.root.leaves {
                return Err(pending(
                    "Unusable: original issuer source does not precede selected head",
                ));
            }
            let from = old.root.leaves;
            if from.is_power_of_two() {
                keep_context(read, &mut self.artifact.contexts, old.root.frontier)?;
            }
            let mut nodes = Vec::new();
            for selected in consistency_ranges(from, head.root.leaves)? {
                let value = range(
                    read,
                    &head.target(),
                    selected,
                    &mut self.artifact.contexts,
                    &mut 0,
                    &mut None,
                )?;
                keep_context(read, &mut self.artifact.contexts, value.frontier)?;
                nodes.push(value);
            }
            self.artifact.consistency.push((
                old_id,
                head.id(),
                ConsistencyProof {
                    from,
                    to: head.root.leaves,
                    nodes,
                },
            ));
            return Ok(false);
        }
        if interval.next.is_none() {
            let creator = self.authority.creator;
            let old_creator = self
                .base
                .as_ref()
                .and_then(|base| {
                    base.statement()
                        .boundaries
                        .iter()
                        .find(|b| b.head.binding.author == creator)
                })
                .ok_or(pending("Pending: creator interval boundary missing"))?;
            let appointment = self.pending.values()
                .filter(|entry| entry.skeleton.author_id == creator && entry.skeleton.seq > old_creator.head.root.leaves)
                .filter(|entry| matches!(GovEntry::body_bound_to(entry), Ok(GovBody::AdminCert(cert)) if cert.body.delegate_id() == binding.author))
                .min_by_key(|entry| entry.skeleton.seq)
                .ok_or(pending("Pending: new issuer original first appointment unavailable"))?;
            let tip = appointment
                .skeleton
                .v2
                .as_ref()
                .and_then(|v2| {
                    v2.seen
                        .iter()
                        .find(|coordinate| coordinate.author == binding.author)
                })
                .cloned();
            interval.next = Some(tip.as_ref().map_or(1, |coordinate| coordinate.seq + 1));
            if let Some(tip) = tip {
                // The appointment's signed `seen` can name ordinary content, which
                // is not necessarily in any control frontier. Carry its own exact
                // inclusion under the selected new issuer endpoint, not a synthesized head.
                let entry = read
                    .history_position_header(&binding.author, tip.seq)?
                    .ok_or(pending(
                        "Pending: creator-witnessed appointment tip unavailable",
                    ))?;
                if entry.entry_hash() != tip.hash {
                    return Err(pending(
                        "Unusable: creator appointment tip is on another branch",
                    ));
                }
                self.pending.entry(tip.hash).or_insert(entry);
                if self
                    .artifact
                    .sources
                    .get(&tip.hash)
                    .is_some_and(|s| s.head != head.id())
                {
                    // Retain a supplied body while reproving this tip under the
                    // new head. The creator-base branch receipt was added above.
                    if let Some(previous) = self.artifact.sources.remove(&tip.hash) {
                        if previous.entry.payload.is_some() {
                            self.pending.insert(tip.hash, previous.entry);
                        }
                    }
                }
            }
        }
        let lo = interval
            .next
            .ok_or(pending("Pending: issuer interval start unavailable"))?;
        if lo > head.root.leaves {
            self.interval += 1;
            return Ok(false);
        }
        let mut hi = head.root.leaves;
        let tokens = 'page: loop {
            let mut pending_nodes = vec![TreeRange {
                start: 1,
                leaves: head.root.leaves,
            }];
            let mut tokens = Vec::new();
            let mut headers = 0;
            while let Some(selected) = pending_nodes.pop() {
                if tokens.len() == MAX_PROOF_TOKENS || pending_nodes.len() > MAX_TREE_DEPTH {
                    return Err(Error::SizeLimitExceeded("authority ordinary control page"));
                }
                let value = range(
                    read,
                    &head.target(),
                    selected,
                    &mut self.artifact.contexts,
                    &mut 0,
                    &mut None,
                )?;
                keep_context(read, &mut self.artifact.contexts, value.frontier)?;
                let end = selected.start + selected.leaves - 1;
                if end < lo || selected.start > hi || value.controls == 0 {
                    tokens.push(ControlToken::Collapse(value));
                } else if selected.leaves == 1 {
                    if headers == MAX_CONTROL_HEADERS {
                        hi = selected.start - 1;
                        continue 'page;
                    }
                    let header = read
                        .history_position_header(&binding.author, selected.start)?
                        .ok_or(pending("Pending: original interval control header missing"))?;
                    if header
                        .skeleton
                        .v2
                        .as_ref()
                        .is_none_or(|v2| !v2.kind.is_control())
                    {
                        return Err(pending(
                            "Unusable: control descriptor disagrees with original signed kind",
                        ));
                    }
                    let entry = if header
                        .skeleton
                        .v2
                        .as_ref()
                        .is_some_and(|v2| v2.kind == SignedEntryKind::Governance)
                    {
                        read.history_entry(&header.entry_hash())?.ok_or(pending(
                            "Pending: original administrative control body missing",
                        ))?
                    } else {
                        header.clone()
                    };
                    // A later grant can supersede the named certificate in the
                    // current projection. Include the original dependency anyway.
                    let mut include = |hash| -> Result<()> {
                        if !self.artifact.sources.contains_key(&hash) {
                            if let std::collections::btree_map::Entry::Vacant(slot) =
                                self.pending.entry(hash)
                            {
                                slot.insert(read.history_entry(&hash)?.ok_or(pending(
                                    "Pending: original administrative dependency missing",
                                ))?);
                            }
                        }
                        Ok(())
                    };
                    match GovEntry::body_bound_to(&entry) {
                        Ok(GovBody::AdminRevocation(body)) => {
                            include(body.body.revoked_delegation_hash)?
                        }
                        Ok(GovBody::MemberReadmission(body)) => {
                            for hash in body.removal_entry_hashes {
                                include(hash)?;
                            }
                        }
                        _ => {}
                    }
                    if let Some(v2) = &entry.skeleton.v2 {
                        keep_context(read, &mut self.artifact.contexts, v2.pre_context)?;
                    }
                    self.pending.entry(entry.entry_hash()).or_insert(entry);
                    tokens.push(ControlToken::Leaf(Box::new(header)));
                    headers += 1;
                } else {
                    let left = split(selected.leaves)?;
                    tokens.push(ControlToken::Branch);
                    pending_nodes.push(TreeRange {
                        start: selected.start + left,
                        leaves: selected.leaves - left,
                    });
                    pending_nodes.push(TreeRange {
                        start: selected.start,
                        leaves: left,
                    });
                }
            }
            break tokens;
        };
        self.artifact.controls.push(ControlRangeProof {
            head_id: head.id(),
            lo,
            hi,
            tokens,
        });
        if self.artifact.controls.len() > MAX_ARTIFACT_OBJECTS {
            return Err(Error::SizeLimitExceeded(
                "authority ordinary interval pages",
            ));
        }
        interval.next = Some(hi + 1);
        Ok(false)
    }

    /// Read the refusal's current head without changing the captured build or its guards.
    pub(crate) fn publication_head_change(
        &self,
        channel: &ChannelState,
        store: &Store,
        now: crate::time::Ms,
    ) -> Result<Option<Digest32>> {
        channel.authority_projection_head_change(store, &self.authority, now)
    }

    /// Advancement checks the channel's clock hint, not the worker's later clock sample.
    pub(crate) fn publication_advance_head_change(
        &self,
        channel: &ChannelState,
        store: &Store,
    ) -> Result<Option<Digest32>> {
        self.publication_head_change(channel, store, crate::time::Ms(channel.now_hint))
    }

    pub(crate) fn advance(&mut self, channel: &ChannelState, store: &Store) -> Result<bool> {
        if !channel.authority_projection_current(
            store,
            &self.authority,
            crate::time::Ms(channel.now_hint),
        )? {
            return Err(pending(
                "Pending: authority source generation or selected heads changed",
            ));
        }
        if self.previous.is_some() {
            self.reuse_turn()?;
            return Ok(false);
        }
        let read = channel.history_read(store)?;
        if !self.interval_page(&read)? {
            return Ok(false);
        }
        if !self.prepared_sources {
            for boundary in self
                .authority
                .boundaries
                .iter()
                .chain(self.artifact.endpoints.iter())
                .chain(
                    self.base
                        .iter()
                        .flat_map(|base| &base.statement().boundaries),
                )
            {
                let entry = read
                    .history_position_header(
                        &boundary.head.binding.author,
                        boundary.head.root.leaves,
                    )?
                    .ok_or(pending("Pending: original boundary terminal missing"))?;
                self.pending.entry(entry.entry_hash()).or_insert(entry);
            }
            let coordinates: Vec<_> = self
                .artifact
                .contexts
                .values()
                .flat_map(|c| c.coordinates.iter().cloned())
                .collect();
            for coordinate in coordinates {
                let entry = read
                    .history_position_header(&coordinate.author, coordinate.seq)?
                    .ok_or(pending("Pending: original branch coordinate missing"))?;
                if entry.entry_hash() != coordinate.hash {
                    return Err(pending("Unusable: branch coordinate differs from original"));
                }
                self.pending.entry(coordinate.hash).or_insert(entry);
            }
            self.prepared_sources = true;
        }
        for _ in 0..16 {
            let next = match self.after {
                Some(after) => self
                    .pending
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .next(),
                None => self.pending.iter().next(),
            };
            let Some((&hash, entry)) = next else {
                return Ok(true);
            };
            let entry = entry.clone();
            self.after = Some(hash);
            // Original creator-base documents retain their original proof targets.
            if self.artifact.sources.contains_key(&hash) {
                continue;
            }
            let state = read
                .sparse_author(&entry.skeleton.author_id, LogScope::Public)?
                .ok_or(pending("Pending: original source author head missing"))?;
            let head = read
                .history_head(
                    &state
                        .committed
                        .ok_or(pending("Pending: original source committed head missing"))?,
                )?
                .ok_or(pending("Pending: original source own head missing"))?;
            let mut siblings = Vec::new();
            for selected in inclusion_ranges(entry.skeleton.seq, head.root.leaves)? {
                let value = range(
                    &read,
                    &head.target(),
                    selected,
                    &mut self.artifact.contexts,
                    &mut 0,
                    &mut None,
                )?;
                keep_context(&read, &mut self.artifact.contexts, value.frontier)?;
                siblings.push(value);
            }
            keep_context(&read, &mut self.artifact.contexts, head.root.frontier)?;
            if let Some(v2) = &entry.skeleton.v2 {
                keep_context(&read, &mut self.artifact.contexts, v2.pre_context)?;
            }
            self.artifact.heads.insert(head.id(), head.clone());
            self.artifact.sources.insert(
                hash,
                SourceEvidence {
                    entry: entry.clone(),
                    head: head.id(),
                    inclusion: InclusionProof {
                        position: entry.skeleton.seq,
                        size: head.root.leaves,
                        siblings,
                    },
                },
            );
            if self.artifact.sources.len() > MAX_ARTIFACT_OBJECTS
                || self.artifact.contexts.len() > MAX_ARTIFACT_OBJECTS
            {
                return Err(Error::SizeLimitExceeded("authority original support"));
            }
        }
        Ok(false)
    }
    pub(crate) fn finish(
        mut self,
        channel: &ChannelState,
        store: &Store,
        signer: &dyn RootSigner,
        now: crate::time::Ms,
    ) -> Result<Artifact> {
        if !channel.authority_projection_current(store, &self.authority, now)? {
            return Err(pending("Pending: authority changed before signing"));
        }
        let mut conflicts = Conflicts::default();
        if let Some(base) = &self.base {
            let receipts = self.artifact.verified_consistency(base)?;
            let relevant: Vec<_> = receipts
                .into_iter()
                .filter(|receipt| {
                    base.statement().boundaries.iter().any(|old| {
                        old.head.binding == receipt.binding() && old.head.root == receipt.prefix()
                    })
                })
                .collect();
            let extension = self
                .authority
                .extend(base, &relevant, &mut conflicts, now.get())?;
            let statement = extension.assembly(signer.fingerprint())?;
            self.artifact
                .statements
                .push(SignedStatement::sign(statement, signer)?);
        } else {
            self.artifact.statements.push(SignedStatement::sign(
                self.unsigned
                    .take()
                    .ok_or(pending("Pending: completed creator statement missing"))?,
                signer,
            )?);
        }
        Ok(self.artifact)
    }
}

/// Reuse the existing exact inclusion construction for candidate sender evidence.
/// The caller selects an already committed head; no source/effect cursor is changed.
pub(super) fn original_source(
    read: &Read<'_>,
    entry: Entry,
    head: &SignedHead,
    artifact: &mut Artifact,
) -> Result<()> {
    if entry.skeleton.author_id != head.binding.author
        || entry.skeleton.channel_id != head.binding.room
        || entry.skeleton.seq > head.root.leaves
    {
        return Err(pending("Unusable: original sender source/head binding"));
    }
    let mut siblings = Vec::new();
    for selected in inclusion_ranges(entry.skeleton.seq, head.root.leaves)? {
        let value = range(
            read,
            &head.target(),
            selected,
            &mut artifact.contexts,
            &mut 0,
            &mut None,
        )?;
        keep_context(read, &mut artifact.contexts, value.frontier)?;
        siblings.push(value);
    }
    keep_context(read, &mut artifact.contexts, head.root.frontier)?;
    if let Some(v2) = &entry.skeleton.v2 {
        keep_context(read, &mut artifact.contexts, v2.pre_context)?;
    }
    artifact.heads.insert(head.id(), head.clone());
    artifact.sources.insert(
        entry.entry_hash(),
        SourceEvidence {
            inclusion: InclusionProof {
                position: entry.skeleton.seq,
                size: head.root.leaves,
                siblings,
            },
            entry,
            head: head.id(),
        },
    );
    if artifact.sources.len() > MAX_ARTIFACT_OBJECTS
        || artifact.contexts.len() > MAX_ARTIFACT_OBJECTS
        || artifact.heads.len() > MAX_ARTIFACT_OBJECTS
    {
        return Err(Error::SizeLimitExceeded("sender original proof support"));
    }
    Ok(())
}

/// Read one bounded canonical consistency path from the existing indexed history.
pub(crate) fn original_consistency(
    read: &Read<'_>,
    old: crate::log::history::HeadTarget,
    current: &SignedHead,
    support: &mut Artifact,
) -> Result<ConsistencyProof> {
    consistency(read, old, current, support, None, false)
}

/// The new envelope can arrive before the ordinary verifier has stored its
/// ranges. Reuse its exact inclusion and consistency paths as reconstruction input.
/// The caller still verifies the entire consistency proof against both roots.
pub(crate) fn consistency_with_sources(
    read: &Read<'_>,
    old: crate::log::history::HeadTarget,
    current: &SignedHead,
    support: &mut Artifact,
    sources: Option<&Artifact>,
) -> Result<ConsistencyProof> {
    consistency(read, old, current, support, sources, true)
}

#[cfg(feature = "authority-candidate")]
pub(crate) fn missing_original_range(error: &Error) -> bool {
    matches!(
        error,
        Error::Profile(
            "Pending: original source inclusion block missing"
                | "Pending: original source inclusion leaf missing"
        )
    )
}

fn consistency(
    read: &Read<'_>,
    old: crate::log::history::HeadTarget,
    current: &SignedHead,
    support: &mut Artifact,
    sources: Option<&Artifact>,
    wait_for_missing: bool,
) -> Result<ConsistencyProof> {
    #[cfg(not(feature = "authority-candidate"))]
    let _ = wait_for_missing;
    if old.binding != current.binding || old.root.leaves > current.root.leaves {
        return Err(pending(
            "Unusable: sender administrative branches are incomparable",
        ));
    }
    // At powers of two the ordinary verifier seeds both accumulators with
    // the old root, not a proof node. Its context must travel with the path.
    if old.root.leaves.is_power_of_two() && old.root.leaves < current.root.leaves {
        keep_context(read, &mut support.contexts, old.root.frontier)?;
    }
    let selected_ranges = consistency_ranges(old.root.leaves, current.root.leaves)?;
    let mut supplied = BTreeMap::new();
    if let Some(artifact) = sources {
        let id = current.id();
        for source in artifact.sources.values().filter(|source| source.head == id) {
            let seq = source.entry.skeleton.seq;
            for (at, descriptor) in inclusion_ranges(seq, current.root.leaves)?
                .into_iter()
                .zip(&source.inclusion.siblings)
            {
                supplied.insert((at.start, at.leaves), *descriptor);
            }
            if let HistoryStep::Complete((leaf, context)) = leaf_descriptor(
                current.binding,
                &source.entry,
                artifact,
                &mut WorkBudget::default(),
            )? {
                support.contexts.insert(context.hash(), context);
                supplied.insert((seq, 1), leaf);
            }
        }
        for (_, target, proof) in &artifact.consistency {
            if *target != id || proof.to != current.root.leaves {
                continue;
            }
            let ranges = consistency_ranges(proof.from, proof.to)?;
            if ranges.len() != proof.nodes.len() {
                continue;
            }
            for (at, descriptor) in ranges.into_iter().zip(&proof.nodes) {
                if at.leaves == descriptor.leaves && selected_ranges.contains(&at) {
                    supplied.entry((at.start, at.leaves)).or_insert(*descriptor);
                }
            }
        }
    }
    let mut nodes = Vec::new();
    for selected in selected_ranges {
        let value = match supplied.get(&(selected.start, selected.leaves)) {
            Some(value) => *value,
            None => {
                let mut missing = None;
                match range(
                    read,
                    &current.target(),
                    selected,
                    &mut support.contexts,
                    &mut 0,
                    &mut missing,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        #[cfg(feature = "authority-candidate")]
                        if wait_for_missing && missing_original_range(&error) {
                            read.wait_original_range(
                                current.target(),
                                old.root.leaves,
                                selected,
                                missing.unwrap_or(selected),
                            );
                        }
                        return Err(error);
                    }
                }
            }
        };
        if let Some(ctx) = sources.and_then(|a| a.contexts.get(&value.frontier)) {
            support
                .contexts
                .entry(value.frontier)
                .or_insert_with(|| ctx.clone());
        }
        keep_context(read, &mut support.contexts, value.frontier)?;
        nodes.push(value);
    }
    Ok(ConsistencyProof {
        from: old.root.leaves,
        to: current.root.leaves,
        nodes,
    })
}

fn comparison_base(
    projection: &AuthorityProjection,
    artifact: &mut Artifact,
    conflicts: &mut Conflicts,
) -> Result<VerifiedAuthority> {
    let mut base = artifact.verified_base(projection.authority.room, conflicts)?;
    let root = base.statement().commitment;
    artifact.ensure_lookups(root, projection.facts.subjects())?;
    for (subject, bytes) in projection.facts.entries() {
        let Value::Issuer { cutoffs, .. } = Value::from_wire(subject.kind, bytes)? else {
            continue;
        };
        let Some(proof) = artifact.lookup(root, subject) else {
            continue;
        };
        let Some(bytes) = proof.verify(subject, root)? else {
            continue;
        };
        let Value::Issuer {
            cutoffs: claimed, ..
        } = Value::from_wire(subject.kind, bytes)?
        else {
            continue;
        };
        if let Some(tree) = projection.nested.get(&cutoffs) {
            artifact.ensure_lookups(claimed, tree.subjects())?;
        }
    }
    // ensure_lookups can only add absences: all present original values in this
    // immutable file already passed verified_base. Do not re-run their signatures.
    let mut owned = std::collections::BTreeSet::from([root]);
    for value in base.lookups.values().flatten() {
        owned.extend(value.nested_roots().into_iter().flatten());
    }
    for (commitment, proof) in &artifact.lookups {
        let key = (*commitment, proof.subject());
        if !owned.contains(commitment) || base.lookups.contains_key(&key) {
            continue;
        }
        if proof.verify(proof.subject(), *commitment)?.is_some() {
            return Err(pending(
                "Pending: newly supplied original fact needs independent verification",
            ));
        }
        base.lookups.insert(key, None);
        if *commitment == root && proof.subject().kind == FactKind::Membership {
            base.memberships
                .insert(proof.subject().identity, Membership::Unrestricted);
        }
    }
    Ok(base)
}

pub(crate) fn equivalence(
    projection: &AuthorityProjection,
    artifact: &mut Artifact,
    target: Digest32,
    now: u64,
    conflicts: &mut Conflicts,
) -> Result<String> {
    let base = comparison_base(projection, artifact, conflicts)?;
    let receipts = artifact.verified_consistency(&base)?;
    let verdict = if let Some(candidate) = artifact
        .statements
        .last()
        .filter(|s| s.statement.purpose == crate::governance::authority_cut::Purpose::Assembly)
        .cloned()
    {
        let derived = artifact.verified_authority(projection.authority.room, now, conflicts)?;
        let receipts: Vec<_> = receipts
            .into_iter()
            .filter(|receipt| {
                base.statement()
                    .boundaries
                    .iter()
                    .any(|b| b.head.binding == receipt.binding() && b.head.root == receipt.prefix())
            })
            .collect();
        projection
            .authority
            .extend(&base, &receipts, conflicts, now)?
            .verify_assembly(&candidate, derived, conflicts)?
    } else {
        projection.authority.equivalent(
            artifact
                .statements
                .first()
                .ok_or(pending("Pending: creator statement missing"))?,
            conflicts,
            now,
        )?
    };
    Ok(match verdict {
        Verification::Established(_) => {
            format!("Established: same signed membership exclusion/cut for requested identity ({}) at independently settled heads", projection.authority.membership(target)?.description())
        }
        Verification::Pending(reason) => {
            format!("Pending: independent source comparison requires {reason:?}")
        }
        Verification::Unusable => {
            "Unusable: original settled facts contradict statement; signer suspended".into()
        }
        Verification::Ineligible => {
            "Unusable: statement signer lacks independent current authority".into()
        }
    })
}
