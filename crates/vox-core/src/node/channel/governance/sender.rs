//! Candidate-only sender-owned current values from the ordinary sealed source/effect fold.
//! This path exports evidence and compares it; it never adopts a cut, releases a key or
//! advances any history, receipt, source, effect or receiver cursor.

use super::super::{AuthorityDerivation, AuthorityProjection, ChannelState};
use super::candidate;
use super::facts::{hash_key, position, return_cut_key, ReturnCut, Table};
use super::view::{read_recipient_cut, RecipientCutState, View};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::governance::authority_artifact::Artifact;
use crate::governance::authority_cut::{Boundary, VerifiedAuthority};
use crate::governance::authority_value::Membership;
use crate::governance::entry::{GovBody, GovEntry};
use crate::governance::sender_statement::{
    ConsentValue, MembershipIncarnation, OriginalSenderEvidence, SenderArtifact, SenderStatement,
    SenderValue, SessionSources, SignedSenderStatement,
};
use crate::hash::{sha256_concat, Digest32};
use crate::identity::composite::RootSigner;
use crate::log::entry::Entry;
use crate::log::history::{
    ConsistencyVerifier, ConsistentPrefix, EntryReference, HeadTarget, HistoryStep, LogScope,
    SignedEntryKind, SignedHead, WorkBudget,
};
use crate::node::store::Store;
use crate::time::Ms;
use std::collections::BTreeMap;

const SOURCES_PER_TURN: usize = 16;
fn pending(why: &'static str) -> Error {
    Error::Profile(why)
}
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
fn pair(author: &Digest32, recipient: &Digest32) -> [u8; 64] {
    let mut key = hash_key(author);
    key[32..].copy_from_slice(recipient);
    key
}
fn iteration(value: u64) -> Result<u32> {
    value
        .try_into()
        .map_err(|_| pending("Pending: sender iteration exceeds candidate format"))
}
fn keep(sources: &mut BTreeMap<Digest32, Entry>, entry: Entry) -> EntryReference {
    let coordinate = reference(&entry);
    sources
        .entry(coordinate.hash)
        .and_modify(|held| {
            if held.payload.is_none() && entry.payload.is_some() {
                *held = entry.clone();
            }
        })
        .or_insert(entry);
    coordinate
}
fn source(view: &View<'_>, table: Table, key: &[u8; 64]) -> Result<Option<Entry>> {
    let Some(log) = view.authority_facts().get(table, key)? else {
        return Ok(None);
    };
    let entry = view.authority_facts().entry(log)?;
    let entry = view.source(&entry.entry_hash())?.ok_or(pending(
        "Pending: original sender fact source/effect ancestry is incomplete",
    ))?;
    Ok(Some(entry))
}

/// A checked current feed endpoint, never an inventory or advertised head. Checking
/// its prefix is O(1); only the named sender/recipient and administrative issuers matter.
fn settled_head(
    read: &super::super::entry_store::Read<'_>,
    author: &Digest32,
) -> Result<SignedHead> {
    let state = read
        .sparse_author(author, LogScope::Public)?
        .ok_or(pending(
            "Pending: sender evidence requires an accepted public feed",
        ))?;
    let head = read
        .history_head(&state.committed.ok_or(pending(
            "Pending: sender evidence requires a committed own-signed head",
        ))?)?
        .ok_or(pending("Pending: original sender SignedHead unavailable"))?;
    if head.root.leaves == 0 {
        return Ok(head);
    }
    let terminal = read
        .history_position_header(author, head.root.leaves)?
        .ok_or(pending(
            "Pending: original sender terminal header unavailable",
        ))?;
    let contiguous =
        read.history_held_through(author) == Some((head.root.leaves, terminal.entry_hash()));
    if (!read.control_sources_complete(&head.id(), head.root.leaves)? && !contiguous)
        || !read.control_effects_complete(&head.id(), head.root.leaves)?
    {
        return Err(pending(
            "Pending: sender ordinary source/effect prefix is incomplete",
        ));
    }
    Ok(head)
}
fn boundary(
    read: &super::super::entry_store::Read<'_>,
    head: &SignedHead,
    sources: &mut BTreeMap<Digest32, Entry>,
) -> Result<Boundary> {
    if head.root.leaves == 0 {
        return Err(pending(
            "Pending: sender has not published an original signed position",
        ));
    }
    let terminal = read
        .history_position_header(&head.binding.author, head.root.leaves)?
        .ok_or(pending("Pending: original boundary terminal unavailable"))?;
    let acknowledged = terminal
        .skeleton
        .v2
        .as_ref()
        .ok_or(invalid("sender evidence requires signed history"))?
        .pre_context;
    Ok(Boundary {
        head: head.target(),
        terminal: keep(sources, terminal).hash,
        acknowledged,
    })
}

struct SingleWriter {
    consent: ConsentValue,
    reset: Option<EntryReference>,
    withdrawal: Option<EntryReference>,
    presence: Option<EntryReference>,
    termination: Option<EntryReference>,
    incarnation: MembershipIncarnation,
}

impl ChannelState {
    fn sender_single_writer(
        &self,
        store: &Store,
        view: &View<'_>,
        membership: &Membership,
        author: Digest32,
        recipient: Digest32,
        sources: &mut BTreeMap<Digest32, Entry>,
    ) -> Result<SingleWriter> {
        let consent = match source(view, Table::Consent, &pair(&author, &recipient))? {
            Some(entry) => {
                let value = match GovEntry::body_bound_to(&entry)? {
                    GovBody::ConsentGrant(grant)
                        if grant.body.author_id == author
                            && grant.body.target_id == recipient
                            && grant.body.epoch == self.epoch =>
                    {
                        ConsentValue::Grant {
                            source: reference(&entry),
                            skdm_ref: grant.body.skdm_ref,
                        }
                    }
                    GovBody::ConsentRevocation(revoke)
                        if revoke.body.author_id == author
                            && revoke.body.target_id == recipient
                            && revoke.body.epoch == self.epoch =>
                    {
                        ConsentValue::Denied {
                            source: reference(&entry),
                        }
                    }
                    _ => return Err(invalid("sender current consent source binding")),
                };
                keep(sources, entry);
                value
            }
            None => ConsentValue::Absent,
        };
        let reset = source(view, Table::ConsentReset, &hash_key(&author))?
            .map(|entry| match GovEntry::body_bound_to(&entry)? {
                GovBody::Presence(p)
                    if p.body.author_id == author && p.body.here && p.body.epoch == self.epoch =>
                {
                    Ok(keep(sources, entry))
                }
                _ => Err(invalid("sender reset original binding")),
            })
            .transpose()?;
        let withdrawal = source(view, Table::EverRevoked, &pair(&author, &recipient))?
            .map(|entry| match GovEntry::body_bound_to(&entry)? {
                GovBody::ConsentRevocation(r)
                    if r.body.author_id == author && r.body.target_id == recipient =>
                {
                    Ok(keep(sources, entry))
                }
                _ => Err(invalid("sender withdrawal original binding")),
            })
            .transpose()?;
        let (presence, incarnation) = self.sender_incarnation(view, membership, author, sources)?;
        let read = self.history_read(store)?;
        let termination = read
            .history_termination(&author)?
            .map(|seq| {
                let entry = read.history_position_header(&author, seq)?.ok_or(pending(
                    "Pending: original sender termination is unavailable",
                ))?;
                if !entry.skeleton.end_of_feed {
                    return Err(invalid("sender termination source binding"));
                }
                Ok(keep(sources, entry))
            })
            .transpose()?;
        Ok(SingleWriter {
            consent,
            reset,
            withdrawal,
            presence,
            termination,
            incarnation,
        })
    }

    fn sender_incarnation(
        &self,
        view: &View<'_>,
        membership: &Membership,
        author: Digest32,
        sources: &mut BTreeMap<Digest32, Entry>,
    ) -> Result<(Option<EntryReference>, MembershipIncarnation)> {
        let latest = source(view, Table::Presence, &hash_key(&author))?;
        let cached = self.presence.get(&author);
        let mut current = MembershipIncarnation {
            presence: None,
            departure: None,
            readmission: None,
        };
        let latest = match latest {
            Some(entry) => {
                let GovBody::Presence(p) = GovEntry::body_bound_to(&entry)? else {
                    return Err(invalid("sender original Presence kind"));
                };
                if p.body.author_id != author
                    || cached.is_none_or(|held| held.last != (entry.skeleton.seq, p.body.here))
                {
                    return Err(pending(
                        "Pending: sender Presence publication is incomplete",
                    ));
                }
                if !p.body.here {
                    current.departure = Some(reference(&entry));
                } else if let Some((back, _)) = cached.and_then(|held| held.back) {
                    let returned =
                        source(view, Table::SenderPresence, &position(&author, back))?
                            .ok_or(pending("Pending: original current return is unavailable"))?;
                    if !matches!(GovEntry::body_bound_to(&returned)?, GovBody::Presence(p) if p.body.here && p.body.author_id == author)
                    {
                        return Err(invalid("sender current return source binding"));
                    }
                    // The immediately preceding Presence of the first return is its latest
                    // departure. Use the presence-only index, never a content/history scan.
                    let (key, log) = view
                        .authority_facts()
                        .last(Table::SenderPresence, Some(position(&author, back)))?
                        .filter(|(key, _)| key[..32] == author)
                        .ok_or(pending("Pending: original return departure is unavailable"))?;
                    let departure = view.authority_facts().entry(log)?;
                    if key != position(&author, departure.skeleton.seq)
                        || !matches!(GovEntry::body_bound_to(&departure)?, GovBody::Presence(p) if !p.body.here && p.body.author_id == author)
                    {
                        return Err(pending(
                            "Pending: current return does not have its exact preceding departure",
                        ));
                    }
                    if view.source(&departure.entry_hash())?.is_none() {
                        return Err(pending(
                            "Pending: original departure ancestry is incomplete",
                        ));
                    }
                    current.departure = Some(keep(sources, departure));
                    current.presence = Some(keep(sources, returned));
                }
                Some(keep(sources, entry))
            }
            None if cached.is_none() => None,
            None => {
                return Err(pending(
                    "Pending: cached Presence has no independently settled source",
                ))
            }
        };
        if let Membership::Readmitted(cut) = membership {
            let entry = view.source(&cut.hash)?.ok_or(pending(
                "Pending: original creator readmission is unavailable",
            ))?;
            if &reference(&entry) != cut {
                return Err(invalid("sender readmission original coordinate"));
            }
            current.readmission = Some(keep(sources, entry));
        }
        Ok((latest, current))
    }

    /// All mutable sealed inputs to a current sender answer. Roots are local publication
    /// stamps, never portable authority. No source receipt or effect prefix is modified.
    fn sender_input_stamp(&self, store: &Store, recipient: &Digest32, now: Ms) -> Result<Digest32> {
        self.require_legacy_current(store)?;
        let view = self.checked_governance(store, now.get())?;
        let mut e = Encoder::new();
        e.array(25)
            .uint(self.epoch)
            .uint(view.authority_generation())
            .uint(view.authority_facts().deadline());
        for table in [
            Table::CurrentAuthority,
            Table::FenceRevocations,
            Table::Presence,
            Table::FenceRemovals,
            Table::FenceMembershipCuts,
            Table::Effects,
            Table::ForkBoundary,
            Table::MemberDecisions,
            Table::Consent,
            Table::ConsentReset,
            Table::EverRevoked,
            Table::SenderRemovalCuts,
            Table::SenderPresence,
        ] {
            e.uint(view.authority_facts().root(table));
        }
        e.uint(self.sender.chain_id())
            .uint(self.sender.next_iteration());
        match self.entitled.get(recipient) {
            Some((generation, iteration)) => {
                e.array(2).uint(*generation).uint(*iteration);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(self.trust_reconciled_generation);
        match self.trust_failed_generation {
            Some(generation) => {
                e.array(1).uint(generation);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(u64::from(self.forward_migrated));
        let snapshot = store.snapshot()?;
        let floor = super::super::session_projection::floor_index::author(
            super::super::entry_store::Transaction::Snapshot(&snapshot),
            &self.sek,
            &self.channel_id,
            &self.me(),
        )?;
        let control = super::super::session_projection::private_index::control(
            &snapshot,
            &self.sek,
            &self.channel_id,
            &self.me(),
        )?;
        e.uint(floor.revision)
            .bytes(control.support.as_ref().map_or(&[][..], |hash| &hash[..]));
        match self.creator_end {
            Some(at) => {
                e.array(1).uint(at);
            }
            None => {
                e.array(0);
            }
        }
        Ok(sha256_concat(&[b"vox/sender-local-inputs/v1", &e.finish()]))
    }
}

/// A verified administrative basis is not a full-history receipt. It supplies only
/// exact issuer boundaries and independently authenticated participant exclusions.
struct SenderBasis {
    authority: Vec<Boundary>,
    heads: BTreeMap<Digest32, SignedHead>,
    forks: Vec<crate::log::dag::ForkProof>,
    sender: Membership,
    recipient: Membership,
}
impl SenderBasis {
    fn ordinary(
        projection: AuthorityProjection,
        sender: Digest32,
        recipient: Digest32,
    ) -> Result<Self> {
        Ok(Self {
            sender: projection.authority.membership(sender)?,
            recipient: projection.authority.membership(recipient)?,
            authority: projection.authority.boundaries,
            heads: projection.heads,
            forks: projection.forks,
        })
    }

    fn verified(
        authority: &VerifiedAuthority,
        sender: Digest32,
        recipient: Digest32,
    ) -> Result<Self> {
        Ok(Self {
            authority: authority.statement().boundaries.clone(),
            heads: BTreeMap::new(),
            forks: Vec::new(),
            sender: authority.membership(&sender).cloned().ok_or(pending(
                "Pending: verified authority lacks the sender's exact membership proof",
            ))?,
            recipient: authority.membership(&recipient).cloned().ok_or(pending(
                "Pending: verified authority lacks the recipient's exact membership proof",
            ))?,
        })
    }
}

struct Plan {
    stamp: Digest32,
    statement: SenderStatement,
    evidence: Artifact,
    sources: BTreeMap<Digest32, Entry>,
    heads: BTreeMap<Digest32, SignedHead>,
    boundary_next: usize,
    session_selected: bool,
}

/// Request-owned bounded producer continuation. It never carries a Store snapshot or key.
pub(crate) struct SenderEvidenceBuild {
    recipient: Digest32,
    read_trusted: bool,
    drive_trusted: bool,
    derivation: AuthorityDerivation,
    authority: Option<VerifiedAuthority>,
    projection: Option<AuthorityProjection>,
    plan: Option<Plan>,
}
impl SenderEvidenceBuild {
    pub(crate) fn new(recipient: Digest32, read_trusted: bool, drive_trusted: bool) -> Self {
        Self {
            recipient,
            read_trusted,
            drive_trusted,
            derivation: AuthorityDerivation::new(),
            authority: None,
            projection: None,
            plan: None,
        }
    }

    /// Reuse this turn's completed ordinary projection across recipient registers.
    pub(crate) fn from_projection(
        recipient: Digest32,
        read_trusted: bool,
        drive_trusted: bool,
        projection: AuthorityProjection,
    ) -> Self {
        Self {
            projection: Some(projection),
            ..Self::new(recipient, read_trusted, drive_trusted)
        }
    }

    /// A complete own-feed sender may use independently verified FP-2 evidence;
    /// it does not thereby acquire or assert a historical administrative prefix.
    pub(crate) fn from_verified(
        recipient: Digest32,
        read_trusted: bool,
        drive_trusted: bool,
        authority: VerifiedAuthority,
    ) -> Self {
        Self {
            authority: Some(authority),
            ..Self::new(recipient, read_trusted, drive_trusted)
        }
    }
}

impl ChannelState {
    /// Compare only facts actually held locally. Missing local rows do not
    /// contradict a portable assertion, nor establish absence.
    pub(crate) fn adoption_sender_originals(
        &self,
        store: &Store,
        authority: &VerifiedAuthority,
        statement: &SenderStatement,
        now: Ms,
    ) -> Result<()> {
        let view = self.checked_governance(store, now.get())?;
        let sender = authority
            .membership(&statement.sender)
            .ok_or(pending("Pending: sender membership proof missing"))?;
        let recipient = authority
            .membership(&statement.recipient)
            .ok_or(pending("Pending: recipient membership proof missing"))?;
        self.sender_membership_current(&view, statement.sender, sender)?;
        self.sender_membership_current(&view, statement.recipient, recipient)?;
        let mut sources = BTreeMap::new();
        // Read only independently held sender facts here. The verified
        // authority may carry a readmission not yet present in the local fold.
        let local = self.sender_single_writer(
            store,
            &view,
            &Membership::Unrestricted,
            statement.sender,
            statement.recipient,
            &mut sources,
        )?;
        let compare = |held: Option<&EntryReference>, claimed: Option<&EntryReference>| {
            if let Some(held) = held {
                if !claimed.is_some_and(|claimed| {
                    claimed == held || (claimed.author == held.author && claimed.seq > held.seq)
                }) {
                    return Err(pending(
                        "Unusable: sender statement rolls back a held original",
                    ));
                }
            }
            Ok(())
        };
        fn consent(value: &ConsentValue) -> Option<&EntryReference> {
            match value {
                ConsentValue::Absent => None,
                ConsentValue::Grant { source, .. } | ConsentValue::Denied { source } => {
                    Some(source)
                }
            }
        }
        compare(consent(&local.consent), consent(&statement.value.consent))?;
        compare(local.reset.as_ref(), statement.value.reset.as_ref())?;
        compare(
            local.withdrawal.as_ref(),
            statement.value.withdrawal.as_ref(),
        )?;
        compare(local.presence.as_ref(), statement.value.presence.as_ref())?;
        compare(
            local.termination.as_ref(),
            statement.value.termination.as_ref(),
        )?;
        let (_, recipient_incarnation) = self.sender_incarnation(
            &view,
            &Membership::Unrestricted,
            statement.recipient,
            &mut sources,
        )?;
        for (held, claimed) in [
            (&local.incarnation, &statement.sender_incarnation),
            (&recipient_incarnation, &statement.recipient_incarnation),
        ] {
            compare(held.presence.as_ref(), claimed.presence.as_ref())?;
            compare(held.departure.as_ref(), claimed.departure.as_ref())?;
            compare(held.readmission.as_ref(), claimed.readmission.as_ref())?;
        }
        if let Some((_, epoch, generation)) =
            view.latest_revocation(&statement.sender, &statement.recipient)?
        {
            if epoch == self.epoch
                && (statement.value.generation < generation
                    || statement
                        .value
                        .entitlement
                        .is_some_and(|floor| floor.0 < generation))
            {
                return Err(pending(
                    "Unusable: sender key boundary rolls back a held withdrawal",
                ));
            }
        }
        Ok(())
    }

    fn sender_membership_current(
        &self,
        view: &View<'_>,
        identity: Digest32,
        membership: &Membership,
    ) -> Result<()> {
        let facts = view.authority_facts();
        let Some(record) = facts.get(Table::FenceMembershipCuts, &hash_key(&identity))? else {
            // No stronger original is held here. The independently verified
            // keyed answer, including a witnessed exclusion, is not replaced.
            return Ok(());
        };
        let (generation, cut) = read_recipient_cut(&facts.record(record)?)?;
        if generation != view.authority_generation() {
            return Err(pending(
                "Pending: original administrative membership effect is not settled",
            ));
        }
        let compatible = match (cut, membership) {
            (RecipientCutState::NotRemoved, Membership::Unrestricted) => true,
            (RecipientCutState::Removed, Membership::Removed(_)) => true,
            (RecipientCutState::After(hash), Membership::Readmitted(source)) => hash == source.hash,
            _ => false,
        };
        if !compatible {
            return Err(pending(
                "Unusable: authority membership contradicts stronger settled originals",
            ));
        }
        if let Membership::Removed(claimed) = membership {
            let mut row = facts.at_or_after(Table::FenceRemovals, hash_key(&identity))?;
            while let Some((key, _)) = row {
                if key[..32] != identity {
                    break;
                }
                let hash: Digest32 = key[32..]
                    .try_into()
                    .map_err(|_| invalid("original removal key"))?;
                if !claimed.contains_key(&hash) {
                    return Err(pending(
                        "Unusable: authority omitted a stronger original concurrent removal",
                    ));
                }
                row = facts.first(Table::FenceRemovals, Some(key))?;
            }
        }
        Ok(())
    }

    fn sender_plan(
        &self,
        store: &Store,
        basis: SenderBasis,
        recipient: Digest32,
        now: Ms,
    ) -> Result<Plan> {
        let view = self.checked_governance(store, now.get())?;
        self.sender_membership_current(&view, self.me(), &basis.sender)?;
        self.sender_membership_current(&view, recipient, &basis.recipient)?;
        let mut sources = BTreeMap::new();
        let own = self.sender_single_writer(
            store,
            &view,
            &basis.sender,
            self.me(),
            recipient,
            &mut sources,
        )?;
        let (_, recipient_incarnation) =
            self.sender_incarnation(&view, &basis.recipient, recipient, &mut sources)?;
        let read = self.history_read(store)?;
        let head = settled_head(&read, &self.me())?;
        let recipient_head = settled_head(&read, &recipient)?;
        let own_boundary = boundary(&read, &head, &mut sources)?;
        // The last control can be well before the terminal post and its parent.
        // Include its original signed header, not the recipient's private payload.
        let frontier = read
            .history_context(&head.root.frontier)?
            .ok_or(pending("Pending: own sender frontier missing"))?;
        if let Some(tip) = frontier.coordinates.iter().find(|c| c.author == self.me()) {
            let header = read
                .history_position_header(&tip.author, tip.seq)?
                .ok_or(pending("Pending: original sender frontier header missing"))?;
            if header.entry_hash() != tip.hash
                || !header
                    .skeleton
                    .v2
                    .as_ref()
                    .is_some_and(|h| h.kind.is_control())
            {
                return Err(invalid("sender frontier differs from original control"));
            }
            sources.entry(tip.hash).or_insert(header);
        }
        // When consent followed a package, carry its signed locator so a
        // reader can ask for that one delivery outside its live window.
        if let ConsentValue::Grant { source, .. } = &own.consent {
            // Reissuing grants can interleave with posts. Carry the exact
            // preceding grant to another member if it is the control the
            // reissue acknowledges, not that member's key package.
            if let Some(reset) = &own.reset {
                let grant = sources
                    .get(&source.hash)
                    .ok_or(invalid("original grant missing"))?;
                if let Some(v2) = grant.skeleton.v2.as_ref() {
                    if let Some(tip) = read.history_context(&v2.pre_context)?.and_then(|context| {
                        context
                            .coordinates
                            .into_iter()
                            .find(|r| r.author == self.me() && r.seq > reset.seq)
                    }) {
                        if let Some(entry) = view.source(&tip.hash)? {
                            if matches!(GovEntry::body_bound_to(&entry),Ok(GovBody::ConsentGrant(g)) if g.body.target_id!=recipient)
                            {
                                keep(&mut sources, entry);
                            }
                        }
                    }
                }
            }
            if let Some(seq) = source.seq.checked_sub(1).filter(|seq| *seq != 0) {
                if let Some(header) = read.history_position_header(&self.me(), seq)? {
                    if header.skeleton.v2.as_ref().is_some_and(|v| {
                        v.kind == SignedEntryKind::KeyPackage && v.recipient == Some(recipient)
                    }) {
                        sources.entry(header.entry_hash()).or_insert(header);
                    }
                }
            }
        }
        let predecessor = if head.root.leaves > 1 {
            let entry = read
                .history_position_header(&self.me(), head.root.leaves - 1)?
                .ok_or(pending(
                    "Pending: original sender exact predecessor is unavailable",
                ))?;
            Some(keep(&mut sources, entry))
        } else {
            None
        };
        for selected in &basis.authority {
            let required = if selected.head.binding.author == self.me() {
                Some(head.target())
            } else if selected.head.binding.author == recipient {
                Some(recipient_head.target())
            } else {
                None
            };
            if required.is_some_and(|current| current != selected.head) {
                return Err(pending(
                    "Pending: sender governing head moved during independent derivation",
                ));
            }
        }
        let mut heads = basis.heads;
        heads.insert(self.me(), head);
        heads.insert(recipient, recipient_head);
        let entitlement = self
            .entitled_from(&recipient)
            .map(|(generation, at)| -> Result<_> { Ok((generation, iteration(at)?)) })
            .transpose()?;
        if !matches!(own.consent, ConsentValue::Grant { .. }) && entitlement.is_some() {
            return Err(pending(
                "Pending: denied sender entitlement cleanup has not committed",
            ));
        }
        let announced_generation = own
            .presence
            .as_ref()
            .map(|presence| {
                let entry = sources
                    .get(&presence.hash)
                    .ok_or(invalid("sender original Presence missing"))?;
                match GovEntry::body_bound_to(entry)? {
                    GovBody::Presence(presence) => Ok(presence.body.chain_id),
                    _ => Err(invalid("sender original Presence kind")),
                }
            })
            .transpose()?
            .unwrap_or(0);
        if announced_generation != self.sender.chain_id() {
            return Err(pending(
                "Pending: current sender generation Presence has not committed",
            ));
        }
        let observation = self.sender_observation_boundary(
            &view,
            &recipient,
            &recipient_incarnation,
            &mut sources,
        )?;
        if let (Some((generation, _)), Some((cut, _))) = (entitlement, observation) {
            if generation <= cut {
                return Err(pending(
                    "Pending: sender return/readmission rotation has not committed",
                ));
            }
        }
        let mut authority = basis.authority;
        authority.sort_by_key(|boundary| boundary.head.binding.author);
        let statement = SenderStatement {
            room: self.channel_id,
            epoch: self.epoch,
            sender: self.me(),
            recipient,
            authority,
            head: own_boundary,
            predecessor,
            sender_incarnation: own.incarnation,
            recipient_incarnation,
            value: SenderValue {
                consent: own.consent,
                reset: own.reset,
                withdrawal: own.withdrawal,
                presence: own.presence,
                termination: own.termination,
                generation: self.sender.chain_id(),
                iteration: iteration(self.sender.next_iteration())?,
                entitlement,
                boundary: observation,
                session: None,
            },
        };
        // Only source owners and the two participants authenticate this recipient-specific
        // carrier. Unrelated room authors and their forks/contexts are not its evidence.
        let evidence = Artifact {
            genesis: Some(self.genesis.clone()),
            keys: [self.me(), recipient]
                .into_iter()
                .map(|author| {
                    let key = self
                        .authors
                        .get(&author)
                        .ok_or(pending("Pending: sender participant identity unavailable"))?;
                    Ok((author, key.clone()))
                })
                .collect::<Result<_>>()?,
            forks: basis
                .forks
                .into_iter()
                .filter(|proof| proof.author_id == self.me() || proof.author_id == recipient)
                .collect(),
            ..Artifact::default()
        };
        Ok(Plan {
            stamp: self.sender_input_stamp(store, &recipient, now)?,
            statement,
            evidence,
            sources,
            heads,
            boundary_next: 0,
            session_selected: false,
        })
    }

    fn sender_observation_boundary(
        &self,
        view: &View<'_>,
        recipient: &Digest32,
        incarnation: &MembershipIncarnation,
        sources: &mut BTreeMap<Digest32, Entry>,
    ) -> Result<Option<(u64, u32)>> {
        let facts = view.authority_facts();
        let mut boundary = None;
        if let Some(back) = &incarnation.presence {
            let id = facts
                .get(Table::SenderRemovalCuts, &return_cut_key(recipient))?
                .ok_or(pending(
                    "Pending: sender current return cut has not committed",
                ))?;
            let cut = ReturnCut::parse(&facts.record(id)?, recipient)?;
            if cut.sender != self.me()
                || cut.back != back.hash
                || incarnation
                    .departure
                    .as_ref()
                    .map_or(0, |departure| departure.seq)
                    != cut.departure
            {
                return Err(pending(
                    "Pending: sender return cut belongs to another incarnation",
                ));
            }
            boundary = Some((cut.chain, iteration(cut.iteration)?));
        }
        if let Some(readmission) = &incarnation.readmission {
            let entry = sources
                .get(&readmission.hash)
                .ok_or(invalid("sender readmission source missing"))?;
            let GovBody::MemberReadmission(body) = GovEntry::body_bound_to(entry)? else {
                return Err(invalid("sender readmission source kind"));
            };
            for hash in body.removal_entry_hashes {
                if !view.member_governance_applied(&hash)? {
                    return Err(pending(
                        "Pending: sender original removal decision has not settled",
                    ));
                }
                let removal = view.source(&hash)?.ok_or(pending(
                    "Pending: original recipient removal source is unavailable",
                ))?;
                keep(sources, removal);
                let id = facts
                    .get(Table::SenderRemovalCuts, &hash_key(&hash))?
                    .ok_or(pending("Pending: sender exact removal cut is unavailable"))?;
                let bytes = facts.record(id)?;
                let mut d = Decoder::new(&bytes);
                let arity = d.array()?;
                let version = d.uint()?;
                if !matches!((version, arity), (1, 5) | (2, 6))
                    || d.bytes()? != recipient
                    || d.bytes()? != self.me()
                {
                    return Err(invalid("sender readmission cut binding"));
                }
                let cut = (d.uint()?, iteration(d.uint()?)?);
                if version == 2 {
                    match d.array()? {
                        0 => {}
                        2 => {
                            d.uint()?;
                            d.uint()?;
                        }
                        _ => return Err(invalid("sender removal prior entitlement")),
                    }
                }
                d.finish()?;
                boundary = Some(boundary.map_or(cut, |old| old.max(cut)));
            }
        }
        Ok(boundary)
    }

    /// Advance one ordinary FP-2 derivation slice, or at most sixteen original proofs.
    /// Publication/signing is possible only after all named sources and effects are current.
    pub(crate) fn advance_sender_evidence(
        &self,
        store: &Store,
        work: &mut SenderEvidenceBuild,
        signer: &dyn RootSigner,
        now: Ms,
    ) -> Result<Option<SenderArtifact>> {
        if signer.fingerprint() != self.me() || work.recipient == self.me() {
            return Err(pending(
                "Unusable: only the sender exports its evidence to another recipient",
            ));
        }
        self.require_own_history_current()?;
        self.require_forward_migrated()?;
        if work.plan.is_none() {
            let basis = if let Some(authority) = &work.authority {
                self.sender_verified_authority_current(store, authority, now)?;
                SenderBasis::verified(authority, self.me(), work.recipient)?
            } else {
                let projection = match work.projection.take() {
                    Some(projection) => projection,
                    None => {
                        let Some(projection) =
                            self.derive_authority(store, &mut work.derivation, now)?
                        else {
                            return Ok(None);
                        };
                        projection
                    }
                };
                SenderBasis::ordinary(projection, self.me(), work.recipient)?
            };
            work.plan = Some(self.sender_plan(store, basis, work.recipient, now)?);
            return Ok(None);
        }
        if let Some(authority) = &work.authority {
            self.sender_verified_authority_current(store, authority, now)?;
        }
        if !self.sender_evidence_current(store, work, now)? {
            return Err(pending(
                "Pending: sender evidence inputs changed before publication",
            ));
        }
        let plan = work
            .plan
            .as_mut()
            .ok_or(invalid("sender evidence plan missing"))?;
        let view = self.checked_governance(store, now.get())?;
        let active = effective_grant(&plan.statement)
            && !view.is_member_removed(&self.me())?
            && !view.is_member_removed(&work.recipient)?
            && !self.key_departed(&self.me())
            && !self.key_departed(&work.recipient)
            && !self.dag.is_frozen(&self.me())
            && !self.dag.is_frozen(&work.recipient)
            && self.creator_end.is_none()
            && self.ended(now.get()).is_none()
            && view.authority_effect(super::fold::END, true)?.is_none();
        if work.drive_trusted && work.read_trusted && active && !plan.session_selected {
            // No Session has existed here yet: absence is known locally.
            // Otherwise incomplete support/floor inputs are pending, never
            // a signed absence that conflicts when those inputs arrive.
            let Some(chain) = self.drive.chain.as_ref() else {
                plan.session_selected = true;
                return Ok(None);
            };
            if !self.sender_uses_legacy_session_sources() {
                // New private-policy generations have no public floor originals.
                // SessionSources is an optional legacy shortcut, not an absence claim.
                plan.session_selected = true;
                return Ok(None);
            }
            let snapshot = store.snapshot()?;
            let control = super::super::session_projection::private_index::control(
                &snapshot,
                &self.sek,
                &self.channel_id,
                &self.me(),
            )?;
            let Some(support) = control.support else {
                return Err(pending("Pending: current Session support not indexed"));
            };
            let view = super::View::pinned(
                &snapshot,
                &self.sek,
                &self.channel_id,
                self.genesis().creator_pubkey().fingerprint(),
                now.get(),
            )?;
            let Some(entry) = view.source(&support)? else {
                return Err(pending(
                    "Pending: current Session support original not ready",
                ));
            };
            if entry.payload.as_deref()
                != Some(
                    super::super::private_session::support_body(&self.channel_id, &self.me())
                        .as_slice(),
                )
            {
                return Err(invalid("sender Session support binding"));
            }
            let root = self.genesis().creator_pubkey().fingerprint();
            let mut floors = Vec::with_capacity(2);
            for recipient in [self.me(), work.recipient] {
                let key = (self.me(), recipient, self.epoch, chain.chain_id());
                let Some(floor) = super::super::session_projection::floor_index::latest_source(
                    &snapshot,
                    &self.sek,
                    &self.channel_id,
                    root,
                    now.get(),
                    &key,
                )?
                else {
                    // A settled removal/readmission or superseded boundary
                    // permanently rules out this latest-only Session proof.
                    // The ordinary Read statement must still be published.
                    plan.session_selected = true;
                    return Ok(None);
                };
                if floor.skeleton.seq > plan.statement.head.head.root.leaves {
                    return Err(pending("Pending: Session floor is newer than sender head"));
                }
                floors.push(floor);
            }
            // Context-only originals, not historical floor or key authority.
            // Bound the work to each selected source plus the one package to
            // this recipient. Never recursively walk preceding generations.
            let read = self.history_read(store)?;
            let predecessor = |source: &Entry| -> Result<Option<Entry>> {
                let Some(v2) = &source.skeleton.v2 else {
                    return Ok(None);
                };
                let Some(context) = read.history_context(&v2.pre_context)? else {
                    return Ok(None);
                };
                let Some(previous) = context
                    .coordinates
                    .iter()
                    .find(|at| at.author == self.me() && at.seq < source.skeleton.seq)
                else {
                    return Ok(None);
                };
                let Some(mut original) = view.source(&previous.hash)? else {
                    return Ok(None);
                };
                if v2.kind == SignedEntryKind::PrivateSupport
                    && matches!(
                        crate::governance::entry::GovEntry::body_bound_to(&original),
                        Ok(crate::governance::entry::GovBody::ConsentGrant(grant))
                            if grant.body.author_id == self.me()
                                && grant.body.target_id != work.recipient
                                && grant.body.epoch == self.epoch
                    )
                {
                    // The exact support predecessor may grant another peer.
                    // Carry its public body so the verifier can prove that
                    // it grants no authority to this statement's recipient.
                    return Ok(Some(original));
                }
                if original.skeleton.v2.as_ref().is_none_or(|v| {
                    !matches!(
                        v.kind,
                        SignedEntryKind::SessionFloor
                            | SignedEntryKind::PrivateSupport
                            | SignedEntryKind::KeyPackage
                    )
                }) {
                    return Ok(None);
                }
                // Other context-only originals carry headers, never foreign
                // package bodies or historical private material.
                original.payload = None;
                Ok(Some(original))
            };
            let mut package: Option<Entry> = None;
            for source in floors.iter().chain(std::iter::once(&entry)) {
                if let Some(original) = predecessor(source)? {
                    keep(&mut plan.sources, original);
                }
            }
            // Release order need not match floor order when several holders
            // receive keys. Use the atomic native Drive-only point locator,
            // never search backward through package or message history.
            if let Some((seq, _)) = super::super::session_projection::current_view::package(
                &snapshot,
                &self.sek,
                &self.channel_id,
                &work.recipient,
            )?
            .filter(|(seq, generation)| {
                *generation == chain.chain_id()
                    && matches!(&plan.statement.value.consent,
                        ConsentValue::Grant{source,..} if *seq > source.seq)
            }) {
                if let Some(header) = read.history_position_header(&self.me(), seq)? {
                    if header.skeleton.epoch == self.epoch
                        && seq <= plan.statement.head.head.root.leaves
                        && header.skeleton.v2.as_ref().is_some_and(|v| {
                            v.kind == SignedEntryKind::KeyPackage
                                && v.recipient == Some(work.recipient)
                        })
                    {
                        let mut header = header;
                        header.payload = None;
                        keep(&mut plan.sources, header.clone());
                        package = Some(header);
                    }
                }
            }
            let release = package.as_ref().map(reference);
            if let Some(package) = package {
                if let Some(original) = predecessor(&package)? {
                    keep(&mut plan.sources, original);
                }
            }
            let support = keep(&mut plan.sources, entry);
            let mut floors: Vec<_> = floors
                .into_iter()
                .map(|entry| keep(&mut plan.sources, entry))
                .collect();
            floors.sort_by_key(|at| at.seq);
            plan.statement.value.session = Some(SessionSources {
                support,
                floors,
                package: release,
            });
            plan.session_selected = true;
            return Ok(None);
        }
        if active {
            if !work.read_trusted {
                return Err(pending(
                    "Pending: local Read withdrawal has not settled into sender evidence",
                ));
            }
            self.require_trust_withdrawn(store, signer)?;
            if self.room_removal_rotation_needed(store)? {
                return Err(pending(
                    "Pending: room sender authorization rotation has not committed",
                ));
            }
            if plan.statement.value.entitlement.is_none() {
                return Err(pending(
                    "Pending: sender grant has no committed forward-only entitlement",
                ));
            }
        }
        let read = self.history_read(store)?;
        let end = (plan.boundary_next + SOURCES_PER_TURN).min(plan.statement.authority.len());
        while plan.boundary_next < end {
            let selected = plan.statement.authority[plan.boundary_next];
            let head = read.history_head(&selected.head.id())?.ok_or(pending(
                "Pending: governing original SignedHead unavailable",
            ))?;
            let _ = boundary(&read, &head, &mut plan.sources)?;
            plan.evidence.heads.insert(head.id(), head);
            plan.boundary_next += 1;
        }
        if plan.boundary_next < plan.statement.authority.len() {
            return Ok(None);
        }
        for _ in 0..SOURCES_PER_TURN {
            let Some((_, entry)) = plan.sources.pop_first() else {
                // No creator/admin statement is minted: this signs only the sender's own
                // recipient register, rooted in independently settled original coordinates.
                let signed = SignedSenderStatement::sign(plan.statement.clone(), signer)?;
                return Ok(Some(SenderArtifact {
                    signed,
                    evidence: std::mem::take(&mut plan.evidence),
                }));
            };
            let author = entry.skeleton.author_id;
            if let std::collections::btree_map::Entry::Vacant(slot) =
                plan.evidence.keys.entry(author)
            {
                slot.insert(
                    self.authors
                        .get(&author)
                        .ok_or(pending(
                            "Pending: original sender source identity unavailable",
                        ))?
                        .clone(),
                );
            }
            if let std::collections::btree_map::Entry::Vacant(slot) = plan.heads.entry(author) {
                slot.insert(settled_head(&read, &author)?);
            }
            let head = plan
                .heads
                .get(&author)
                .ok_or(invalid("sender original source head missing"))?;
            candidate::original_source(&read, entry, head, &mut plan.evidence)?;
        }
        Ok(None)
    }

    /// Exact locally accepted issuer endpoints must remain covered by this opaque
    /// independently verified token. Missing or newer issuer evidence stays pending.
    pub(crate) fn sender_verified_authority_current(
        &self,
        store: &Store,
        authority: &VerifiedAuthority,
        now: Ms,
    ) -> Result<()> {
        if authority.statement().room != self.channel_id
            || authority.statement().epoch != self.epoch
            || self.poisoned.get()
            || self.has_left(&self.me())
            || self.ended(now.get()).is_some()
        {
            return Err(pending(
                "Pending: verified sender authority no longer applies",
            ));
        }
        let view = self.checked_governance(store, now.get())?;
        // Stronger settled original removals/readmissions are never replaced by
        // an owner's completeness claim, including when the claim names equal heads.
        let identities = std::iter::once(self.me()).chain(
            authority
                .statement()
                .boundaries
                .iter()
                .map(|boundary| boundary.head.binding.author),
        );
        for identity in identities {
            let Some(membership) = authority.membership(&identity) else {
                return Err(pending(
                    "Pending: verified authority lacks a required exact membership proof",
                ));
            };
            self.sender_membership_current(&view, identity, membership)?;
        }
        let read = self.history_read(store)?;
        for boundary in &authority.statement().boundaries {
            if read
                .sparse_author(&boundary.head.binding.author, LogScope::Public)?
                .and_then(|state| state.committed)
                != Some(boundary.head.id())
            {
                return Err(pending(
                    "Pending: verified authority needs the current issuer interval",
                ));
            }
            if self.dag.is_frozen(&boundary.head.binding.author) {
                return Err(pending(
                    "Unusable: verified authority depends on a locally excluded issuer",
                ));
            }
        }
        Ok(())
    }

    /// Observe only a refused token's moved committed issuer head for the publisher's
    /// existing one-per-head recapture. This grants no authority and does not relax
    /// the exact endpoint, membership or exclusion checks used by the next build.
    pub(crate) fn sender_verified_authority_head_change(
        &self,
        store: &Store,
        authority: &VerifiedAuthority,
        now: Ms,
    ) -> Result<Option<Digest32>> {
        match self.sender_verified_authority_current(store, authority, now) {
            Ok(()) => return Ok(None),
            Err(Error::Profile(
                "Pending: verified authority needs the current issuer interval",
            )) => {}
            Err(error) => return Err(error),
        }
        let read = self.history_read(store)?;
        let mut moved = None;
        for boundary in &authority.statement().boundaries {
            let author = &boundary.head.binding.author;
            if self.dag.is_frozen(author) {
                return Ok(None);
            }
            let Some(current) = read
                .sparse_author(author, LogScope::Public)?
                .and_then(|state| state.committed)
            else {
                return Ok(None);
            };
            if moved.is_none() && current != boundary.head.id() {
                moved = Some(current);
            }
        }
        Ok(moved)
    }

    /// Only the pre-policy latest-generation shortcut depends on public Session floors.
    pub(crate) fn sender_uses_legacy_session_sources(&self) -> bool {
        self.drive.chain.as_ref().is_some_and(|chain| {
            !self.drive.policy.as_ref().is_some_and(|policy| {
                policy.epoch == self.epoch && chain.chain_id() >= policy.introduced.generation
            })
        })
    }

    /// Refresh the sender frontier when its controls change, including a grant
    /// to somebody else. Ordinary posts do not change the control count.
    pub(crate) fn sender_publication_revision(
        &self,
        store: &Store,
        recipient: &Digest32,
        now: Ms,
    ) -> Result<Digest32> {
        self.require_legacy_current(store)?;
        let view = self.checked_governance(store, now.get())?;
        let facts = view.authority_facts();
        let mut e = Encoder::new();
        let read = self.history_read(store)?;
        let own = read
            .sparse_author(&self.me(), LogScope::Public)?
            .and_then(|a| a.committed)
            .map(|id| read.history_head(&id))
            .transpose()?
            .flatten();
        e.array(16)
            .uint(self.epoch)
            .uint(self.sender.chain_id())
            .uint(own.map_or(0, |head| head.root.controls));
        for (table, key) in [
            (Table::Consent, pair(&self.me(), recipient)),
            (Table::EverRevoked, pair(&self.me(), recipient)),
            (Table::ConsentReset, hash_key(&self.me())),
            (Table::Presence, hash_key(&self.me())),
            (Table::Presence, hash_key(recipient)),
            (Table::SenderRemovalCuts, return_cut_key(recipient)),
            (Table::FenceMembershipCuts, hash_key(&self.me())),
            (Table::FenceMembershipCuts, hash_key(recipient)),
        ] {
            e.uint(facts.get(table, &key)?.unwrap_or(0));
        }
        match self.entitled.get(recipient) {
            Some((generation, iteration)) => {
                e.array(2).uint(*generation).uint(*iteration);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(self.trust_reconciled_generation)
            .uint(u64::from(self.forward_migrated));
        let snapshot = store.snapshot()?;
        let floor = super::super::session_projection::floor_index::author(
            super::super::entry_store::Transaction::Snapshot(&snapshot),
            &self.sek,
            &self.channel_id,
            &self.me(),
        )?;
        let control = super::super::session_projection::private_index::control(
            &snapshot,
            &self.sek,
            &self.channel_id,
            &self.me(),
        )?;
        e.uint(floor.revision)
            .bytes(control.support.as_ref().map_or(&[][..], |hash| &hash[..]));
        Ok(sha256_concat(&[
            b"vox/sender-publication-inputs/v1",
            &e.finish(),
        ]))
    }

    /// The actor rechecks this after sealing and before physical egress, under its
    /// publication/retention/identity/trust guards. A partial build is never current.
    pub(crate) fn sender_evidence_current(
        &self,
        store: &Store,
        work: &SenderEvidenceBuild,
        now: Ms,
    ) -> Result<bool> {
        let Some(plan) = &work.plan else {
            return Ok(false);
        };
        if self.poisoned.get()
            || self.own_history_behind()
            || plan.stamp != self.sender_input_stamp(store, &work.recipient, now)?
        {
            return Ok(false);
        }
        if let Some(authority) = &work.authority {
            self.sender_verified_authority_current(store, authority, now)?;
        }
        let read = self.history_read(store)?;
        for head in plan.heads.values() {
            if read
                .sparse_author(&head.binding.author, LogScope::Public)?
                .and_then(|state| state.committed)
                != Some(head.id())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn branch_matches(receipt: &ConsistentPrefix, old: HeadTarget, current: HeadTarget) -> bool {
    receipt.head_id() == current.id()
        && receipt.binding() == old.binding
        && receipt.prefix() == old.root
        && receipt.root() == current.root
}

fn effective_grant(statement: &SenderStatement) -> bool {
    matches!(&statement.value.consent, ConsentValue::Grant { source, .. }
        if statement.value.reset.as_ref().is_none_or(|reset| source.seq > reset.seq))
        && statement.value.termination.is_none()
}

/// Heavy signature/inclusion work has already completed outside the room lock.
/// This continuation derives its authority from the local ordinary verifier, never the file.
pub(crate) struct SenderEvidenceVerify {
    original: Option<OriginalSenderEvidence>,
    derivation: AuthorityDerivation,
    projection: Option<AuthorityProjection>,
    stamp: Option<Digest32>,
    sender_head: Option<SignedHead>,
    branch: usize,
    verifier: Option<ConsistencyVerifier>,
    support: Artifact,
    branches: Vec<ConsistentPrefix>,
}
impl SenderEvidenceVerify {
    pub(crate) fn new(original: OriginalSenderEvidence) -> Self {
        Self {
            original: Some(original),
            derivation: AuthorityDerivation::new(),
            projection: None,
            stamp: None,
            sender_head: None,
            branch: 0,
            verifier: None,
            support: Artifact::default(),
            branches: Vec::new(),
        }
    }
}

impl ChannelState {
    pub(crate) fn advance_verify_sender_evidence(
        &self,
        store: &Store,
        work: &mut SenderEvidenceVerify,
        now: Ms,
        wait_for_missing: bool,
    ) -> Result<Option<String>> {
        self.require_own_history_current()?;
        self.require_legacy_current(store)?;
        let original = work
            .original
            .as_ref()
            .ok_or(invalid("sender comparison already completed"))?;
        let statement = original.statement();
        if statement.recipient != self.me()
            || statement.room != self.channel_id
            || statement.epoch != self.epoch
        {
            return Err(pending(
                "Unusable: sender evidence belongs to another recipient or room",
            ));
        }
        if work.projection.is_none() {
            let Some(projection) = self.derive_authority(store, &mut work.derivation, now)? else {
                return Ok(None);
            };
            work.stamp = Some(self.sender_input_stamp(store, &self.me(), now)?);
            work.sender_head = Some(settled_head(&self.history_read(store)?, &statement.sender)?);
            work.projection = Some(projection);
            return Ok(None);
        }
        if work.stamp != Some(self.sender_input_stamp(store, &self.me(), now)?) {
            return Err(pending(
                "Pending: independent sender comparison inputs changed",
            ));
        }
        let projection = work
            .projection
            .as_ref()
            .ok_or(invalid("sender authority projection missing"))?;
        let read = self.history_read(store)?;
        let head = work
            .sender_head
            .as_ref()
            .ok_or(invalid("sender comparison target missing"))?;
        if settled_head(&read, &statement.sender)?.target() != head.target()
            || !self.authority_projection_current(store, &projection.authority, now)?
        {
            return Err(pending(
                "Pending: independently selected sender or authority head changed",
            ));
        }
        // Administrative and sender extensions use the same exact-prefix proof. The
        // sender can also be an issuer: neither role bypasses the later value comparison.
        if work.branch <= statement.authority.len() {
            let old = if work.branch < statement.authority.len() {
                statement.authority[work.branch]
            } else {
                statement.head
            };
            let current = if work.branch < statement.authority.len() {
                projection
                    .authority
                    .boundaries
                    .iter()
                    .find(|current| current.head.binding == old.head.binding)
                    .ok_or(pending(
                        "Pending: sender governing issuer boundary is unavailable",
                    ))?
                    .head
            } else {
                head.target()
            };
            if current == old.head
                || work
                    .branches
                    .iter()
                    .any(|receipt| branch_matches(receipt, old.head, current))
            {
                work.branch += 1;
                return Ok(None);
            }
            if current.root.leaves < old.head.root.leaves {
                return Err(pending(
                    "Pending: local sender or authority head has not reached the signed statement",
                ));
            }
            if current.root.leaves == old.head.root.leaves {
                return Err(pending(
                    "Unusable: signed sender or authority heads conflict at the same boundary",
                ));
            }
            if work.verifier.is_none() {
                if let Some(receipt) = read
                    .history_prefix_receipt(
                        &current.id(),
                        &old.head.binding.author,
                        old.head.root.leaves,
                    )?
                    .filter(|receipt| branch_matches(receipt, old.head, current))
                {
                    work.branches.push(receipt);
                    work.branch += 1;
                    return Ok(None);
                }
                let signed = read.history_head(&current.id())?.ok_or(pending(
                    "Pending: current original branch SignedHead missing",
                ))?;
                let proof = if wait_for_missing {
                    candidate::consistency_with_sources(
                        &read,
                        old.head,
                        &signed,
                        &mut work.support,
                        None,
                    )?
                } else {
                    candidate::original_consistency(&read, old.head, &signed, &mut work.support)?
                };
                let key = self
                    .authors
                    .get(&old.head.binding.author)
                    .ok_or(pending("Pending: original branch identity unavailable"))?;
                let verified = match signed.verify(key, &mut WorkBudget::default())? {
                    HistoryStep::Complete(head) => head,
                    _ => return Err(pending("Pending: branch head signature credit unavailable")),
                };
                work.verifier = Some(ConsistencyVerifier::new(verified, old.head.root, proof)?);
            }
            let verifier = work
                .verifier
                .as_mut()
                .ok_or(invalid("sender branch verifier missing"))?;
            let mut budget = WorkBudget::default();
            loop {
                match verifier.advance(&work.support, &mut budget)? {
                    HistoryStep::Complete(receipt) => {
                        work.branches.push(receipt);
                        work.verifier = None;
                        work.branch += 1;
                        return Ok(None);
                    }
                    HistoryStep::Progress(context) => {
                        work.support.contexts.insert(context.hash(), context);
                    }
                    HistoryStep::Yielded => return Ok(None),
                    HistoryStep::MissingContext(_) => {
                        return Err(pending("Pending: original branch context unavailable"));
                    }
                }
            }
        }
        let view = self.checked_governance(store, now.get())?;
        let mut sources = BTreeMap::new();
        let local = self.sender_single_writer(
            store,
            &view,
            &projection.authority.membership(statement.sender)?,
            statement.sender,
            self.me(),
            &mut sources,
        )?;
        let (_, recipient_incarnation) = self.sender_incarnation(
            &view,
            &projection.authority.membership(self.me())?,
            self.me(),
            &mut sources,
        )?;
        if local.consent != statement.value.consent
            || local.reset != statement.value.reset
            || local.withdrawal != statement.value.withdrawal
            || local.presence != statement.value.presence
            || local.termination != statement.value.termination
        {
            return Err(pending(if head.target() == statement.head.head {
                "Unusable: sender statement contradicts original facts at its signed head"
            } else {
                "Pending: sender effective recipient state changed after the signed statement"
            }));
        }
        if local.incarnation != statement.sender_incarnation
            || recipient_incarnation != statement.recipient_incarnation
        {
            return Err(pending(
                "Pending: sender statement has not reached the participants' current incarnations",
            ));
        }
        if let Some(hash) = statement.value.presence.as_ref().map(|source| source.hash) {
            let entry = sources
                .get(&hash)
                .ok_or(invalid("sender comparison Presence missing"))?;
            let GovBody::Presence(presence) = GovEntry::body_bound_to(entry)? else {
                return Err(invalid("sender comparison Presence kind"));
            };
            if presence.body.chain_id != statement.value.generation {
                return Err(pending(
                    "Unusable: sender generation differs from its independently witnessed Presence",
                ));
            }
        } else if statement.value.generation != 0 {
            return Err(pending(
                "Unusable: sender generation has no independently witnessed Presence",
            ));
        }
        if let Some((_, epoch, generation)) =
            view.latest_revocation(&statement.sender, &self.me())?
        {
            if epoch == self.epoch
                && (statement.value.generation < generation
                    || statement
                        .value
                        .entitlement
                        .is_some_and(|floor| floor.0 < generation))
            {
                return Err(pending(
                    "Unusable: sender generation or entitlement rolls back a witnessed withdrawal",
                ));
            }
        }
        let denied = !effective_grant(statement)
            || view.is_member_removed(&statement.sender)?
            || view.is_member_removed(&self.me())?
            || self.key_departed(&statement.sender)
            || self.key_departed(&self.me())
            || self.dag.is_frozen(&statement.sender)
            || self.dag.is_frozen(&self.me())
            || self.creator_end.is_some()
            || self.ended(now.get()).is_some()
            || view.authority_effect(super::fold::END, true)?.is_some();
        if !denied {
            let ConsentValue::Grant { source: grant, .. } = &statement.value.consent else {
                return Err(invalid("effective sender grant source missing"));
            };
            for cut in [
                statement.recipient_incarnation.presence.as_ref(),
                statement.recipient_incarnation.readmission.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                let original = sources
                    .get(&cut.hash)
                    .ok_or(invalid("recipient incarnation original missing"))?;
                match view.causal_contains(&grant.hash, original)? {
                    Some(true) => {}
                    Some(false) => return Err(pending(
                        "Pending: current sender grant does not follow the recipient's return/readmission",
                    )),
                    None => return Err(pending(
                        "Pending: sender grant recipient-incarnation ancestry is incomplete",
                    )),
                }
            }
        }
        let generation = statement.value.generation;
        let at = u64::from(statement.value.iteration);
        if let Some((floor, floor_at)) = statement.value.entitlement {
            if (floor, u64::from(floor_at)) > (generation, at) {
                return Err(pending(
                    "Unusable: sender entitlement is beyond its signed current boundary",
                ));
            }
        } else if !denied {
            return Err(pending(
                "Pending: sender grant has no committed forward-only entitlement",
            ));
        }
        let needs_cut = statement.recipient_incarnation.presence.is_some()
            || statement.recipient_incarnation.readmission.is_some();
        if needs_cut != statement.value.boundary.is_some() {
            return Err(pending(
                "Unusable: sender return/readmission observation boundary is missing or unbound",
            ));
        }
        if let (Some((floor, _)), Some((cut, _))) =
            (statement.value.entitlement, statement.value.boundary)
        {
            if floor <= cut {
                return Err(pending(
                    "Unusable: sender entitlement crosses its return/readmission cut",
                ));
            }
        }
        // A floor within the current generation is material to current eligibility:
        // independently received key material must cover it. A retired release is not
        // required to read this generation, and never establishes historical permission.
        let current_floor_held = statement
            .value
            .entitlement
            .is_some_and(|(floor, floor_at)| {
                floor < generation
                    || self
                        .receivers
                        .get(&(statement.sender, floor))
                        .is_some_and(|chain| {
                            chain.bound_to(&self.channel_id, self.epoch, &statement.sender, floor)
                                && chain.history_iteration() <= u64::from(floor_at)
                        })
                        && !self
                            .deleted_receivers
                            .covers(&statement.sender, self.epoch, floor)
            });
        let held = self
            .receivers
            .get(&(statement.sender, generation))
            .is_some_and(|chain| {
                chain.bound_to(&self.channel_id, self.epoch, &statement.sender, generation)
                    && chain.history_iteration() <= at
            })
            && !self
                .deleted_receivers
                .covers(&statement.sender, self.epoch, generation);
        if !denied
            && self
                .receivers
                .range((statement.sender, 0)..=(statement.sender, u64::MAX))
                .next_back()
                .is_some_and(|((_, held_generation), _)| *held_generation > generation)
        {
            return Err(pending(
                "Pending: a newer authenticated sender key boundary is already held",
            ));
        }
        let original = work
            .original
            .take()
            .ok_or(invalid("sender original evidence missing"))?;
        let _verified = original.verify_authority_with_branches(
            &projection.authority,
            now.get(),
            &work.branches,
        )?;
        if denied {
            return Err(Error::Profile("Denied: independently verified sender state grants no current access; no key installed"));
        }
        if !current_floor_held {
            return Err(pending("Pending: material sender entitlement has no matching authenticated current key release"));
        }
        if !held {
            return Err(pending("Pending: current sender consent is verified but the matching generation key is not held"));
        }
        Ok(Some(format!("Established: current sender-owned Read grant and received key for generation {generation}, iteration {at}, through a consistent independently settled sender head; historical entitlement not established; no key installed")))
    }
}
