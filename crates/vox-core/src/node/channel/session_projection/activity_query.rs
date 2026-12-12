//! One indexed activity page and bounded companion walks. Only fixed locators
//! survive an actor turn; the IPC writer carries one authenticated record at a time.

use super::super::entry_store::session_tree::Weight;
use super::super::ChannelState;
use super::activity_index::{
    arrival_key, fact, fact_if, group, hash_key, member_key, ordered_key, Fact, Kind,
};
use super::activity_state::{legacy, ActivityTree as T};
use super::record::Key;
use super::storage::{Read, Tree};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::drive::{SessionFilter, SessionRow};
use crate::node::store::Store;
use std::sync::Arc;

const CHANGED: &str = "the room's Session activity changed; refresh the page";
const REFRESHING: &str = "the room is refreshing saved Sessions; retry";
const STEPS: usize = 256;

/// What a selection was made from (ADR-037 R4). The published activity fold answers; its
/// boundary, the drive authority answered for and the authors not yet answerable are the
/// basis every continuation revalidates.
#[derive(Clone)]
pub(crate) struct Revision {
    incarnation: Arc<std::sync::atomic::AtomicU64>,
    instance: [u8; 16],
    invalidated: u64,
    /// The known and the refreshing drive authors, as one hash.
    drive: Digest32,
    boundary: u64,
    /// Exclusive recorded-order bound; physical arrival still fences authenticated bodies.
    order_bound: Digest32,
    pending: Option<(u64, u64)>,
    refreshing: Vec<Digest32>,
    provisional: bool,
    generation: u64,
    gap: Arc<crate::node::api::SessionGapSnapshot>,
    gap_revision: u64,
    gap_grant: Digest32,
}

// The IPC activity writer carries `provisional` onto the SessionPage wire as catching up
// (ADR-056 D-4); `refreshing` is to follow it there (ADR-037 R4).
#[allow(dead_code)]
impl Revision {
    /// The authors whose Session control effects are not yet current here, sorted. Their
    /// activity is not in this answer; each is named so the caller can say it is fetching
    /// them now (ADR-036 H-1), never dropped silently.
    pub fn refreshing(&self) -> &[Digest32] {
        &self.refreshing
    }

    /// Whether this answer came from an activity index that is catching up (a pass in hand),
    /// from no index at all, or during a saved-Session upgrade, restore or import: the rows are
    /// what is indexed so far, and a later page may show more.
    pub fn provisional(&self) -> bool {
        self.provisional
    }
}

#[derive(Clone)]
pub(crate) struct Plan {
    pub origins: Vec<u64>,
    pub older: u64,
    pub visible: bool,
    pub revision: Revision,
}

#[allow(dead_code)]
impl Plan {
    pub(crate) fn instance(&self) -> [u8; 16] {
        self.revision.instance
    }
    pub(crate) fn gap(&self) -> &crate::node::api::SessionGapSnapshot {
        &self.revision.gap
    }
    /// See [`Revision::refreshing`].
    pub(crate) fn refreshing(&self) -> &[Digest32] {
        self.revision.refreshing()
    }
    /// See [`Revision::provisional`].
    pub(crate) fn provisional(&self) -> bool {
        self.revision.provisional()
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Cursor {
    pub origin: usize,
    pub phase: u8,
    pub after: Option<Digest32>,
}

#[derive(Clone)]
pub(crate) enum Query {
    Resolve {
        typed: String,
        visible: bool,
        after: Option<Key>,
        candidate: Option<String>,
        revision: Option<Revision>,
    },
    Select {
        which: SessionFilter,
        before: Option<Digest32>,
        max_rows: usize,
        max_bytes: usize,
        revision: Option<Revision>,
    },
    Companions {
        plan: Plan,
        cursor: Cursor,
    },
    Row {
        plan: Plan,
        arrival: u64,
    },
    Validate {
        plan: Plan,
    },
}

pub(crate) enum Reply {
    Resolved {
        candidate: Option<String>,
        next: Option<Key>,
        ambiguous: bool,
        revision: Revision,
    },
    Selected(Plan),
    Companions {
        arrivals: Vec<u64>,
        next: Option<Cursor>,
    },
    /// None: the row is not there (ADR-056 D-4). Beside it, what its body may not outlive once
    /// written out (D-5).
    Row(Option<(SessionRow, crate::node::sessionstream::Expiring)>),
    Validated,
}

fn bad() -> Error {
    Error::MalformedAtRest("Session activity projection")
}
fn id(key: &Key) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&key[32..40]);
    u64::from_be_bytes(bytes)
}
fn suffix(key: &Key) -> Digest32 {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&key[32..]);
    bytes
}
fn arrival_position(arrival: u64) -> Digest32 {
    let mut order = [0; 32];
    order[..8].copy_from_slice(&arrival.to_be_bytes());
    order
}
fn position(read: &Read<'_>, fact: &Fact) -> Digest32 {
    if read.activity_authored() {
        fact.order()
    } else {
        arrival_position(fact.arrival)
    }
}
fn locator(read: &Read<'_>, key: &Key) -> Result<Option<u64>> {
    if read.activity_authored() {
        read.find(Tree::ActivityCreated, &ordered_key(&[0; 32], &suffix(key)))
    } else {
        Ok(Some(id(key)))
    }
}
fn successor(mut order: Digest32) -> Result<Digest32> {
    for byte in order.iter_mut().rev() {
        if *byte != 255 {
            *byte += 1;
            return Ok(order);
        }
        *byte = 0;
    }
    Err(bad())
}
fn predecessor(mut order: Digest32) -> Digest32 {
    for byte in order.iter_mut().rev() {
        if *byte != 0 {
            *byte -= 1;
            break;
        }
        *byte = 255;
    }
    order
}
fn order_bound(read: &Read<'_>, boundary: u64) -> Result<Digest32> {
    if !read.activity_authored() {
        return Ok(arrival_position(boundary.checked_add(1).ok_or_else(bad)?));
    }
    read.previous(
        Tree::ActivityCreated,
        Some(ordered_key(&[0; 32], &[255; 32])),
    )?
    .filter(|(key, _)| key[..32] == [0; 32])
    .map_or(Ok([0; 32]), |(key, _)| successor(suffix(&key)))
}
fn authored(reference: &Digest32, author: &Digest32) -> Digest32 {
    crate::hash::sha256_concat(&[b"vox/session-activity/authored-ref/v1", author, reference])
}
fn outcome_authors<'a>(origin: &'a Fact, authors: &'a [Digest32]) -> &'a [Digest32] {
    if origin.association.is_some() {
        std::slice::from_ref(&origin.author)
    } else {
        authors
    }
}

/// The reference index is shared across activity kinds. A matching reference alone must
/// not attach an unrelated failed drive result as another rendered line. `Other` includes
/// tool calls; their tool-done records are folded into the call, never standalone lines.
fn outcome_kind(origin: Kind) -> Option<Kind> {
    match origin {
        Kind::Other | Kind::OmpTool => Some(Kind::ToolDone),
        Kind::Approval | Kind::Question => Some(Kind::Resolved),
        Kind::Drive => Some(Kind::DriveResult),
        Kind::OmpMessage => Some(Kind::OmpMessageUpdate),
        Kind::Resolved
        | Kind::ToolDone
        | Kind::DriveResult
        | Kind::OmpMessageUpdate
        | Kind::OmpReset
        | Kind::OmpMedia
        | Kind::OmpDisclosure => None,
    }
}

fn omp_current_key(group: &Digest32) -> Digest32 {
    crate::hash::sha256_concat(&[b"vox/omp-current-snapshot/v1", group])
}

/// The Session group's current OMP reset: the last surviving one; under the stored-rank form,
/// the one it recorded.
fn omp_reset(read: &Read<'_>, group: &Digest32) -> Result<Option<Fact>> {
    let arrival = if read.activity_legacy() {
        read.legacy_find(legacy::DRIVEN, &hash_key(&omp_current_key(group)))?
    } else {
        read.activity_previous(T::OmpResets, Some(ordered_key(group, &[255; 32])))?
            .filter(|(key, _)| key[..32] == group[..])
            .map(|(_, arrival)| arrival)
    };
    let Some(reset) = arrival
        .map(|arrival| fact_if(read, arrival))
        .transpose()?
        .flatten()
    else {
        return Ok(None);
    };
    if reset.kind != Kind::OmpReset || reset.omp_branch.is_none() {
        return Err(bad());
    }
    Ok(Some(reset))
}

fn active_omp_snapshot(read: &Read<'_>, f: &Fact) -> Result<bool> {
    let Some(branch) = f.omp_branch else {
        return Ok(true);
    };
    Ok(omp_reset(read, &f.group())?.is_some_and(|reset| reset.omp_branch == Some(branch)))
}

fn omp_visible_group(
    read: &Read<'_>,
    session: &str,
    author: &Digest32,
) -> Result<Option<Digest32>> {
    Ok(omp_reset(read, &group(session, author))?
        .map(|reset| super::activity_index::visible_group(&reset)))
}

fn any_member(read: &Read<'_>, tree: T, group: &Digest32) -> Result<bool> {
    Ok(read
        .activity_next(tree, Some(hash_key(group)))?
        .is_some_and(|(key, _)| key[..32] == group[..]))
}

fn visible_session_exists(read: &Read<'_>, session: &str, author: &Digest32) -> Result<bool> {
    if any_member(read, T::Visible, &group(session, author))? {
        return Ok(true);
    }
    Ok(match omp_visible_group(read, session, author)? {
        Some(branch) => any_member(read, T::Visible, &branch)?,
        None => false,
    })
}
/// Each applicable author contributes one indexed predecessor, not its whole transcript.
fn previous(
    read: &Read<'_>,
    tree: T,
    groups: &[Digest32],
    before: Digest32,
) -> Result<Option<(Digest32, u64)>> {
    let mut found = None;
    for group in groups {
        if let Some((key, _)) = read.activity_previous(tree, Some(ordered_key(group, &before)))? {
            if key[..32] == group[..] {
                let at = suffix(&key);
                if found.is_none_or(|(old, _)| at > old) {
                    found = Some((at, locator(read, &key)?.unwrap_or(0)));
                }
            }
        }
    }
    Ok(found)
}

/// Exact visible-prefix counts, in the published form's own order.
fn prefix(read: &Read<'_>, tree: T, groups: &[Digest32], before: Digest32) -> Result<u64> {
    let mut count = 0u64;
    for group in groups {
        let n = if read.activity_legacy() {
            let mut bytes = [0; 8];
            bytes.copy_from_slice(&before[..8]);
            legacy_prefix(read, tree, group, u64::from_be_bytes(bytes))?
        } else {
            read.activity_weight(tree, &hash_key(group), &ordered_key(group, &before))?
                .count
        };
        count = count.checked_add(n).ok_or_else(bad)?;
    }
    Ok(count)
}

fn legacy_prefix(read: &Read<'_>, tree: T, group: &Digest32, before: u64) -> Result<u64> {
    let (Some(slot), counts) = (
        tree.legacy(),
        match tree {
            T::Visible => legacy::VISIBLE_COUNT,
            T::Raw => legacy::RAW_COUNT,
            T::All => legacy::ALL_COUNT,
            T::Files => legacy::FILE_COUNT,
            T::RequestRefs => legacy::REQUEST_COUNT,
            T::RawPending => {
                // A Fenwick prefix over arrivals.
                let mut total = 0u64;
                let mut arrival = before.saturating_sub(1);
                while arrival != 0 {
                    total = total
                        .checked_add(
                            read.legacy_find(
                                legacy::RAW_PENDING_PREFIX,
                                &member_key(group, arrival),
                            )?
                            .unwrap_or(0),
                        )
                        .ok_or_else(bad)?;
                    arrival &= arrival - 1;
                }
                return Ok(total);
            }
            _ => return Err(bad()),
        },
    ) else {
        return Err(bad());
    };
    let Some((_, rank)) = read
        .legacy_previous(slot, Some(member_key(group, before)))?
        .filter(|(key, _)| key[..32] == group[..])
    else {
        return Ok(0);
    };
    let removed = read
        .legacy_find(
            counts,
            &hash_key(&crate::hash::sha256_concat(&[
                b"vox/session-activity/removed/v1",
                group,
            ])),
        )?
        .unwrap_or(0);
    // A rank that its removed count no longer fits is a row of a view that is behind.
    Ok(rank.saturating_sub(removed))
}

/// The stored-rank form's cumulative bytes up to `boundary`.
fn legacy_bytes(read: &Read<'_>, slot: usize, group: &Digest32, boundary: u64) -> Result<u64> {
    Ok(read
        .legacy_previous(
            slot,
            Some(member_key(group, boundary.checked_add(1).ok_or_else(bad)?)),
        )?
        .filter(|(key, _)| key[..32] == group[..] && id(key) != 0)
        .map_or(0, |(_, bytes)| bytes))
}

/// The key group of an origin's parts: its arrival, as `activity_fold` keeps them; under the
/// stored-rank form, its entry hash.
fn parts_group(read: &Read<'_>, origin: &Fact) -> Digest32 {
    if read.activity_legacy() {
        origin.hash
    } else {
        super::activity_fold::parts_of(origin.arrival)
    }
}

/// An origin's parts up to `boundary`: how many and how many bytes.
fn parts(read: &Read<'_>, origin: &Fact, revision: &Revision) -> Result<Weight> {
    let group = parts_group(read, origin);
    if read.activity_legacy() {
        return Ok(Weight {
            count: read
                .legacy_find(legacy::PART_COUNT, &hash_key(&group))?
                .unwrap_or(0),
            bytes: legacy_bytes(read, legacy::PART_BYTES, &group, revision.boundary)?,
        });
    }
    read.activity_weight(
        T::Parts,
        &hash_key(&group),
        &ordered_key(&group, &revision.order_bound),
    )
}

/// The newest replacing outcome before the page's immutable display-order boundary.
fn outcomes_from(read: &Read<'_>, group: &Digest32, bound: Digest32) -> Result<Digest32> {
    Ok(read
        .activity_previous(T::OutcomeResets, Some(ordered_key(group, &bound)))?
        .filter(|(key, _)| key[..32] == group[..])
        .map_or([0; 32], |(key, _)| suffix(&key)))
}

/// One author's current outcomes for an origin up to `boundary`: how many and how many bytes.
fn outcomes(
    read: &Read<'_>,
    reference: &Digest32,
    author: &Digest32,
    revision: &Revision,
) -> Result<Weight> {
    let group = authored(reference, author);
    if read.activity_legacy() {
        // OutcomeCount's producer used (reference, author), unlike OutcomeBytes'
        // authored-reference hash.
        let mut key = hash_key(reference);
        key[32..].copy_from_slice(author);
        return Ok(Weight {
            count: read.legacy_find(legacy::OUTCOME_COUNT, &key)?.unwrap_or(0),
            bytes: legacy_bytes(read, legacy::OUTCOME_BYTES, &group, revision.boundary)?,
        });
    }
    read.activity_weight(
        T::Outcomes,
        &ordered_key(&group, &outcomes_from(read, &group, revision.order_bound)?),
        &ordered_key(&group, &revision.order_bound),
    )
}

/// An origin's companions up to `boundary`, as rows and bytes, summed from the counted trees.
/// Shared outcomes may be charged to several origins: a narrower page can be requested, but
/// counting an oversized origin must never first walk its accumulated history.
fn cost(
    read: &Read<'_>,
    origin: &Fact,
    authors: &[Digest32],
    visible: bool,
    revision: &Revision,
) -> Result<Weight> {
    let mut total = Weight {
        count: 1,
        bytes: origin.bytes,
    };
    let limit = || Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT);
    let mut add = |w: Weight| -> Result<()> {
        total.count = total.count.checked_add(w.count).ok_or_else(limit)?;
        total.bytes = total.bytes.checked_add(w.bytes).ok_or_else(bad)?;
        Ok(())
    };
    if visible {
        add(parts(read, origin, revision)?)?;
        if let Some(reference) = origin
            .outcome_reference()
            .filter(|_| outcome_kind(origin.kind).is_some())
        {
            for author in outcome_authors(origin, authors) {
                add(outcomes(read, &reference, author, revision)?)?;
            }
        }
    }
    Ok(total)
}

fn bound_selection(rows: u64, bytes: u64) -> Result<()> {
    let encoded = rows
        .checked_mul(crate::node::ipc::ROW_OVERHEAD as u64)
        .and_then(|overhead| overhead.checked_add(bytes))
        .and_then(|bytes| bytes.checked_add(128));
    if rows > crate::node::ipc::SESSION_READ_ROWS as u64
        || encoded.is_none_or(|bytes| bytes > crate::node::ipc::SESSION_READ_BYTES as u64)
    {
        return Err(Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT));
    }
    Ok(())
}

fn next_companion(
    read: &Read<'_>,
    plan: &Plan,
    cursor: &mut Cursor,
    authors: &[Digest32],
) -> Result<Option<u64>> {
    let Some(origin) = plan.origins.get(cursor.origin).copied() else {
        return Ok(None);
    };
    if !plan.visible {
        cursor.origin += 1;
        return Ok(Some(origin));
    }
    let Some(original) = fact_if(read, origin)? else {
        // Gone since the plan was made: it reads as not there, with what it held.
        cursor.origin += 1;
        cursor.phase = 0;
        cursor.after = None;
        return Ok(None);
    };
    match cursor.phase {
        0 => {
            cursor.phase = 1;
            cursor.after = None;
            Ok(Some(origin))
        }
        1 => {
            let parts = parts_group(read, &original);
            let bound = ordered_key(&parts, &cursor.after.unwrap_or([0; 32]));
            if let Some((key, _)) = read.activity_next(T::Parts, Some(bound))? {
                let at = suffix(&key);
                if key[..32] == parts && at < plan.revision.order_bound {
                    cursor.after = Some(at);
                    return Ok(
                        locator(read, &key)?.filter(|arrival| *arrival <= plan.revision.boundary)
                    );
                }
            }
            cursor.phase = 2;
            cursor.after = None;
            Ok(None)
        }
        2 => {
            let mut next = None;
            if let (Some(reference), Some(kind)) =
                (original.outcome_reference(), outcome_kind(original.kind))
            {
                for author in outcome_authors(&original, authors) {
                    let group = authored(&reference, author);
                    let from = outcomes_from(read, &group, plan.revision.order_bound)?;
                    let after = cursor.after.unwrap_or([0; 32]).max(if from == [0; 32] {
                        from
                    } else {
                        predecessor(from)
                    });
                    if let Some((key, _)) =
                        read.activity_next(T::Outcomes, Some(ordered_key(&group, &after)))?
                    {
                        let at = suffix(&key);
                        if key[..32] == group
                            && at < plan.revision.order_bound
                            && next.is_none_or(|(old, _)| at < old)
                        {
                            next = Some((
                                at,
                                locator(read, &key)?
                                    .filter(|arrival| *arrival <= plan.revision.boundary),
                            ));
                        }
                    }
                }
                if let Some((at, arrival)) = next {
                    // Continue even past an unrelated kind, or a removed source.
                    cursor.after = Some(at);
                    let Some(arrival) = arrival else {
                        return Ok(None);
                    };
                    return Ok(fact_if(read, arrival)?
                        .is_some_and(|f| f.kind == kind)
                        .then_some(arrival));
                }
            }
            cursor.origin += 1;
            cursor.phase = 0;
            cursor.after = None;
            Ok(None)
        }
        _ => Err(bad()),
    }
}

impl ChannelState {
    pub(crate) fn session_activity_query(
        &mut self,
        store: &Store,
        query: Query,
        now: u64,
    ) -> std::result::Result<Reply, String> {
        let now = self
            .observe_retention_now(store, now)
            .map_err(|error| error.to_string())?;
        let resource = self.history_read_resource();
        if self.poisoned.get()
            && !resource
                .as_ref()
                .is_some_and(|read| read.has_pending_snapshot())
        {
            return Err(self.save_failure().to_string());
        }
        let result = match resource {
            Some(resource) => resource.with_snapshot_at(now, |_, view, retention, at| {
                self.session_activity_query_view(view, query, at, retention)
            }),
            None => self
                .entries
                .render_view(store, &self.sek, &self.channel_id)
                .and_then(|view| {
                    self.session_activity_query_view(&view, query, now, self.lifetimes())
                }),
        };
        if let Err(error) = &result {
            if !matches!(error, Error::StreamRefused(_)) {
                self.poison(error);
            }
        }
        result.map_err(|error| error.to_string())
    }

    fn session_activity_query_view(
        &self,
        view: &super::super::entry_store::RenderView<'_>,
        query: Query,
        now: u64,
        retention: super::super::history::Lifetimes,
    ) -> Result<Reply> {
        (|| -> Result<Reply> {
            let (authors, refreshing) = self.drive_from_known_view(view)?;
            let snapshot = view.snapshot();
            let read = Read::existing(snapshot, &self.sek, &self.channel_id)?;
            // The published activity roots answer (ADR-037 R4, ADR-056 D-4). A pass in flight
            // keeps them published, read as they are and said to be catching up; its switch
            // moves the revision, so a page under way re-reads.
            let provisional = read
                .as_ref()
                .is_none_or(|read| !read.header.activity.caught_up())
                || self.needs_session_upgrade();
            let pinned = match &query {
                Query::Resolve { revision, .. } | Query::Select { revision, .. } => {
                    revision.as_ref()
                }
                Query::Companions { plan, .. }
                | Query::Row { plan, .. }
                | Query::Validate { plan } => Some(&plan.revision),
            };
            let remote_drive =
                refreshing.is_empty() && authors.iter().any(|author| *author != self.me());
            let gap_grant = if remote_drive {
                self.session_gap_grant_in(view)?
            } else {
                [0; 32]
            };
            let (gap, gap_revision) = if let Some(pinned) = pinned {
                (
                    Arc::clone(&pinned.gap),
                    super::super::session_gap::revision(snapshot, &self.sek, &self.channel_id)?,
                )
            } else {
                let gap = super::super::session_gap::snapshot(
                    snapshot,
                    &self.sek,
                    &self.channel_id,
                    super::super::session_gap::ReadAccess {
                        instance: view.history_instance(),
                        grant: gap_grant,
                        remote_drive,
                    },
                )?;
                let revision = gap.revision;
                (Arc::new(gap), revision)
            };
            let current = Revision {
                incarnation: self.gen.clone(),
                instance: view.history_instance(),
                invalidated: read.as_ref().map_or(0, |r| r.header.activity.invalidated),
                drive: super::query::drive_basis(&authors, &refreshing),
                boundary: read.as_ref().map_or(0, |r| r.header.activity.applied),
                order_bound: read
                    .as_ref()
                    .map_or(Ok([0; 32]), |r| order_bound(r, r.header.activity.applied))?,
                pending: None,
                refreshing: refreshing.clone(),
                provisional,
                generation: self.gen.load(std::sync::atomic::Ordering::Acquire),
                gap,
                gap_revision,
                gap_grant,
            };
            let check_basis = |revision: &Revision| -> Result<()> {
                if !Arc::ptr_eq(&current.incarnation, &revision.incarnation)
                    || current.instance != revision.instance
                    || current.invalidated != revision.invalidated
                    || current.drive != revision.drive
                    || current.boundary < revision.boundary
                    || current.generation != revision.generation
                    || current.gap_revision != revision.gap_revision
                    || current.gap_grant != revision.gap_grant
                {
                    return Err(Error::StreamRefused(CHANGED));
                }
                Ok(())
            };
            let Some(read) = read else {
                // No fold has run here yet: nothing is known, and the plan says so. An
                // exact entry selection is not folded yet, and a continuation of an earlier
                // basis has nothing to continue from.
                return match query {
                    Query::Resolve { revision: None, .. } => Ok(Reply::Resolved {
                        candidate: None,
                        next: None,
                        ambiguous: false,
                        revision: current,
                    }),
                    Query::Select {
                        which: SessionFilter::Entries { .. },
                        ..
                    } => Err(Error::StreamRefused(REFRESHING)),
                    Query::Select {
                        which,
                        before: None,
                        revision,
                        ..
                    } => {
                        if let Some(revision) = revision {
                            check_basis(&revision)?;
                        }
                        let (_, _, visible) = selection(&which, &authors)?;
                        Ok(Reply::Selected(Plan {
                            origins: Vec::new(),
                            older: 0,
                            visible,
                            revision: current,
                        }))
                    }
                    Query::Companions { plan, .. } if plan.origins.is_empty() => {
                        check_basis(&plan.revision)?;
                        Ok(Reply::Companions {
                            arrivals: Vec::new(),
                            next: None,
                        })
                    }
                    Query::Validate { plan } if plan.origins.is_empty() => {
                        check_basis(&plan.revision)?;
                        Ok(Reply::Validated)
                    }
                    Query::Select {
                        before: Some(_), ..
                    } => Err(Error::StreamRefused(
                        "cursor not among these Session entries",
                    )),
                    Query::Resolve { .. }
                    | Query::Companions { .. }
                    | Query::Row { .. }
                    | Query::Validate { .. } => Err(Error::StreamRefused(CHANGED)),
                };
            };
            let check = |revision: &Revision| -> Result<()> {
                check_basis(revision)?;
                if let Some(pending) = revision.pending {
                    if pending != pending_basis(&read) {
                        return Err(Error::StreamRefused(CHANGED));
                    }
                }
                Ok(())
            };
            match query {
                Query::Validate { plan } => {
                    check(&plan.revision)?;
                    Ok(Reply::Validated)
                }
                Query::Companions { plan, mut cursor } => {
                    check(&plan.revision)?;
                    if plan.origins.len() > crate::node::ipc::SESSION_PAGE_ROWS {
                        return Err(bad());
                    }
                    let mut arrivals = Vec::new();
                    for _ in 0..STEPS {
                        if cursor.origin >= plan.origins.len() {
                            return Ok(Reply::Companions {
                                arrivals,
                                next: None,
                            });
                        }
                        if let Some(arrival) = next_companion(&read, &plan, &mut cursor, &authors)?
                        {
                            let Some(f) = fact_if(&read, arrival)? else {
                                // A row whose fact is gone reads as not there (ADR-056 D-4).
                                continue;
                            };
                            if !authors.contains(&f.author) {
                                return Err(Error::StreamRefused(CHANGED));
                            }
                            // The IPC reader deduplicates this bounded page's locators.
                            // Rescanning every earlier origin here makes one actor turn
                            // perform quadratic sealed lookups even for plain user rows.
                            arrivals.push(arrival);
                            if arrivals.len() == 64 {
                                break;
                            }
                        }
                    }
                    Ok(Reply::Companions {
                        arrivals,
                        next: Some(cursor),
                    })
                }
                Query::Row { plan, arrival } => {
                    check(&plan.revision)?;
                    // A row whose fact or record is gone, or whose deadline has passed, reads
                    // as not there (ADR-056 D-4).
                    let Some(f) = fact_if(&read, arrival)? else {
                        return Ok(Reply::Row(None));
                    };
                    if arrival > plan.revision.boundary || !authors.contains(&f.author) {
                        return Err(Error::StreamRefused(CHANGED));
                    }
                    let Some(sealed) = snapshot.get_segment(
                        &self.channel_id,
                        crate::atrest::store::SegmentKind::PrivateSession,
                        arrival,
                    )?
                    else {
                        return Ok(Reply::Row(None));
                    };
                    let saved = self.read_private(arrival, &sealed)?;
                    if super::super::private_session::expired(
                        &saved,
                        now,
                        retention.at(),
                        &super::super::entry_store::fence_snapshot(
                            snapshot,
                            view.key(),
                            &self.channel_id,
                        ),
                    )? {
                        return Ok(Reply::Row(None));
                    }
                    let expiring = crate::node::sessionstream::Expiring {
                        until: super::super::private_session::deadline(&saved, retention.at())
                            .unwrap_or(u64::MAX),
                        generation: retention.at().generation,
                        current: self.retention_published(),
                    };
                    let row = saved.row.ok_or_else(bad)?;
                    if row.entry_hash != f.hash
                        || row.author != f.author
                        || row.session_id != f.session
                    {
                        return Err(bad());
                    }
                    Ok(Reply::Row(Some((row, expiring))))
                }
                Query::Resolve {
                    typed,
                    visible,
                    after,
                    mut candidate,
                    revision,
                } => {
                    let revision = match revision {
                        Some(r) => {
                            check(&r)?;
                            if r.boundary != current.boundary {
                                return Err(Error::StreamRefused(CHANGED));
                            }
                            r
                        }
                        None => current.clone(),
                    };
                    if after.is_none() {
                        for author in &authors {
                            let exists = if visible {
                                visible_session_exists(&read, &typed, author)?
                            } else {
                                any_member(&read, T::Raw, &group(&typed, author))?
                            };
                            if exists {
                                return Ok(Reply::Resolved {
                                    candidate: Some(typed),
                                    next: None,
                                    ambiguous: false,
                                    revision,
                                });
                            }
                        }
                        if typed.trim().chars().count() < 8 {
                            return Ok(Reply::Resolved {
                                candidate: None,
                                next: None,
                                ambiguous: false,
                                revision,
                            });
                        }
                    }
                    let mut cursor = after;
                    for _ in 0..64 {
                        let Some((key, arrival)) = read.next(Tree::ActivitySessions, cursor)?
                        else {
                            return Ok(Reply::Resolved {
                                candidate,
                                next: None,
                                ambiguous: false,
                                revision,
                            });
                        };
                        cursor = Some(key);
                        let Some(f) = fact_if(&read, arrival)? else {
                            continue;
                        };
                        if !authors.contains(&f.author) || !f.session.starts_with(typed.trim()) {
                            continue;
                        }
                        if visible && !visible_session_exists(&read, &f.session, &f.author)? {
                            continue;
                        }
                        if candidate.as_ref().is_some_and(|old| old != &f.session) {
                            return Ok(Reply::Resolved {
                                candidate: None,
                                next: None,
                                ambiguous: true,
                                revision,
                            });
                        }
                        candidate = Some(f.session);
                    }
                    Ok(Reply::Resolved {
                        candidate,
                        next: cursor,
                        ambiguous: false,
                        revision,
                    })
                }
                Query::Select {
                    which,
                    before,
                    max_rows,
                    max_bytes,
                    revision,
                } => {
                    if let Some(r) = revision {
                        check(&r)?;
                        if r.boundary != current.boundary {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                    }
                    let mut revision = current;
                    if let SessionFilter::Entries {
                        node,
                        session_id,
                        entries,
                        instance,
                    } = &which
                    {
                        if session_id.is_empty()
                            || session_id.len() > crate::node::content::MAX_SESSION_ID_LEN
                        {
                            return Err(Error::StreamRefused(
                                "exact Session id is empty or too long",
                            ));
                        }
                        if entries.len() > 128 || before.is_some() {
                            return Err(Error::StreamRefused(
                                "exact Session selection exceeds 128 IDs or carries a page cursor",
                            ));
                        }
                        if *instance != revision.instance {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                        if revision.refreshing.contains(node) {
                            return Err(Error::StreamRefused(REFRESHING));
                        }
                        if !authors.contains(node) {
                            return Err(Error::StreamRefused(
                                "this node no longer has drive access to the selected Session",
                            ));
                        }
                        let mut origins = Vec::new();
                        let mut bytes = 0u64;
                        let mut rows = 0u64;
                        for hash in entries {
                            let Some(arrival) = super::private_index::find(
                                snapshot,
                                &self.sek,
                                &self.channel_id,
                                hash,
                            )?
                            else {
                                continue;
                            };
                            if read
                                .find(Tree::ActivityFacts, &arrival_key(arrival))?
                                .is_none()
                            {
                                return Err(Error::StreamRefused(
                                    "entry is not a Session activity origin",
                                ));
                            }
                            let f = fact(&read, arrival)?;
                            if revision.refreshing.contains(&f.author) {
                                return Err(Error::StreamRefused(REFRESHING));
                            }
                            // The established Session view includes its owner's activity
                            // and authorized drivers' explicit drive rows naming this Session.
                            if f.hash != *hash
                                || f.session != *session_id
                                || (f.author != *node && f.kind != Kind::Drive)
                                || !authors.contains(&f.author)
                            {
                                return Err(Error::StreamRefused(
                                    "entry does not belong to the exact selected Session",
                                ));
                            }
                            if arrival > revision.boundary {
                                return Err(Error::StreamRefused(REFRESHING));
                            }
                            if read
                                .activity_find(
                                    T::Visible,
                                    &ordered_key(
                                        &super::activity_index::visible_group(&f),
                                        &position(&read, &f),
                                    ),
                                )?
                                .is_none()
                            {
                                continue;
                            }
                            if !active_omp_snapshot(&read, &f)? {
                                continue;
                            }
                            if origins.contains(&arrival) {
                                continue;
                            }
                            let cost = cost(&read, &f, &authors, true, &revision)?;
                            bytes = bytes.checked_add(cost.bytes).ok_or_else(bad)?;
                            rows = rows.checked_add(cost.count).ok_or(Error::StreamRefused(
                                crate::node::ipc::SESSION_READ_LIMIT,
                            ))?;
                            bound_selection(rows, bytes)?;
                            origins.push(arrival);
                        }
                        // As for ordinary pages, one legal oversized logical activity is
                        // streamed whole. A larger exact selection is refused, never truncated.
                        if origins.len() > 1 && bytes > max_bytes as u64 {
                            return Err(Error::StreamRefused("held Session selection exceeds one page byte budget; refresh fewer IDs"));
                        }
                        origins.sort_unstable();
                        return Ok(Reply::Selected(Plan {
                            origins,
                            older: 0,
                            visible: true,
                            revision,
                        }));
                    }
                    if matches!(&which, SessionFilter::Pending(_)) {
                        revision.pending = Some(pending_basis(&read));
                    }
                    let cursor_arrival = before
                        .map(|hash| {
                            super::private_index::find(
                                snapshot,
                                &self.sek,
                                &self.channel_id,
                                &hash,
                            )?
                            .ok_or(Error::StreamRefused(
                                "cursor not among these Session entries",
                            ))
                        })
                        .transpose()?;
                    let cursor_fact = cursor_arrival
                        .map(|arrival| {
                            fact_if(&read, arrival)?.ok_or(Error::StreamRefused(CHANGED))
                        })
                        .transpose()?;
                    let bound = cursor_fact
                        .as_ref()
                        .map_or(revision.order_bound, |f| position(&read, f));
                    let (tree, mut groups, visible) = selection(&which, &authors)?;
                    if let SessionFilter::Session(id) = &which {
                        for author in &authors {
                            if let Some(branch) = omp_visible_group(&read, id, author)? {
                                groups.push(branch);
                            }
                        }
                    }
                    if before.is_some() {
                        let mut member = false;
                        for g in &groups {
                            member |= read.activity_find(tree, &ordered_key(g, &bound))?.is_some();
                        }
                        if !member || cursor_arrival.is_some_and(|a| a > revision.boundary) {
                            return Err(Error::StreamRefused(
                                "cursor not among these Session entries",
                            ));
                        }
                        let f = cursor_fact.as_ref().ok_or(Error::StreamRefused(CHANGED))?;
                        if !authors.contains(&f.author) {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                        if visible && !active_omp_snapshot(&read, f)? {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                    }
                    let end = prefix(&read, tree, &groups, bound)?;
                    let mut origins = Vec::new();
                    let mut cursor = bound;
                    let mut bytes = 0u64;
                    let mut rows = 0u64;
                    let mut scanned = 0u64;
                    while origins.len() < max_rows.clamp(1, crate::node::ipc::SESSION_PAGE_ROWS) {
                        let Some((at, arrival)) = previous(&read, tree, &groups, cursor)? else {
                            break;
                        };
                        let Some(f) = fact_if(&read, arrival)? else {
                            // A row of a view that is behind whose fact is gone (ADR-056 D-4).
                            cursor = at;
                            scanned += 1;
                            continue;
                        };
                        if visible && !active_omp_snapshot(&read, &f)? {
                            cursor = at;
                            scanned += 1;
                            if scanned >= 4096 {
                                return Err(Error::StreamRefused("OMP historical branch scan exceeds its bound; refresh the Session"));
                            }
                            continue;
                        }
                        let cost = cost(&read, &f, &authors, visible, &revision)?;
                        if !origins.is_empty()
                            && bytes.saturating_add(cost.bytes) > max_bytes as u64
                        {
                            break;
                        }
                        bytes = bytes.checked_add(cost.bytes).ok_or_else(bad)?;
                        rows = rows
                            .checked_add(cost.count)
                            .ok_or(Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT))?;
                        bound_selection(rows, bytes)?;
                        origins.push(arrival);
                        scanned += 1;
                        cursor = at;
                    }
                    // A view that is behind may count rows whose facts are gone.
                    let older = end.saturating_sub(scanned);
                    origins.reverse();
                    Ok(Reply::Selected(Plan {
                        origins,
                        older,
                        visible,
                        revision,
                    }))
                }
            }
        })()
    }
}

fn selection(which: &SessionFilter, authors: &[Digest32]) -> Result<(T, Vec<Digest32>, bool)> {
    Ok(match which {
        SessionFilter::Entries { .. } => return Err(bad()),
        SessionFilter::All => (T::All, authors.to_vec(), false),
        SessionFilter::FilesOut => (T::Files, authors.to_vec(), false),
        SessionFilter::Session(id) => (
            T::Visible,
            authors.iter().map(|a| group(id, a)).collect(),
            true,
        ),
        SessionFilter::SessionRaw(id) => (
            T::Raw,
            authors.iter().map(|a| group(id, a)).collect(),
            false,
        ),
        SessionFilter::Request {
            session_id,
            reference,
        } => {
            let reference = crate::hash::sha256_concat(&[
                b"vox/session-activity/ref/v1",
                &(session_id.len() as u64).to_be_bytes(),
                session_id.as_bytes(),
                reference.as_bytes(),
            ]);
            (
                T::RequestRefs,
                authors.iter().map(|a| authored(&reference, a)).collect(),
                false,
            )
        }
        SessionFilter::Pending(id) => (
            T::RawPending,
            authors.iter().map(|a| group(id, a)).collect(),
            false,
        ),
    })
}

/// What a pending page was selected from: a later page continues only from the same.
fn pending_basis(read: &Read<'_>) -> (u64, u64) {
    (
        read.activity_root_of(T::RawPending),
        read.activity_root_of(T::Resolutions),
    )
}
