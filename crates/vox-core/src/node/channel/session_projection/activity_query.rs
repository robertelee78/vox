//! One indexed activity page and bounded companion walks. Only fixed locators
//! survive an actor turn; the IPC writer carries one authenticated record at a time.

use super::super::ChannelState;
use super::activity_index::{arrival_key, fact, group, hash_key, member_key, Fact, Kind};
use super::activity_state::ActivityTree as T;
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
    pending: Option<(u64, u64)>,
    refreshing: Vec<Digest32>,
    provisional: bool,
    generation: u64,
    gap: Arc<crate::node::api::SessionGapSnapshot>,
    gap_revision: u64,
    gap_grant: Digest32,
}

// The IPC activity writer is to carry both onto the SessionPage wire (ADR-037 R4); until that
// lands nothing in this crate reads them.
#[allow(dead_code)]
impl Revision {
    /// The authors whose Session control effects are not yet current here, sorted. Their
    /// activity is not in this answer; each is named so the caller can say it is fetching
    /// them now (ADR-036 H-1), never dropped silently.
    pub fn refreshing(&self) -> &[Digest32] {
        &self.refreshing
    }

    /// Whether this answer came from an activity fold that is rebuilding, from no fold at
    /// all, or during a saved-Session upgrade, restore or import: the rows are what was last
    /// published, and a later page may show more.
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
    pub after: Option<u64>,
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
    Row(SessionRow),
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

fn active_omp_snapshot(read: &Read<'_>, f: &Fact) -> Result<bool> {
    let Some(branch) = f.omp_branch else {
        return Ok(true);
    };
    let key = super::activity_fold::omp_current_key(&f.group());
    let Some(reset) = read.activity_find(T::Driven, &hash_key(&key))? else {
        return Ok(false);
    };
    let reset = fact(read, reset)?;
    Ok(reset.kind == Kind::OmpReset && reset.omp_branch == Some(branch))
}

fn omp_visible_group(
    read: &Read<'_>,
    session: &str,
    author: &Digest32,
) -> Result<Option<Digest32>> {
    let group = group(session, author);
    let key = super::activity_fold::omp_current_key(&group);
    let Some(arrival) = read.activity_find(T::Driven, &hash_key(&key))? else {
        return Ok(None);
    };
    let reset = fact(read, arrival)?;
    if reset.kind != Kind::OmpReset || reset.omp_branch.is_none() {
        return Err(bad());
    }
    Ok(Some(super::activity_index::visible_group(&reset)))
}

fn visible_session_exists(read: &Read<'_>, session: &str, author: &Digest32) -> Result<bool> {
    let base = group(session, author);
    if read
        .activity_find(T::VisibleCount, &hash_key(&base))?
        .unwrap_or(0)
        != 0
    {
        return Ok(true);
    }
    Ok(match omp_visible_group(read, session, author)? {
        Some(branch) => {
            read.activity_find(T::VisibleCount, &hash_key(&branch))?
                .unwrap_or(0)
                != 0
        }
        None => false,
    })
}
/// Each applicable author contributes one indexed predecessor, not its whole
/// transcript. The greatest arrival is the room's next raw/visible origin.
fn previous(
    read: &Read<'_>,
    tree: T,
    groups: &[Digest32],
    before: u64,
) -> Result<Option<(u64, u64)>> {
    let mut found = None;
    for group in groups {
        let key = member_key(group, before);
        if let Some((key, rank)) = read.activity_previous(tree, Some(key))? {
            if key[..32] == group[..] {
                let arrival = id(&key);
                if found.is_none_or(|(old, _)| arrival > old) {
                    found = Some((arrival, rank));
                }
            }
        }
    }
    Ok(found)
}

/// How many members of `groups` arrived before `before`: the predecessor's rank less the
/// members that have since left the group, which all arrived before it (`activity_fold`).
fn prefix(read: &Read<'_>, tree: T, groups: &[Digest32], before: u64) -> Result<u64> {
    let mut count = 0u64;
    let counts = super::activity_fold::count_of(tree)?;
    for group in groups {
        let Some((_, rank)) = read
            .activity_previous(tree, Some(member_key(group, before)))?
            .filter(|(key, _)| key[..32] == group[..])
        else {
            continue;
        };
        let removed = read
            .activity_find(counts, &super::activity_fold::removed_key(group))?
            .unwrap_or(0);
        count = count
            .checked_add(rank.checked_sub(removed).ok_or_else(bad)?)
            .ok_or_else(bad)?;
    }
    Ok(count)
}

fn byte_prefix(read: &Read<'_>, tree: T, group: &Digest32, boundary: u64) -> Result<u64> {
    Ok(read
        .activity_previous(
            tree,
            Some(member_key(group, boundary.checked_add(1).ok_or_else(bad)?)),
        )?
        .filter(|(key, _)| key[..32] == group[..] && id(key) != 0)
        .map_or(0, |(_, bytes)| bytes))
}
fn cost(
    read: &Read<'_>,
    origin: &Fact,
    authors: &[Digest32],
    visible: bool,
    boundary: u64,
) -> Result<u64> {
    let mut bytes = origin.bytes;
    if visible {
        bytes = bytes
            .checked_add(byte_prefix(read, T::PartBytes, &origin.hash, boundary)?)
            .ok_or_else(bad)?;
        if let Some(reference) = origin
            .outcome_reference()
            .filter(|_| outcome_kind(origin.kind).is_some())
        {
            for author in outcome_authors(origin, authors) {
                bytes = bytes
                    .checked_add(byte_prefix(
                        read,
                        T::OutcomeBytes,
                        &authored(&reference, author),
                        boundary,
                    )?)
                    .ok_or_else(bad)?;
            }
        }
    }
    Ok(bytes)
}

/// Conservative physical-row cost from sealed counters. Selection always uses the current
/// published boundary, so these totals include every companion eligible for that selection.
/// Shared outcomes may be charged to several origins: a narrower page can be requested, but
/// counting an oversized origin must never first walk its accumulated history.
fn physical_rows(
    read: &Read<'_>,
    origin: &Fact,
    authors: &[Digest32],
    visible: bool,
) -> Result<u64> {
    let mut rows = 1u64;
    if visible {
        rows = rows
            .checked_add(
                read.activity_find(T::PartCount, &hash_key(&origin.hash))?
                    .unwrap_or(0),
            )
            .ok_or(Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT))?;
        if let Some(reference) = origin
            .outcome_reference()
            .filter(|_| outcome_kind(origin.kind).is_some())
        {
            for author in outcome_authors(origin, authors) {
                // OutcomeCount's producer uses (reference, author), unlike OutcomeBytes'
                // authored-reference hash. Keep this identical to activity_fold::visible.
                let mut key = hash_key(&reference);
                key[32..].copy_from_slice(author);
                rows = rows
                    .checked_add(read.activity_find(T::OutcomeCount, &key)?.unwrap_or(0))
                    .ok_or(Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT))?;
            }
        }
    }
    Ok(rows)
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
    let original = fact(read, origin)?;
    match cursor.phase {
        0 => {
            cursor.phase = 1;
            cursor.after = None;
            Ok(Some(origin))
        }
        1 => {
            let bound = cursor.after.map_or_else(
                || hash_key(&original.hash),
                |after| member_key(&original.hash, after),
            );
            if let Some((key, arrival)) = read.activity_next(T::Parts, Some(bound))? {
                if key[..32] == original.hash && arrival <= plan.revision.boundary {
                    cursor.after = Some(arrival);
                    return Ok(Some(arrival));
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
                    let bound = cursor
                        .after
                        .map_or_else(|| hash_key(&group), |after| member_key(&group, after));
                    if let Some((key, arrival)) = read.activity_next(T::Outcomes, Some(bound))? {
                        if key[..32] == group
                            && arrival <= plan.revision.boundary
                            && next.is_none_or(|old| arrival < old)
                        {
                            next = Some(arrival);
                        }
                    }
                }
                if let Some(arrival) = next {
                    // Advancing even past an unrelated kind keeps the actor's bounded scan
                    // progressing. Do not suppress that row when it is selected as an origin.
                    cursor.after = Some(arrival);
                    return Ok((fact(read, arrival)?.kind == kind).then_some(arrival));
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
            // The published activity roots answer (ADR-037 R4). A rebuild in flight keeps the
            // old generation published and is said to be provisional; publication moves the
            // boundary, so a page under way re-reads.
            let provisional = read.as_ref().is_none_or(|read| !read.header.activity.ready)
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
            if !read.header.activity.ready
                && match &query {
                    Query::Resolve { visible, .. } => *visible,
                    Query::Select { which, .. } => {
                        matches!(
                            which,
                            SessionFilter::Session(_) | SessionFilter::Entries { .. }
                        )
                    }
                    Query::Companions { plan, .. }
                    | Query::Row { plan, .. }
                    | Query::Validate { plan } => plan.visible,
                }
            {
                // A retained legacy grouping is not an empty or complete logical
                // page while the bounded replacement is being built. Raw access
                // remains available; canonical gap state and its fences are intact.
                return Err(Error::StreamRefused(REFRESHING));
            }
            let check = |revision: &Revision| -> Result<()> {
                check_basis(revision)?;
                if let Some((membership, resolved)) = revision.pending {
                    if membership != read.header.activity.roots[T::RawPending.index()]
                        || resolved != read.header.activity.roots[T::RawResolved.index()]
                        || read.activity_next(T::RawRetire, None)?.is_some()
                    {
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
                            let f = fact(&read, arrival)?;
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
                    let f = fact(&read, arrival)?;
                    if arrival > plan.revision.boundary || !authors.contains(&f.author) {
                        return Err(Error::StreamRefused(CHANGED));
                    }
                    let sealed = snapshot
                        .get_segment(
                            &self.channel_id,
                            crate::atrest::store::SegmentKind::PrivateSession,
                            arrival,
                        )?
                        .ok_or_else(bad)?;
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
                        return Err(Error::StreamRefused(REFRESHING));
                    }
                    let row = saved.row.ok_or_else(bad)?;
                    if row.entry_hash != f.hash
                        || row.author != f.author
                        || row.session_id != f.session
                    {
                        return Err(bad());
                    }
                    Ok(Reply::Row(row))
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
                                read.activity_find(T::RawCount, &hash_key(&group(&typed, author)))?
                                    .unwrap_or(0)
                                    != 0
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
                        let f = fact(&read, arrival)?;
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
                                    &member_key(&super::activity_index::visible_group(&f), arrival),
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
                            bytes = bytes
                                .checked_add(cost(&read, &f, &authors, true, revision.boundary)?)
                                .ok_or_else(bad)?;
                            rows = rows
                                .checked_add(physical_rows(&read, &f, &authors, true)?)
                                .ok_or(Error::StreamRefused(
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
                        if read.activity_next(T::RawRetire, None)?.is_some() {
                            return Err(Error::StreamRefused(REFRESHING));
                        }
                        revision.pending = Some((
                            read.header.activity.roots[T::RawPending.index()],
                            read.header.activity.roots[T::RawResolved.index()],
                        ));
                    }
                    let bound = match before {
                        Some(hash) => super::private_index::find(
                            snapshot,
                            &self.sek,
                            &self.channel_id,
                            &hash,
                        )?
                        .ok_or(Error::StreamRefused(
                            "cursor not among these Session entries",
                        ))?,
                        None => revision.boundary.checked_add(1).ok_or_else(bad)?,
                    };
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
                            member |= read.activity_find(tree, &member_key(g, bound))?.is_some();
                        }
                        if !member || bound > revision.boundary {
                            return Err(Error::StreamRefused(
                                "cursor not among these Session entries",
                            ));
                        }
                        let f = fact(&read, bound)?;
                        if !authors.contains(&f.author) {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                        if visible && !active_omp_snapshot(&read, &f)? {
                            return Err(Error::StreamRefused(CHANGED));
                        }
                    }
                    let end = if matches!(&which, SessionFilter::Pending(_)) {
                        super::activity_pending::prefix(&read, &groups, bound)?
                    } else {
                        prefix(&read, tree, &groups, bound)?
                    };
                    let mut origins = Vec::new();
                    let mut cursor = bound;
                    let mut bytes = 0u64;
                    let mut rows = 0u64;
                    let mut scanned = 0u64;
                    while origins.len() < max_rows.clamp(1, crate::node::ipc::SESSION_PAGE_ROWS) {
                        let Some((arrival, _)) = previous(&read, tree, &groups, cursor)? else {
                            break;
                        };
                        let f = fact(&read, arrival)?;
                        if visible && !active_omp_snapshot(&read, &f)? {
                            cursor = arrival;
                            scanned += 1;
                            if scanned >= 4096 {
                                return Err(Error::StreamRefused("OMP historical branch scan exceeds its bound; refresh the Session"));
                            }
                            continue;
                        }
                        let cost = cost(&read, &f, &authors, visible, revision.boundary)?;
                        if !origins.is_empty() && bytes.saturating_add(cost) > max_bytes as u64 {
                            break;
                        }
                        bytes = bytes.checked_add(cost).ok_or_else(bad)?;
                        rows = rows
                            .checked_add(physical_rows(&read, &f, &authors, visible)?)
                            .ok_or(Error::StreamRefused(crate::node::ipc::SESSION_READ_LIMIT))?;
                        bound_selection(rows, bytes)?;
                        origins.push(arrival);
                        scanned += 1;
                        cursor = arrival;
                    }
                    let older = end.checked_sub(scanned).ok_or_else(bad)?;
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
        SessionFilter::All => (T::AllRank, authors.to_vec(), false),
        SessionFilter::FilesOut => (T::FileRank, authors.to_vec(), false),
        SessionFilter::Session(id) => (
            T::Visible,
            authors.iter().map(|a| group(id, a)).collect(),
            true,
        ),
        SessionFilter::SessionRaw(id) => (
            T::RawRank,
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
                T::RequestRank,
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
