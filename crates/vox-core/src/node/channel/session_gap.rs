//! Bounded donor-scoped discontinuities. The live cursor and this checkpoint share one Batch.
//! A filtered inventory is examination at one authority, never proof of complete history.
use super::{
    open_segment, seal_segment, Decoder, Digest32, Encoder, Error, Result, SegmentKind, Sek,
};
use crate::node::api::{SessionGapSnapshot, SessionGapStatus};
use crate::node::history_demand::Bounds;
use crate::node::sessionstream::Locator;
use crate::node::store::{Batch, Snapshot};
use serde::{Deserialize, Serialize};

const CHECKPOINT: u64 = 37;
const REVISION: u64 = 38;
#[cfg(not(feature = "authority-candidate"))]
const AUTHOR_DEBTS: u64 = 40;
#[cfg(not(feature = "authority-candidate"))]
const MAX_AUTHOR_DEBTS: usize = super::AUTHORS_HARD_LIMIT + super::MAX_AUTHORS;
#[cfg(not(feature = "authority-candidate"))]
const MAX_AUTHOR_INTERVALS: usize = 32;
#[cfg(not(feature = "authority-candidate"))]
const CBOR_UINT: usize = 9;
#[cfg(not(feature = "authority-candidate"))]
const CBOR_HASH: usize = 2 + 32;
#[cfg(not(feature = "authority-candidate"))]
const CBOR_COORD: usize = 1 + 3 * CBOR_UINT;
#[cfg(not(feature = "authority-candidate"))]
const CBOR_POINT: usize = 1 + CBOR_COORD + CBOR_HASH;
#[cfg(not(feature = "authority-candidate"))]
const MAX_ENCODED_DEBT: usize = 1
    + CBOR_HASH
    + 3 * CBOR_UINT
    + (1 + CBOR_UINT + 1 + 2 * CBOR_UINT)
    + (1 + 1 + CBOR_POINT)
    + CBOR_POINT
    + (1 + CBOR_POINT);
#[cfg(not(feature = "authority-candidate"))]
const DEBT_HEADER: usize = 1 + 3 * CBOR_UINT;
#[cfg(not(feature = "authority-candidate"))]
const _: () = assert!(MAX_ENCODED_DEBT * MAX_AUTHOR_DEBTS + DEBT_HEADER <= MAX_BYTES);
const AUDIT_BASE: u64 = 0xc000_0000_0000_0000;
const MAX_BYTES: usize = 1024 * 1024;
const MAX_GAPS: usize = 32;
const MAX_REASON: usize = 512;
const CHANGED: &str = "the saved Session gap or its authority changed; refresh its status";
/// Reserved ephemeral Session-news marker, not a harness Session or a saved activity row.
pub(crate) const NEWS: &str = "vox:session-gap";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GapRequest {
    pub selector: [u8; 16],
    pub generation: u64,
    pub complete: bool,
}

pub(crate) struct ReadAccess {
    pub instance: [u8; 16],
    pub grant: Digest32,
    pub remote_drive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scope {
    pub instance: [u8; 16],
    pub donor: Digest32,
    pub incarnation: Digest32,
    pub grant: Digest32,
    pub pull_grant: Digest32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Boundary {
    scope: Scope,
    after: u64,
    examined: Option<u64>,
    order: u64,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Recoverable,
    Recovering,
    Blocked,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gap {
    selector: [u8; 16],
    scope: Scope,
    lo: u64,
    hi: u64,
    examined: u64,
    generation: u64,
    phase: Phase,
    reason: String,
    chunk: Option<Bounds>,
    inventory_done: bool,
    positions: Vec<Locator>,
    /// Scheduling only: the last author attempted, not evidence of coverage or receipt.
    #[serde(default)]
    recovery_after: Option<Digest32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    revision: u64,
    next_audit: u64,
    boundaries: Vec<Boundary>,
    gaps: Vec<Gap>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: 1,
            revision: 0,
            next_audit: AUDIT_BASE,
            boundaries: Vec::new(),
            gaps: Vec::new(),
        }
    }
}

fn bad() -> Error {
    Error::MalformedAtRest("private Session gap checkpoint")
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) const DEBT_UNAVAILABLE: &str = "private Session recovery debt is unavailable";
#[cfg(not(feature = "authority-candidate"))]
pub(crate) const DEBT_CORRUPT: &str = "private Session recovery debt checkpoint is unreadable";

#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthorPoint {
    pub at: crate::node::sessionstream::scoped::Coordinate,
    pub hash: Digest32,
}

#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorLower {
    Cached {
        point: AuthorPoint,
    },
    GrantFloor {
        at: crate::node::sessionstream::scoped::Coordinate,
    },
}

#[cfg(not(feature = "authority-candidate"))]
impl AuthorLower {
    pub(crate) fn at(self) -> crate::node::sessionstream::scoped::Coordinate {
        match self {
            Self::Cached { point } => point.at,
            Self::GrantFloor { at } => at,
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthorDebt {
    pub author: Digest32,
    pub epoch: u64,
    pub author_membership: u64,
    pub reader_membership: u64,
    pub grant: super::private_policy::Grant,
    pub lower: AuthorLower,
    pub upper: AuthorPoint,
    pub probe: Option<AuthorPoint>,
}

#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy)]
pub(crate) struct AuthorBasis {
    pub author: Digest32,
    pub epoch: u64,
    pub author_membership: u64,
    pub reader_membership: u64,
    pub grant: super::private_policy::Grant,
    pub lower: AuthorLower,
}

#[cfg(not(feature = "authority-candidate"))]
impl AuthorBasis {
    pub(crate) fn debt(self, upper: AuthorPoint) -> AuthorDebt {
        AuthorDebt {
            author: self.author,
            epoch: self.epoch,
            author_membership: self.author_membership,
            reader_membership: self.reader_membership,
            grant: self.grant,
            lower: self.lower,
            upper,
            probe: None,
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
#[derive(Default)]
struct AuthorDebts {
    revision: u64,
    debts: Vec<AuthorDebt>,
}

#[cfg(not(feature = "authority-candidate"))]
fn debt_open(sek: &Sek, segment: &crate::atrest::store::SealedSegment) -> Result<AuthorDebts> {
    let bytes =
        open_segment(sek, SegmentKind::KeyMaterial, AUTHOR_DEBTS, segment).map_err(|error| {
            match error {
                Error::MalformedAtRest(_) | Error::AtRestUnlockFailed => {
                    Error::StreamRefused(DEBT_CORRUPT)
                }
                other => other,
            }
        })?;
    let parsed = (|| -> Result<AuthorDebts> {
        use crate::node::sessionstream::scoped::Coordinate;
        fn point(d: &mut Decoder<'_>) -> Result<AuthorPoint> {
            if d.array()? != 2 {
                return Err(Error::StreamRefused(DEBT_CORRUPT));
            }
            Ok(AuthorPoint {
                at: Coordinate::read(d)?,
                hash: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::StreamRefused(DEBT_CORRUPT))?,
            })
        }
        let mut d = Decoder::new(&bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(Error::StreamRefused(DEBT_CORRUPT));
        }
        let revision = d.uint()?;
        let count = d.array()?;
        if count > MAX_AUTHOR_DEBTS {
            return Err(Error::StreamRefused(DEBT_CORRUPT));
        }
        let mut debts = Vec::with_capacity(count);
        for _ in 0..count {
            if d.array()? != 8 {
                return Err(Error::StreamRefused(DEBT_CORRUPT));
            }
            let author = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::StreamRefused(DEBT_CORRUPT))?;
            let epoch = d.uint()?;
            let author_membership = d.uint()?;
            let reader_membership = d.uint()?;
            if d.array()? != 3 {
                return Err(Error::StreamRefused(DEBT_CORRUPT));
            }
            let grant = super::private_policy::Grant {
                membership: d.uint()?,
                start: super::private_policy::Position {
                    generation: d.uint()?,
                    iteration: d.uint()?,
                },
            };
            if d.array()? != 2 {
                return Err(Error::StreamRefused(DEBT_CORRUPT));
            }
            let lower = match d.uint()? {
                0 => AuthorLower::Cached {
                    point: point(&mut d)?,
                },
                1 => AuthorLower::GrantFloor {
                    at: Coordinate::read(&mut d)?,
                },
                _ => return Err(Error::StreamRefused(DEBT_CORRUPT)),
            };
            let upper = point(&mut d)?;
            let probe = match d.array()? {
                0 => None,
                1 => Some(point(&mut d)?),
                _ => return Err(Error::StreamRefused(DEBT_CORRUPT)),
            };
            debts.push(AuthorDebt {
                author,
                epoch,
                author_membership,
                reader_membership,
                grant,
                lower,
                upper,
                probe,
            });
        }
        d.finish()?;
        Ok(AuthorDebts { revision, debts })
    })();
    let state = parsed.map_err(|_| Error::StreamRefused(DEBT_CORRUPT))?;
    let mut counts = std::collections::BTreeMap::new();
    for debt in &state.debts {
        let count = counts.entry(debt.author).or_insert(0usize);
        *count += 1;
        if *count > MAX_AUTHOR_INTERVALS {
            return Err(Error::StreamRefused(DEBT_CORRUPT));
        }
        let lower = debt.lower.at();
        if debt.epoch != lower.epoch
            || debt.epoch != debt.upper.at.epoch
            || lower > debt.upper.at
            || debt.probe.is_some_and(|probe| {
                probe.at.epoch != debt.epoch || probe.at <= lower || probe.at >= debt.upper.at
            })
            || (lower.generation, lower.iteration)
                < (debt.grant.start.generation, debt.grant.start.iteration)
            || matches!(debt.lower, AuthorLower::GrantFloor { at }
                if (at.generation, at.iteration)
                    != (debt.grant.start.generation, debt.grant.start.iteration))
        {
            return Err(Error::StreamRefused(DEBT_CORRUPT));
        }
    }
    Ok(state)
}

#[cfg(not(feature = "authority-candidate"))]
fn read_debts(snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<AuthorDebts> {
    match snapshot
        .get_segment_bounded(room, SegmentKind::KeyMaterial, AUTHOR_DEBTS, MAX_BYTES)
        .map_err(|error| match error {
            Error::MalformedAtRest(_) => Error::StreamRefused(DEBT_CORRUPT),
            other => other,
        })? {
        Some(segment) => debt_open(sek, &segment),
        None => Ok(AuthorDebts::default()),
    }
}

#[cfg(not(feature = "authority-candidate"))]
fn read_debts_in(batch: &Batch<'_>, sek: &Sek, room: &Digest32) -> Result<AuthorDebts> {
    match batch
        .get_segment_bounded(room, SegmentKind::KeyMaterial, AUTHOR_DEBTS, MAX_BYTES)
        .map_err(|error| match error {
            Error::MalformedAtRest(_) => Error::StreamRefused(DEBT_CORRUPT),
            other => other,
        })? {
        Some(segment) => debt_open(sek, &segment),
        None => Ok(AuthorDebts::default()),
    }
}

#[cfg(not(feature = "authority-candidate"))]
fn save_debts(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    state: &mut AuthorDebts,
) -> Result<()> {
    state.revision = state
        .revision
        .checked_add(1)
        .ok_or(Error::StreamRefused(DEBT_UNAVAILABLE))?;
    let mut e = Encoder::new();
    e.array(3)
        .uint(1)
        .uint(state.revision)
        .array(state.debts.len());
    for debt in &state.debts {
        e.array(8)
            .bytes(&debt.author)
            .uint(debt.epoch)
            .uint(debt.author_membership)
            .uint(debt.reader_membership)
            .array(3)
            .uint(debt.grant.membership)
            .uint(debt.grant.start.generation)
            .uint(debt.grant.start.iteration);
        match debt.lower {
            AuthorLower::Cached { point } => {
                e.array(2).uint(0).array(2);
                point.at.put(&mut e);
                e.bytes(&point.hash);
            }
            AuthorLower::GrantFloor { at } => {
                e.array(2).uint(1);
                at.put(&mut e);
            }
        }
        e.array(2);
        debt.upper.at.put(&mut e);
        e.bytes(&debt.upper.hash)
            .array(usize::from(debt.probe.is_some()));
        if let Some(point) = debt.probe {
            e.array(2);
            point.at.put(&mut e);
            e.bytes(&point.hash);
        }
    }
    let bytes = e.finish();
    if bytes.len() > MAX_BYTES {
        return Err(Error::StreamRefused(
            "private Session recovery debt capacity",
        ));
    }
    let sealed = seal_segment(sek, SegmentKind::KeyMaterial, AUTHOR_DEBTS, &bytes)?;
    batch.put_segment(room, SegmentKind::KeyMaterial, AUTHOR_DEBTS, &sealed)
}

#[cfg(not(feature = "authority-candidate"))]
pub(crate) fn author_debts(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
) -> Result<(u64, Vec<AuthorDebt>)> {
    let state = read_debts(snapshot, sek, room)?;
    Ok((state.revision, state.debts))
}

#[cfg(not(feature = "authority-candidate"))]
fn same_author_basis(a: &AuthorDebt, b: &AuthorDebt) -> bool {
    a.author == b.author
        && a.epoch == b.epoch
        && a.author_membership == b.author_membership
        && a.reader_membership == b.reader_membership
        && a.grant == b.grant
}

#[cfg(not(feature = "authority-candidate"))]
fn union_author_debt(old: &mut AuthorDebt, new: AuthorDebt) -> Result<()> {
    if old.upper.at == new.upper.at && old.upper.hash != new.upper.hash {
        return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
    }
    if let (AuthorLower::Cached { point: a }, AuthorLower::Cached { point: b }) =
        (old.lower, new.lower)
    {
        if a.at == b.at && a.hash != b.hash {
            return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
        }
    }
    if new.lower.at() < old.lower.at()
        || (new.lower.at() == old.lower.at() && matches!(new.lower, AuthorLower::GrantFloor { .. }))
    {
        old.lower = new.lower;
    }
    if new.upper.at > old.upper.at {
        old.upper = new.upper;
    }
    old.probe = None;
    Ok(())
}

#[cfg(not(feature = "authority-candidate"))]
fn compact_author_debts(
    state: &mut AuthorDebts,
    author: Option<Digest32>,
    excluded: Option<AuthorDebt>,
) -> Result<bool> {
    let mut counts = std::collections::BTreeMap::new();
    for debt in &state.debts {
        if author.is_none_or(|author| author == debt.author) && excluded != Some(*debt) {
            *counts.entry(debt.author).or_insert(0usize) += 1;
        }
    }
    let mut authors: Vec<_> = counts.into_iter().collect();
    authors.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (author, _) in authors {
        for i in 0..state.debts.len() {
            if state.debts[i].author != author || excluded == Some(state.debts[i]) {
                continue;
            }
            if let Some(j) = (i + 1..state.debts.len()).find(|j| {
                excluded != Some(state.debts[*j])
                    && same_author_basis(&state.debts[i], &state.debts[*j])
            }) {
                let removed = state.debts.remove(j);
                union_author_debt(&mut state.debts[i], removed)?;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(not(feature = "authority-candidate"))]
pub(super) fn register_author_debt(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    debt: AuthorDebt,
) -> Result<(bool, bool)> {
    let mut state = read_debts_in(batch, sek, room)?;
    let mut retired = false;
    let current_start = (debt.grant.start.generation, debt.grant.start.iteration);
    state.debts.retain(|old| {
        let refused = old.author == debt.author
            && old.epoch == debt.epoch
            && old.author_membership == debt.author_membership
            && (old.reader_membership != debt.reader_membership || old.grant != debt.grant)
            && (old.upper.at.generation, old.upper.at.iteration) < current_start;
        retired |= refused;
        !refused
    });
    let same = |old: &AuthorDebt| same_author_basis(old, &debt);
    for old in &state.debts {
        if same(old) && old.upper.at == debt.upper.at && old.upper.hash != debt.upper.hash {
            return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
        }
        if same(old) {
            if let (AuthorLower::Cached { point: a }, AuthorLower::Cached { point: b }) =
                (old.lower, debt.lower)
            {
                if a.at == b.at && a.hash != b.hash {
                    return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
                }
            }
            let covers_lower = old.lower.at() < debt.lower.at()
                || (old.lower.at() == debt.lower.at()
                    && (matches!(old.lower, AuthorLower::GrantFloor { .. })
                        || matches!(debt.lower, AuthorLower::Cached { .. })));
            if covers_lower && old.upper.at >= debt.upper.at {
                if retired {
                    save_debts(batch, sek, room, &mut state)?;
                }
                return Ok((retired, retired));
            }
        }
    }
    if state
        .debts
        .iter()
        .filter(|old| old.author == debt.author)
        .count()
        >= MAX_AUTHOR_INTERVALS
    {
        if let Some(old) = state.debts.iter_mut().find(|old| same(old)) {
            union_author_debt(old, debt)?;
            save_debts(batch, sek, room, &mut state)?;
            return Ok((true, retired));
        }
        if !compact_author_debts(&mut state, Some(debt.author), None)? {
            return Err(Error::StreamRefused(
                "private Session recovery debt capacity",
            ));
        }
    }
    if state.debts.len() >= MAX_AUTHOR_DEBTS && !compact_author_debts(&mut state, None, None)? {
        return Err(Error::StreamRefused(
            "private Session recovery debt capacity",
        ));
    }
    state.debts.push(debt);
    save_debts(batch, sek, room, &mut state)?;
    Ok((true, retired))
}

#[cfg(not(feature = "authority-candidate"))]
pub(super) fn split_author_debt(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    expected_revision: u64,
    debt: AuthorDebt,
    at: AuthorPoint,
) -> Result<bool> {
    let mut state = read_debts_in(batch, sek, room)?;
    if state.revision != expected_revision
        || at.at < debt.lower.at()
        || (at.at == debt.lower.at() && matches!(debt.lower, AuthorLower::Cached { .. }))
        || at.at >= debt.upper.at
    {
        return Err(Error::StreamRefused(
            "private Session recovery debt changed",
        ));
    }
    if state
        .debts
        .iter()
        .filter(|item| item.author == debt.author)
        .count()
        >= MAX_AUTHOR_INTERVALS
        && !compact_author_debts(&mut state, Some(debt.author), Some(debt))?
    {
        return Err(Error::StreamRefused(
            "private Session recovery debt capacity",
        ));
    }
    if state.debts.len() >= MAX_AUTHOR_DEBTS && !compact_author_debts(&mut state, None, Some(debt))?
    {
        return Err(Error::StreamRefused(
            "private Session recovery debt capacity",
        ));
    }
    let index = state
        .debts
        .iter()
        .position(|item| *item == debt)
        .ok_or(Error::StreamRefused(
            "private Session recovery debt changed",
        ))?;
    state.debts[index].lower = AuthorLower::Cached { point: at };
    state.debts[index].probe = None;
    state.debts.push(AuthorDebt {
        upper: at,
        probe: None,
        ..debt
    });
    save_debts(batch, sek, room, &mut state)?;
    Ok(true)
}

#[cfg(not(feature = "authority-candidate"))]
pub(super) fn probe_author_debt(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    expected_revision: u64,
    debt: AuthorDebt,
    probe: Option<AuthorPoint>,
) -> Result<bool> {
    let mut state = read_debts_in(batch, sek, room)?;
    if state.revision != expected_revision {
        return Err(Error::StreamRefused(
            "private Session recovery debt changed",
        ));
    }
    let index = state
        .debts
        .iter()
        .position(|item| *item == debt)
        .ok_or(Error::StreamRefused(
            "private Session recovery debt changed",
        ))?;
    if let Some(point) = probe {
        let previous = debt.probe.map_or(debt.upper.at, |old| old.at);
        if point.at.epoch != debt.epoch || point.at <= debt.lower.at() || point.at >= previous {
            return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
        }
    }
    state.debts[index].probe = probe;
    save_debts(batch, sek, room, &mut state)?;
    Ok(true)
}

#[cfg(not(feature = "authority-candidate"))]
pub(super) fn advance_author_debt(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    expected_revision: u64,
    debt: AuthorDebt,
    upper: Option<AuthorPoint>,
) -> Result<bool> {
    let mut state = read_debts_in(batch, sek, room)?;
    if state.revision != expected_revision {
        return Err(Error::StreamRefused(
            "private Session recovery debt changed",
        ));
    }
    let at = state
        .debts
        .iter()
        .position(|item| *item == debt)
        .ok_or(Error::StreamRefused(
            "private Session recovery debt changed",
        ))?;
    if let Some(upper) = upper {
        if upper.at >= debt.upper.at || upper.at < debt.lower.at() {
            return Err(Error::StreamRefused(DEBT_UNAVAILABLE));
        }
        state.debts[at].upper = upper;
        state.debts[at].probe = None;
    } else {
        state.debts.remove(at);
    }
    save_debts(batch, sek, room, &mut state)?;
    Ok(true)
}

fn parse(bytes: &[u8]) -> Result<State> {
    let state: State = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if state.version != 1
        || state.next_audit < AUDIT_BASE
        || state.gaps.len() > MAX_GAPS
        || state.boundaries.len() > super::AUTHORS_HARD_LIMIT
    {
        return Err(bad());
    }
    for (i, boundary) in state.boundaries.iter().enumerate() {
        if boundary.order > state.revision
            || boundary.examined.is_some_and(|at| at > boundary.after)
            || state.boundaries[..i]
                .iter()
                .any(|old| old.scope.donor == boundary.scope.donor)
        {
            return Err(bad());
        }
    }
    for (i, gap) in state.gaps.iter().enumerate() {
        if gap.lo == 0
            || gap.lo > gap.hi
            || gap.examined < gap.lo - 1
            || gap.examined >= gap.hi
            || gap.reason.len() > MAX_REASON
            || gap.positions.len() > 32
            || state.gaps[..i]
                .iter()
                .any(|old| old.selector == gap.selector)
            || gap.generation > state.revision
        {
            return Err(bad());
        }
        match gap.chunk {
            Some(bounds)
                if bounds.head == gap.scope.incarnation
                    && bounds.lo == gap.examined + 1
                    && bounds.lo <= bounds.hi
                    && bounds.hi <= gap.hi
                    && bounds.hi - bounds.lo < 32
                    && bounds.entries == (bounds.hi - bounds.lo + 1) as usize
                    && gap.positions.iter().enumerate().all(|(at, locator)| {
                        locator.id >= bounds.lo
                            && locator.id <= bounds.hi
                            && (at == 0 || gap.positions[at - 1].id < locator.id)
                    })
                    && (gap.inventory_done || gap.positions.is_empty()) => {}
            None if gap.positions.is_empty() && !gap.inventory_done => {}
            _ => return Err(bad()),
        }
    }
    Ok(state)
}

fn read_snapshot(snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<State> {
    let state = snapshot
        .get_segment_bounded(room, SegmentKind::KeyMaterial, CHECKPOINT, MAX_BYTES)?
        .map(|sealed| {
            parse(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                CHECKPOINT,
                &sealed,
            )?)
        })
        .transpose()?
        .unwrap_or_default();
    if state.revision != revision(snapshot, sek, room)? {
        return Err(bad());
    }
    Ok(state)
}

fn read_batch(batch: &Batch<'_>, sek: &Sek, room: &Digest32) -> Result<State> {
    let state: State = batch
        .get_segment_bounded(room, SegmentKind::KeyMaterial, CHECKPOINT, MAX_BYTES)?
        .map(|sealed| {
            parse(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                CHECKPOINT,
                &sealed,
            )?)
        })
        .transpose()?
        .unwrap_or_default();
    let revision = batch
        .get_segment_bounded(room, SegmentKind::KeyMaterial, REVISION, 32)?
        .map(|sealed| {
            decode_revision(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                REVISION,
                &sealed,
            )?)
        })
        .transpose()?
        .unwrap_or(0);
    if state.revision != revision {
        return Err(bad());
    }
    Ok(state)
}

fn save(batch: &mut Batch<'_>, sek: &Sek, room: &Digest32, mut state: State) -> Result<()> {
    state.revision = state.revision.checked_add(1).ok_or_else(bad)?;
    let bytes = serde_json::to_vec(&state).map_err(|_| bad())?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::SizeLimitExceeded("private Session gap checkpoint"));
    }
    let sealed = seal_segment(sek, SegmentKind::KeyMaterial, CHECKPOINT, &bytes)?;
    batch.put_segment(room, SegmentKind::KeyMaterial, CHECKPOINT, &sealed)?;
    let mut e = Encoder::new();
    e.array(2).uint(1).uint(state.revision);
    let sealed = seal_segment(sek, SegmentKind::KeyMaterial, REVISION, &e.finish())?;
    batch.put_segment(room, SegmentKind::KeyMaterial, REVISION, &sealed)
}

pub(crate) fn snapshot(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    access: ReadAccess,
) -> Result<SessionGapSnapshot> {
    if !access.remote_drive {
        return Ok(SessionGapSnapshot {
            revision: revision(snapshot, sek, room)?,
            status: SessionGapStatus::UnknownCoverage,
        });
    }
    let state = read_snapshot(snapshot, sek, room)?;
    let status = if let Some(gap) = state.gaps.iter().min_by_key(|gap| {
        if gap.scope.instance != access.instance || gap.scope.grant != access.grant {
            0
        } else {
            match gap.phase {
                Phase::Unavailable => 0,
                Phase::Blocked => 1,
                Phase::Recoverable => 2,
                Phase::Recovering => 3,
            }
        }
    }) {
        if gap.scope.instance != access.instance || gap.scope.grant != access.grant {
            SessionGapStatus::Unavailable {
                selector: gap.selector,
                reason: "The original donor or Drive authority changed; this old interval was not recovered".into(),
            }
        } else {
            match gap.phase {
                Phase::Recoverable => SessionGapStatus::Recoverable {
                    selector: gap.selector,
                },
                // A saved recovery may be interrupted. Its selector remains explicitly resumable.
                Phase::Recovering => SessionGapStatus::Recovering {
                    selector: gap.selector,
                },
                Phase::Blocked => SessionGapStatus::Blocked {
                    selector: gap.selector,
                    reason: gap.reason.clone(),
                },
                Phase::Unavailable => SessionGapStatus::Unavailable {
                    selector: gap.selector,
                    reason: gap.reason.clone(),
                },
            }
        }
    } else if let Some(boundary) = state
        .boundaries
        .iter()
        .filter(|boundary| {
            boundary.scope.instance == access.instance && boundary.scope.grant == access.grant
        })
        .max_by_key(|boundary| boundary.order)
    {
        if boundary.examined == Some(boundary.after) {
            SessionGapStatus::ExaminedAtCurrentAuthority {
                donor: boundary.scope.donor,
                incarnation: boundary.scope.incarnation,
                through: boundary.after,
            }
        } else {
            SessionGapStatus::FollowingFromBoundary {
                donor: boundary.scope.donor,
                incarnation: boundary.scope.incarnation,
                after: boundary.after,
            }
        }
    } else {
        SessionGapStatus::UnknownCoverage
    };
    Ok(SessionGapSnapshot {
        revision: state.revision,
        status,
    })
}

pub(super) fn scope(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    selector: [u8; 16],
) -> Result<Scope> {
    read_snapshot(snapshot, sek, room)?
        .gaps
        .into_iter()
        .find(|gap| gap.selector == selector)
        .map(|gap| gap.scope)
        .ok_or(Error::StreamRefused(
            "the saved Session gap is unavailable; refresh its status",
        ))
}

/// Read the original gap identity and scheduling hint without attributing its interval.
pub(super) fn author_recovery(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    selector: [u8; 16],
) -> Result<(Scope, GapRequest, Option<Digest32>)> {
    let state = read_snapshot(snapshot, sek, room)?;
    let gap = state
        .gaps
        .iter()
        .find(|gap| gap.selector == selector)
        .ok_or(Error::StreamRefused(CHANGED))?;
    Ok((
        gap.scope,
        GapRequest {
            selector,
            generation: gap.generation,
            complete: false,
        },
        gap.recovery_after,
    ))
}

pub(super) fn author_recovery_current(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    request: GapRequest,
    instance: [u8; 16],
    donor: Digest32,
    author: Digest32,
) -> Result<()> {
    let state = read_snapshot(snapshot, sek, room)?;
    let gap = state
        .gaps
        .iter()
        .find(|gap| gap.selector == request.selector)
        .ok_or(Error::StreamRefused(CHANGED))?;
    if request.complete
        || gap.generation != request.generation
        || gap.scope.instance != instance
        || gap.scope.donor != donor
        || gap.phase != Phase::Unavailable
        || gap.recovery_after != Some(author)
    {
        return Err(Error::StreamRefused(CHANGED));
    }
    Ok(())
}

pub(super) fn begin_author_recovery_in(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    selector: [u8; 16],
    expected_generation: u64,
    author: Digest32,
    current_instance: [u8; 16],
) -> Result<GapRequest> {
    let mut state = read_batch(batch, sek, room)?;
    let generation = state.revision.checked_add(1).ok_or_else(bad)?;
    let gap = state
        .gaps
        .iter_mut()
        .find(|gap| gap.selector == selector)
        .ok_or(Error::StreamRefused(CHANGED))?;
    if gap.generation != expected_generation || gap.scope.instance != current_instance {
        return Err(Error::StreamRefused(CHANGED));
    }
    gap.generation = generation;
    gap.recovery_after = Some(author);
    gap.phase = Phase::Unavailable;
    gap.reason =
        "An author page was selected; coverage of the original discontinuity remains unknown."
            .into();
    let request = GapRequest {
        selector,
        generation,
        complete: false,
    };
    save(batch, sek, room, state)?;
    Ok(request)
}

pub(super) fn finish_author_recovery_in(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    request: GapRequest,
    author: Digest32,
    current_instance: [u8; 16],
    reason: &str,
) -> Result<bool> {
    let mut state = read_batch(batch, sek, room)?;
    let generation = state.revision.checked_add(1).ok_or_else(bad)?;
    let Some(gap) = state
        .gaps
        .iter_mut()
        .find(|gap| gap.selector == request.selector)
    else {
        return Ok(false);
    };
    if request.complete
        || gap.generation != request.generation
        || gap.scope.instance != current_instance
        || gap.phase != Phase::Unavailable
        || gap.recovery_after != Some(author)
    {
        return Ok(false);
    }
    gap.generation = generation;
    gap.reason = reason.chars().take(MAX_REASON / 4).collect();
    save(batch, sek, room, state)?;
    Ok(true)
}

pub(super) fn pause_in(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    selector: [u8; 16],
    generation: Option<u64>,
    reason: &str,
    unavailable: bool,
) -> Result<bool> {
    let mut state = read_batch(batch, sek, room)?;
    let Some(gap) = state.gaps.iter_mut().find(|gap| gap.selector == selector) else {
        // A matching final native checkpoint may already have completed this selector.
        return Ok(false);
    };
    if generation.is_some_and(|expected| expected != gap.generation) {
        return Err(Error::StreamRefused(CHANGED));
    }
    gap.generation = state.revision.checked_add(1).ok_or_else(bad)?;
    gap.phase = if unavailable || gap.phase == Phase::Unavailable {
        Phase::Unavailable
    } else {
        Phase::Blocked
    };
    gap.reason = reason.chars().take(MAX_REASON / 4).collect();
    save(batch, sek, room, state)?;
    Ok(true)
}

pub(super) fn acknowledge_in(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    selector: [u8; 16],
    authority_changed: bool,
) -> Result<()> {
    let mut state = read_batch(batch, sek, room)?;
    let at = state
        .gaps
        .iter()
        .position(|gap| gap.selector == selector)
        .ok_or(Error::StreamRefused(
            "the saved Session gap notice is unavailable; refresh its status",
        ))?;
    if state.gaps[at].phase != Phase::Unavailable && !authority_changed {
        return Err(Error::StreamRefused("only an unavailable old-scope notice can be acknowledged; a recoverable interval is still owed"));
    }
    if authority_changed {
        state.gaps[at].phase = Phase::Unavailable;
        state.gaps[at].reason =
            "The original donor or Drive authority changed; this interval was not recovered".into();
    }
    let id = state.next_audit;
    state.next_audit = id.checked_add(1).ok_or_else(bad)?;
    if batch
        .get_segment_bounded(room, SegmentKind::KeyMaterial, id, MAX_BYTES)?
        .is_some()
    {
        return Err(bad());
    }
    let bytes = serde_json::to_vec(&(1u8, &state.gaps[at])).map_err(|_| bad())?;
    let sealed = seal_segment(sek, SegmentKind::KeyMaterial, id, &bytes)?;
    batch.put_segment(room, SegmentKind::KeyMaterial, id, &sealed)?;
    state.gaps.remove(at);
    save(batch, sek, room, state)
}

fn decode_revision(bytes: &[u8]) -> Result<u64> {
    let mut d = Decoder::new(bytes);
    if d.array()? != 2 || d.uint()? != 1 {
        return Err(bad());
    }
    let revision = d.uint()?;
    d.finish()?;
    Ok(revision)
}

/// Cheap same-view continuation fence; never deserialize the bounded plan for every row.
pub(crate) fn revision(snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<u64> {
    snapshot
        .get_segment_bounded(room, SegmentKind::KeyMaterial, REVISION, 32)?
        .map(|sealed| {
            decode_revision(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                REVISION,
                &sealed,
            )?)
        })
        .transpose()
        .map(|revision| revision.unwrap_or(0))
}
