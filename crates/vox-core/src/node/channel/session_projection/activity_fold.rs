//! Activity-specific derived indexes (ADR-056 D-1): every fact enters and leaves them as one
//! exact change. Ranks and byte prefixes are summed from counted trees, and what a removal
//! needs is kept per dependency scope, so after any change the index is the index of the
//! surviving facts. A pass (D-2) is left only for a change of stored form and for repair.

use super::activity_index::{arrival_key, hash_key, ordered_key, Fact, Kind};
use super::activity_state::{ActivityTree as T, Roots};
use super::storage::{Read, Tree, Write};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::node::store::Store;

/// Facts a pass covers in one step; the step then gives the room's write back (D-3.1).
const STEP: usize = 32;
/// Rows a scope's repair changes in one step (D-1.2): a change that reaches more rows of its
/// scope is carried over steps, its position kept, the index said to be catching up meanwhile.
const REPAIR_STEP: usize = 64;

fn bad() -> Error {
    Error::MalformedAtRest("Session activity derived index")
}
fn fact(index: &Write<'_, '_>, id: u64) -> Result<Fact> {
    let descriptor = index
        .find(Tree::ActivityFacts, &arrival_key(id))?
        .ok_or_else(bad)?;
    let fact = Fact::read(&index.descriptor(descriptor)?)?;
    if fact.arrival != id {
        return Err(bad());
    }
    Ok(fact)
}
fn arrival(index: &Write<'_, '_>, key: &[u8; 64]) -> Result<u64> {
    let mut locator = *key;
    locator[..32].fill(0);
    index.find(Tree::ActivityCreated, &locator)?.ok_or_else(bad)
}
fn within(key: &[u8; 64], scope: &Digest32) -> bool {
    key[..32] == scope[..]
}
pub(super) fn authored_reference(fact: &Fact, reference: &Digest32) -> Digest32 {
    sha256_concat(&[
        b"vox/session-activity/authored-ref/v1",
        &fact.author,
        reference,
    ])
}

/// Only one-shot native observations have an existing occurrence identity shared
/// by every signed part: the native reference and snapshot branch. Ingress may
/// interleave sequence numbers between admission batches; neither sequence spans
/// nor timestamps identify a multipart occurrence.
fn multipart_scope(f: &Fact, group: Digest32) -> Option<(Digest32, bool)> {
    let (number, total) = f.part?;
    if number == 0
        || total == 0
        || number > total
        || total > crate::node::session_ingress::MAX_BATCH_ITEMS as u64
    {
        return None;
    }
    let Some(branch) = f
        .omp_branch
        .filter(|_| matches!(f.kind, Kind::OmpTool | Kind::OmpDisclosure) && f.reference.is_some())
    else {
        // Generic/legacy reused references retain their existing strict behavior.
        return Some((group, false));
    };
    Some((
        sha256_concat(&[
            b"vox/session-activity/native-once-parts/v1",
            &group,
            &branch,
        ]),
        true,
    ))
}

// ---- what each fact is a member of --------------------------------------------------------

fn request(f: &Fact) -> bool {
    matches!(f.kind, Kind::Approval | Kind::Question)
}
/// The latest-only key an outcome belongs to.
fn outcome_scope(f: &Fact) -> Option<Digest32> {
    f.part_group?;
    matches!(
        f.kind,
        Kind::ToolDone | Kind::Resolved | Kind::DriveResult | Kind::OmpMessageUpdate
    )
    .then(|| f.outcome_reference().map(|r| authored_reference(f, &r)))
    .flatten()
}
/// OMP progress replaces the outcomes before it; the sealed history stays.
fn replaces(f: &Fact) -> bool {
    f.latest_only && f.part.is_none_or(|(part, _)| part == 1)
}
/// The request scope: a request occurrence, its resolutions and its parts.
fn request_scope(f: &Fact) -> Option<Digest32> {
    (request(f) || f.kind == Kind::Resolved)
        .then(|| f.outcome_reference().map(|r| authored_reference(f, &r)))
        .flatten()
}
fn drive_reference(f: &Fact) -> Option<Digest32> {
    f.part_group?;
    (f.kind == Kind::Drive).then_some(f.reference).flatten()
}
fn failed_reference(f: &Fact) -> Option<Digest32> {
    f.part_group?;
    (f.kind == Kind::DriveResult && !f.succeeded)
        .then_some(f.reference)
        .flatten()
}
/// Shown on the page as a line of its own or as part of one, whatever precedes it.
fn shown_kind(f: &Fact) -> bool {
    f.part_group.is_some()
        && match f.kind {
            Kind::ToolDone | Kind::Resolved | Kind::OmpMessageUpdate => false,
            Kind::Drive => f.direct_action,
            Kind::DriveResult => !f.succeeded,
            _ => true,
        }
}
/// A drive result that a drive of its reference precedes is folded into that drive.
fn driven(index: &Write<'_, '_>, f: &Fact) -> Result<bool> {
    let Some(reference) = f.reference.filter(|_| f.kind == Kind::DriveResult) else {
        return Ok(false);
    };
    Ok(index
        .activity_previous(T::Drives, Some(f.ordered_key(&reference)))?
        .is_some_and(|(key, _)| within(&key, &reference)))
}
fn eligible(index: &Write<'_, '_>, f: &Fact) -> Result<bool> {
    Ok(shown_kind(f) && !driven(index, f)?)
}

// ---- joins: which origin a part belongs to ------------------------------------------------

#[derive(Clone, Copy)]
enum Join {
    /// Recorded display order, for what is shown.
    Shown { stable: bool },
    /// Created order, for the waiting requests.
    Pending,
}
struct Scope {
    tree: T,
    key: Digest32,
    join: Join,
}
fn shown_scope(f: &Fact) -> Option<Scope> {
    let (key, stable) = multipart_scope(f, f.part_group?)?;
    Some(Scope {
        tree: T::Multipart,
        key,
        join: Join::Shown { stable },
    })
}
fn pending_scope(f: &Fact) -> Option<Scope> {
    f.outcome_reference()?;
    f.part?;
    request(f).then_some(Scope {
        tree: T::PendingJoin,
        key: f.part_group?,
        join: Join::Pending,
    })
}
impl Scope {
    fn member(&self, f: &Fact) -> [u8; 64] {
        f.ordered_key(&self.key)
    }
    /// The origin `f` joins when `open` is the origin open before it; 0 is its own.
    fn decide(&self, f: &Fact, open: Option<u64>) -> Result<u64> {
        let (i, _) = f.part.ok_or_else(bad)?;
        let joins = match self.join {
            Join::Shown { stable } => stable || i > 1,
            Join::Pending => i > 1,
        };
        Ok(open.filter(|_| joins).unwrap_or(0))
    }
    /// The origin open after `f`, given the origin `f` joined (0: its own).
    fn after(&self, f: &Fact, origin: u64) -> Result<Option<u64>> {
        let (i, n) = f.part.ok_or_else(bad)?;
        Ok(match (self.join, origin) {
            (Join::Shown { stable }, 0) => (stable || i < n).then_some(f.arrival),
            (Join::Shown { stable }, origin) => (stable || i < n).then_some(origin),
            (Join::Pending, 0) => (n > 1).then_some(f.arrival),
            (Join::Pending, origin) => (i < n).then_some(origin),
        })
    }
    /// What `f` joined to `origin` (0: its own) shows: a line, a part of a line, or a request.
    fn place(&self, index: &mut Write<'_, '_>, f: &Fact, origin: u64, on: bool) -> Result<()> {
        match (self.join, origin) {
            (Join::Shown { .. }, 0) => index.activity_set(
                T::Visible,
                f.ordered_key(&super::activity_index::visible_group(f)),
                on.then_some(0),
            ),
            (Join::Shown { .. }, origin) => index.activity_set(
                T::Parts,
                f.ordered_key(&parts_of(origin)),
                on.then_some(f.bytes),
            ),
            (Join::Pending, 0) => waiting_request(index, f, on),
            (Join::Pending, _) => Ok(()),
        }
    }
    fn open_before(&self, index: &Write<'_, '_>, key: [u8; 64]) -> Result<Option<u64>> {
        let Some((before, origin)) = index
            .activity_previous(self.tree, Some(key))?
            .filter(|(before, _)| within(before, &self.key))
        else {
            return Ok(None);
        };
        self.after(&fact(index, arrival(index, &before)?)?, origin)
    }
    fn repair(&self) -> u8 {
        match self.join {
            Join::Shown { stable: false } => Repair::SHOWN,
            Join::Shown { stable: true } => Repair::STABLE,
            Join::Pending => Repair::PENDING,
        }
    }
    /// After `key`, each member takes the origin now open before it, until one keeps the origin
    /// it had: from there on nothing changes. At most `budget` members change; the position to
    /// go on from is returned when more may.
    fn rejoin(
        &self,
        index: &mut Write<'_, '_>,
        mut key: [u8; 64],
        budget: &mut usize,
    ) -> Result<Option<[u8; 64]>> {
        while let Some((next, old)) = index
            .activity_next(self.tree, Some(key))?
            .filter(|(next, _)| within(next, &self.key))
        {
            if *budget == 0 {
                return Ok(Some(key));
            }
            let member = fact(index, arrival(index, &next)?)?;
            let new = self.decide(&member, self.open_before(index, next)?)?;
            if new == old {
                break;
            }
            self.place(index, &member, old, false)?;
            self.place(index, &member, new, true)?;
            index.activity_set(self.tree, next, Some(new))?;
            *budget -= 1;
            key = next;
        }
        Ok(None)
    }
    /// `f` takes its place; the members after it are rejoined by the repair of this scope.
    fn insert(&self, index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
        let key = self.member(f);
        let origin = self.decide(f, self.open_before(index, key)?)?;
        index.activity_set(self.tree, key, Some(origin))?;
        self.place(index, f, origin, true)?;
        queue(index, key, self.repair())
    }
    /// `f` leaves; the parts it held go, by the repair of this scope, to the origin that now
    /// precedes them.
    fn remove(&self, index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
        let key = self.member(f);
        let Some(origin) = index.activity_find(self.tree, &key)? else {
            return Ok(());
        };
        self.place(index, f, origin, false)?;
        index.activity_set(self.tree, key, None)?;
        queue(index, key, self.repair())
    }
}

/// The parts an origin holds are keyed by the origin's arrival, so a part whose origin is gone
/// can still be moved by a later repair step.
pub(super) fn parts_of(origin: u64) -> Digest32 {
    let mut group = [0; 32];
    group[..8].copy_from_slice(&origin.to_be_bytes());
    group
}

// ---- repairs of a scope carried over steps (D-1.2, D-3.1) ---------------------------------

/// A repair retains its exact selector position, including every tie-breaker byte.
/// The value is a bit set of repair kinds owed at that position.
struct Repair;
impl Repair {
    const RESULTS: u8 = 1;
    const REQUESTS: u8 = 2;
    const SHOWN: u8 = 3;
    const PENDING: u8 = 4;
    const STABLE: u8 = 5;
}
fn queue(index: &mut Write<'_, '_>, position: [u8; 64], kind: u8) -> Result<()> {
    let kinds = index.activity_find(T::Repairs, &position)?.unwrap_or(0);
    index.activity_set(T::Repairs, position, Some(kinds | (1 << kind)))
}
/// Whether `f` is shown now, as a line or as a part of one.
fn shown(index: &Write<'_, '_>, f: &Fact) -> Result<bool> {
    Ok(match shown_scope(f) {
        Some(scope) => index.activity_find(scope.tree, &scope.member(f))?.is_some(),
        None => index
            .activity_find(
                T::Visible,
                &f.ordered_key(&super::activity_index::visible_group(f)),
            )?
            .is_some(),
    })
}
/// Takes the repairs a step's budget allows. True when repairs remain.
fn repair(index: &mut Write<'_, '_>) -> Result<bool> {
    let mut budget = REPAIR_STEP;
    while budget > 0 {
        let Some((position, kinds)) = index.activity_next(T::Repairs, None)? else {
            return Ok(false);
        };
        if kinds == 0 || kinds & !0b11_1110 != 0 {
            return Err(bad());
        }
        let kind = kinds.trailing_zeros() as u8;
        let remaining = kinds & !(1 << kind);
        index.activity_set(T::Repairs, position, (remaining != 0).then_some(remaining))?;
        let mut scope = [0; 32];
        scope.copy_from_slice(&position[..32]);
        let rest = match kind {
            Repair::RESULTS => {
                // Each failed result after the drive that came or went is shown on its own
                // exactly when no surviving drive precedes it.
                let mut at = position;
                let mut rest = None;
                while let Some((key, result)) = index
                    .activity_next(T::FailedResults, Some(at))?
                    .filter(|(key, _)| within(key, &scope))
                {
                    if budget == 0 {
                        rest = Some(at);
                        break;
                    }
                    let r = fact(index, result)?;
                    let want = eligible(index, &r)?;
                    if shown(index, &r)? != want {
                        show(index, &r, want)?;
                    }
                    budget -= 1;
                    at = key;
                }
                rest
            }
            Repair::REQUESTS => {
                // The scope's first resolution came or its last went: its requests wait or not.
                let mut at = position;
                let mut rest = None;
                while let Some((key, arrival)) = index
                    .activity_next(T::Requests, Some(at))?
                    .filter(|(key, _)| within(key, &scope))
                {
                    if budget == 0 {
                        rest = Some(at);
                        break;
                    }
                    let r = fact(index, arrival)?;
                    if request(&r) {
                        raw_waiting(index, &r, true)?;
                        if origin_of_request(index, &r)? {
                            waiting_request(index, &r, true)?;
                        }
                    }
                    budget -= 1;
                    at = key;
                }
                rest
            }
            Repair::SHOWN | Repair::STABLE | Repair::PENDING => Scope {
                tree: if kind == Repair::PENDING {
                    T::PendingJoin
                } else {
                    T::Multipart
                },
                key: scope,
                join: match kind {
                    Repair::PENDING => Join::Pending,
                    _ => Join::Shown {
                        stable: kind == Repair::STABLE,
                    },
                },
            }
            .rejoin(index, position, &mut budget)?,
            _ => return Err(bad()),
        };
        // A step that changed nothing still counts, so one step is bounded.
        budget = budget.saturating_sub(1);
        if let Some(rest) = rest {
            queue(index, rest, kind)?;
        }
    }
    Ok(index.activity_next(T::Repairs, None)?.is_some())
}

// ---- requests -----------------------------------------------------------------------------

fn unresolved(index: &Write<'_, '_>, scope: &Digest32) -> Result<bool> {
    Ok(index
        .activity_find(T::Resolutions, &hash_key(scope))?
        .is_none())
}
/// A request origin waits while it is answerable and nothing resolved its occurrence.
fn waiting_request(index: &mut Write<'_, '_>, f: &Fact, on: bool) -> Result<()> {
    let scope = request_scope(f).ok_or_else(bad)?;
    let want = on && f.answerable && unresolved(index, &scope)?;
    let key = arrival_key(f.arrival);
    if index.activity_find(T::RoomPending, &key)?.is_some() == want {
        return Ok(());
    }
    index.activity_set(T::RoomPending, key, want.then_some(f.arrival))?;
    let group = hash_key(&f.group());
    let old = index.activity_find(T::PendingCount, &group)?.unwrap_or(0);
    let new = if want {
        old.checked_add(1)
    } else {
        old.checked_sub(1)
    }
    .ok_or_else(bad)?;
    index.activity_set(T::PendingCount, group, (new != 0).then_some(new))?;
    if !index.activity_is_working() {
        super::waiting::changed(index, f, old, new)?;
    }
    Ok(())
}
/// Every answerable request part waits on the raw request page until its occurrence is resolved.
fn raw_waiting(index: &mut Write<'_, '_>, f: &Fact, on: bool) -> Result<()> {
    let scope = request_scope(f).ok_or_else(bad)?;
    let want = on && f.answerable && unresolved(index, &scope)?;
    index.activity_set(T::RawPending, f.ordered_key(&f.group()), want.then_some(0))
}
fn origin_of_request(index: &Write<'_, '_>, f: &Fact) -> Result<bool> {
    Ok(match pending_scope(f) {
        Some(scope) => index.activity_find(scope.tree, &scope.member(f))? == Some(0),
        None => true,
    })
}
// ---- drives -------------------------------------------------------------------------------

fn show(index: &mut Write<'_, '_>, f: &Fact, on: bool) -> Result<()> {
    match shown_scope(f) {
        Some(scope) if on => scope.insert(index, f),
        Some(scope) => scope.remove(index, f),
        None => index.activity_set(
            T::Visible,
            f.ordered_key(&super::activity_index::visible_group(f)),
            on.then_some(0),
        ),
    }
}

// ---- one fact in, one fact out ------------------------------------------------------------

/// Folds `f` into the trees the writer points at, at its place in every order.
fn add(index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
    let at = f.arrival;
    let group = f.group();
    let locator = f.ordered_key(&[0; 32]);
    if let Some(other) = index.find(Tree::ActivityCreated, &locator)? {
        if fact(index, other)?.hash != f.hash {
            return Err(Error::MalformedAtRest(
                "Session activity ordering hash collision",
            ));
        }
    } else {
        if !index.activity_is_working()
            && index
                .previous(
                    Tree::ActivityCreated,
                    Some(ordered_key(&[0; 32], &[255; 32])),
                )?
                .is_some_and(|(newest, _)| newest[..32] == [0; 32] && locator < newest)
        {
            // An older authored position opened after a plan: continuations refresh.
            index.header.activity.bump()?;
        }
        index.set(Tree::ActivityCreated, locator, Some(at))?;
    }
    // Reuse the unused raw-created slot; old selectors do not consult it. A migration
    // replaces one raw locator per copied fact, in the same transaction as the copy.
    index.set(Tree::ActivityCreated, f.created_key(), None)?;
    index.activity_set(T::Raw, f.ordered_key(&group), Some(0))?;
    index.activity_set(T::All, f.ordered_key(&f.author), Some(0))?;
    if f.file_out {
        index.activity_set(T::Files, f.ordered_key(&f.author), Some(0))?;
    }
    if f.kind == Kind::OmpReset && f.omp_branch.is_some() {
        index.activity_set(T::OmpResets, f.ordered_key(&group), Some(at))?;
    }
    if let Some(scope) = outcome_scope(f) {
        index.activity_set(T::Outcomes, f.ordered_key(&scope), Some(f.bytes))?;
        if replaces(f) {
            index.activity_set(T::OutcomeResets, f.ordered_key(&scope), Some(at))?;
        }
    }
    if let Some(reference) = f.reference.filter(|_| f.part_group.is_some()) {
        if request(f) || f.kind == Kind::Resolved {
            let refs = authored_reference(f, &reference);
            index.activity_set(T::RequestRefs, f.ordered_key(&refs), Some(0))?;
        }
    }
    if let Some(scope) = request_scope(f) {
        index.activity_set(T::Requests, f.ordered_key(&scope), Some(at))?;
        if f.kind == Kind::Resolved {
            let key = hash_key(&scope);
            let n = index
                .activity_find(T::Resolutions, &key)?
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(bad)?;
            index.activity_set(T::Resolutions, key, Some(n))?;
            if n == 1 {
                queue(index, hash_key(&scope), Repair::REQUESTS)?;
            }
        } else {
            raw_waiting(index, f, true)?;
            match pending_scope(f) {
                Some(join) => join.insert(index, f)?,
                None => waiting_request(index, f, true)?,
            }
        }
    }
    if let Some(reference) = drive_reference(f) {
        index.activity_set(T::Drives, f.ordered_key(&reference), Some(at))?;
        queue(index, f.ordered_key(&reference), Repair::RESULTS)?;
    }
    if let Some(reference) = failed_reference(f) {
        index.activity_set(T::FailedResults, f.ordered_key(&reference), Some(at))?;
    }
    if eligible(index, f)? {
        show(index, f, true)?;
    }
    Ok(())
}

/// Takes `f` out of the trees the writer points at; they are then the fold of what survives.
fn remove(index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
    let group = f.group();
    // What is shown now, not what should be: a repair of its scope may still be owed.
    if shown(index, f)? {
        show(index, f, false)?;
    }
    if let Some(reference) = failed_reference(f) {
        index.activity_set(T::FailedResults, f.ordered_key(&reference), None)?;
    }
    if let Some(reference) = drive_reference(f) {
        index.activity_set(T::Drives, f.ordered_key(&reference), None)?;
        queue(index, f.ordered_key(&reference), Repair::RESULTS)?;
    }
    if let Some(scope) = request_scope(f) {
        index.activity_set(T::Requests, f.ordered_key(&scope), None)?;
        if f.kind == Kind::Resolved {
            let key = hash_key(&scope);
            let n = index
                .activity_find(T::Resolutions, &key)?
                .unwrap_or(0)
                .checked_sub(1)
                .ok_or_else(bad)?;
            index.activity_set(T::Resolutions, key, (n != 0).then_some(n))?;
            if n == 0 {
                queue(index, hash_key(&scope), Repair::REQUESTS)?;
            }
        } else {
            match pending_scope(f) {
                Some(join) => join.remove(index, f)?,
                None => waiting_request(index, f, false)?,
            }
            raw_waiting(index, f, false)?;
        }
    }
    if let Some(reference) = f.reference.filter(|_| f.part_group.is_some()) {
        if request(f) || f.kind == Kind::Resolved {
            let refs = authored_reference(f, &reference);
            index.activity_set(T::RequestRefs, f.ordered_key(&refs), None)?;
        }
    }
    if let Some(scope) = outcome_scope(f) {
        index.activity_set(T::Outcomes, f.ordered_key(&scope), None)?;
        if replaces(f) {
            index.activity_set(T::OutcomeResets, f.ordered_key(&scope), None)?;
        }
    }
    if f.kind == Kind::OmpReset && f.omp_branch.is_some() {
        index.activity_set(T::OmpResets, f.ordered_key(&group), None)?;
    }
    index.activity_set(T::Files, f.ordered_key(&f.author), None)?;
    index.activity_set(T::All, f.ordered_key(&f.author), None)?;
    index.activity_set(T::Raw, f.ordered_key(&group), None)
}

/// Called in the Batch that saves `f`'s canonical rows. The published roots take it while no
/// pass is in hand; a pass's copy takes it once the pass has covered its arrival.
pub(super) fn appended(index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
    if index.header.activity.ready() {
        add(index, f)?;
        if f.arrival <= index.header.activity.applied {
            // An insertion before the newest arrival: nothing is rebuilt, and a page planned
            // before it is told to refresh.
            index.header.activity.bump()?;
        } else {
            index.header.activity.applied = f.arrival;
        }
    }
    if index
        .header
        .activity
        .pass
        .as_ref()
        .is_some_and(|pass| f.arrival <= pass.after)
    {
        index.activity_copy(true)?;
        add(index, f)?;
        index.activity_copy(false)?;
    }
    Ok(())
}

/// Called before `f`'s canonical rows are removed, in the same Batch.
pub(super) fn removing(index: &mut Write<'_, '_>, f: &Fact) -> Result<()> {
    if index.header.activity.ready() {
        if multipart_rebuilds_mutant(f) {
            // Mutant: the v0.4.42 behavior, a rebuild from the first arrival with the
            // published roots no longer kept.
            return restart(index);
        }
        remove(index, f)?;
    }
    let Some(pass) = &index.header.activity.pass else {
        return Ok(());
    };
    if f.arrival > pass.after {
        // Left to the pass, which never reaches a fact that is gone.
        return Ok(());
    }
    staging::covered_removal();
    if multipart_rebuilds_mutant(f) {
        return restart(index);
    }
    if crate::node::mp11_mutant(
        "VOX_MUTANT_D56_COPY_SKIPS_REMOVALS",
        "an activity pass's copy keeps the facts removed after it covered them",
    ) {
        return Ok(());
    }
    index.activity_copy(true)?;
    remove(index, f)?;
    index.activity_copy(false)
}

fn multipart_rebuilds_mutant(f: &Fact) -> bool {
    f.part.is_some()
        && crate::node::mp11_mutant(
            "VOX_MUTANT_D56_MULTIPART_REBUILDS",
            "a multipart removal rebuilds the activity index from its first arrival",
        )
}

/// Mutant apparatus only: a pass from the first arrival, the copy in hand discarded and the
/// published roots read as they are until the switch.
fn restart(index: &mut Write<'_, '_>) -> Result<()> {
    if let Some(pass) = index.header.activity.pass.take() {
        index.drop_activity(&Roots::Counted(pass.roots))?;
    }
    index.header.activity.begin_pass();
    index.header.activity.bump()
}

/// One bounded upkeep step (D-3.1): frees roots a switch left, or takes the pass one step
/// further, switching once it has covered every fact. False when there is nothing to do.
pub(super) fn advance_owned(
    store: &Store,
    sek: &crate::atrest::sek::Sek,
    room: &Digest32,
) -> Result<bool> {
    let snapshot = store.snapshot()?;
    let Some(read) = Read::existing(&snapshot, sek, room)? else {
        return Ok(false);
    };
    let begin = staging::repair(store, room, &read.header.activity, true);
    let state = &read.header.activity;
    if state.retired.is_none() && state.pass.is_none() && !begin && !state.repairs_owed() {
        return Ok(false);
    }
    if !begin && state.retired.is_none() && state.pass.is_some() && staging::held(state)? {
        return Ok(false);
    }
    let mut batch = store.batch()?;
    batch.derived();
    let mut index = Write::open(&mut batch, sek, room)?;
    if begin {
        index.header.activity.begin_pass();
    } else if let Some(retired) = index.header.activity.retired.take() {
        index.drop_activity(&retired)?;
    } else if index.header.activity.pass.is_none() {
        repair(&mut index)?;
    } else {
        let mut after = index.header.activity.pass.as_ref().ok_or_else(bad)?.after;
        if staging::hold_switch()?
            && index
                .next(Tree::ActivityFacts, Some(arrival_key(after)))?
                .is_none()
        {
            return Ok(false);
        }
        if after == 0 {
            staging::note("activity pass took its first step".into());
        }
        index.activity_copy(true)?;
        for _ in 0..STEP {
            // The canonical facts in this Batch: each copied source is there as it is copied.
            let Some((_, descriptor)) =
                index.next(Tree::ActivityFacts, Some(arrival_key(after)))?
            else {
                break;
            };
            let f = Fact::read(&index.descriptor(descriptor)?)?;
            let f = super::activity_index::classify_retained_native_tool(
                &snapshot, sek, room, &mut index, descriptor, f,
            )?;
            add(&mut index, &f)?;
            after = f.arrival;
        }
        // The copy's own repairs go on in the same step.
        repair(&mut index)?;
        index.activity_copy(false)?;
        let pass = index.header.activity.pass.as_mut().ok_or_else(bad)?;
        pass.after = after;
        // Switched in this transaction once no fact is left beyond the position, so appends
        // between steps cannot keep a pass from its end.
        let covered = index
            .next(Tree::ActivityFacts, Some(arrival_key(after)))?
            .is_none();
        if covered && !staging::hold_switch()? {
            switch(&mut index)?;
            staging::note(format!(
                "activity pass switched, complete to arrival {after}"
            ));
        }
    }
    index.seal()?;
    batch.commit()?;
    Ok(true)
}

/// Publishes the copy: its roots, the frontier they are complete to, readiness, and the roots
/// it replaces as retired, in one transaction (D-2). The waiting count is counted again.
fn switch(index: &mut Write<'_, '_>) -> Result<()> {
    let state = &mut index.header.activity;
    let pass = state.pass.take().ok_or_else(bad)?;
    let old = std::mem::replace(&mut state.published, Roots::Counted(pass.roots));
    state.retired = Some(old);
    state.applied = pass.after;
    state.bump()?;
    state.waiting.ready = false;
    if let Some(work) = &mut state.waiting.work {
        work.cleanup = true;
    }
    Ok(())
}

/// Test-knob apparatus for the pass journeys (ADR-056 Proofs 1 and 4). The release binary
/// contains none of it.
pub(super) mod staging {
    use super::super::activity_state::ActivityState;
    use crate::error::Result;
    use crate::hash::Digest32;

    #[cfg(feature = "test-knobs")]
    fn spec() -> Option<String> {
        std::fs::read_to_string(std::env::var_os("VOX_TEST_ACTIVITY_PASS_FILE")?).ok()
    }
    #[cfg(feature = "test-knobs")]
    fn said(what: String) {
        static SAID: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        let mut said = SAID
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !said.contains(&what) {
            eprintln!("vox: {what}");
            said.push(what);
        }
    }

    /// `repair` in the file: a repair pass begins once per room, node and process, as if the
    /// published index were found damaged. `take` begins it; otherwise it is only said due.
    pub(in super::super) fn repair(
        store: &crate::node::store::Store,
        room: &Digest32,
        state: &ActivityState,
        take: bool,
    ) -> bool {
        #[cfg(feature = "test-knobs")]
        {
            static BEGUN: std::sync::Mutex<Vec<(Digest32, usize)>> =
                std::sync::Mutex::new(Vec::new());
            let key = (*room, std::ptr::from_ref(store) as usize);
            if !spec().is_some_and(|spec| spec.lines().any(|l| l.trim() == "repair"))
                || state.retired.is_some()
                || state.applied == 0
            {
                return false;
            }
            if state.pass.is_some() {
                // A pass is already in hand (a mutant's rebuild, a migration): the staging
                // asked for is reached.
                if take {
                    said("activity pass begun for repair (in hand)".into());
                }
                return false;
            }
            let mut begun = BEGUN
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if begun.contains(&key) {
                return false;
            }
            if take {
                begun.push(key);
                said(format!("activity pass begun for repair (#{})", begun.len()));
            }
            true
        }
        #[cfg(not(feature = "test-knobs"))]
        {
            let _ = (store, room, state, take);
            false
        }
    }

    /// Said once a process, in a test-knobs build: a milestone of a pass.
    pub(super) fn note(what: String) {
        #[cfg(feature = "test-knobs")]
        said(what);
        #[cfg(not(feature = "test-knobs"))]
        let _ = what;
    }

    /// Said once a process: a removal reached a fact the pass had covered.
    pub(super) fn covered_removal() {
        #[cfg(feature = "test-knobs")]
        if spec().is_some() {
            said("activity pass: a fact it covered was removed".into());
        }
    }

    /// `hold <steps>` in the file: the pass stops after that many steps of this process.
    pub(super) fn held(state: &ActivityState) -> Result<bool> {
        #[cfg(feature = "test-knobs")]
        {
            static STEPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let Some(pass) = &state.pass else {
                return Ok(false);
            };
            let limit = spec().and_then(|spec| {
                spec.lines().find_map(|l| {
                    l.trim()
                        .strip_prefix("hold ")
                        .and_then(|n| n.trim().parse::<u64>().ok())
                })
            });
            if let Some(limit) = limit {
                if STEPS.load(std::sync::atomic::Ordering::Relaxed) >= limit {
                    said(format!("activity pass held at position {}", pass.after));
                    return Ok(true);
                }
            }
            STEPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(false)
        }
        #[cfg(not(feature = "test-knobs"))]
        {
            let _ = state;
            Ok(false)
        }
    }

    /// `hold switch` in the file: the pass covers every fact and does not switch.
    pub(super) fn hold_switch() -> Result<bool> {
        #[cfg(feature = "test-knobs")]
        {
            if spec().is_some_and(|spec| spec.lines().any(|l| l.trim() == "hold switch")) {
                said("activity pass held at the switch".into());
                return Ok(true);
            }
            Ok(false)
        }
        #[cfg(not(feature = "test-knobs"))]
        Ok(false)
    }
}
