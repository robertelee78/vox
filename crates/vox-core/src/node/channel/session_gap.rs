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
