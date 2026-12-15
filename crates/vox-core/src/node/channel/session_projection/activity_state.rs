//! The activity index's publication state (ADR-056). The published roots are changed by each
//! fact's addition and removal; a pass, for a change of stored form or a repair, builds a copy
//! beside them in bounded steps and publishes it by one switch.

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};

/// The derived trees of the counted form. The first eight are counted trees (ADR-056 "Layout
/// of the counted trees"); the rest keep the plain page kinds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ActivityTree {
    Raw,
    All,
    Files,
    RequestRefs,
    Visible,
    Parts,
    Outcomes,
    RawPending,
    OutcomeResets,
    Requests,
    Resolutions,
    Drives,
    FailedResults,
    OmpResets,
    Multipart,
    PendingJoin,
    RoomPending,
    PendingCount,
    /// Repairs at exact selector positions; the value holds the kinds owed (D-1.2).
    Repairs,
}
pub(super) const ACTIVITY_TREES: usize = 19;
impl ActivityTree {
    pub fn index(self) -> usize {
        self as usize
    }
    pub fn counted(self) -> bool {
        self.index() < Self::OutcomeResets.index()
    }
    /// The stored-rank form's slot holding the same members, read until the switch.
    pub fn legacy(self) -> Option<usize> {
        Some(match self {
            Self::Visible => 0,
            Self::Raw => 2,
            Self::Parts => 3,
            Self::Outcomes => 6,
            Self::Requests => 8,
            Self::Resolutions => 9,
            Self::PendingCount => 12,
            Self::RoomPending => 16,
            Self::All => 21,
            Self::Files => 23,
            Self::RequestRefs => 25,
            Self::RawPending => 27,
            _ => return None,
        })
    }
}

/// The stored-rank form's slots the reader still needs while it is published.
pub(super) mod legacy {
    pub const TREES: usize = 31;
    pub const VISIBLE_COUNT: usize = 1;
    pub const OUTCOME_COUNT: usize = 7;
    pub const DRIVEN: usize = 10;
    pub const RAW_COUNT: usize = 17;
    pub const PART_COUNT: usize = 4;
    pub const PART_BYTES: usize = 19;
    pub const OUTCOME_BYTES: usize = 20;
    pub const ALL_COUNT: usize = 22;
    pub const FILE_COUNT: usize = 24;
    pub const REQUEST_COUNT: usize = 26;
    pub const RAW_PENDING_PREFIX: usize = 28;
}

#[derive(Clone)]
pub(super) enum Roots {
    Counted([u64; ACTIVITY_TREES]),
    /// Counted selectors keyed by local arrival, retained only until the order switch.
    Arrival([u64; 19]),
    /// Abandoned old-form work and retired roots, owned only by cleanup.
    Discard(Vec<u64>),
    /// The stored-rank form, kept as it was until the switch (ADR-056 D-2).
    Legacy([u64; legacy::TREES]),
}
impl Roots {
    pub fn all(&self) -> &[u64] {
        match self {
            Self::Counted(roots) => roots,
            Self::Arrival(roots) => roots,
            Self::Discard(roots) => roots,
            Self::Legacy(roots) => roots,
        }
    }
}

#[derive(Clone)]
pub(super) struct Pass {
    pub roots: [u64; ACTIVITY_TREES],
    /// The last arrival the copy covers: it is the index of the surviving facts up to here.
    pub after: u64,
}

#[derive(Clone)]
pub(super) struct ActivityState {
    pub published: Roots,
    /// The newest arrival the published roots are complete to.
    pub applied: u64,
    /// Moves when a page planned before cannot be continued: an insertion before the
    /// newest arrival, or a switch.
    pub invalidated: u64,
    pub pass: Option<Pass>,
    /// Roots a switch or a discarded copy left behind, freed by the next step.
    pub retired: Option<Roots>,
    pub waiting: super::waiting::State,
}
impl Default for ActivityState {
    fn default() -> Self {
        Self {
            published: Roots::Counted([0; ACTIVITY_TREES]),
            applied: 0,
            invalidated: 0,
            pass: None,
            retired: None,
            waiting: super::waiting::State::default(),
        }
    }
}
fn put_roots(e: &mut Encoder, roots: &Roots) {
    let (tag, all) = match roots {
        Roots::Counted(roots) => (0, &roots[..]),
        Roots::Arrival(roots) => (2, &roots[..]),
        Roots::Discard(roots) => (3, &roots[..]),
        Roots::Legacy(roots) => (1, &roots[..]),
    };
    e.array(2).uint(tag).array(all.len());
    for root in all {
        e.uint(*root);
    }
}
impl ActivityState {
    /// The published roots are current and changed by each fact; no pass is in hand.
    pub fn ready(&self) -> bool {
        self.pass.is_none() && matches!(self.published, Roots::Counted(_))
    }
    /// Ready, and no repair of a scope is owed: what is read is the index of the facts. Until
    /// then a read answers what is indexed and says it is catching up (D-4).
    pub fn caught_up(&self) -> bool {
        self.ready()
            && matches!(&self.published, Roots::Counted(roots)
                if roots[ActivityTree::Repairs.index()] == 0)
    }
    /// Repairs owed on the published roots.
    pub fn repairs_owed(&self) -> bool {
        matches!(&self.published, Roots::Counted(roots)
            if roots[ActivityTree::Repairs.index()] != 0)
    }
    /// A pass from the first arrival: the published roots are read as they are until its
    /// switch (ADR-056 D-2).
    pub fn begin_pass(&mut self) {
        self.pass = Some(Pass {
            roots: [0; ACTIVITY_TREES],
            after: 0,
        });
    }
    pub fn bump(&mut self) -> Result<()> {
        self.invalidated = self
            .invalidated
            .checked_add(1)
            .ok_or(Error::MalformedAtRest(
                "Session activity revision exhausted",
            ))?;
        Ok(())
    }
    pub fn put(&self, e: &mut Encoder) {
        e.array(7).uint(5);
        put_roots(e, &self.published);
        e.uint(self.applied)
            .uint(self.invalidated)
            .array(usize::from(self.pass.is_some()));
        if let Some(pass) = &self.pass {
            put_roots(e, &Roots::Counted(pass.roots));
            e.uint(pass.after);
        }
        e.array(usize::from(self.retired.is_some()));
        if let Some(retired) = &self.retired {
            put_roots(e, retired);
        }
        self.waiting.put(e);
    }
    pub fn read(d: &mut Decoder<'_>, next: u64) -> Result<Self> {
        let invalid = || Error::MalformedAtRest("Session activity publication state");
        let fixed = |d: &mut Decoder<'_>, n: usize| -> Result<Vec<u64>> {
            if d.array()? != n {
                return Err(invalid());
            }
            let mut roots = Vec::with_capacity(n);
            for _ in 0..n {
                let root = d.uint()?;
                if root >= next {
                    return Err(invalid());
                }
                roots.push(root);
            }
            Ok(roots)
        };
        let arity = d.array()?;
        let version = if arity == 7 { d.uint()? } else { 0 };
        let roots = |d: &mut Decoder<'_>| -> Result<Roots> {
            if d.array()? != 2 {
                return Err(invalid());
            }
            Ok(match d.uint()? {
                0 if version == 4 => {
                    Roots::Arrival(fixed(d, 19)?.try_into().map_err(|_| invalid())?)
                }
                0 if version == 5 => Roots::Counted(
                    fixed(d, ACTIVITY_TREES)?
                        .try_into()
                        .map_err(|_| invalid())?,
                ),
                2 if version == 5 => {
                    Roots::Arrival(fixed(d, 19)?.try_into().map_err(|_| invalid())?)
                }
                3 if version == 5 => {
                    let n = d.array()?;
                    if n > 70 {
                        return Err(invalid());
                    }
                    let mut all = Vec::with_capacity(n);
                    for _ in 0..n {
                        let root = d.uint()?;
                        if root >= next {
                            return Err(invalid());
                        }
                        all.push(root);
                    }
                    Roots::Discard(all)
                }
                1 => Roots::Legacy(fixed(d, legacy::TREES)?.try_into().map_err(|_| invalid())?),
                _ => return Err(invalid()),
            })
        };
        if arity == 7 && matches!(version, 4 | 5) {
            let published = roots(d)?;
            if matches!(published, Roots::Discard(_)) {
                return Err(invalid());
            }
            let applied = d.uint()?;
            let invalidated = d.uint()?;
            let mut abandoned = Vec::new();
            let pass = match d.array()? {
                0 => None,
                1 => {
                    let copy = roots(d)?;
                    let after = d.uint()?;
                    match copy {
                        Roots::Counted(roots) if version == 5 => Some(Pass { roots, after }),
                        Roots::Arrival(roots) if version == 4 => {
                            abandoned.extend(roots);
                            None
                        }
                        _ => return Err(invalid()),
                    }
                }
                _ => return Err(invalid()),
            };
            let retired = match d.array()? {
                0 => None,
                1 => Some(roots(d)?),
                _ => return Err(invalid()),
            };
            let waiting = super::waiting::State::read(d, next)?;
            if version == 4 && matches!(published, Roots::Legacy(_)) && abandoned.is_empty() {
                return Err(invalid());
            }
            if version == 4 {
                if let Some(retired) = retired {
                    abandoned.extend_from_slice(retired.all());
                }
                let mut state = Self {
                    published,
                    applied,
                    invalidated,
                    pass: None,
                    retired: (!abandoned.is_empty()).then_some(Roots::Discard(abandoned)),
                    waiting,
                };
                state.begin_pass();
                state.bump()?;
                return Ok(state);
            }
            if !matches!(published, Roots::Counted(_)) && pass.is_none() {
                return Err(invalid());
            }
            return Ok(Self {
                published,
                applied,
                invalidated,
                pass,
                retired,
                waiting,
            });
        }
        // The stored-rank form (ADR-056 "Migration from the stored-rank form"): its published
        // roots stay readable as they are, an unpublished rebuild of that form is retired, and
        // a pass builds the counted form beside them.
        if !matches!((arity, version), (6, 0) | (7, 2 | 3)) {
            return Err(invalid());
        }
        let published: [u64; legacy::TREES] =
            fixed(d, legacy::TREES)?.try_into().map_err(|_| invalid())?;
        let applied = d.uint()?;
        let invalidated = d.uint()?;
        if d.uint()? > 1 {
            return Err(invalid());
        }
        let retired = match d.array()? {
            0 => None,
            1 => {
                if d.array()? != 6 {
                    return Err(invalid());
                }
                let roots: [u64; legacy::TREES] =
                    fixed(d, legacy::TREES)?.try_into().map_err(|_| invalid())?;
                // Boundary, revision, phase, cursor and the retired cleanup slot of a
                // rebuild that is not continued.
                d.uint()?;
                d.uint()?;
                d.uint()?;
                d.bytes()?;
                d.uint()?;
                Some(Roots::Legacy(roots))
            }
            _ => return Err(invalid()),
        };
        let waiting = super::waiting::State::read(d, next)?;
        let mut state = Self {
            published: Roots::Legacy(published),
            applied,
            invalidated,
            pass: None,
            retired,
            waiting,
        };
        state.begin_pass();
        state.bump()?;
        Ok(state)
    }
}
