//! The fixed publication/repair descriptor for activity indexes. A repair walks
//! retained facts in bounded turns and publishes roots only after catch-up.

use super::record::Key;
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};

#[derive(Clone, Copy)]
pub(super) enum ActivityTree {
    Visible,
    VisibleCount,
    RawRank,
    Parts,
    PartCount,
    OpenParts,
    Outcomes,
    OutcomeCount,
    Requests,
    Resolved,
    Driven,
    Pending,
    PendingCount,
    PendingRefs,
    WaitingOpen,
    PendingLast,
    RoomPending,
    RawCount,
    WaitingParts,
    PartBytes,
    OutcomeBytes,
    AllRank,
    AllCount,
    FileRank,
    FileCount,
    RequestRank,
    RequestCount,
    RawPending,
    RawPendingPrefix,
    RawResolved,
    RawRetire,
}
pub(super) const ACTIVITY_TREES: usize = 31;
impl ActivityTree {
    pub fn index(self) -> usize {
        self as usize
    }
}

#[derive(Clone)]
pub(super) struct ActivityState {
    pub roots: [u64; ACTIVITY_TREES],
    pub applied: u64,
    pub invalidated: u64,
    pub ready: bool,
    pub work: Option<ActivityWork>,
    pub waiting: super::waiting::State,
}
#[derive(Clone)]
pub(super) struct ActivityWork {
    pub roots: [u64; ACTIVITY_TREES],
    pub boundary: u64,
    pub invalidated: u64,
    pub phase: u8,
    pub cursor: Option<Key>,
}
impl Default for ActivityState {
    fn default() -> Self {
        Self {
            roots: [0; ACTIVITY_TREES],
            applied: 0,
            invalidated: 0,
            ready: true,
            work: None,
            waiting: super::waiting::State::default(),
        }
    }
}
impl ActivityState {
    pub fn invalidate(&mut self) -> Result<()> {
        self.ready = false;
        self.waiting.ready = false;
        self.invalidated = self
            .invalidated
            .checked_add(1)
            .ok_or(Error::MalformedAtRest(
                "Session activity revision exhausted",
            ))?;
        Ok(())
    }
    pub fn put(&self, e: &mut Encoder) {
        e.array(7).uint(3).array(ACTIVITY_TREES);
        for root in self.roots {
            e.uint(root);
        }
        e.uint(self.applied)
            .uint(self.invalidated)
            .uint(u64::from(self.ready))
            .array(usize::from(self.work.is_some()));
        if let Some(work) = &self.work {
            e.array(6).array(ACTIVITY_TREES);
            for root in work.roots {
                e.uint(root);
            }
            e.uint(work.boundary)
                .uint(work.invalidated)
                .uint(u64::from(work.phase))
                .bytes(work.cursor.as_ref().map_or(&[][..], |key| &key[..]))
                // The retired key-by-key cleanup cursor's slot; a whole generation is
                // freed in one turn now.
                .uint(0);
        }
        self.waiting.put(e);
    }
    pub fn read(d: &mut Decoder<'_>, next: u64) -> Result<Self> {
        let invalid = || Error::MalformedAtRest("Session activity publication state");
        let legacy = match d.array()? {
            6 => true,
            7 => match d.uint()? {
                2 => true,
                3 => false,
                _ => return Err(invalid()),
            },
            _ => return Err(invalid()),
        };
        let roots = |d: &mut Decoder<'_>| -> Result<[u64; ACTIVITY_TREES]> {
            if d.array()? != ACTIVITY_TREES {
                return Err(invalid());
            }
            let mut roots = [0; ACTIVITY_TREES];
            for root in &mut roots {
                *root = d.uint()?;
                if *root >= next {
                    return Err(invalid());
                }
            }
            Ok(roots)
        };
        let active = roots(d)?;
        let applied = d.uint()?;
        let invalidated = d.uint()?;
        let ready = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid()),
        };
        let work = match d.array()? {
            0 => None,
            1 => {
                if d.array()? != 6 {
                    return Err(invalid());
                }
                let roots = roots(d)?;
                let boundary = d.uint()?;
                let invalidated = d.uint()?;
                let phase = u8::try_from(d.uint()?).map_err(|_| invalid())?;
                if !(1..=5).contains(&phase) {
                    return Err(invalid());
                }
                let cursor = match d.bytes()? {
                    [] => None,
                    bytes => Some(bytes.try_into().map_err(|_| invalid())?),
                };
                if d.uint()? > ACTIVITY_TREES as u64 {
                    return Err(invalid());
                }
                Some(ActivityWork {
                    roots,
                    boundary,
                    invalidated,
                    phase,
                    cursor,
                })
            }
            _ => return Err(invalid()),
        };
        let waiting = super::waiting::State::read(d, next)?;
        let mut state = Self {
            roots: active,
            applied,
            invalidated,
            ready,
            work,
            waiting,
        };
        if legacy {
            // Only the arrival-dependent derived grouping is obsolete. Retained
            // facts and physical records are unchanged. Normal Session upkeep
            // rebuilds in its existing 32-fact turns and atomically publishes the
            // replacement; an older in-flight generation is retired normally.
            state.invalidate()?;
        }
        Ok(state)
    }
}
