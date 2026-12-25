//! A retained private response advances only on actual native receipts. This is continuation
//! state for the common save owner, not another queue, task, lease or retry convention.
use super::*;
use crate::node::history_demand::{Bounds, PrivatePlan};

pub(crate) enum PagePreparation {
    Work(Box<PendingUpgrade>),
    Finished(PageResult),
}
#[derive(Clone, Copy)]
pub(crate) enum LivePageResult {
    Complete(bool),
    ProjectionPending,
}
pub(crate) enum PageResult {
    Live(LivePageResult),
    Archive(Bounds, PrivatePlan),
}

#[derive(Clone, Copy)]
enum Stage {
    #[cfg(feature = "authority-candidate")]
    CurrentSources,
    Authenticate(usize),
    Cached(usize),
    Behind(usize),
    Preview(usize),
    Apply(usize),
    Retained(usize),
    Inventory(usize),
    Cursor,
    AutoCursor,
    Done(bool),
    GapCheckpoint,
    GapFinished,
}

pub(crate) struct PageFlow {
    peer: Digest32,
    revision: u64,
    authority: TrustNonce,
    page: Page,
    headers: Vec<Option<CheckedRecord>>,
    stage: Stage,
    preview: Option<SessionRow>,
    archive: Option<(Bounds, PrivatePlan)>,
    missing: Vec<crate::node::sessionstream::Locator>,
    blocked: Vec<(Locator, CheckedRecord, Option<Digest32>)>,
    gap: bool,
    recent_gap: Option<(u64, u64)>,
    gap_stamp: Option<Digest32>,
    opening_basis: Option<Digest32>,
    automatic: Option<AutoSelection>,
    resolved: Vec<Digest32>,
    wanted: Option<BTreeSet<Digest32>>,
    unknown: Option<(u64, u64)>,
    #[cfg(feature = "authority-candidate")]
    source_unavailable: Vec<u64>,
}

impl PageFlow {
    pub(crate) fn preparing(error: &Error) -> bool {
        floor_index::preparing(error)
    }

    fn preparing_record_hash(&self, index: usize) -> Option<Digest32> {
        match &self.archive {
            Some((_, plan)) => plan.positions.get(index).map(|position| position.hash),
            None => self
                .headers
                .get(index)
                .and_then(|header| *header)
                .map(|h| h.hash),
        }
    }

    /// Recover only this stage's input after a native permission quantum saved local
    /// progress. No receipt or cursor advances; a consumed Apply preview is prepared again.
    pub(crate) fn resume_preparing(&mut self, completed: &mut CompletedUpgrade) -> Result<bool> {
        if !completed.result.as_ref().is_err_and(Self::preparing) {
            return Ok(false);
        }
        let mismatch = || Error::Profile("private preparation does not match its page stage");
        match std::mem::replace(&mut completed.pending.work, Work::Controls) {
            Work::Check {
                wire,
                preview,
                current_floor,
            } => {
                let i = match self.stage {
                    Stage::Authenticate(i) if !preview => i,
                    Stage::Preview(i) if preview => i,
                    _ => return Err(mismatch()),
                };
                if current_floor != self.selected_floor(i)
                    || !self.page.records.get(i).is_some_and(Vec::is_empty)
                    || (preview
                        && self.preparing_record_hash(i).is_none_or(|hash| {
                            Record::read(&wire).map_or(true, |record| record.hash() != hash)
                        }))
                {
                    return Err(mismatch());
                }
                self.page.records[i] = wire;
            }
            Work::Receive { wire, authority } => {
                let Stage::Apply(i) = self.stage else {
                    return Err(mismatch());
                };
                if authority != Some(self.authority)
                    || !self.page.records.get(i).is_some_and(Vec::is_empty)
                    || self.preparing_record_hash(i).is_none_or(|hash| {
                        Record::read(&wire).map_or(true, |record| record.hash() != hash)
                    })
                {
                    return Err(mismatch());
                }
                self.page.records[i] = wire;
                // Apply consumed its disposable preview before the native step. Permission
                // preparation precedes receive/decryption, so obtain a fresh preview again.
                self.stage = Stage::Preview(i);
            }
            Work::Cached { hash, .. } => {
                let expected = match self.stage {
                    Stage::Cached(i) => self
                        .headers
                        .get(i)
                        .and_then(|header| *header)
                        .map(|h| h.hash),
                    Stage::Inventory(i) => self.page.hints.get(i).map(|hint| hint.hash),
                    Stage::Retained(i) => self
                        .archive
                        .as_ref()
                        .and_then(|(_, plan)| plan.positions.get(i))
                        .map(|position| position.hash),
                    _ => return Err(mismatch()),
                };
                if expected != Some(hash) {
                    return Err(mismatch());
                }
            }
            work => {
                completed.pending.work = work;
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn live(
        channel: &mut ChannelState,
        store: &Store,
        peer: Digest32,
        revision: u64,
        page: Result<Page>,
        now: u64,
        authority: TrustNonce,
    ) -> Result<Self> {
        if revision != channel.private_sessions.revision {
            return Err(Error::StreamRefused(
                "private live request or authority changed",
            ));
        }
        let page = page?;
        channel.require_governance_ready(store, crate::time::Ms(now))?;
        #[cfg(feature = "authority-candidate")]
        let selected = page.query.selected();
        #[cfg(not(feature = "authority-candidate"))]
        let selected = false;
        if channel.poisoned.get()
            || !channel.private_peer_current(store, &peer)?
            || page.revision != revision
            || (!selected && !matches!(page.query, PrivateQuery::LiveTail { .. }))
        {
            return Err(Error::StreamRefused(
                "private live request or authority changed",
            ));
        }
        #[cfg(feature = "authority-candidate")]
        if selected {
            let key = channel
                .authors
                .get(&peer)
                .ok_or(Error::StreamRefused("unknown Session author"))?;
            page.verify_current(
                &channel.channel_id,
                channel.epoch,
                key,
                channel.me(),
                channel.admission(&channel.me()).0,
            )?;
        }
        #[cfg(feature = "authority-candidate")]
        let recovering = if selected {
            let view = page
                .current
                .as_ref()
                .ok_or(Error::Profile("current Session view missing"))?;
            if view.sources.is_empty() || view.head.is_none() {
                false
            } else {
                channel
                    .history_read(store)?
                    .current_session_generation(&peer, &channel.me(), crate::time::Ms(now))?
                    .is_some_and(|(_, latest)| {
                        view.sources.iter().any(|source| source.generation < latest)
                    })
            }
        } else {
            false
        };
        let previous = channel.private_recovery_after(&peer, page.cursor.incarnation);
        let gap = !selected
            && (page.more
                || page.cursor.after.saturating_sub(previous) > page.records.len() as u64);
        if !selected && page.records.is_empty() && page.cursor.after > previous {
            let mut restored = !channel
                .validated_member_removals(store, &channel.me(), crate::time::Ms(now))?
                .is_empty();
            if !restored {
                for author in channel.authors.keys() {
                    if !channel
                        .validated_member_removals(store, author, crate::time::Ms(now))?
                        .is_empty()
                    {
                        restored = true;
                        break;
                    }
                }
            }
            if !restored {
                return Err(Error::StreamRefused(
                    "private donor advertised a gap without authenticated records",
                ));
            }
        }
        let recent_gap = if !selected && gap && previous > 0 {
            page.positions.first().and_then(|first| {
                let lo = previous.saturating_add(1);
                let hi = first.saturating_sub(1);
                (lo <= hi).then_some((lo, hi))
            })
        } else {
            None
        };
        let overflow_possible = channel
            .private_sessions
            .demands
            .get(&peer)
            .map_or(0, |demand| demand.marks.len())
            .saturating_add(page.records.len())
            > PULL_MARKS_PER_DONOR;
        let unknown_possible = page.records.iter().any(|wire| {
            Record::read(wire).is_ok_and(|record| {
                !channel
                    .authors
                    .contains_key(&record.message.header.author_id)
            })
        });
        let gap_stamp = if gap || overflow_possible || unknown_possible {
            let mut demand = channel
                .private_sessions
                .demands
                .get(&peer)
                .cloned()
                .unwrap_or(PullDemand {
                    incarnation: page.cursor.incarnation,
                    marks: BTreeMap::new(),
                    range: Some((1, page.cursor.after.max(1))),
                    scan_after: None,
                    scan_through: None,
                    pending: Vec::new(),
                    completed_stamp: None,
                    active_stamp: None,
                    successor_stamp: None,
                    unidentified: false,
                    rediscover: false,
                    projection: None,
                    pending_projection: false,
                    recent: None,
                });
            // Preserve rediscovery's cross-donor mark-list component. A synthetic demand
            // gives completed scans a different stamp from their otherwise unchanged tail.
            demand.range = Some((1, page.cursor.after.max(1)));
            Some(channel.private_refetch_stamp(store, &demand)?)
        } else {
            None
        };
        Ok(Self {
            peer,
            revision,
            authority,
            headers: Vec::with_capacity(page.records.len()),
            page,
            stage: {
                #[cfg(feature = "authority-candidate")]
                if recovering {
                    Stage::CurrentSources
                } else {
                    Stage::Authenticate(0)
                }
                #[cfg(not(feature = "authority-candidate"))]
                Stage::Authenticate(0)
            },
            preview: None,
            archive: None,
            missing: Vec::new(),
            blocked: Vec::new(),
            gap,
            recent_gap,
            gap_stamp,
            opening_basis: None,
            automatic: None,
            wanted: None,
            resolved: Vec::new(),
            unknown: None,
            #[cfg(feature = "authority-candidate")]
            source_unavailable: Vec::new(),
        })
    }

    pub(crate) fn archive(
        channel: &ChannelState,
        store: &Store,
        bounds: Bounds,
        plan: PrivatePlan,
        page: Page,
        authority: TrustNonce,
    ) -> Result<Self> {
        let ask = channel.private_history_ask(store, bounds, &plan)?;
        if page.revision != ask.revision || page.query != ask.query {
            return Err(Error::StreamRefused(
                "private history request changed during transfer",
            ));
        }
        channel.index_session_floors(store)?;
        let stage = match &page.query {
            PrivateQuery::ArchiveInventory { .. } => {
                if page.more {
                    return Err(Error::StreamRefused(
                        "private inventory did not finish its fixed interval",
                    ));
                }
                Stage::Inventory(0)
            }
            PrivateQuery::ArchiveRecords { .. } => Stage::Preview(0),
            #[cfg(feature = "authority-candidate")]
            PrivateQuery::Current { .. } | PrivateQuery::Reconcile { .. } => {
                return Err(Error::StreamRefused(
                    "current Session view is not an archive quantum",
                ))
            }
            PrivateQuery::LiveTail { .. } => {
                return Err(Error::StreamRefused(
                    "live delivery is not an archive quantum",
                ))
            }
        };
        Ok(Self {
            peer: plan.donor,
            revision: ask.revision,
            authority,
            page,
            stage,
            headers: Vec::new(),
            preview: None,
            archive: Some((bounds, plan)),
            missing: Vec::new(),
            blocked: Vec::new(),
            gap: false,
            recent_gap: None,
            gap_stamp: None,
            opening_basis: None,
            automatic: None,
            resolved: Vec::new(),
            wanted: None,
            unknown: None,
            #[cfg(feature = "authority-candidate")]
            source_unavailable: Vec::new(),
        })
    }

    pub(crate) fn automatic(
        channel: &mut ChannelState,
        store: &Store,
        peer: Digest32,
        revision: u64,
        page: Result<Page>,
        now: u64,
        authority: TrustNonce,
    ) -> Result<Self> {
        let selected = channel
            .private_sessions
            .automatic
            .remove(&peer)
            .ok_or(Error::StreamRefused("private refetch selection missing"))?;
        let page = page?;
        channel.require_governance_ready(store, crate::time::Ms(now))?;
        let (boundary, _) = channel.private_history_scope(store, &peer)?;
        if channel.private_sessions.revision != revision
            || page.revision != revision
            || page.query != selected.query
            || page.cursor.incarnation != selected.cursor.incarnation
            || boundary.incarnation != selected.cursor.incarnation
            || boundary.after < selected.cursor.after
        {
            return Err(Error::StreamRefused("private refetch authority changed"));
        }
        let stage = match &page.query {
            PrivateQuery::ArchiveInventory { .. } if !page.more => Stage::Inventory(0),
            PrivateQuery::ArchiveRecords { .. } => Stage::Authenticate(0),
            _ => return Err(Error::StreamRefused("private refetch response invalid")),
        };
        let wanted = channel
            .private_sessions
            .demands
            .get(&peer)
            .filter(|demand| demand.rediscover && !demand.unidentified && demand.range.is_none())
            .map(|_| {
                channel
                    .private_sessions
                    .demands
                    .values()
                    .flat_map(|demand| demand.marks.keys().copied())
                    .collect()
            });
        Ok(Self {
            peer,
            revision,
            authority,
            page,
            headers: Vec::new(),
            stage,
            preview: None,
            archive: None,
            missing: Vec::new(),
            blocked: Vec::new(),
            opening_basis: None,
            gap: false,
            recent_gap: None,
            gap_stamp: None,
            automatic: Some(selected),
            resolved: Vec::new(),
            wanted,
            unknown: None,
            #[cfg(feature = "authority-candidate")]
            source_unavailable: Vec::new(),
        })
    }

    fn selected_floor(&self, index: usize) -> Option<(u64, u64)> {
        #[cfg(feature = "authority-candidate")]
        {
            self.page
                .current
                .as_ref()
                .and_then(|view| view.floors.get(index))
                .copied()
        }
        #[cfg(not(feature = "authority-candidate"))]
        {
            let _ = index;
            None
        }
    }

    fn projection_overflows(&self, channel: &ChannelState, hash: &Digest32) -> bool {
        let held = channel.private_sessions.demands.get(&self.peer);
        let held_mark = |hash: &Digest32| {
            held.is_some_and(|demand| {
                demand.marks.contains_key(hash) && !self.resolved.contains(hash)
            })
        };
        if held_mark(hash)
            || self
                .blocked
                .iter()
                .any(|(locator, _, _)| locator.hash == *hash)
        {
            return false;
        }
        let occupied = held.map_or(0, |demand| {
            demand
                .marks
                .keys()
                .filter(|hash| !self.resolved.contains(hash))
                .count()
        });
        let fresh = self
            .blocked
            .iter()
            .enumerate()
            .filter(|(index, (locator, _, _))| {
                !held_mark(&locator.hash)
                    && !self.blocked[..*index]
                        .iter()
                        .any(|(prior, _, _)| prior.hash == locator.hash)
            })
            .count();
        occupied + fresh >= PULL_MARKS_PER_DONOR
    }

    /// Called under the short exact-room preparation lock, after asynchronous publication
    /// authority acquisition. Every returned Work uses the same native owner and result wake.
    pub(crate) fn prepare(
        &mut self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<PagePreparation> {
        if channel.private_sessions.revision != self.revision
            || channel.poisoned.get()
            || !channel.private_peer_current(store, &self.peer)?
        {
            return Err(Error::StreamRefused(
                "private live request or authority changed",
            ));
        }
        if let Some((bounds, plan)) = &self.archive {
            // The original immutable interval/grant is revalidated at each continuation.
            channel.private_history_ask(store, *bounds, plan)?;
        }
        loop {
            match self.stage {
                #[cfg(feature = "authority-candidate")]
                Stage::CurrentSources => {
                    return channel
                        .prepare_pending_current_sources(
                            store,
                            owner,
                            self.peer,
                            self.page
                                .current
                                .as_ref()
                                .ok_or(Error::Profile("current Session view missing"))?,
                            self.authority,
                            &self.source_unavailable,
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::Authenticate(i) if i == self.page.records.len() => {
                    #[cfg(feature = "authority-candidate")]
                    if self.page.current.is_some() {
                        self.stage = Stage::Cached(0);
                        continue;
                    }
                    if self.automatic.is_none() {
                        channel
                            .private_sessions
                            .observed_tips
                            .insert(self.peer, self.page.cursor.clone());
                    }
                    self.stage = Stage::Cached(0);
                }
                Stage::Authenticate(i) => {
                    let wire = std::mem::take(&mut self.page.records[i]);
                    return channel
                        .prepare_pending_private_check(
                            store,
                            owner,
                            wire,
                            (false, self.selected_floor(i)),
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::Cached(i) if i == self.page.records.len() => {
                    #[cfg(feature = "authority-candidate")]
                    if self.page.current.is_some() {
                        // A sparse selection never commits the donor's cursor
                        // or discharges its independent history demand. A
                        // record this reader cannot open (an older Drive
                        // generation) or authenticate must not pin the signed
                        // continuation: keep walking to the current request.
                        self.stage = Stage::Done(true);
                        continue;
                    }
                    self.stage = if self.automatic.is_some() {
                        Stage::AutoCursor
                    } else {
                        Stage::Cursor
                    };
                }
                Stage::Cached(i) => {
                    let Some(header) = self.headers[i] else {
                        self.stage = Stage::Cached(i + 1);
                        continue;
                    };
                    if !header.allowed {
                        self.blocked.push((
                            Locator {
                                id: self.page.positions[i],
                                hash: header.hash,
                            },
                            header,
                            None,
                        ));
                        self.stage = Stage::Cached(i + 1);
                        continue;
                    }
                    return channel
                        .prepare_pending_private_cached(store, owner, header.hash, now)
                        .map(PagePreparation::Work);
                }
                Stage::Behind(i) => {
                    let header = self.headers[i].ok_or(Error::Profile("private header missing"))?;
                    if header.author_id != channel.me()
                        && !channel
                            .drive
                            .receivers
                            .contains_key(&(header.author_id, header.chain_id))
                    {
                        self.blocked.push((
                            Locator {
                                id: self.page.positions[i],
                                hash: header.hash,
                            },
                            header,
                            None,
                        ));
                        self.stage = Stage::Cached(i + 1);
                    } else {
                        self.stage = Stage::Preview(i);
                    }
                }
                Stage::Preview(i) if i == self.page.records.len() => {
                    self.stage = if self
                        .archive
                        .as_ref()
                        .is_some_and(|(_, plan)| plan.gap.is_some())
                    {
                        Stage::GapCheckpoint
                    } else {
                        Stage::Done(false)
                    };
                }
                Stage::Preview(i) => {
                    let wire = std::mem::take(&mut self.page.records[i]);
                    return channel
                        .prepare_pending_private_check(
                            store,
                            owner,
                            wire,
                            (true, self.selected_floor(i)),
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::Apply(i) => {
                    let row = self
                        .preview
                        .take()
                        .ok_or(Error::Profile("private receive preview missing"))?;
                    if self.archive.is_none()
                        && !crate::node::sessions::is_record(&row.body)
                        && row.session_id != crate::node::drive::KEY_CHANGED
                    {
                        use super::super::super::session_projection::{Query, Reply};
                        let projection = channel
                            .author_opening_fingerprint(store, &row.author)?
                            .unwrap_or(PROJECTION_UNAVAILABLE);
                        match channel.session_query_typed(
                            store,
                            Query::Lookup {
                                node: row.author,
                                id: row.session_id,
                            },
                            1,
                            now.get(),
                        ) {
                            Ok(Reply::Lookup(Some(_))) => {}
                            Ok(Reply::Lookup(None)) => {
                                let header = self.headers[i]
                                    .ok_or(Error::Profile("private header missing"))?;
                                if self.opening_basis.is_none()
                                    && self.projection_overflows(channel, &header.hash)
                                {
                                    let basis = channel
                                        .private_opening_basis(store)?
                                        .unwrap_or(PROJECTION_UNAVAILABLE);
                                    // Capture only on actual overflow. If an opening changed
                                    // after Lookup, do not baseline away its completion edge.
                                    let current = channel
                                        .author_opening_fingerprint(store, &header.author_id)?
                                        .unwrap_or(PROJECTION_UNAVAILABLE);
                                    self.opening_basis = Some(if current == projection {
                                        basis
                                    } else {
                                        PROJECTION_UNAVAILABLE
                                    });
                                }
                                self.blocked.push((
                                    Locator {
                                        id: self.page.positions[i],
                                        hash: header.hash,
                                    },
                                    header,
                                    Some(projection),
                                ));
                                self.stage = Stage::Cached(i + 1);
                                continue;
                            }
                            Ok(_) => {
                                return Err(Error::Profile("private Session lookup reply mismatch"))
                            }
                            Err(failure) if failure.projection_pending() => {
                                return Ok(PagePreparation::Finished(PageResult::Live(
                                    LivePageResult::ProjectionPending,
                                )));
                            }
                            Err(failure) => return Err(failure.into_error()),
                        }
                    }
                    let wire = std::mem::take(&mut self.page.records[i]);
                    return channel
                        .prepare_pending_private_record(
                            store,
                            owner,
                            wire,
                            now,
                            Some(self.authority),
                        )
                        .map(PagePreparation::Work);
                }
                Stage::Retained(i) => {
                    let hash = self
                        .archive
                        .as_ref()
                        .and_then(|(_, plan)| plan.positions.get(i))
                        .ok_or(Error::Profile("private retained-record locator missing"))?
                        .hash;
                    return channel
                        .prepare_pending_private_cached(store, owner, hash, now)
                        .map(PagePreparation::Work);
                }
                Stage::Inventory(i) if i == self.page.hints.len() => {
                    if self.automatic.is_some() {
                        self.stage = Stage::AutoCursor;
                    } else {
                        let (_, plan) = self
                            .archive
                            .as_mut()
                            .ok_or(Error::Profile("private inventory plan missing"))?;
                        plan.positions = std::mem::take(&mut self.missing);
                        plan.inventory_done = true;
                        self.stage = if plan.gap.is_some() {
                            Stage::GapCheckpoint
                        } else {
                            Stage::Done(false)
                        };
                    }
                }
                Stage::Inventory(i) => {
                    return channel
                        .prepare_pending_private_cached(store, owner, self.page.hints[i].hash, now)
                        .map(PagePreparation::Work)
                }
                Stage::Cursor => {
                    let needs_context = self.unknown.is_some();
                    let mut restored = needs_context
                        && !channel
                            .validated_member_removals(store, &channel.me(), now)?
                            .is_empty();
                    if needs_context && !restored {
                        for author in channel.authors.keys() {
                            if !channel
                                .validated_member_removals(store, author, now)?
                                .is_empty()
                            {
                                restored = true;
                                break;
                            }
                        }
                    }
                    if self.unknown.is_some() && !restored {
                        self.stage = Stage::Done(false);
                        continue;
                    }
                    // Every interval this page skipped stays owed as recovery demand, removal
                    // or not (ADR-057 IO-26). The donor answers that demand only with records
                    // this member may hold, so it extends no access.
                    let gap = self.gap;
                    let rediscover = !channel.private_sessions.demands.contains_key(&self.peer)
                        && channel.private_sessions.demands.values().any(|d| {
                            !d.marks.is_empty()
                                || d.range.is_some()
                                || d.projection.is_some()
                                || d.unidentified
                        });
                    if !gap
                        && self.unknown.is_none()
                        && !rediscover
                        && self.blocked.is_empty()
                        && channel.private_sessions.cursors.get(&self.peer)
                            == Some(&self.page.cursor)
                    {
                        self.stage = Stage::Done(false);
                        continue;
                    }
                    // A record received but not yet openable (its key or projection still on its
                    // way) is kept as this donor's pull demand and taken when that arrives; it is
                    // no skipped interval, and its key arriving is no change of authority.
                    let skipped = self.gap || self.unknown.is_some();
                    return channel
                        .prepare_pending_private_cursor(
                            store,
                            owner,
                            (
                                self.peer,
                                self.page.cursor.clone(),
                                self.revision,
                                self.authority,
                                std::mem::take(&mut self.blocked),
                                gap,
                                self.unknown.take(),
                                self.gap_stamp,
                                self.opening_basis.unwrap_or(PROJECTION_UNAVAILABLE),
                                skipped,
                                self.recent_gap,
                            ),
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::AutoCursor => {
                    let selected = self
                        .automatic
                        .as_ref()
                        .ok_or(Error::Profile("private refetch selection missing"))?;
                    return channel
                        .prepare_pending_private_auto_cursor(
                            store,
                            owner,
                            self.peer,
                            self.revision,
                            self.authority,
                            selected,
                            &self.page,
                            std::mem::take(&mut self.missing),
                            std::mem::take(&mut self.blocked),
                            std::mem::take(&mut self.resolved),
                            self.opening_basis.unwrap_or(PROJECTION_UNAVAILABLE),
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::GapCheckpoint => {
                    let (bounds, plan) = self
                        .archive
                        .as_mut()
                        .ok_or(Error::Profile("Session gap continuation missing"))?;
                    if matches!(&self.page.query, PrivateQuery::ArchiveRecords { .. }) {
                        plan.positions.drain(..self.page.records.len());
                    }
                    return channel
                        .prepare_pending_gap_checkpoint(
                            store,
                            owner,
                            *bounds,
                            plan.clone(),
                            self.authority,
                            now,
                        )
                        .map(PagePreparation::Work);
                }
                Stage::GapFinished => {
                    let (bounds, plan) = self
                        .archive
                        .take()
                        .ok_or(Error::Profile("Session gap checkpoint receipt missing"))?;
                    return Ok(PagePreparation::Finished(PageResult::Archive(bounds, plan)));
                }
                Stage::Done(advanced) => {
                    let result = if let Some((bounds, mut plan)) = self.archive.take() {
                        if matches!(&self.page.query, PrivateQuery::ArchiveRecords { .. }) {
                            plan.positions.drain(..self.page.records.len());
                        }
                        PageResult::Archive(bounds, plan)
                    } else {
                        PageResult::Live(LivePageResult::Complete(advanced))
                    };
                    return Ok(PagePreparation::Finished(result));
                }
            }
        }
    }

    /// Only a matching installed successful capsule reaches here. Its original Result error
    /// terminates the flow instead; no cursor or recovery-plan success can be synthesized.
    pub(crate) fn accept(&mut self, mut saved: Saved) -> Result<()> {
        self.stage = match self.stage {
            #[cfg(feature = "authority-candidate")]
            Stage::CurrentSources => {
                if !saved.current_sources {
                    return Err(Error::Profile("current Session sources receipt missing"));
                }
                if let Some(generation) = saved.current_source_unavailable {
                    if !self.source_unavailable.contains(&generation) {
                        self.source_unavailable.push(generation);
                    }
                    if self.page.current.as_ref().is_some_and(|view| {
                        view.sources
                            .iter()
                            .any(|source| !self.source_unavailable.contains(&source.generation))
                    }) {
                        Stage::CurrentSources
                    } else {
                        Stage::Authenticate(0)
                    }
                } else {
                    Stage::Authenticate(0)
                }
            }
            Stage::Authenticate(i) => {
                self.page.records[i] = saved
                    .checked_wire
                    .take()
                    .ok_or(Error::Profile("private authentication receipt missing"))?;
                if saved.checked_invalid {
                    if saved.checked_unknown && self.automatic.is_none() {
                        let position = self.page.positions[i];
                        self.unknown = Some(match self.unknown {
                            Some((lo, hi)) => (lo.min(position), hi.max(position)),
                            None => (position, position),
                        });
                    }
                    self.headers.push(None);
                } else {
                    self.headers
                        .push(Some(saved.checked_record.take().ok_or(Error::Profile(
                            "private authenticated header receipt missing",
                        ))?));
                }
                Stage::Authenticate(i + 1)
            }
            Stage::Cached(i) => {
                if saved
                    .cached
                    .ok_or(Error::Profile("private cache receipt missing"))?
                {
                    Stage::Preview(i)
                } else {
                    Stage::Behind(i)
                }
            }
            Stage::Preview(i) => {
                self.page.records[i] = saved
                    .checked_wire
                    .take()
                    .ok_or(Error::Profile("private preview wire missing"))?;
                match saved
                    .preview
                    .take()
                    .ok_or(Error::Profile("private preview receipt missing"))?
                {
                    Some(row) => {
                        self.preview = Some(row);
                        Stage::Apply(i)
                    }
                    None if self.archive.is_none() => {
                        let header =
                            self.headers[i].ok_or(Error::Profile("private header missing"))?;
                        self.blocked.push((
                            Locator {
                                id: self.page.positions[i],
                                hash: header.hash,
                            },
                            header,
                            None,
                        ));
                        Stage::Cached(i + 1)
                    }
                    None => {
                        return Err(Error::StreamRefused(
                            "requested private history key is no longer retained",
                        ))
                    }
                }
            }
            Stage::Apply(i) => {
                let received = saved
                    .received
                    .ok_or(Error::Profile("private record receipt missing"))?;
                if self.automatic.is_some() {
                    let header = self.headers[i].ok_or(Error::Profile("private header missing"))?;
                    self.resolved.push(header.hash);
                }
                // The native receive includes its original bounded private-expiry sweep.
                if self.archive.is_some() {
                    let expected = self
                        .archive
                        .as_ref()
                        .and_then(|(_, plan)| plan.positions.get(i))
                        .ok_or(Error::Profile("private retained-record locator missing"))?
                        .hash;
                    if received != expected {
                        return Err(Error::Profile("private record receipt changed its locator"));
                    }
                    Stage::Retained(i)
                } else {
                    Stage::Cached(i + 1)
                }
            }
            Stage::Retained(i) => {
                if !saved
                    .cached
                    .ok_or(Error::Profile("private retained-record receipt missing"))?
                {
                    return Err(Error::StreamRefused(
                        "an advertised Session record expired or could not be retained; the selected history interval remains incomplete",
                    ));
                }
                Stage::Preview(i + 1)
            }
            Stage::Inventory(i) => {
                if self
                    .wanted
                    .as_ref()
                    .is_some_and(|wanted| !wanted.contains(&self.page.hints[i].hash))
                {
                    self.stage = Stage::Inventory(i + 1);
                    return Ok(());
                }
                if !saved
                    .cached
                    .ok_or(Error::Profile("private inventory receipt missing"))?
                {
                    self.missing.push(self.page.hints[i].clone());
                } else if self.automatic.is_some() {
                    self.resolved.push(self.page.hints[i].hash);
                }
                Stage::Inventory(i + 1)
            }
            // A live answer with no records (the donor's echo of this node's own cursor when the
            // told anchor no longer holds) advanced nothing, even if this was the first cursor
            // saved for the donor: the announcement is consumed once (ruling-private-tip §5).
            Stage::Cursor if saved.cursor_committed => Stage::Done(!self.page.records.is_empty()),
            Stage::AutoCursor if saved.cursor_committed => Stage::Done(true),
            Stage::GapCheckpoint => {
                self.archive = Some(
                    saved
                        .gap_checkpoint
                        .take()
                        .ok_or(Error::Profile("Session gap checkpoint receipt missing"))?,
                );
                Stage::GapFinished
            }
            _ => {
                return Err(Error::Profile(
                    "private page completion does not match its continuation",
                ))
            }
        };
        Ok(())
    }
}
