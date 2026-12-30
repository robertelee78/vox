//! Original author-scoped authorization for explicit private history.

use super::*;
use crate::node::channel::{
    session_projection::private_index::{self, AuthorIndex},
    ChannelState,
};
use crate::node::history_demand::ScopedPrivatePlan;
use crate::node::sessionstream::scoped::Coordinate;
use crate::node::store::Store;

impl ChannelState {
    pub(crate) fn scoped_archive_current(
        &self,
        store: &Store,
        donor: Digest32,
        plan: &ScopedPrivatePlan,
    ) -> Result<()> {
        let unavailable = || Error::StreamRefused("private archive authority unavailable");
        self.prepare_scoped_probe(store, self.channel_id, self.epoch, &donor)?;
        if let Some(marker) = plan.legacy_gap {
            let view = self
                .entries
                .render_view(store, &self.sek, &self.channel_id)?;
            super::super::session_gap::author_recovery_current(
                view.snapshot(),
                &self.sek,
                &self.channel_id,
                marker,
                view.history_instance(),
                donor,
                plan.author,
            )?;
        }
        let state = self
            .scoped_policy(store, plan.author)?
            .ok_or_else(unavailable)?;
        if state.control.author_membership != plan.author_membership
            || !self.scoped_holders_current(store, &state.control, donor, self.me())?
        {
            return Err(unavailable());
        }
        match &state.control.body {
            Body::State { holders, .. } if holders.get(&self.me()) == Some(&plan.grant) => Ok(()),
            _ => Err(unavailable()),
        }
    }

    /// An already-held original supplies only a scheduling boundary, never a new grant or
    /// evidence of a complete prefix. Every fetched original still passes native admission,
    /// including the unchanged original floor and continuity checks for legacy records.
    pub(crate) fn scoped_archive_plan_before(
        &self,
        store: &Store,
        donor: Digest32,
        author: Digest32,
        entry: Digest32,
        now: u64,
    ) -> Result<ScopedPrivatePlan> {
        let unavailable = || Error::StreamRefused("private archive authority unavailable");
        if author == self.me() {
            return Err(unavailable());
        }
        self.prepare_scoped_probe(store, self.channel_id, self.epoch, &donor)?;
        let state = self.scoped_policy(store, author)?.ok_or_else(unavailable)?;
        if !self.scoped_holders_current(store, &state.control, donor, self.me())? {
            return Err(unavailable());
        }
        let Body::State { holders, .. } = &state.control.body else {
            return Err(unavailable());
        };
        let grant = holders.get(&self.me()).copied().ok_or_else(unavailable)?;

        // No private hash or body lookup occurs until the author, donor and this reader
        // are current holders under the author's authenticated current membership.
        let snapshot = store.snapshot()?;
        let id = private_index::find(&snapshot, &self.sek, &self.channel_id, &entry)?
            .ok_or_else(unavailable)?;
        let saved = self.private_at_in(&snapshot, id)?.ok_or_else(unavailable)?;
        let record = &saved.record;
        let header = &record.message.header;
        let coordinate = Coordinate::of(record);
        let channel = if record.uses_private_policy() {
            crate::node::drive::policy_drive_channel(&self.channel_id)
        } else {
            crate::node::drive::drive_channel(&self.channel_id)
        };
        if record.hash() != entry
            || record.room != self.channel_id
            || header.author_id != author
            || header.epoch != self.epoch
            || header.channel_id != channel
            || super::exchange::record_permission(
                state.control.permits(
                    &donor,
                    &self.me(),
                    &author,
                    coordinate.epoch,
                    coordinate.position(),
                    |peer| self.scoped_membership(*peer),
                ),
                record,
            ) == Permission::Refused
        {
            return Err(unavailable());
        }
        record.verify(
            &self.channel_id,
            self.authors.get(&author).ok_or_else(unavailable)?,
        )?;
        let now = now.max(
            super::super::retention_clock::read_snapshot(&snapshot, &self.sek, &self.channel_id)?
                .observed_ms,
        );
        if super::super::private_session::expired(
            &saved,
            now,
            self.expiry(),
            &super::super::entry_store::fence_snapshot(&snapshot, &self.sek, &self.channel_id),
        )? {
            return Err(unavailable());
        }
        Ok(ScopedPrivatePlan {
            author,
            author_membership: state.control.author_membership,
            grant,
            before: Some(coordinate),
            legacy_gap: None,
        })
    }

    pub(crate) fn scoped_archive_plan(
        &self,
        store: &Store,
        donor: Digest32,
        selector: Option<[u8; 16]>,
    ) -> Result<ScopedPrivatePlan> {
        self.scoped_archive_plan_after(store, donor, selector, None)
    }

    pub(crate) fn scoped_archive_plan_after(
        &self,
        store: &Store,
        donor: Digest32,
        selector: Option<[u8; 16]>,
        after_author: Option<Digest32>,
    ) -> Result<ScopedPrivatePlan> {
        self.prepare_scoped_probe(store, self.channel_id, self.epoch, &donor)?;
        let (legacy_gap, after) = if let Some(selector) = selector {
            let view = self
                .entries
                .render_view(store, &self.sek, &self.channel_id)?;
            let (scope, marker, after) = super::super::session_gap::author_recovery(
                view.snapshot(),
                &self.sek,
                &self.channel_id,
                selector,
            )?;
            if scope.instance != view.history_instance() || scope.donor != donor {
                return Err(Error::StreamRefused(
                    "the original Session gap authority is unavailable",
                ));
            }
            (Some(marker), after)
        } else {
            (None, after_author)
        };
        let authors = self.authors.keys().copied();
        for author in authors
            .clone()
            .filter(|author| after.is_none_or(|after| *author > after))
            .chain(authors.filter(|author| after.is_some_and(|after| *author <= after)))
        {
            if author == self.me() {
                continue;
            }
            let Some(state) = self.scoped_policy(store, author)? else {
                continue;
            };
            if !self.scoped_holders_current(store, &state.control, donor, self.me())? {
                continue;
            }
            let Body::State { holders, .. } = &state.control.body else {
                continue;
            };
            let Some(grant) = holders.get(&self.me()).copied() else {
                continue;
            };
            let mut plan = ScopedPrivatePlan {
                author,
                author_membership: state.control.author_membership,
                grant,
                before: None,
                legacy_gap,
            };
            // A legacy marker is activated by the native begin after selection.
            if legacy_gap.is_none() {
                self.scoped_archive_current(store, donor, &plan)?;
            }
            let snapshot = store.snapshot()?;
            plan.before = match private_index::author_oldest(
                &snapshot,
                &self.sek,
                &self.channel_id,
                &author,
                self.epoch,
            )? {
                AuthorIndex::Unready => {
                    return Err(Error::StreamRefused("private author index is not ready"));
                }
                AuthorIndex::Ready(record) => record.map(|record| Coordinate {
                    epoch: record.position.epoch,
                    generation: record.position.generation,
                    iteration: record.position.iteration,
                }),
            };
            return Ok(plan);
        }
        Err(Error::StreamRefused(
            "private archive authority unavailable",
        ))
    }
}
