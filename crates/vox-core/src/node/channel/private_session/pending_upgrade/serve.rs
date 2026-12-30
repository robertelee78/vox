//! Private serving uses the same compact permission view as receive/replay. Continuity and
//! the first donor incarnation save run on the native owner, never under the room lock.
//! An excluded recipient's own Denial, and a relay ask's holder authorization, are reads
//! alone: each is captured under the room lock ([`ChannelState::capture_scoped_facts`]) and
//! verified off it with the same checks.
use super::*;
#[cfg(feature = "authority-candidate")]
use crate::log::history::SignedEntryKind;
use crate::node::channel::private_policy::{Body as PolicyBody, Permission, VerifiedControl};
use crate::node::channel::session_projection::private_controls::{self, Slot};
use crate::node::history_budget::BufferCharge;
use crate::node::sessionstream::scoped;
use crate::node::sessionstream::{MAX_PAGE, PAGE_RECORDS};
use crate::node::store::Snapshot;

pub(super) struct ScopedServing {
    ask: scoped::Ask,
    peer: Digest32,
    holder: bool,
    charge: BufferCharge,
}

/// An off-actor native receipt. The physical writer must use this exact policy
/// stamp, removal generation, trust incarnation and joined expiry, not resample.
pub(crate) struct ScopedPage {
    pub(crate) page: scoped::Page,
    pub(crate) ask: scoped::Ask,
    pub(crate) policy_stamp: crate::node::channel::private_policy::PolicyStamp,
    pub(crate) removal_generation: u64,
    pub(crate) expiring: Option<crate::node::sessionstream::Expiring>,
    pub(crate) charge: BufferCharge,
}

/// A page with nothing in it yet. An excluded recipient's answer fills in `policy` alone.
fn empty_page(room: Digest32, epoch: u64, author: Digest32) -> scoped::Page {
    scoped::Page {
        room,
        epoch,
        author,
        policy: None,
        deliveries: Vec::new(),
        records: Vec::new(),
        floors: Vec::new(),
        head: None,
        sources: Vec::new(),
        next: Vec::new(),
        complete: false,
        current_signature: None,
    }
}

/// The public room facts a scoped page's principals are checked under: this node, the asking
/// peer and the author, each a current member of the settled room this node has not left.
/// Nothing private: no Drive state, Session index or history. `serve_scoped` borrows its
/// captured upgrade's; an excluded recipient's own Denial and a relay ask's holder
/// authorization are verified against the one [`ScopedFacts`] captures under the room lock,
/// off that lock. All run these same checks.
pub(crate) struct ScopedPrincipals<'a> {
    room: Digest32,
    epoch: u64,
    me: Digest32,
    settled: bool,
    me_left: bool,
    /// Membership incarnation by current member; `removed` holds the removed ones.
    memberships: &'a BTreeMap<Digest32, u64>,
    removed: &'a BTreeSet<Digest32>,
}

impl ScopedPrincipals<'_> {
    fn membership(&self, id: &Digest32) -> Option<u64> {
        (!self.removed.contains(id))
            .then(|| self.memberships.get(id).copied())
            .flatten()
    }

    /// The room is settled, this node has not left it, and this node, the peer and the
    /// author are its current, unremoved members.
    fn admit(&self, peer: &Digest32, author: &Digest32) -> Result<()> {
        let refused = || Error::StreamRefused("private Session room unavailable");
        if self.me_left
            || !self.settled
            || self.removed.contains(&self.me)
            || self.removed.contains(peer)
            || self.removed.contains(author)
            || !self.memberships.contains_key(&self.me)
            || !self.memberships.contains_key(peer)
            || !self.memberships.contains_key(author)
        {
            return Err(refused());
        }
        Ok(())
    }

    /// The author's Current state for this node.
    fn current(
        &self,
        snapshot: &Snapshot,
        sek: &Sek,
        author: &Digest32,
    ) -> Result<Option<private_controls::Saved>> {
        private_controls::read(
            snapshot,
            sek,
            &self.room,
            Slot::Current {
                author: *author,
                recipient: self.me,
            },
        )
    }

    /// Whether `state` is this room's, this epoch's, the asked author's, at that author's
    /// current membership.
    fn binds(&self, state: &VerifiedControl, author: &Digest32) -> bool {
        state.room == self.room
            && state.epoch == self.epoch
            && state.author == *author
            && self.membership(&state.author) == Some(state.author_membership)
    }

    /// An excluded peer can request only its own original denial from the author, never a
    /// State's remaining holder inventory. The Denial is read from its slot and is current
    /// only as this epoch's, under the membership the Current state names, no newer than that
    /// state, and for this recipient at its current membership. Other holder changes can
    /// advance State without replacing this recipient's original denial. A future denial is
    /// never current.
    fn denial(
        &self,
        snapshot: &Snapshot,
        sek: &Sek,
        state: &VerifiedControl,
        ask: &scoped::Ask,
        peer: &Digest32,
    ) -> Result<VerifiedControl> {
        let refused = || Error::StreamRefused("private Session room unavailable");
        if !matches!(ask.selection, scoped::Selection::Policy) || ask.author != self.me {
            return Err(refused());
        }
        let denial = private_controls::read(
            snapshot,
            sek,
            &self.room,
            Slot::Denial {
                author: ask.author,
                recipient: *peer,
            },
        )?
        .ok_or_else(refused)?;
        if denial.control.epoch != self.epoch
            || denial.control.author_membership != state.author_membership
            || denial.control.revision > state.revision
            || !matches!(&denial.control.body, PolicyBody::Denial {
                recipient, membership: admitted,
            } if *recipient == *peer && self.membership(peer) == Some(*admitted))
        {
            return Err(refused());
        }
        Ok(denial.control)
    }
}

/// What an off-lock verification of a scoped ask is checked against: the public room facts
/// above for this node, the peer and the author alone, with the room's key reader. No Drive
/// state, Session index, history or pending write is captured or reserved.
pub(crate) struct ScopedFacts {
    room: Digest32,
    epoch: u64,
    me: Digest32,
    settled: bool,
    me_left: bool,
    removal_generation: u64,
    sek: WeakSek,
    memberships: BTreeMap<Digest32, u64>,
    removed: BTreeSet<Digest32>,
}

impl ScopedFacts {
    fn principals(&self) -> ScopedPrincipals<'_> {
        ScopedPrincipals {
            room: self.room,
            epoch: self.epoch,
            me: self.me,
            settled: self.settled,
            me_left: self.me_left,
            memberships: &self.memberships,
            removed: &self.removed,
        }
    }

    /// The checks `serve_scoped` opens with, for this node, `peer` and `author`: the captured
    /// removal generation, the public room facts, and the author's exact Current state for this
    /// node, bound to this room, this epoch and the author's current membership.
    fn admitted(
        &self,
        store: &Store,
        sek: &Sek,
        author: &Digest32,
        peer: &Digest32,
    ) -> Result<(ScopedPrincipals<'_>, Snapshot, private_controls::Saved)> {
        let refused = || Error::StreamRefused("private Session room unavailable");
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let principals = self.principals();
        principals.admit(peer, author)?;
        let snapshot = store.snapshot()?;
        let current = principals
            .current(&snapshot, sek, author)?
            .ok_or_else(refused)?;
        if !principals.binds(&current.control, author) {
            return Err(refused());
        }
        Ok((principals, snapshot, current))
    }

    /// An excluded recipient's own Denial: the one Denial verifier `serve_scoped` runs, then
    /// the excluded recipient's own rule: the revision its ask claims is not beyond its
    /// Denial's. The answer carries that Denial alone, under the author's exact Current state
    /// stamp for the emission fence.
    pub(crate) fn denial(
        self,
        store: &Store,
        ask: scoped::Ask,
        peer: Digest32,
        charge: BufferCharge,
    ) -> Result<ScopedPage> {
        self.sek.with(|sek| {
            let (principals, snapshot, current) = self.admitted(store, sek, &ask.author, &peer)?;
            let denial = principals.denial(&snapshot, sek, &current.control, &ask, &peer)?;
            if ask.policy > denial.revision {
                return Err(Error::StreamRefused("private author unavailable"));
            }
            let mut page = empty_page(self.room, self.epoch, ask.author);
            page.policy = Some(denial.wire());
            Ok(ScopedPage {
                page,
                ask,
                policy_stamp: current.stamp,
                removal_generation: self.removal_generation,
                expiring: None,
                charge,
            })
        })
    }

    /// A relay ask's authorization, with the holder rule `serve_scoped` applies before any
    /// inventory lookup: the author's exact Current state holds this node as carrier and `peer`
    /// as recipient now. Nothing of the hidden inventory is read, so a refused ask has no
    /// page, receipt or pending write to reserve.
    pub(crate) fn relay_holder(
        self,
        store: &Store,
        author: Digest32,
        peer: Digest32,
    ) -> Result<()> {
        let refused = || Error::StreamRefused("private Session room unavailable");
        self.sek.with(|sek| {
            let (_, _, current) = self.admitted(store, sek, &author, &peer)?;
            let holds = |id: &Digest32| {
                current
                    .control
                    .current_holder(id, |id| self.principals().membership(id))
            };
            if !holds(&self.me) || !holds(&peer) {
                return Err(refused());
            }
            Ok(())
        })
    }
}

/// One image request naming this node's own sealed Session record: admitted only for the
/// exact `omp-media` record of `tag` and `media`, and only if the private serving rule below
/// would give `peer` that record now (#1171). Produces no page bytes.
pub(crate) struct MediaAdmission {
    pub(crate) peer: Digest32,
    pub(crate) hash: Digest32,
    pub(crate) holder: bool,
    pub(crate) tag: String,
    pub(crate) media: crate::node::shares::media::Binding,
}

impl ChannelState {
    /// Static protocol capability is independent of Drive and Session activity.
    pub(crate) fn prepare_scoped_probe(
        &self,
        store: &Store,
        room: Digest32,
        epoch: u64,
        peer: &Digest32,
    ) -> Result<u64> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || !self.settled
            || room != self.channel_id
            || epoch != self.epoch
            || self.has_left(&self.me())
            || !self.room_peer_current(store, peer)?
            || self.is_member_removed(store, &self.me())?
        {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        governance::removal_generation(store, &self.channel_id)
    }

    /// Unlike the obsolete global-cursor route, a post-introduction Current
    /// selection has no dependency on raw history migration or legacy floor replay.
    pub(crate) fn prepare_pending_scoped_private_page(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        ask: scoped::Ask,
        peer: Digest32,
        holders: &BTreeSet<Digest32>,
        charge: BufferCharge,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || !self.settled
            || self.has_left(&self.me())
            || ask.room != self.channel_id
            || ask.epoch != self.epoch
            || ask.author_membership != self.admission(&ask.author).0
            || !self.room_peer_current(store, &peer)?
            || !self.room_peer_current(store, &ask.author)?
            || self.is_member_removed(store, &self.me())?
            || ask.offer.is_some()
            || ask.unopenable.is_some()
            || !ask.held.is_empty()
        {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        self.prepare_private_component(
            store,
            owner,
            crate::time::Ms(self.now_hint),
            false,
            Work::ScopedServe(ScopedServing {
                ask,
                peer,
                holder: holders.contains(&peer),
                charge,
            }),
        )
    }

    /// Capture under the room lock for an off-lock verification ([`ScopedFacts::denial`],
    /// [`ScopedFacts::relay_holder`]): the public probe, then exactly the membership facts
    /// `capture_private_component` takes for this node, the peer and the asked author, at the
    /// author membership the ask names. Nothing else of the room crosses the lock.
    pub(crate) fn capture_scoped_facts(
        &self,
        store: &Store,
        room: Digest32,
        epoch: u64,
        peer: &Digest32,
        author: Digest32,
        author_membership: u64,
    ) -> Result<ScopedFacts> {
        let removal_generation = self.prepare_scoped_probe(store, room, epoch, peer)?;
        if self.scoped_membership(author) != Some(author_membership) {
            return Err(Error::StreamRefused("private author membership changed"));
        }
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(
            &snapshot,
            &self.sek,
            &self.channel_id,
            self.genesis.creator_pubkey().fingerprint(),
            self.now_hint,
        )?;
        let mut removed = BTreeSet::new();
        for id in [self.me(), *peer, author] {
            if view.is_member_removed(&id)? {
                removed.insert(id);
            }
        }
        governance::check_removal_generation(
            store,
            &self.sek,
            &self.channel_id,
            removal_generation,
        )?;
        let memberships = [self.me(), *peer, author]
            .into_iter()
            .filter(|id| {
                self.authors.contains_key(id) && !self.has_left(id) && !removed.contains(id)
            })
            .map(|id| (id, self.admission(&id).0))
            .collect();
        Ok(ScopedFacts {
            room,
            epoch,
            me: self.me(),
            settled: self.settled,
            me_left: self.has_left(&self.me()),
            removal_generation,
            sek: self.sek.reader(),
            memberships,
            removed,
        })
    }

    /// Check the room and peer preconditions for a private media request.
    pub(crate) fn prepare_pending_private_admission(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        admission: MediaAdmission,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || self.needs_session_upgrade()
            || !self.private_peer_current(store, &admission.peer)?
        {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        self.index_session_floors(store)?;
        self.prepare_private_component(
            store,
            owner,
            crate::time::Ms(self.now_hint),
            false,
            Work::Admit(admission),
        )
    }
}

impl PendingUpgrade {
    pub(super) fn serve_scoped(
        &mut self,
        store: &Store,
        sek: &Sek,
        serving: ScopedServing,
    ) -> Result<ScopedPage> {
        let ScopedServing {
            ask,
            peer,
            holder,
            charge,
        } = serving;
        let refused = || Error::StreamRefused("private Session room unavailable");
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let principals = ScopedPrincipals {
            room: self.room,
            epoch: self.epoch,
            me: self.me,
            settled: self.settled,
            me_left: self.me_left,
            memberships: &self.memberships,
            removed: &self.removed,
        };
        principals.admit(&peer, &ask.author)?;
        let snapshot = store.snapshot()?;
        let current = principals
            .current(&snapshot, sek, &ask.author)?
            .ok_or_else(refused)?;
        let state = &current.control;
        let membership = |id: &Digest32| principals.membership(id);
        let mut page = empty_page(self.room, self.epoch, ask.author);
        if !principals.binds(state, &ask.author) {
            return Err(refused());
        }
        let carrier = state.current_holder(&self.me, membership);
        let recipient = state.current_holder(&peer, membership);
        if !carrier || !recipient || (ask.author == self.me && !holder) {
            page.policy = Some(
                principals
                    .denial(&snapshot, sek, state, &ask, &peer)?
                    .wire(),
            );
            return Ok(ScopedPage {
                page,
                ask,
                policy_stamp: current.stamp,
                removal_generation: self.removal_generation,
                expiring: None,
                charge,
            });
        }
        if ask.policy > state.revision {
            return Err(refused());
        }
        page.policy = Some(state.wire());
        let mut expiring = None;
        let mut delivered = BTreeSet::new();
        if let PolicyBody::State { effective, .. } = &state.body {
            self.scoped_delivery(
                &snapshot,
                sek,
                state,
                &peer,
                effective.generation,
                &mut delivered,
                &mut page,
                matches!(ask.selection, scoped::Selection::Current { .. }),
            )?;
        }
        if let Some(generation) = ask.answer_delivery {
            self.scoped_delivery(
                &snapshot,
                sek,
                state,
                &peer,
                generation,
                &mut delivered,
                &mut page,
                matches!(ask.selection, scoped::Selection::Current { .. }),
            )?;
        }
        // The exact state is checked before any Current directory or raw author
        // index lookup. A stale state cannot serve a newer generation below.
        match &ask.selection {
            scoped::Selection::Policy => {}
            scoped::Selection::Current { resume, seen, .. } => {
                if ask.author != self.me {
                    return Err(refused());
                }
                #[cfg(not(feature = "authority-candidate"))]
                {
                    let _ = (resume, seen);
                    return Err(refused());
                }
                #[cfg(feature = "authority-candidate")]
                {
                    use crate::node::channel::session_projection::current_view;
                    let own_tip = current_view::own_tip(&snapshot, sek, &self.room, &self.me)?;
                    // Older c917 directories have no own marker. A fixed constant
                    // preserves independence from incoming private activity.
                    let PolicyBody::State { effective, .. } = &state.body else {
                        return Err(refused());
                    };
                    if own_tip.is_some_and(|(_, at)| {
                        at.epoch != state.epoch || at.generation > effective.generation
                    }) {
                        return Err(refused());
                    }
                    let through = own_tip.map_or(u64::MAX, |(id, _)| id);
                    let mut e = crate::cbor::Encoder::new();
                    e.array(3);
                    if let Some(seen) = seen {
                        seen.put(&mut e);
                    } else {
                        e.array(0);
                    }
                    e.uint(through).bytes(&state.hash());
                    let stamp = crate::hash::sha256_concat(&[
                        b"vox/private-current-directory/v1\0",
                        &self.room,
                        &self.me,
                        &peer,
                        &self.epoch.to_be_bytes(),
                        &self.removal_generation.to_be_bytes(),
                        &self.retention.generation.to_be_bytes(),
                        &e.finish(),
                    ]);
                    let walk = current_view::scoped_page(
                        &snapshot,
                        sek,
                        &self.room,
                        current_view::Resume::open(resume, sek, &stamp)?,
                        *seen,
                        through,
                    )?;
                    page.next = walk
                        .next
                        .map(|next| next.seal(sek, &stamp))
                        .transpose()?
                        .unwrap_or_default();
                    page.complete = page.next.is_empty();
                    let mut selected = BTreeSet::new();
                    for (id, before) in walk.records.into_iter().zip(walk.before) {
                        if !selected.insert(id) {
                            continue;
                        }
                        let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                            continue;
                        };
                        let (floor, source) =
                            match self.scoped_record(store, sek, &snapshot, state, &peer, &saved) {
                                Ok(Some(record)) => record,
                                Ok(None) => continue,
                                Err(error)
                                    if floor_index::preparing(&error)
                                        || floor_index::refreshing(&error) =>
                                {
                                    continue;
                                }
                                Err(error) => return Err(error),
                            };
                        if floor.is_some() {
                            match self.scoped_head(store, sek, &ask.author, &mut page) {
                                Ok(()) => {}
                                Err(error)
                                    if floor_index::preparing(&error)
                                        || floor_index::refreshing(&error) =>
                                {
                                    continue;
                                }
                                Err(error) => return Err(error),
                            }
                        }
                        let wire = saved.record.wire();
                        let had_source = source.as_ref().is_some_and(|source| {
                            page.sources
                                .iter()
                                .any(|saved| saved.generation == source.generation)
                        });
                        let added_source = source.is_some() && !had_source;
                        if let Some(source) = source.filter(|_| !had_source) {
                            page.sources.push(source);
                        }
                        page.records.push(wire);
                        page.floors.push(floor);
                        if self.scoped_wire_size(&page, true) > MAX_PAGE {
                            page.records.pop();
                            page.floors.pop();
                            if added_source {
                                page.sources.pop();
                            }
                            page.next = before.seal(sek, &stamp)?;
                            page.complete = false;
                            break;
                        }
                        expiring = Some(self.expiring(&saved).join(expiring.take())?);
                        self.scoped_delivery(
                            &snapshot,
                            sek,
                            state,
                            &peer,
                            saved.record.message.header.chain_id,
                            &mut delivered,
                            &mut page,
                            true,
                        )?;
                    }
                }
            }
            selection => {
                use private_index::{AuthorIndex, AuthorPage, AuthorPosition};
                let position = |at: &scoped::Coordinate| AuthorPosition {
                    epoch: at.epoch,
                    generation: at.generation,
                    iteration: at.iteration,
                };
                let mut selected = match selection {
                    scoped::Selection::Exact(coordinates) => {
                        let mut records = Vec::with_capacity(coordinates.len());
                        for at in coordinates {
                            if state.permits(
                                &self.me,
                                &peer,
                                &ask.author,
                                at.epoch,
                                at.position(),
                                membership,
                            ) == Permission::Refused
                            {
                                continue;
                            }
                            match private_index::author_exact(
                                &snapshot,
                                sek,
                                &self.room,
                                &ask.author,
                                position(at),
                            )? {
                                AuthorIndex::Unready => {
                                    return Err(Error::StreamRefused(floor_index::PREPARING));
                                }
                                AuthorIndex::Ready(Some(record)) => records.push(record),
                                AuthorIndex::Ready(None) => {}
                            }
                        }
                        records
                    }
                    _ => {
                        let PolicyBody::State {
                            effective, holders, ..
                        } = &state.body
                        else {
                            return Err(refused());
                        };
                        let start = holders.get(&peer).ok_or_else(refused)?.start;
                        let lower = AuthorPosition {
                            epoch: state.epoch,
                            generation: start.generation,
                            iteration: start.iteration,
                        };
                        // Native iterations cannot reach u64::MAX. This indexed upper
                        // sentinel includes every original covered by the current state,
                        // without reading any later-generation body.
                        let upper = AuthorPosition {
                            epoch: state.epoch,
                            generation: effective.generation,
                            iteration: u64::MAX,
                        };
                        let mut prefix = Vec::new();
                        let query = match selection {
                            scoped::Selection::Newest => Some(AuthorPage::Before(upper)),
                            scoped::Selection::After(at) if position(at) >= upper => None,
                            scoped::Selection::After(at) => {
                                if position(at) < lower {
                                    match private_index::author_exact(
                                        &snapshot,
                                        sek,
                                        &self.room,
                                        &ask.author,
                                        lower,
                                    )? {
                                        AuthorIndex::Unready => {
                                            return Err(Error::StreamRefused(
                                                floor_index::PREPARING,
                                            ));
                                        }
                                        AuthorIndex::Ready(Some(record)) => prefix.push(record),
                                        AuthorIndex::Ready(None) => {}
                                    }
                                }
                                Some(AuthorPage::After(position(at).max(lower)))
                            }
                            scoped::Selection::Before(at) if position(at) <= lower => None,
                            scoped::Selection::Before(at) => {
                                Some(AuthorPage::Before(position(at).min(upper)))
                            }
                            _ => return Err(refused()),
                        };
                        if let Some(query) = query {
                            match private_index::author_records(
                                &snapshot,
                                sek,
                                &self.room,
                                &ask.author,
                                query,
                                PAGE_RECORDS + 1 - prefix.len(),
                            )? {
                                AuthorIndex::Unready => {
                                    return Err(Error::StreamRefused(floor_index::PREPARING));
                                }
                                AuthorIndex::Ready(records) => prefix.extend(records),
                            }
                        }
                        prefix
                    }
                };
                selected.retain(|locator| {
                    state.permits(
                        &self.me,
                        &peer,
                        &locator.author,
                        locator.position.epoch,
                        crate::node::channel::private_policy::Position {
                            generation: locator.position.generation,
                            iteration: locator.position.iteration,
                        },
                        membership,
                    ) != Permission::Refused
                });
                page.complete = selected.len() <= PAGE_RECORDS;
                for locator in selected.into_iter().take(PAGE_RECORDS) {
                    let Some(saved) = self.at_in(&snapshot, sek, locator.id)? else {
                        continue;
                    };
                    let h = &saved.record.message.header;
                    if saved.record.hash() != locator.hash
                        || h.author_id != locator.author
                        || h.epoch != locator.position.epoch
                        || h.chain_id != locator.position.generation
                        || h.iteration != locator.position.iteration
                    {
                        return Err(Error::MalformedAtRest("private author original binding"));
                    }
                    let Some((floor, source)) =
                        self.scoped_record(store, sek, &snapshot, state, &peer, &saved)?
                    else {
                        continue;
                    };
                    let at = scoped::Coordinate::of(&saved.record);
                    let had_source = source.as_ref().is_some_and(|source| {
                        page.sources
                            .iter()
                            .any(|saved| saved.generation == source.generation)
                    });
                    let added_source = source.is_some() && !had_source;
                    if let Some(source) = source.filter(|_| !had_source) {
                        page.sources.push(source);
                    }
                    if floor.is_some() {
                        self.scoped_head(store, sek, &ask.author, &mut page)?;
                    }
                    page.records.push(saved.record.wire());
                    page.floors.push(floor);
                    let mut next = crate::cbor::Encoder::new();
                    at.put(&mut next);
                    let previous_next = std::mem::replace(&mut page.next, next.finish());
                    if self.scoped_wire_size(&page, false) > MAX_PAGE {
                        page.records.pop();
                        page.floors.pop();
                        if added_source {
                            page.sources.pop();
                        }
                        page.next = previous_next;
                        page.complete = false;
                        break;
                    }
                    expiring = Some(self.expiring(&saved).join(expiring.take())?);
                    self.scoped_delivery(
                        &snapshot,
                        sek,
                        state,
                        &peer,
                        h.chain_id,
                        &mut delivered,
                        &mut page,
                        false,
                    )?;
                }
                if page.complete {
                    page.next.clear();
                } else if page.next.is_empty() {
                    return Err(refused());
                }
            }
        }
        page.sources.sort_by_key(|source| source.generation);
        Ok(ScopedPage {
            page,
            ask,
            policy_stamp: current.stamp,
            removal_generation: self.removal_generation,
            expiring,
            charge,
        })
    }

    fn scoped_wire_size(&self, page: &scoped::Page, current: bool) -> usize {
        // Reserve a possible sealed continuation when this directory quantum would
        // otherwise finish. The codec counts the exact future signature without
        // copying any original record or control payload.
        page.encoded_len(current)
            + 4
            + if current && page.next.is_empty() {
                102
            } else {
                0
            }
    }

    fn scoped_head(
        &self,
        store: &Store,
        sek: &Sek,
        author: &Digest32,
        page: &mut scoped::Page,
    ) -> Result<()> {
        if page.head.is_some() {
            return Ok(());
        }
        let read = self.index.read(store, sek, &self.room)?;
        page.head = read
            .sparse_author(author, crate::log::history::LogScope::Public)?
            .and_then(|state| state.committed)
            .map(|id| read.history_head(&id))
            .transpose()?
            .flatten()
            .map(|head| Box::new(head.target()));
        if page.head.is_none() {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // Append one checked generation's original to this existing bounded page.
    fn scoped_delivery(
        &self,
        snapshot: &crate::node::store::Snapshot,
        sek: &Sek,
        state: &crate::node::channel::private_policy::VerifiedControl,
        peer: &Digest32,
        generation: u64,
        delivered: &mut BTreeSet<u64>,
        page: &mut scoped::Page,
        current: bool,
    ) -> Result<()> {
        if page.deliveries.len() == PAGE_RECORDS || !delivered.insert(generation) {
            return Ok(());
        }
        if let Some(delivery) = private_controls::read(
            snapshot,
            sek,
            &self.room,
            Slot::Delivery {
                author: state.author,
                recipient: *peer,
                generation,
            },
        )? {
            if state.accepts_delivery(&delivery.control, peer) {
                page.deliveries.push(delivery.control.wire());
                if self.scoped_wire_size(page, current) > MAX_PAGE {
                    page.deliveries.pop();
                }
            }
        }
        Ok(())
    }

    /// Old authenticated originals carry their unchanged native floor proof;
    /// only new-domain originals may rely on the current policy alone.
    #[allow(clippy::type_complexity)]
    fn scoped_record(
        &self,
        store: &Store,
        sek: &Sek,
        snapshot: &crate::node::store::Snapshot,
        state: &crate::node::channel::private_policy::VerifiedControl,
        peer: &Digest32,
        saved: &Stored,
    ) -> Result<Option<(Option<(u64, u64)>, Option<scoped::GenerationSources>)>> {
        let h = &saved.record.message.header;
        if saved.record.room != self.room
            || h.author_id != state.author
            || h.channel_id
                != if saved.record.uses_private_policy() {
                    crate::node::drive::policy_drive_channel(&self.room)
                } else {
                    crate::node::drive::drive_channel(&self.room)
                }
        {
            return Err(Error::MalformedAtRest("private scoped original binding"));
        }
        let permission = crate::node::channel::private_policy::exchange::record_permission(
            state.permits(
                &self.me,
                peer,
                &h.author_id,
                h.epoch,
                crate::node::channel::private_policy::Position {
                    generation: h.chain_id,
                    iteration: h.iteration,
                },
                |id| {
                    (!self.removed.contains(id))
                        .then(|| self.memberships.get(id).copied())
                        .flatten()
                },
            ),
            &saved.record,
        );
        if permission == Permission::Refused
            || expired(
                saved,
                self.now,
                self.retention,
                &entry_store::fence_snapshot(snapshot, sek, &self.room),
            )?
            || !self.permitted_to_with_policy(store, sek, &saved.record, peer, state)?
        {
            return Ok(None);
        }
        saved.record.verify(
            &self.room,
            self.authors
                .get(&h.author_id)
                .ok_or(Error::StreamRefused("private Session room unavailable"))?,
        )?;
        if permission == Permission::Permitted {
            return Ok(Some((None, None)));
        }
        let member = *self
            .memberships
            .get(peer)
            .ok_or(Error::StreamRefused("private Session room unavailable"))?;
        let (_, floor, first) = floor_index::floor(
            Transaction::Snapshot(snapshot),
            sek,
            &self.room,
            &(h.author_id, *peer, h.epoch, h.chain_id),
        )?
        .filter(|(membership, floor, _)| *membership == member && h.iteration >= *floor)
        .ok_or(Error::StreamRefused(floor_index::REFRESHING))?;
        let original = |recipient| -> Result<Option<(u64, crate::log::history::EntryReference)>> {
            Ok(floor_index::original_floor(
                Transaction::Snapshot(snapshot),
                sek,
                &self.room,
                &(h.author_id, recipient, h.epoch, h.chain_id),
            )?
            .map(|((_, _, first), seq, hash)| {
                (
                    first,
                    crate::log::history::EntryReference {
                        author: h.author_id,
                        seq,
                        hash,
                    },
                )
            }))
        };
        let source = match (original(h.author_id)?, original(*peer)?) {
            (Some((source_first, own)), Some((_, recipient))) => {
                #[cfg(feature = "authority-candidate")]
                let package = {
                    use crate::node::channel::session_projection::current_view;
                    if h.author_id == self.me {
                        let read = self.index.read(store, sek, &self.room)?;
                        current_view::generation_package(
                            snapshot, sek, &self.room, peer, h.chain_id,
                        )?
                        .map(|seq| read.history_position_header(&h.author_id, seq))
                        .transpose()?
                        .flatten()
                        .filter(|entry| {
                            entry.skeleton.epoch == h.epoch
                                && entry.skeleton.v2.as_ref().is_some_and(|v| {
                                    v.kind == SignedEntryKind::KeyPackage
                                        && v.recipient == Some(*peer)
                                })
                        })
                        .map(|entry| {
                            crate::log::history::EntryReference {
                                author: h.author_id,
                                seq: entry.skeleton.seq,
                                hash: entry.entry_hash(),
                            }
                        })
                    } else {
                        None
                    }
                };
                #[cfg(not(feature = "authority-candidate"))]
                let package = None;
                Some(scoped::GenerationSources {
                    generation: h.chain_id,
                    first: source_first,
                    own,
                    recipient,
                    package,
                })
            }
            _ => return Err(Error::StreamRefused(floor_index::REFRESHING)),
        };
        Ok(Some((Some((floor, first)), source)))
    }

    /// Serve's `permitted` conjunction for one exact own record (removal generation, removed
    /// members, unexpired, drive holder, unchanged per-recipient `permitted_to`), plus the
    /// record's binding to the image. OMP media is only ever sealed as a private-proof record
    /// (`PendingSession` via `Record::new`); a legacy public entry is never this image's.
    /// Admitted: what the record's image may not outlive once written to the peer (ADR-056
    /// D-5), as the record itself.
    pub(super) fn admit(
        &self,
        store: &Store,
        sek: &Sek,
        admission: &MediaAdmission,
    ) -> Result<Option<crate::node::sessionstream::Expiring>> {
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        if !admission.holder
            || self.removed.contains(&admission.peer)
            || self.removed.contains(&self.me)
        {
            return Ok(None);
        }
        let snapshot = store.snapshot()?;
        let Some(id) = private_index::find(&snapshot, sek, &self.room, &admission.hash)? else {
            return Ok(None);
        };
        let Some(saved) = self.at_in(&snapshot, sek, id)? else {
            return Ok(None);
        };
        let bound = saved.record.hash() == admission.hash
            && saved.record.legacy_entry().is_none()
            && saved.record.message.header.author_id == self.me
            && !expired(
                &saved,
                self.now,
                self.retention,
                &entry_store::fence_snapshot(&snapshot, sek, &self.room),
            )?
            && saved.row.as_ref().is_some_and(|row| {
                row.entry_hash == admission.hash
                    && admission.media.names(row, &self.me, &admission.tag)
            });
        Ok(
            (bound && self.permitted_to(store, sek, &saved.record, &admission.peer)?)
                .then(|| self.expiring(&saved)),
        )
    }

    /// What `saved`'s bytes may not outlive on a page (`sessionstream::Expiring`): its deadline
    /// under the lifetimes this serve reads with, and their generation, checked at each write.
    fn expiring(&self, saved: &Stored) -> crate::node::sessionstream::Expiring {
        crate::node::sessionstream::Expiring {
            until: deadline(saved, self.retention).unwrap_or(u64::MAX),
            generation: self.retention.generation,
            current: Arc::clone(&self.retention_published),
        }
    }
}
