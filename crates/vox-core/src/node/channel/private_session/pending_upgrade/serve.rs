//! Private serving uses the same compact permission view as receive/replay. Continuity and
//! the first donor incarnation save run on the native owner, never under the room lock.
use super::*;
#[cfg(feature = "authority-candidate")]
use crate::log::history::SignedEntryKind;
use crate::node::history_budget::BufferCharge;
use crate::node::sessionstream::{MAX_PAGE, MAX_RECORD, PAGE_OVERHEAD, PAGE_RECORDS};

pub(super) struct Served {
    pub page: Option<Page>,
    #[cfg(feature = "authority-candidate")]
    pub end: Option<Box<EndRefresh>>,
}

#[cfg(feature = "authority-candidate")]
pub(crate) struct EndRefresh {
    pub(crate) ask: Ask,
    pub(crate) peer: Digest32,
    pub(crate) selector: crate::node::channel::pending_session::EndSelector,
}

pub(super) struct Serving {
    ask: Ask,
    peer: Digest32,
    holder: bool,
    charge: BufferCharge,
    incarnation: Option<Digest32>,
    cursors: BTreeMap<Digest32, Cursor>,
    demands: BTreeMap<Digest32, PullDemand>,
    binding: Digest32,
}

impl CompletedUpgrade {
    /// Return only the original page request whose bounded local preparation advanced.
    /// Taking it releases the old page reservation before the installer and next quantum.
    pub(crate) fn take_preparing_serve_ask(&mut self) -> Option<Ask> {
        if !self.result.as_ref().is_err_and(Self::serve_preparing) {
            return None;
        }
        match std::mem::replace(&mut self.pending.work, Work::Controls) {
            Work::Serve(serving) => Some(serving.ask),
            work => {
                self.pending.work = work;
                None
            }
        }
    }

    pub(crate) fn serve_preparing(error: &Error) -> bool {
        floor_index::preparing(error)
    }
}

/// One quantum of a connection teller's discovery walk (ruling-private-tip §1, §4): below
/// `before` and above `floor`, the newest retained, unexpired record the serve's own
/// `permitted` would give `peer` now. At most `WORK_ROWS` records and `WORK_BYTES` per quantum.
/// A looking quantum (`write: false`) only reads: it holds no publication ownership and writes
/// nothing; a step that must write (a permission preparation step, the first donor incarnation)
/// is a writing quantum under the room's pending-write ownership.
pub(crate) struct Discovery {
    peer: Digest32,
    holder: bool,
    before: u64,
    floor: u64,
    incarnation: Option<Digest32>,
    cursors: BTreeMap<Digest32, Cursor>,
    demands: BTreeMap<Digest32, PullDemand>,
    binding: Digest32,
    write: bool,
}

impl Discovery {
    /// Only reads (`PendingUpgrade::read_only`).
    pub(super) fn looks(&self) -> bool {
        !self.write
    }
}

/// The most record bytes one discovery quantum reads (`WORK_BYTES`): the capacity its caller
/// admits it under.
pub(crate) const QUANTUM_BYTES: usize = super::super::WORK_BYTES;

/// What one discovery quantum found.
pub(crate) enum Discovered {
    /// The newest record the peer may be served now: the donor-local cursor a Have tells it,
    /// with the removal generation this decision was made under (its write is fenced on it).
    Found(Cursor, u64),
    /// The quantum examined its bound; the walk goes on below this position.
    Below(u64),
    /// Nothing between the floor and the walk's bound may be served to the peer.
    Exhausted,
    /// A permission fact is not known here yet: an author's Session controls not current (any
    /// author's, for the whole walk), or a fact the next record needs. The walk stays at this
    /// position until that fact's own event (`history_stream::private::Wait::Author`). The
    /// author named: the one whose facts are missing.
    Waiting(u64, Digest32),
    /// Every fact the next record's permission needs is here, but its bounded local
    /// preparation has more steps (progress saved): the walk stays at this position and its
    /// teller schedules the next quantum itself.
    Preparing(u64),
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
    pub(crate) fn prepare_pending_private_page(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        ask: Ask,
        peer: Digest32,
        holders: &BTreeSet<Digest32>,
        charge: BufferCharge,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || self.needs_session_upgrade()
            || ask.room != self.channel_id
            || ask.epoch != self.epoch
            || !self.private_peer_current(store, &peer)?
        {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        #[cfg(feature = "authority-candidate")]
        let archive = ask.query.archive();
        #[cfg(not(feature = "authority-candidate"))]
        let archive = true;
        if archive {
            self.index_session_floors(store)?;
        }
        let serving = Serving {
            ask,
            peer,
            holder: holders.contains(&peer),
            charge,
            incarnation: self.private_sessions.incarnation,
            cursors: if self.private_sessions.incarnation.is_none() {
                self.private_sessions.cursors.clone()
            } else {
                BTreeMap::new()
            },
            demands: self.private_sessions.demands.clone(),
            binding: self.private_pull_binding(),
        };
        self.prepare_private_component(
            store,
            owner,
            crate::time::Ms(self.now_hint),
            false,
            Work::Serve(serving),
        )
    }

    /// One quantum of discovery for `peer` (`Discovery`): the same room and peer preconditions
    /// as a served page, then a bounded native step. Required Session controls are checked
    /// off the room's lock. A missing fact waits for that author (`Discovered::Waiting`). A
    /// looking quantum (`write: false`) is only captured: no pending-write ownership, no history
    /// pin; nothing of it is installed. A writing quantum takes the room's pending-write
    /// ownership, which its caller releases before the next quantum.
    pub(crate) fn prepare_pending_private_discovery(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        peer: Digest32,
        holders: &BTreeSet<Digest32>,
        (before, floor): (u64, u64),
        write: bool,
    ) -> Result<Box<PendingUpgrade>> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.poisoned.get()
            || self.needs_session_upgrade()
            || !self.private_peer_current(store, &peer)?
        {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        let discovery = Discovery {
            peer,
            holder: holders.contains(&peer),
            before,
            floor,
            incarnation: self.private_sessions.incarnation,
            cursors: if self.private_sessions.incarnation.is_none() {
                self.private_sessions.cursors.clone()
            } else {
                BTreeMap::new()
            },
            demands: self.private_sessions.demands.clone(),
            binding: self.private_pull_binding(),
            write,
        };
        let now = crate::time::Ms(self.now_hint);
        if !write {
            return self.capture_private_component(store, now, false, Work::Discover(discovery));
        }
        self.prepare_private_component(store, owner, now, false, Work::Discover(discovery))
    }

    /// The same room/peer preconditions as [`Self::prepare_pending_private_page`].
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

    /// The donor incarnation, created (and saved with the cursors) the first time it is needed:
    /// a bounded local prerequisite of a served page or a found anchor.
    #[allow(clippy::too_many_arguments)] // Original cursor source and publication check stay together.
    fn served_incarnation(
        &mut self,
        store: &Store,
        sek: &Sek,
        incarnation: Option<Digest32>,
        cursors: &BTreeMap<Digest32, Cursor>,
        demands: &BTreeMap<Digest32, PullDemand>,
        binding: Digest32,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<Digest32> {
        if let Some(incarnation) = incarnation {
            return Ok(incarnation);
        }
        let mut incarnation = [0; 32];
        getrandom::fill(&mut incarnation).map_err(|_| Error::Rng)?;
        self.save_cursor(
            store,
            sek,
            cursors,
            demands,
            (Some(incarnation), binding),
            (None, None),
            None,
            check,
        )?;
        self.incarnation = Some(incarnation);
        Ok(incarnation)
    }

    /// One bounded quantum of a teller's discovery walk (`Discovery`). Only the local teller
    /// commissions it; a remote ask never does.
    pub(super) fn discover(
        &mut self,
        store: &Store,
        sek: &Sek,
        discovery: Discovery,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<Discovered> {
        let Discovery {
            peer,
            holder,
            mut before,
            floor,
            incarnation,
            cursors,
            demands,
            binding,
            write,
        } = discovery;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        if self.removed.contains(&peer) || self.removed.contains(&self.me) {
            return Ok(Discovered::Exhausted);
        }
        // Current discovery checks each record's actual author below.
        #[cfg(not(feature = "authority-candidate"))]
        {
            let read = self.index.read(store, sek, &self.room)?;
            for (author, head) in &self.heads {
                if !control_ready(&read, sek, &self.room, author, *head, self.controls_pending)? {
                    return Ok(Discovered::Waiting(before, *author));
                }
            }
        }
        let mut bytes = 0usize;
        // A writing quantum exists only for the one record whose step must write; the records
        // below it are looked at again by looking quanta.
        let rows = if write { 1 } else { super::super::WORK_ROWS };
        // One snapshot for every locator and record this quantum reads: a record whose
        // locator it selected cannot be expired away between the two reads.
        let snapshot = store.snapshot()?;
        for _ in 0..rows {
            if bytes >= super::super::WORK_BYTES {
                break;
            }
            let Some(id) = private_index::arrival_before(&snapshot, sek, &self.room, Some(before))?
            else {
                return Ok(Discovered::Exhausted);
            };
            if id <= floor {
                return Ok(Discovered::Exhausted);
            }
            // A record gone in this snapshot is not a fact to wait for: it is skipped.
            let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                before = id;
                continue;
            };
            bytes = bytes.saturating_add(saved.record.message.ciphertext.len());
            // The serve's `permitted` conjunction, exactly; a fact not known yet is a wait.
            let allowed = !expired(
                &saved,
                self.now,
                self.retention,
                &entry_store::fence_snapshot(&snapshot, sek, &self.room),
            )? && (saved.record.message.header.author_id != self.me || holder)
                && match self.permitted_to(store, sek, &saved.record, &peer) {
                    Ok(allowed) => allowed,
                    Err(error) if floor_index::preparing(&error) => {
                        return Ok(Discovered::Preparing(before));
                    }
                    Err(error) if floor_index::refreshing(&error) => {
                        return Ok(Discovered::Waiting(
                            before,
                            saved.record.message.header.author_id,
                        ));
                    }
                    Err(error) => return Err(error),
                };
            // The first donor incarnation is a write: a looking quantum leaves it to a writing
            // one, at this same position.
            if allowed && incarnation.is_none() && !write {
                return Ok(Discovered::Preparing(before));
            }
            if allowed {
                let incarnation = self.served_incarnation(
                    store,
                    sek,
                    incarnation,
                    &cursors,
                    &demands,
                    binding,
                    check,
                )?;
                return Ok(Discovered::Found(
                    Cursor {
                        incarnation,
                        after: id,
                    },
                    self.removal_generation,
                ));
            }
            before = id;
        }
        Ok(Discovered::Below(before))
    }

    pub(super) fn serve(
        &mut self,
        store: &Store,
        sek: &Sek,
        serving: Serving,
        check: &impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<Served> {
        let Serving {
            ask,
            peer,
            holder,
            charge,
            incarnation,
            cursors,
            demands,
            binding,
        } = serving;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        if self.removed.contains(&peer) || self.removed.contains(&self.me) {
            return Err(Error::StreamRefused("private Session room unavailable"));
        }
        let incarnation =
            self.served_incarnation(store, sek, incarnation, &cursors, &demands, binding, check)?;
        let mut page = Page {
            revision: 0,
            removal_generation: Some(self.removal_generation),
            query: ask.query,
            cursor: Cursor {
                incarnation,
                after: 0,
            },
            more: false,
            records: Vec::new(),
            positions: Vec::new(),
            hints: Vec::new(),
            #[cfg(feature = "authority-candidate")]
            current: None,
            expiring: None,
            charge,
        };
        #[cfg(feature = "authority-candidate")]
        let mut end_refresh = None;
        let filled = (|| -> Result<()> {
            let mut wire_bytes = PAGE_OVERHEAD;
            let snapshot = store.snapshot()?;
            let permitted = |saved: &Stored| -> Result<bool> {
                Ok(!expired(
                    saved,
                    self.now,
                    self.retention,
                    &entry_store::fence_snapshot(&snapshot, sek, &self.room),
                )? && (saved.record.message.header.author_id != self.me || holder)
                    && self.permitted_to(store, sek, &saved.record, &peer)?)
            };
            match &page.query {
                #[cfg(feature = "authority-candidate")]
                PrivateQuery::Current { through, .. } | PrivateQuery::Reconcile { through, .. } => {
                    use crate::node::channel::session_projection::current_view;
                    use crate::node::sessionstream::current::View;
                    let refused = || Error::StreamRefused("private Session room unavailable");
                    let membership = *self.memberships.get(&peer).ok_or_else(refused)?;
                    if !holder || through.incarnation != incarnation || through.after == 0 {
                        return Err(refused());
                    }
                    let anchor = self
                        .at_in(&snapshot, sek, through.after)?
                        .ok_or_else(refused)?;
                    if !permitted(&anchor)? {
                        return Err(refused());
                    }
                    let seen = if ask.cursor.incarnation == incarnation {
                        ask.cursor.after
                    } else {
                        0
                    };
                    let stamp = crate::hash::sha256_concat(&[
                        b"vox/current-session-walk/v1",
                        &self.room,
                        &self.me,
                        &peer,
                        &self.epoch.to_be_bytes(),
                        &membership.to_be_bytes(),
                        &self.removal_generation.to_be_bytes(),
                        &incarnation,
                        &through.after.to_be_bytes(),
                        &seen.to_be_bytes(),
                        &private_index::permission_generation(store, &self.room)?.to_be_bytes(),
                    ]);
                    let (records, next) = match &page.query {
                        PrivateQuery::Current { resume, .. } => {
                            let walk = current_view::page(
                                &snapshot,
                                sek,
                                &self.room,
                                current_view::Resume::open(resume, sek, &stamp)?,
                                seen,
                                through.after,
                            )?;
                            (
                                walk.records,
                                walk.next
                                    .map(|x| x.seal(sek, &stamp))
                                    .transpose()?
                                    .unwrap_or_default(),
                            )
                        }
                        PrivateQuery::Reconcile { originals, .. } => {
                            // One original leaves the existing eight-record envelope for a
                            // complete multipart resolution, never a truncated disposition.
                            if originals.len()
                                > crate::node::sessionstream::current::RECONCILE_HINTS
                            {
                                return Err(Error::StreamRefused(
                                    "Session reconciliation batch too large",
                                ));
                            }
                            let mut records = Vec::with_capacity(originals.len());
                            for hash in originals.iter() {
                                let Some(id) =
                                    private_index::find(&snapshot, sek, &self.room, hash)?
                                else {
                                    continue;
                                };
                                if id > through.after {
                                    continue;
                                }
                                let Some(original) = self.at_in(&snapshot, sek, id)? else {
                                    continue;
                                };
                                if original.record.hash() != *hash
                                    || original.record.message.header.author_id != self.me
                                    || original.record.legacy_entry().is_some()
                                {
                                    continue;
                                }
                                let original_allowed = permitted(&original)?;
                                if !original_allowed
                                    && !original.row.as_ref().is_some_and(|row| {
                                        vox_agentcomms::envelope::Envelope::parse(&row.body)
                                            .is_ok_and(|env| {
                                                env.kind == vox_agentcomms::envelope::SESSION
                                            })
                                    })
                                {
                                    continue;
                                }
                                if let Some(selected) = current_view::disposition(
                                    &snapshot, sek, &self.room, &self.me, id, &original,
                                )? {
                                    if !original_allowed {
                                        let [id] = selected.as_slice() else {
                                            continue;
                                        };
                                        let Some(ended) = self.at_in(&snapshot, sek, *id)? else {
                                            continue;
                                        };
                                        let selector =
                                            crate::node::channel::pending_session::EndSelector {
                                                original: *hash,
                                                ended: ended.record.hash(),
                                            };
                                        if current_view::reconcile_end(
                                            &snapshot, sek, &self.room, &self.me, selector,
                                        )?
                                        .is_none()
                                        {
                                            continue;
                                        }
                                        if !end_opening_granted(
                                            store,
                                            sek,
                                            EndGrantContext {
                                                room: &self.room,
                                                author: &self.me,
                                                recipient: &peer,
                                                root: self.root,
                                                now: self.now,
                                                removal_generation: self.removal_generation,
                                                verified: self.heads.get(&self.me).copied(),
                                                controls_pending: self.controls_pending,
                                                step: !self.read_only,
                                                membership: self.memberships.get(&peer).copied(),
                                                eligible: holder
                                                    && self.settled
                                                    && self.authors.contains_key(&peer),
                                                expiry: self.retention,
                                            },
                                            &original,
                                        )? {
                                            continue;
                                        }
                                    }
                                    let mut complete = true;
                                    for &id in &selected {
                                        let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                                            complete = false;
                                            break;
                                        };
                                        if id > through.after
                                            || saved.record.message.header.author_id != self.me
                                            || saved.record.legacy_entry().is_some()
                                        {
                                            complete = false;
                                            break;
                                        }
                                        if !permitted(&saved)? {
                                            if self.refresh_end
                                                && original.row.as_ref().is_some_and(|row| {
                                                    vox_agentcomms::envelope::Envelope::parse(
                                                        &row.body,
                                                    )
                                                    .is_ok_and(|env| {
                                                        env.kind
                                                            == vox_agentcomms::envelope::SESSION
                                                    })
                                                })
                                                && !expired(
                                                    &saved,
                                                    self.now,
                                                    self.retention,
                                                    &entry_store::fence_snapshot(
                                                        &snapshot, sek, &self.room,
                                                    ),
                                                )?
                                            {
                                                let selector = crate::node::channel::pending_session::EndSelector {
                                                    original: *hash,
                                                    ended: saved.record.hash(),
                                                };
                                                if current_view::reconcile_end(
                                                    &snapshot, sek, &self.room, &self.me, selector,
                                                )?
                                                .is_some()
                                                {
                                                    end_refresh = Some(selector);
                                                    return Ok(());
                                                }
                                            }
                                            complete = false;
                                            break;
                                        }
                                    }
                                    if complete {
                                        records.extend(selected);
                                    }
                                }
                            }
                            (records, Vec::new())
                        }
                        _ => return Err(Error::Profile("current Session query changed")),
                    };
                    page.cursor = through.clone();
                    page.more = !next.is_empty();
                    let mut view = View::new(membership, next);
                    let read = self.index.read(store, sek, &self.room)?;
                    let own_head = read
                        .sparse_author(&self.me, crate::log::history::LogScope::Public)?
                        .and_then(|state| state.committed)
                        .map(|id| read.history_head(&id))
                        .transpose()?
                        .flatten();
                    view.head = own_head.as_ref().map(|head| Box::new(head.target()));
                    for id in records {
                        let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                            continue;
                        };
                        let h = &saved.record.message.header;
                        if h.author_id != self.me
                            || saved.record.legacy_entry().is_some()
                            || !permitted(&saved)?
                        {
                            continue;
                        }
                        let hash = saved.record.hash();
                        if private_index::find(&snapshot, sek, &self.room, &hash)? != Some(id) {
                            return Err(Error::MalformedAtRest("current Session locator changed"));
                        }
                        let (_, floor, first) = floor_index::floor(
                            Transaction::Snapshot(&snapshot),
                            sek,
                            &self.room,
                            &(self.me, peer, h.epoch, h.chain_id),
                        )?
                        .filter(|(member, floor, _)| *member == membership && h.iteration >= *floor)
                        .ok_or_else(refused)?;
                        if !view
                            .sources
                            .iter()
                            .any(|source| source.generation == h.chain_id)
                        {
                            use crate::log::history::EntryReference;
                            use crate::node::sessionstream::current::GenerationSources;
                            let original = |recipient| -> Result<Option<(u64, EntryReference)>> {
                                Ok(floor_index::original_floor(
                                    Transaction::Snapshot(&snapshot),
                                    sek,
                                    &self.room,
                                    &(self.me, recipient, h.epoch, h.chain_id),
                                )?
                                .map(
                                    |((_, _, first), seq, hash)| {
                                        (
                                            first,
                                            EntryReference {
                                                author: self.me,
                                                seq,
                                                hash,
                                            },
                                        )
                                    },
                                ))
                            };
                            // Optional recovery locators must not turn an already
                            // servable native record into a whole-page refusal.
                            if let (Some((first, own)), Some((_, recipient))) =
                                (original(self.me)?, original(peer)?)
                            {
                                let package = current_view::generation_package(
                                    &snapshot, sek, &self.room, &peer, h.chain_id,
                                )?
                                .or(current_view::package(&snapshot, sek, &self.room, &peer)?
                                    .filter(|(_, generation)| *generation == h.chain_id)
                                    .map(|(seq, _)| seq));
                                let package = package
                                    .map(|seq| read.history_position_header(&self.me, seq))
                                    .transpose()?
                                    .flatten()
                                    .filter(|entry| {
                                        entry.skeleton.epoch == h.epoch
                                            && entry.skeleton.v2.as_ref().is_some_and(|v| {
                                                v.kind == SignedEntryKind::KeyPackage
                                                    && v.recipient == Some(peer)
                                            })
                                    });
                                view.sources.push(GenerationSources {
                                    generation: h.chain_id,
                                    first,
                                    own,
                                    recipient,
                                    package: package.map(|entry| EntryReference {
                                        author: self.me,
                                        seq: entry.skeleton.seq,
                                        hash: entry.entry_hash(),
                                    }),
                                });
                            }
                        }
                        view.floors.push((floor, first));
                        page.expiring = Some(self.expiring(&saved).join(page.expiring.take())?);
                        page.positions.push(id);
                        page.records.push(saved.record.wire());
                    }
                    view.sources.sort_by_key(|source| source.generation);
                    page.current = Some(view);
                }
                PrivateQuery::LiveTail { through } => {
                    let seen = if ask.cursor.incarnation == incarnation {
                        ask.cursor.after
                    } else {
                        0
                    };
                    // Only the anchor the peer was told (`through`, from its Have) and the fixed
                    // window ending at it; no search. An anchor that is not this donor's, not above
                    // the peer's cursor, or no longer servable answers the peer's own cursor, no
                    // records and no `more`: nothing about this feed.

                    let anchored = through.incarnation == incarnation
                        && through.after > seen
                        && match self.at_in(&snapshot, sek, through.after)? {
                            Some(saved) => permitted(&saved)?,
                            None => false,
                        };
                    if !anchored {
                        page.cursor = ask.cursor.clone();
                    } else {
                        page.cursor.after = through.after;
                        let lower = through.after.saturating_sub(PAGE_RECORDS as u64 - 1).max(1);
                        let mut before = through.after.checked_add(1);
                        for _ in 0..PAGE_RECORDS {
                            let Some(id) =
                                private_index::arrival_before(&snapshot, sek, &self.room, before)?
                            else {
                                break;
                            };
                            if id < lower || id <= seen {
                                break;
                            }
                            before = Some(id);
                            // Gone in this snapshot (expired and swept): nothing to serve.
                            let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                                continue;
                            };
                            if !permitted(&saved)? {
                                continue;
                            }
                            let wire = saved.record.wire();
                            if wire.len() > MAX_RECORD {
                                return Err(Error::SizeLimitExceeded("private Session record"));
                            }
                            if wire_bytes + wire.len() + 16 > MAX_PAGE {
                                page.more = true;
                                break;
                            }
                            wire_bytes += wire.len() + 16;
                            page.expiring = Some(self.expiring(&saved).join(page.expiring.take())?);
                            page.positions.push(id);
                            page.records.push(wire);
                        }
                        page.positions.reverse();
                        page.records.reverse();
                        page.more |= lower > seen.saturating_add(1);
                    }
                }
                PrivateQuery::ArchiveInventory { lo, hi, before } => {
                    if ask.cursor.incarnation != incarnation {
                        return Err(Error::StreamRefused(
                            "private history donor incarnation changed",
                        ));
                    }
                    let mut before = *before;

                    for _ in 0..PAGE_RECORDS {
                        let Some(id) = private_index::arrival_before(
                            &snapshot,
                            sek,
                            &self.room,
                            Some(before),
                        )?
                        else {
                            break;
                        };
                        if id < *lo {
                            break;
                        }
                        if id > *hi {
                            return Err(Error::MalformedBundle("private history interval widened"));
                        }
                        before = id;
                        // Gone in this snapshot (expired and swept): not listed.
                        let Some(saved) = self.at_in(&snapshot, sek, id)? else {
                            continue;
                        };
                        if permitted(&saved)? {
                            page.hints.push(Locator {
                                id,
                                hash: saved.record.hash(),
                            });
                        }
                    }
                    page.hints.reverse();
                    page.cursor.after = before.max(*lo);
                    page.more =
                        private_index::arrival_before(&snapshot, sek, &self.room, Some(before))?
                            .is_some_and(|id| id >= *lo && id <= *hi);
                }
                PrivateQuery::ArchiveRecords { positions, .. } => {
                    if ask.cursor.incarnation != incarnation {
                        return Err(Error::StreamRefused(
                            "private history donor incarnation changed",
                        ));
                    }
                    for position in positions {
                        let saved = self.at_in(&snapshot, sek, position.id)?.ok_or(
                            Error::StreamRefused("requested private history is no longer retained"),
                        )?;
                        if saved.record.hash() != position.hash || !permitted(&saved)? {
                            return Err(Error::StreamRefused(
                                "requested private history is not authorized",
                            ));
                        }
                        let wire = saved.record.wire();
                        if wire.len() > MAX_RECORD {
                            return Err(Error::SizeLimitExceeded("private Session record"));
                        }
                        if wire_bytes + wire.len() + 16 > MAX_PAGE {
                            page.more = true;
                            break;
                        }
                        wire_bytes += wire.len() + 16;
                        page.expiring = Some(self.expiring(&saved).join(page.expiring.take())?);
                        page.cursor.after = position.id;
                        page.positions.push(position.id);
                        page.records.push(wire);
                    }
                }
            }
            Ok(())
        })();
        match filled {
            Ok(()) => {
                #[cfg(feature = "authority-candidate")]
                if let Some(selector) = end_refresh {
                    // Move the exact original query/cursor; its page charge dies here.
                    return Ok(Served {
                        page: None,
                        end: Some(Box::new(EndRefresh {
                            ask: Ask {
                                revision: ask.revision,
                                room: ask.room,
                                epoch: ask.epoch,
                                cursor: ask.cursor,
                                query: page.query,
                            },
                            peer,
                            selector,
                        })),
                    });
                }
                Ok(Served {
                    page: Some(page),
                    #[cfg(feature = "authority-candidate")]
                    end: None,
                })
            }
            Err(error) => {
                if floor_index::preparing(&error) {
                    // The fill never changes the query or request cursor. Keep that
                    // same request only; no partially filled answer may escape.
                    self.work = Work::Serve(Serving {
                        ask: Ask {
                            revision: ask.revision,
                            room: ask.room,
                            epoch: ask.epoch,
                            cursor: ask.cursor,
                            query: page.query,
                        },
                        peer,
                        holder,
                        charge: page.charge,
                        incarnation: Some(incarnation),
                        cursors,
                        demands,
                        binding,
                    });
                }
                Err(error)
            }
        }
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
