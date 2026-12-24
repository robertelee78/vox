//! Owned private-Session, drive-ledger and floor-publication transactions.
//! Preparation reads committed authority; only the physical worker acquires Store's writer.
use super::super::pending_text::{CompletedText, PendingText, Saved};
use super::*;
use crate::atrest::sek::{Sek, WeakSek};
use crate::log::history::SignedEntryKind;
use crate::node::drive::DriveState;
use crate::node::session_ingress::Completion;

/// Untrusted query coordinates. The writer re-derives the original and current END.
#[cfg(feature = "authority-candidate")]
#[derive(Clone, Copy)]
pub(crate) struct EndSelector {
    pub(crate) original: Digest32,
    pub(crate) ended: Digest32,
}

pub(crate) enum SessionWrite {
    Append {
        content: crate::node::content::SessionEntry,
        completion: Option<Completion>,
    },
    #[cfg(feature = "authority-candidate")]
    ReconcileEnd {
        epoch: u64,
        peer: Digest32,
        selector: EndSelector,
        nonce: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    },
    /// Rotate the room-bound Drive chain before any post-removal egress.
    RemovalRotation,
    /// `ensure` is the committed HasOpen answer, not absence inferred from a failed query.
    Drive {
        ensure: bool,
    },
    Refresh {
        owed: Vec<Digest32>,
    },
    Delivered {
        member: Digest32,
        generation: u64,
    },
    Package {
        package: crate::node::keypackage::KeyPackage,
        removal_generation: u64,
        generation: u64,
        /// The room-key generation it carries and that release's `skdm_ref`: its posted mark
        /// ([`crate::node::channel::posted_release`]) is written in this append's own batch
        /// (`ChannelState::posted`). `None` for a Drive key.
        mark: Option<(u64, Digest32)>,
    },
}

impl SessionWrite {
    pub(crate) fn append(
        session: &str,
        body: &str,
        now: u64,
        completion: Option<Completion>,
    ) -> Result<Self> {
        Ok(Self::Append {
            content: crate::node::content::SessionEntry::new(now, session, body)?,
            completion,
        })
    }
}

#[cfg(feature = "authority-candidate")]
enum CurrentRefreshStep {
    Advanced(usize),
    Complete,
    Full,
}

pub(crate) enum SessionSaved {
    #[cfg(feature = "authority-candidate")]
    EndRefreshed {
        changed: bool,
    },
    #[cfg(feature = "authority-candidate")]
    EndRefused,
    RemovalRotated,
    Appended(Digest32),
    Drive {
        refresh: SessionRefresh,
        releases: Vec<(Digest32, Skdm, u64)>,
        key_changed: Option<Digest32>,
    },
    Refreshed(SessionRefresh),
    Delivered,
    Package {
        package: crate::node::keypackage::KeyPackage,
    },
}

pub(crate) struct PendingSession {
    owner: Arc<()>,
    room: Digest32,
    epoch: u64,
    me: Digest32,
    root: Digest32,
    removal_generation: u64,
    sek: WeakSek,
    controls: Option<PendingText>,
    history_pin: Option<history::PendingHistoryRead>,
    drive: DriveState,
    receiver_version: receiver_overlay::Stamp,
    own_feed: Option<crate::log::feed::Feed>,
    used: Option<u64>,
    members: BTreeSet<Digest32>,
    holders: BTreeSet<Digest32>,
    memberships: BTreeMap<Digest32, u64>,
    floor_sweep: Option<FloorSweep>,
    entries: entry_store::EntryIndex,
    next: u64,
    refresh: Option<RefreshWork>,
    expiry: Expiry,
    drive_input: Option<Zeroizing<Vec<u8>>>,
    refresh_wait: Option<&'static str>,
    refresh_finished: bool,
    release_ready: bool,
    authoring_error: Option<Error>,
    now: u64,
    write: Option<SessionWrite>,
    committed_drive: Option<Zeroizing<Vec<u8>>>,
    committed_change_unsaid: Option<Option<bool>>,
    committed_rows: u64,
    news: Vec<String>,
    encrypted: bool,
    package_hash: Option<Digest32>,
    /// The posted mark `(member, generation, mark)` and the ledger carrying it, written with
    /// the package's append.
    ledger_mark: Option<((Digest32, u64, Digest32), SealedSegment)>,
    refresh_changed: bool,
    #[cfg(feature = "authority-candidate")]
    reconcile_nonce: Option<Option<[u8; crate::atrest::sek::NONCE_LEN]>>,
}

pub(crate) struct CompletedSession {
    owner: Arc<()>,
    room: Digest32,
    epoch: u64,
    receiver_version: receiver_overlay::Stamp,
    controls: Option<CompletedText>,
    history_pin: Option<history::PendingHistoryRead>,
    drive: Option<DriveState>,
    change_unsaid: Option<bool>,
    next: u64,
    refresh: Option<RefreshWork>,
    refresh_changed: bool,
    floor_sweep: Option<FloorSweep>,
    committed_rows: u64,
    news: Vec<String>,
    failure: Option<String>,
    package_attempted: bool,
    package_committed: bool,
    /// The posted mark a committed package's append wrote.
    posted_mark: Option<(Digest32, u64, Digest32)>,
    pub(crate) result: Result<SessionSaved>,
}

impl CompletedSession {
    pub(crate) fn package_confirmed(&self) -> bool {
        self.package_committed
    }

    pub(crate) fn package_unconfirmed(&self) -> bool {
        self.package_attempted && !self.package_committed
    }

    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        self.controls
            .as_mut()
            .and_then(CompletedText::take_history_pin)
            .or_else(|| self.history_pin.take())
    }

    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        self.room == channel.channel_id
            && self.epoch == channel.epoch
            && Arc::ptr_eq(&self.owner, owner)
            && channel
                .pending_text
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, owner))
    }
}

impl ChannelState {
    pub(crate) fn room_removal_drive_rotation_needed(&self, store: &Store) -> Result<bool> {
        let generation = governance::removal_generation(store, &self.channel_id)?;
        let Some(segment) = store.get_segment(
            &self.channel_id,
            SegmentKind::KeyMaterial,
            SEG_ROOM_REMOVAL_DRIVE,
        )?
        else {
            return Ok(generation != 0);
        };
        let bytes = open_segment(
            &self.sek,
            SegmentKind::KeyMaterial,
            SEG_ROOM_REMOVAL_DRIVE,
            &segment,
        )?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(Error::MalformedAtRest("room Drive rotation checkpoint"));
        }
        let checked = d.uint()?;
        let chain = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(Error::MalformedAtRest("room Drive rotation chain")),
        };
        d.finish()?;
        if checked > generation
            || chain.is_some_and(|chain| {
                self.drive
                    .chain
                    .as_ref()
                    .is_none_or(|current| current.chain_id() < chain)
            })
        {
            return Err(Error::MalformedAtRest(
                "room Drive rotation checkpoint ahead",
            ));
        }
        Ok(checked != generation)
    }

    /// Called under the original Computer publication lease and one short room preparation.
    /// No batch, floor continuation, projection advancement or ratchet advancement occurs here.
    pub(crate) fn prepare_pending_session(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        holders: &BTreeSet<Digest32>,
        write: SessionWrite,
        now: crate::time::Ms,
    ) -> Result<PendingSession> {
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        #[cfg(feature = "authority-candidate")]
        let reconcile_nonce = match &write {
            SessionWrite::ReconcileEnd { nonce, .. } => Some(*nonce),
            _ => None,
        };
        let delivered = matches!(&write, SessionWrite::Delivered { .. });
        let package = matches!(&write, SessionWrite::Package { .. });
        let refresh_request = matches!(&write, SessionWrite::Refresh { .. });
        let removal_rotation = matches!(&write, SessionWrite::RemovalRotation);
        let removal_generation = governance::removal_generation(store, &self.channel_id)?;
        if let SessionWrite::Package {
            package,
            removal_generation: expected,
            ..
        } = &write
        {
            if *expected != removal_generation {
                return Err(Error::Profile(governance::REFRESHING));
            }
            if self.is_member_removed(store, &package.recipient)? {
                return Err(Error::StreamRefused("key recipient is removed"));
            }
            // A recipient that has left is refused here too, before the room's write is
            // reserved, as [`Self::package_return`] refuses it below (R2): a refusal after the
            // reservation would fail the room's save and close the room for its recovery.
            if self.key_departed(&package.recipient) {
                return Err(Error::StreamRefused("key recipient has left the room"));
            }
        }
        let refresh_wait = if delivered || package {
            None
        } else if !self.private_policy_ready(store, now.get())? {
            Some("its governance records to refresh")
        } else if self.session_upgrade_local_work() {
            Some("its Session upgrade")
        } else {
            None
        };
        let refresh_finished = self.has_left(&self.me()) || self.ended(now.get()).is_some();
        let passive = delivered
            || package
            || (refresh_request && (refresh_wait.is_some() || refresh_finished));
        if !passive {
            self.require_governance_ready(store, now)?;
        }
        let me = self.me();
        if !delivered {
            self.require_governance_ready(store, now)?;
            if self.is_member_removed(store, &me)? {
                return Err(Error::StreamRefused("this node was removed from the room"));
            }
            if !removal_rotation
                && (self.room_removal_rotation_needed(store)?
                    || self.room_removal_drive_rotation_needed(store)?)
            {
                return Err(Error::StreamRefused(crate::node::channel::KEYS_ROTATING));
            }
            governance::check_removal_generation(
                store,
                &self.sek,
                &self.channel_id,
                removal_generation,
            )?;
        }
        if let SessionWrite::Append {
            content,
            completion,
        } = &write
        {
            if !self.settled {
                return Err(Error::RoomNotSynced);
            }
            self.require_own_history_current()?;
            if !self.authors.contains_key(&me) {
                return Err(Error::Profile("this identity is not an author of the room"));
            }
            if self.has_left(&me) || self.ended(now.get()).is_some() {
                return Err(Error::Profile("this room has ended or was left"));
            }
            if completion.is_some()
                && !crate::node::sessions::is_record(&content.body)
                && !crate::node::drive::is_key_changed(&content.session_id)
            {
                use super::super::session_projection::{Query, Reply};
                match self.session_query(
                    store,
                    Query::Lookup {
                        node: me,
                        id: content.session_id.clone(),
                    },
                    1,
                    now.get(),
                ) {
                    Ok(Reply::Lookup(Some(_))) => {}
                    Err(reason) if reason == "the room is refreshing saved Sessions; retry" => {
                        return Err(Error::StreamRefused(
                            "the room is refreshing saved Sessions; retry",
                        ));
                    }
                    _ => return Err(Error::StreamRefused(SESSION_NOT_OPEN)),
                }
            }
        }
        let mut authoring_error = if !passive && !self.current_session_control_ready(store, &me)? {
            Some(Error::StreamRefused(floor_index::REFRESHING))
        } else {
            None
        };
        if !refresh_request {
            if let Some(error) = authoring_error.take() {
                return Err(error);
            }
        }
        // This is the bounded key/ledger component, not ChannelState or Session history.
        // Preserve every actual receiver ratchet in the monolithic drive-state transaction.
        let drive_input = (!(package || refresh_request && passive)).then(|| self.drive.to_state());
        let mut drive = DriveState::default();
        drive.change_unsaid = self.drive.change_unsaid;
        let used = if passive {
            None
        } else {
            match self.legacy_drive_generation(store, &me) {
                Ok(used) => used,
                Err(error) if refresh_request && Self::authorization_refreshing(&error) => {
                    authoring_error.get_or_insert(error);
                    None
                }
                Err(error) => return Err(error),
            }
        };
        let refresh = if matches!(
            &write,
            SessionWrite::Drive { .. } | SessionWrite::Refresh { .. }
        ) {
            self.private_sessions
                .refresh
                .as_ref()
                .map(|work| RefreshWork {
                    grant: work.grant,
                    public: work.public,
                    through: work.through,
                    public_after: work.public_after,
                    private_after: work.private_after,
                    stage: work.stage,
                    #[cfg(feature = "authority-candidate")]
                    current_cursor: work.current_cursor.clone(),
                    #[cfg(feature = "authority-candidate")]
                    current: work.current.clone(),
                })
        } else {
            None
        };
        let mut members = if passive {
            BTreeSet::new()
        } else {
            self.drive_members()
        };
        if !passive {
            let mut error = None;
            members.retain(|member| match self.is_member_removed(store, member) {
                Ok(removed) => !removed,
                Err(failure) => {
                    error = Some(failure);
                    false
                }
            });
            if let Some(error) = error {
                return Err(error);
            }
        }
        let memberships = if passive {
            BTreeMap::new()
        } else {
            self.authors
                .keys()
                .filter(|peer| **peer == me || members.contains(*peer))
                .map(|peer| (*peer, self.admission(peer).0))
                .collect()
        };
        let own_feed = if passive {
            None
        } else {
            self.dag.feed(&me).cloned()
        };
        let release_ready = matches!(&write, SessionWrite::Drive { .. })
            && self.require_legacy_current(store).is_ok();
        let (mut controls, history_pin) = if (passive && !package) || authoring_error.is_some() {
            (
                None,
                Some(self.reserve_pending_write(store, Arc::clone(&owner))?),
            )
        } else {
            match self.prepare_pending_control(store, Arc::clone(&owner), now) {
                Ok(controls) => (Some(controls), None),
                Err(
                    error @ (Error::OwnHistoryBehind
                    | Error::RoomNotSynced
                    | Error::Profile("room publication is busy; retry this operation")),
                ) if refresh_request => {
                    authoring_error = Some(error);
                    (
                        None,
                        Some(self.reserve_pending_write(store, Arc::clone(&owner))?),
                    )
                }
                Err(error) => return Err(error),
            }
        };
        let mut ledger_mark = None;
        if let Some(controls) = &mut controls {
            controls.fence_removal(removal_generation);
            if let SessionWrite::Package { package, mark, .. } = &write {
                let back = self.package_return(store, &package.recipient)?;
                if let Some(back) = back {
                    controls.require_ancestor(back);
                }
                // A package is posted once (V210-45): its mark goes in this append's batch.
                if let Some((generation, key)) = *mark {
                    let mark = crate::node::channel::posted_release(
                        &back.unwrap_or(crate::node::channel::NEVER_LEFT),
                        &key,
                    );
                    ledger_mark = self
                        .package_mark(package.recipient, generation, mark)?
                        .map(|seg| ((package.recipient, generation, mark), seg));
                }
            }
        }
        Ok(PendingSession {
            owner,
            room: self.channel_id,
            epoch: self.epoch,
            me,
            root: self.genesis.creator_pubkey().fingerprint(),
            removal_generation,
            sek: self.sek.reader(),
            authoring_error,
            controls,
            history_pin,
            drive,
            drive_input,
            receiver_version: self.receiver_persistence.drive(),
            own_feed,
            used,
            members,
            holders: if passive {
                BTreeSet::new()
            } else {
                holders.clone()
            },
            memberships,
            floor_sweep: self.private_sessions.floor_sweep.take(),
            entries: entry_store::EntryIndex::default(),
            next: self.private_sessions.next,
            refresh,
            expiry: self.expiry(),
            refresh_wait,
            refresh_finished,
            release_ready,
            now: now.get().max(
                super::super::retention_clock::read_snapshot(
                    &store.snapshot()?,
                    &self.sek,
                    &self.channel_id,
                )?
                .observed_ms,
            ),
            write: Some(write),
            committed_drive: None,
            committed_change_unsaid: None,
            committed_rows: 0,
            news: Vec::new(),
            encrypted: false,
            package_hash: None,
            ledger_mark,
            refresh_changed: false,
            #[cfg(feature = "authority-candidate")]
            reconcile_nonce,
        })
    }

    /// The dispatcher checks retained room pointer/attachment before calling this exact-owner install.
    pub(crate) fn finish_pending_session(
        &mut self,
        store: &Store,
        completed: CompletedSession,
    ) -> Result<SessionSaved> {
        if !completed.can_install(self, &completed.owner) {
            return completed.result;
        }
        let CompletedSession {
            owner,
            receiver_version,
            controls,
            history_pin: _,
            mut drive,
            next,
            refresh,
            refresh_changed,
            floor_sweep,
            committed_rows,
            news,
            change_unsaid,
            mut failure,
            result,
            posted_mark,
            ..
        } = completed;
        if self.receiver_persistence.drive() != receiver_version {
            failure = Some("Session save receiver basis changed during its reservation".to_owned());
            drive = None;
        }
        if let Some(controls) = controls {
            if let Err(error) = self.finish_pending_text(store, controls) {
                failure = Some(error.to_string());
            }
        } else {
            self.release_pending_text(&owner, false);
        }
        if let Some((target, generation, back)) = posted_mark {
            self.note_package_posted(target, generation, back);
        }
        if let Some(mut saved) = drive {
            // Undrained notifications and nonpersistent read/render buffers are not the save's.
            saved.pending = std::mem::take(&mut self.drive.pending);
            saved.news = std::mem::take(&mut self.drive.news);
            saved.told_unheld = std::mem::take(&mut self.drive.told_unheld);
            self.drive = saved;
        }
        if let Some(unsaid) = change_unsaid {
            self.drive.change_unsaid = Some(unsaid);
        }
        self.drive.news.extend(news);
        self.private_sessions.next = self.private_sessions.next.max(next);
        self.publish_private_tip();
        self.private_sessions.floor_sweep = floor_sweep;
        if refresh_changed {
            self.private_sessions.refresh = refresh;
        }
        if committed_rows != 0 {
            self.gen
                .fetch_add(committed_rows, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(failure) = failure {
            self.mark_poisoned();
            self.save_error = Some(failure);
        }
        self.history_publication_changed.notify_waiters();
        result
    }
}

impl PendingSession {
    /// Includes writer admission, native durability, floor cursors and refresh permission work.
    /// The caller must not hold ChannelState or Computer.state while this runs.
    pub(crate) fn run(mut self, store: &Store, signer: &dyn RootSigner) -> CompletedSession {
        #[cfg(feature = "authority-candidate")]
        let reconcile = matches!(self.write.as_ref(), Some(SessionWrite::ReconcileEnd { .. }));
        let sek = self.sek.clone();
        let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sek.with(|sek| self.run_inner(store, sek, signer))
        }));
        let result = match work {
            Ok(result) => result,
            Err(_) => Err(Error::Profile("Session save worker stopped")),
        };
        #[cfg(feature = "authority-candidate")]
        let result = if reconcile && !self.encrypted {
            match result {
                Err(error) if floor_index::preparing(&error) => {
                    Ok(SessionSaved::Refreshed(SessionRefresh::Progressed))
                }
                Err(error) if floor_index::refreshing(&error) => Ok(SessionSaved::EndRefused),
                result => result,
            }
        } else {
            result
        };
        let mut failure = result
            .as_ref()
            .err()
            .filter(|error| {
                !matches!(
                    error,
                    Error::Profile("this room's trust withdrawal is incomplete")
                ) && (self.encrypted
                    || !(super::super::governance::refreshing(error)
                        || ChannelState::authorization_refreshing(error)
                        || matches!(
                            error,
                            Error::OwnHistoryBehind
                                | Error::RoomNotSynced
                                | Error::Profile("room publication is busy; retry this operation")
                        )))
            })
            .map(ToString::to_string);
        let drive = self
            .committed_drive
            .take()
            .map(|bytes| DriveState::from_state(&bytes))
            .transpose();
        let drive = match drive {
            Ok(mut drive) => {
                if let Some(saved) = &mut drive {
                    saved.change_unsaid = self.committed_change_unsaid.flatten();
                }
                drive
            }
            Err(error) => {
                failure = Some(error.to_string());
                None
            }
        };
        let package_committed = self.package_hash.as_ref().is_some_and(|hash| {
            self.controls.as_ref().is_some_and(|controls| {
                controls.committed_control(hash, SignedEntryKind::KeyPackage)
            })
        });
        // Session failure poisoning belongs to this capsule; completed public floors still install.
        let controls = self
            .controls
            .take()
            .map(|controls| controls.complete_control(Ok(Saved::Governance(None))));
        CompletedSession {
            owner: self.owner,
            room: self.room,
            epoch: self.epoch,
            receiver_version: self.receiver_version,
            controls,
            history_pin: self.history_pin,
            drive,
            next: self.next,
            refresh: self.refresh,
            refresh_changed: self.refresh_changed,
            floor_sweep: if result.is_ok() {
                self.floor_sweep
            } else {
                None
            },
            change_unsaid: if result.is_ok() {
                self.drive.change_unsaid
            } else {
                None
            },
            package_attempted: self.package_hash.is_some(),
            package_committed,
            posted_mark: self
                .ledger_mark
                .take()
                .filter(|_| package_committed)
                .map(|(mark, _)| mark),
            committed_rows: self.committed_rows,
            news: self.news,
            failure,
            result,
        }
    }

    fn run_inner(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
    ) -> Result<SessionSaved> {
        let write = self
            .write
            .take()
            .ok_or(Error::Profile("Session save input missing"))?;
        if !matches!(
            &write,
            SessionWrite::Delivered { .. } | SessionWrite::RemovalRotation
        ) {
            if let Some(controls) = &self.controls {
                controls.require_trust_withdrawn(store, signer)?;
            }
        }
        if let SessionWrite::Package {
            package,
            mark,
            generation,
            ..
        } = write
        {
            let controls = self
                .controls
                .as_mut()
                .ok_or(Error::Profile("Session package owner missing"))?;
            let wire = package.to_wire();
            self.package_hash = Some(crate::hash::sha256(&wire));
            let extra: Vec<(u64, Option<SealedSegment>)> = self
                .ledger_mark
                .as_ref()
                .map(|(_, seg)| (super::SEG_HISTORY, Some(seg.clone())))
                .into_iter()
                .collect();
            controls.append_control_owned_with(
                store,
                signer,
                wire,
                EntryKind::Content,
                SignedEntryKind::KeyPackage,
                crate::time::Ms(self.now),
                &extra,
                mark.is_none().then_some(generation),
            )?;
            return Ok(SessionSaved::Package { package });
        }
        if matches!(&write, SessionWrite::Refresh { .. }) {
            if let Some(wait) = self.refresh_wait {
                return Ok(SessionSaved::Refreshed(SessionRefresh::Waiting(wait)));
            }
            if self.refresh_finished {
                return Ok(SessionSaved::Refreshed(SessionRefresh::Complete));
            }
        }
        let change_unsaid = self.drive.change_unsaid;
        self.drive = DriveState::from_state(
            &self
                .drive_input
                .take()
                .ok_or(Error::Profile("Session drive input missing"))?,
        )?;
        self.drive.change_unsaid = change_unsaid;
        if let SessionWrite::Delivered { member, generation } = write {
            self.drive.note_delivered(member, generation);
            self.persist_drive(store, sek)?;
            return Ok(SessionSaved::Delivered);
        }
        if matches!(&write, SessionWrite::RemovalRotation) {
            governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
            if self.drive.chain.is_some() {
                self.begin_drive(store, sek)?;
                self.drive.change_unsaid = Some(true);
            }
            self.persist_removal_rotation(store, sek)?;
            return Ok(SessionSaved::RemovalRotated);
        }
        #[cfg(feature = "authority-candidate")]
        if matches!(
            &write,
            SessionWrite::Drive { .. } | SessionWrite::Refresh { .. }
        ) {
            super::super::session_projection::current_view::bootstrap(
                store,
                sek,
                &self.room,
                &self.me,
                |saved| self.expired(store, sek, saved).map(|expired| !expired),
            )?;
        }
        #[cfg(feature = "authority-candidate")]
        let reconcile = if let SessionWrite::ReconcileEnd {
            epoch,
            peer,
            selector,
            nonce,
        } = &write
        {
            use super::super::session_projection::current_view;
            if *epoch != self.epoch
                || self.refresh_wait.is_some()
                || self.refresh_finished
                || !self.members.contains(peer)
                || !self.holders.contains(peer)
                || store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )? != *nonce
            {
                return Ok(SessionSaved::EndRefused);
            }
            let snapshot = store.snapshot()?;
            let Some(records) =
                current_view::reconcile_end(&snapshot, sek, &self.room, &self.me, *selector)?
            else {
                return Ok(SessionSaved::EndRefused);
            };
            if self.expired(store, sek, &records.ended)?
                || !end_opening_granted(
                    store,
                    sek,
                    EndGrantContext {
                        room: &self.room,
                        author: &self.me,
                        recipient: peer,
                        root: self.root,
                        now: self.now,
                        removal_generation: self.removal_generation,
                        verified: self.own_feed.as_ref().map(|feed| feed.max_seq()),
                        controls_pending: false,
                        step: true,
                        membership: self.memberships.get(peer).copied(),
                        eligible: self.members.contains(peer) && self.holders.contains(peer),
                        expiry: self.expiry,
                    },
                    &records.original,
                )?
            {
                return Ok(SessionSaved::EndRefused);
            }
            if self.permitted(store, sek, &records.ended.record, peer)? {
                return Ok(SessionSaved::EndRefreshed { changed: false });
            }
            Some((*peer, records.ended))
        } else {
            None
        };
        let lost = self.drive.lost(&self.holders);
        let rotated = !lost.is_empty() && self.drive.chain.is_some();
        if rotated {
            if let Some(error) = self.authoring_error.take() {
                return Err(error);
            }
            self.drive.forget(&lost);
            self.begin_drive(store, sek)?;
            self.drive.change_unsaid = Some(true);
            self.persist_drive(store, sek)?;
        }
        match write {
            #[cfg(feature = "authority-candidate")]
            SessionWrite::ReconcileEnd { .. } => {
                let (peer, ended) = reconcile.ok_or(Error::Profile(
                    "Session reconciliation native selection missing",
                ))?;
                if self.drive.chain.as_ref().is_none_or(|chain| {
                    chain.epoch() != self.epoch || chain.should_rotate(self.now)
                }) {
                    self.begin_drive(store, sek)?;
                }
                if !self.ensure_floors(store, sek, signer)? {
                    return Ok(SessionSaved::Refreshed(SessionRefresh::Progressed));
                }
                let row = ended.row.as_ref().ok_or(Error::MalformedAtRest(
                    "Session reconciliation END unreadable",
                ))?;
                let before = self.committed_rows;
                self.refresh_one(
                    store,
                    sek,
                    signer,
                    &[peer],
                    (
                        row.created_millis,
                        &row.session_id,
                        &row.body,
                        ended.record.hash(),
                    ),
                    true,
                )?;
                Ok(SessionSaved::EndRefreshed {
                    changed: self.committed_rows != before,
                })
            }
            SessionWrite::Append {
                content,
                completion,
            } => self
                .append(
                    store,
                    sek,
                    signer,
                    content,
                    completion.as_ref(),
                    (None, None, false),
                )
                .map(SessionSaved::Appended),
            SessionWrite::Refresh { owed } => self
                .refresh_records(store, sek, signer, &owed)
                .map(SessionSaved::Refreshed),
            SessionWrite::Drive { ensure } => {
                if ensure
                    && self.drive.chain.is_none()
                    && self.holders.iter().any(|peer| self.members.contains(peer))
                {
                    self.begin_drive(store, sek)?;
                    self.drive.change_unsaid = None;
                    self.persist_drive(store, sek)?;
                }
                if !self.ensure_floors(store, sek, signer)? {
                    // The owed marks and the search cursor are durable. The next turn comes
                    // at once and releases nothing until every floor original is published.
                    return Ok(SessionSaved::Drive {
                        refresh: SessionRefresh::Progressed,
                        releases: Vec::new(),
                        key_changed: None,
                    });
                }
                let owed = self.drive.take_owed(&self.members, &self.holders);
                if !owed.is_empty() {
                    self.persist_drive(store, sek)?;
                }
                let refresh = if owed.is_empty() {
                    SessionRefresh::Complete
                } else {
                    self.refresh_records(store, sek, signer, &owed)?
                };
                let mut releases = Vec::new();
                if refresh == SessionRefresh::Complete && self.release_ready {
                    for peer in &owed {
                        let (skdm, generation) = self.drive.release_for(signer, peer)?;
                        releases.push((*peer, skdm, generation));
                    }
                }
                let unsaid = match self.drive.change_unsaid {
                    Some(unsaid) => unsaid,
                    None => {
                        let live = self
                            .drive
                            .chain
                            .as_ref()
                            .map(SenderChain::chain_id)
                            .unwrap_or(0);
                        live != 0 && self.drive_used(store, sek)?.is_none_or(|used| used < live)
                    }
                };
                self.drive.change_unsaid = Some(unsaid);
                let key_changed = if owed.is_empty() && unsaid {
                    let content = crate::node::content::SessionEntry::new(
                        self.now,
                        crate::node::drive::KEY_CHANGED,
                        r#"{"kind":"drive-key"}"#,
                    )?;
                    Some(self.append(store, sek, signer, content, None, (None, None, false))?)
                } else {
                    None
                };
                Ok(SessionSaved::Drive {
                    refresh,
                    releases,
                    key_changed,
                })
            }
            SessionWrite::Delivered { .. }
            | SessionWrite::Package { .. }
            | SessionWrite::RemovalRotation => unreachable!(),
        }
    }

    fn drive_used(&self, store: &Store, sek: &Sek) -> Result<Option<u64>> {
        let mut used = self.used;
        let read = self.entries.read(store, sek, &self.room)?;
        if let Some(feed) = &self.own_feed {
            if let Some(bound) = read.public_generation_bound(&self.me, feed.max_seq())? {
                return Ok(used
                    .into_iter()
                    .chain(bound.map(|(generation, _)| generation))
                    .max());
            }
            for entry in feed.iter(&read) {
                let entry = entry?;
                if let Some(message) = entry
                    .payload
                    .as_deref()
                    .and_then(|body| GroupMessage::from_wire(body).ok())
                    .filter(|message| message.header.channel_id == drive_channel(&self.room))
                {
                    used = Some(used.map_or(message.header.chain_id, |old| {
                        old.max(message.header.chain_id)
                    }));
                }
            }
        }
        Ok(used)
    }

    fn begin_drive(&mut self, store: &Store, sek: &Sek) -> Result<()> {
        let published = floor_index::author(
            Transaction::Snapshot(&store.snapshot()?),
            sek,
            &self.room,
            &self.me,
        )?
        .announced;
        let floor = self
            .drive
            .chain
            .as_ref()
            .map(SenderChain::chain_id)
            .into_iter()
            .chain(self.drive_used(store, sek)?)
            .chain(published)
            .max();
        let first = if self.memberships.get(&self.me).copied().unwrap_or(0) == 0 {
            0
        } else {
            1u64 << 63
        };
        let next = floor.map_or(Ok(first), |generation| {
            generation
                .checked_add(1)
                .ok_or(Error::MalformedBundle("drive chain_id overflow"))
        })?;
        let chain = SenderChain::new(
            &drive_channel(&self.room),
            self.epoch,
            &self.me,
            next,
            self.now,
        )?;
        self.drive.begin(
            chain,
            self.holders
                .iter()
                .filter(|peer| self.members.contains(*peer))
                .copied(),
        );
        Ok(())
    }

    fn persist_drive(&mut self, store: &Store, sek: &Sek) -> Result<()> {
        let state = self.drive.to_state();
        let segment = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &state)?;
        let mut batch = store.batch()?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &segment)?;
        receiver_overlay::wrote_drive(&mut batch, sek, &self.room, self.receiver_version)?;
        batch.commit()?;
        self.committed_drive = Some(state);
        self.committed_change_unsaid = Some(self.drive.change_unsaid);
        Ok(())
    }
    fn persist_removal_rotation(&mut self, store: &Store, sek: &Sek) -> Result<()> {
        let state = self.drive.to_state();
        let segment = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &state)?;
        let mut e = Encoder::new();
        e.array(3).uint(1).uint(self.removal_generation);
        match &self.drive.chain {
            Some(chain) => {
                e.array(1).uint(chain.chain_id());
            }
            None => {
                e.array(0);
            }
        }
        let checkpoint = seal_segment(
            sek,
            SegmentKind::KeyMaterial,
            SEG_ROOM_REMOVAL_DRIVE,
            &e.finish(),
        )?;
        let mut batch = store.batch()?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &segment)?;
        batch.put_segment(
            &self.room,
            SegmentKind::KeyMaterial,
            SEG_ROOM_REMOVAL_DRIVE,
            &checkpoint,
        )?;
        receiver_overlay::wrote_drive(&mut batch, sek, &self.room, self.receiver_version)?;
        batch.commit()?;
        self.committed_drive = Some(state);
        self.committed_change_unsaid = Some(self.drive.change_unsaid);
        Ok(())
    }

    /// Supersede every retained floor of this node that still carries a membership start it had
    /// placed too late (a sender-key rotation read as a return), once per basis: this node's
    /// floor revision, the removal generation and its Drive holders' current starts. Each keeps its
    /// exact signed bound: the earliest floor currently authorized at the current membership,
    /// else the retained floor itself, which a once-removed recipient must hold under the
    /// current removal and readmission rules. Otherwise that generation stays refused. A live
    /// mark returns to that bound. A sweep with an undecided authorization is not recorded.
    fn correct_floors(&mut self, store: &Store, sek: &Sek, signer: &dyn RootSigner) -> Result<()> {
        if self.memberships.is_empty() || self.controls.is_none() {
            return Ok(());
        }
        let revision = floor_index::author(
            Transaction::Snapshot(&store.snapshot()?),
            sek,
            &self.room,
            &self.me,
        )?
        .revision;
        // Only a member that holds this node's Drive, and this node itself, is owed its floors.
        let recipients = || {
            self.holders
                .iter()
                .filter(|peer| self.members.contains(*peer))
                .chain(std::iter::once(&self.me))
                .map(|peer| (*peer, self.memberships.get(peer).copied().unwrap_or(0)))
        };
        if self
            .floor_sweep
            .as_ref()
            .is_some_and(|(at, removals, swept)| {
                *at == revision
                    && *removals == self.removal_generation
                    && swept.iter().copied().eq(recipients())
            })
        {
            return Ok(());
        }
        let recipients: Vec<(Digest32, u64)> = recipients().collect();
        let live = self.drive.chain.as_ref().map(SenderChain::chain_id);
        let mut decided = true;
        for &(recipient, membership) in &recipients {
            let floors =
                floor_index::floors_for(&store.snapshot()?, sek, &self.room, &self.me, &recipient)?;
            if !floors.iter().any(|(_, (old, _, _))| *old > membership) {
                continue;
            }
            let restored = {
                let snapshot = store.snapshot()?;
                let view =
                    governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
                !view.validated_member_removals(&recipient)?.is_empty()
            };
            for ((epoch, at), (old, after, first)) in floors {
                if old <= membership {
                    continue;
                }
                let key = (self.me, recipient, epoch, at);
                let Some(current) = floor_index::authorized_floor_step(
                    store, sek, &self.room, self.root, self.now, &key, membership, restored,
                )?
                else {
                    decided = false;
                    continue;
                };
                let (bound, first_seq) = match current {
                    Some((_, bound, first_seq)) => (bound, first_seq),
                    None if !restored => (after, first),
                    None => match floor_index::authorized_floor_step(
                        store, sek, &self.room, self.root, self.now, &key, old, true,
                    )? {
                        Some(Some((_, bound, first_seq))) => (bound, first_seq),
                        Some(None) => continue,
                        None => {
                            decided = false;
                            continue;
                        }
                    },
                };
                if epoch == self.epoch
                    && live == Some(at)
                    && self
                        .drive
                        .floor_mark(&recipient)
                        .is_some_and(|(marked, from)| marked == at && bound < from)
                {
                    self.drive.restore_mark(&recipient, at, bound);
                    self.persist_drive(store, sek)?;
                }
                let floor = super::super::session_floor::Floor {
                    room: self.room,
                    author: self.me,
                    recipient,
                    epoch,
                    generation: at,
                    iteration: bound,
                    first_seq,
                    membership,
                };
                self.controls
                    .as_mut()
                    .ok_or(Error::Profile("Session floor owner missing"))?
                    .append_control_owned(
                        store,
                        signer,
                        floor.wire(),
                        EntryKind::Content,
                        SignedEntryKind::SessionFloor,
                        crate::time::Ms(self.now),
                    )?;
            }
        }
        if decided {
            self.floor_sweep = Some((revision, self.removal_generation, recipients));
        }
        Ok(())
    }

    /// Whether every owed floor is published. False only when the bounded own-feed search for
    /// a floor's first sequence advanced its durable cursor and has more to walk.
    fn ensure_floors(&mut self, store: &Store, sek: &Sek, signer: &dyn RootSigner) -> Result<bool> {
        self.correct_floors(store, sek, signer)?;
        let Some(generation) = self.drive.chain.as_ref().map(SenderChain::chain_id) else {
            return Ok(true);
        };
        let snapshot = store.snapshot()?;
        for peer in self
            .holders
            .iter()
            .filter(|peer| self.members.contains(*peer))
        {
            // A later membership start is a return: the key from before it is not the peer's.
            // An earlier one corrects a start this node had placed too late (a sender-key
            // rotation read as a return); the peer held the key throughout, so its floor is
            // republished below from the generation's original mark, without a new release.
            if floor_index::floor(
                Transaction::Snapshot(&snapshot),
                sek,
                &self.room,
                &(self.me, *peer, self.epoch, generation),
            )?
            .is_some_and(|(membership, _, _)| {
                self.memberships
                    .get(peer)
                    .is_none_or(|current| membership < *current)
            }) {
                self.drive.forget(&[*peer]);
            }
        }
        drop(snapshot);
        let owed = self.drive.take_owed(&self.members, &self.holders);
        if !owed.is_empty() {
            // The durable owed mark must precede even the first public floor transaction.
            self.persist_drive(store, sek)?;
        }
        let mut marks = self
            .holders
            .iter()
            .filter(|peer| self.members.contains(*peer))
            .filter_map(|peer| {
                self.drive
                    .floor_mark(peer)
                    .map(|(generation, iteration)| (*peer, generation, iteration))
            })
            .collect::<Vec<_>>();
        marks.push((self.me, generation, 0));
        for (recipient, generation, iteration) in marks {
            let membership = self.memberships.get(&recipient).copied().unwrap_or(0);
            let floor = floor_index::floor(
                Transaction::Snapshot(&store.snapshot()?),
                sek,
                &self.room,
                &(self.me, recipient, self.epoch, generation),
            )?;
            // A live floor still at a later start awaits its exact correction above; it is never
            // re-cut from the current position.
            if floor.is_some_and(|(old, after, _)| {
                old > membership || (old == membership && after >= iteration)
            }) {
                continue;
            }
            let controls = self
                .controls
                .as_mut()
                .ok_or(Error::Profile("Session floor owner missing"))?;
            let head = controls.control_head(&self.me);
            let read = self.entries.read(store, sek, &self.room)?;
            let absent_through = if let Some(feed) = &self.own_feed {
                read.public_generation_bound(&self.me, feed.max_seq())?
                    .filter(|bound| bound.is_none_or(|bound| (generation, iteration) > bound))
                    .map(|_| feed.max_seq().min(head))
            } else {
                None
            };
            drop(read);
            let Some(first_seq) = floor_index::first_sequence(
                store,
                sek,
                &self.room,
                &self.me,
                self.epoch,
                generation,
                iteration,
                head,
                absent_through,
                |seq| {
                    self.entries
                        .read(store, sek, &self.room)?
                        .get(&self.me, seq)?
                        .ok_or(Error::MalformedAtRest("Session floor feed entry missing"))
                },
            )?
            else {
                return Ok(false);
            };
            let first_seq = first_seq.map(Ok).unwrap_or_else(|| {
                head.checked_add(2)
                    .ok_or(Error::MalformedAtRest("feed sequence exhausted"))
            })?;
            let floor = super::super::session_floor::Floor {
                room: self.room,
                author: self.me,
                recipient,
                epoch: self.epoch,
                generation,
                iteration,
                first_seq,
                membership,
            };
            controls.append_control_owned(
                store,
                signer,
                floor.wire(),
                EntryKind::Content,
                SignedEntryKind::SessionFloor,
                crate::time::Ms(self.now),
            )?;
        }
        Ok(true)
    }

    fn boundary(&self, store: &Store, sek: &Sek) -> Result<crate::node::api::HistoryCursor> {
        let view = self.entries.render_view(store, sek, &self.room)?;
        Ok(crate::node::api::HistoryCursor {
            instance: view.history_instance(),
            arrival: view
                .step(None, false, None, true)?
                .map_or(0, |(_, fact)| fact.cache),
        })
    }

    fn append(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        content: crate::node::content::SessionEntry,
        completion: Option<&Completion>,
        (attention_after, current_opening, preserve_current): (
            Option<AttentionOpening>,
            Option<u64>,
            bool,
        ),
    ) -> Result<Digest32> {
        if let Some(error) = self.authoring_error.take() {
            return Err(error);
        }
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        if self
            .drive
            .chain
            .as_ref()
            .is_none_or(|chain| chain.epoch() != self.epoch || chain.should_rotate(self.now))
        {
            self.begin_drive(store, sek)?;
        }
        if !self.ensure_floors(store, sek, signer)? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        #[cfg(feature = "authority-candidate")]
        if !crate::node::sessions::is_record(&content.body)
            && !crate::node::drive::is_key_changed(&content.session_id)
        {
            self.refresh_current_opening(store, sek, signer, &content.session_id)?;
        }
        self.append_record(
            store,
            sek,
            signer,
            content,
            completion,
            (attention_after, current_opening, preserve_current),
        )
    }

    #[cfg(feature = "authority-candidate")]
    fn refresh_current_opening(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        session: &str,
    ) -> Result<()> {
        use super::super::session_projection::current_view;
        use vox_agentcomms::envelope::{Envelope, SESSION};

        let snapshot = store.snapshot()?;
        let room = self.room;
        let Some(opening) = current_view::opening(&snapshot, sek, &room, &self.me, session)? else {
            return Ok(());
        };
        let first = opening.record(opening.id)?;
        let current = self
            .drive
            .chain
            .as_ref()
            .ok_or(Error::Profile("drive key missing"))?;
        let header = &first.record.message.header;
        if (header.epoch, header.chain_id) == (current.epoch(), current.chain_id())
            || self.expired(store, sek, &first)?
        {
            return Ok(());
        }
        let row = first
            .row
            .as_ref()
            .ok_or(Error::MalformedAtRest("current Session opening unreadable"))?;
        let envelope = Envelope::parse(&row.body)
            .map_err(|_| Error::MalformedAtRest("current Session opening envelope"))?;
        let bundle = envelope.data["session_parts"].as_str();
        let count = if bundle.is_some() {
            serde_json::from_str::<serde_json::Value>(&row.body)
                .ok()
                .and_then(|v| v["part"][1].as_u64())
                .filter(|count| *count != 0)
                .ok_or(Error::MalformedAtRest("current Session opening parts"))?
        } else {
            1
        };
        // Validate the whole selected bundle before writing any copy. Work and
        // resident memory depend on this metadata alone, never Session history.
        let mut id = opening.id;
        for number in 1..=count {
            let saved = opening.record(id)?;
            let row = saved.row.as_ref().ok_or(Error::MalformedAtRest(
                "current Session metadata unreadable",
            ))?;
            let env = Envelope::parse(&row.body)
                .map_err(|_| Error::MalformedAtRest("current Session metadata envelope"))?;
            if row.author != self.me
                || row.session_id != session
                || saved.record.message.header.author_id != self.me
                || env.kind != SESSION
                || env.data["session_parts"].as_str() != bundle
                || bundle.is_some()
                    && !serde_json::from_str::<serde_json::Value>(&row.body).is_ok_and(|v| {
                        v["part"].as_array().is_some_and(|part| {
                            part.len() == 2
                                && part[0].as_u64() == Some(number)
                                && part[1].as_u64() == Some(count)
                        })
                    })
            {
                return Err(Error::MalformedAtRest("current Session metadata binding"));
            }
            if self.expired(store, sek, &saved)? {
                return Ok(());
            }
            if number < count {
                id = opening
                    .next(id)?
                    .ok_or(Error::StreamRefused(floor_index::REFRESHING))?;
            }
        }
        let mut id = opening.id;
        let mut replacement = opening.id;
        for number in 1..=count {
            let saved = opening.record(id)?;
            let row = saved.row.ok_or(Error::MalformedAtRest(
                "current Session metadata unreadable",
            ))?;
            let content = crate::node::content::SessionEntry::new(
                row.created_millis,
                &row.session_id,
                &row.body,
            )?;
            let selected = if number == count {
                replacement
            } else {
                opening.id
            };
            let hash = self.append_record(
                store,
                sek,
                signer,
                content,
                None,
                (
                    saved.attention_after,
                    (count != 1).then_some(selected),
                    false,
                ),
            )?;
            if number == 1 && count != 1 {
                replacement = private_index::find(&store.snapshot()?, sek, &self.room, &hash)?
                    .ok_or(Error::MalformedAtRest("current Session copy missing"))?;
            }
            if number < count {
                id = opening.next(id)?.ok_or(Error::MalformedAtRest(
                    "current Session metadata part missing",
                ))?;
            }
        }
        Ok(())
    }

    fn append_record(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        content: crate::node::content::SessionEntry,
        completion: Option<&Completion>,
        (attention_after, current_opening, preserve_current): (
            Option<AttentionOpening>,
            Option<u64>,
            bool,
        ),
    ) -> Result<Digest32> {
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let boundary =
            if attention_after.is_none() && crate::node::sessions::is_record(&content.body) {
                Some(self.boundary(store, sek)?)
            } else {
                None
            };
        // Even an encrypt error may have consumed the candidate iteration. Never retry its basis.
        self.encrypted = true;
        let (message, opener) = self
            .drive
            .chain
            .as_mut()
            .ok_or(Error::Profile("drive key missing"))?
            .encrypt_private(&Zeroizing::new(content.to_canonical_vec()))?;
        let record = Record::new(signer, self.room, message)?;
        let hash = record.hash();
        let attention_after = attention_after.or_else(|| {
            boundary.map(|after| AttentionOpening {
                after,
                identity: hash,
            })
        });
        let row = SessionRow {
            entry_hash: hash,
            author: self.me,
            created_millis: content.created_millis,
            session_id: content.session_id,
            body: content.body,
        };
        if let Some(controls) = &self.controls {
            controls.require_trust_withdrawn(store, signer)?;
        }
        let id = private_index::find(&store.snapshot()?, sek, &self.room, &hash)?
            .unwrap_or(self.next.max(1));
        let mut batch = store.batch()?;
        let old = batch
            .get_segment(&self.room, SegmentKind::PrivateSession, id)?
            .map(|segment| {
                Stored::read(&open_segment(
                    sek,
                    SegmentKind::PrivateSession,
                    id,
                    &segment,
                )?)
            })
            .transpose()?;
        let arrival = match &old {
            Some(saved) => super::super::retention_clock::Arrival {
                first_seen_ms: saved.first_seen,
                sequence: saved.arrival,
            },
            None => super::super::retention_clock::arrive(&mut batch, sek, &self.room, self.now)?,
        };
        let saved = Stored {
            record,
            row: Some(row),
            opener: Some(opener),
            first_seen: arrival.first_seen_ms,
            arrival: arrival.sequence,
            attention_after,
        };

        let next = id
            .checked_add(1)
            .ok_or(Error::SizeLimitExceeded("private Session records"))?;
        let segment = seal_segment(sek, SegmentKind::PrivateSession, id, &saved.bytes())?;
        let state = self.drive.to_state();
        let drive = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &state)?;

        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        // Unchanged ruled durability; inbox receipt, record, index and advanced ratchet are atomic.
        batch.ruled();
        #[cfg(feature = "authority-candidate")]
        if let Some(nonce) = self.reconcile_nonce {
            if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != nonce
            {
                return Err(Error::StreamRefused(
                    "private authority changed or request expired",
                ));
            }
        }
        if let Some(old) = old {
            private_index::remove(&mut batch, sek, &self.room, id, &old)?;
        }
        batch.put_segment(&self.room, SegmentKind::PrivateSession, id, &segment)?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &drive)?;
        private_index::put(&mut batch, sek, &self.room, id, &saved)?;
        #[cfg(feature = "authority-candidate")]
        super::super::session_projection::current_view::authored(
            &mut batch,
            sek,
            &self.room,
            id,
            &saved,
            current_opening,
            preserve_current,
        )?;
        #[cfg(not(feature = "authority-candidate"))]
        let _ = (current_opening, preserve_current);
        if let Some(completion) = completion {
            completion.queue(&mut batch)?;
        }
        batch.commit()?;
        self.drive.change_unsaid = Some(false);
        self.committed_drive = Some(state);
        self.committed_change_unsaid = Some(Some(false));
        self.next = self.next.max(next);
        self.committed_rows = self.committed_rows.saturating_add(1);
        if let Some(row) = saved.row {
            if !crate::node::drive::is_key_changed(&row.session_id) {
                self.news.push(row.session_id);
            }
        }
        Ok(hash)
    }

    fn refresh_grant(&self, store: &Store, sek: &Sek, owed: &[Digest32]) -> Result<Digest32> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"vox/private-session-refresh-grant/v1");
        hash.update(self.epoch.to_be_bytes());
        hash.update(
            self.drive
                .chain
                .as_ref()
                .map_or(0, SenderChain::chain_id)
                .to_be_bytes(),
        );
        hash.update((self.holders.len() as u64).to_be_bytes());
        for peer in &self.holders {
            hash.update(peer);
        }
        hash.update((owed.len() as u64).to_be_bytes());
        for peer in owed {
            hash.update(peer);
            hash.update(
                self.memberships
                    .get(peer)
                    .copied()
                    .unwrap_or(0)
                    .to_be_bytes(),
            );
        }
        hash.update(
            floor_index::author(
                Transaction::Snapshot(&store.snapshot()?),
                sek,
                &self.room,
                &self.me,
            )?
            .revision
            .to_be_bytes(),
        );
        Ok(hash.finalize().into())
    }

    fn expired(&self, store: &Store, sek: &Sek, saved: &Stored) -> Result<bool> {
        private_session::expired(
            saved,
            self.now,
            self.expiry,
            &entry_store::fence_snapshot(&store.snapshot()?, sek, &self.room),
        )
    }

    fn private_at(&self, store: &Store, sek: &Sek, id: u64) -> Result<Stored> {
        let segment = store
            .snapshot()?
            .get_segment_bounded(&self.room, SegmentKind::PrivateSession, id, 2 * MAX_RECORD)?
            .ok_or(Error::MalformedAtRest(
                "Session refresh private source missing",
            ))?;
        Stored::read(&open_segment(
            sek,
            SegmentKind::PrivateSession,
            id,
            &segment,
        )?)
    }

    fn permitted(
        &self,
        store: &Store,
        sek: &Sek,
        record: &Record,
        peer: &Digest32,
    ) -> Result<bool> {
        if *peer == self.me {
            return Ok(true);
        }
        if !self.members.contains(peer) {
            return Ok(false);
        }
        let h = &record.message.header;
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        if view.is_member_removed(&h.author_id)? || view.is_member_removed(peer)? {
            return Ok(false);
        }
        if let Some(entry) = record.legacy_entry() {
            match view.content_eligibility(entry)? {
                governance::ContentEligibility::Eligible => {}
                governance::ContentEligibility::Ineligible => return Ok(false),
                governance::ContentEligibility::Refreshing => {
                    return Err(Error::StreamRefused(floor_index::REFRESHING));
                }
            }
        }
        let restored = !view.validated_member_removals(peer)?.is_empty();
        drop(view);
        drop(snapshot);
        let membership = self.memberships.get(peer).copied().unwrap_or(0);
        let Some((old, iteration, _)) = floor_index::authorized_floor_progress(
            store,
            sek,
            &self.room,
            self.root,
            self.now,
            &(h.author_id, *peer, h.epoch, h.chain_id),
            membership,
            restored,
            true,
        )?
        .decided()?
        else {
            return Ok(false);
        };
        if old != membership || h.iteration < iteration {
            return Ok(false);
        }
        let range = floor_index::continuity_progress(
            store,
            sek,
            &self.room,
            &h.author_id,
            peer,
            membership,
        )?
        .decided()?;
        Ok(range.is_some_and(|(lower, upper)| {
            lower <= (h.epoch, h.chain_id) && (h.epoch, h.chain_id) <= upper
        }))
    }

    fn refresh_one(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        owed: &[Digest32],
        record: (u64, &str, &str, Digest32),
        preserve_current: bool,
    ) -> Result<()> {
        let (created, session, body, source) = record;
        let matched = private_index::matching_lifecycle(
            &store.snapshot()?,
            sek,
            &self.room,
            &self.me,
            created,
            body,
        )?;
        let mut attention_after = None;
        let mut identity = source;
        if let Some(id) = matched {
            let saved = self.private_at(store, sek, id)?;
            if !saved.row.as_ref().is_some_and(|row| {
                row.author == self.me && row.created_millis == created && row.body == body
            }) {
                return Err(Error::MalformedAtRest("Session refresh locator binding"));
            }
            attention_after = saved.attention_after;
            identity = saved.record.hash();
            if !self.expired(store, sek, &saved)? {
                let mut all = true;
                for peer in owed {
                    if !self.permitted(store, sek, &saved.record, peer)? {
                        all = false;
                        break;
                    }
                }
                if all {
                    return Ok(());
                }
            }
        }
        let attention_after = match attention_after {
            Some(boundary) => boundary,
            None => AttentionOpening {
                after: self.boundary(store, sek)?,
                identity,
            },
        };
        let content = crate::node::content::SessionEntry::new(created, session, body)?;
        self.append(
            store,
            sek,
            signer,
            content,
            None,
            (Some(attention_after), None, preserve_current),
        )?;
        Ok(())
    }

    #[cfg(feature = "authority-candidate")]
    fn refresh_recipients(&self) -> Vec<Digest32> {
        self.holders
            .iter()
            .filter(|peer| self.members.contains(*peer))
            .copied()
            .collect()
    }

    #[cfg(feature = "authority-candidate")]
    fn refresh_current(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        recipients: &[Digest32],
        work: &mut RefreshWork,
        remaining: usize,
    ) -> Result<CurrentRefreshStep> {
        use super::super::session_projection::current_view::{self, RefreshNext};
        use vox_agentcomms::envelope::{Envelope, SESSION};

        let snapshot = store.snapshot()?;
        let Some(mut current) = work.current.take() else {
            return match current_view::refresh_next(
                &snapshot,
                sek,
                &self.room,
                &self.me,
                work.through,
                &mut work.current_cursor,
            )? {
                RefreshNext::Source(source) => {
                    work.current = Some(CurrentRefresh {
                        source,
                        number: 1,
                        count: None,
                        bundle: None,
                        after: None,
                        copying: false,
                        needs_copy: false,
                        replacement: None,
                    });
                    Ok(CurrentRefreshStep::Advanced(0))
                }
                RefreshNext::Progressed => Ok(CurrentRefreshStep::Advanced(0)),
                RefreshNext::Complete => Ok(CurrentRefreshStep::Complete),
                RefreshNext::Waiting => Err(Error::StreamRefused(floor_index::REFRESHING)),
            };
        };
        let previous_after = current.after;
        let mut keep = true;
        let result = (|| {
            if !current.source.active(&snapshot, sek, &self.room)? {
                keep = false;
                return Ok(CurrentRefreshStep::Advanced(0));
            }
            let saved = current.source.record(
                &snapshot,
                sek,
                &self.room,
                current.number,
                &mut current.after,
            )?;
            let size = saved.record.message.ciphertext.len();
            if size > remaining {
                current.after = previous_after;
                return Ok(CurrentRefreshStep::Full);
            }
            if self.expired(store, sek, &saved)? {
                keep = false;
                return Ok(CurrentRefreshStep::Advanced(size));
            }
            let row = saved
                .row
                .as_ref()
                .ok_or(Error::MalformedAtRest("current refresh source unreadable"))?;
            let envelope = Envelope::parse(&row.body)
                .map_err(|_| Error::MalformedAtRest("current refresh source envelope"))?;
            if envelope.kind != SESSION && !current.source.opening {
                // A title can come from ordinary activity. Keep that original;
                // refreshing metadata must never reauthor a request or its body.
                keep = false;
                return Ok(CurrentRefreshStep::Advanced(size));
            }
            let bundle = envelope.data["session_parts"].as_str();
            let part = serde_json::from_str::<serde_json::Value>(&row.body)
                .map_err(|_| Error::MalformedAtRest("current refresh source JSON"))?;
            let count = if bundle.is_some() {
                part["part"]
                    .as_array()
                    .filter(|part| part.len() == 2)
                    .and_then(|part| part[1].as_u64())
                    .filter(|count| *count != 0)
                    .ok_or(Error::MalformedAtRest("current refresh source parts"))?
            } else {
                1
            };
            if envelope.kind != SESSION
                || row.author != self.me
                || row.session_id != current.source.session()
                || bundle.is_some() && part["part"][0].as_u64() != Some(current.number)
                || current
                    .source
                    .parts()
                    .is_some_and(|expected| expected != count)
                || current.count.is_some_and(|expected| expected != count)
                || current.count.is_some() && current.bundle.as_deref() != bundle
                || current.number > count
            {
                return Err(Error::MalformedAtRest("current refresh bundle binding"));
            }
            if current.count.is_none() {
                current.count = Some(count);
                current.bundle = bundle.map(str::to_owned);
            }
            if !current.copying {
                for peer in recipients {
                    if !self.permitted(store, sek, &saved.record, peer)? {
                        current.needs_copy = true;
                    }
                }
                if current.number == count {
                    if !current.needs_copy {
                        keep = false;
                    } else {
                        current.copying = true;
                        current.number = 1;
                        current.after = None;
                    }
                } else {
                    current.number += 1;
                }
                return Ok(CurrentRefreshStep::Advanced(size));
            }
            let attention = match saved.attention_after {
                Some(attention) => attention,
                None => AttentionOpening {
                    after: self.boundary(store, sek)?,
                    identity: saved.record.hash(),
                },
            };
            let row = saved
                .row
                .ok_or(Error::MalformedAtRest("current refresh source unreadable"))?;
            let content = crate::node::content::SessionEntry::new(
                row.created_millis,
                &row.session_id,
                &row.body,
            )?;
            // A yielded activity append may have refreshed the opening. Preserve
            // its current locator, not the one seen during bundle validation.
            let selected = if current.source.opening && current.number == count {
                current.replacement
            } else {
                Some(
                    current_view::opening(
                        &snapshot,
                        sek,
                        &self.room,
                        &self.me,
                        current.source.session(),
                    )?
                    .ok_or(Error::StreamRefused(floor_index::REFRESHING))?
                    .id,
                )
            };
            let hash = self.append(
                store,
                sek,
                signer,
                content,
                None,
                (Some(attention), selected, false),
            )?;
            if current.number == 1 {
                current.replacement = Some(
                    private_index::find(&store.snapshot()?, sek, &self.room, &hash)?
                        .ok_or(Error::MalformedAtRest("current refresh copy missing"))?,
                );
            }
            if current.number == count {
                keep = false;
            } else {
                current.number += 1;
            }
            Ok(CurrentRefreshStep::Advanced(size))
        })();
        if result.is_err() {
            current.after = previous_after;
        }
        if keep {
            work.current = Some(current);
        }
        result
    }

    fn refresh_records(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        _owed: &[Digest32],
    ) -> Result<SessionRefresh> {
        if let Some(wait) = self.refresh_wait {
            return Ok(SessionRefresh::Waiting(wait));
        }
        if self.refresh_finished {
            return Ok(SessionRefresh::Complete);
        }
        // Preparation has no releases to cover and must not wait for a peer's
        // floor facts before publishing the room. A later Drive has a distinct
        // grant binding and uses the stable eligible set across its deliveries.
        #[cfg(feature = "authority-candidate")]
        let recipients = if _owed.is_empty() {
            Vec::new()
        } else {
            self.refresh_recipients()
        };
        #[cfg(feature = "authority-candidate")]
        let owed = recipients.as_slice();
        #[cfg(not(feature = "authority-candidate"))]
        let owed = _owed;
        let grant = self.refresh_grant(store, sek, owed)?;
        let public = self
            .entries
            .render_view(store, sek, &self.room)?
            .session_revision();
        // ADR-056 D-2: only a new grant starts the walk again; it is what the walk re-authors
        // records for. A Session change does not: a private record saved meanwhile is past
        // `through` and sealed under the current grant, and a removed one needs nothing. A
        // public record placed behind the cursor is found by one more public walk at the end.
        if self.refresh.as_ref().is_none_or(|work| work.grant != grant) {
            self.refresh = Some(RefreshWork {
                grant,
                public,
                through: self.next,
                public_after: None,
                private_after: None,
                stage: 0,
                #[cfg(feature = "authority-candidate")]
                current_cursor: Default::default(),
                #[cfg(feature = "authority-candidate")]
                current: None,
            });
        }
        let mut work = self
            .refresh
            .take()
            .ok_or(Error::MalformedAtRest("Session refresh cursor missing"))?;
        let mut bytes = 0usize;
        #[cfg(feature = "test-knobs")]
        let mut walked = (0usize, 0usize);
        let progress = (|| -> Result<()> {
            for _ in 0..WORK_ROWS {
                if work.stage == 0 {
                    let next = {
                        let view = self.entries.render_view(store, sek, &self.room)?;
                        view.session_candidate(work.public_after)?
                            .map(|(key, _)| {
                                let row = view.row(&key.2)?.ok_or(Error::MalformedAtRest(
                                    "Session refresh candidate missing",
                                ))?;
                                Ok::<_, Error>((key, row))
                            })
                            .transpose()?
                    };
                    let Some((key, row)) = next else {
                        work.stage = 1;
                        continue;
                    };
                    if bytes != 0 && bytes.saturating_add(row.text.len()) > WORK_BYTES {
                        break;
                    }
                    bytes = bytes.saturating_add(row.text.len());
                    #[cfg(feature = "test-knobs")]
                    {
                        walked.0 += 1;
                        walked.1 += usize::from(row.author != self.me);
                    }
                    if row.author == self.me && crate::node::sessions::is_record(&row.text) {
                        let read = self.entries.read(store, sek, &self.room)?;
                        let tracked = read
                            .retention(&row.entry_hash)?
                            .ok_or(Error::MalformedAtRest("Session refresh retention missing"))?;
                        let expired = self.expiry.expired(
                            0,
                            tracked.first_seen_ms.min(row.created_millis),
                            tracked.first_seen_ms,
                            tracked.arrival,
                            self.now,
                            &read,
                        )?;
                        drop(read);
                        if !expired {
                            let env = vox_agentcomms::envelope::Envelope::parse(&row.text)
                                .map_err(|_| {
                                    Error::MalformedAtRest("classified Session envelope changed")
                                })?;
                            let session = if env.from.is_empty() {
                                env.data["session_parts"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_owned()
                            } else {
                                env.from
                            };
                            self.refresh_one(
                                store,
                                sek,
                                signer,
                                owed,
                                (row.created_millis, &session, &row.text, row.entry_hash),
                                false,
                            )?;
                        }
                    }
                    work.public_after = Some(key);
                } else if work.stage == 1 {
                    #[cfg(feature = "authority-candidate")]
                    {
                        match self.refresh_current(
                            store,
                            sek,
                            signer,
                            owed,
                            &mut work,
                            WORK_BYTES.saturating_sub(bytes),
                        )? {
                            CurrentRefreshStep::Complete => {
                                work.stage = 2;
                                break;
                            }
                            CurrentRefreshStep::Full => break,
                            CurrentRefreshStep::Advanced(size) => {
                                bytes = bytes.saturating_add(size);
                                #[cfg(feature = "test-knobs")]
                                {
                                    walked.0 += usize::from(size != 0);
                                }
                            }
                        }
                        continue;
                    }
                    #[cfg(not(feature = "authority-candidate"))]
                    {
                        let next = private_index::candidate_after(
                            &store.snapshot()?,
                            sek,
                            &self.room,
                            work.private_after,
                        )?;
                        let Some((key, id)) = next else {
                            work.stage = 2;
                            break;
                        };
                        if id < work.through {
                            let saved = self.private_at(store, sek, id)?;
                            let size = saved.record.message.ciphertext.len();
                            if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
                                break;
                            }
                            bytes = bytes.saturating_add(size);
                            #[cfg(feature = "test-knobs")]
                            {
                                walked.0 += 1;
                                walked.1 +=
                                    usize::from(saved.record.message.header.author_id != self.me);
                            }
                            if !self.expired(store, sek, &saved)? {
                                if let Some(row) = saved.row.filter(|row| {
                                    row.author == self.me
                                        && crate::node::sessions::is_record(&row.body)
                                }) {
                                    self.refresh_one(
                                        store,
                                        sek,
                                        signer,
                                        owed,
                                        (
                                            row.created_millis,
                                            &row.session_id,
                                            &row.body,
                                            row.entry_hash,
                                        ),
                                        false,
                                    )?;
                                }
                            }
                        }
                        work.private_after = Some(key);
                    }
                } else {
                    break;
                }
            }
            Ok(())
        })();
        if progress.as_ref().is_err_and(floor_index::refreshing) {
            let preparing = progress.as_ref().is_err_and(floor_index::preparing);
            self.refresh = Some(work);
            self.refresh_changed = true;
            // A committed native floor quantum still owes local work. Keep
            // the existing Drive continuation; only missing input must wait.
            return Ok(if preparing {
                SessionRefresh::Progressed
            } else {
                SessionRefresh::Waiting("its Session index being refreshed")
            });
        }
        progress?;
        #[cfg(feature = "test-knobs")]
        if let Some(path) = std::env::var_os("VOX_TEST_SESSION_REFRESH_RECEIPT") {
            use std::io::Write as _;
            let receipt = || -> std::io::Result<()> {
                writeln!(
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)?,
                    "{}\t{}\t{}",
                    crate::node::link::b32_encode(&self.room),
                    walked.0,
                    walked.1
                )
            };
            receipt().map_err(|error| Error::Path {
                op: "write Session refresh proof receipt",
                detail: error.to_string(),
            })?;
        }
        if work.stage == 2 && work.public != public {
            // Public Sessions changed during the walk: walk them once more for a record placed
            // behind the cursor; the private walk is not repeated.
            work.public = public;
            work.public_after = None;
            work.stage = 0;
        }
        let complete = work.stage == 2 && work.grant == self.refresh_grant(store, sek, owed)?;
        self.refresh = Some(work);
        self.refresh_changed = true;
        Ok(if complete {
            SessionRefresh::Complete
        } else {
            SessionRefresh::Progressed
        })
    }
}
