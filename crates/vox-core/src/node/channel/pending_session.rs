//! Owned private-Session, author-policy and Drive-delivery transactions.
//! Preparation reads committed authority; only the physical worker acquires Store's writer.
use super::super::pending_text::{CompletedText, PendingText, Saved};
use super::private_policy::{
    Body as PolicyBody, Control as PolicyControl, Grant, Position, VerifiedControl,
};
use super::session_projection::private_controls::{self, Slot as ControlSlot};
use super::*;
use crate::atrest::sek::{Sek, WeakSek};
use crate::log::history::SignedEntryKind;
use crate::node::drive::{AuthorPolicy, DeliveryIntent, DriveState, OwedDelivery};
use crate::node::session_ingress::Completion;
use crate::node::store::Batch;

#[cfg(feature = "authority-candidate")]
fn opening_record_count(body: &str) -> Result<u64> {
    use vox_agentcomms::envelope::Envelope;

    let envelope = Envelope::parse(body)
        .map_err(|_| Error::MalformedAtRest("current Session opening envelope"))?;
    if envelope.data["session_parts"].as_str().is_none() {
        return Ok(1);
    }
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| value["part"][1].as_u64())
        .filter(|count| *count != 0)
        .ok_or(Error::MalformedAtRest("current Session opening parts"))
}

pub(crate) enum SessionWrite {
    Append {
        content: crate::node::content::SessionEntry,
        completion: Option<Completion>,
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
    /// Only an authenticated receiver's durable Have acknowledges this exact grant.
    PrivateDelivered {
        member: Digest32,
        intent: DeliveryIntent,
    },
    PrivateUnopenable {
        member: Digest32,
        intent: DeliveryIntent,
        delivery: Digest32,
    },
    PrivatePackage {
        package: crate::node::keypackage::KeyPackage,
        removal_generation: u64,
        intent: DeliveryIntent,
        offer: super::private_policy::VerifiedOffer,
        refetch_unopenable: Option<Digest32>,
    },
    Package {
        package: crate::node::keypackage::KeyPackage,
        removal_generation: u64,
        generation: u64,
        /// The room-key generation it carries and that release's `skdm_ref`: its posted mark
        /// ([`crate::node::channel::posted_release`]) is written in this append's own batch
        /// (`ChannelState::posted`). Drive keys use `PrivatePackage`, never this public append.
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

pub(crate) enum SessionSaved {
    RemovalRotated,
    Appended(Digest32),
    Drive {
        refresh: SessionRefresh,
    },
    Refreshed(SessionRefresh),
    Delivered,
    PrivateUnopenable {
        retired: bool,
    },
    PrivatePackage,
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
    expected_trust: Option<TrustNonce>,
    sek: WeakSek,
    drive_continuity: Option<own_history::DriveContinuity>,
    drive_lost: Vec<Digest32>,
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
    policy_controls: Vec<(ControlSlot, VerifiedControl)>,
    policy_removals: Vec<ControlSlot>,
    delivery_losses: Vec<(Digest32, u64)>,
    policy_preparing: bool,
    policy_missing: bool,
    policy_dirty: bool,
    policy_maintenance: bool,
    legacy_adoption: bool,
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

    /// An off-actor private exchange uses the holder set and trust nonce from the
    /// same publication. Never pair stale holders with a newly sampled trust value.
    pub(crate) fn prepare_pending_session_guarded(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        holders: &BTreeSet<Digest32>,
        write: SessionWrite,
        now: crate::time::Ms,
        expected_trust: TrustNonce,
    ) -> Result<PendingSession> {
        if store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )? != expected_trust
        {
            return Err(Error::StreamRefused("private trust incarnation changed"));
        }
        let mut pending = self.prepare_pending_session(store, owner, holders, write, now)?;
        pending.expected_trust = Some(expected_trust);
        Ok(pending)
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
        let delivered = matches!(
            &write,
            SessionWrite::PrivateDelivered { .. } | SessionWrite::PrivateUnopenable { .. }
        );
        let package = matches!(&write, SessionWrite::Package { .. });
        let private_package = matches!(&write, SessionWrite::PrivatePackage { .. });
        let refresh_request = matches!(&write, SessionWrite::Refresh { .. });
        let removal_rotation = matches!(&write, SessionWrite::RemovalRotation);
        let removal_generation = governance::removal_generation(store, &self.channel_id)?;
        if let SessionWrite::Package {
            package,
            removal_generation: expected,
            ..
        }
        | SessionWrite::PrivatePackage {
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
        if matches!(&write, SessionWrite::Package { mark: None, .. }) {
            return Err(Error::StreamRefused("Drive keys require private delivery"));
        }
        let refresh_wait = if delivered || package || private_package {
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
            || private_package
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
                })
        } else {
            None
        };
        let mut members = if passive && !delivered && !private_package {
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
        let memberships = if passive && !delivered && !private_package {
            BTreeMap::new()
        } else {
            self.authors
                .keys()
                .filter(|peer| {
                    **peer == me
                        || members.contains(*peer)
                        || (delivered || private_package) && holders.contains(*peer)
                })
                .map(|peer| (*peer, self.admission(peer).0))
                .collect()
        };
        // This is the same immutable ledger/holder basis the worker uses below.
        // Capture its loss calculation once, so unchanged bodies do not read or
        // rewrite the identity-keyed continuity marker.
        let drive_lost = if passive {
            Vec::new()
        } else {
            self.drive
                .lost(&holders.intersection(&members).copied().collect())
        };
        let observed_now = now.get().max(
            super::super::retention_clock::read_snapshot(
                &store.snapshot()?,
                &self.sek,
                &self.channel_id,
            )?
            .observed_ms,
        );
        let records = match &write {
            SessionWrite::Refresh { .. } => WORK_ROWS as u64,
            SessionWrite::Drive { .. } => WORK_ROWS as u64 + 1,
            #[cfg(feature = "authority-candidate")]
            SessionWrite::Append { content, .. }
                if !crate::node::sessions::is_record(&content.body)
                    && !crate::node::drive::is_key_changed(&content.session_id) =>
            {
                use super::super::session_projection::current_view;
                let snapshot = store.snapshot()?;
                match current_view::opening(
                    &snapshot,
                    &self.sek,
                    &self.channel_id,
                    &me,
                    &content.session_id,
                )? {
                    Some(opening) => {
                        let saved = opening.record(opening.id)?;
                        let row = saved
                            .row
                            .as_ref()
                            .ok_or(Error::MalformedAtRest("current Session opening unreadable"))?;
                        opening_record_count(&row.body)?.saturating_add(1)
                    }
                    None => 1,
                }
            }
            SessionWrite::Append { .. } => 1,
            _ => 0,
        };
        let drive_continuity = if !passive
            && authoring_error.is_none()
            && (removal_rotation
                || !drive_lost.is_empty()
                || self.drive.policy.is_none()
                || self
                    .drive
                    .policy
                    .as_ref()
                    .is_some_and(|policy| memberships.get(&me) != Some(&policy.author_membership))
                || self.drive.chain.as_ref().is_none_or(|chain| {
                    chain.epoch() != self.epoch
                        || chain.channel_id()
                            != &crate::node::drive::policy_drive_channel(&self.channel_id)
                        || chain.should_rotate(observed_now)
                        || chain.next_iteration().saturating_add(records)
                            > crate::group::state::ROTATE_AFTER_MESSAGES
                })) {
            Some(self.prepare_drive_continuity(store)?)
        } else {
            None
        };
        let own_feed = if passive {
            None
        } else {
            self.dag.feed(&me).cloned()
        };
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
            expected_trust: None,
            sek: self.sek.reader(),
            drive_continuity,
            drive_lost,
            authoring_error,
            controls,
            history_pin,
            drive,
            drive_input,
            receiver_version: self.receiver_persistence.drive(),
            own_feed,
            used,
            members,
            holders: if passive && !delivered && !private_package {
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
            now: observed_now,
            policy_maintenance: matches!(
                &write,
                SessionWrite::Drive { .. }
                    | SessionWrite::Refresh { .. }
                    | SessionWrite::RemovalRotation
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
            policy_controls: Vec::new(),
            policy_removals: Vec::new(),
            delivery_losses: Vec::new(),
            policy_preparing: false,
            policy_missing: false,
            policy_dirty: false,
            legacy_adoption: false,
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
        let sek = self.sek.clone();
        let private_delivery = matches!(
            &self.write,
            Some(SessionWrite::PrivatePackage { .. } | SessionWrite::PrivateUnopenable { .. })
        );
        let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sek.with(|sek| self.run_inner(store, sek, signer))
        }));
        let result = match work {
            Ok(result) => result,
            Err(_) => Err(Error::Profile("Session save worker stopped")),
        };
        let mut failure = result
            .as_ref()
            .err()
            .filter(|error| {
                !(matches!(
                    error,
                    Error::Profile("this room's trust withdrawal is incomplete")
                ) || private_delivery && matches!(error, Error::StreamRefused(_)))
                    && (self.encrypted
                        || !(super::super::governance::refreshing(error)
                            || ChannelState::authorization_refreshing(error)
                            || matches!(
                                error,
                                Error::OwnHistoryBehind
                                    | Error::RoomNotSynced
                                    | Error::Profile(
                                        "room publication is busy; retry this operation"
                                    )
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
        if let Some(expected) = self.expected_trust {
            if store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != expected
            {
                return Err(Error::StreamRefused("private trust incarnation changed"));
            }
        }
        let write = self
            .write
            .take()
            .ok_or(Error::Profile("Session save input missing"))?;
        if !matches!(
            &write,
            SessionWrite::PrivateDelivered { .. }
                | SessionWrite::PrivateUnopenable { .. }
                | SessionWrite::RemovalRotation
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
        self.legacy_adoption = self.drive.policy.is_none() && self.drive.chain.is_some();
        if let SessionWrite::PrivateDelivered { member, intent } = write {
            self.acknowledge_private(store, sek, member, intent)?;
            return Ok(SessionSaved::Delivered);
        }
        if let SessionWrite::PrivateUnopenable {
            member,
            intent,
            delivery,
        } = write
        {
            let retired = self.retire_unopenable(store, sek, member, intent, delivery)?;
            return Ok(SessionSaved::PrivateUnopenable { retired });
        }
        if let SessionWrite::PrivatePackage {
            package,
            intent,
            offer,
            refetch_unopenable,
            ..
        } = write
        {
            return self.save_private_package(
                store,
                sek,
                signer,
                package,
                intent,
                offer,
                refetch_unopenable,
            );
        }
        if matches!(&write, SessionWrite::RemovalRotation) {
            governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
            if self.drive.chain.is_some() {
                self.begin_drive(store, sek)?;
                self.drive.change_unsaid = Some(true);
            }
            self.reconcile_policy(store, sek, signer)?;
            self.persist_removal_rotation(store, sek)?;
            return Ok(SessionSaved::RemovalRotated);
        }
        if matches!(&write, SessionWrite::Refresh { .. }) {
            if let Some(error) = self.authoring_error.take() {
                return Err(error);
            }
        }
        let lost = std::mem::take(&mut self.drive_lost);
        let membership_changed = self.drive.policy.as_ref().is_some_and(|policy| {
            self.memberships.get(&self.me) != Some(&policy.author_membership)
        });
        let rotated = (!lost.is_empty() || membership_changed) && self.drive.chain.is_some();
        if rotated {
            if let Some(error) = self.authoring_error.take() {
                return Err(error);
            }
            self.drive.forget(&lost);
            self.begin_drive(store, sek)?;
            self.drive.change_unsaid = Some(true);
        }
        // End any old-channel generation before writing in policy mode, including
        // one created by an earlier version that already persisted a policy.
        // Active metadata can then be published as fresh native records without
        // retaining the old generation's secret.
        if !rotated
            && self.drive.chain.as_ref().is_some_and(|chain| {
                chain.channel_id() != &crate::node::drive::policy_drive_channel(&self.room)
            })
        {
            self.begin_drive(store, sek)?;
            self.drive.change_unsaid = Some(true);
        }
        match write {
            SessionWrite::Append {
                content,
                completion,
            } => self
                .append(store, sek, signer, content, completion.as_ref(), None)
                .map(SessionSaved::Appended),
            SessionWrite::Refresh { owed } => {
                if self.drive.chain.is_some() {
                    self.reserve_records(store, sek, WORK_ROWS as u64)?;
                }
                self.reconcile_policy(store, sek, signer)?;
                self.persist_policy_if_changed(store, sek)?;
                self.refresh_records(store, sek, signer, &owed)
                    .map(SessionSaved::Refreshed)
            }
            SessionWrite::Drive { ensure } => {
                if self.drive.chain.is_none()
                    && (ensure || self.holders.iter().any(|peer| self.members.contains(peer)))
                {
                    self.begin_drive(store, sek)?;
                    self.drive.change_unsaid = None;
                } else if self.drive.chain.is_some() {
                    self.reserve_records(store, sek, WORK_ROWS as u64 + 1)?;
                }
                self.reconcile_policy(store, sek, signer)?;
                self.persist_policy_if_changed(store, sek)?;
                let owed: Vec<Digest32> = self
                    .drive
                    .owed
                    .keys()
                    .map(|(peer, _)| *peer)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let refresh = if self.drive.chain.is_some() {
                    self.refresh_records(store, sek, signer, &owed)?
                } else {
                    SessionRefresh::Complete
                };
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
                if unsaid {
                    let content = crate::node::content::SessionEntry::new(
                        self.now,
                        crate::node::drive::KEY_CHANGED,
                        r#"{"kind":"drive-key"}"#,
                    )?;
                    self.append(store, sek, signer, content, None, None)?;
                }
                let refresh = if self.policy_preparing && refresh == SessionRefresh::Complete {
                    SessionRefresh::Progressed
                } else if self.policy_missing && refresh == SessionRefresh::Complete {
                    SessionRefresh::Waiting("its Session authorization facts")
                } else {
                    refresh
                };
                Ok(SessionSaved::Drive { refresh })
            }
            SessionWrite::PrivateDelivered { .. }
            | SessionWrite::PrivateUnopenable { .. }
            | SessionWrite::PrivatePackage { .. }
            | SessionWrite::Package { .. }
            | SessionWrite::RemovalRotation => unreachable!(),
        }
    }

    fn drive_used(&self, store: &Store, sek: &Sek) -> Result<Option<u64>> {
        let mut used = self.used;
        let read = self.entries.read(store, sek, &self.room)?;
        if let Some(feed) = &self.own_feed {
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
        let continuity = self
            .drive_continuity
            .as_ref()
            .ok_or(Error::Profile("Drive continuity preparation missing"))?;
        let floor = self
            .drive
            .chain
            .as_ref()
            .map(SenderChain::chain_id)
            .into_iter()
            .chain(self.drive_used(store, sek)?)
            .chain(published)
            .chain(continuity.highwater())
            .max();
        let next = floor.map_or(Ok(0), |generation| {
            generation
                .checked_add(1)
                .ok_or(Error::MalformedBundle("drive chain_id overflow"))
        })?;
        let chain = SenderChain::new(
            &crate::node::drive::policy_drive_channel(&self.room),
            self.epoch,
            &self.me,
            next,
            self.now,
        )?;
        self.drive_continuity
            .as_mut()
            .ok_or(Error::Profile("Drive continuity preparation missing"))?
            .minted(next)?;
        self.drive.begin(
            chain,
            self.holders
                .iter()
                .filter(|peer| self.members.contains(*peer))
                .copied(),
        );
        Ok(())
    }

    fn check_trust_in(&self, batch: &crate::node::store::Batch<'_>) -> Result<()> {
        if let Some(expected) = self.expected_trust {
            if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )? != expected
            {
                return Err(Error::StreamRefused("private trust incarnation changed"));
            }
        }
        Ok(())
    }

    fn persist_drive(&mut self, store: &Store, sek: &Sek) -> Result<()> {
        self.persist_drive_expected(store, sek, None)
    }

    fn persist_drive_expected(
        &mut self,
        store: &Store,
        sek: &Sek,
        expected: Option<(ControlSlot, Digest32)>,
    ) -> Result<()> {
        let state = self.drive.to_state();
        let segment = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &state)?;
        let mut batch = store.batch()?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        self.check_trust_in(&batch)?;
        if let Some((slot, hash)) = expected {
            if private_controls::read_in(&batch, sek, &self.room, slot)?
                .is_none_or(|saved| saved.control.hash() != hash)
            {
                return Err(Error::StreamRefused(
                    "private Drive delivery report changed",
                ));
            }
        }
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &segment)?;
        self.queue_policy(&mut batch, sek)?;
        self.queue_drive_continuity(&mut batch)?;
        receiver_overlay::wrote_drive(&mut batch, sek, &self.room, self.receiver_version)?;
        batch.commit()?;
        self.drive_continuity_committed();
        self.report_delivery_losses();
        self.policy_controls.clear();
        self.policy_removals.clear();
        self.policy_dirty = false;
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
        self.check_trust_in(&batch)?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &segment)?;
        batch.put_segment(
            &self.room,
            SegmentKind::KeyMaterial,
            SEG_ROOM_REMOVAL_DRIVE,
            &checkpoint,
        )?;
        self.queue_policy(&mut batch, sek)?;
        self.queue_drive_continuity(&mut batch)?;
        receiver_overlay::wrote_drive(&mut batch, sek, &self.room, self.receiver_version)?;
        batch.commit()?;
        self.drive_continuity_committed();
        self.report_delivery_losses();
        self.policy_controls.clear();
        self.policy_removals.clear();
        self.policy_dirty = false;
        self.committed_drive = Some(state);
        self.committed_change_unsaid = Some(self.drive.change_unsaid);
        Ok(())
    }

    fn report_delivery_losses(&mut self) {
        for (member, generation) in self.delivery_losses.drain(..) {
            eprintln!(
                "vox: room {}: {} can no longer receive Drive generation {generation} from {}: \
                 pending key-delivery capacity was reached; affected older Session history may remain unread",
                crate::node::network::short_id(self.room),
                crate::node::network::short_id(member),
                crate::node::network::short_id(self.me),
            );
        }
    }

    fn queue_drive_continuity(&self, batch: &mut Batch<'_>) -> Result<()> {
        if let Some(continuity) = &self.drive_continuity {
            continuity.queue(batch)?;
        }
        Ok(())
    }

    fn drive_continuity_committed(&mut self) {
        if let Some(continuity) = &mut self.drive_continuity {
            continuity.committed();
        }
    }

    fn queue_policy(&self, batch: &mut Batch<'_>, sek: &Sek) -> Result<()> {
        for slot in &self.policy_removals {
            private_controls::remove(batch, sek, &self.room, *slot)?;
        }
        for (slot, control) in &self.policy_controls {
            if matches!(slot, ControlSlot::Current { .. }) {
                let membership = super::private_policy::CurrentMembership::captured(
                    self.me,
                    *self
                        .memberships
                        .get(&self.me)
                        .ok_or(Error::MalformedAtRest("Drive author membership missing"))?,
                    self.removal_generation,
                );
                private_controls::queue_current_for_membership(
                    batch,
                    sek,
                    &self.room,
                    *slot,
                    control,
                    &membership,
                )?;
            } else {
                private_controls::queue(batch, sek, &self.room, *slot, control, false)?;
            }
        }
        Ok(())
    }

    fn persist_policy_if_changed(&mut self, store: &Store, sek: &Sek) -> Result<()> {
        if self.policy_dirty {
            self.persist_drive(store, sek)?;
        }
        Ok(())
    }

    /// A policy, its generation and all native key obligations commit before any
    /// body uses that generation. No public floor is authored after this cutover.
    fn reconcile_policy(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
    ) -> Result<()> {
        let Some(chain) = &self.drive.chain else {
            return Ok(());
        };
        let position = Position {
            generation: chain.chain_id(),
            iteration: chain.next_iteration(),
        };
        let author_membership = self
            .memberships
            .get(&self.me)
            .copied()
            .ok_or(Error::MalformedAtRest("Drive author membership missing"))?;
        if self.policy_maintenance {
            self.retire_empty_deliveries(store, sek, position.generation)?;
        }
        // A body changes neither permissions nor the generation. Avoid rebuilding
        // holder maps, repeating bounded legacy preparations or minting a signature
        // for that overwhelmingly common case.
        if let Some(policy) = &self.drive.policy {
            let count = self
                .holders
                .intersection(&self.members)
                .filter(|peer| **peer != self.me && !policy.initial.contains_key(*peer))
                .count()
                + 1;
            if (!self.policy_maintenance || policy.initial.is_empty())
                && policy.initial.iter().all(|(peer, membership)| {
                    self.holders.contains(peer)
                        && self.members.contains(peer)
                        && self.memberships.get(peer) == Some(membership)
                })
                && policy.epoch == self.epoch
                && policy.author_membership == author_membership
                && policy.effective.generation == position.generation
                && policy.holders.len() == count
                && policy.holders.iter().all(|(peer, grant)| {
                    self.memberships.get(peer) == Some(&grant.membership)
                        && (*peer == self.me
                            || self.holders.contains(peer) && self.members.contains(peer))
                        && (*peer == self.me
                            || self.drive.delivered.get(peer) == Some(&position.generation)
                            || self.drive.owed.contains_key(&(*peer, position.generation)))
                })
            {
                return Ok(());
            }
        }
        let stored = private_controls::read(
            &store.snapshot()?,
            sek,
            &self.room,
            ControlSlot::Current {
                author: self.me,
                recipient: self.me,
            },
        )?;
        match (&self.drive.policy, &stored) {
            (None, None) => {}
            (Some(policy), Some(saved))
                if saved.control.epoch == policy.epoch
                    && saved.control.author_membership == policy.author_membership
                    && saved.control.revision == policy.revision
                    && matches!(&saved.control.body, PolicyBody::State { introduced, effective, holders }
                    if *introduced == policy.introduced && *effective == policy.effective
                        && *holders == policy.holders) => {}
            _ => return Err(Error::MalformedAtRest("Drive primary policy mismatch")),
        }
        let membership_changed = self
            .drive
            .policy
            .as_ref()
            .is_some_and(|policy| policy.author_membership != author_membership);
        let first = self.drive.policy.is_none() || membership_changed;
        if membership_changed {
            self.drive.policy = None;
        }
        let mut policy = self.drive.policy.take().unwrap_or_else(|| AuthorPolicy {
            epoch: self.epoch,
            author_membership,
            revision: 0,
            introduced: position,
            effective: position,
            holders: BTreeMap::new(),
            initial: if self.legacy_adoption {
                self.holders
                    .iter()
                    .filter(|peer| self.members.contains(*peer))
                    .filter_map(|peer| {
                        self.memberships
                            .get(peer)
                            .map(|membership| (*peer, *membership))
                    })
                    .collect()
            } else {
                BTreeMap::new()
            },
            denials: BTreeMap::new(),
        });
        if policy.epoch != self.epoch || policy.effective > position {
            return Err(Error::MalformedAtRest("Drive policy epoch or position"));
        }
        let mut changed = first
            || policy.author_membership != author_membership
            || policy.effective.generation != position.generation;
        let mut denied = Vec::new();
        let old_holders: Vec<_> = policy
            .holders
            .iter()
            .map(|(peer, grant)| (*peer, *grant))
            .collect();
        for (peer, grant) in old_holders {
            let current = self.memberships.get(&peer).copied();
            if peer != self.me && (!self.holders.contains(&peer) || !self.members.contains(&peer))
                || current != Some(grant.membership)
            {
                policy.holders.remove(&peer);
                if peer != self.me {
                    denied.push((peer, grant.membership));
                }
                self.drive.forget(&[peer]);
                changed = true;
            }
        }
        let initial_before = policy.initial.len();
        policy.initial.retain(|peer, membership| {
            self.holders.contains(peer)
                && self.members.contains(peer)
                && self.memberships.get(peer) == Some(membership)
        });
        self.policy_dirty |= policy.initial.len() != initial_before;
        let mut desired: BTreeSet<_> = self.holders.intersection(&self.members).copied().collect();
        desired.insert(self.me);
        for peer in desired {
            if policy.holders.contains_key(&peer) {
                continue;
            }
            let Some(membership) = self.memberships.get(&peer).copied() else {
                continue;
            };
            let start = if peer == self.me {
                if first && self.legacy_adoption {
                    Position {
                        generation: 0,
                        iteration: 0,
                    }
                } else {
                    position
                }
            } else if policy.initial.get(&peer) == Some(&membership) {
                if !self.policy_maintenance {
                    continue;
                }
                let restored = {
                    let snapshot = store.snapshot()?;
                    let view =
                        governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
                    !view.validated_member_removals(&peer)?.is_empty()
                };
                match floor_index::initial_private_start(
                    store,
                    sek,
                    &self.room,
                    self.root,
                    self.now,
                    &self.me,
                    &peer,
                    membership,
                    restored,
                    policy.introduced,
                    self.epoch,
                )? {
                    floor_index::Step::Done(start) => start,
                    floor_index::Step::Unfinished => {
                        self.policy_preparing = true;
                        continue;
                    }
                    floor_index::Step::Missing => {
                        self.policy_missing = true;
                        continue;
                    }
                }
            } else {
                self.drive.forget(&[peer]);
                position
            };
            // An adopted holder with a pre-cutover native release mark also
            // needs that mark's original authorization prepared. Do not publish
            // a holder whose atomic key obligation could not yet be established.
            if policy.initial.get(&peer) == Some(&membership) {
                if let Some((generation, iteration)) = self.drive.floor_mark(&peer) {
                    let mark = Position {
                        generation,
                        iteration: if start.generation == generation {
                            iteration.max(start.iteration)
                        } else {
                            iteration
                        },
                    };
                    if mark < policy.introduced {
                        let restored = {
                            let snapshot = store.snapshot()?;
                            let view = governance::View::pinned(
                                &snapshot, sek, &self.room, self.root, self.now,
                            )?;
                            !view.validated_member_removals(&peer)?.is_empty()
                        };
                        match floor_index::authorized_floor_progress(
                            store,
                            sek,
                            &self.room,
                            self.root,
                            self.now,
                            &(self.me, peer, self.epoch, generation),
                            membership,
                            restored,
                            true,
                        )? {
                            floor_index::Step::Done(_) => {}
                            floor_index::Step::Unfinished => {
                                self.policy_preparing = true;
                                continue;
                            }
                            floor_index::Step::Missing => {
                                self.policy_missing = true;
                                continue;
                            }
                        }
                    }
                }
            }
            policy.initial.remove(&peer);
            policy.holders.insert(peer, Grant { membership, start });
            policy.denials.remove(&peer);
            self.policy_removals.push(ControlSlot::Denial {
                author: self.me,
                recipient: peer,
            });
            changed = true;
        }
        if policy.holders.len() > AUTHORS_HARD_LIMIT {
            return Err(Error::SizeLimitExceeded("private Session holders"));
        }
        if changed {
            policy.revision = policy
                .revision
                .checked_add(1)
                .ok_or(Error::SizeLimitExceeded("private Session policy revision"))?;
            policy.author_membership = author_membership;
            policy.effective = if policy.effective.generation != position.generation {
                Position {
                    generation: position.generation,
                    iteration: 0,
                }
            } else {
                position
            };
            // A membership change can remove and re-admit a recipient in this same
            // decision. It receives the new state, never a same-revision denial.
            for (peer, membership) in denied {
                if policy.holders.contains_key(&peer) {
                    continue;
                }
                policy.denials.insert(peer, (membership, policy.revision));
                let denial = PolicyControl::sign(
                    signer,
                    self.room,
                    self.epoch,
                    author_membership,
                    policy.revision,
                    PolicyBody::Denial {
                        recipient: peer,
                        membership,
                    },
                )?;
                self.policy_controls.push((
                    ControlSlot::Denial {
                        author: self.me,
                        recipient: peer,
                    },
                    denial,
                ));
            }
            if policy.denials.len() > AUTHORS_HARD_LIMIT {
                return Err(Error::SizeLimitExceeded("private Session denials"));
            }
            let state = PolicyControl::sign(
                signer,
                self.room,
                self.epoch,
                author_membership,
                policy.revision,
                PolicyBody::State {
                    introduced: policy.introduced,
                    effective: policy.effective,
                    holders: policy.holders.clone(),
                },
            )?;
            self.policy_controls.insert(
                0,
                (
                    ControlSlot::Current {
                        author: self.me,
                        recipient: self.me,
                    },
                    state,
                ),
            );
            self.policy_dirty = true;
        }
        let retired: Vec<_> = self
            .drive
            .owed
            .iter()
            .filter(|((peer, generation), owed)| {
                policy.holders.get(peer) != Some(&owed.intent.grant)
                    || *generation != position.generation
                        && !owed.sealed
                        && !self.drive.releases.contains_key(&owed.intent.mark)
            })
            .map(|(key, _)| *key)
            .collect();
        for (peer, generation) in retired {
            self.drive.owed.remove(&(peer, generation));
            self.policy_removals.push(ControlSlot::Delivery {
                author: self.me,
                recipient: peer,
                generation,
            });
            self.policy_dirty = true;
        }
        let eligible: BTreeSet<_> = policy
            .holders
            .keys()
            .filter(|peer| **peer != self.me)
            .copied()
            .collect();
        let owed = self.drive.take_owed(&self.members, &eligible);
        for peer in owed {
            let Some((generation, _)) = self.drive.floor_mark(&peer) else {
                continue;
            };
            if self.drive.owed.contains_key(&(peer, generation)) {
                continue;
            }
            let grant = policy.holders[&peer];
            if grant.start.generation == generation {
                self.drive
                    .restrict_mark(&peer, generation, grant.start.iteration);
            }
            let (_, iteration) = self
                .drive
                .floor_mark(&peer)
                .ok_or(Error::MalformedAtRest("Drive delivery mark missing"))?;
            let mark = Position {
                generation,
                iteration,
            };
            // Initial adoption may retain an old native mark in the live chain.
            // Its key is not released merely because the new start covers it.
            if mark < policy.introduced {
                let restored = {
                    let snapshot = store.snapshot()?;
                    let view =
                        governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
                    !view.validated_member_removals(&peer)?.is_empty()
                };
                match floor_index::authorized_floor_progress(
                    store,
                    sek,
                    &self.room,
                    self.root,
                    self.now,
                    &(self.me, peer, self.epoch, generation),
                    grant.membership,
                    restored,
                    true,
                )? {
                    floor_index::Step::Done(Some((membership, from, _)))
                        if membership == grant.membership && iteration >= from => {}
                    floor_index::Step::Done(_) => {
                        // No native authority for the old mark: release only the
                        // current position, never an old key on the new start alone.
                        self.drive.forget(&[peer]);
                        let one = BTreeSet::from([peer]);
                        self.drive.take_owed(&self.members, &one);
                    }
                    floor_index::Step::Unfinished => {
                        self.policy_preparing = true;
                        continue;
                    }
                    floor_index::Step::Missing => {
                        self.policy_missing = true;
                        continue;
                    }
                }
            }
            let (generation, iteration) = self
                .drive
                .floor_mark(&peer)
                .ok_or(Error::MalformedAtRest("Drive delivery mark missing"))?;
            let mark = Position {
                generation,
                iteration,
            };
            if mark < grant.start {
                return Err(Error::MalformedAtRest("Drive delivery before grant"));
            }
            if self.drive.owed.len() >= crate::node::drive::MAX_DRIVE_DELIVERY_INTENTS {
                self.retire_empty_deliveries(store, sek, position.generation)?;
                if self.drive.owed.len() >= crate::node::drive::MAX_DRIVE_DELIVERY_INTENTS {
                    let oldest = self
                        .drive
                        .owed
                        .iter()
                        .filter(|((_, generation), owed)| {
                            *generation != position.generation && !owed.sealed
                        })
                        .map(|((peer, generation), owed)| {
                            (*generation, owed.intent.mark.iteration, *peer)
                        })
                        .min();
                    let Some((generation, _, peer)) = oldest else {
                        return Err(Error::SizeLimitExceeded("Drive delivery intents"));
                    };
                    self.drive.owed.remove(&(peer, generation));
                    self.delivery_losses.push((peer, generation));
                    self.policy_removals.push(ControlSlot::Delivery {
                        author: self.me,
                        recipient: peer,
                        generation,
                    });
                    self.policy_dirty = true;
                }
            }
            if !self.drive.releases.contains_key(&mark) {
                if self.drive.releases.len() >= crate::node::drive::MAX_DRIVE_CHAINS
                    && !self.drop_oldest_unsealed_release(position.generation)
                {
                    return Err(Error::SizeLimitExceeded("Drive native releases"));
                }
                let (skdm, _) = self.drive.release_for(signer, &peer)?;
                self.drive.releases.insert(mark, skdm.to_wire());
            }
            self.drive.owed.insert(
                (peer, generation),
                OwedDelivery {
                    intent: DeliveryIntent {
                        revision: policy.revision,
                        grant,
                        mark,
                    },
                    sealed: false,
                },
            );
            self.policy_dirty = true;
        }
        self.retain_owed_releases();
        self.drive.policy = Some(policy);
        Ok(())
    }

    fn retire_empty_deliveries(&mut self, store: &Store, sek: &Sek, live: u64) -> Result<()> {
        let generations: BTreeSet<_> = self
            .drive
            .owed
            .iter()
            .filter(|((_, generation), _)| *generation != live)
            .map(|((_, generation), _)| *generation)
            .collect();
        if generations.is_empty() {
            return Ok(());
        }
        let snapshot = store.snapshot()?;
        let mut empty = BTreeSet::new();
        for generation in generations {
            if matches!(
                private_index::author_generation_empty(
                    &snapshot, sek, &self.room, &self.me, self.epoch, generation,
                )?,
                private_index::AuthorIndex::Ready(true)
            ) {
                empty.insert(generation);
            }
        }
        let retired: Vec<_> = self
            .drive
            .owed
            .keys()
            .filter(|(_, generation)| empty.contains(generation))
            .copied()
            .collect();
        for (peer, generation) in retired {
            self.drive.owed.remove(&(peer, generation));
            self.policy_removals.push(ControlSlot::Delivery {
                author: self.me,
                recipient: peer,
                generation,
            });
            self.policy_dirty = true;
        }
        self.retain_owed_releases();
        Ok(())
    }

    fn drop_oldest_unsealed_release(&mut self, live: u64) -> bool {
        let Some(oldest) = self
            .drive
            .releases
            .keys()
            .filter(|mark| {
                mark.generation != live
                    && self
                        .drive
                        .owed
                        .values()
                        .any(|owed| !owed.sealed && owed.intent.mark == **mark)
            })
            .min()
            .copied()
        else {
            return false;
        };
        let retired: Vec<_> = self
            .drive
            .owed
            .iter()
            .filter(|(_, owed)| !owed.sealed && owed.intent.mark == oldest)
            .map(|(key, _)| *key)
            .collect();
        for (peer, generation) in retired {
            self.drive.owed.remove(&(peer, generation));
            self.delivery_losses.push((peer, generation));
            self.policy_removals.push(ControlSlot::Delivery {
                author: self.me,
                recipient: peer,
                generation,
            });
            self.policy_dirty = true;
        }
        self.retain_owed_releases();
        true
    }

    fn retain_owed_releases(&mut self) {
        let live = self.drive.chain.as_ref().map(|chain| chain.chain_id());
        let needed: BTreeSet<_> = self
            .drive
            .owed
            .iter()
            .filter(|((_, generation), owed)| !owed.sealed || Some(*generation) == live)
            .map(|(_, owed)| owed.intent.mark)
            .collect();
        self.drive.releases.retain(|mark, _| needed.contains(mark));
    }

    fn intent_current(&self, member: &Digest32, intent: DeliveryIntent) -> bool {
        self.holders.contains(member)
            && self.members.contains(member)
            && self.memberships.get(member) == Some(&intent.grant.membership)
            && self.drive.policy.as_ref().is_some_and(|policy| {
                policy.epoch == self.epoch
                    && policy.holders.get(member) == Some(&intent.grant)
                    && policy.revision >= intent.revision
            })
            && self
                .drive
                .owed
                .get(&(*member, intent.mark.generation))
                .is_some_and(|owed| owed.intent == intent)
    }

    fn acknowledge_private(
        &mut self,
        store: &Store,
        sek: &Sek,
        member: Digest32,
        intent: DeliveryIntent,
    ) -> Result<()> {
        if !self.intent_current(&member, intent) {
            return Ok(());
        }
        let snapshot = store.snapshot()?;
        let view = governance::View::pinned(&snapshot, sek, &self.room, self.root, self.now)?;
        if view.is_member_removed(&member)? || view.is_member_removed(&self.me)? {
            return Ok(());
        }
        drop(view);
        drop(snapshot);
        self.drive.owed.remove(&(member, intent.mark.generation));
        self.retain_owed_releases();
        self.drive.note_delivered(member, intent.mark.generation);
        self.policy_removals.push(ControlSlot::Delivery {
            author: self.me,
            recipient: member,
            generation: intent.mark.generation,
        });
        self.persist_drive(store, sek)
    }

    fn retire_unopenable(
        &mut self,
        store: &Store,
        sek: &Sek,
        member: Digest32,
        intent: DeliveryIntent,
        delivery: Digest32,
    ) -> Result<bool> {
        if !self.intent_current(&member, intent) {
            return Err(Error::StreamRefused(
                "private Drive delivery report changed",
            ));
        }
        let slot = ControlSlot::Delivery {
            author: self.me,
            recipient: member,
            generation: intent.mark.generation,
        };
        let saved = private_controls::read(&store.snapshot()?, sek, &self.room, slot)?.ok_or(
            Error::StreamRefused("private Drive delivery report changed"),
        )?;
        if saved.control.hash() != delivery {
            return Err(Error::StreamRefused(
                "private Drive delivery report changed",
            ));
        }
        if self
            .drive
            .chain
            .as_ref()
            .is_some_and(|chain| chain.chain_id() == intent.mark.generation)
        {
            return Ok(false);
        }
        self.drive.owed.remove(&(member, intent.mark.generation));
        self.retain_owed_releases();
        self.policy_removals.push(slot);
        self.persist_drive_expected(store, sek, Some((slot, delivery)))?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn save_private_package(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        package: crate::node::keypackage::KeyPackage,
        intent: DeliveryIntent,
        offer: super::private_policy::VerifiedOffer,
        refetch_unopenable: Option<Digest32>,
    ) -> Result<SessionSaved> {
        if !self.intent_current(&package.recipient, intent) {
            return Err(Error::StreamRefused("private Drive delivery grant changed"));
        }
        let original = private_controls::read(
            &store.snapshot()?,
            sek,
            &self.room,
            ControlSlot::Delivery {
                author: self.me,
                recipient: package.recipient,
                generation: intent.mark.generation,
            },
        )?;
        if let Some(saved) = &original {
            if saved.control.revision != intent.revision
                || !matches!(&saved.control.body, PolicyBody::Delivery { grant, mark, .. }
                    if *grant == intent.grant && *mark == intent.mark)
            {
                return Err(Error::MalformedAtRest("Drive delivery original intent"));
            }
        }
        match refetch_unopenable {
            None => {
                if original.is_some() {
                    return Ok(SessionSaved::PrivatePackage);
                }
            }
            Some(reported)
                if original
                    .as_ref()
                    .is_some_and(|saved| saved.control.hash() == reported) => {}
            Some(_) => {
                return Err(Error::StreamRefused(
                    "private Drive delivery report changed",
                ))
            }
        }
        if offer.room() != self.room
            || offer.epoch() != self.epoch
            || offer.author() != self.me
            || offer.recipient() != package.recipient
        {
            return Err(Error::StreamRefused("private Drive delivery offer binding"));
        }
        offer.fresh_at(self.now)?;
        let initial = package.initial_message()?;
        if initial.one_time_prekey_id != Some(offer.otp_id())
            || initial.signed_prekey_id != offer.bundle().signed_prekey.prekey_id
        {
            return Err(Error::StreamRefused("private Drive delivery offer key"));
        }
        // A superseded native origin is not recreated to reseal an old delivery.
        // An already sealed original above remains retryable without its secret.
        if !self.drive.releases.contains_key(&intent.mark) {
            return Err(Error::StreamRefused(
                "private Drive delivery key is retired",
            ));
        }
        if !self.drive.owed[&(package.recipient, intent.mark.generation)].sealed
            && self.drive.owed.values().filter(|owed| owed.sealed).count()
                >= crate::node::drive::MAX_SEALED_DRIVE_DELIVERIES
        {
            return Err(Error::StreamRefused(
                "private Drive delivery storage is full",
            ));
        }
        let control = PolicyControl::sign(
            signer,
            self.room,
            self.epoch,
            self.memberships
                .get(&self.me)
                .copied()
                .ok_or(Error::MalformedAtRest("Drive author membership"))?,
            intent.revision,
            PolicyBody::Delivery {
                recipient: package.recipient,
                grant: intent.grant,
                mark: intent.mark,
                package,
            },
        )?;
        self.drive
            .owed
            .get_mut(&(offer.recipient(), intent.mark.generation))
            .ok_or(Error::MalformedAtRest("Drive delivery intent missing"))?
            .sealed = true;
        self.retain_owed_releases();
        let state = self.drive.to_state();
        let segment = seal_segment(sek, SegmentKind::KeyMaterial, SEG_DRIVE, &state)?;
        let mut batch = store.batch()?;
        governance::check_removal_generation_in(&batch, sek, &self.room, self.removal_generation)?;
        self.check_trust_in(&batch)?;
        let slot = ControlSlot::Delivery {
            author: self.me,
            recipient: offer.recipient(),
            generation: intent.mark.generation,
        };
        let current = private_controls::read_in(&batch, sek, &self.room, slot)?;
        match refetch_unopenable {
            None => {
                if current.is_some() {
                    return Ok(SessionSaved::PrivatePackage);
                }
            }
            Some(reported)
                if current
                    .as_ref()
                    .is_some_and(|saved| saved.control.hash() == reported) => {}
            Some(_) => {
                return Err(Error::StreamRefused(
                    "private Drive delivery report changed",
                ))
            }
        }
        offer.fresh_at(self.now.max(crate::transport::quic::unix_now_ms()))?;
        private_controls::queue(
            &mut batch,
            sek,
            &self.room,
            slot,
            &control,
            refetch_unopenable.is_some(),
        )?;
        private_controls::queue_spent_offer(
            &mut batch,
            sek,
            &self.room,
            &offer,
            intent.mark.generation,
            control.hash(),
        )?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &segment)?;
        receiver_overlay::wrote_drive(&mut batch, sek, &self.room, self.receiver_version)?;
        batch.commit()?;
        self.committed_drive = Some(state);
        self.committed_change_unsaid = Some(self.drive.change_unsaid);
        Ok(SessionSaved::PrivatePackage)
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
        attention_after: Option<AttentionOpening>,
    ) -> Result<Digest32> {
        if let Some(error) = self.authoring_error.take() {
            return Err(error);
        }
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        self.reserve_records(store, sek, 1)?;
        self.reconcile_policy(store, sek, signer)?;
        self.persist_policy_if_changed(store, sek)?;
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
            (attention_after, None),
        )
    }

    /// Reserve a bounded write group before publishing its grants or records.
    /// Each individual record also reserves its own slot.
    fn reserve_records(&mut self, store: &Store, sek: &Sek, records: u64) -> Result<bool> {
        let records = records.min(crate::group::state::ROTATE_AFTER_MESSAGES);
        let rotate = self.drive.chain.as_ref().is_none_or(|chain| {
            chain.epoch() != self.epoch
                || chain.should_rotate(self.now)
                || chain.next_iteration().saturating_add(records)
                    > crate::group::state::ROTATE_AFTER_MESSAGES
        });
        if rotate {
            self.begin_drive(store, sek)?;
        }
        Ok(rotate)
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
        let opening_position = Position {
            generation: header.chain_id,
            iteration: header.iteration,
        };
        let covers_current_grants = self.drive.policy.as_ref().is_some_and(|policy| {
            policy
                .holders
                .values()
                .all(|grant| opening_position >= grant.start)
        });
        if ((header.epoch, header.chain_id) == (current.epoch(), current.chain_id())
            && covers_current_grants)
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
        let count = opening_record_count(&row.body)?;
        if count.saturating_add(1) > crate::group::state::ROTATE_AFTER_MESSAGES {
            // The lifecycle walk retains and refreshes unbounded metadata one
            // record at a time. Copying it here would exhaust an undelivered
            // generation and repeat the whole opening on every later body.
            return Ok(());
        }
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
        if self.reserve_records(store, sek, count.saturating_add(1))? {
            self.reconcile_policy(store, sek, signer)?;
            self.persist_policy_if_changed(store, sek)?;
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
                (saved.attention_after, (count != 1).then_some(selected)),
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
        (attention_after, current_opening): (Option<AttentionOpening>, Option<u64>),
    ) -> Result<Digest32> {
        governance::check_removal_generation(store, sek, &self.room, self.removal_generation)?;
        if self.reserve_records(store, sek, 1)? {
            self.reconcile_policy(store, sek, signer)?;
            self.persist_policy_if_changed(store, sek)?;
        }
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
        self.check_trust_in(&batch)?;
        // Unchanged ruled durability; inbox receipt, record, index and advanced ratchet are atomic.
        batch.ruled();
        if let Some(old) = old {
            private_index::remove(&mut batch, sek, &self.room, id, &old)?;
        }
        batch.put_segment(&self.room, SegmentKind::PrivateSession, id, &segment)?;
        batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_DRIVE, &drive)?;
        self.queue_drive_continuity(&mut batch)?;
        private_index::put(&mut batch, sek, &self.room, id, &saved)?;
        #[cfg(feature = "authority-candidate")]
        super::super::session_projection::current_view::authored(
            &mut batch,
            sek,
            &self.room,
            id,
            &saved,
            current_opening,
        )?;
        #[cfg(not(feature = "authority-candidate"))]
        let _ = current_opening;
        if let Some(completion) = completion {
            completion.queue(&mut batch)?;
        }
        batch.commit()?;
        self.drive_continuity_committed();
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
            self.drive
                .policy
                .as_ref()
                .map_or(0, |policy| policy.revision)
                .to_be_bytes(),
        );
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
        if let Some(policy) = &self.drive.policy {
            let position = Position {
                generation: h.chain_id,
                iteration: h.iteration,
            };
            if h.author_id != self.me
                || h.epoch != policy.epoch
                || policy.effective.generation < position.generation
                || policy
                    .holders
                    .get(peer)
                    .is_none_or(|grant| grant.membership != membership || position < grant.start)
            {
                return Ok(false);
            }
            if position >= policy.introduced {
                return Ok(true);
            }
        }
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
                // Backfill held active metadata into the private directory once.
                // A volume rotation must not restart all parts indefinitely;
                // a genuinely new grant still fails the per-record test above.
                #[cfg(feature = "authority-candidate")]
                let current_ready = if all {
                    use super::super::session_projection::current_view;
                    use vox_agentcomms::envelope::{Envelope, SESSION};
                    let snapshot = store.snapshot()?;
                    if Envelope::parse(body).is_ok_and(|env| env.kind == SESSION)
                        && current_view::active_session(
                            &snapshot, sek, &self.room, &self.me, session,
                        )?
                    {
                        let introduced = self
                            .drive
                            .policy
                            .as_ref()
                            .ok_or(Error::MalformedAtRest("current Session policy missing"))?
                            .introduced;
                        let header = &saved.record.message.header;
                        let part_private = header.epoch == self.epoch
                            && (Position {
                                generation: header.chain_id,
                                iteration: header.iteration,
                            }) >= introduced;
                        let selected_private = match current_view::opening(
                            &snapshot, sek, &self.room, &self.me, session,
                        )? {
                            Some(opening) => {
                                let first = opening.record(opening.id)?;
                                let header = &first.record.message.header;
                                header.epoch == self.epoch
                                    && (Position {
                                        generation: header.chain_id,
                                        iteration: header.iteration,
                                    }) >= introduced
                                    && !self.expired(store, sek, &first)?
                            }
                            None => false,
                        };
                        part_private && selected_private
                    } else {
                        true
                    }
                } else {
                    false
                };
                #[cfg(not(feature = "authority-candidate"))]
                let current_ready = true;
                if all && current_ready {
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
        self.append(store, sek, signer, content, None, Some(attention_after))?;
        Ok(())
    }

    fn refresh_records(
        &mut self,
        store: &Store,
        sek: &Sek,
        signer: &dyn RootSigner,
        owed: &[Digest32],
    ) -> Result<SessionRefresh> {
        if let Some(wait) = self.refresh_wait {
            return Ok(SessionRefresh::Waiting(wait));
        }
        if self.refresh_finished {
            return Ok(SessionRefresh::Complete);
        }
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
                            )?;
                        }
                    }
                    work.public_after = Some(key);
                } else if work.stage == 1 {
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
                                row.author == self.me && crate::node::sessions::is_record(&row.body)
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
                                )?;
                            }
                        }
                    }
                    work.private_after = Some(key);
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
