//! Unpublished authored work owns feed/key/append metadata, never a retained-history copy.
use super::*;
use crate::atrest::sek::WeakSek;
use crate::log::dag::PublishedFeed;
use crate::log::history::{ControlContext, EntryReference, EntryV2, SignedEntryKind};

pub(crate) mod consent;
pub(crate) mod consent_delivery;
pub(crate) mod held_consent;
#[path = "pending_text/leave.rs"]
pub(crate) mod leave;
pub(crate) mod read;
#[path = "pending_recovery.rs"]
pub(crate) mod recovery;

/// Local writer priority: an authored save waiting for the room's pending write, or one
/// retry of the same fully verified Sender evidence whose promotion lost that slot.
/// Served writes stand aside while it lives. Authored saves drop it once they own the
/// write or stop waiting; an evidence retry acquires all credit first and drops it with
/// its synchronous install, on every outcome. Dropping it wakes writes standing aside.
pub(crate) struct AuthoredWait {
    waiters: Arc<std::sync::atomic::AtomicUsize>,
    changed: Arc<tokio::sync::Notify>,
}

impl Drop for AuthoredWait {
    fn drop(&mut self) {
        self.waiters
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        self.changed.notify_waiters();
    }
}

pub(crate) struct PendingText {
    owner: Arc<()>,
    room: Digest32,
    genesis: Genesis,
    epoch: u64,
    origin: u64,
    creator: Digest32,
    authors: BTreeMap<Digest32, CompositePublicKey>,
    admission: AdmissionPolicy,
    dag: Dag,
    /// Whether the room's DAG held any fork proof at preparation (the candidate `dag` keeps
    /// none): without one, authoring reads no splitter (`governance::splits`).
    forked: bool,
    entries: entry_store::EntryIndex,
    sek: WeakSek,
    continuity_key: WeakSek,
    sender: SenderChain,
    next_log_id: u64,
    sparse: bool,
    skipped: Vec<Digest32>,
    required_ancestors: Vec<Digest32>,
    /// A removal's target: its latest settled tip keeps a `seen` slot (ADR-053 MP-6).
    reserved_tip_author: Option<Digest32>,
    now_millis: u64,
    rotation_now: u64,
    removal_fence: Option<u64>,
    committed: Vec<Entry>,
    governance_changed: bool,
    rotation: Option<Rotation>,
    committed_feed: Option<PublishedFeed>,
    durable_text: Option<Rendered>,
    rotation_committed: bool,
    encrypted_control: bool,
    encrypted_control_committed: bool,
    read_append: Option<read::ReadAppend>,
    read_committed: bool,
    presence: Option<governance::Presence>,
    #[cfg(feature = "mutant-sender")]
    history_mode: HistoryMode,
    history_pin: Option<history::PendingHistoryRead>,
    /// The readmission cut decided under the room lock at preparation (#1171). Only
    /// Content, KeyPackage and ContextUpdate appends use it; no run reads governance again.
    authoring_cut: AuthoringCut,
    /// True only for a text reply and its automatically generated context update.
    current_reply: bool,
}

/// Prepared before any write: either the exact cut (or none) a restricted append names,
/// or the existing retryable REFRESHING, surfaced only if this work authors such an entry.
#[derive(Clone, Copy)]
enum AuthoringCut {
    Ready(Option<Digest32>),
    Refreshing,
}

struct Rotation {
    origins: OriginKeyStore,
    newest_mint: u64,
    /// What the rotation owes ([`ChannelState::rotation_debt`]), and the key-debt ledger with
    /// it applied, as the rotation's batch writes it.
    debt: RotationDebt,
    history: Vec<u8>,
}

impl ChannelState {
    /// A rotation from the ledgers given (this room's own, or a boundary's rewritten copies),
    /// minting `minted`: its debt owes exactly that generation, and its commit mints it.
    fn rotation(
        &self,
        store: &Store,
        outstanding: &BTreeMap<Digest32, BTreeSet<u64>>,
        entitled: &BTreeMap<Digest32, (u64, u64)>,
        minted: u64,
    ) -> Result<Rotation> {
        let debt = self.rotation_debt(store, outstanding, entitled, &self.origins, minted)?;
        Ok(Rotation {
            origins: OriginKeyStore::from_state(&self.origins.to_state())?,
            newest_mint: self.newest_mint_seq(),
            history: debt.ledger_bytes(outstanding, &self.posted),
            debt,
        })
    }

    /// The generation an ordinary rotation mints: the one after the live one.
    fn next_generation(&self) -> Result<u64> {
        self.sender
            .chain_id()
            .checked_add(1)
            .ok_or(Error::MalformedBundle("chain_id overflow"))
    }
}

/// Install a committed rotation's debt into the room's ledger, saying who lost an evicted key.
fn install_rotation_history(
    room: &Digest32,
    outstanding: &mut BTreeMap<Digest32, BTreeSet<u64>>,
    debt: &RotationDebt,
) {
    let lost = debt.apply(outstanding);
    debt.say_lost(room, &lost);
}

pub(crate) enum GovernanceWrite {
    Rename(String),
    Retention {
        seconds: u64,
        steps: bool,
    },
    IdleEnd(u64),
    End,
    AddAdmin(Digest32),
    RemoveMember(Digest32),
    ReadmitMember(Digest32),
    Anchors {
        add: BootstrapSet,
        remove: Option<Digest32>,
    },
}

pub(crate) enum GovernancePreparation {
    Append(Box<PendingText>, Vec<u8>),
    Unchanged,
    OwnRetention { own: u64, room: u64 },
}

pub(crate) enum Saved {
    Text(Rendered),
    Governance(Option<Digest32>),
    OwnRetention { own: u64, room: u64 },
}

pub(crate) struct CompletedText {
    pending: Option<PendingText>,
    pub(crate) result: Result<Saved>,
    failure: Option<String>,
    #[cfg(feature = "test-knobs")]
    pub(crate) rotated: bool,
}

impl CompletedText {
    /// A rotation can commit governance before the final append result is known.
    pub(crate) fn governance_changed(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.governance_changed)
    }

    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        self.pending
            .as_mut()
            .and_then(|pending| pending.history_pin.take())
    }

    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        self.pending.as_ref().is_none_or(|pending| {
            Arc::ptr_eq(&pending.owner, owner)
                && channel
                    .pending_text
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, owner))
        })
    }

    pub(crate) fn without_append(saved: Saved) -> Self {
        Self {
            pending: None,
            result: Ok(saved),
            failure: None,
            #[cfg(feature = "test-knobs")]
            rotated: false,
        }
    }
}

impl ChannelState {
    pub(crate) fn post_pending(&self) -> bool {
        self.pending_text.is_some()
    }

    /// Register local writer priority, including an earned, charged Sender install retry.
    pub(crate) fn authored_save_waiting(&self) -> AuthoredWait {
        self.authored_waiters
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        AuthoredWait {
            waiters: Arc::clone(&self.authored_waiters),
            changed: Arc::clone(&self.history_publication_changed),
        }
    }

    /// Whether an authored save is waiting for the room's pending write.
    pub(crate) fn authored_save_waits(&self) -> bool {
        self.authored_waiters
            .load(std::sync::atomic::Ordering::Acquire)
            > 0
    }

    /// Reserve only publication ownership; incoming repair has no local-author prerequisites.
    pub(crate) fn reserve_pending_write(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
    ) -> Result<history::PendingHistoryRead> {
        if self.post_pending()
            || self
                .entries
                .read(store, &self.sek, &self.channel_id)?
                .publication_busy()
        {
            return Err(Error::Profile(
                "room publication is busy; retry this operation",
            ));
        }
        self.reserve_publication_cleanup(store, owner)
    }

    /// The same ownership for the startup cleanup of a publication a restart interrupted
    /// (`entry_store::Preparation::CleanupPending`): that unfinished publication is what the
    /// cleanup finishes, and no request owns it after a restart, so only another save of this
    /// room refuses it. Every other write keeps waiting for the publication to finish.
    pub(crate) fn reserve_publication_cleanup(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
    ) -> Result<history::PendingHistoryRead> {
        if self.post_pending() {
            return Err(Error::Profile(
                "room publication is busy; retry this operation",
            ));
        }
        let pin = self.pin_history_read(Arc::clone(store))?;
        self.pending_text = Some(owner);
        Ok(pin)
    }

    /// Admission only reads committed facts. No transaction or sender advancement occurs here.
    pub(crate) fn prepare_pending_text(
        &mut self,
        store: &Arc<Store>,
        me: Digest32,
        owner: Arc<()>,
        now_millis: u64,
        rotation_now: u64,
        force_rotation: bool,
    ) -> Result<PendingText> {
        // A left room takes no post (the decider, 2026-11-11): the leave is not undone by one.
        self.ensure_local_append_available_for(store, false)?;
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        if !self.settled {
            return Err(Error::RoomNotSynced);
        }
        let removal_generation = governance::removal_generation(store, &self.channel_id)?;
        self.require_governance_ready(store, crate::time::Ms(now_millis))?;
        if self.is_member_removed(store, &me)? {
            return Err(Error::StreamRefused("this node was removed from the room"));
        }
        if self.room_removal_rotation_needed(store)? {
            return Err(Error::StreamRefused(crate::node::channel::KEYS_ROTATING));
        }
        governance::check_removal_generation(
            store,
            &self.sek,
            &self.channel_id,
            removal_generation,
        )?;
        self.require_own_history_current()?;
        if self.dag.is_frozen(&me) {
            return Err(Error::MalformedGovernance(
                "entry failed the acceptance predicate",
            ));
        }
        if !self.authors.contains_key(&me) {
            return Err(Error::Profile("this identity is not an author of the room"));
        }
        if self.ended(now_millis).is_some() {
            return Err(Error::Profile("this room has ended"));
        }
        let (now_millis, skipped) = self.stamp_after_held(store, now_millis)?;
        let sparse = self
            .entries
            .read(store, &self.sek, &self.channel_id)?
            .sparse_enabled();
        // A message-bound rotation cannot wait: a reader opening a chain from its origin refuses
        // a gap past `MAX_SKIP` iterations. A rotation due only to the time bound waits while
        // the origin cap is full, whoever still needs the origin the mint would evict (condition
        // 11); a mandatory or message-bound one evicts it, and says who loses it.
        let message_due = self.sender.next_iteration().saturating_add(1)
            >= crate::group::state::ROTATE_AFTER_MESSAGES;
        let rotation_due = force_rotation
            || message_due
            || (self.sender.should_rotate(rotation_now) && !self.origin_cap_holds());
        let rotation = if rotation_due {
            self.next_generation()
                .and_then(|minted| self.rotation(store, &self.outstanding, &self.entitled, minted))
                .ok()
        } else {
            None
        };
        let mut pending = self.prepare_pending_append(
            store,
            me,
            owner,
            now_millis,
            rotation_now,
            sparse,
            skipped,
            rotation,
        )?;
        pending.removal_fence = Some(removal_generation);
        Ok(pending)
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_pending_append(
        &mut self,
        store: &Arc<Store>,
        me: Digest32,
        owner: Arc<()>,
        now_millis: u64,
        rotation_now: u64,
        sparse: bool,
        skipped: Vec<Digest32>,
        rotation: Option<Rotation>,
    ) -> Result<PendingText> {
        let sender = SenderChain::from_state(&self.sender.to_state())?;
        // Decided before the reservation, under the room lock, for every authored work: a
        // control-only run never consults it, so it never waits on it.
        let authoring_cut = match self.authoring_cut(store, &me) {
            Ok(cut) => AuthoringCut::Ready(cut),
            Err(error) if governance::refreshing(&error) => AuthoringCut::Refreshing,
            Err(error) => return Err(error),
        };
        let history_pin = self.reserve_pending_write(store, Arc::clone(&owner))?;
        let pending = PendingText {
            owner: Arc::clone(&owner),
            room: self.channel_id,
            genesis: self.genesis.clone(),
            epoch: self.epoch,
            origin: self.genesis.body.created_ms,
            creator: self.genesis.creator_pubkey().fingerprint(),
            authors: self.authors.clone(),
            admission: self.admission.clone(),
            dag: self.dag.authored_candidate(),
            forked: self.dag.any_frozen(),
            entries: entry_store::EntryIndex::default(),
            sek: self.sek.reader(),
            continuity_key: self.continuity_key.reader(),
            sender,
            next_log_id: self.next_log_id,
            sparse,
            skipped,
            required_ancestors: Vec::new(),
            reserved_tip_author: None,
            now_millis,
            rotation_now,
            removal_fence: None,
            committed: Vec::with_capacity(3),
            governance_changed: false,
            rotation,
            committed_feed: None,
            durable_text: None,
            rotation_committed: false,
            encrypted_control: false,
            encrypted_control_committed: false,
            read_append: None,
            read_committed: false,
            presence: self.presence.get(&me).copied(),
            history_pin: Some(history_pin),
            authoring_cut,
            current_reply: false,
            #[cfg(feature = "mutant-sender")]
            history_mode: self.genesis.body.policy.history_mode,
        };
        Ok(pending)
    }

    /// One local authored reservation shared by public controls and their later durable work.
    pub(crate) fn prepare_pending_control(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<PendingText> {
        let me = self.me();
        self.ensure_local_append_available(store)?;
        self.ensure_governance_append_eligible_by(store, &me, false, false)?;
        let sparse = self
            .entries
            .read(store, &self.sek, &self.channel_id)?
            .sparse_enabled();
        self.prepare_pending_append(
            store,
            me,
            owner,
            now.get(),
            now.get(),
            sparse,
            Vec::new(),
            None,
        )
    }

    /// Build the original signed governance payload against committed authority only.
    pub(crate) fn prepare_pending_governance(
        &mut self,
        store: &Arc<Store>,
        signer: &dyn RootSigner,
        owner: Arc<()>,
        write: &GovernanceWrite,
        now: crate::time::Ms,
    ) -> Result<GovernancePreparation> {
        let me = signer.fingerprint();
        let mut required_ancestors = Vec::new();
        let mut reserved_tip_author = None;
        let payload = match write {
            GovernanceWrite::Rename(name) => {
                if !self.may_rename(store, &me, now)? {
                    return Err(Error::MalformedGovernance(
                        "only the room's creator or an admin may rename it",
                    ));
                }
                crate::governance::name::RoomName::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    name,
                )?
                .to_wire()
            }
            GovernanceWrite::Retention { seconds, steps } => {
                if !self.governs_retention(store, &me, now)? {
                    let room = if *steps {
                        crate::node::retention::shortest(
                            self.room_retention(),
                            self.room_step_retention(),
                        )
                    } else {
                        self.room_retention()
                    };
                    return Ok(GovernancePreparation::OwnRetention {
                        own: *seconds,
                        room,
                    });
                }
                drop(self.local_append_eligible_for(store, false)?);
                self.ensure_governance_append_eligible_by(store, &me, false, false)?;
                let millis = seconds.saturating_mul(1_000);
                let current = self
                    .checked_governance(store, now.get())?
                    .display(&self.genesis)?;
                if if *steps {
                    current.step_policy_signed && current.step_ttl_ms == millis
                } else {
                    current.policy.ttl_ms == millis
                } {
                    return Ok(GovernancePreparation::Unchanged);
                }
                if *steps {
                    crate::governance::step_policy::StepPolicyUpdate::build(
                        signer,
                        &self.channel_id,
                        self.epoch,
                        millis,
                    )?
                    .to_wire()
                } else {
                    crate::governance::policy::PolicyUpdate::build(
                        signer,
                        &self.channel_id,
                        self.epoch,
                        millis,
                    )?
                    .to_wire()
                }
            }
            GovernanceWrite::IdleEnd(seconds) => {
                if me != self.genesis.creator_pubkey().fingerprint() {
                    return Err(Error::Profile(
                        "only the room's creator may choose its idle end",
                    ));
                }
                crate::governance::lifecycle::RoomLifecycle::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    crate::governance::lifecycle::LifecycleKind::IdleEnd(
                        seconds.saturating_mul(1_000),
                    ),
                )?
                .to_wire()
            }
            GovernanceWrite::End => {
                if me != self.genesis.creator_pubkey().fingerprint()
                    && !self.checked_governance(store, now.get())?.can_end(&me)?
                {
                    return Err(Error::Profile(
                        "only the room's creator or an admin may end it",
                    ));
                }
                crate::governance::lifecycle::RoomLifecycle::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    crate::governance::lifecycle::LifecycleKind::End,
                )?
                .to_wire()
            }
            GovernanceWrite::AddAdmin(member) => self.admin_payload(store, signer, member, now)?,
            GovernanceWrite::RemoveMember(member) => {
                self.validate_member_removal(store, &me, member, now)?;
                reserved_tip_author = Some(*member);
                crate::governance::membership::MemberRemoval::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    member,
                )?
                .to_wire()
            }
            GovernanceWrite::ReadmitMember(member) => {
                if me != self.genesis.creator_pubkey().fingerprint() {
                    return Err(Error::Profile(
                        "only the room's creator may readmit a member",
                    ));
                }
                required_ancestors = self.validated_member_removals(store, member, now)?;
                // Every covered removal must already be within this author's authored reach
                // before the readmission is signed, reserved or written: an unsettled removal
                // is the existing REFRESHING reply, too many uncovered authors the existing
                // capacity refusal, never a poisoning authored-frontier failure at run time.
                self.require_authored_ancestors(store, &me, &required_ancestors)?;
                crate::governance::membership::MemberReadmission::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    member,
                    required_ancestors.clone(),
                )?
                .to_wire()
            }
            GovernanceWrite::Anchors { add, remove } => {
                self.require_governance_ready(store, now)?;
                let mut next = BootstrapSet::new();
                for anchor in self.anchors().nodes() {
                    // Member bootstrap addresses never become room anchors.
                    if Some(anchor.id) != *remove && !self.is_known_member(&anchor.id) {
                        next.add(anchor.clone())?;
                    }
                }
                next.merge_endpoints(add)?;
                if !self.may_rename(store, &me, now)? {
                    return Err(Error::MalformedGovernance(
                        "only the room's creator or an admin may change its anchors",
                    ));
                }
                crate::governance::anchors::RoomAnchors::build(
                    signer,
                    &self.channel_id,
                    self.epoch,
                    &next,
                )?
                .to_wire()
            }
        };
        let mut pending = self.prepare_pending_control(store, owner, now)?;
        pending.required_ancestors.extend(required_ancestors);
        pending.reserved_tip_author = reserved_tip_author;
        Ok(GovernancePreparation::Append(Box::new(pending), payload))
    }

    /// Install only the exact retained owner's durable delta. Failed candidates never restore
    /// a retryable old sender: the room is poisoned even if a context-control already committed.
    pub(crate) fn finish_pending_text(
        &mut self,
        store: &Store,
        completed: CompletedText,
    ) -> Result<Saved> {
        let CompletedText {
            pending,
            result,
            mut failure,
            ..
        } = completed;
        let Some(pending) = pending else {
            return result;
        };
        if !self
            .pending_text
            .as_ref()
            .is_some_and(|owner| Arc::ptr_eq(owner, &pending.owner))
        {
            return result;
        }
        self.pending_text = None;
        if !pending.committed.is_empty() {
            let me = pending.sender.author_id();
            if let Some(feed) = &pending.committed_feed {
                if let Err(error) = self.dag.commit_authored_feed(me, feed) {
                    failure = Some(error.to_string());
                }
                if pending.sparse {
                    self.sparse_applied_tips.insert(me, feed.seq);
                }
            }
            if pending.governance_changed {
                if let Err(error) = self.retire_governance() {
                    failure = Some(error.to_string());
                }
            }
            for entry in &pending.committed {
                if let Err(error) = self.note_committed_consent(entry) {
                    failure = Some(error.to_string());
                }
            }
            if let Some(presence) = pending.presence {
                self.presence.insert(me, presence);
            }
            self.next_log_id = pending.next_log_id;
            self.entries.committed();
            let newest = (|| -> Result<_> {
                let read = self.entries.read(store, &self.sek, &self.channel_id)?;
                Ok(read.order_previous(None)?.map(|(clock, _)| clock))
            })();
            match newest {
                Ok(newest) => self.dag.set_newest_clock(newest),
                Err(error) => failure = Some(error.to_string()),
            }
            self.gen.fetch_add(
                pending.committed.len() as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        if result.is_ok() || pending.encrypted_control_committed || pending.read_committed {
            self.sender = pending.sender;
            if pending.rotation_committed {
                if let Some(rotation) = pending.rotation {
                    self.origins = rotation.origins;
                    install_rotation_history(
                        &self.channel_id,
                        &mut self.outstanding,
                        &rotation.debt,
                    );
                }
            }
            if let Ok(Saved::Text(rendered)) = &result {
                if !pending.skipped.is_empty() {
                    if self.skipped.len() >= SKIPPED_KEPT {
                        self.skipped.pop_front();
                    }
                    self.skipped
                        .push_back((rendered.entry_hash, pending.skipped));
                }
                if let Err(error) = self.note_rendered(store, &rendered.entry_hash) {
                    failure = Some(error.to_string());
                }
            }
        }
        if let Some(error) = failure {
            self.mark_poisoned();
            self.save_error = Some(error);
        }
        self.history_publication_changed.notify_waiters();
        result
    }

    pub(crate) fn release_pending_text(&mut self, owner: &Arc<()>, poison: bool) {
        if self
            .pending_text
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, owner))
        {
            self.pending_text = None;
            if poison {
                self.mark_poisoned();
                self.save_error.get_or_insert_with(|| {
                    "room save did not complete; check vox status and reopen this room before posting again"
                        .to_owned()
                });
            }
            self.history_publication_changed.notify_waiters();
        }
    }

    /// Release waiters when the actor consumes an owned publication, including a no-op.
    pub(crate) fn note_publication_complete(&self) {
        self.history_publication_changed.notify_waiters();
    }
}

impl PendingText {
    pub(crate) fn fence_removal(&mut self, generation: u64) {
        self.removal_fence = Some(generation);
    }

    /// Runs entirely on one physical blocking worker, including nested derived transactions.
    pub(crate) fn run(
        mut self,
        store: &Store,
        signer: &crate::atrest::vault::VaultRootSigner,
        text: &str,
    ) -> CompletedText {
        let work = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            self.append_text(store, signer, text)?;
            if self.rotation.is_some() {
                self.rotate(store, signer)?;
            }
            Ok(())
        }));
        let (failure, error) = match work {
            Ok(Ok(())) => (None, None),
            Ok(Err(error)) => {
                let failure = if matches!(
                    &error,
                    Error::Profile("this room's trust withdrawal is incomplete")
                ) || (governance::refreshing(&error)
                    && self.committed.is_empty()
                    && !self.encrypted_control_committed
                    && !self.rotation_committed)
                {
                    None
                } else {
                    Some(error.to_string())
                };
                (failure, Some(error))
            }
            Err(_) => (
                Some("room save did not complete; check vox status and reopen this room before posting again".to_owned()),
                Some(Error::Profile("room save did not complete; check vox status and reopen this room before posting again")),
            ),
        };
        let result = match self.durable_text.take() {
            Some(rendered) => Ok(rendered),
            None => Err(error.unwrap_or(Error::Profile("authored save did not complete"))),
        };
        #[cfg(feature = "test-knobs")]
        let rotated = self.rotation_committed;
        CompletedText {
            pending: Some(self),
            result: result.map(Saved::Text),
            failure,
            #[cfg(feature = "test-knobs")]
            rotated,
        }
    }

    pub(crate) fn run_governance(
        mut self,
        store: &Store,
        signer: &dyn RootSigner,
        payload: Vec<u8>,
    ) -> CompletedText {
        let work =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<Digest32> {
                let kind = classify_payload(&payload)?;
                let signed_kind = if crate::governance::step_policy::is_step_policy(&payload) {
                    SignedEntryKind::StepPolicy
                } else {
                    SignedEntryKind::Governance
                };
                let now = crate::time::Ms(self.now_millis);
                self.append_control_owned(store, signer, payload, kind, signed_kind, now)
            }));
        let result = match work {
            Ok(result) => result.map(|hash| Saved::Governance(Some(hash))),
            Err(_) => Err(Error::Profile("room save did not complete; check vox status and reopen this room before posting again")),
        };
        self.complete_control(result)
    }

    pub(crate) fn control_head(&self, author: &Digest32) -> u64 {
        self.dag.feed(author).map_or(0, |feed| feed.max_seq())
    }

    pub(crate) fn committed_control(&self, payload_hash: &Digest32, kind: SignedEntryKind) -> bool {
        self.committed.iter().any(|entry| {
            entry.skeleton.payload_hash == *payload_hash
                && entry
                    .skeleton
                    .v2
                    .as_ref()
                    .is_none_or(|typed| typed.kind == kind)
        })
    }

    pub(crate) fn require_trust_withdrawn(
        &self,
        store: &Store,
        signer: &dyn RootSigner,
    ) -> Result<()> {
        let locks = crate::node::pending_lock::PendingLocks::load(store, signer)?;
        if locks
            .for_room(&self.room)
            .any(|target| self.authors.contains_key(&target))
        {
            return Err(Error::Profile("this room's trust withdrawal is incomplete"));
        }
        Ok(())
    }

    /// Call only on the physical owner worker. A later failure retains earlier durable controls.
    pub(crate) fn append_control_owned(
        &mut self,
        store: &Store,
        signer: &dyn RootSigner,
        payload: Vec<u8>,
        kind: EntryKind,
        signed_kind: SignedEntryKind,
        now: crate::time::Ms,
    ) -> Result<Digest32> {
        self.append_control_owned_with(store, signer, payload, kind, signed_kind, now, &[], None)
    }

    /// The caller's key-material rows share the exact signed control's durable transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn append_control_owned_with(
        &mut self,
        store: &Store,
        signer: &dyn RootSigner,
        payload: Vec<u8>,
        kind: EntryKind,
        signed_kind: SignedEntryKind,
        now: crate::time::Ms,
        extra: &[(u64, Option<SealedSegment>)],
        drive_package: Option<u64>,
    ) -> Result<Digest32> {
        self.now_millis = now.get();
        self.append_with_package(
            store,
            signer,
            payload,
            kind,
            signed_kind,
            None,
            extra,
            None,
            drive_package,
        )?;
        let hash = self
            .committed
            .last()
            .ok_or(Error::Profile("authored control save did not complete"))?
            .entry_hash();
        self.cleanup(store)?;
        Ok(hash)
    }

    pub(crate) fn complete_control(self, result: Result<Saved>) -> CompletedText {
        let failure = result
            .as_ref()
            .err()
            .filter(|error| {
                !governance::refreshing(error)
                    || !self.committed.is_empty()
                    || self.encrypted_control_committed
                    || self.rotation_committed
            })
            .map(ToString::to_string);
        #[cfg(feature = "test-knobs")]
        let rotated = self.rotation_committed;
        CompletedText {
            pending: Some(self),
            result,
            failure,
            #[cfg(feature = "test-knobs")]
            rotated,
        }
    }

    /// Name `hash` as a required ancestor of every append of this work (R4: a key package for
    /// a returned member contains its return).
    pub(crate) fn require_ancestor(&mut self, hash: Digest32) {
        if !self.required_ancestors.contains(&hash) {
            self.required_ancestors.push(hash);
        }
    }

    /// The existing required ancestors, plus the readmission cut decided at preparation for
    /// a Content, KeyPackage or ContextUpdate append (#1171). Every such append in every flow
    /// is that work's first write, so a REFRESHING decision defers it before any commit; a
    /// cut that changes after preparation bumps the removal generation the work is fenced on.
    fn required(&self, kind: SignedEntryKind) -> Result<Vec<Digest32>> {
        let mut required = self.required_ancestors.clone();
        if matches!(
            kind,
            SignedEntryKind::Content | SignedEntryKind::KeyPackage | SignedEntryKind::ContextUpdate
        ) {
            match self.authoring_cut {
                AuthoringCut::Ready(cut) => {
                    required.extend(cut.filter(|cut| !self.required_ancestors.contains(cut)));
                }
                AuthoringCut::Refreshing => return Err(Error::Profile(governance::REFRESHING)),
            }
        }
        Ok(required)
    }

    fn context(
        &self,
        store: &Store,
        signer: &dyn RootSigner,
        required: &[Digest32],
        kind: SignedEntryKind,
    ) -> Result<Option<(ControlContext, Vec<EntryReference>, bool)>> {
        if !self.sparse {
            return Ok(None);
        }
        self.sek.with(|sek| {
            let read = self.entries.read(store, sek, &self.room)?;
            #[cfg(feature = "authority-candidate")]
            let current_frontiers = if self.current_reply {
                read.current_writer_frontiers()?
            } else {
                Vec::new()
            };
            #[cfg(not(feature = "authority-candidate"))]
            let current_frontiers = Vec::new();
            local_history::authored_context(
                &read,
                self.room,
                &self.authors,
                self.dag
                    .feed(&signer.fingerprint())
                    .map_or(0, |feed| feed.max_seq()),
                &signer.fingerprint(),
                required,
                self.reserved_tip_author.as_ref(),
                kind,
                // Rule F3: read at this authoring, as the room's own route reads it; nothing is
                // read when the room's DAG held no fork proof at preparation.
                &governance::splits(store, sek, &self.room, &self.creator, self.forked)?,
                &current_frontiers,
            )
            .map(Some)
        })
    }

    fn append_text(&mut self, store: &Store, signer: &dyn RootSigner, text: &str) -> Result<()> {
        self.current_reply = true;
        let content = Content::text(self.now_millis, text)?;
        let required = self.required(SignedEntryKind::Content)?;
        // ADR-053 M0: a ContextUpdate precedes this post only for a real change the
        // author's committed aggregate does not reach, never to absorb other authors' posts.
        if self
            .context(store, signer, &required, SignedEntryKind::Content)?
            .is_some_and(|(_, _, changed)| changed)
        {
            self.append(
                store,
                signer,
                Vec::new(),
                EntryKind::Content,
                SignedEntryKind::ContextUpdate,
                None,
                &[],
                None,
            )?;
            self.cleanup(store)?;
        }
        let plaintext = Zeroizing::new(content.to_canonical_vec());
        let payload = self.sender.encrypt(&plaintext)?.to_wire();
        #[cfg(feature = "mutant-sender")]
        let payload = crate::log::mutant::authored(payload);
        // `author-misbound`: a real consent grant, signed with kind Governance, whose body names
        // an epoch 7 past the entry's own, so a reader reaches the governance binding check.
        #[cfg(feature = "mutant-sender")]
        let (payload, kind, signed_kind) = if crate::log::mutant::misbound() {
            let (iteration, key) = self.sender.current_position();
            let skdm = self.sender.skdm_for(signer, iteration, key)?;
            let grant = crate::governance::membership::issue_consent_grant(
                signer,
                &self.room,
                self.epoch + 7,
                signer.fingerprint(),
                &skdm,
                self.history_mode,
            )?
            .to_wire();
            (grant, EntryKind::Governance, SignedEntryKind::Governance)
        } else {
            (payload, EntryKind::Content, SignedEntryKind::Content)
        };
        #[cfg(not(feature = "mutant-sender"))]
        let (kind, signed_kind) = (EntryKind::Content, SignedEntryKind::Content);
        let rendered = Rendered {
            entry_hash: [0; 32],
            author: signer.fingerprint(),
            created_millis: self.now_millis,
            text: content.text,
            arrival: self.next_log_id,
            shown_at_ms: 0,
            late: false,
            owed: false,
        };
        self.append(
            store,
            signer,
            payload,
            kind,
            signed_kind,
            Some(rendered),
            &[],
            None,
        )?;
        if let Some(rendered) = &self.durable_text {
            self.seal_visibility(store, rendered)?;
        }
        self.current_reply = false;
        self.cleanup(store)
    }

    #[allow(clippy::too_many_arguments)]
    fn append(
        &mut self,
        store: &Store,
        signer: &dyn RootSigner,
        payload: Vec<u8>,
        kind: EntryKind,
        signed_kind: SignedEntryKind,
        rendered: Option<Rendered>,
        extra: &[(u64, Option<SealedSegment>)],
        boundary: Option<&recovery::AppendBoundary>,
    ) -> Result<()> {
        self.append_with_package(
            store,
            signer,
            payload,
            kind,
            signed_kind,
            rendered,
            extra,
            boundary,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_with_package(
        &mut self,
        store: &Store,
        signer: &dyn RootSigner,
        payload: Vec<u8>,
        kind: EntryKind,
        signed_kind: SignedEntryKind,
        mut rendered: Option<Rendered>,
        extra: &[(u64, Option<SealedSegment>)],
        boundary: Option<&recovery::AppendBoundary>,
        drive_package: Option<u64>,
    ) -> Result<()> {
        #[cfg(not(feature = "authority-candidate"))]
        let _ = drive_package;
        let releases_key = matches!(
            signed_kind,
            SignedEntryKind::Content | SignedEntryKind::KeyPackage
        ) || (signed_kind == SignedEntryKind::Governance
            && crate::wire::parse_frame(&payload)?.tag == crate::wire::StructTag::ConsentGrant);
        let keep_log = kind == EntryKind::Governance || signed_kind == SignedEntryKind::StepPolicy;
        let required = self.required(signed_kind)?;
        let context = self.context(store, signer, &required, signed_kind)?;
        let recipient = if self.sparse && signed_kind == SignedEntryKind::KeyPackage {
            Some(crate::node::keypackage::KeyPackage::from_wire(&payload)?.recipient)
        } else {
            None
        };
        let me = signer.fingerprint();
        let seq = self
            .dag
            .feed(&me)
            .map_or(0, |feed| feed.max_seq())
            .checked_add(1)
            .ok_or(Error::MalformedAtRest("feed sequence exhausted"))?;
        let entry = self.sek.with(|sek| {
            let read = self.entries.read(store, sek, &self.room)?;
            let hash = |seq| -> Result<Digest32> {
                read.get(&me, seq)?
                    .map(|entry| entry.entry_hash())
                    .ok_or(Error::MalformedAtRest("local feed predecessor missing"))
            };
            let typed = context.as_ref().map(|(pre, seen, _)| EntryV2 {
                kind: signed_kind,
                scope: LogScope::Public,
                pre_context: pre.hash(),
                seen: seen.clone(),
                recipient,
            });
            let seen = match &context {
                Some((_, seen, _)) => seen.iter().map(|reference| reference.hash).collect(),
                None if required.is_empty() => self.dag.seen_for(&read, &me)?,
                None => {
                    let mut required_seen = BTreeMap::new();
                    for ancestor in &required {
                        let (author, position) = read.locate(ancestor)?.ok_or(
                            Error::MalformedGovernance("required removal ancestor missing"),
                        )?;
                        if author == me {
                            if position >= seq {
                                return Err(Error::MalformedGovernance(
                                    "removal is not in the local past",
                                ));
                            }
                        } else if read.referenced(&me, &author)? < position {
                            let slot = required_seen.entry(author).or_insert((position, *ancestor));
                            if position > slot.0 {
                                *slot = (position, *ancestor);
                            }
                        }
                    }
                    if required_seen.len() > crate::log::entry::MAX_SEEN {
                        return Err(Error::SizeLimitExceeded("readmission causal frontier"));
                    }
                    let mut selected = Vec::new();
                    for candidate in self.dag.seen_for(&read, &me)? {
                        let (author, _) = read
                            .locate(&candidate)?
                            .ok_or(Error::MalformedAtRest("seen head missing"))?;
                        if !required_seen.contains_key(&author)
                            && selected.len() + required_seen.len() < crate::log::entry::MAX_SEEN
                        {
                            selected.push(candidate);
                        }
                    }
                    selected.extend(required_seen.into_values().map(|(_, hash)| hash));
                    selected.sort_unstable();
                    selected
                }
            };
            Entry::build_signed(
                signer,
                EntrySkeleton {
                    v2: typed,
                    author_id: me,
                    seq,
                    prev_hash: if seq == 1 { ZERO_HASH } else { hash(seq - 1)? },
                    lipmaa_backlink: if seq == 1 {
                        ZERO_HASH
                    } else {
                        hash(lipmaa(seq))?
                    },
                    channel_id: self.room,
                    epoch: self.epoch,
                    algo_ids: [algo::COMPOSITE_ED25519_ML_DSA_65, algo::AES_256_GCM],
                    payload_hash: sha256(&payload),
                    payload_len: payload.len() as u64,
                    end_of_feed: signed_kind == SignedEntryKind::Termination,
                    claimed_ms: self.now_millis,
                    seen,
                },
                payload,
            )
        })?;
        let prepared = if let Some((pre, _, _)) = context {
            let mut budget = LocalAppendBudget::new();
            budget.reserve_context_preparation()?;
            Some(self.sek.with(|sek| {
                local_history::prepare(
                    &self.entries.read(store, sek, &self.room)?,
                    signer,
                    &entry,
                    pre,
                    budget,
                )
            })?)
        } else {
            None
        };
        // The worker owns the candidate DAG. Neither staging writes nor promotion chunk commits
        // publish sender/feed/governance mirrors into the live room.
        self.sek.with(|sek| {
            let mut staging = self.entries.staging(store, sek, &self.room);
            self.dag
                .accept(
                    &mut staging,
                    entry.clone(),
                    kind,
                    &signer.public_key(),
                    &self.admission,
                )
                .map_err(|why| match why {
                    crate::log::dag::Rejected::Local(error) => error,
                    crate::log::dag::Rejected::PreCheckpoint => {
                        Error::MalformedGovernance("entry is at or below its author's checkpoint")
                    }
                    _ => Error::MalformedGovernance("entry failed the acceptance predicate"),
                })?;
            self.entries.prepare_publication(
                store,
                sek,
                &self.room,
                entry_store::Publication {
                    witness: &entry,
                    from: seq,
                    first_log: self.next_log_id,
                    received_ms: self.now_millis,
                    bodyless_prefix: false,
                    origin: self.origin,
                    local_contexts: prepared
                        .as_ref()
                        .map(|prepared| (&prepared.pre, &prepared.post)),
                },
            )
        })?;
        let id = self.next_log_id;
        if let Some(rendered) = &mut rendered {
            rendered.entry_hash = entry.entry_hash();
        }
        // Acquisition and commit are outside every room/actor/key-byte guard. Batch stays on
        // this physical thread, preserving the existing durable received-debt settlement.
        let mut batch = store.batch()?;
        if releases_key {
            self.require_trust_withdrawn(store, signer)?;
        }
        let accepted = self.sek.with(|sek| {
            if let Some(generation) = self.removal_fence {
                governance::check_removal_generation_in(&batch, sek, &self.room, generation)?;
            }
            if let Some(boundary) = boundary {
                boundary.check(&batch, sek, &self.room)?;
            }
            let settlement = {
                let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                index.publish_promotion()?;
                let settlement = if let Some(prepared) = &prepared {
                    Some(index.publish_local_history(
                        entry_store::sparse::LocalHistoryPublication {
                            entry: &entry,
                            header: &prepared.header,
                            head: &prepared.head,
                            consistency: &prepared.consistency,
                            included: &prepared.included,
                            pre_context: &prepared.pre,
                            post_context: &prepared.post,
                            ranges: &prepared.ranges,
                        },
                    )?)
                } else {
                    None
                };
                index.seal()?;
                settlement
            };
            if let Some(prepared) = &prepared {
                let generation = match GovEntry::body_bound_to(&entry) {
                    Ok(GovBody::Presence(presence)) => {
                        self.sender.chain_id().max(presence.body.chain_id)
                    }
                    _ => self.sender.chain_id(),
                };
                self.continuity_key.with(|key| {
                    own_history::save_continuity(
                        &mut batch,
                        key,
                        prepared.head.head(),
                        self.epoch,
                        generation,
                        &self.genesis,
                    )
                })?;
            }
            session_projection::private_index::observe_public(
                &mut batch, sek, &self.room, &entry, self.epoch,
            )?;
            #[cfg(feature = "authority-candidate")]
            if let Some(generation) = drive_package.filter(|_| self.sparse) {
                session_projection::current_view::released_package(
                    &mut batch, sek, &self.room, &entry, generation,
                )?;
            }
            let late = self
                .entries
                .read(store, sek, &self.room)?
                .child_after(&entry.entry_hash(), None)?
                .is_some();
            let accepted = governance::accepted_into(
                &mut batch,
                &self.entries,
                sek,
                &self.room,
                &self.authors,
                &self.creator,
                &me,
                id,
                &entry,
                late,
                None,
            )?;
            if accepted.work_changed {
                if let Ok(GovBody::Presence(presence)) = GovEntry::body_bound_to(&entry) {
                    let mut state = self.presence.unwrap_or(governance::Presence {
                        last: (entry.skeleton.seq, presence.body.here),
                        last_ms: Some(entry.skeleton.claimed_ms),
                        back: None,
                    });
                    let prior = state.last;
                    state.last = (entry.skeleton.seq, presence.body.here);
                    state.last_ms = Some(entry.skeleton.claimed_ms);
                    // Own admission moves only on a return after a stated leave, as every member
                    // reads it; a sender-key rotation's `here` statement is not a return.
                    if presence.body.here && !prior.1 && prior.0 < entry.skeleton.seq {
                        state.back = Some((entry.skeleton.seq, entry.skeleton.claimed_ms));
                    }
                    let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                    index.note_presence(me, state)?;
                    index.seal()?;
                }
            }
            let arrival =
                retention_clock::arrive_for_log(&mut batch, sek, &self.room, id, self.now_millis)?;
            if keep_log {
                let log = seal_segment(sek, SegmentKind::LogDb, id, &entry.to_wire())?;
                batch.put_segment(&self.room, SegmentKind::LogDb, id, &log)?;
            }
            if self.encrypted_control {
                let log = seal_segment(sek, SegmentKind::LogDb, id, &entry.to_wire())?;
                let sender = seal_segment(
                    sek,
                    SegmentKind::KeyMaterial,
                    SEG_SENDER,
                    &self.sender.to_state(),
                )?;
                let seen = seal_segment(
                    sek,
                    SegmentKind::Index,
                    id,
                    &first_seen_bytes(arrival.first_seen_ms, false, arrival.sequence),
                )?;
                batch.put_segment(&self.room, SegmentKind::LogDb, id, &log)?;
                batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_SENDER, &sender)?;
                batch.put_segment(&self.room, SegmentKind::Index, id, &seen)?;
                let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                index.set_retention(
                    entry.entry_hash(),
                    Some(Tracked {
                        log_id: id,
                        first_seen_ms: arrival.first_seen_ms,
                        arrival: arrival.sequence,
                        steps: false,
                        claimed_ms: Some(self.now_millis),
                        cache_id: None,
                        returned: false,
                    }),
                )?;
                index.seal()?;
            }
            if let Some(read) = &mut self.read_append {
                read.queue(
                    &mut batch,
                    &self.entries,
                    sek,
                    &self.room,
                    &entry,
                    id,
                    &self.sender,
                )?;
            }
            if let Some(rendered) = &rendered {
                let log = seal_segment(sek, SegmentKind::LogDb, id, &entry.to_wire())?;
                let cache =
                    seal_segment(sek, SegmentKind::PlaintextCache, id, &cache_bytes(rendered))?;
                let sender = seal_segment(
                    sek,
                    SegmentKind::KeyMaterial,
                    SEG_SENDER,
                    &self.sender.to_state(),
                )?;
                let seen = seal_segment(
                    sek,
                    SegmentKind::Index,
                    id,
                    &first_seen_bytes(arrival.first_seen_ms, false, arrival.sequence),
                )?;
                batch.put_segment(&self.room, SegmentKind::LogDb, id, &log)?;
                batch.put_segment(&self.room, SegmentKind::PlaintextCache, id, &cache)?;
                batch.put_segment(&self.room, SegmentKind::KeyMaterial, SEG_SENDER, &sender)?;
                batch.put_segment(&self.room, SegmentKind::Index, id, &seen)?;
                let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                index.put_rendered(rendered, shown_now())?;
                index.set_retention(
                    entry.entry_hash(),
                    Some(Tracked {
                        log_id: id,
                        first_seen_ms: arrival.first_seen_ms,
                        arrival: arrival.sequence,
                        steps: false,
                        claimed_ms: Some(self.now_millis),
                        cache_id: Some(id),
                        returned: false,
                    }),
                )?;
                index.seal()?;
            }
            for (slot, segment) in extra {
                if let Some(segment) = segment {
                    batch.put_segment(&self.room, SegmentKind::KeyMaterial, *slot, segment)?;
                }
            }
            if let Some(boundary) = boundary {
                boundary.apply(&mut batch, &self.room)?;
            }
            if let Some(settlement) = settlement {
                let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                index.finish_local_history_effect(&entry, settlement)?;
                index.seal()?;
            }
            Ok(accepted)
        })?;
        batch.commit()?;
        self.governance_changed |= accepted.work_changed;
        self.encrypted_control_committed |= self.encrypted_control;
        self.read_committed |= self.read_append.is_some();
        if rendered.is_some() {
            self.durable_text = rendered;
        }
        self.committed_feed = self.dag.authored_feed(&me);
        if let Ok(GovBody::Presence(presence)) = GovEntry::body_bound_to(&entry) {
            let mut state = self.presence.unwrap_or(governance::Presence {
                last: (seq, presence.body.here),
                last_ms: Some(entry.skeleton.claimed_ms),
                back: None,
            });
            let prior = state.last;
            state.last = (seq, presence.body.here);
            state.last_ms = Some(entry.skeleton.claimed_ms);
            if presence.body.here && !prior.1 && prior.0 < seq {
                state.back = Some((seq, self.now_millis));
            }
            self.presence = Some(state);
        }
        self.entries.committed();
        self.next_log_id = id.saturating_add(1);
        self.committed.push(entry);
        Ok(())
    }

    fn seal_visibility(&self, store: &Store, rendered: &Rendered) -> Result<()> {
        let mut batch = store.batch()?;
        batch.derived();
        self.sek.with(|sek| {
            let mut index = self.entries.write(&mut batch, sek, &self.room)?;
            index.remove_rendered(&rendered.entry_hash)?;
            index.put_rendered(rendered, shown_now())?;
            index.seal()
        })?;
        batch.commit()?;
        self.entries.committed();
        Ok(())
    }

    fn cleanup(&self, store: &Store) -> Result<()> {
        loop {
            let mut batch = store.batch()?;
            batch.derived();
            let done = self.sek.with(|sek| {
                let mut index = self.entries.write(&mut batch, sek, &self.room)?;
                let done = index.cleanup_chunk()?;
                index.seal()?;
                Ok(done)
            })?;
            batch.commit()?;
            self.entries.committed();
            if done {
                return Ok(());
            }
        }
    }

    fn rotate(
        &mut self,
        store: &Store,
        signer: &crate::atrest::vault::VaultRootSigner,
    ) -> Result<()> {
        let Some(mut rotation) = self.rotation.take() else {
            return Ok(());
        };
        self.now_millis = self.rotation_now;
        // The generation its debt owes, so what is minted and what is owed cannot differ.
        let next = SenderChain::new(
            &self.room,
            self.epoch,
            &signer.fingerprint(),
            rotation.debt.minted,
            self.now_millis,
        )?;
        let mint = crate::node::consent_order::stamp_mint(store, signer, rotation.newest_mint)?;
        retain_generation(
            &mut rotation.origins,
            &self.room,
            self.epoch,
            &signer.fingerprint(),
            &next,
            self.now_millis,
            mint,
        )?;
        let extra = self.sek.with(|sek| {
            Ok([
                (
                    SEG_SENDER,
                    Some(seal_segment(
                        sek,
                        SegmentKind::KeyMaterial,
                        SEG_SENDER,
                        &next.to_state(),
                    )?),
                ),
                (
                    SEG_ORIGINS,
                    Some(seal_segment(
                        sek,
                        SegmentKind::KeyMaterial,
                        SEG_ORIGINS,
                        &rotation.origins.to_state(),
                    )?),
                ),
                (
                    SEG_HISTORY,
                    if rotation.debt.owed.is_empty() && rotation.debt.evicted.is_none() {
                        None
                    } else {
                        Some(seal_segment(
                            sek,
                            SegmentKind::KeyMaterial,
                            SEG_HISTORY,
                            &rotation.history,
                        )?)
                    },
                ),
            ])
        })?;
        if self.sparse {
            let statement = crate::governance::presence::Presence::build(
                signer,
                &self.room,
                self.epoch,
                true,
                next.chain_id(),
            )?;
            self.append(
                store,
                signer,
                statement.to_wire(),
                EntryKind::Governance,
                SignedEntryKind::Governance,
                None,
                &extra,
                None,
            )?;
        } else {
            let mut batch = store.batch()?;
            for (slot, segment) in &extra {
                if let Some(segment) = segment {
                    batch.put_segment(&self.room, SegmentKind::KeyMaterial, *slot, segment)?;
                }
            }
            batch.commit()?;
        }
        self.sender = next;
        self.rotation_committed = true;
        self.rotation = Some(rotation);
        self.cleanup(store)
    }
}
