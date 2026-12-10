//! Native node-global policy transactions and the existing room-save adapter.
//! Queueing, command replies and publication ownership remain with the retained save owner.
use super::*;
use crate::atrest::vault::VaultRootSigner;
use crate::node::channel::pending_trust::{CompletedTrust, PendingTrust, TrustSaved, TrustWrite};
use crate::node::consent_order::ConsentOrder;
use crate::node::pending_consent::PendingConsents;
use crate::node::pending_lock::PendingLocks;
use crate::node::store::Store;
use crate::node::trust::{Capability, Keyring};

mod grant;
pub(super) use grant::{GrantChange, GrantSaved};
mod startup;
pub(super) use startup::{
    apply_headless_policy, settle_headless_startup_policy, settle_startup_policy, StartupPolicy,
};

enum PolicyWrite {
    Untrust {
        target: Digest32,
        /// The node's person removed it; otherwise the daemon withdrew a grant it made, which
        /// leaves no removal of the person's behind.
        person: bool,
    },
    Managed {
        denied: Vec<Digest32>,
        grants: Vec<(Digest32, String, Capability)>,
        floor: u64,
        /// Phones whose approval was removed (ADR-057 IO-17).
        phones: Vec<Digest32>,
    },
    ImportBlacklist {
        history: crate::node::decisions::DecisionLog,
    },
}

pub(super) enum Policy {
    Untrust {
        target: Digest32,
        person: bool,
    },
    Managed(Managed),
    Grant {
        change: GrantChange,
        floor: u64,
    },
    ImportBlacklist {
        history: crate::node::decisions::DecisionLog,
    },
    DismissOffers {
        bases: Vec<(Digest32, crate::node::api::OfferBasis)>,
        decision: Option<(
            crate::node::decisions::DecisionLog,
            u64,
            crate::node::decisions::Decision,
        )>,
    },
    RecordDecision {
        log: crate::node::decisions::DecisionLog,
        now: u64,
        decision: crate::node::decisions::Decision,
    },
}

pub(super) enum PolicyCompleted {
    Saved(crate::error::Result<PolicySaved>),
    Managed(ManagedCompleted),
    Dismissed(crate::error::Result<Option<crate::node::offers::DismissedOffers>>),
    Recorded,
}

impl Policy {
    pub(super) fn run(self, store: &Store, signer: &VaultRootSigner) -> PolicyCompleted {
        match self {
            Self::Untrust { target, person } => {
                PolicyCompleted::Saved(PolicyWrite::Untrust { target, person }.run(store, signer))
            }
            Self::ImportBlacklist { history } => {
                PolicyCompleted::Saved(PolicyWrite::ImportBlacklist { history }.run(store, signer))
            }
            Self::Managed(work) => PolicyCompleted::Managed(work.run(store, signer)),
            Self::Grant { change, floor } => {
                PolicyCompleted::Saved(grant::run(change, floor, store, signer))
            }
            Self::RecordDecision { log, now, decision } => {
                log.record(now, &decision);
                PolicyCompleted::Recorded
            }
            Self::DismissOffers { bases, decision } => {
                let result = crate::node::offers::native::dismiss(store, signer, bases);
                if let Some((log, now, decision)) = decision {
                    log.record(now, &decision);
                }
                PolicyCompleted::Dismissed(result)
            }
        }
    }
}

/// Write the keyring's legacy full-history column as 0 once every stored room (the store's
/// room list, closed rooms included) holds the forward-only migration marker (R9). Writer
/// admission comes first, so no room or keyring write lands between the check and the clear.
/// Returns whether the column was cleared; while any stored room is unmigrated it is kept.
pub(super) fn clear_legacy_full(
    store: &Store,
    signer: &VaultRootSigner,
) -> crate::error::Result<bool> {
    let mut batch = store.batch()?;
    let (mut trust, _) = Keyring::load_at(store, signer)?;
    if trust.legacy_full().is_empty() {
        return Ok(false);
    }
    for room in store.channels()? {
        if store
            .get_segment(
                &room,
                crate::atrest::store::SegmentKind::KeyMaterial,
                crate::node::channel::SEG_FORWARD_MIGRATED,
            )?
            .is_none()
        {
            return Ok(false);
        }
    }
    trust.clear_legacy_full();
    trust.queue_save(&mut batch, signer)?;
    batch.commit()?;
    Ok(true)
}

/// An exact committed keyring and exact edits to actor-held pending-key metadata. Never return
/// a captured replacement PendingConsents/PendingLocks map: independent room saves update them.
pub(super) struct PolicySaved {
    pub(super) trust: Keyring,
    /// The durable incarnation (stored nonce) of exactly `trust`.
    pub(super) incarnation: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    pub(super) removed: Vec<Digest32>,
    pub(super) changed_drive: Vec<(Digest32, bool)>,
    pub(super) grant: Option<GrantSaved>,
}

impl PolicyWrite {
    /// Physical worker only. Writer admission precedes every global-map read. No actor,
    /// ChannelState guard or Computer.state guard may surround this call.
    pub(super) fn run(
        self,
        store: &Store,
        signer: &VaultRootSigner,
    ) -> crate::error::Result<PolicySaved> {
        self.run_checked(store, signer, || Ok(()))
    }

    fn run_checked(
        self,
        store: &Store,
        signer: &VaultRootSigner,
        before_commit: impl FnOnce() -> crate::error::Result<()>,
    ) -> crate::error::Result<PolicySaved> {
        let mut batch = store.batch()?;
        let (mut trust, mut incarnation) = Keyring::load_at(store, signer)?;
        if let Self::ImportBlacklist { history } = self {
            if !trust.local_history_imported() {
                trust.import_local_removals(history.local_trust_removals()?);
                let saved = trust.queue_save(&mut batch, signer)?;
                before_commit()?;
                batch.commit()?;
                incarnation = Some(saved);
            }
            return Ok(PolicySaved {
                trust,
                incarnation,
                removed: Vec::new(),
                changed_drive: Vec::new(),
                grant: None,
            });
        }
        let mut pending = PendingConsents::load(store, signer)?;
        let mut locks = PendingLocks::load(store, signer)?;
        let rooms = store.channels()?;
        let mut removed = Vec::new();
        let mut newly = Vec::new();
        let mut changed_drive = Vec::new();
        let mut pending_changed = false;
        let mut withdrawn = Vec::new();
        let (mut denied, mut grants, floor, phones) = match self {
            Self::Untrust { target, person } => {
                if !trust.is_trusted(&target) {
                    return Err(Error::Profile("identity is not trusted"));
                }
                if !person {
                    // Only an entry a phone approval made, read from this same keyring: one its
                    // person made or changed since is left as it is.
                    if trust.phone_origin(&target).is_none() {
                        return Err(Error::Profile(
                            "the entry is its person's; the approval made nothing to withdraw",
                        ));
                    }
                    withdrawn.push(target);
                }
                (vec![target], Vec::new(), 0, Vec::new())
            }
            Self::Managed {
                denied,
                grants,
                floor,
                phones,
            } => (denied, grants, floor, phones),
            Self::ImportBlacklist { .. } => {
                return Err(Error::Profile("blacklist import entered grant preparation"));
            }
        };
        // A removed phone: what its approval granted goes back to the read the entry had, or out
        // of the keyring, read from this same keyring; what computer policy gives a peer it
        // covers is the policy's, and an entry its person made is left as it is.
        for phone in phones {
            if denied.contains(&phone) || grants.iter().any(|(id, _, _)| *id == phone) {
                continue;
            }
            match trust.phone_origin(&phone) {
                Some((_, true)) => grants.push((phone, String::new(), Capability::Read)),
                Some((_, false)) => {
                    denied.push(phone);
                    withdrawn.push(phone);
                }
                None => {}
            }
        }
        for target in denied {
            if !trust.is_trusted(&target) {
                continue;
            }
            for room in &rooms {
                if !locks.insert(*room, target) {
                    return Err(Error::Profile("trust removal could not be recorded"));
                }
            }
            pending_changed |= pending.forget(&target);
            changed_drive.push((target, trust.has_drive(&target)));
            trust.untrust(&target);
            removed.push(target);
        }
        for target in &withdrawn {
            trust.forget_local_removal(target);
        }
        for (target, alias, capability) in grants {
            locks.forget(&target);
            if trust.capability(&target) == Some(capability) {
                // The entry is computer policy's now, not a phone approval's to withdraw.
                trust.forget_phone_origin(&target);
                continue;
            }
            let was_trusted = trust.is_trusted(&target);
            if !was_trusted {
                newly.push(target);
            }
            changed_drive.push((target, trust.has_drive(&target)));
            let name = trust.petname(&target).unwrap_or(&alias).to_owned();
            trust.trust_as(target, &name, capability)?;
        }
        if pending_changed {
            pending.queue_save(&mut batch, signer)?;
        }
        ConsentOrder::queue_policy(&mut batch, signer, &removed, &newly, floor)?;
        locks.queue_save(&mut batch, signer)?;
        let incarnation = Some(trust.queue_save(&mut batch, signer)?);
        before_commit()?;
        batch.commit()?;
        Ok(PolicySaved {
            trust,
            incarnation,
            removed,
            changed_drive,
            grant: None,
        })
    }
}

/// An owned Computer application. The original exclusive publication transition fences policy
/// movement through journal preparation, node-store commit and receipt; Computer.state is used
/// only by the existing short validation/snapshot methods, never retained across native I/O.
pub(super) struct Managed {
    pub(super) computer: Arc<crate::node::computer::Computer>,
    pub(super) guard: computer::ComputerPolicyGuard,
    pub(super) transition: Arc<crate::node::computer::ComputerPublicationTransition>,
    pub(super) plan: crate::node::computer::PolicyPlan,
    pub(super) aliases: Vec<(Digest32, String)>,
    pub(super) floor: u64,
    pub(super) node: Digest32,
    pub(super) node_name: String,
}

pub(super) struct ManagedCompleted {
    computer: Arc<crate::node::computer::Computer>,
    transition: Arc<crate::node::computer::ComputerPublicationTransition>,
    revision: u64,
    expired: bool,
    node: Digest32,
    /// Present as soon as the node-store commit succeeds, even if its later journal receipt
    /// fails. Installation must retain this fact, invalidate the old applied revision and keep
    /// the prepared recovery obligation instead of pretending the keyring commit never happened.
    pub(super) committed: Option<PolicySaved>,
    pub(super) result: crate::error::Result<bool>,
}

impl Managed {
    pub(super) fn run(self, store: &Store, signer: &VaultRootSigner) -> ManagedCompleted {
        let mut committed = None;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.guard.active(Some(&self.computer))?;
            if self
                .computer
                .policy_current(self.plan.revision, self.plan.expired, self.node)
            {
                return Ok(true);
            }
            let covered: Vec<_> = self
                .plan
                .grants
                .iter()
                .map(|(id, _, _)| *id)
                .chain(self.plan.denied.iter().copied())
                .collect();
            let change = self.guard.change;
            let deadline = change.apply_deadline();
            if self.computer.binding_group().is_some()
                && !self.computer.current_revision_expired()
                && !self.computer.bind_node_for_change(
                    signer,
                    &self.node_name,
                    change,
                    &self.transition,
                )?
            {
                return Err(Error::ComputerPolicySuperseded);
            }
            let prepared = self.computer.prepare_application_for_change(
                self.node,
                self.plan.revision,
                self.plan.expired,
                &covered,
                change,
                &self.transition,
            )?;
            if !prepared {
                return Ok(false);
            }
            let aliases_retained = self.computer.retain_aliases_for_change(
                self.node,
                &self.aliases,
                change,
                &self.transition,
            )?;
            if !aliases_retained {
                return Err(Error::ComputerPolicySuperseded);
            }
            let grants = self
                .plan
                .grants
                .iter()
                .map(|(id, name, capability)| {
                    (
                        *id,
                        self.computer
                            .alias(&self.node, id)
                            .unwrap_or_else(|| name.clone()),
                        *capability,
                    )
                })
                .collect();
            // This existing API validates under short state ownership, drops that guard, then
            // enters the native node transaction under this SAME retained transition.
            let saved = self.computer.commit_application_if_current(
                self.plan.revision,
                self.plan.expired,
                || {
                    self.guard.active(Some(&self.computer))?;
                    PolicyWrite::Managed {
                        denied: self.plan.denied.clone(),
                        grants,
                        floor: self.floor,
                        phones: self.plan.phones.clone(),
                    }
                    .run_checked(store, signer, || self.guard.active(Some(&self.computer)))
                },
                &self.transition,
            )?;
            let Some(saved) = saved else {
                return Ok(false);
            };
            committed = Some(saved);
            // No deadline/supersession escape is permitted between irreversible commit and its
            // durable Current/Reconcile classification; these APIs preserve the recovery journal.
            let receipt = if self.plan.expired {
                self.computer.mark_expired_until(
                    self.node,
                    self.plan.revision,
                    deadline,
                    &self.transition,
                )?
            } else {
                self.computer.mark_applied_until(
                    self.node,
                    self.plan.revision,
                    &covered,
                    deadline,
                    Some(&self.transition),
                )?
            };
            Ok(receipt == crate::node::computer::ApplicationReceipt::Current)
        }))
        .unwrap_or_else(|_| Err(Error::Profile("Computer trust save worker stopped")));
        ManagedCompleted {
            computer: self.computer,
            transition: self.transition,
            revision: self.plan.revision,
            expired: self.plan.expired,
            node: self.node,
            committed,
            result,
        }
    }
}

/// Uses the common maintenance preparation/result cell, not a second task queue.
pub(super) struct Work(pub(super) TrustWrite);
pub(super) struct Prepared(PendingTrust);
pub(super) struct Completed(CompletedTrust);

impl Work {
    pub(super) fn prepare(
        self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
    ) -> crate::error::Result<Prepared> {
        channel
            .prepare_pending_trust(store, owner, self.0)
            .map(Prepared)
    }
}
impl Prepared {
    pub(super) fn run(self, store: &Store, signer: &VaultRootSigner) -> Completed {
        Completed(self.0.run(store, signer))
    }
}
impl Completed {
    pub(super) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        self.0.can_install(channel, owner)
    }
    pub(super) fn take_history_pin(
        &mut self,
    ) -> Option<crate::node::channel::history::PendingHistoryRead> {
        self.0.take_history_pin()
    }
    pub(super) fn finish(self, channel: &mut ChannelState) -> crate::error::Result<TrustSaved> {
        channel.finish_pending_trust(self.0)
    }
    pub(super) fn into_result(self) -> crate::error::Result<TrustSaved> {
        self.0.result
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReconcileScope {
    Preparation,
    Cache,
}

#[derive(Clone, Copy)]
enum Cursor {
    Removal,
    Consent,
}
#[derive(Clone, Copy)]
enum ReconcileStage {
    DeleteInitial,
    Removals,
    Withdraw { target: Digest32, cursor: Cursor },
    DeleteAfter { target: Digest32, cursor: Cursor },
    Consents,
    Marks,
    Complete,
}

/// This bounded continuation belongs to the ORIGINAL open/preparing room instance. A worker
/// completion is applied here only after exact-pointer/attachment/owner installation succeeds.
/// In particular a preparing room is not looked up in self.channels and is never declared done
/// merely because it has no published entry there.
pub(super) struct Reconcile {
    trusted: BTreeSet<Digest32>,
    scope: ReconcileScope,
    removal_after: Option<Digest32>,
    consent_after: Option<Digest32>,
    stage: ReconcileStage,
}

pub(super) enum ReconcileAction {
    Trust(Work),
    Withdraw {
        target: Digest32,
    },
    /// Only the withdrawal hold of the proofs returns this: the shipped build never waits here.
    #[cfg(feature = "test-knobs")]
    Progress,
    Complete,
}

impl Reconcile {
    pub(super) fn new(trusted: BTreeSet<Digest32>, scope: ReconcileScope) -> Self {
        Self {
            trusted,
            scope,
            removal_after: None,
            consent_after: None,
            stage: ReconcileStage::DeleteInitial,
        }
    }

    pub(super) fn matches_trust(&self, trusted: &BTreeSet<Digest32>) -> bool {
        &self.trusted == trusted
    }

    /// Read-only room preparation. consent_page is the existing bounded committed reader;
    /// no Store::batch, withdrawal or mark persistence occurs under this short room guard.
    pub(super) fn action(
        &mut self,
        channel: &ChannelState,
        store: &Store,
    ) -> crate::error::Result<ReconcileAction> {
        if channel.has_left(&channel.me()) {
            return Ok(ReconcileAction::Complete);
        }
        #[cfg(feature = "test-knobs")]
        if matches!(self.stage, ReconcileStage::Withdraw { .. }) {
            if let Some(path) = std::env::var_os("VOX_TEST_RG3_HOLD_WITHDRAWAL") {
                let path = std::path::PathBuf::from(path);
                if std::fs::read_to_string(&path).is_ok_and(|room| {
                    room.trim() == crate::node::link::b32_encode(&channel.channel_id())
                }) {
                    let _ = std::fs::write(path.with_extension("engaged"), "withdrawal held");
                    return Ok(ReconcileAction::Progress);
                }
            }
        }
        Ok(match self.stage {
            ReconcileStage::DeleteInitial => ReconcileAction::Trust(Work(TrustWrite::Delete {
                trusted: self.trusted.clone(),
                withdrawn: None,
            })),
            ReconcileStage::Removals => ReconcileAction::Trust(Work(TrustWrite::RemovalPage {
                trusted: self.trusted.clone(),
                after: self.removal_after,
            })),
            ReconcileStage::Withdraw { target, .. } => ReconcileAction::Withdraw { target },
            ReconcileStage::DeleteAfter { target, .. } => {
                ReconcileAction::Trust(Work(TrustWrite::Delete {
                    trusted: self.trusted.clone(),
                    withdrawn: Some(target),
                }))
            }
            ReconcileStage::Consents => {
                let page = channel.consent_page(store, &channel.me(), self.consent_after, 64)?;
                if let Some(target) = page
                    .targets
                    .iter()
                    .find(|member| !self.trusted.contains(*member))
                    .copied()
                {
                    self.stage = ReconcileStage::Withdraw {
                        target,
                        cursor: Cursor::Consent,
                    };
                    return self.action(channel, store);
                } else if let Some(after) = page.next {
                    self.consent_after = Some(after);
                    return self.action(channel, store);
                } else {
                    self.stage = ReconcileStage::Marks;
                    ReconcileAction::Trust(Work(TrustWrite::MarkDecisions))
                }
            }
            ReconcileStage::Marks => ReconcileAction::Trust(Work(TrustWrite::MarkDecisions)),
            ReconcileStage::Complete => ReconcileAction::Complete,
        })
    }

    /// Call only for a real matching successful consent-save completion. Known-absent is a
    /// successful ledger-cleanup commit, not a fabricated revocation or permission to skip debt.
    pub(super) fn withdrawn(
        &mut self,
        saved: &crate::node::channel::pending_text::consent::ConsentSaved,
    ) -> crate::error::Result<()> {
        let ReconcileStage::Withdraw { target, cursor } = self.stage else {
            return Err(Error::Profile("unexpected trust withdrawal completion"));
        };
        if !matches!(
            saved,
            crate::node::channel::pending_text::consent::ConsentSaved::Withdrawn(_)
        ) {
            return Err(Error::Profile("trust withdrawal returned a consent grant"));
        }
        self.stage = ReconcileStage::DeleteAfter { target, cursor };
        Ok(())
    }

    pub(super) fn saved(&mut self, saved: &TrustSaved) -> crate::error::Result<()> {
        match (&self.stage, saved) {
            (
                ReconcileStage::DeleteInitial,
                TrustSaved::Deleted {
                    debt_cleared: None, ..
                },
            ) => {
                self.stage = match self.scope {
                    ReconcileScope::Cache => ReconcileStage::Marks,
                    _ => ReconcileStage::Removals,
                };
            }
            (
                ReconcileStage::Removals,
                TrustSaved::RemovalPage {
                    target,
                    after,
                    done,
                },
            ) => {
                self.removal_after = *after;
                self.stage = if let Some(target) = target {
                    ReconcileStage::Withdraw {
                        target: *target,
                        cursor: Cursor::Removal,
                    }
                } else if *done {
                    match self.scope {
                        ReconcileScope::Preparation => ReconcileStage::Consents,
                        ReconcileScope::Cache => ReconcileStage::Marks,
                    }
                } else {
                    ReconcileStage::Removals
                };
            }
            (
                ReconcileStage::DeleteAfter { target, cursor },
                TrustSaved::Deleted {
                    debt_cleared: Some(cleared),
                    ..
                },
            ) if target == cleared => match cursor {
                Cursor::Removal => {
                    self.removal_after = Some(*target);
                    self.stage = ReconcileStage::Removals;
                }
                Cursor::Consent => {
                    self.consent_after = Some(*target);
                    self.stage = ReconcileStage::Consents;
                }
            },
            (ReconcileStage::Marks, TrustSaved::Marked) => self.stage = ReconcileStage::Complete,
            _ => return Err(Error::Profile("unexpected trust save completion")),
        }
        Ok(())
    }
}

impl Node {
    /// Matching attachment only, under the ORIGINAL publication/journal owner. This installs
    /// committed metadata facts; it does not certify room withdrawals or clear any room debt.
    pub(super) fn install_owned_policy(&mut self, saved: PolicySaved) {
        if !saved.removed.is_empty() {
            if let Some(net) = self.net.as_ref() {
                net.forget_board_exchanges();
            }
        }
        for target in &saved.removed {
            // The native transaction deleted this target in every room, not a replacement map
            // captured before independent per-room held-key deletions completed.
            self.consent_keys.forget(target);
            self.deliveries.retain(|(_, peer, _), _| peer != target);
            self.delivery_reserved
                .retain(|(_, peer, _), _| peer != target);
            self.key_waiting.retain(|(_, peer), _| peer != target);
            self.key_delivery_settling
                .retain(|(_, peer)| peer != target);
        }
        self.trust = saved.trust;
        // An author no longer trusted has its keys deleted in every room (`TrustWrite::Delete`),
        // so its taken deliveries stand for nothing held: a resend is opened, refused 0x25 while
        // untrusted, which owes the history again (V210-118), instead of answered taken.
        self.taken_deliveries
            .retain(|(_, peer), _| self.trust.is_trusted(peer));
        self.trust_incarnation = saved.incarnation;
        // The private serve's Drive holders and their incarnation move together, at once, and
        // every open room's tellers decide again what they tell (permission news).
        self.publish_private_serving();
        for room in self.channels.keys() {
            self.history_frontier.private_permission(*room);
        }
        self.trust_generation = self.trust_generation.wrapping_add(1);
        self.note_key_body_trust_change();
        for (target, had_drive) in saved.changed_drive {
            self.note_capability(target, had_drive);
        }
        self.governance_work.trust_waiting.clear();
        self.governance_work
            .wake_every(self.channels.keys().copied());
        // Who holds Drive may have changed in every room.
        self.drive_due.extend(self.channels.keys().copied());
    }
}

/// Captured ONCE at original admission. A continued save borrows this authority and never waits
/// for a newer publication reader while retaining an older reader/transition.
pub(super) struct Lifetime {
    pub(super) save: Option<Arc<maintenance_save::Lifetime>>,
    pub(super) transition: Option<Arc<crate::node::computer::ComputerPublicationTransition>>,
    pub(super) journal: Option<crate::node::computer::ComputerJournalWriter>,
}

pub(super) enum PolicyContinuation {
    Untrust {
        lifetime: Lifetime,
        target: Digest32,
        alias: Option<String>,
        person: bool,
    },
    Blacklist {
        lifetime: Lifetime,
        reply: oneshot::Sender<crate::error::Result<Option<BTreeSet<Digest32>>>>,
    },
    LocalTrustImport {
        lifetime: Lifetime,
        fingerprint: Digest32,
        name: String,
        capability: Capability,
        phone: local_trust::PhoneGrant,
    },
    Managed {
        lifetime: Lifetime,
        work: computer::OwnKeyPolicyWork,
    },
    FinishUntrust {
        lifetime: Lifetime,
        operation: Untrust,
    },
    Grant {
        lifetime: Lifetime,
        source: policy_save::GrantSource,
    },
    FinishGrant {
        lifetime: Lifetime,
        source: policy_save::GrantSource,
        grant: GrantSaved,
    },
    DismissOffer {
        lifetime: Lifetime,
    },
}

pub(super) struct Untrust {
    pub(super) target: Digest32,
    pub(super) alias: Option<String>,
    pub(super) person: bool,
}

impl PolicyContinuation {
    pub(super) fn lifetime(&self) -> &Lifetime {
        match self {
            Self::Untrust { lifetime, .. }
            | Self::Blacklist { lifetime, .. }
            | Self::LocalTrustImport { lifetime, .. }
            | Self::Managed { lifetime, .. }
            | Self::FinishUntrust { lifetime, .. }
            | Self::Grant { lifetime, .. }
            | Self::FinishGrant { lifetime, .. }
            | Self::DismissOffer { lifetime } => lifetime,
        }
    }
    pub(super) fn lifetime_mut(&mut self) -> &mut Lifetime {
        match self {
            Self::Untrust { lifetime, .. }
            | Self::Blacklist { lifetime, .. }
            | Self::LocalTrustImport { lifetime, .. }
            | Self::Managed { lifetime, .. }
            | Self::FinishUntrust { lifetime, .. }
            | Self::Grant { lifetime, .. }
            | Self::FinishGrant { lifetime, .. }
            | Self::DismissOffer { lifetime } => lifetime,
        }
    }
}

pub(super) enum PolicyResume {
    Untrusted {
        lifetime: Lifetime,
        operation: Untrust,
    },
    Blacklist,
    LocalTrust {
        lifetime: Lifetime,
        fingerprint: Digest32,
        name: String,
        capability: Capability,
        phone: local_trust::PhoneGrant,
    },
    FinishedUntrust {
        lifetime: Lifetime,
        operation: Untrust,
        dismissed: bool,
    },
    Grant {
        lifetime: Lifetime,
        source: policy_save::GrantSource,
        grant: Option<GrantSaved>,
    },
    GrantFinished {
        lifetime: Lifetime,
        source: policy_save::GrantSource,
        grant: GrantSaved,
    },
    Dismissed {
        lifetime: Lifetime,
        result: crate::error::Result<bool>,
    },
    Managed {
        lifetime: Lifetime,
        work: computer::OwnKeyPolicyWork,
        result: crate::error::Result<computer::KeyringApplication>,
        revision: u64,
        expired: bool,
    },
    Failed {
        continuation: PolicyContinuation,
        error: Error,
    },
}

impl Node {
    /// Install the saved keyring on its original attachment; rooms finish independently.
    pub(super) fn finish_owned_policy(
        &mut self,
        completed: PolicyCompleted,
        continuation: PolicyContinuation,
    ) -> PolicyResume {
        match (completed, continuation) {
            (
                PolicyCompleted::Saved(Ok(mut saved)),
                PolicyContinuation::Grant { lifetime, source },
            ) => {
                let grant = saved.grant.take();
                if grant.is_some() {
                    self.install_owned_policy(saved);
                }
                PolicyResume::Grant {
                    lifetime,
                    source,
                    grant,
                }
            }
            (
                PolicyCompleted::Recorded,
                PolicyContinuation::FinishGrant {
                    lifetime,
                    source,
                    grant,
                },
            ) => PolicyResume::GrantFinished {
                lifetime,
                source,
                grant,
            },
            (
                PolicyCompleted::Saved(Ok(saved)),
                PolicyContinuation::Untrust {
                    lifetime,
                    target,
                    alias,
                    person,
                },
            ) => {
                self.install_owned_policy(saved);
                PolicyResume::Untrusted {
                    lifetime,
                    operation: Untrust {
                        target,
                        alias,
                        person,
                    },
                }
            }
            (
                PolicyCompleted::Dismissed(result),
                PolicyContinuation::FinishUntrust {
                    lifetime,
                    operation,
                },
            ) => {
                let dismissed = match result {
                    Ok(Some(saved)) => {
                        self.dismissed_offers = saved;
                        true
                    }
                    // Offer dismissal follows the keyring save. Room withdrawals remain
                    // durable PendingLocks regardless of this best-effort metadata result.
                    Ok(None) | Err(_) => false,
                };
                PolicyResume::FinishedUntrust {
                    lifetime,
                    operation,
                    dismissed,
                }
            }
            (PolicyCompleted::Dismissed(result), PolicyContinuation::DismissOffer { lifetime }) => {
                let result = result.map(|saved| match saved {
                    Some(saved) => {
                        self.dismissed_offers = saved;
                        true
                    }
                    None => false,
                });
                PolicyResume::Dismissed { lifetime, result }
            }
            (
                PolicyCompleted::Saved(Ok(saved)),
                PolicyContinuation::Blacklist { lifetime, reply },
            ) => {
                self.install_owned_policy(saved);
                self.decisions.hold_for_local_trust_import(false);
                let _ = reply.send(Ok(Some(self.trust.local_removals().clone())));
                drop(lifetime);
                PolicyResume::Blacklist
            }
            (
                PolicyCompleted::Saved(Ok(saved)),
                PolicyContinuation::LocalTrustImport {
                    lifetime,
                    fingerprint,
                    name,
                    capability,
                    phone,
                },
            ) => {
                self.install_owned_policy(saved);
                self.decisions.hold_for_local_trust_import(false);
                PolicyResume::LocalTrust {
                    lifetime,
                    fingerprint,
                    name,
                    capability,
                    phone,
                }
            }
            (
                PolicyCompleted::Managed(completed),
                PolicyContinuation::Managed {
                    mut lifetime, work, ..
                },
            ) => {
                let ManagedCompleted {
                    computer,
                    transition,
                    revision,
                    expired,
                    node,
                    committed,
                    mut result,
                } = completed;
                if matches!(&result, Ok(true)) {
                    // Reconcile may have settled a newer plan under this SAME physical owner.
                    // Children use its actual receipt, never the pre-write or actor-MAX tag.
                    let authority = computer::ComputerAuthority::Managed {
                        computer,
                        applied: revision,
                        expired,
                        node,
                    };
                    if let Some(save) = lifetime.save.as_mut() {
                        if let Some(save) = Arc::get_mut(save) {
                            save.authority = authority;
                        } else {
                            *save = Arc::new(super::maintenance_save::Lifetime {
                                authority,
                                publication: None,
                                exclusive: Some(Arc::clone(&transition)),
                                secret: Arc::clone(&save.secret),
                                store: Arc::clone(&save.store),
                                signer: Arc::clone(&save.signer),
                            });
                        }
                    } else {
                        result = Err(Error::Profile("managed policy lost its original lifetime"));
                    }
                }
                if let Some(saved) = committed {
                    // Even a failed receipt cannot undo the node-store fact; its old application
                    // marker no longer certifies the changed keyring.
                    self.computer_revision
                        .store(u64::MAX, std::sync::atomic::Ordering::Release);
                    self.install_owned_policy(saved);
                }
                let result = result.map(|settled| {
                    if settled {
                        self.computer_expired = expired;
                        self.computer_revision
                            .store(revision, std::sync::atomic::Ordering::Release);
                        self.publish_computer_trust_projection();
                    }
                    computer::KeyringApplication { settled }
                });
                lifetime.transition = Some(transition);
                PolicyResume::Managed {
                    lifetime,
                    work,
                    result,
                    revision,
                    expired,
                }
            }
            (PolicyCompleted::Saved(Err(error)), continuation) => PolicyResume::Failed {
                continuation,
                error,
            },
            (_, continuation) => PolicyResume::Failed {
                continuation,
                error: Error::Profile("policy completion does not match its original caller"),
            },
        }
    }
}
