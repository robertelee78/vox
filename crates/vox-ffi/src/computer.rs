//! Public computer-pairing facts; node and management signing keys remain in the daemon.
use vox_core::node::computer as core;

/// Attachment is not Ready/unlocked and confers no room access.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ComputerNodeLifecycle {
    Detached,
    Attaching,
    Attached,
    Detaching,
}

/// A single observation, never a permanent absence or availability certificate.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ComputerNodeObservation {
    Observed {
        state: ComputerNodeLifecycle,
        generation: u64,
    },
    UnknownAtThisComputer,
    Unconfirmed,
}

/// Exact queried computer and node, independent of computer-policy reconciliation.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerNodeStatus {
    pub computer: String,
    pub target: String,
    pub result: ComputerNodeObservation,
}
impl From<core::ComputerNodeStatus> for ComputerNodeStatus {
    fn from(status: core::ComputerNodeStatus) -> Self {
        Self {
            computer: vox_core::node::link::b32_encode(&status.computer),
            target: vox_core::node::link::b32_encode(&status.target),
            result: match status.result {
                core::NodeDiagnostic::Observed { state, generation } => {
                    ComputerNodeObservation::Observed {
                        state: match state {
                            core::DiagnosticState::Detached => ComputerNodeLifecycle::Detached,
                            core::DiagnosticState::Attaching => ComputerNodeLifecycle::Attaching,
                            core::DiagnosticState::Attached => ComputerNodeLifecycle::Attached,
                            core::DiagnosticState::Detaching => ComputerNodeLifecycle::Detaching,
                        },
                        generation,
                    }
                }
                core::NodeDiagnostic::UnknownAtThisComputer => {
                    ComputerNodeObservation::UnknownAtThisComputer
                }
                core::NodeDiagnostic::Unconfirmed => ComputerNodeObservation::Unconfirmed,
            },
        }
    }
}

/// One authenticated Vox installation, distinct from physical hardware or another data root.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerIdentity {
    /// Presented name.
    pub name: String,
    /// Full management fingerprint.
    pub fingerprint: String,
    /// Stable installation discriminator.
    pub installation: String,
}
impl From<core::ComputerIdentity> for ComputerIdentity {
    fn from(v: core::ComputerIdentity) -> Self {
        Self {
            name: v.name,
            fingerprint: v.fingerprint,
            installation: v.installation,
        }
    }
}
/// Exact candidate which has proved both identity and possession of the pairing secret.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PairingPreview {
    /// Opaque operation identifier; approve this exact displayed value.
    pub operation_id: String,
    /// Authenticated remote presentation.
    pub peer: ComputerIdentity,
    /// Exact existing group to join, or None when this operation creates a new group.
    pub proposed_group: Option<String>,
    /// Local approval has been durably recorded.
    pub approved_here: bool,
    /// Peer approval has been verified and retained.
    pub approved_there: bool,
    /// Unix milliseconds when an unconsumed invitation expires.
    pub expires_ms: u64,
}
impl From<core::PairingPreview> for PairingPreview {
    fn from(v: core::PairingPreview) -> Self {
        Self {
            operation_id: v.operation_id,
            peer: v.peer.into(),
            proposed_group: v.proposed_group,
            approved_here: v.approved_here,
            approved_there: v.approved_there,
            expires_ms: v.expires_ms,
        }
    }
}
/// Authenticated refusal of a proposal for a different established group.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerGroupConflict {
    pub peer: ComputerIdentity,
    pub current_group: String,
    pub proposed_group: String,
    pub operation_id: String,
    pub inviter_approved: bool,
    pub expires_ms: u64,
    pub affected: Vec<String>,
    pub review_id: String,
    pub frontier: String,
}
impl From<core::ComputerGroupConflict> for ComputerGroupConflict {
    fn from(v: core::ComputerGroupConflict) -> Self {
        Self {
            peer: v.peer.into(),
            current_group: v.current_group,
            proposed_group: v.proposed_group,
            operation_id: v.operation_id,
            inviter_approved: v.inviter_approved,
            expires_ms: v.expires_ms,
            affected: v.affected,
            review_id: v.review_id,
            frontier: v.frontier,
        }
    }
}
/// Fresh local retirement review after this computer was removed.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerGroupRetirement {
    pub review_id: String,
    pub frontier: String,
    pub affected: Vec<String>,
}
impl From<core::ComputerGroupRetirement> for ComputerGroupRetirement {
    fn from(v: core::ComputerGroupRetirement) -> Self {
        Self {
            review_id: v.review_id,
            frontier: v.frontier,
            affected: v.affected,
        }
    }
}
/// One completed management-state exchange, with the policy revisions it carried.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ExchangeRecord {
    /// Unix milliseconds when the exchange completed.
    pub at_ms: u64,
    /// This daemon's policy revision sent to the peer.
    pub sent_revision: u64,
    /// This daemon's policy revision after merging the peer's state.
    pub merged_revision: u64,
}
impl From<core::ExchangeRecord> for ExchangeRecord {
    fn from(v: core::ExchangeRecord) -> Self {
        Self {
            at_ms: v.at_ms,
            sent_revision: v.sent_revision,
            merged_revision: v.merged_revision,
        }
    }
}
/// Application receipt for one member at the exact current group frontier.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerApplication {
    /// Enrolled installation.
    pub computer: ComputerIdentity,
    /// Verified complete application; false means pending, not necessarily offline.
    pub confirmed: bool,
    /// Last completed exchange since this daemon started.
    pub last_exchange_ms: Option<u64>,
    /// Completed exchanges since this daemon started.
    pub exchanges: u64,
    /// Started exchanges since this daemon started, including failures.
    pub exchange_attempts: u64,
    /// Whether this daemon currently has an exchange reserved toward this member.
    pub exchange_in_flight: bool,
    /// Consecutive exchanges which did not satisfy their causal contract.
    pub exchange_failures: u32,
    /// Exact policy revision whose convergence deadline was missed.
    pub missed_revision: Option<u64>,
    /// Whether that missed revision was exchanged only after its deadline.
    pub repaired_late: bool,
    /// pending / expired / repaired-late / replaced / converged.
    pub convergence_state: String,
    /// Last exchange this daemon started with the member.
    pub last_started_exchange: Option<ExchangeRecord>,
    /// Last exchange the member started and this daemon answered.
    pub last_answered_exchange: Option<ExchangeRecord>,
}
impl From<core::ComputerApplication> for ComputerApplication {
    fn from(v: core::ComputerApplication) -> Self {
        Self {
            computer: v.computer.into(),
            confirmed: v.confirmed,
            last_exchange_ms: v.last_exchange_ms,
            exchanges: v.exchanges,
            exchange_attempts: v.exchange_attempts,
            exchange_in_flight: v.exchange_in_flight,
            exchange_failures: v.exchange_failures,
            missed_revision: v.missed_revision,
            repaired_late: v.repaired_late,
            convergence_state: v.convergence_state,
            last_started_exchange: v.last_started_exchange.map(Into::into),
            last_answered_exchange: v.last_answered_exchange.map(Into::into),
        }
    }
}
/// Authenticated managed-node presentation and role.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerNode {
    /// Full managing computer identity.
    pub computer: String,
    /// Full node fingerprint.
    pub fingerprint: String,
    /// Presented node name; local aliases remain separate.
    pub name: String,
    /// Saved personal selection.
    pub personal: bool,
    /// Policy revision at which this local binding was last derived.
    pub binding_revision: Option<u64>,
    /// Unix milliseconds when this local binding was last derived.
    pub binding_derived_ms: Option<u64>,
}
impl From<core::ComputerNode> for ComputerNode {
    fn from(v: core::ComputerNode) -> Self {
        Self {
            computer: v.computer,
            fingerprint: v.fingerprint,
            name: v.name,
            personal: v.personal,
            binding_revision: v.binding_revision,
            binding_derived_ms: v.binding_derived_ms,
        }
    }
}
/// Available explicit binding operation, backed by retained authenticated evidence.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerBindingAction {
    /// Full node identity.
    pub node: String,
    /// Authenticated presented name.
    pub name: String,
    /// Previous manager identity.
    pub computer: String,
    /// release / transfer / recover.
    pub action: String,
}
impl From<core::ComputerBindingAction> for ComputerBindingAction {
    fn from(v: core::ComputerBindingAction) -> Self {
        Self {
            node: v.node,
            name: v.name,
            computer: v.computer,
            action: v.action,
        }
    }
}
/// One room a computer's removal acts on: the removed computer's node `member` in `room`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerRemovalRoom {
    /// Room id, base32.
    pub room: String,
    /// The removed computer's node, base32.
    pub member: String,
    /// This computer's node that sees the room, base32.
    pub local_node: String,
    /// This computer's node that may evict the member, base32; none until one can.
    pub command_node: Option<String>,
    /// The room's reviewed scope: a stamp of its members, its authority generation and whether
    /// the acting node may evict; a room whose scope changed needs another review.
    pub revision: u64,
}
impl From<core::RemovalRoom> for ComputerRemovalRoom {
    fn from(v: core::RemovalRoom) -> Self {
        let id = vox_core::node::link::b32_encode;
        Self {
            room: id(&v.room),
            member: id(&v.member),
            local_node: id(&v.local_node),
            command_node: (v.command_node != [0; 32]).then(|| id(&v.command_node)),
            revision: v.revision,
        }
    }
}
impl TryFrom<&ComputerRemovalRoom> for core::RemovalRoom {
    type Error = crate::VoxError;

    fn try_from(room: &ComputerRemovalRoom) -> Result<Self, Self::Error> {
        let id = |text: &str, what: &'static str| {
            vox_core::node::link::b32_decode(text, what)
                .map_err(|error| crate::failed(error.to_string()))
        };
        Ok(Self {
            room: id(&room.room, "room id")?,
            member: id(&room.member, "node fingerprint")?,
            local_node: id(&room.local_node, "node fingerprint")?,
            command_node: match &room.command_node {
                Some(node) => id(node, "node fingerprint")?,
                None => [0; 32],
            },
            revision: room.revision,
        })
    }
}
/// A saved removal of a computer and the room memberships it still waits on.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerRemoval {
    /// Signed removal event.
    pub event: String,
    /// Removed computer's fingerprint.
    pub computer: String,
    /// The person chose to keep the removed computer's room memberships.
    pub keep_rooms: bool,
    /// Memberships not yet removed.
    pub pending: Vec<ComputerRemovalRoom>,
    /// This computer's nodes whose rooms cannot be checked until they are unlocked.
    pub unchecked_nodes: Vec<String>,
}
impl From<core::RemovalProgress> for ComputerRemoval {
    fn from(v: core::RemovalProgress) -> Self {
        Self {
            event: v.event,
            computer: v.computer,
            keep_rooms: v.keep_rooms,
            pending: v.pending.into_iter().map(Into::into).collect(),
            unchecked_nodes: v.unchecked_nodes,
        }
    }
}
/// Public daemon-wide pairing state, independent of any selected chat node.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerStatus {
    /// This installation.
    pub this_computer: ComputerIdentity,
    /// Fixed permission policy, shown before confirmation.
    pub policy: String,
    /// individual / waiting / needs-approval / applying / expired / confirmed.
    pub state: String,
    /// Current computer-policy revision.
    pub revision: u64,
    /// One-time invitation, never included in logs or error messages.
    pub invite_link: Option<String>,
    /// Cancellation identifier before the peer has proved itself.
    pub invite_id: Option<String>,
    /// Invitation expiry, Unix milliseconds.
    pub invite_expires_ms: Option<u64>,
    /// Authenticated candidate, if any.
    pub pairing: Option<PairingPreview>,
    /// Authenticated different-group conflict, never an approval.
    pub conflict: Option<ComputerGroupConflict>,
    /// Current review of locally retiring a removed group.
    pub retirement: Option<ComputerGroupRetirement>,
    /// Explicitly enrolled installations.
    pub computers: Vec<ComputerIdentity>,
    /// Each enrolled member’s exact-frontier application receipt.
    pub applications: Vec<ComputerApplication>,
    /// Authenticated roster and selected personal roles.
    pub nodes: Vec<ComputerNode>,
    /// Current configured policy topology, separate from application and connectivity.
    pub topology: Vec<String>,
    /// Explicit source-release or destination transfer/recovery choices.
    pub binding_actions: Vec<ComputerBindingAction>,
    /// Removed members; remote erasure is never asserted.
    pub removed: Vec<ComputerIdentity>,
    /// Rooms a removal review acts on, given back as reviewed when the removal is confirmed.
    pub removal_rooms: Vec<ComputerRemovalRoom>,
    /// Saved removal choices and the room memberships they still wait on.
    pub removals: Vec<ComputerRemoval>,
    /// Exact displayed removal confirmation frontier.
    pub frontier: String,
    /// Saved local personal node, if selected.
    pub selected_node: Option<String>,
    /// Saved authenticated local selection name.
    pub selected_name: Option<String>,
    /// Nodes still requiring normal attach or policy reconciliation.
    pub pending_nodes: Vec<String>,
    /// Reachability or protocol problem; never evidence of success.
    pub problem: Option<String>,
}
impl From<core::ComputerStatus> for ComputerStatus {
    fn from(v: core::ComputerStatus) -> Self {
        Self {
            this_computer: v.this_computer.into(),
            policy: v.policy,
            state: v.state,
            revision: v.revision,
            invite_link: v.invite_link,
            invite_id: v.invite_id,
            invite_expires_ms: v.invite_expires_ms,
            pairing: v.pairing.map(Into::into),
            conflict: v.conflict.map(Into::into),
            retirement: v.retirement.map(Into::into),
            computers: v.computers.into_iter().map(Into::into).collect(),
            applications: v.applications.into_iter().map(Into::into).collect(),
            nodes: v.nodes.into_iter().map(Into::into).collect(),
            topology: v.topology,
            binding_actions: v.binding_actions.into_iter().map(Into::into).collect(),
            removed: v.removed.into_iter().map(Into::into).collect(),
            removal_rooms: v.removal_rooms.into_iter().map(Into::into).collect(),
            removals: v.removals.into_iter().map(Into::into).collect(),
            frontier: v.frontier,
            selected_node: v.selected_node,
            selected_name: v.selected_name,
            pending_nodes: v.pending_nodes,
            problem: v.problem,
        }
    }
}
