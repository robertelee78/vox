//! Single-target observations; these facts confer no node or room authority.
use super::*;
use std::{future::Future, pin::Pin, time::Instant};

/// Attachment lifecycle, deliberately independent of Ready or vault lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticState {
    /// Identity is present but not attached to this daemon.
    Detached,
    /// Attachment is in progress, not yet a Ready assertion.
    Attaching,
    /// Attached lifecycle state, independent of vault lock state.
    Attached,
    /// Detachment is in progress.
    Detaching,
}

/// A snapshot at one computer, never a lasting availability assertion.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NodeDiagnostic {
    /// Lifecycle and host observation generation.
    Observed {
        /// Attachment lifecycle observed by the host.
        state: DiagnosticState,
        /// Host generation captured with the observation.
        generation: u64,
    },
    /// A complete successful stable inventory scan found no such identity.
    UnknownAtThisComputer,
    /// No precise observation was established (including unsupported counterparts).
    Unconfirmed,
}

/// Public single-target result used by IPC and all clients.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComputerNodeStatus {
    /// Exact queried computer, not a guessed node host.
    pub computer: Digest32,
    /// Exact full node identity requested.
    pub target: Digest32,
    /// Observation, not room authority.
    pub result: NodeDiagnostic,
}

/// Read-only host callback. The owner registers a weak callback once after construction.
pub type NodeDiagnosticProvider = Arc<
    dyn Fn(Digest32, Instant) -> Pin<Box<dyn Future<Output = NodeDiagnostic> + Send>> + Send + Sync,
>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct DiagnosticPermission {
    revision: u64,
    group: Digest32,
    local_grant: Digest32,
    peer_grant: Digest32,
}

impl Computer {
    // Called only while holding a publication read lease. Unlike State::grant this has no
    // pending-enrollment fallback, historical membership, invitation or room-trust path.
    fn diagnostic_permission_in(&self, peer: Digest32) -> Option<DiagnosticPermission> {
        self.storage_ready().ok()?;
        if self.own_key_authority_blocked() {
            return None;
        }
        let state = lock(&self.state);
        if Self::revision_expired(&state) {
            return None;
        }
        let group = state.genesis.as_ref()?.incarnation();
        let local = self.signer.fingerprint();
        let grant = |id: Digest32| {
            if state.quarantined.contains(&id) {
                return None;
            }
            state.members.iter().find_map(|(grant, member)| {
                (member.computer.fingerprint().ok() == Some(id)).then_some(*grant)
            })
        };
        Some(DiagnosticPermission {
            revision: state.policy_revision,
            group,
            local_grant: grant(local)?,
            peer_grant: grant(peer)?,
        })
    }

    pub(super) fn diagnostic_permission(&self, peer: Digest32) -> Option<DiagnosticPermission> {
        let _lease = self.publications.try_read()?;
        self.diagnostic_permission_in(peer)
    }

    pub(super) fn publish_diagnostic<T>(
        &self,
        peer: Digest32,
        token: DiagnosticPermission,
        publish: impl FnOnce() -> T,
    ) -> Option<T> {
        let _lease = self.publications.try_read()?;
        (self.diagnostic_permission_in(peer)? == token).then(publish)
    }
}

impl NodeDiagnostic {
    pub(crate) fn encode(&self, e: &mut Encoder) {
        match self {
            Self::Observed { state, generation } => {
                e.array(3)
                    .uint(0)
                    .uint(match state {
                        DiagnosticState::Detached => 0,
                        DiagnosticState::Attaching => 1,
                        DiagnosticState::Attached => 2,
                        DiagnosticState::Detaching => 3,
                    })
                    .uint(*generation);
            }
            Self::UnknownAtThisComputer => {
                e.array(1).uint(1);
            }
            Self::Unconfirmed => {
                e.array(1).uint(2);
            }
        }
    }
    pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        let n = d.array()?;
        Ok(match (n, d.uint()?) {
            (3, 0) => Self::Observed {
                state: match d.uint()? {
                    0 => DiagnosticState::Detached,
                    1 => DiagnosticState::Attaching,
                    2 => DiagnosticState::Attached,
                    3 => DiagnosticState::Detaching,
                    _ => return Err(bad()),
                },
                generation: d.uint()?,
            },
            (1, 1) => Self::UnknownAtThisComputer,
            (1, 2) => Self::Unconfirmed,
            _ => return Err(bad()),
        })
    }
}
