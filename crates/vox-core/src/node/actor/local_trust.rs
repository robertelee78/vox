//! Daemon-only local trust (ADR-031 LT-1–6). No IPC request exposes these operations.
use super::*;
use crate::node::trust::Capability;

impl NodeHandle {
    /// The daemon reads manual-removal exclusions from an unlocked node it already owns.
    /// `None` means the node has no ready vault; it must not participate in automatic trust yet.
    ///
    /// # Errors
    /// The actor stopped, or retained removal history cannot be read or saved.
    pub async fn local_trust_blacklist(&self) -> crate::error::Result<Option<BTreeSet<Digest32>>> {
        let (reply, rx) = oneshot::channel();
        self.net_tx
            .send(NetEvent::LocalTrustBlacklist(reply))
            .await
            .map_err(|_| Error::Unreachable("the node has stopped"))?;
        rx.await
            .map_err(|_| Error::Unreachable("the node has stopped"))?
    }

    /// Apply one grant derived by the owning daemon from its local actors and personal-node
    /// selection. This is deliberately separate from user/IPC keyring commands and their window.
    pub async fn trust_local_node(
        &self,
        fingerprint: Digest32,
        name: String,
        capability: Capability,
    ) -> Outcome {
        self.trust_by_daemon(fingerprint, name, capability, None)
            .await
    }

    /// Grant a phone approved on this computer read and drive (ADR-057 IO-17), as the daemon's
    /// own grant: a person's earlier removal of it from this node stands, and so does its alias.
    /// With the outcome, whether the grant's own keyring transaction found the phone already
    /// trusted at read; `None` when no grant was made.
    pub async fn trust_phone(
        &self,
        fingerprint: Digest32,
        name: String,
    ) -> (Outcome, Option<bool>) {
        let (found, had_read) = oneshot::channel();
        let outcome = self
            .trust_by_daemon(fingerprint, name, Capability::ReadDrive, Some(found))
            .await;
        (outcome, had_read.await.ok())
    }

    /// Withdraw what a phone approval granted this node (ADR-057 IO-17): back to the read its
    /// person had given (`keep_read`), or out of the keyring, with the lost drive's key turned
    /// over as any loss of drive turns it (ADR-029 SC-2b). Not the person's removal: it leaves
    /// nothing that stops a later grant.
    pub async fn withdraw_phone(&self, fingerprint: Digest32, keep_read: bool) -> Outcome {
        let (reply, rx) = oneshot::channel();
        if self
            .net_tx
            .send(NetEvent::WithdrawPhone {
                fingerprint,
                keep_read,
                reply,
            })
            .await
            .is_err()
        {
            return Outcome::Failed(Fault::Internal);
        }
        rx.await.unwrap_or(Outcome::Failed(Fault::Internal))
    }

    async fn trust_by_daemon(
        &self,
        fingerprint: Digest32,
        name: String,
        capability: Capability,
        phone: PhoneGrant,
    ) -> Outcome {
        let (reply, rx) = oneshot::channel();
        if self
            .net_tx
            .send(NetEvent::TrustLocalNode {
                fingerprint,
                name,
                capability,
                phone,
                reply,
            })
            .await
            .is_err()
        {
            return Outcome::Failed(Fault::Internal);
        }
        rx.await.unwrap_or(Outcome::Failed(Fault::Internal))
    }
}

/// A daemon grant to an approved phone: told whether the grant's own transaction found the phone
/// already trusted at read. `None` for the local trust rule's grants.
pub(crate) type PhoneGrant = Option<oneshot::Sender<bool>>;
