//! **My Computers on the phone** (ADR-057 IO-17, H-36): this phone's computer, as the Mac app's
//! My Computers sheet has the daemon's ([`crate::VoxClient::computer_status`] and the calls beside
//! it), in the same records. Each call is the management role's own request, answered here
//! instead of over a daemon's socket; pairing, approval, removal and retirement are the person's
//! actions, refused to an agent's session as the client refuses them (ADR-031 LT-8).

use std::future::Future;

use vox_core::node::computer::{operator_only, ComputerHost, RemovalRoom};
use vox_core::node::link::b32_decode;

use crate::computer::ComputerRemovalRoom;
use crate::{failed, ComputerStatus, VoxError, VoxNode};

#[uniffi::export]
impl VoxNode {
    /// This phone's computer: its name, its group's members and their application and
    /// connectivity, the policy, a pairing under way, and any removal or retirement under way.
    ///
    /// # Errors
    /// The node stopped, or the computer's state could not be read.
    pub async fn computer_status(&self) -> Result<ComputerStatus, VoxError> {
        let computer = self.computer()?;
        self.on_node(async move {
            let mut status = computer
                .management()
                .status()
                .map_err(|e| failed(e.to_string()))?;
            for removal in &mut status.removals {
                computer.name_removal_commands(removal).await;
            }
            Ok(status.into())
        })
        .await
    }

    /// Make one expiring pairing code for another computer to paste or scan; the status carries
    /// it (`invite_link`).
    ///
    /// # Errors
    /// An agent's session, a pairing already pending, or the node stopped.
    pub async fn begin_computer_pairing(&self) -> Result<ComputerStatus, VoxError> {
        self.manage(|computer| async move { computer.management().begin() })
            .await
    }

    /// Read another computer's pairing code and authenticate it, so the app can show who it is
    /// and the policy before the person approves (`pairing`).
    ///
    /// # Errors
    /// An agent's session, a code refused or unreachable, or the node stopped.
    pub async fn preview_computer_pairing(&self, link: String) -> Result<ComputerStatus, VoxError> {
        let link = zeroize::Zeroizing::new(link);
        self.manage(|computer| async move { computer.management().preview(&link).await })
            .await
    }

    /// Approve exactly the pairing the person reviewed.
    ///
    /// # Errors
    /// An agent's session, no such pairing, or the node stopped.
    pub async fn approve_computer_pairing(
        &self,
        operation_id: String,
    ) -> Result<ComputerStatus, VoxError> {
        self.manage(|computer| async move { computer.management().approve(&operation_id) })
            .await
    }

    /// Cancel a pairing code or a pairing not yet complete.
    ///
    /// # Errors
    /// An agent's session, no such pairing, or the node stopped.
    pub async fn cancel_computer_pairing(
        &self,
        operation_id: String,
    ) -> Result<ComputerStatus, VoxError> {
        self.manage(|computer| async move { computer.management().cancel(&operation_id) })
            .await
    }

    /// Review removing `computer` from this group: the status, with the rooms the removal acts on
    /// (`removal_rooms`) and the frontier to confirm.
    ///
    /// # Errors
    /// An agent's session, not a member, a room that could not be checked, or the node stopped.
    pub async fn review_computer_removal(
        &self,
        computer: String,
    ) -> Result<ComputerStatus, VoxError> {
        operator_only().map_err(|e| failed(e.to_string()))?;
        let host = self.computer()?;
        self.on_node(async move {
            host.remove(&computer, "", false, None)
                .await
                .map(Into::into)
                .map_err(failed)
        })
        .await
    }

    /// Remove `computer` as the person reviewed it: `frontier` and `rooms` as the review gave
    /// them, each room's membership of its node evicted, or kept when `keep_rooms`.
    ///
    /// # Errors
    /// An agent's session, the rooms or trust changed since the review, or the node stopped.
    pub async fn remove_computer(
        &self,
        computer: String,
        frontier: String,
        keep_rooms: bool,
        rooms: Vec<ComputerRemovalRoom>,
    ) -> Result<ComputerStatus, VoxError> {
        operator_only().map_err(|e| failed(e.to_string()))?;
        let rooms = rooms
            .iter()
            .map(removal_room)
            .collect::<Result<Vec<_>, _>>()?;
        let host = self.computer()?;
        self.on_node(async move {
            host.remove(&computer, &frontier, keep_rooms, Some(&rooms))
                .await
                .map(Into::into)
                .map_err(failed)
        })
        .await
    }

    /// Change a management binding, as [`crate::VoxClient::change_computer_binding`] does: on a
    /// phone removed from its group, `recover-group` with the status's `retirement` review and
    /// frontier retires the old group here.
    ///
    /// # Errors
    /// An agent's session, trust changed since the review, or the node stopped.
    pub async fn change_computer_binding(
        &self,
        action: String,
        node: String,
        destination: String,
        frontier: String,
    ) -> Result<ComputerStatus, VoxError> {
        self.manage(|computer| async move {
            computer
                .management()
                .binding_update(&action, &node, &destination, &frontier)
        })
        .await
    }
}

impl VoxNode {
    /// This phone's computer, while the node runs.
    fn computer(&self) -> Result<ComputerHost, VoxError> {
        self.computer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| failed("the node stopped"))
    }

    /// One of the person's management requests, `request`, on the node's runtime.
    async fn manage<F, Fut>(&self, request: F) -> Result<ComputerStatus, VoxError>
    where
        F: FnOnce(ComputerHost) -> Fut,
        Fut: Future<Output = vox_core::error::Result<vox_core::node::computer::ComputerStatus>>
            + Send
            + 'static,
    {
        operator_only().map_err(|e| failed(e.to_string()))?;
        let asked = request(self.computer()?);
        self.on_node(async move {
            asked
                .await
                .map(Into::into)
                .map_err(|e| failed(e.to_string()))
        })
        .await
    }
}

/// A reviewed room back from the app, as the review gave it.
fn removal_room(room: &ComputerRemovalRoom) -> Result<RemovalRoom, VoxError> {
    let id =
        |text: &str, what: &'static str| b32_decode(text, what).map_err(|e| failed(e.to_string()));
    Ok(RemovalRoom {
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
