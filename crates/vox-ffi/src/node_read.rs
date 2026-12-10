//! What the embedded node has read and who read what it wrote (ADR-057 H-7, IO-25(3); ADR-028
//! R-6, R-8, RR-1, RR-3; ADR-033 MK-1): its unread counts and rows, marking what the person was
//! shown read, and, for its own messages, who read them and where they are.
//!
//! Each call is [`crate::VoxClient`]'s of the same name, with its call shape and records: the
//! node answers these requests in this process ([`vox_core::node::ipc::in_process`]) as it answers
//! them on the daemon's socket, and the answers are read by the same code.

use vox_core::node::actor::NodeHandle;
use vox_core::node::ipc::IpcClient;

use crate::client::{
    done, mark_read_at_on, mark_read_at_request, mark_read_request, mark_room_read_on, read_by_of,
    snap_on, unread_on, unread_summary_on, whereabouts_of, ReadBy, RoomMessage, RoomUnread,
    Whereabouts,
};
use crate::{digest, failed, input_fingerprint, VoxError, VoxNode};

/// A connection to `node`'s control requests, answered in this process.
fn asking(node: &NodeHandle) -> Result<IpcClient, VoxError> {
    vox_core::node::ipc::in_process(node).map_err(|e| failed(e.to_string()))
}

#[uniffi::export]
impl VoxNode {
    /// What this node has not read in `room`, counted by level (ADR-028 R-8), as
    /// [`crate::VoxClient::unread_summary`] gives it.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (the room not open).
    pub async fn unread_summary(&self, room: String) -> Result<RoomUnread, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node.clone();
        self.on_node(async move { unread_summary_on(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// The bounded unread messages of `room`, rendered, as [`crate::VoxClient::unread`] gives
    /// them.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (the room not open).
    pub async fn unread(&self, room: String) -> Result<Vec<RoomMessage>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node.clone();
        self.on_node(async move { unread_on(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// The messages `ids` in `room` were shown to the person: the node records them read, and
    /// its read records tell the room's members (ADR-028 R-6), as
    /// [`crate::VoxClient::mark_read`] does.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (a room left or ended).
    pub async fn mark_read(&self, room: String, ids: Vec<String>) -> Result<(), VoxError> {
        let Some(req) = mark_read_request(&room, &ids)? else {
            return Ok(());
        };
        let node = self.node.clone();
        self.on_node(async move { done(&mut asking(&node)?, &req).await })
            .await
    }

    /// Mark the messages `ids` shown from the held room window `instance` as `node` (this node's
    /// fingerprint), as [`crate::VoxClient::mark_read_at`] does.
    ///
    /// # Errors
    /// Malformed input, another acting node, a changed room, or the node's refusal.
    pub async fn mark_read_at(
        &self,
        room: String,
        node: String,
        instance: Vec<u8>,
        ids: Vec<String>,
    ) -> Result<(), VoxError> {
        let (actor, req) = mark_read_at_request(&room, &node, instance, &ids)?;
        let handle = self.node.clone();
        self.on_node(async move { mark_read_at_on(&mut asking(&handle)?, actor, &req).await })
            .await
    }

    /// Mark what other members wrote in `room` read, as `node` (this node's fingerprint), as
    /// [`crate::VoxClient::mark_room_read`] does: how many were marked.
    ///
    /// # Errors
    /// Malformed input, another acting node, a changed room, or the node's refusal.
    pub async fn mark_room_read(&self, room: String, node: String) -> Result<u64, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let actor = input_fingerprint(&node)?;
        let handle = self.node.clone();
        self.on_node(
            async move { mark_room_read_on(&mut asking(&handle)?, channel_id, actor).await },
        )
        .await
    }

    /// Who has read this node's own recent messages in `room` (ADR-028 R-6), as
    /// [`crate::VoxClient::read_by`] gives it.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn read_by(&self, room: String) -> Result<Vec<ReadBy>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node.clone();
        self.on_node(async move {
            let (open, names, _) = snap_on(&mut asking(&node)?, channel_id).await?;
            Ok(read_by_of(open, &names))
        })
        .await
    }

    /// Where each of this node's own recent messages in `room` is (ADR-028 R-6), in the TUI's
    /// words, as [`crate::VoxClient::whereabouts`] gives it.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn whereabouts(&self, room: String) -> Result<Vec<Whereabouts>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node.clone();
        self.on_node(async move {
            let (open, _, me) = snap_on(&mut asking(&node)?, channel_id).await?;
            Ok(whereabouts_of(open, me))
        })
        .await
    }
}
