//! The embedded node's Sessions (ADR-057 H-17, IO-19): which open Sessions this node may see
//! and which wait on a person, and a Session's transcript a page at a time.
//!
//! What is selected is what the daemon selects for [`crate::VoxClient`]: the node answers these
//! requests in this process ([`vox_core::node::ipc::in_process`]) as it answers them on the
//! daemon's socket, and the answers are read into the same records by the same code. A Session is
//! listed only when its node trusts this one with drive; a transcript keeps every rule the
//! daemon's does (forward-only drive access, the room's Session-step retention, pending and
//! unavailable history said as such).

use vox_core::node::actor::NodeHandle;
use vox_core::node::ipc::IpcClient;

use crate::client::{
    open_sessions_page, session_read_page, session_requests_read, sessions_page_of,
    sessions_waiting_of, torn_and_patient, FfiSessionRead, FfiSessionsPage, FfiSessionsWaiting,
};
use crate::{digest, failed, input_fingerprint, VoxError, VoxNode};

/// A connection to `node`'s control requests, answered in this process.
fn asking(node: &NodeHandle) -> Result<IpcClient, VoxError> {
    vox_core::node::ipc::in_process(node).map_err(|e| failed(e.to_string()))
}

#[uniffi::export]
impl VoxNode {
    /// One page of the open Sessions in `room` that this node may drive, oldest opening first,
    /// each with how many approvals and questions wait on a person (`pending`), as
    /// [`crate::VoxClient::sessions_open_page`] gives it. Continue with `next` until it is none.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (a room not open).
    pub async fn sessions_open_page(
        &self,
        room: String,
        after: Option<String>,
    ) -> Result<FfiSessionsPage, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let after = after
            .as_deref()
            .map(|id| digest(id, "Session opening"))
            .transpose()?;
        let node = self.node()?;
        self.on_node(
            async move { open_sessions_page(&mut asking(&node)?, channel_id, after).await },
        )
        .await
    }

    /// One page of the Sessions in `room`, open and ended, oldest opening first, as
    /// [`crate::VoxClient::sessions_page`] gives it: where an app finds the ended Sessions it may
    /// read (`can_drive`, not `open`). Continue with `next` until it is none.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (a room not open).
    pub async fn sessions_page(
        &self,
        room: String,
        after: Option<String>,
    ) -> Result<FfiSessionsPage, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let after = after
            .as_deref()
            .map(|id| digest(id, "Session opening"))
            .transpose()?;
        let node = self.node()?;
        self.on_node(async move { sessions_page_of(&mut asking(&node)?, channel_id, after).await })
            .await
    }

    /// How many approvals and questions wait on this node across the open Sessions of `room`
    /// (ADR-029 CL-2), and whether that count is catching up, as
    /// [`crate::VoxClient::sessions_waiting`] gives it: a room's row says what waits there.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (a room not open): never a made-up zero.
    pub async fn sessions_waiting(&self, room: String) -> Result<FfiSessionsWaiting, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { sessions_waiting_of(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// The newest page of the Session `session_id` of the node `node` (its fingerprint), oldest
    /// entry first, each with its Details, and how many older entries there are, as
    /// [`crate::VoxClient::session_read`] gives it. Older pages come from
    /// [`VoxNode::session_read_older`] when the person scrolls to them.
    ///
    /// # Errors
    /// A malformed id, the node's refusal, or no such Session.
    pub async fn session_read(
        &self,
        room: String,
        node: String,
        session_id: String,
    ) -> Result<FfiSessionRead, VoxError> {
        self.session_page(room, node, session_id, None).await
    }

    /// The page of the Session's entries before `before` (an `FfiSessionRead::before`).
    ///
    /// # Errors
    /// As [`VoxNode::session_read`], or `before` not among the Session's entries.
    pub async fn session_read_older(
        &self,
        room: String,
        node: String,
        session_id: String,
        before: String,
    ) -> Result<FfiSessionRead, VoxError> {
        let before = digest(&before, "entry")?;
        self.session_page(room, node, session_id, Some(before))
            .await
    }

    /// The pending requests of the Session `session_id` of the node `node`, or, given
    /// `reference`, that one request's own entries with what became of it, from the node's request
    /// index, as [`crate::VoxClient::session_requests_page`] gives it: how a request held on an
    /// older page is read again without walking the transcript.
    ///
    /// # Errors
    /// As [`VoxNode::session_read`], or an invalid continuation.
    pub async fn session_requests_page(
        &self,
        room: String,
        node: String,
        session_id: String,
        reference: Option<String>,
        before: Option<String>,
    ) -> Result<FfiSessionRead, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let author = input_fingerprint(&node)?;
        let before = before
            .as_deref()
            .map(|id| digest(id, "entry"))
            .transpose()?;
        let node = self.node()?;
        self.on_node(async move {
            session_requests_read(
                &mut asking(&node)?,
                channel_id,
                author,
                &session_id,
                reference,
                before,
            )
            .await
        })
        .await
    }
}

impl VoxNode {
    async fn session_page(
        &self,
        room: String,
        node: String,
        session_id: String,
        before: Option<vox_core::hash::Digest32>,
    ) -> Result<FfiSessionRead, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let author = input_fingerprint(&node)?;
        let node = self.node()?;
        // The same one policy as the app's client (#1763), each ask on its own connection.
        self.on_node(async move {
            let began = std::time::Instant::now();
            loop {
                let read =
                    session_read_page(&mut asking(&node)?, channel_id, author, &session_id, before)
                        .await;
                if !torn_and_patient(&read, before, began) {
                    return read;
                }
                tokio::time::sleep(vox_core::node::ipc::SESSION_PAGE_POLL).await;
            }
        })
        .await
    }
}
