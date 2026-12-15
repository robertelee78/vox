//! The embedded node's files (ADR-057 H-28, IO-20; ADR-028 §5, F-1–F-4): it shares a file in a
//! room and pulls one a member shared, as the daemon does.
//!
//! What is shared and pulled is what the daemon does for [`crate::VoxClient`]: the node answers
//! these requests in this process ([`vox_core::node::ipc::in_process`]) as it answers them on the
//! daemon's socket, and the answers are read into the same records by the same code. A share is
//! a message addressed like one; every pull is verified against its announced SHA-256 before it
//! is kept, and lands in the node's files directory, `<data dir>/nodes/default/files/<room>/`.
//! Nothing is written anywhere else: a copy elsewhere is the app's to make, once the person asks.
//!
//! **A phone runs no daemon.** The embedded node serves its shares only while it runs, that is
//! while the app is open (ADR-028 F-2 as amended by ADR-057 IO-20). While it is stopped, a member
//! that pulls one is told the sharer could not be reached, and its own pull waits for the sharer
//! to come online; the node serves its shares again when it next runs. The embedded node offers
//! no services, forwards or tunnels (ADR-028 §4).

use vox_core::node::actor::NodeHandle;
use vox_core::node::ipc::{IpcClient, Request};

use crate::client::{
    pull_on, pull_states_on, pulled_entries, pulled_in, share_draft, share_on, share_rows,
    FileShare, OfferPull, PulledFile,
};
use crate::{digest, failed, VoxError, VoxNode};

/// At most 64 offer entries, each a message id; `too_many` says why more are refused.
fn offer_entries(
    entries: &[String],
    too_many: &str,
) -> Result<Vec<vox_core::hash::Digest32>, VoxError> {
    if entries.len() > 64 {
        return Err(failed(too_many));
    }
    entries.iter().map(|s| digest(s, "offer entry")).collect()
}

/// A connection to `node`'s control requests, answered in this process.
fn asking(node: &NodeHandle) -> Result<IpcClient, VoxError> {
    vox_core::node::ipc::in_process(node).map_err(|e| failed(e.to_string()))
}

#[uniffi::export]
impl VoxNode {
    /// Share the file or folder at `path` in `room`, addressed like a message, as
    /// [`crate::VoxClient::share`] does (`vox share`): `to` members' fingerprints (empty: the
    /// room), a `note`, `re` the message it answers, and `urgent`. The node hashes it, serves it
    /// and posts its announcement, and answers once it serves it.
    ///
    /// It is served **only while this node runs**: from the moment it is stopped until it next
    /// runs, no member can pull it. Otherwise it is served until the message expires, it is
    /// stopped, this node leaves the room or the room ends, or after `count` fetches or `for_secs`
    /// seconds when either is not 0.
    ///
    /// The file is hashed when it is shared and read again from the same `path` each time it is
    /// served, so the caller must hand in a path that stays readable, unchanged, for the life of
    /// the share: on iOS a copy in the app's own container, not a security-scoped URL whose
    /// access ends.
    ///
    /// # Errors
    /// A path that cannot be read, a malformed id, or the node's refusal.
    #[allow(clippy::too_many_arguments)]
    pub async fn share(
        &self,
        room: String,
        path: String,
        to: Vec<String>,
        note: String,
        re: String,
        urgent: bool,
        count: u64,
        for_secs: u64,
    ) -> Result<FileShare, VoxError> {
        let draft = share_draft(&room, &path, &to, &note, &re, urgent)?;
        let node = self.node()?;
        self.on_node(async move { share_on(&mut asking(&node)?, draft, count, for_secs).await })
            .await
    }

    /// This node's shares in `room`, as [`crate::VoxClient::shares`] gives them (`vox share
    /// list`).
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn shares(&self, room: String) -> Result<Vec<FileShare>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            share_rows(&mut asking(&node)?, &Request::ShareList { channel_id }).await
        })
        .await
    }

    /// Stop this node's shares in `room` that `selector` names, as
    /// [`crate::VoxClient::share_stop`] does (`vox share stop`). Answers those stopped.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (no share matches).
    pub async fn share_stop(
        &self,
        room: String,
        selector: String,
    ) -> Result<Vec<FileShare>, VoxError> {
        let req = Request::ShareStop {
            channel_id: digest(&room, "room id")?,
            selector,
        };
        let node = self.node()?;
        self.on_node(async move { share_rows(&mut asking(&node)?, &req).await })
            .await
    }

    /// **Pull the file the message `entry` of `room` offers, now**, as [`crate::VoxClient::get`]
    /// does (`vox room get`): its SHA-256 is checked before it is kept, so nothing unverified is
    /// ever where the app looks. Returns where the verified copy is, in the node's files
    /// directory; one already pulled is not pulled again. [`VoxNode::pull_states`] says how it is
    /// going meanwhile. A share addressed to this node, or to no one, from a member it trusts is
    /// pulled by itself, as every node pulls one (F-3), and listed by [`VoxNode::pulled`].
    ///
    /// # Errors
    /// A malformed id, or why it could not be pulled, in the node's words.
    pub async fn get(&self, room: String, entry: String) -> Result<String, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let entry = digest(&entry, "message id")?;
        let node = self.node()?;
        self.on_node(async move { pull_on(&mut asking(&node)?, channel_id, entry).await })
            .await
    }

    /// Where the pulls of `room`'s file offers stand that are not done, as
    /// [`crate::VoxClient::pull_states`] gives them: being pulled, with how much has come;
    /// waiting for its sharer, tried again by itself; or asked for and failed.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn pull_states(&self, room: String) -> Result<Vec<OfferPull>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            pull_states_on(&mut asking(&node)?, &Request::PullStates { channel_id }).await
        })
        .await
    }

    /// Where the pulls of the displayed offers `entries` of `room` stand, as
    /// [`crate::VoxClient::pull_states_for`] reads them: at most 64 a call, each whole.
    ///
    /// # Errors
    /// Malformed ids, more than 64 entries, or the node's refusal.
    pub async fn pull_states_for(
        &self,
        room: String,
        entries: Vec<String>,
    ) -> Result<Vec<OfferPull>, VoxError> {
        let req = Request::PullStatesFor {
            channel_id: digest(&room, "room id")?,
            entries: offer_entries(&entries, "read at most 64 pull states at a time")?,
        };
        let node = self.node()?;
        self.on_node(async move { pull_states_on(&mut asking(&node)?, &req).await })
            .await
    }

    /// The verified copies this node holds of the displayed offers `entries` of `room`, as
    /// [`crate::VoxClient::pulled_for`] reads them: at most 64 a call.
    ///
    /// # Errors
    /// Malformed ids, or more than 64 entries.
    pub async fn pulled_for(
        &self,
        room: String,
        entries: Vec<String>,
    ) -> Result<Vec<PulledFile>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let entries = offer_entries(&entries, "read at most 64 saved copies at a time")?;
        let node = self.node()?;
        self.on_node(async move { Ok(pulled_entries(node.paths(), channel_id, &entries)) })
            .await
    }

    /// What this node pulled in `room` and verified, oldest first, each where it landed in the
    /// node's files directory, as [`crate::VoxClient::pulled`] gives it.
    ///
    /// # Errors
    /// A malformed id, or more receipts than one reply holds.
    pub async fn pulled(&self, room: String) -> Result<Vec<PulledFile>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { pulled_in(node.paths(), channel_id) })
            .await
    }
}
