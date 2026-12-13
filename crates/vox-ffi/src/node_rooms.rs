//! **The embedded node's Room menu** (ADR-057 IO-21, H-30): every action of the Mac's Room menu,
//! for the iPhone's node. It creates a room with the anchors the person gives (none is a whole
//! choice, IO-4) and previews and copies its link; renames it; sets its retention, admins and
//! anchors; pauses and resumes a member (pausing is driving, ADR-033 PA-3); removes or readmits a
//! member (ADR-007 G-28–G-31); leaves it (ADR-023 RL-8.1, RL-8.1a; ADR-052 RG-14) and ends it for
//! everyone. An anchor is given in the field, as `fingerprint@address` or a host and port, and
//! resolved as the daemon resolves its field; nothing here searches for one (IO-14).
//!
//! Each action is the one [`crate::VoxClient`] takes ([`crate::client::room_menu`]): the node
//! answers it in this process ([`vox_core::node::ipc::in_process`]) as it answers the daemon's
//! socket, so who may do what, and the words a refusal is given in, are the daemon's.

use std::sync::Arc;

use vox_core::node::actor::NodeHandle;
use vox_core::node::ipc::{IpcClient, NodeSocket};
use vox_core::node::link::b32_encode;

use crate::client::{
    member_observation_of, retention, room_menu, snap_on, AnchorSummary, FfiOwnRetention,
    FfiStepRetention, Passphrase, RoomAdmins, RoomAnchorConfiguration, RoomAnchorEndpoint,
    RoomLink, RoomLinkPreview, RoomMemberObservation, RoomPauseContinuation, RoomPausePage,
    RoomPauseSelection, RoomPauseState,
};
use crate::{digest, failed, input_fingerprint, VoxError, VoxNode};

/// A connection to `node`'s control requests, answered in this process.
fn asking(node: &NodeHandle) -> Result<IpcClient, VoxError> {
    vox_core::node::ipc::in_process(node).map_err(|e| failed(e.to_string()))
}

/// Where a request that opens connections of its own reaches `node`, in this process.
fn socket(node: &NodeHandle) -> Result<NodeSocket, VoxError> {
    vox_core::node::ipc::in_process_socket(node).map_err(|e| failed(e.to_string()))
}

/// A room this node left, or is leaving: what Erase This Phone's Node (ADR-057 IO-24) tells a
/// person of each room before it deletes the node.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RoomDeparture {
    /// The room's id, base32.
    pub room: String,
    /// This device's name for it; empty when it has none.
    pub name: String,
    /// Why the node did not leave it, in its words; none when it did.
    pub refused: Option<String>,
    /// The departure waits for a member to take it (ADR-023 RL-8.1a): no member has been told yet.
    /// False once one has, or when there was none to tell.
    pub waiting: bool,
}

#[uniffi::export]
impl VoxNode {
    /// Resolve what a person typed in an anchor field: `fingerprint@address`, checked as input
    /// and authenticated when the room dials it, or a host and port, whose every advertised
    /// anchor is proved at that address. Nothing is saved; nothing is searched for (IO-14).
    ///
    /// # Errors
    /// Malformed input, or no anchor resolved or verified for it, in words.
    pub async fn resolve_anchor_endpoints(
        &self,
        input: String,
    ) -> Result<Vec<RoomAnchorEndpoint>, VoxError> {
        let node = self.node()?;
        self.on_node(async move {
            let anchors = node.resolve_anchor_choices(&input).await.map_err(failed)?;
            Ok(crate::client::anchor_endpoints(&anchors))
        })
        .await
    }

    /// Exactly the routes the link of a room created now with `anchors` would carry: the
    /// room's anchors and this node's own direct route. Nothing is created or dialled.
    ///
    /// # Errors
    /// An anchor that is not a resolved one, or the node's refusal.
    pub async fn preview_room_link(
        &self,
        anchors: Vec<RoomAnchorEndpoint>,
    ) -> Result<RoomLinkPreview, VoxError> {
        let anchors = crate::client::pinned_anchor_set(anchors)?;
        let node = self.node()?;
        let me = self.me()?;
        self.on_node(async move { room_menu::link_preview(&mut asking(&node)?, anchors, me).await })
            .await
    }

    /// Create a room named `name` whose anchors are `anchors`, the resolved ones the person
    /// kept (none is a whole choice: IO-4); its id. Its link names them.
    ///
    /// # Errors
    /// An anchor that is not a resolved one, or the node's refusal.
    pub async fn create_room_with_anchors(
        &self,
        name: String,
        passphrase: Arc<Passphrase>,
        anchors: Vec<RoomAnchorEndpoint>,
    ) -> Result<String, VoxError> {
        let anchors = crate::client::pinned_anchor_set(anchors)?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::create(&mut asking(&node)?, name, &passphrase, anchors).await
        })
        .await
    }

    /// The room's link, for someone else to join with, and what it carries.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (a closed room, or no address to put in it).
    pub async fn link(&self, room: String) -> Result<RoomLink, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { room_menu::link(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// Give the room a new name, for every member (ADR-028 R-1): its creator or an admin only.
    /// Returns the exact entry appended for it.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal in its own words.
    pub async fn rename_room(&self, room: String, name: String) -> Result<String, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { room_menu::rename(&mut asking(&node)?, channel_id, name).await })
            .await
    }

    /// Keep the room's message bodies for `ttl_secs` seconds (0: forever). `None` when the room's
    /// rule was set (its creator or an admin); else the node set only this member's own shorter
    /// rule, and what it came to.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn set_retention(
        &self,
        room: String,
        ttl_secs: u64,
    ) -> Result<Option<FfiOwnRetention>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::set_retention(&mut asking(&node)?, channel_id, ttl_secs).await
        })
        .await
    }

    /// Set the room's Session-step lifetime, or this member's shorter one: what it came to, as
    /// [`Self::set_retention`].
    ///
    /// # Errors
    /// A malformed id, a choice above the room cap by a member, or the node's refusal.
    pub async fn set_step_retention(
        &self,
        room: String,
        seconds: u64,
    ) -> Result<Option<FfiOwnRetention>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::set_step_retention(&mut asking(&node)?, channel_id, seconds).await
        })
        .await
    }

    /// How long the room keeps messages here, in seconds; 0 for forever (ADR-028 R-7, F-5): what
    /// the Retention sheet opens at, as the daemon client reads it (ADR-057 H-31).
    ///
    /// # Errors
    /// A malformed id, the room preparing or not open.
    pub async fn retention_secs(&self, room: String) -> Result<u64, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            retention::retention_secs(snap_on(&mut asking(&node)?, channel_id).await?.0)
        })
        .await
    }

    /// The room's configured, capped and effective Session-step lifetime, as the daemon client
    /// reads it (ADR-031 SA-9; ADR-057 H-31).
    ///
    /// # Errors
    /// A malformed id, the room preparing or not open.
    pub async fn step_retention(&self, room: String) -> Result<FfiStepRetention, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            retention::step_retention(snap_on(&mut asking(&node)?, channel_id).await?.0)
        })
        .await
    }

    /// The room's roster with this node's names for its members, whose room consent for this
    /// node is observed, and their key status, from one room publication, as
    /// [`crate::VoxClient::room_member_observation`] reads it: what Room details shows of each
    /// member, by the person's alias, with its trust both ways (ADR-028 K-3, L-4; ADR-057 H-31).
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn room_member_observation(
        &self,
        room: String,
    ) -> Result<RoomMemberObservation, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { member_observation_of(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// Make `member` an admin of `room`, or (`admin` false) take it back; its creator only.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn set_admin(
        &self,
        room: String,
        member: String,
        admin: bool,
    ) -> Result<(), VoxError> {
        let (channel_id, member) = (digest(&room, "room id")?, input_fingerprint(&member)?);
        let node = self.node()?;
        self.on_node(async move {
            room_menu::set_admin(&mut asking(&node)?, channel_id, member, admin).await
        })
        .await
    }

    /// One page of `room`'s admins, its creator first, after the admin `after`.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal (the room not open).
    pub async fn admins_page(
        &self,
        room: String,
        after: Option<String>,
        revision: Option<u64>,
    ) -> Result<RoomAdmins, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let after = after.map(|v| digest(&v, "admin cursor")).transpose()?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::admins_page(&mut asking(&node)?, channel_id, after, revision).await
        })
        .await
    }

    /// The room's own signed anchors, as this node holds them.
    ///
    /// # Errors
    /// A malformed id, a closed room, or room anchors not read yet.
    pub async fn room_anchor_configuration(
        &self,
        room: String,
    ) -> Result<RoomAnchorConfiguration, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let me = self.me()?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::anchor_configuration(&mut asking(&node)?, channel_id, me).await
        })
        .await
    }

    /// This node's own observation of each anchor it has dialled, as the daemon's anchor list
    /// gives it for a machine ([`crate::VoxClient::anchors`]), with the same reach words: a phone
    /// is one machine with one node, so its sources are this node's. Room Anchors (S31) shows each
    /// room anchor's "Identity reach across this machine's sources".
    ///
    /// # Errors
    /// The node is not running.
    pub fn anchor_reach(&self) -> Result<Vec<AnchorSummary>, VoxError> {
        let reach = self.node()?.view().anchor_reach;
        Ok(reach
            .into_iter()
            .map(|(fingerprint, reach)| {
                AnchorSummary::from(vox_core::node::daemonipc::AnchorInfo {
                    fingerprint,
                    addresses: Vec::new(),
                    sources: Vec::new(),
                    reach: Some(reach),
                })
            })
            .collect())
    }

    /// Add a pinned `fingerprint@address` (one [`VoxNode::resolve_anchor_endpoints`] gave, or
    /// one the person typed) to the room's anchors; its creator or an admin only.
    ///
    /// # Errors
    /// Malformed input, a closed room, or the node's refusal.
    pub async fn add_room_anchor_pinned(&self, room: String, spec: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::add_anchor_pinned(&mut asking(&node)?, channel_id, spec).await
        })
        .await
    }

    /// Remove the anchor `fingerprint` from the room's anchors; its creator or an admin only.
    ///
    /// # Errors
    /// A malformed id or fingerprint, a closed room, or the node's refusal.
    pub async fn remove_room_anchor(
        &self,
        room: String,
        fingerprint: String,
    ) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let remove = input_fingerprint(&fingerprint)?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::remove_anchor(&mut asking(&node)?, channel_id, remove).await
        })
        .await
    }

    /// Remove `member` from the room (ADR-007 G-28): its creator or an admin only. Other
    /// members learn of it as the room syncs.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn remove_room_member(&self, room: String, member: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let member = digest(&member, "member fingerprint")?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::remove_member(&mut asking(&node)?, channel_id, member).await
        })
        .await
    }

    /// Readmit the removed `member` (ADR-007 G-30): the room's creator only. This does not itself
    /// grant access.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn readmit_room_member(&self, room: String, member: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let member = digest(&member, "member fingerprint")?;
        let node = self.node()?;
        self.on_node(async move {
            room_menu::readmit_member(&mut asking(&node)?, channel_id, member).await
        })
        .await
    }

    /// Capture the room's current roster for a pause or resume (ADR-033 PA-1).
    ///
    /// # Errors
    /// A malformed id, or the room or its roster unavailable or changing during the capture.
    pub async fn room_pause_capture(
        &self,
        room: String,
    ) -> Result<Arc<RoomPauseSelection>, VoxError> {
        let room = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            let selected = vox_core::node::room_pause::capture(&socket(&node)?, room)
                .await
                .map_err(failed)?;
            Ok(room_menu::pause_selection(selected, Arc::new(())))
        })
        .await
    }

    /// The captured `member`'s saved pause state, read without changing it. A failure is not
    /// Resume.
    ///
    /// # Errors
    /// A member not in the capture, or the member's node could not be read.
    pub async fn room_pause_status(
        &self,
        capture: Arc<RoomPauseSelection>,
        member: String,
    ) -> Result<RoomPauseState, VoxError> {
        let peer = room_menu::pause_target(&capture, &member)?;
        let node = self.node()?;
        self.on_node(async move { room_menu::pause_status(&socket(&node)?, &capture, peer).await })
            .await
    }

    /// Pause (`paused`) or resume the captured `member`: it applies only to a node that trusts
    /// this one with drive (PA-3), which refuses otherwise. Returns one interruption page; drain
    /// `next` in the same action.
    ///
    /// # Errors
    /// A malformed target, or a continuation of another selection. A page that was not confirmed
    /// says whether it was refused, not sent, or is unknown.
    pub async fn room_pause_change(
        &self,
        capture: Arc<RoomPauseSelection>,
        member: String,
        paused: bool,
        next: Option<Arc<RoomPauseContinuation>>,
    ) -> Result<RoomPausePage, VoxError> {
        let peer = input_fingerprint(&member)?;
        let continuation = room_menu::pause_continuation(&capture, peer, paused, next)?;
        let node = self.node()?;
        self.on_node(async move {
            Ok(room_menu::pause_change(&socket(&node)?, capture, peer, paused, continuation).await)
        })
        .await
    }

    /// Leave the room, as an ordinary leave does (ADR-023 RL-8.1, RL-8.1a): it is gone from this
    /// node at once, and the other members are told as they are reached
    /// ([`VoxNode::leaving_rooms`] names it until one has been).
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn leave(&self, room: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { room_menu::leave(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// End the room for everyone: its creator or an admin only.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn end(&self, room: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move { room_menu::end(&mut asking(&node)?, channel_id).await })
            .await
    }

    /// Leave every room this node holds, each as [`VoxNode::leave`] does, and say of each whether
    /// its departure still waits for a member (ADR-057 IO-24): what Erase This Phone's Node does
    /// before it deletes the node. A room not left says why, and the others are left all the same.
    ///
    /// # Errors
    /// The node could not be asked.
    pub async fn leave_every_room(&self) -> Result<Vec<RoomDeparture>, VoxError> {
        let node = self.node()?;
        self.on_node(async move {
            let mut asked = asking(&node)?;
            let mut left = Vec::new();
            for room in node.view().channels {
                let refused = room_menu::leave(&mut asked, room.channel_id)
                    .await
                    .err()
                    .map(|e| e.to_string());
                left.push(RoomDeparture {
                    room: b32_encode(&room.channel_id),
                    name: room.name.unwrap_or_default(),
                    refused,
                    waiting: false,
                });
            }
            let leaving = node.view().leaving;
            for room in &mut left {
                room.waiting = room.refused.is_none()
                    && leaving
                        .iter()
                        .any(|l| b32_encode(&l.channel_id) == room.room);
            }
            Ok(left)
        })
        .await
    }

    /// The rooms this node left whose departure no member has taken yet (ADR-023 RL-8.1a): held
    /// hidden until one has, then deleted. What `vox status` names as leaving.
    #[must_use]
    pub fn leaving_rooms(&self) -> Vec<RoomDeparture> {
        self.node()
            .map(|node| node.view().leaving)
            .unwrap_or_default()
            .into_iter()
            .map(|room| RoomDeparture {
                room: b32_encode(&room.channel_id),
                name: room.name.unwrap_or_default(),
                refused: None,
                waiting: true,
            })
            .collect()
    }
}

impl VoxNode {
    /// This node's identity fingerprint.
    fn me(&self) -> Result<vox_core::hash::Digest32, VoxError> {
        self.node()?
            .view()
            .identity
            .map(|i| i.fingerprint)
            .ok_or_else(|| failed("this node has no identity"))
    }
}
