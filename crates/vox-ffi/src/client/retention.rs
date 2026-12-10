//! **What a room keeps, read once** (ADR-028 R-7, F-5; ADR-031 SA-9; ADR-057 IO-21, H-31): how
//! long the room keeps its messages and its Session steps, as the node's snapshot holds the open
//! room (ADR-026 C-7). The Retention sheet opens at these values, so it never opens at one the
//! room does not keep (D14). The daemon client ([`crate::VoxClient`]) reads them over the
//! daemon's socket and the embedded node ([`crate::VoxNode`]) from itself in this process; both
//! read the answer here, into the same values.

use vox_core::hash::Digest32;
use vox_core::node::ipc::IpcClient;
use vox_core::node::snapshot::{NodeSnapshot, OpenRoomSnap};

use super::{read_interrupted, FfiStepRetention};
use crate::{failed, VoxError};

/// The node's snapshot, as it answers on `c`.
pub(crate) async fn snapshot(c: &mut IpcClient) -> Result<Vec<u8>, VoxError> {
    c.exchange(&vox_core::node::snapshot::request_body())
        .await
        .map_err(|e| read_interrupted(e, |e| format!("the vox daemon stopped answering: {e}")))
}

/// The room `channel_id` in the snapshot `reply`, `None` when it is not open, and the node's own
/// fingerprint. A room still preparing is refused in the node's words.
pub(crate) fn open_room(
    reply: &[u8],
    channel_id: Digest32,
) -> Result<(Option<OpenRoomSnap>, Option<Digest32>), VoxError> {
    let Ok(Some(snap)) = NodeSnapshot::from_bytes(reply) else {
        return Err(failed(
            "the vox daemon did not answer with the node's state",
        ));
    };
    if snap
        .rooms
        .iter()
        .any(|r| r.channel_id == channel_id && r.preparing)
    {
        return Err(failed(vox_core::node::api::Fault::RoomPreparing.explain()));
    }
    Ok((
        snap.open.into_iter().find(|o| o.channel_id == channel_id),
        snap.me,
    ))
}

/// How long `open` keeps messages here, in seconds; 0 for forever.
pub(crate) fn retention_secs(open: Option<OpenRoomSnap>) -> Result<u64, VoxError> {
    Ok(open.ok_or_else(not_open)?.retention)
}

/// The configured, capped and effective Session-step lifetime of `open`.
pub(crate) fn step_retention(open: Option<OpenRoomSnap>) -> Result<FfiStepRetention, VoxError> {
    let open = open.ok_or_else(not_open)?;
    Ok(FfiStepRetention {
        room_seconds: open.room_step_retention,
        room_cap_seconds: vox_core::node::retention::shortest(
            open.room_step_retention,
            open.room_retention,
        ),
        effective_seconds: open.step_retention,
        local_seconds: open.local_step_retention,
    })
}

/// A retention read of a room that is not open here.
pub(crate) fn not_open() -> VoxError {
    failed("the room is not open on this node")
}
