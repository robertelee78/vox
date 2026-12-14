//! **What a room keeps, read once** (ADR-028 R-7, F-5; ADR-031 SA-9; ADR-057 IO-21, H-31): how
//! long the room keeps its messages and its Session steps, as the node's snapshot holds the open
//! room (ADR-026 C-7; [`super::snap_on`]). The Retention sheet opens at these values, so it never
//! opens at one the room does not keep (D14). The daemon client ([`crate::VoxClient`]) reads the
//! snapshot over the daemon's socket and the embedded node ([`crate::VoxNode`]) from itself in
//! this process; both take these values from it here.

use vox_core::node::snapshot::OpenRoomSnap;

use super::FfiStepRetention;
use crate::{failed, VoxError};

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
