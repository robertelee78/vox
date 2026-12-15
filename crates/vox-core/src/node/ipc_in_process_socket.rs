//! Where an embedded node's own control requests are answered, as a [`NodeSocket`] (ADR-057
//! H-30): what a request that opens connections of its own (a room pause, which asks a member's
//! node over an app connection) is given in place of the daemon's socket, so it reaches the same
//! node in this process ([`super::in_process`]).

use super::{in_process, NodeSocket};
use crate::error::Result;
use crate::node::actor::NodeHandle;

/// A socket whose every connection is served by `handle`'s node in this process, with the same
/// requests and answers as the node's socket on the daemon. Called on the node's runtime.
///
/// # Errors
/// As [`in_process`].
pub fn in_process_socket(handle: &NodeHandle) -> Result<NodeSocket> {
    let first = in_process(handle)?;
    let node = first.node.clone().ok_or(crate::error::Error::MalformedIpc(
        "an in-process client names its node",
    ))?;
    Ok(NodeSocket {
        connector: first.connector.clone(),
        ..NodeSocket::one_shot(std::path::PathBuf::new(), node)
    })
}
