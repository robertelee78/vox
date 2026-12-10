//! A node's control requests, answered inside the process that runs it (ADR-057 H-17, IO-19).
//!
//! An app that embeds the node (the iOS app's `VoxNode`) has no daemon socket, yet what a client
//! is shown of a room's Sessions (which it may see, which wait on a person, a transcript a page
//! at a time) is selected behind the node's control requests. Rather than write those rules a
//! second time, the embedded node asks itself: each connection is a socket pair whose one end is
//! served by [`serve_requests`], exactly as the daemon serves a node's socket, and whose other
//! end is an [`IpcClient`] that reads the answers as every client does.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::{serve_requests, Held, IpcClient, NodeConnector, NodeSocket};
use crate::error::Result;
use crate::hash::Digest32;
use crate::node::actor::NodeHandle;
use crate::node::paths::NodeName;

/// Opens in-process connections to one running node: the client's first connection, and any
/// the client opens again to check the node still answers or to replace a cut reader.
#[derive(Debug)]
struct InProcess {
    handle: NodeHandle,
    node: NodeName,
    /// Shared by every connection this opens, as a daemon attachment is, so a replacement
    /// connection is known to reach the same node.
    attachment: Digest32,
}

impl InProcess {
    fn open(self: &Arc<Self>) -> Result<IpcClient> {
        let (client, server) =
            tokio::net::UnixStream::pair().map_err(|e| crate::error::Error::Path {
                op: "pair a control connection in process",
                detail: e.to_string(),
            })?;
        let handle = self.handle.clone();
        tokio::spawn(async move {
            let mut held = Held::default();
            // The connection ends when the client drops its end; what ended it is the client's
            // to see, as an answer that never came.
            let _ = serve_requests(server, &handle, &mut held, None, None).await;
            held.release(&handle).await;
        });
        Ok(IpcClient {
            stream: client,
            me: self.handle.view().identity.map(|i| i.fingerprint),
            attachment: Some(self.attachment),
            path: std::path::PathBuf::new(),
            node: Some(self.node.clone()),
            notes: Vec::new(),
            broken: false,
            answer_within: None,
            session_gap_supported: None,
            connector: Some(Arc::clone(self) as Arc<dyn NodeConnector>),
        })
    }
}

impl NodeConnector for InProcess {
    fn connect<'a>(
        self: Arc<Self>,
        _at: &'a NodeSocket,
    ) -> Pin<Box<dyn Future<Output = Result<IpcClient>> + Send + 'a>> {
        Box::pin(async move { self.open() })
    }
}

/// A client of `handle`'s node served in this process: the same requests, the same selection
/// and the same answers as the node's socket on the daemon gives. Called on the node's runtime.
///
/// # Errors
/// The socket pair could not be made, or the node's identity is not a node name.
pub fn in_process(handle: &NodeHandle) -> Result<IpcClient> {
    let name = handle
        .paths()
        .profile_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    Arc::new(InProcess {
        handle: handle.clone(),
        node: NodeName::parse(name)?,
        attachment: crate::identity::rng::random_array::<32>()?,
    })
    .open()
}
