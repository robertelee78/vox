//! **The iPhone's one node** (ADR-057 IO-13, H-6; ADR-028 E-4): the phone holds exactly one node,
//! named by the person at first run (`iphone` unless they change it). The app asks which node its
//! directory holds to choose between making it (Welcome) and opening it after an unlock, and makes
//! it by name.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use vox_core::node::actor::Node;
use vox_core::node::api::NodeCommand;
use vox_core::node::paths::{Account, NodeName, Paths};

use crate::{failed, outcome, secret, Passphrase, VoxError, VoxNode};

/// The node `data_dir` holds, by name; none before the phone's node is made (or after it was
/// erased). A directory with a node's name but no identity in it holds none.
#[uniffi::export]
#[must_use]
pub fn node_on_disk(data_dir: String) -> Option<String> {
    let dir = PathBuf::from(data_dir);
    Account::of(Some(&dir), Some(&dir.join("config")))
        .ok()?
        .nodes_on_disk()
        .into_iter()
        .next()
        .map(|name| name.as_str().to_owned())
}

#[uniffi::export]
impl VoxNode {
    /// Make the phone's node `name` on `data_dir`, its identity under `passphrase` (empty for
    /// none), and start it as [`VoxNode::start`] does. A name breaking the node-name rules is
    /// refused in the core's words, and so is a directory that holds a node already: the phone
    /// holds one.
    ///
    /// # Errors
    /// A name that is not a node name, a node already made, an unusable directory, or an address
    /// that will not bind.
    #[uniffi::constructor]
    pub async fn make(
        data_dir: String,
        name: String,
        passphrase: Arc<Passphrase>,
        listen: String,
    ) -> Result<Arc<Self>, VoxError> {
        let name = NodeName::parse(&name).map_err(|e| failed(e.to_string()))?;
        if let Some(held) = node_on_disk(data_dir.clone()) {
            return Err(failed(format!(
                "this phone already has node {held}; it holds one node"
            )));
        }
        Self::launch(data_dir, name.as_str().to_owned(), passphrase, listen).await
    }
}

impl VoxNode {
    /// Start node `name` on `data_dir`, creating its identity under `passphrase` when it has none
    /// and unlocking it otherwise.
    pub(crate) async fn launch(
        data_dir: String,
        name: String,
        passphrase: Arc<Passphrase>,
        listen: String,
    ) -> Result<Arc<Self>, VoxError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vox-node")
            .thread_stack_size(vox_core::node::actor::NODE_THREAD_STACK)
            .enable_all()
            .build()
            .map_err(|e| failed(format!("starting the node's runtime: {e}")))?;
        let rt = runtime.handle().clone();
        let dir = PathBuf::from(&data_dir);
        let bind: std::net::SocketAddr = listen
            .parse()
            .map_err(|_| failed(format!("{listen:?} is not an address to listen on")))?;
        let node = rt
            .spawn(async move {
                let paths = Paths::resolve(&name, Some(&dir), Some(&dir.join("config")))
                    .map_err(|e| failed(format!("node directory: {e}")))?;
                let node = Node::spawn_networked(paths, bind)
                    .map_err(|e| failed(format!("starting the node: {e}")))?;
                let secret = secret(&passphrase);
                let out = if node.view().identity.is_none() {
                    node.apply(NodeCommand::CreateIdentity { passphrase: secret })
                        .await
                } else {
                    node.apply(NodeCommand::Unlock { passphrase: secret }).await
                };
                outcome("unlocking the identity", out)?;
                Ok::<_, VoxError>(node)
            })
            .await
            .map_err(|_| failed("the node's runtime stopped"))??;
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            rt,
            node,
        }))
    }
}
