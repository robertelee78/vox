//! **The iPhone's one node** (ADR-057 IO-13, H-6; ADR-028 E-4): the phone holds exactly one node,
//! named by the person at first run (`iphone` unless they change it). The app asks which node its
//! directory holds to choose between making it (Welcome) and opening it after an unlock, and makes
//! it by name.
//!
//! **The phone is a computer** (ADR-057 IO-17, H-36): its data directory is one Vox data root
//! with its own management identity, as a daemon's is, hosted here by the app instead of by a
//! daemon. Starting the node starts the computer first ([`ComputerHost::start`]: its one network
//! presence, its state and vault under `.daemon/computer`, its management role and the follower
//! that keeps its node's trust current), then unlocks the node bound to that presence and makes
//! it Ready as the daemon does, and keeps it the computer's selected personal node. Stopping the
//! node stops the computer and drops it with its signer. Erasing the data directory erases the
//! computer with the node.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use vox_core::nat::bootstrap::BootstrapSet;
use vox_core::node::actor::{Bind, Node, NodeConfig, NodeHandle};
use vox_core::node::api::NodeCommand;
use vox_core::node::computer::ComputerHost;
use vox_core::node::link::b32_encode;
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
    /// none), and start it as [`VoxNode::start`] does, `computer_name` naming this phone's
    /// computer. A name breaking the node-name rules is refused in the core's words, and so is a
    /// directory that holds a node already: the phone holds one.
    ///
    /// # Errors
    /// A name that is not a node name, a node already made, an unusable directory, or an address
    /// that will not bind.
    #[uniffi::constructor]
    pub async fn make(
        data_dir: String,
        name: String,
        computer_name: String,
        passphrase: Arc<Passphrase>,
        listen: String,
    ) -> Result<Arc<Self>, VoxError> {
        let name = NodeName::parse(&name).map_err(|e| failed(e.to_string()))?;
        if let Some(held) = node_on_disk(data_dir.clone()) {
            return Err(failed(format!(
                "this phone already has node {held}; it holds one node"
            )));
        }
        Self::launch(data_dir, name, computer_name, passphrase, listen).await
    }
}

impl VoxNode {
    /// Start node `name` on `data_dir`, creating its identity under `passphrase` when it has none
    /// and unlocking it otherwise, as this data root's computer's one node. The computer is named
    /// `computer_name` when this start creates it, and keeps its name after.
    pub(crate) async fn launch(
        data_dir: String,
        name: NodeName,
        computer_name: String,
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
        let account = Account::of(Some(&dir), Some(&dir.join("config")))
            .map_err(|e| failed(format!("node directory: {e}")))?;
        // The computer first: its vault is unlocked here, and the node's identity only once that
        // is done, in sequence and never alongside it (ADR-057 IO-13). The node takes the
        // computer when it is spawned, and its unlock reads the computer's trust.
        let (computer, presence) = {
            let rt = rt.clone();
            runtime
                .spawn_blocking(move || {
                    ComputerHost::start(
                        &rt,
                        &account,
                        &computer_name,
                        bind,
                        BootstrapSet::new(),
                        |line| eprintln!("vox node: {line}"),
                    )
                })
                .await
                .map_err(|_| failed("the node's runtime stopped"))?
                .map_err(failed)?
        };
        let started = {
            let computer = computer.clone();
            let name = name.clone();
            rt.spawn(async move {
                let paths = Paths::resolve(name.as_str(), Some(&dir), Some(&dir.join("config")))
                    .map_err(|e| failed(format!("node directory: {e}")))?;
                let mut cfg = NodeConfig::new().bind(Bind::Shared(presence));
                cfg.computer = Some(Arc::clone(&computer.management().computer));
                let node = Node::spawn_config(paths, cfg)
                    .map_err(|e| failed(format!("starting the node: {e}")))?;
                let ready = ready(&computer, &name, &node, &passphrase).await;
                if ready.is_err() {
                    computer.detached(&name);
                    let _ = node.apply(NodeCommand::Shutdown).await;
                }
                ready.map(|()| node)
            })
            .await
            .map_err(|_| failed("the node's runtime stopped"))
            .flatten()
        };
        let node = match started {
            Ok(node) => node,
            Err(e) => {
                // Nothing of the computer outlives a start that failed: its follower ends, and
                // the runtime dropped here takes its management role and signer with it.
                computer.stop();
                return Err(e);
            }
        };
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            rt,
            node,
            name,
            computer: Mutex::new(Some(computer)),
        }))
    }
}

/// Unlock `node` (making its identity under `passphrase` when it has none) and make it Ready as
/// the computer's personal node: the Ready step the daemon takes ([`ComputerHost::publish`],
/// [`ComputerHost::settle`]), then, unless it is already, the computer's selection of it, without
/// which computer policy would count it an agent node that a personal node may drive (ADR-057
/// IO-17; ADR-038 FX-3).
async fn ready(
    computer: &ComputerHost,
    name: &NodeName,
    node: &NodeHandle,
    passphrase: &Passphrase,
) -> Result<(), VoxError> {
    let secret = secret(passphrase);
    let out = if node.view().identity.is_none() {
        node.apply(NodeCommand::CreateIdentity { passphrase: secret })
            .await
    } else {
        node.apply(NodeCommand::Unlock { passphrase: secret }).await
    };
    outcome("unlocking the identity", out)?;
    let (deadline, identity) = node
        .startup_computer_boundary()
        .ok_or_else(|| failed("its successful startup exposed no computer-trust boundary"))?;
    while computer
        .publish(name, node, identity, || {
            Ok::<(), std::convert::Infallible>(())
        })
        .is_none()
    {
        computer.settle(node, deadline).await.map_err(failed)?;
    }
    computer.roster_moved();
    let selected = computer
        .management()
        .status()
        .map_err(|e| failed(e.to_string()))?
        .selected_node;
    if selected != Some(b32_encode(&identity)) {
        computer
            .select_personal(name.as_str())
            .await
            .map_err(failed)?;
    }
    Ok(())
}
