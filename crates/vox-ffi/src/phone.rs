//! **The iPhone's one node** (ADR-057 IO-13, H-6; ADR-028 E-4): the phone holds exactly one node,
//! named by the person at first run (`iphone` unless they change it). The app asks which node its
//! directory holds to choose between making it (Welcome) and opening it after an unlock, and makes
//! it by name.
//!
//! **The phone is a computer** (ADR-057 IO-17, H-36): its data directory is one Vox data root
//! with its own management identity, as a daemon's is, hosted here by the app instead of by a
//! daemon. Starting the node opens the computer first ([`ComputerHost::open`]: its one network
//! presence, and its state and vault under `.daemon/computer`), then unlocks the node, bound to
//! that presence, as the computer's selected personal node, and only then starts the computer's
//! management role and the follower that keeps the node's trust current
//! ([`ComputerHost::manage`]) and makes the node Ready as the daemon does. Stopping the node stops
//! the computer and drops it with its signer. Erasing the data directory erases the computer with
//! the node.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use vox_core::hash::Digest32;
use vox_core::nat::bootstrap::BootstrapSet;
use vox_core::node::actor::{Bind, Node, NodeConfig, NodeHandle};
use vox_core::node::api::NodeCommand;
use vox_core::node::computer::{Computer, ComputerHost};
use vox_core::node::paths::{Account, NodeName, Paths};
use vox_core::node::presence::NetPresence;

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
        // The computer is opened first: its vault is unlocked here, and the node's identity
        // only once that is done, in sequence and never alongside it (ADR-057 IO-13); the node
        // takes the computer when it is spawned. Its management role starts only once the node
        // has unlocked as the computer's personal node.
        let (computer, presence) = {
            let rt = rt.clone();
            runtime
                .spawn_blocking(move || {
                    // Unlike the daemon, the phone takes no account lock to create
                    // the directory where the shared listener keeps its first port.
                    vox_core::node::paths::create_private_dir(&account.daemon_dir())
                        .map_err(|e| e.to_string())?;
                    ComputerHost::open(&rt, &account, &computer_name, bind, |line| {
                        eprintln!("vox node: {line}");
                    })
                })
                .await
                .map_err(|_| failed("the node's runtime stopped"))?
                .map_err(failed)?
        };
        let started = {
            let name = name.clone();
            let rt = rt.clone();
            runtime
                .spawn(async move {
                    let paths =
                        Paths::resolve(name.as_str(), Some(&dir), Some(&dir.join("config")))
                            .map_err(|e| failed(format!("node directory: {e}")))?;
                    let mut cfg = NodeConfig::new().bind(Bind::Shared(Arc::clone(&presence)));
                    cfg.computer = Some(Arc::clone(&computer));
                    let node = Node::spawn_config(paths, cfg)
                        .map_err(|e| failed(format!("starting the node: {e}")))?;
                    let host = ready(&rt, &computer, &presence, &name, &node, &passphrase).await;
                    match host {
                        Ok(host) => Ok((node, host)),
                        Err(e) => {
                            let _ = node.apply(NodeCommand::Shutdown).await;
                            Err(e)
                        }
                    }
                })
                .await
                .map_err(|_| failed("the node's runtime stopped"))
                .flatten()
        };
        // A start that failed leaves nothing running: the runtime dropped here takes every task
        // with it. The computer's state stays on disk as it was opened (or made, with its name),
        // for the next start.
        let (node, computer) = started?;
        Ok(Arc::new(Self {
            runtime: Mutex::new(Some(runtime)),
            rt,
            node: Mutex::new(Some(node)),
            name,
            computer: Mutex::new(Some(computer)),
            gate: Arc::default(),
            closing: std::sync::atomic::AtomicBool::new(false),
            stopping: tokio::sync::Mutex::new(()),
            dropped: Arc::new(tokio::sync::watch::Sender::new(false)),
        }))
    }
}

/// Unlock `node` (making its identity under `passphrase` when it has none) as the computer's
/// personal node, then start the computer's management role and make the node Ready as the
/// daemon does ([`ComputerHost::publish`], [`ComputerHost::settle`]).
///
/// The node is the computer's personal node before the management role starts and before it is
/// Ready: chosen before its unlock when its identity is known, else (a node made now) right after
/// it is made. Without it computer policy would count it an agent node that a personal node may
/// drive (ADR-057 IO-17; ADR-038 FX-3).
async fn ready(
    rt: &tokio::runtime::Handle,
    computer: &Arc<Computer>,
    presence: &Arc<NetPresence>,
    name: &NodeName,
    node: &NodeHandle,
    passphrase: &Passphrase,
) -> Result<ComputerHost, VoxError> {
    let personal = |identity: Digest32| {
        if computer.selected() == Some(identity) {
            return Ok(());
        }
        computer
            .select_personal(Some(identity), name.as_str())
            .map_err(|e| failed(e.to_string()))
    };
    let known = node.view().identity.map(|i| i.fingerprint);
    let chosen = known.map(personal);
    let secret = secret(passphrase);
    let out = if known.is_none() {
        node.apply(NodeCommand::CreateIdentity { passphrase: secret })
            .await
    } else {
        node.apply(NodeCommand::Unlock { passphrase: secret }).await
    };
    outcome("unlocking the identity", out)?;
    let (deadline, identity) = node
        .startup_computer_boundary()
        .ok_or_else(|| failed("its successful startup exposed no computer-trust boundary"))?;
    // A grouped computer chooses only a node whose management binding it holds: one that was
    // Ready under it before. Chosen before the unlock when it could be, now otherwise.
    if !matches!(chosen, Some(Ok(()))) || known != Some(identity) {
        personal(identity)?;
    }
    let host = ComputerHost::manage(rt, Arc::clone(computer), presence, BootstrapSet::new())
        .map_err(failed)?;
    loop {
        if host
            .publish(name, node, identity, || {
                Ok::<(), std::convert::Infallible>(())
            })
            .is_some()
        {
            break;
        }
        if let Err(why) = host.settle(node, deadline).await {
            host.stop();
            return Err(failed(why));
        }
    }
    host.roster_moved();
    Ok(host)
}
