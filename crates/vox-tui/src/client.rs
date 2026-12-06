//! Every verb is a client of the account's daemon (ADR-026 §4, §5).
//!
//! No verb hosts a node of its own or opens an endpoint of its own (S-3): each resolves the node it
//! acts as (C-3), reaches the daemon's one socket (C-1), and names that node once per connection
//! with a `Use` (C-2).
//!
//! - A **one-shot verb** (`room`, `status`, `share`, `app`, `service`, `trust`, `tunnel close`)
//!   never attaches: its node must be attached already, and the daemon's refusal says how to
//!   attach it (L-2).
//! - A **verb that holds a session** (`serve`, `connect`, `up`, `forward`, `lan up`) starts the
//!   daemon if none answers (S-2), attaches its node implicitly with the passphrase it resolves
//!   here (C-6), and holds it for as long as its first connection is open (L-3, L-7). When the
//!   daemon goes, that connection closes, and the verb exits non-zero saying so.
//! - **Identity creation** stays in the client (C-5): `vox serve`, `vox connect`, `vox id` and
//!   `vox node create` write a new node's files here, then attach it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use vox_core::error::Error;
use vox_core::hash::Digest32;
use vox_core::nat::bootstrap::BootstrapSet;
use vox_core::node::daemonipc::{
    AttachMode, DaemonFrame, DaemonRequest, KeepSource, NodeInfo, NodeState, Refusal, UseNode,
};
use vox_core::node::ipc::{Frame, IpcClient, NodeSocket};
use vox_core::node::link::{merge_anchor_spec, merge_machine_anchors};
use vox_core::node::paths::{Account, NodeName, Paths, DEFAULT_PROFILE};
use zeroize::Zeroizing;

use crate::account_client::AccountClient;
use crate::app::AppError;

/// The default bind address: every interface, kernel-chosen port. The bound address is not what
/// peers are told to dial (see [`NodeArgs::listen`]), so binding broadly is right.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:0";

/// Which node a verb acts as, and the account it belongs to.
#[derive(Args, Debug, Clone)]
pub struct NodeArgs {
    /// The node to act as: its local name, or fp: followed by its full fingerprint for
    /// node-scoped CLI verbs (attached nodes only). TUI/anchor/node management use local names.
    /// Without it: the only attached node, else the only node on disk.
    #[arg(long, env = "VOX_NODE")]
    pub node: Option<String>,
    /// Data directory root (holds `nodes/<name>/` and the daemon's `.daemon/`).
    #[arg(long, env = "VOX_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Config directory.
    #[arg(long, env = "VOX_CONFIG_DIR")]
    pub config_dir: Option<PathBuf>,
    /// Address the daemon binds for peer connections (`ip:port`; port 0 picks one), used only
    /// when this command starts the daemon. A daemon already running listens where
    /// it does, and is used.
    ///
    /// This is only where the socket binds. What a node *advertises* is worked out separately by
    /// the reachability ladder — its routable address, a gateway-mapped address when one can be had,
    /// and loopback — so the wildcard default is correct and needs no configuration.
    #[arg(long, env = "VOX_LISTEN", default_value = DEFAULT_LISTEN)]
    pub listen: SocketAddr,
    /// Optional. An anchor bridges hosts that cannot otherwise reach each other, typically
    /// both behind NAT; peers that can reach each other directly need none. Given as
    /// `<fingerprint>@<multiaddr>` (repeatable; `VOX_ANCHORS` takes a comma-separated list).
    #[arg(long = "anchor", env = "VOX_ANCHORS", value_delimiter = ',')]
    pub anchors: Vec<String>,
}

impl NodeArgs {
    /// The account these flags name, not created.
    ///
    /// # Errors
    /// If neither a flag, the env vars nor `HOME` names a directory.
    pub fn account(&self) -> vox_core::error::Result<Account> {
        let account = Account::of(self.data_dir.as_deref(), self.config_dir.as_deref())?;
        // **A data root not in v0.3.0's layout is refused before any node is resolved** (#423):
        // every client entry point comes through here, and nothing is written before it.
        vox_core::node::layout::refuse_old_layout(&account)?;
        Ok(account)
    }

    /// Resolve the node (C-3) for a verb that does not create an identity, and its paths.
    ///
    /// # Errors
    /// No node can be chosen (the error lists the choices), or its paths cannot be made.
    pub fn paths(&self) -> vox_core::error::Result<Paths> {
        self.paths_for(false)
    }

    /// [`Self::paths`] for a verb that creates an identity when there is none (`serve`,
    /// `connect`, `id`, the TUI): with no node at all on disk it is `default` (C-3, step 4).
    ///
    /// # Errors
    /// As [`Self::paths`].
    pub fn paths_creating(&self) -> vox_core::error::Result<Paths> {
        self.paths_for(true)
    }

    fn paths_for(&self, creates: bool) -> vox_core::error::Result<Paths> {
        let account = self.account()?;
        if let Some(identity) = selected_fingerprint(self.node.as_deref())? {
            let name = attached_identity(&account, identity)?;
            let mut paths = account.node_paths_as_they_are(&name);
            paths.expected_identity = Some(identity);
            return Ok(paths);
        }
        let name = resolve_node(self.node.as_deref(), &account, creates)?;
        Paths::resolve(
            name.as_str(),
            self.data_dir.as_deref(),
            self.config_dir.as_deref(),
        )
    }

    /// The configured anchors, parsed and merged by identity.
    ///
    /// **An anchors file that names no usable anchor stops nothing**. Each skipped
    /// line is said, then that the file names none, and the verb carries on with what is usable
    /// (perhaps nothing): an anchor only bridges hosts that cannot otherwise reach each other,
    /// so a peer this node can reach directly needs none, and a verb that does need
    /// one fails where it needs it, saying what it tried. V210-75 refused such a file for every
    /// verb that starts a node, which stopped `vox connect` to a directly reachable host.
    ///
    /// # Errors
    /// A malformed `--anchor`, or a node path that cannot be resolved.
    pub fn anchor_set(&self) -> vox_core::error::Result<BootstrapSet> {
        let (set, unusable) = self.anchor_set_lenient()?;
        if let Some(e) = unusable {
            eprintln!("vox: {e}; carrying on with no anchor");
        }
        Ok(set)
    }

    /// [`Self::anchor_set`], with the note that the anchors file names no usable anchor returned
    /// rather than said, for `vox node`, which words it as an anchor running with none of its own.
    ///
    /// # Errors
    /// As [`Self::anchor_set`].
    pub fn anchor_set_lenient(
        &self,
    ) -> vox_core::error::Result<(BootstrapSet, Option<vox_core::error::Error>)> {
        self.anchor_set_lenient_at(&self.paths()?)
    }

    /// [`Self::anchor_set_lenient`] for the node at `paths`, already resolved: `vox node`'s,
    /// which on an empty data root is made, where [`Self::paths`] would refuse to choose one.
    ///
    /// # Errors
    /// As [`Self::anchor_set`].
    pub fn anchor_set_lenient_at(
        &self,
        paths: &Paths,
    ) -> vox_core::error::Result<(BootstrapSet, Option<vox_core::error::Error>)> {
        let mut set = BootstrapSet::new();
        // The machine's manual anchors first, then `--anchor` on top. Both
        // merge into one set rather than one replacing the other: an anchor is additive — more
        // introducers is strictly better reachability — and a person who adds one on the command
        // line almost never means "and forget the one I configured". Legacy inputs remain
        // readable until the upgrade consolidates them. A line that cannot be used is skipped
        // and said, and the others still count.
        let files = paths
            .account()
            .anchor_input_files()
            .iter()
            .map(|file| file.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let skipped = merge_machine_anchors(&mut set, &paths.account())?;
        for line in &skipped {
            eprintln!("vox: {line}");
        }
        // **A file that names nothing usable is not an empty file** (V210-75): with no
        // `--anchor` either, the verb starts with no anchor at all, and says so.
        let unusable = (set.is_empty()
            && !skipped.is_empty()
            && self.anchors.iter().all(|a| a.trim().is_empty()))
        .then_some(vox_core::error::Error::AnchorsFileUnusable {
            path: files,
            skipped: skipped.len(),
        });
        for spec in &self.anchors {
            if spec.trim().is_empty() {
                continue;
            }
            merge_anchor_spec(&mut set, spec)?;
        }
        Ok((set, unusable))
    }

    /// `--anchor` as given, for a `Use` that may attach the node (the daemon parses them).
    #[must_use]
    pub fn anchor_specs(&self) -> Vec<String> {
        self.anchors
            .iter()
            .filter(|a| !a.trim().is_empty())
            .cloned()
            .collect()
    }
}

/// The node a verb acts as, in order: the one it names; else the only attached
/// node; else the only node on disk; else `default`, when the data root has no node at all and
/// the verb creates an identity; else a refusal listing the nodes.
///
/// # Errors
/// A name that is not a node's name, or no node can be chosen.
pub fn resolve_node(
    named: Option<&str>,
    account: &Account,
    creates: bool,
) -> vox_core::error::Result<NodeName> {
    if let Some(name) = named.map(str::trim).filter(|n| !n.is_empty()) {
        if name.starts_with("fp:") {
            return Err(Error::NoNodeChosen(
                "fingerprint selectors are for node-scoped CLI verbs; use the local node name for the interactive TUI".into(),
            ));
        }
        return NodeName::parse(name);
    }
    // An anchor's headless node is no person's or agent's: it holds no room and reads nothing, so
    // a verb acting as a node never picks it unnamed (ADR-026 N-5).
    let person = |n: &NodeName| !is_headless(account, n);
    let attached: Vec<NodeName> = attached_now(account).into_iter().filter(person).collect();
    if let [only] = attached.as_slice() {
        return Ok(only.clone());
    }
    let on_disk: Vec<NodeName> = account.nodes_on_disk().into_iter().filter(person).collect();
    match on_disk.as_slice() {
        [only] => Ok(only.clone()),
        [] if creates => NodeName::parse(DEFAULT_PROFILE),
        [] => Err(Error::NoNodeChosen(format!(
            "there is no node in {} yet; make one with vox node create and a name for it",
            account.data_root.display()
        ))),
        many => Err(Error::NoNodeChosen(format!(
            "this data root holds several nodes ({}); name one with --node or VOX_NODE",
            many.iter()
                .map(NodeName::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn attached_identity(account: &Account, identity: Digest32) -> vox_core::error::Result<NodeName> {
    let matches: Vec<_> =
        vox_core::node::daemonipc::attached_node_infos(&account.socket(), Duration::from_secs(2))
            .into_iter()
            .filter(|n| n.fingerprint == Some(identity))
            .collect();
    match matches.as_slice() {
            [only] => Ok(only.name.clone()),
            [] => Err(Error::NoNodeChosen(
                "the daemon did not provide an attached node matching that fingerprint; run this command on its owning computer while that node is Ready".into(),
            )),
            _ => Err(Error::NoNodeChosen(
                "more than one attached node has that fingerprint; choose its exact local name with --node".into(),
            )),
        }
}

// A prefix distinguishes fingerprints from legal local names that happen to be 52 characters.
fn selected_fingerprint(named: Option<&str>) -> vox_core::error::Result<Option<Digest32>> {
    named
        .and_then(|n| n.trim().strip_prefix("fp:"))
        .map(|fp| {
            vox_core::node::link::fingerprint_input(fp, "--node fp: requires a full fingerprint")
                .map_err(|_| {
                    Error::NoNodeChosen(
                        "--node fp: requires a full 52-character fingerprint".into(),
                    )
                })
        })
        .transpose()
}

/// Whether `node` is headless: a key file and no vault, an anchor's.
fn is_headless(account: &Account, node: &NodeName) -> bool {
    let dir = account.node_dir(node);
    !dir.join(vox_core::node::paths::VAULT_FILE).is_file()
        && dir.join(vox_core::node::headless::IDENTITY_FILE).is_file()
}

/// The node `vox node` runs as an anchor (ADR-026 N-5, C-3 for an anchor): the one named; else the
/// only headless node on disk, the one an earlier `vox node` made; else the only node on disk
/// (whose anchor key is then `<name>-anchor`, beside a vault); else `default` on an empty data
/// root, made here; else a refusal listing them.
///
/// # Errors
/// As [`resolve_node`], or the node's paths cannot be made.
pub fn anchor_paths_of(args: &NodeArgs) -> vox_core::error::Result<Paths> {
    let account = args.account()?;
    let headless: Vec<NodeName> = account
        .nodes_on_disk()
        .into_iter()
        .filter(|n| is_headless(&account, n))
        .collect();
    let name = match (args.node.as_deref().map(str::trim), headless.as_slice()) {
        (Some(n), _) if !n.is_empty() => NodeName::parse(n)?,
        (_, [only]) => only.clone(),
        _ => resolve_node(None, &account, true)?,
    };
    Paths::resolve(
        name.as_str(),
        args.data_dir.as_deref(),
        args.config_dir.as_deref(),
    )
}

/// The nodes the account's daemon has attached, from its hello; none when no daemon answers.
fn attached_now(account: &Account) -> Vec<NodeName> {
    vox_core::node::daemonipc::attached_nodes(&account.socket(), Duration::from_secs(2))
}

/// The node a node's paths are of: the name of its directory.
///
/// # Errors
/// If the directory's name is not a node's name.
pub fn name_of(paths: &Paths) -> Result<NodeName, AppError> {
    let raw = paths
        .profile_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    NodeName::parse(raw).map_err(AppError::from)
}

/// A one-shot verb's socket for the node at `paths` (L-2: it never attaches).
///
/// # Errors
/// As [`name_of`].
pub fn one_shot(paths: &Paths) -> Result<NodeSocket, AppError> {
    Ok(NodeSocket {
        expected_identity: paths.expected_identity,
        waiting: Some(say_daemon_waiting),
        connector: Some(crate::account_client::connector(paths.account())),
        ..NodeSocket::one_shot(paths.account().socket(), name_of(paths)?)
    })
}

/// What a verb says on stderr, once, when the daemon has not greeted it within a second.
pub const DAEMON_WAITING: &str = "vox: waiting: the vox daemon here has not answered yet — it may \
     be busy (moving or unlocking a node), finishing a daemon restart, or stopped (Ctrl-Z, which goes on once resumed); this \
     waits up to 10 s for a greeting";

/// Say [`DAEMON_WAITING`]: a verb waiting on the daemon is never silent.
pub fn say_daemon_waiting() {
    eprintln!("{DAEMON_WAITING}");
}

/// A hook keeps its existing greeting/refusal patience; managed command waiting is separate.
///
/// # Errors
/// As [`open`], without waiting through a service manager's replacement phases.
pub async fn open_for_hook(at: &NodeSocket) -> Result<IpcClient, AppError> {
    IpcClient::open_at(at).await.map_err(|e| said(at, e))
}

/// Follow a matching login item without starting a daemon. Both node and daemon-only
/// commands use the same account, announcement and single manager patience.
#[cfg(target_os = "macos")]
pub(crate) async fn wait_for_managed(
    account: &Account,
    socket: &std::path::Path,
    error: &Error,
    announce: bool,
    began: std::time::Instant,
) -> Result<bool, AppError> {
    use vox_core::error::IpcHandshake;
    let (manager, previous) = match error {
        Error::Ipc(IpcHandshake::DaemonStopping { pid }) => {
            let Some(manager) = crate::update::restart::managed_daemon(*pid) else {
                return Ok(false);
            };
            (manager, Some(*pid))
        }
        Error::Ipc(IpcHandshake::Unreachable { .. }) => {
            #[cfg(feature = "test-knobs")]
            if std::env::var_os("VOX_TEST_ONESHOT_PENDING_IMMEDIATE").is_some() {
                eprintln!("test-knobs: one-shot takes the immediate unreachable path");
                return Ok(false);
            }
            let manager = tokio::time::timeout(
                vox_core::node::ipc::ANSWER_WITHIN.saturating_sub(began.elapsed()),
                crate::update::restart::pending_login_item(account),
            )
            .await
            .map_err(|_| AppError::Usage(
                "the login item did not answer the daemon startup check within 10 s; no daemon was started. Check Keep Running in Vox.app and the daemon log, then retry.".into(),
            ))??;
            let Some(manager) = manager else {
                return Ok(false);
            };
            (manager, None)
        }
        _ => return Ok(false),
    };
    manager.wait(socket, previous, announce, began).await?;
    Ok(true)
}

/// A connection to `at` as its node, with each way it can fail said for a person: no daemon, a
/// refusal (the node not attached, no such node), a socket that is not this user's.
///
/// # Errors
/// As above.
pub async fn open(at: &NodeSocket, _account: &Account) -> Result<IpcClient, AppError> {
    #[cfg(target_os = "macos")]
    {
        let began = std::time::Instant::now();
        let first = AccountClient::open_at(_account, at).await;
        let Err(error) = &first else {
            return first.map_err(|e| said(at, e));
        };
        if !wait_for_managed(_account, &at.path, error, at.waiting.is_some(), began).await? {
            return first.map_err(|e| said(at, e));
        }
        #[cfg(feature = "test-knobs")]
        if let Some(dir) = std::env::var_os("VOX_TEST_HOLD_AFTER_MANAGED_GREETING") {
            let dir = std::path::PathBuf::from(dir);
            let greeted = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| AppError::Usage(format!("APPARATUS: greeting clock: {e}")))?;
            std::fs::write(dir.join("ready"), greeted.as_nanos().to_string()).map_err(|e| {
                AppError::Usage(format!("APPARATUS: greeting hold announcement: {e}"))
            })?;
            while !dir.join("release").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        return AccountClient::open_at(_account, at)
            .await
            .map_err(|e| said(at, e));
    }
    #[cfg(not(target_os = "macos"))]
    AccountClient::open_at(_account, at)
        .await
        .map_err(|e| said(at, e))
}

/// A failure to reach the node `at` names, for a person.
pub fn said(at: &NodeSocket, e: Error) -> AppError {
    AppError::Usage(vox_core::node::daemonipc::unreached(
        &at.path,
        Some(at.using.node.as_str()),
        e,
    ))
}

/// Make sure the account's daemon is running, starting it with `listen` and
/// `anchors` when none answers, and waiting for it within its bound.
///
/// **The one place a client starts the daemon** (`vox daemon --detach`'s start).
///
/// # Errors
/// If no daemon answers and none could be started.
pub async fn ensure_daemon(
    account: &Account,
    listen: SocketAddr,
    anchors: &[String],
) -> Result<(), AppError> {
    crate::daemon_client::ensure_daemon(account, listen, anchors)
        .await
        .map(|_| ())
}

/// Warn when `--listen` asked for an address the running daemon does not listen on (ADR-026
/// D-3): the flag sets where a daemon binds only when this command starts it.
async fn warn_if_listening_elsewhere(account: &Account, listen: SocketAddr) {
    if listen.to_string() == DEFAULT_LISTEN {
        return;
    }
    let Ok(mut d) = crate::account_client::AccountClient::open(account, None).await else {
        return;
    };
    if let Ok(DaemonFrame::Status(s)) = d.request(DaemonRequest::Status).await {
        if !s.listen.is_empty() && s.listen != listen.to_string() {
            eprintln!(
                "vox: --listen {listen} is not used: the daemon already running listens on {}",
                s.listen
            );
        }
    }
}

/// Where a held verb's identity passphrase comes from, as the command line gave it.
#[derive(Clone)]
pub struct Pass {
    /// `--identity-passphrase` (refused when given).
    pub flag: Option<String>,
    /// `--identity-passphrase-file`.
    pub file: Option<PathBuf>,
}

/// A verb's hold on its node: the connection that holds it, and the socket further
/// connections use for the same attachment.
pub struct Held {
    /// The holding connection; requests go over it.
    pub client: IpcClient,
    /// For connections to this attachment (a subscription, a proxy), without a new hold.
    pub at: NodeSocket,
    /// The node's fingerprint.
    pub me: Option<Digest32>,
}

/// Hold the node at `paths` for a verb that holds a session: start the daemon if none answers,
/// create the node's identity here when the verb makes one and there is none, resolve its
/// passphrase when the node is not attached (C-6), and attach it implicitly with a `Use` that
/// holds it (L-2).
///
/// `waiting` is kept on the step it is in, for a stop to say where it was.
///
/// # Errors
/// No daemon, no identity for a verb that makes none, a passphrase that cannot be had, or the
/// daemon's refusal.
pub async fn hold(
    paths: &Paths,
    args: &NodeArgs,
    pass: Pass,
    creates: bool,
    waiting: Option<&crate::tunnel_cli::Waiting>,
) -> Result<Held, AppError> {
    let account = paths.account();
    let node = name_of(paths)?;
    if paths.expected_identity.is_some() {
        let at = one_shot(paths)?;
        let client = open(&at, &account).await?;
        return Ok(Held {
            me: client.me(),
            client,
            at,
        });
    }
    if let Some(w) = waiting {
        w.on("the vox daemon to answer");
    }
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    // **Held open until the node is attached**: a daemon this started exits once it has no node
    // and no client (L-8), and making an identity or asking for a passphrase takes longer than
    // its linger. This connection is a client.
    let _alive = crate::account_client::AccountClient::open(&account, None).await;
    warn_if_listening_elsewhere(&account, args.listen).await;
    let attached = crate::account_client::AccountClient::open(&account, None)
        .await
        .map(|d| {
            d.attached
                .iter()
                .any(|n| n.name == node && n.state == NodeState::Attached)
        })
        .unwrap_or(false);
    let passphrase = if attached {
        None
    } else {
        if let Some(w) = waiting {
            w.on("this node's identity passphrase");
        }
        Some(identity_for_attach(paths, pass, creates).await?)
    };
    if let Some(w) = waiting {
        w.on("the daemon to make this node Ready");
    }
    let at = NodeSocket {
        path: account.socket(),
        using: UseNode {
            node: node.clone(),
            attach: AttachMode::Hold,
            passphrase,
            anchors: args.anchor_specs(),
        },
        waiting: Some(say_daemon_waiting),
        expected_identity: None,
        connector: Some(crate::account_client::connector(account.clone())),
    };
    let client = open(&at, &account).await?;
    // What attaching the node said (a skipped anchors line, carrying on with no anchor), in the
    // person's own terminal as well as the daemon's log (R23, R36): the daemon this verb started
    // writes only to `<data root>/.daemon/log`.
    for note in client.attach_notes() {
        eprintln!("vox: {note}");
    }
    let me = client.me();
    let attachment = client
        .attachment()
        .ok_or_else(|| AppError::Usage("the daemon did not identify the node attachment".into()))?;
    let at = at.for_attachment(attachment, false);
    Ok(Held { client, at, me })
}

/// Attach this verb's node so that it stays attached after the verb ends, if it is not attached
/// already: `vox up`, whose answer is the daemon's proxy, which runs only while a node is
/// attached (ADR-028 S-5). A hold would let the node go when `vox up` exits, and the proxy with it.
///
/// # Errors
/// No daemon, no identity, a passphrase refused, or the daemon's refusal.
pub async fn attach_to_stay(
    paths: &Paths,
    args: &NodeArgs,
    pass: Pass,
    waiting: Option<&crate::tunnel_cli::Waiting>,
) -> Result<(), AppError> {
    let account = paths.account();
    let node = name_of(paths)?;
    if paths.expected_identity.is_some() {
        open(&one_shot(paths)?, &account).await?;
        return Ok(());
    }
    if let Some(w) = waiting {
        w.on("the vox daemon to answer");
    }
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    // Held open while the passphrase is read: a daemon this started exits as idle otherwise (L-8).
    let mut d = daemon(&account).await?;
    if d.attached
        .iter()
        .any(|n| n.name == node && n.state == NodeState::Attached)
    {
        return Ok(());
    }
    if let Some(w) = waiting {
        w.on("this node's identity passphrase");
    }
    let passphrase = identity_for_attach(paths, pass, false).await?;
    if let Some(w) = waiting {
        w.on("the daemon to make this node Ready");
    }
    match d
        .request(DaemonRequest::Attach {
            node,
            passphrase: Some(passphrase),
            keep: None,
            rooms: Vec::new(),
            anchors: args.anchor_specs(),
        })
        .await
    {
        Ok(DaemonFrame::Attached(_, notes)) => {
            for note in &notes {
                eprintln!("vox: {note}");
            }
            Ok(())
        }
        Ok(DaemonFrame::Refused(r)) => Err(AppError::Usage(r.to_string())),
        Ok(other) => Err(unexpected_daemon(&other)),
        Err(e) => Err(AppError::Usage(format!("the daemon did not answer: {e}"))),
    }
}

/// The identity passphrase a node needs to attach: given, or asked for. For a verb that makes an
/// identity and a node with none, the identity is created here first (C-5), with a passphrase
/// asked twice at a terminal.
async fn identity_for_attach(
    paths: &Paths,
    pass: Pass,
    creates: bool,
) -> Result<Zeroizing<String>, AppError> {
    let paths = paths.clone();
    tokio::task::spawn_blocking(move || {
        let exists = vox_core::node::profile::Profile::exists(&paths);
        if !exists && !creates {
            let node = name_of(&paths)?;
            return Err(AppError::Usage(format!(
                "node {node} has no identity yet; make one: {}",
                vox_text::shell::command(&["vox", "node", "create", "--", node.as_str()])
            )));
        }
        if exists {
            return attach_passphrase(pass.flag, pass.file);
        }
        let passphrase = Zeroizing::new(crate::tunnel_cli::identity_passphrase_for(
            &paths, pass.flag, pass.file,
        )?);
        create_identity(&paths, &passphrase)?;
        Ok(passphrase)
    })
    .await
    .map_err(|e| AppError::Usage(format!("asking for a passphrase: {e}")))?
}

/// The passphrase an existing node is attached with: given (`--identity-passphrase-file`,
/// `VOX_IDENTITY_PASSPHRASE`), else asked at a terminal, else refused, saying how to give one.
///
/// # Errors
/// The refused flag, or a file that cannot be read.
pub fn attach_passphrase(
    flag: Option<String>,
    file: Option<PathBuf>,
) -> Result<Zeroizing<String>, AppError> {
    if let Some(p) = crate::tunnel_cli::identity_passphrase_given(flag, file)? {
        return Ok(Zeroizing::new(p));
    }
    // Asked at a terminal; with none, refused at once saying how to give it (V210-165). An
    // identity made with no passphrase is given one as an empty file or an empty variable.
    crate::tunnel_cli::ask_identity_passphrase().map(Zeroizing::new)
}

/// Create a node's identity in its directory (C-5): the vault and the store, sealed under
/// `passphrase`. Another vox making it at the same moment is said as that.
///
/// # Errors
/// If the identity exists already, or cannot be written.
pub fn create_identity(paths: &Paths, passphrase: &str) -> Result<Digest32, AppError> {
    // The node's own clock, a test step included (V210-64): an identity made here is stamped as
    // the node making it would have stamped it.
    let now_ms = (vox_core::time::clock_with_test_skew())();
    // **A wait is said, once, after a second** (V210-100): another vox making this node's identity
    // holds its directory, and one stopped (Ctrl-Z) holds it until resumed; this one waiting with
    // nothing on the screen looked hung.
    // **Its prekey ring is made with it** (V210-77), as the app's first run makes it too.
    match vox_core::node::profile::Profile::create_node(
        paths.clone(),
        passphrase.as_bytes(),
        now_ms,
        &crate::tunnel_cli::say_waiting,
    ) {
        Ok(fp) => Ok(fp),
        // Waited the whole patience and the holder is still not done: say what holds it and how to
        // find it, never to stop a node — the holder may only be slow, or stopped.
        Err(Error::ProfileBusy) => Err(AppError::Usage(format!(
            "another vox is still using this node's directory, and only one at a time may hold \
             it.\n\x20      It is a command that has not finished (a slow one, or one stopped, \
             e.g. with Ctrl-Z, which goes on once resumed), or the vox daemon, which holds an \
             attached node until it detaches.\n\x20      To see which process it is: lsof {}\n\
             \x20      Run this command again once it is done.",
            paths.profile_dir.display()
        ))),
        Err(Error::Profile(why)) if why.contains("already exists") => Err(AppError::Usage(
            "another vox created this node's identity at the same time; nothing was created \
             here.\n\x20      Run `vox id` again to see the identity it made."
                .into(),
        )),
        // Said as the node said it when it made identities itself: the identity file, the store,
        // or another vox holding the node, in plain words with what to do — never the raw path
        // error ("profile path write the identity file: …").
        Err(e) => match vox_core::node::actor::fault_of(&e) {
            f @ (vox_core::node::api::Fault::IdentityFileUnwritable
            | vox_core::node::api::Fault::Storage
            | vox_core::node::api::Fault::ProfileBusy) => Err(AppError::Usage(f.to_string())),
            _ => Err(e.into()),
        },
    }
}

/// Wait on a held connection until the daemon closes it or the node detaches, and say which:
/// a held verb never runs on with nothing behind it.
pub async fn hold_until_closed(client: &mut IpcClient) -> AppError {
    loop {
        match client.next().await {
            Ok(Some(Frame::NodeDetached { node })) => {
                return AppError::Usage(format!(
                    "the connection to node {node} ended, so this operation ended"
                ))
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                return AppError::Usage(
                    "the vox daemon stopped, so this stopped with it".to_owned(),
                )
            }
        }
    }
}

/// What a verb says when its node answered a request with a frame it did not ask for, in words
/// (R36): a detach while the request was in flight (L-3) as that, a node's refusal as its reason,
/// and anything else by the frame's name only. Its fields are never printed: a frame's `Debug`
/// is a struct dump a person cannot act on, and some frames carry room content.
#[must_use]
pub fn unexpected(frame: &Frame) -> AppError {
    AppError::Usage(match frame {
        Frame::NodeDetached { node } => {
            format!("the connection to node {node} ended, so this operation ended")
        }
        Frame::Error { reason } => reason.clone(),
        other => mismatch(&format!("{other:?}")),
    })
}

/// [`unexpected`] for a daemon-level answer.
#[must_use]
pub fn unexpected_daemon(frame: &DaemonFrame) -> AppError {
    AppError::Usage(match frame {
        DaemonFrame::Refused(r) => r.to_string(),
        other => mismatch(&format!("{other:?}")),
    })
}

/// A frame no verb expects here, named by its variant alone: this vox and the daemon disagree
/// about the protocol, which a restart of the daemon on this vox settles.
fn mismatch(debug: &str) -> String {
    let name = debug
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()
        .unwrap_or_default();
    format!(
        "the vox daemon answered with {name}, which this command does not expect; if vox was \
         updated, restart the daemon so both are the same version"
    )
}

/// A connection's subscription to its node's events, as the node it holds; `None`, having said
/// why, when none could be had.
pub async fn events(at: &NodeSocket, account: &Account) -> Result<IpcClient, AppError> {
    let mut c = open(at, account).await?;
    c.subscribe()
        .await
        .map_err(|e| AppError::Usage(format!("cannot follow the node's events: {e}")))?;
    Ok(c)
}

// ---- vox node create | attach | detach | list ---------------------------------------------------

/// `vox node create <name> [--headless]`: write the node's files here (C-5); run at a terminal,
/// then attach it and remember it, as `vox node unlock` does (#666), so it is usable at once and
/// after every restart.
/// Its passphrase comes from `--passphrase-file`, `VOX_IDENTITY_PASSPHRASE`, or the terminal
/// (asked twice); an empty one gives none, which is said (ADR-005 J-2). A headless node is not
/// attached: `vox node --node <name>` runs it.
///
/// # Errors
/// A bad name, a node that exists, a passphrase that cannot be had, or the node made but not
/// attached, which says how to attach it.
pub async fn node_create(
    args: &NodeArgs,
    name: &str,
    passphrase_file: Option<PathBuf>,
    headless: bool,
) -> Result<(), AppError> {
    let name = NodeName::parse(name)?;
    let account = args.account()?;
    if account.nodes_on_disk().contains(&name) {
        return Err(AppError::Usage(format!(
            "there is a node {name} already; `vox node list` lists them"
        )));
    }
    // **A headless node is an anchor's** (ADR-026 N-5, ADR-016): a key file and no vault, so it
    // runs with nobody at a keyboard; it holds no room and can read nothing.
    if headless {
        if passphrase_file.is_some() {
            return Err(AppError::Usage(
                "a headless node has no passphrase: its key is a file only you can read".into(),
            ));
        }
        let paths = Paths::resolve(
            name.as_str(),
            args.data_dir.as_deref(),
            args.config_dir.as_deref(),
        )?;
        let fp = vox_core::identity::composite::RootSigner::fingerprint(
            &vox_core::node::headless::load_or_create_identity(&paths)?,
        );
        println!(
            "vox: created headless node {name}; `{}` runs it as an anchor",
            vox_text::shell::node_command(&["vox", "node"], name.as_str())
        );
        println!("{}", vox_core::node::link::b32_encode(&fp));
        eprintln!("vox: {}", crate::ident::NO_BACKUP);
        return attach_with(args, &name, Zeroizing::new(String::new()), false).await;
    }
    // **The passphrase is had before anything is written**: resolving the paths makes
    // `nodes/<name>/`, and a create refused for want of one leaves nothing behind.
    let typed = !given_not_typed(passphrase_file.as_deref());
    let passphrase = Zeroizing::new(crate::tunnel_cli::new_identity_passphrase(
        None,
        passphrase_file,
        "Run it at a terminal, or give the new passphrase with --passphrase-file <path> (`-` \
         reads stdin) or VOX_IDENTITY_PASSPHRASE; nothing was created.",
    )?);
    let paths = Paths::resolve(
        name.as_str(),
        args.data_dir.as_deref(),
        args.config_dir.as_deref(),
    )?;
    let fp = create_identity(&paths, &passphrase)?;
    println!("vox: created node {name}");
    println!("{}", vox_core::node::link::b32_encode(&fp));
    // On stderr, so stdout stays what a script reads: the name, then the fingerprint.
    eprintln!("vox: {}", crate::ident::NO_BACKUP);
    // **Attached at once at a terminal; a script only makes it** (#666): a script's node is
    // attached when the script says so, and a daemon is not left running behind it.
    if !passphrase.is_empty() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!(
            "vox: node {name} is Locked; unlock it: {}",
            vox_text::shell::command(&["vox", "node", "unlock", "--", name.as_str()])
        );
        return Ok(());
    }
    attach_with(args, &name, passphrase, typed)
        .await
        .map_err(|e| {
            AppError::Usage(format!(
                "node {name} was created, but did not become Ready: {e}\n\x20      Unlock it: {}",
                vox_text::shell::command(&["vox", "node", "unlock", "--", name.as_str()])
            ))
        })
}

/// Unlock a node and remember how to start it again. A Mac uses the login Keychain; Linux uses
/// the kernel keyring until reboot, or a persistent passphrase file the person chose (RG-11).
/// Unlocking never depends on successfully remembering the secret (ADR-038 FX-34).
///
/// # Errors
/// A missing node, an unusable passphrase file, or the daemon's refusal. A failed credential
/// store is said; the node is Ready but not remembered, not a failed unlock.
pub async fn node_unlock(
    args: &NodeArgs,
    name: &str,
    passphrase_file: Option<PathBuf>,
) -> Result<(), AppError> {
    let name = NodeName::parse(name)?;
    let account = args.account()?;
    if !account.nodes_on_disk().contains(&name) {
        return Err(AppError::Usage(format!(
            "there is no node {name}; make one: {}",
            vox_text::shell::command(&["vox", "node", "create", "--", name.as_str()])
        )));
    }
    // A chosen file remains readable after reboot; a pipe is one-time input, never a path
    // to remember. Typed and one-time Linux unlocks instead use the kernel keyring.
    let persistent_file = if cfg!(target_os = "macos") {
        None
    } else if let Some(file) = passphrase_file.as_ref().filter(|p| *p != Path::new("-")) {
        let path = std::fs::canonicalize(file).map_err(|e| {
            AppError::Usage(format!(
                "the passphrase file {} is unavailable ({e}); restore it or unlock node {name} \
                 with --passphrase-file naming an existing persistent file",
                file.display()
            ))
        })?;
        if !path.is_file() {
            return Err(AppError::Usage(format!(
                "{} is not a persistent passphrase file; unlock node {name} with \
                 --passphrase-file naming a regular file",
                path.display()
            )));
        }
        Some(path)
    } else {
        None
    };
    let file = persistent_file.clone().or(passphrase_file);
    let passphrase = tokio::task::spawn_blocking(move || attach_passphrase(None, file))
        .await
        .map_err(|e| AppError::Usage(format!("asking for a passphrase: {e}")))??;
    // An explicit file also supplies recovery after reboot; otherwise remember in OS memory.
    let keep = if passphrase.is_empty() {
        Some(KeepSource::None)
    } else if cfg!(target_os = "macos") {
        Some(KeepSource::Keychain(String::new()))
    } else if let Some(file) = persistent_file {
        Some(KeepSource::File(file))
    } else if cfg!(target_os = "linux") {
        Some(KeepSource::Keychain(String::new()))
    } else {
        None
    };
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let mut d = daemon(&account).await?;
    // Unlocking never depends on remembering (ADR-038 FX-34): a Keychain that cannot take the
    // passphrase leaves the node Ready and not remembered, which the reply says; the command
    // used to fail then, with the node Ready behind it.
    attach_request(&mut d, &name, passphrase, keep, args.anchor_specs(), false).await?;
    println!(
        "Next: start a new session in the harness wired to node {name}, or run `{}` to see its rooms",
        vox_text::shell::node_command(&["vox", "room", "list"], name.as_str())
    );
    Ok(())
}

/// Whether the identity passphrase is to come from `file` or `VOX_IDENTITY_PASSPHRASE`, not typed.
fn given_not_typed(file: Option<&Path>) -> bool {
    file.is_some() || std::env::var_os("VOX_IDENTITY_PASSPHRASE").is_some()
}

/// How node `name`, attached with `passphrase`, is remembered, so the daemon makes it Ready again
/// whenever it starts with nobody typing (#666, ADR-028 K-10): a node with no passphrase needs
/// nothing stored; a passphrase `typed` at the terminal is stored by the operating system once
/// the daemon has proved it. One from a file or `VOX_IDENTITY_PASSPHRASE` is not stored here.
fn remembered(name: &NodeName, passphrase: &str, typed: bool) -> Option<KeepSource> {
    if passphrase.is_empty() {
        Some(KeepSource::None)
    } else if typed {
        // The daemon stores it under the node's own directory, whatever account is asked for.
        Some(KeepSource::Keychain(String::new()))
    } else {
        eprintln!(
            "vox: node {name}'s passphrase came from a file or VOX_IDENTITY_PASSPHRASE, so it is \
             not remembered by this command; to have the daemon make it Ready at each start, \
             unlock it again with `vox node unlock` and its name; on Linux, choose \
             --passphrase-file if it must also become Ready after reboot"
        );
        None
    }
}

/// Ask the daemon on `d` to attach `name`, kept as `keep` says, and say what it did.
async fn attach_request(
    d: &mut AccountClient,
    name: &NodeName,
    passphrase: Zeroizing<String>,
    keep: Option<KeepSource>,
    anchors: Vec<String>,
    remembering_required: bool,
) -> Result<(), AppError> {
    let asked = keep.clone();
    match d
        .request(DaemonRequest::Attach {
            node: name.clone(),
            passphrase: Some(passphrase),
            keep,
            rooms: Vec::new(),
            anchors,
        })
        .await
    {
        Ok(DaemonFrame::Attached(info, notes)) => {
            // What attaching it said, in this terminal: the daemon `vox node unlock` started
            // writes only to its log (R23, R36).
            for note in &notes {
                eprintln!("vox: {note}");
            }
            if remembering_required {
                if !info.keep {
                    return Err(AppError::Usage(format!(
                        "node {name} is Ready but not remembered; correct the credential storage problem \
                         reported above and run `vox node unlock {name}` again"
                    )));
                }
                println!("vox: node {name} is Ready and remembered");
            } else {
                println!("vox: node {} is Ready{}", info.name, kept(&info));
            }
            if info.keep {
                match asked {
                    Some(KeepSource::Keychain(_)) => {
                        let place = if cfg!(target_os = "linux") { "kernel keyring until reboot" } else { "Keychain" };
                        println!(
                            "vox: its passphrase is remembered in the {place}, so the daemon \
                             makes node {name} Ready again by itself whenever it starts; `vox node \
                             lock {name}` locks and forgets it"
                        );
                    }
                    Some(KeepSource::None) => println!(
                        "vox: node {name} has no passphrase, so it becomes Ready whenever the daemon starts; no secret is stored"
                    ),
                    _ => {}
                }
            } else {
                println!(
                    "vox: node {name} is not remembered: after the daemon restarts, unlock it \
                     again with `vox node unlock {name}`"
                );
            }
            Ok(())
        }
        Ok(DaemonFrame::Refused(r)) => Err(AppError::Usage(r.to_string())),
        Ok(other) => Err(crate::client::unexpected_daemon(&other)),
        Err(e) => Err(AppError::Usage(format!("the daemon did not answer: {e}"))),
    }
}

/// `vox node rename <old> <new>` (#666): the node keeps its identity, so its fingerprint and all
/// that peers see stay as they were; only its name on this machine changes, everywhere this
/// machine holds it, in one step: detached if attached, its directory moved, its keep (the
/// `.daemon/attach` line and the Keychain item) moved with it, every harness wired to it wired to
/// the new name, the app's chosen node too, and attached again as it was. A keyring on this
/// machine that still calls it the old name is updated through the normal keyring change:
/// that node's passphrase, when needed, is typed by its owner.
///
/// Whatever re-attaching needs is had before anything changes: a passphrase from where it was
/// kept, else typed here.
///
/// # Errors
/// A bad name, no node `old`, a node `new` already, a passphrase that cannot be had, or a step
/// that fails, said with what was done by then.
pub async fn node_rename(args: &NodeArgs, old: &str, new: &str) -> Result<(), AppError> {
    let old = NodeName::parse(old)?;
    let new = NodeName::parse(new)?;
    let account = args.account()?;
    let command = |args: &[&str]| {
        let mut words = vec!["vox".to_owned()];
        words.extend(args.iter().map(|arg| (*arg).to_owned()));
        words.extend([
            "--data-dir".to_owned(),
            account.data_root.display().to_string(),
            "--config-dir".to_owned(),
            account.config_dir.display().to_string(),
        ]);
        vox_text::shell::command(&words)
    };
    let on_disk = account.nodes_on_disk();
    if !on_disk.contains(&old) {
        return Err(AppError::Usage(format!(
            "there is no node {old}; `vox node list` lists them"
        )));
    }
    if account.node_dir(&new).exists() {
        return Err(AppError::Usage(format!(
            "there is a node {new} already; give another name"
        )));
    }
    let fingerprint = account
        .node_paths(&old)
        .ok()
        .and_then(|p| p.shown_fingerprint());
    let was_attached = attached(&account, &old).await?;
    let kept = crate::host::read_attach_file(&account.attach_file())
        .into_iter()
        .find(|(n, _)| *n == old)
        .map(|(_, k)| k);
    // ---- what attaching it again needs, had before anything changes ----
    let again: Option<(Zeroizing<String>, Option<KeepSource>)> = match (&kept, was_attached) {
        (Some(KeepSource::Keychain(at)), _) => {
            let at = at.clone();
            let read = tokio::task::spawn_blocking(move || crate::keychain::read(&at))
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
            let passphrase = match read {
                Ok(p) => p,
                Err(e) => {
                    eprintln!(
                        "vox: node {old}'s saved passphrase is unavailable: {e}; type it here"
                    );
                    tokio::task::spawn_blocking(|| attach_passphrase(None, None))
                        .await
                        .map_err(|e| AppError::Usage(format!("asking for a passphrase: {e}")))??
                }
            };
            Some((passphrase, Some(KeepSource::Keychain(String::new()))))
        }
        (Some(KeepSource::None), _) => {
            Some((Zeroizing::new(String::new()), Some(KeepSource::None)))
        }
        (Some(KeepSource::File(f)), _) => {
            let text = crate::tunnel_cli::passphrase_file_text(f)?;
            let first = crate::host::split_passphrases(&text).0.unwrap_or_default();
            Some((first, Some(KeepSource::File(f.clone()))))
        }
        (None, true) => {
            println!("vox: node {old} is Ready and not remembered; its passphrase makes it Ready again as {new}");
            let typed = !given_not_typed(None);
            let passphrase = tokio::task::spawn_blocking(|| attach_passphrase(None, None))
                .await
                .map_err(|e| AppError::Usage(format!("asking for a passphrase: {e}")))??;
            let keep = remembered(&new, &passphrase, typed);
            Some((passphrase, keep))
        }
        (None, false) => None,
    };
    // ---- remembered no more, before it moves: a Keychain item is named after the node's
    // folder (`keychain_account`), still in place here; `again` keeps the passphrase for
    // restoring any failed move ----
    if kept.is_some() {
        let forgotten = match crate::account_client::AccountClient::open(&account, None).await {
            Ok(mut d) => match d.request(DaemonRequest::Unkeep { node: old.clone() }).await {
                Ok(DaemonFrame::Ok) => Ok(()),
                Ok(DaemonFrame::Refused(r)) => Err(AppError::Usage(r.to_string())),
                Ok(other) => Err(crate::client::unexpected_daemon(&other)),
                Err(e) => Err(AppError::Usage(e.to_string())),
            },
            Err(_) => forget_kept(&account, &old),
        };
        if let Err(e) = forgotten {
            let restored = restore_rename_source(&account, args, &old, was_attached, &again).await;
            let recovery = match restored {
                Ok(()) => "its previous node state and remembered state were restored".to_owned(),
                Err(restore) => format!(
                    "restoring its previous state failed: {restore}; run {}",
                    command(&["node", "unlock", old.as_str()])
                ),
            };
            return Err(AppError::Usage(format!(
                "node {old} was not renamed: removing its remembered name failed: {e}; {recovery}"
            )));
        }
    }
    // ---- its name on disk ----
    // A running daemon moves the folder itself: it keeps the name from being attached, stops
    // the node if it runs, and moves it, all in one request, so nothing can open the node
    // between its stop and its move. With no daemon, nothing runs the node, and it moves here.
    let moved = match crate::account_client::AccountClient::open(&account, None).await {
        Ok(mut d) => match d
            .request(DaemonRequest::RenameNode {
                old: old.clone(),
                new: new.clone(),
            })
            .await
        {
            Ok(DaemonFrame::Ok) => Ok(()),
            Ok(DaemonFrame::Refused(Refusal::Failed { why, .. })) => Err(why),
            Ok(DaemonFrame::Refused(r)) => Err(r.to_string()),
            Ok(other) => return Err(crate::client::unexpected_daemon(&other)),
            // Whether the daemon moved it before it stopped is not known here; moving or
            // restoring anything now could act on a node that did move.
            Err(_) => {
                return Err(AppError::Usage(format!(
                    "the daemon stopped during the rename; node {old} may or may not have \
                     moved: run {}",
                    command(&["node", "list"])
                )))
            }
        },
        Err(_) => std::fs::rename(account.node_dir(&old), account.node_dir(&new))
            .map_err(|e| format!("its directory could not be renamed to {new}: {e}")),
    };
    if let Err(why) = moved {
        let restored = restore_rename_source(&account, args, &old, was_attached, &again).await;
        let recovery = match restored {
            Ok(()) => "its previous node state and remembered state were restored".to_owned(),
            Err(e) => format!(
                "restoring its previous state failed: {e}; run {}",
                command(&["node", "unlock", old.as_str()])
            ),
        };
        return Err(AppError::Usage(format!(
            "node {old} was not renamed to {new}: {why}; its name is unchanged; {recovery}"
        )));
    }
    println!("vox: node {old} is now node {new}; its fingerprint is the same");
    // Finish independent places even if one cannot be written. The final refusal names only
    // the unfinished places; it never hides the node that was already renamed.
    let mut unfinished = Vec::new();
    // ---- every harness wired to it, and the app's choice ----
    for h in &crate::setup::HARNESSES {
        let Ok(wiring) = crate::setup::Wiring::of(h.key) else {
            continue;
        };
        if wiring.wired_node().as_deref() == Some(old.as_str()) {
            if let Err(e) = wiring.rename_node(&new) {
                let line = if matches!(h.key, "opencode" | "omp") {
                    format!("const VOX_NODE = \"{new}\"")
                } else {
                    format!(
                        "vox agent hook --node {new} (and VOX_NODE={new} in its env, if present)"
                    )
                };
                unfinished.push(format!(
                    "{}: {e}; change its Vox hook line to: {line}",
                    wiring.hook_file().display()
                ));
                continue;
            }
            println!("vox: updated {}", wiring.hook_file().display());
            println!(
                "vox: {} is connected to node {new} now; a session running now goes on as {old} \
                 until it is started again",
                h.name
            );
        }
    }
    let chosen = account.config_dir.join("app").join("node");
    if std::fs::read_to_string(&chosen).is_ok_and(|s| s.trim() == old.as_str()) {
        let written = if std::fs::metadata(&chosen).is_ok_and(|m| m.permissions().readonly()) {
            Err(vox_core::error::Error::Profile("file is read-only"))
        } else {
            vox_core::node::paths::write_private_file_unique(&chosen, format!("{new}\n").as_bytes())
        };
        match written {
            Ok(()) => println!(
                "vox: Vox.app opens node {new} now; updated {}",
                chosen.display()
            ),
            Err(e) => unfinished.push(format!(
                "{}: {e}; replace its node-name line with: {new}",
                chosen.display()
            )),
        }
    }
    // ---- attached again, kept as it was ----
    if let Some((passphrase, keep)) = again {
        let attached_again = async {
            ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
            let mut d = daemon(&account).await?;
            attach_request(&mut d, &new, passphrase, keep, args.anchor_specs(), false).await
        }
        .await;
        if let Err(e) = attached_again {
            unfinished.push(format!(
                "node {new} could not become Ready again: {e}; run {}",
                command(&["node", "unlock", new.as_str()])
            ));
        }
    }
    // ---- keyrings on this machine that name it by its old name ----
    if let Some(fp) = fingerprint {
        let b32 = vox_core::node::link::b32_encode(&fp);
        for other in account.nodes_on_disk().into_iter().filter(|n| *n != new) {
            let Ok(paths) = account.node_paths(&other) else {
                continue;
            };
            let repair = command(&[
                "trust",
                "rename",
                &b32,
                new.as_str(),
                "--node",
                other.as_str(),
            ]);
            let attach_other = command(&["node", "unlock", other.as_str()]);
            let inspect = command(&["trust", "list", "--node", other.as_str()]);
            match attached(&account, &other).await {
                Ok(true) => {}
                Ok(false) => {
                    unfinished.push(format!("{} was not read because node {other} could not be used; run {attach_other}, then if its alias is {old}, run {repair}", paths.vault_file().display()));
                    continue;
                }
                Err(e) => {
                    unfinished.push(format!("{} could not be read: {e}; after the daemon is reachable, run {inspect} and, if its alias is {old}, {repair}", paths.vault_file().display()));
                    continue;
                }
            }
            let inspected = async {
                let mut c = crate::room_cli::attach(&paths).await?;
                match c.trusted("").await {
                    Ok(Frame::Trusted { entries }) => Ok(entries
                        .iter()
                        .any(|(id, name, _)| *id == fp && name.as_str() == old.as_str())),
                    Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
                    Ok(other) => Err(crate::client::unexpected(&other)),
                    Err(e) => Err(AppError::Usage(e.to_string())),
                }
            }
            .await;
            match inspected {
                Ok(false) => {}, // The person's custom alias is theirs and stays.
                Ok(true) => {
                    println!("vox: updating node {other}'s alias {old} to {new}");
                    match crate::room_cli::trust_rename(&paths, &b32, new.as_str()).await {
                        Ok(()) => println!("vox: updated {}: {old} is now {new}", paths.vault_file().display()),
                        Err(e) => unfinished.push(format!("{}: {}; run {repair}", paths.vault_file().display(), e.to_string().lines().next().unwrap_or_default())),
                    }
                }
                Err(e) => unfinished.push(format!("{} could not be read: {e}; run {inspect}, then if its alias is {old}, run {repair}", paths.vault_file().display())),
            }
        }
    }
    if unfinished.is_empty() {
        Ok(())
    } else {
        Err(AppError::Usage(format!(
            "node {old} is now {new}, but these places still need attention:\n{}",
            unfinished.join("\n")
        )))
    }
}

/// Restore the old node after a failed rename, including a keep already removed by Unkeep.
/// A previously detached kept node is suspended again without forgetting its credentials.
async fn restore_rename_source(
    account: &Account,
    args: &NodeArgs,
    name: &NodeName,
    was_attached: bool,
    again: &Option<(Zeroizing<String>, Option<KeepSource>)>,
) -> Result<(), AppError> {
    let Some((passphrase, keep)) = again else {
        return Ok(());
    };
    let mut d = daemon(account).await?;
    attach_request(
        &mut d,
        name,
        passphrase.clone(),
        keep.clone(),
        args.anchor_specs(),
        false,
    )
    .await?;
    if !was_attached {
        // Daemon requests are one opening per connection; Attach has completed on `d`.
        let mut d = daemon(account).await?;
        match d
            .request(DaemonRequest::DetachForRename { node: name.clone() })
            .await
        {
            Ok(DaemonFrame::Ok) => {}
            Ok(DaemonFrame::Refused(r)) => return Err(AppError::Usage(r.to_string())),
            Ok(other) => return Err(crate::client::unexpected_daemon(&other)),
            Err(e) => return Err(AppError::Usage(e.to_string())),
        }
    }
    Ok(())
}

/// Remove `node`'s line from `.daemon/attach`, and the Keychain item it names, with no daemon
/// running to do it.
fn forget_kept(account: &Account, node: &NodeName) -> Result<(), AppError> {
    let path = account.attach_file();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(AppError::Usage(format!(
                "{}: {e}; it was not changed",
                path.display()
            )))
        }
    };
    let mut left = String::new();
    for line in text.lines() {
        match line.split_once('\t') {
            Some((name, source)) if name == node.as_str() => {
                if let Some(at) = source.strip_prefix("keychain:") {
                    crate::keychain::forget(at).map_err(AppError::Usage)?;
                }
            }
            _ => {
                left.push_str(line);
                left.push('\n');
            }
        }
    }
    vox_core::node::paths::write_private_file_unique(&path, left.as_bytes())
        .map_err(|e| AppError::Usage(format!("{}: {e}", path.display())))
}

/// `vox node forget-passphrase <name>`: the daemon stops keeping the node (ADR-014 M-6's unkeep):
/// the passphrase stored for it in the Keychain is removed, and the daemon no longer attaches it by
/// itself when it starts. Attached now, it stays attached.
///
/// # Errors
/// No daemon, or the daemon's refusal.
pub async fn node_forget_passphrase(args: &NodeArgs, name: &str) -> Result<(), AppError> {
    let name = NodeName::parse(name)?;
    let account = args.account()?;
    if !account.nodes_on_disk().contains(&name) {
        return Err(AppError::Usage(format!("there is no node {name}")));
    }
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let mut d = daemon(&account).await?;
    match d
        .request(DaemonRequest::Unkeep { node: name.clone() })
        .await
    {
        Ok(DaemonFrame::Ok) => {
            println!(
                "vox: node {name}'s remembered credentials are forgotten; its rooms and messages stay here"
            );
            if attached(&account, &name).await? {
                println!(
                    "vox: node {name} stays Ready now; `{}` locks it if it has a passphrase",
                    vox_text::shell::command(&["vox", "node", "lock", "--", name.as_str()])
                );
            }
            Ok(())
        }
        Ok(DaemonFrame::Refused(r)) => Err(AppError::Usage(r.to_string())),
        Ok(other) => Err(crate::client::unexpected_daemon(&other)),
        Err(e) => Err(AppError::Usage(format!("the daemon did not answer: {e}"))),
    }
}

/// Attach node `name` with `passphrase`, already had (`vox node create`, `vox setup`, `vox agent
/// connect`, right after the node was made with it, `typed` when it was typed at the terminal),
/// and remember it as `vox node unlock` does (#666): the daemon started if none answers.
///
/// # Errors
/// No daemon, or the daemon's refusal.
pub async fn attach_with(
    args: &NodeArgs,
    name: &NodeName,
    passphrase: Zeroizing<String>,
    typed: bool,
) -> Result<(), AppError> {
    let account = args.account()?;
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let mut d = daemon(&account).await?;
    let keep = remembered(name, &passphrase, typed);
    attach_request(&mut d, name, passphrase, keep, args.anchor_specs(), false).await
}

/// Whether node `name` is attached to the account's running daemon now: `false` with no daemon.
pub async fn attached(account: &Account, name: &NodeName) -> Result<bool, AppError> {
    let mut d = match crate::account_client::AccountClient::open(account, None).await {
        Ok(d) => d,
        Err(_) => return Ok(false),
    };
    let nodes = match d.request(DaemonRequest::Nodes).await {
        Ok(DaemonFrame::Nodes(n)) => n,
        _ => d.into_nodes(),
    };
    Ok(nodes
        .iter()
        .any(|n| &n.name == name && matches!(n.state, NodeState::Attached)))
}

/// Read the daemon's public status, starting it if necessary. A missing or unreadable
/// record is an error, never a guessed Locked label.
pub async fn node_status(
    args: &NodeArgs,
    name: &NodeName,
) -> Result<Option<vox_core::node::daemonipc::NodeStatus>, AppError> {
    let account = args.account()?;
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let mut d = daemon(&account).await?;
    match d.request(DaemonRequest::Nodes).await? {
        DaemonFrame::Nodes(nodes) => nodes
            .into_iter()
            .find(|n| &n.name == name)
            .map(|n| n.status)
            .ok_or_else(|| AppError::Usage(format!("there is no node {name}"))),
        DaemonFrame::Refused(r) => Err(AppError::Usage(r.to_string())),
        other => Err(unexpected_daemon(&other)),
    }
}

/// Lock a node and forget its restart state, even when it is already Locked (ADR-031 CW-7).
/// Its identity, rooms, messages and the app's chosen node stay where they are.
///
/// # Errors
/// A missing node, no daemon, or a refusal to forget or lock it. A refused forget is an error
/// even when the node is then locked, so `vox node signout` keeps the app's choice of node.
pub async fn node_lock(args: &NodeArgs, name: &str) -> Result<(), AppError> {
    let name = NodeName::parse(name)?;
    let account = args.account()?;
    if !account.nodes_on_disk().contains(&name) {
        return Err(AppError::Usage(format!("there is no node {name}")));
    }
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let mut d = daemon(&account).await?;
    let forget_error = match d
        .request(DaemonRequest::Unkeep { node: name.clone() })
        .await
    {
        Ok(DaemonFrame::Ok) => None,
        Ok(DaemonFrame::Refused(r)) => Some(r.to_string()),
        Ok(other) => return Err(unexpected_daemon(&other)),
        Err(e) => return Err(AppError::Usage(format!("the daemon did not answer: {e}"))),
    };
    // One request per control connection. Forget first, so a stopped node cannot return.
    // A refused forget stops the node only once its remembered entry is gone, when nothing can
    // bring it back; otherwise, or when the daemon cannot say, the node is left as it was.
    // Either way the refusal is this request's answer.
    if let Some(error) = &forget_error {
        let mut d = daemon(&account).await?;
        let forgotten = match d.request(DaemonRequest::Nodes).await {
            Ok(DaemonFrame::Nodes(nodes)) => nodes.iter().any(|n| n.name == name && !n.keep),
            Ok(DaemonFrame::Refused(r)) => {
                eprintln!("vox: the daemon refused to list its nodes: {r}");
                false
            }
            _ => false,
        };
        if !forgotten {
            eprintln!("vox: {error}");
            return Err(AppError::Usage(format!("node {name} was not locked: the daemon could not confirm that its remembered state was forgotten, so the node is left as it was; correct the error above and run `vox node lock {name}` again")));
        }
    }
    let mut d = daemon(&account).await?;
    match d
        .request(DaemonRequest::Detach { node: name.clone() })
        .await
    {
        Ok(DaemonFrame::Ok | DaemonFrame::Refused(Refusal::NotAttached { .. })) => {
            let mut d = daemon(&account).await?;
            let nodes = match d.request(DaemonRequest::Nodes).await {
                Ok(DaemonFrame::Nodes(nodes)) => nodes,
                Ok(DaemonFrame::Refused(r)) => return Err(AppError::Usage(r.to_string())),
                Ok(other) => return Err(unexpected_daemon(&other)),
                Err(e) => return Err(AppError::Usage(e.to_string())),
            };
            if nodes.iter().any(|n| {
                n.name == name && n.status == Some(vox_core::node::daemonipc::NodeStatus::Ready)
            }) {
                println!("vox: node {name} is Ready after the lock request; run `vox node list` to see its current remembered state");
                return forget_error.map_or(Ok(()), |error| Err(AppError::Usage(error)));
            }
            if !nodes.iter().any(|n| {
                n.name == name
                    && n.status == Some(vox_core::node::daemonipc::NodeStatus::Locked)
                    && !n.keep
            }) {
                if let Some(error) = &forget_error {
                    eprintln!("vox: {error}");
                }
                return Err(AppError::Usage(format!("node {name}'s state changed after the lock request; run `vox node list` to see its current status")));
            }
            let Some(error) = forget_error else {
                println!(
                    "vox: node {name} is Locked and forgotten; its rooms and messages stay here; \
                     `vox node unlock {name}` makes it Ready again"
                );
                return Ok(());
            };
            println!("vox: node {name} is Locked; its rooms and messages stay here; `vox node unlock {name}` makes it Ready again");
            Err(AppError::Usage(error))
        }
        Ok(DaemonFrame::Refused(r)) => {
            if let Some(error) = &forget_error {
                eprintln!("vox: {error}");
            }
            Err(AppError::Usage(r.to_string()))
        }
        Ok(other) => Err(unexpected_daemon(&other)),
        Err(e) => Err(AppError::Usage(format!("the daemon did not answer: {e}"))),
    }
}

/// `vox node signout`: detach `name` and forget everything that would bring it back without the
/// person (ADR-028 E-4): its line in `.daemon/attach` and its Keychain passphrase (the daemon's
/// unkeep), and the app's remembered node when it names it. The node itself, its rooms and its
/// messages stay on disk.
///
/// # Errors
/// No such node, no daemon answering, or the daemon's refusal.
pub async fn node_signout(args: &NodeArgs, name: &str) -> Result<(), AppError> {
    let name = NodeName::parse(name)?;
    let account = args.account()?;
    let chosen = account.config_dir.join("app").join("node");
    let app_chose_it = || std::fs::read_to_string(&chosen).is_ok_and(|s| s.trim() == name.as_str());
    if let Err(e) = node_lock(args, name.as_str()).await {
        if app_chose_it() {
            eprintln!("vox: the app's choice of node {name} is kept; correct the error below and run `vox node signout {name}` again");
        }
        return Err(e);
    }
    if app_chose_it() {
        std::fs::remove_file(&chosen).map_err(|e| AppError::Usage(format!(
            "node {name}'s credentials are forgotten, but the app's choice at {} could not be removed: {e}", chosen.display()
        )))?;
        println!(
            "vox: the app's choice of node {name} is forgotten; its rooms and messages stay here"
        );
    }
    Ok(())
}

/// `vox node list`: every node on disk, with what the daemon says of each, if one runs.
///
/// # Errors
/// If the account cannot be resolved.
pub async fn node_list(args: &NodeArgs) -> Result<(), AppError> {
    let account = args.account()?;
    ensure_daemon(&account, args.listen, &args.anchor_specs()).await?;
    let running: Vec<NodeInfo> =
        match crate::account_client::AccountClient::open(&account, None).await {
            Ok(mut d) => match d.request(DaemonRequest::Nodes).await {
                Ok(DaemonFrame::Nodes(n)) => n,
                Ok(DaemonFrame::Refused(r)) => return Err(AppError::Usage(r.to_string())),
                Ok(other) => return Err(unexpected_daemon(&other)),
                Err(e) => return Err(AppError::Usage(e.to_string())),
            },
            Err(e) => return Err(AppError::Usage(e.to_string())),
        };
    let mut names: Vec<NodeName> = running.iter().map(|n| n.name.clone()).collect();
    names.sort();
    if names.is_empty() {
        println!("vox: no node yet; make one with vox node create and a name for it");
        return Ok(());
    }
    for name in names {
        let info = running.iter().find(|n| n.name == name);
        let state = info.map_or("…", |info| match info.state {
            NodeState::Attaching => "Attaching",
            NodeState::Detaching => "Detaching",
            _ => info.status.map_or("…", |status| status.as_str()),
        });
        let fp = info
            .and_then(|i| i.fingerprint)
            .map(|f| vox_core::node::link::b32_encode(&f))
            .unwrap_or_default();
        let how = info.map(kept).unwrap_or_default();
        println!("{name:<24} {state:<10} {fp}{how}");
    }
    Ok(())
}

/// How a person starts the daemon, said where none answers (#666): on macOS, Vox.app starts it
/// when it opens, so opening Vox comes first; `vox daemon` everywhere.
pub(crate) const START_DAEMON: &str = if cfg!(target_os = "macos") {
    "open Vox (or run `vox daemon` in a terminal)"
} else {
    "run `vox daemon` in a terminal"
};

/// The daemon, or why there is none.
async fn daemon(account: &Account) -> Result<AccountClient, AppError> {
    crate::account_client::AccountClient::open(account, None)
        .await
        .map_err(|e| {
            AppError::Usage(format!(
                "no vox daemon answers at {} ({e}); to start one, {START_DAEMON}",
                account.socket().display()
            ))
        })
}

/// How a node stays attached, as `vox node` lists it.
fn kept(info: &NodeInfo) -> String {
    match (info.state, info.keep, info.implicit) {
        (_, true, _) => " (remembered)".into(),
        _ => String::new(),
    }
}
