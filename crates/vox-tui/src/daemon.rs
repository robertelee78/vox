//! `vox daemon`: the account's one daemon (ADR-026 §1, §5).
//!
//! It takes the stop signals first, then the account lock (D-1), moves an older layout into
//! `nodes/` under that lock (F-3), serves the account socket (C-1) through its [`Router`],
//! attaches the `--keep` nodes in the background (L-4), and then the foreground node, if one
//! resolves (C-3), with the passphrases and the lines `vox daemon` has always printed. A stop
//! signal detaches every node and ends it (S-1).
//!
//! When another daemon holds the lock, a `vox daemon` that names a node hands the node to it
//! (D-1): it attaches the node there as a held session, stays in the foreground until a stop
//! signal, and then lets the node go (unless `--keep`). One started by a client
//! ([`crate::daemon_client`]) exits once it has no node and no client (L-8).

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vox_core::node::actor::Bind;
use vox_core::node::daemonipc::{
    AttachMode, DaemonClient, DaemonFrame, DaemonRequest, KeepSource, Refusal, UseNode,
};
use vox_core::node::ipc::{Frame, IpcClient, Request};
use vox_core::node::paths::{Account, NodeName};
use zeroize::Zeroizing;

use crate::app::{
    ask_without_echo, daemon_env_passphrase, daemon_passphrases, open_rooms_by_line, say,
    shutdown_patience, AppError, Asked, SHUTDOWN_PATIENCE,
};
use crate::cli::DaemonArgs;
use crate::host::{Defaults, Router};

/// How long an auto-started daemon lingers with no node and no client before it exits (L-8).
const IDLE_LINGER: Duration = Duration::from_secs(1);

/// How long an auto-started daemon serves before an idle exit may end it (L-8): the client that
/// started it, slow to connect on a loaded machine, still finds it there.
const START_GRACE: Duration = Duration::from_secs(10);

/// Raise this daemon's open-file limit to what the system lets it have, at most 10,240 (the
/// most macOS gives a process). **macOS starts a login item with 256.** A daemon holds a file
/// for every control connection, peer and room; at the limit it could not open its own store,
/// and then stopped trusting its computer group until it was restarted (ADR-052 amendment 7).
/// The hard limit is kept. A refusal is said, and the daemon runs with the limit it has.
fn raise_open_files() {
    use rustix::process::{getrlimit, setrlimit, Resource};
    const WANTED: u64 = 10_240;
    let mut limit = getrlimit(Resource::Nofile);
    let want = limit.maximum.map_or(WANTED, |hard| hard.min(WANTED));
    // `None` is no limit at all.
    if limit.current.is_some_and(|now| now < want) {
        let had = limit.current;
        limit.current = Some(want);
        if let Err(e) = setrlimit(Resource::Nofile, limit) {
            eprintln!(
                "vox daemon: the open-file limit stays at {}: raising it to {want} was refused: {e}",
                had.unwrap_or_default()
            );
        }
    }
}

/// Run this profile's node **without a terminal**, so agent sessions can attach
/// (ADR-020 §12).
///
/// This exists because neither of the other two ways to run a node can serve an
/// unattended host:
///
/// - [`run_live`](crate::app::run_live) is the TUI. It needs a terminal to prompt for the
///   passphrase and draw on, and SIGHUP, its terminal going away, stops it (V210-85, V210-93),
///   so detaching it from a terminal defeats it by design.
/// - [`run_node`](crate::app::run_node) is an anchor. It serves the board and carries circuits,
///   but it is headless in the other sense: no identity is unlocked, it holds no room and it can
///   read nothing.
///
/// So an agent on a server had no node to attach to, which contradicted this ADR's
/// own premise that sessions may be on "n-count remote hosts".
///
/// ## Passphrases
///
/// From `--passphrase-file`, else `VOX_IDENTITY_PASSPHRASE` (the identity's alone: how an agent's
/// harness starts one, decider 2026-10-02), else asked for at the terminal without echo, else
/// read from stdin to its end. Never from argv, which every process on the machine can read.
///
/// The format of a file or of stdin is one passphrase per line, because a room needs **two** keys, not
/// one — ADR-010's double lock means unlocking the identity does not open a room:
///
/// ```text
/// <identity passphrase>
/// <room id or unique prefix> <that room's passphrase>
/// <room id or unique prefix> <that room's passphrase>
/// ```
///
/// A room line splits at its **first space**, so a room passphrase may contain
/// spaces — which the generated ones do. With no room lines the daemon unlocks the
/// identity and holds no open room, which is enough to serve `vox room list` and
/// nothing else.
///
/// `--passphrase-file` reads the same format from a file, for a service manager
/// that prefers one.
///
/// # Errors
/// If the runtime cannot start, the node cannot spawn, the passphrase is unreadable
/// or wrong, a named room is unknown or its passphrase is refused, or the control
/// socket cannot be bound — the last of which **is** fatal here, unlike in the TUI,
/// because serving that socket is this command's entire purpose.
pub fn run(args: &DaemonArgs) -> Result<(), AppError> {
    if args.restart {
        let account = Account::of(
            args.profile.data_dir.as_deref(),
            args.profile.config_dir.as_deref(),
        )?;
        return crate::update::restart::restart_current(&account);
    }
    if args.as_detached {
        // Nothing from the caller survives except stdio: stdout/stderr capture startup
        // privately. On Linux stdin may carry the same startup-admission flock through exec;
        // otherwise it is /dev/null. This detached path never reads a passphrase from stdin.
        // Close everything else before opening the runtime: an inherited harness pipe would
        // otherwise make a hook which waits for EOF hang for the daemon's entire life.
        close_inherited_fds();
    }
    // **A daemon run as root would serve nobody** (ADR-026 C-1): it admits no uid 0, and a client
    // of any other uid is not its user. Said at once, before the lock is taken or anything is read.
    if vox_core::node::paths::my_uid() == 0 {
        return refused_for_good(
            args,
            AppError::Usage(
                "vox daemon will not run as root (uid 0): it admits no control connection from \
                 root, so a daemon run as root could serve nobody. Run vox as an ordinary user: \
                 in a container, set a non-root USER (for example `podman run --user 1000 …`)"
                    .into(),
            ),
        );
    }
    raise_open_files();
    // Refused before anything is read or unlocked: a metrics endpoint the network can
    // reach names every peer and room this node talks to (PRD-001 R38).
    if let Some(addr) = args.metrics {
        if !addr.ip().is_loopback() {
            return Err(AppError::Usage(format!(
                "--metrics {addr}: the metrics endpoint binds loopback only (127.0.0.1 or \
                 ::1); it names every peer and room this node talks to"
            )));
        }
    }
    let account = match Account::of(
        args.profile.data_dir.as_deref(),
        args.profile.config_dir.as_deref(),
    ) {
        Ok(account) => account,
        // A data root this version does not read stays refused however often it is tried.
        Err(e) => return refused_for_good(args, AppError::Usage(e.to_string())),
    };
    if let Err(e) = vox_core::node::layout::refuse_old_layout(&account) {
        return refused_for_good(args, AppError::Usage(e.to_string()));
    }
    #[cfg(target_os = "linux")]
    let startup_admission = if args.as_detached {
        inherited_startup_admission(&account)?
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let startup_admission: Option<std::fs::File> = None;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(vox_core::node::actor::NODE_THREAD_STACK)
        .enable_all()
        .build()?;
    if args.detach {
        let started = rt.block_on(crate::daemon_client::ensure_daemon(
            &account,
            args.profile.listen,
            &args.profile.anchors,
        ))?;
        println!(
            "vox daemon: {} in the background; its log is {}",
            match started {
                crate::daemon_client::Daemon::Started => "started",
                crate::daemon_client::Daemon::Running => "already running",
            },
            account.log_file().display()
        );
        return Ok(());
    }
    if args.as_detached {
        // Its own session: the terminal or harness that started the client can close without
        // its hangup reaching the daemon.
        let _ = rustix::process::setsid();
    }
    // **Every stop signal is a clean stop, taken from the start** (V210-108, V210-153): SIGINT,
    // SIGTERM, SIGHUP and SIGQUIT. Taken first, before the lock or any passphrase: a daemon closed
    // with its terminal while it waited there died on the default action.
    let mut stop = Box::pin({
        let _in_runtime = rt.enter();
        daemon_stop_requested()?
    });
    let named = named_node(args)?;
    let managed = args.login_item || crate::update::restart::is_managed_daemon(std::process::id())?;
    // The new daemon, rather than the command that launched it, owns completion.
    let restart = if let Some(old_pid) = args.replace_pid {
        let file = crate::daemon_client::restart_lock(&account)?;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(AppError::Usage(format!(
                        "cannot own the daemon restart: {e}"
                    )));
                }
            }
            let signal = rt.block_on(async {
                tokio::select! {
                    signal = &mut stop => Some(signal),
                    () = tokio::time::sleep(Duration::from_millis(250)) => None,
                }
            });
            if let Some(signal) = signal {
                say(format_args!(
                    "vox daemon: stopped by {} while it waited for restart admission",
                    signal.name()
                ));
                return signal_stop(signal, managed);
            }
        }
        let before = rt
            .block_on(DaemonClient::observe(&account.socket()))
            .map_err(|e| AppError::Usage(format!("cannot confirm the daemon to replace: {e}")))?;
        if before.pid != old_pid {
            return Err(AppError::Usage(
                "the daemon changed before the restart; it was not stopped".into(),
            ));
        }
        let pid = i32::try_from(old_pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .ok_or_else(|| AppError::Usage("the daemon gave an invalid process id".into()))?;
        eprintln!(
            "vox daemon: replacement pid {} owns the restart of pid {old_pid}",
            std::process::id()
        );
        rustix::process::kill_process(pid, rustix::process::Signal::TERM)
            .map_err(|e| AppError::Usage(format!("the daemon could not be stopped: {e}")))?;
        Some(file)
    } else {
        None
    };
    let take = |rt: &tokio::runtime::Runtime| {
        let take = if args.replace_pid.is_some() || startup_admission.is_some() {
            take_account_unlocked
        } else {
            take_account
        };
        take(
            &account,
            rt,
            args.profile.listen,
            &args.profile.anchors,
            args.proxy,
        )
    };
    let mut given = None;
    let (rt, serving) = match take(&rt)? {
        Some(serving) => (rt, serving),
        None if args.no_node || args.replace_pid.is_some() => {
            // **A service manager's daemon waits its turn** (ADR-014 M-9): the login item's
            // launch agent restarts it only after a crash, so one that exited 0 because a daemon
            // a client started was running left nothing behind once that daemon went, and Vox.app,
            // waiting for the login item's daemon, found none until the next login. It waits for
            // the account instead, and serves once the running daemon stops.
            if args.replace_pid.is_none() && crate::daemon_client::restarting(&account)? {
                eprintln!(
                    "vox daemon: a daemon restart is in progress for {}; this one waits for it",
                    account.data_root.display()
                );
            } else {
                eprintln!(
                    "vox daemon: a daemon is already running for {}; this one serves once it stops",
                    account.data_root.display()
                );
            }
            let serving = loop {
                let signal = rt.block_on(async {
                    tokio::select! {
                        signal = &mut stop => Some(signal),
                        () = tokio::time::sleep(Duration::from_millis(250)) => None,
                    }
                });
                if let Some(signal) = signal {
                    say(format_args!(
                        "vox daemon: stopped by {} while it waited",
                        signal.name()
                    ));
                    return signal_stop(signal, managed);
                }
                if let Some(serving) = take(&rt)? {
                    eprintln!("vox daemon: the daemon that was running stopped; this one serves");
                    break serving;
                }
            };
            (rt, serving)
        }
        None => match already_running(args, &account, rt, &mut stop, named.clone())? {
            Handed::Done => return Ok(()),
            // **A daemon that was stopping is waited for, and then this one serves** (ADR-026
            // D-1): started while another let its last node go, it said "the daemon is stopping"
            // and gave up, and whatever started it found no daemon at all.
            Handed::TakeOver { rt, passphrases } => {
                eprintln!(
                    "vox daemon: the daemon that was running for {} is stopping; this one serves \
                     once it has",
                    account.data_root.display()
                );
                given = passphrases;
                let serving = loop {
                    let signal = rt.block_on(async {
                        tokio::select! {
                            signal = &mut stop => Some(signal),
                            () = tokio::time::sleep(Duration::from_millis(100)) => None,
                        }
                    });
                    if let Some(signal) = signal {
                        say(format_args!(
                            "vox daemon: stopped by {} while it waited",
                            signal.name()
                        ));
                        return signal_stop(signal, managed);
                    }
                    if let Some(serving) = take(&rt)? {
                        break serving;
                    }
                };
                (rt, serving)
            }
        },
    };
    if let Some(admission) = startup_admission {
        // fd 0 and the starter's duplicate refer to this same flock. Dropping only our cloned
        // File would leave fd 0 locked; unlock explicitly, now that Serving owns the account.
        admission.unlock()?;
    }
    let _log = crate::daemon_log::Capture::start(&account.log_file(), !args.as_detached)?;
    println!("vox daemon: serving (pid {})", std::process::id());
    drop(restart);
    let router = serving.router.clone();
    let mut attaching = router.attach_kept();

    if let Some(addr) = args.metrics {
        let listener = rt
            .block_on(vox_core::node::status::bind_metrics(addr))
            .map_err(|e| AppError::Usage(e.to_string()))?;
        let bound = listener.local_addr().map_err(AppError::Io)?;
        let r = router.clone();
        rt.spawn(vox_core::node::status::serve_metrics_for(
            listener,
            Some(router.metrics()),
            move || r.attached_handles(),
        ));
        println!("vox daemon: metrics http://{bound}/metrics");
    }

    // The foreground node.
    let foreground = if args.as_detached || args.no_node {
        None
    } else {
        resolve(&account, named)
    };
    match &foreground {
        Some(node) => {
            if let Some(signal) =
                attach_foreground(args, &account, &rt, &mut stop, &router, node, given)?
            {
                // A stop while it asked for a passphrase ends it at once, as it always has.
                // The timeout is made inside the runtime: built outside it, it panicked with "there
                // is no reactor running", so a stop at the prompt crashed instead of stopping.
                let _ = rt.block_on(async {
                    tokio::time::timeout(shutdown_patience(), router.stop_all()).await
                });
                rt.shutdown_background();
                say(format_args!("vox daemon: stopped by {}", signal.name()));
                return signal_stop(signal, managed);
            }
        }
        None if !args.as_detached && !args.no_node && account.nodes_on_disk().is_empty() => {
            eprintln!(
                "vox daemon: no node here yet, so it runs with none; nodes become Ready as they \
                 are made and used"
            );
            println!("vox daemon: control socket {}", account.socket().display());
        }
        None if !args.as_detached && !args.no_node => {
            let nodes = account.nodes_on_disk();
            eprintln!(
                "vox daemon: {} node(s) here and none named, so none is Ready: name one with \
                 --node ({})",
                nodes.len(),
                nodes
                    .iter()
                    .map(NodeName::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("vox daemon: control socket {}", account.socket().display());
        }
        None => println!("vox daemon: control socket {}", account.socket().display()),
    }

    let signal = rt.block_on(async {
        while !attaching.is_empty() {
            tokio::select! {
                signal = &mut stop => return Some(signal),
                () = router.stop_asked() => {
                    say(format_args!("vox daemon: stop requested by the product's control client"));
                    return None;
                },
                _ = attaching.join_next() => {}
            }
        }
        serving.presence.accept_management();
        let idle = async {
            if !args.as_detached {
                return std::future::pending::<()>().await;
            }
            let served = Instant::now();
            let mut since: Option<Instant> = None;
            loop {
                tokio::time::sleep(Duration::from_millis(100)).await;
                // Its data root deleted under it: nothing it serves exists any more.
                if !account.daemon_dir().exists() {
                    return;
                }
                if router.idle() {
                    let t = *since.get_or_insert_with(Instant::now);
                    if t.elapsed() >= IDLE_LINGER && served.elapsed() >= START_GRACE {
                        return;
                    }
                } else {
                    since = None;
                }
            }
        };
        tokio::select! {
            signal = &mut stop => Some(signal),
            () = router.stop_asked() => {
                say(format_args!("vox daemon: stop requested by the product's control client"));
                None
            },
            () = idle => {
                say(format_args!("vox daemon: stop requested by its idle policy"));
                None
            },
        }
    });
    stop_daemon(rt, &router, &serving.presence, signal)?;
    match signal {
        Some(signal) => signal_stop(signal, managed),
        None => Ok(()),
    }
}

/// A start that no retry can change. As the login item (`--login-item`), it is written to
/// [`login_item_log`] and the daemon ends with status 0: launchd restarts the login item only after
/// a failed exit, so it is not started again every ten seconds, and the app quotes the line.
/// Otherwise it is the error, as before.
fn refused_for_good(args: &DaemonArgs, error: AppError) -> Result<(), AppError> {
    if !args.login_item {
        return Err(error);
    }
    // When, in milliseconds since the Unix epoch: the app reads it and shows it to the minute.
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let line = format!("{at} vox daemon will not start: {error}\n");
    eprint!("{line}");
    if let Some(log) = login_item_log() {
        let wrote = log
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| {
                use std::io::Write as _;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log)?
                    .write_all(line.as_bytes())
            });
        if let Err(e) = wrote {
            eprintln!("vox daemon: could not write {}: {e}", log.display());
        }
    }
    Ok(())
}

/// Where the login item says why it did not start: `~/Library/Logs/Vox/login-item.log`, one line
/// `<unix milliseconds> <reason>` per refusal, outside
/// the data root (a data root this version does not read is left byte for byte as it was).
fn login_item_log() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(std::path::PathBuf::from(home).join("Library/Logs/Vox/login-item.log"))
}

/// What a daemon that holds its account runs: its router, its account socket and its lock, each
/// held for as long as this is.
pub(crate) struct Serving {
    /// The router.
    pub router: Router,
    /// The daemon's one presence, closed when it stops (N-43).
    pub presence: Arc<vox_core::node::presence::NetPresence>,
    _socket: vox_core::node::ipc::IpcServer,
    _lock: Arc<Mutex<std::fs::File>>,
}

/// Become the account's daemon (D-1): take its lock, move an older layout into `nodes/` (F-3),
/// and serve the account socket (C-1) through a new router. `None` when another daemon holds
/// the lock.
///
/// # Errors
/// The data root is not one this version reads, the lock fails, an `--anchor` is malformed, or the socket cannot be bound.
pub(crate) fn take_account(
    account: &Account,
    rt: &tokio::runtime::Runtime,
    listen: std::net::SocketAddr,
    anchor_specs: &[String],
    proxy: std::net::SocketAddr,
) -> Result<Option<Serving>, AppError> {
    let admission = crate::daemon_client::restart_lock(account)?;
    match admission.try_lock_shared() {
        Ok(()) => take_account_unlocked(account, rt, listen, anchor_specs, proxy),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(AppError::Usage(format!("cannot admit a daemon start: {e}")))
        }
    }
}

/// Recognize only the exact private restart-lock file inherited as detached stdin. A regular
/// terminal, /dev/null or any unrelated stdin keeps its ordinary meaning and grants no admission.
#[cfg(target_os = "linux")]
fn inherited_startup_admission(account: &Account) -> Result<Option<std::fs::File>, AppError> {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;

    let stdin = std::io::stdin();
    let inherited = std::fs::File::from(stdin.as_fd().try_clone_to_owned()?);
    let actual = inherited.metadata()?;
    if !actual.is_file() {
        return Ok(None);
    }
    let expected = match std::fs::symlink_metadata(account.restart_lock_file()) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if actual.dev() != expected.dev() || actual.ino() != expected.ino() {
        return Ok(None);
    }
    if !expected.is_file()
        || expected.uid() != vox_core::node::paths::my_uid()
        || expected.mode() & 0o077 != 0
    {
        return Err(AppError::Usage(
            "inherited daemon startup admission is not this user's private lock file".into(),
        ));
    }
    inherited.try_lock_shared().map_err(|error| {
        AppError::Usage(format!(
            "cannot retain inherited daemon startup admission: {error}"
        ))
    })?;
    Ok(Some(inherited))
}

/// The caller already holds shared inherited startup admission or exclusive replacement admission.
fn take_account_unlocked(
    account: &Account,
    rt: &tokio::runtime::Runtime,
    listen: std::net::SocketAddr,
    anchor_specs: &[String],
    proxy: std::net::SocketAddr,
) -> Result<Option<Serving>, AppError> {
    // **A data root this version does not read is refused before the lock is taken** (#423):
    // the lock and the pid are writes, and a refused root is left exactly as it was.
    vox_core::node::layout::refuse_old_layout(account)
        .map_err(|e| AppError::Usage(e.to_string()))?;
    let Some(lock) = account
        .try_lock()
        .map_err(|e| AppError::Usage(e.to_string()))?
    else {
        return Ok(None);
    };
    let lock = Arc::new(Mutex::new(lock));
    write_pid(&lock);
    // **What serves this data root is written in it** (ADR-026 F-3), under the lock, so a later
    // release can tell which formats it holds.
    vox_core::node::layout::stamp_format(account, env!("CARGO_PKG_VERSION"))
        .map_err(|e| AppError::Usage(e.to_string()))?;
    let mut anchors = vox_core::nat::bootstrap::BootstrapSet::new();
    for spec in anchor_specs {
        if !spec.trim().is_empty() {
            vox_core::node::link::merge_anchor_spec(&mut anchors, spec)
                .map_err(|e| AppError::Usage(e.to_string()))?;
        }
    }
    // **The daemon's one presence** (ADR-026 D-3, ADR-012 N-41–N-45): one socket and endpoint
    // for every node it attaches, on the data root's kept port (`.daemon/port`), with the relay
    // limits of `.daemon/config`.
    let limits = vox_core::node::circuitstream::RelayLimits::read(&account.daemon_config_file())
        .map_err(AppError::Usage)?;
    let presence = rt
        .block_on(async {
            let (shared, moved) = vox_core::node::presence::NetPresence::bind_kept(
                listen,
                &account.port_file(),
                None,
            )?;
            if let Some(moved) = moved {
                eprintln!("vox daemon: {moved}");
            }
            Ok::<_, vox_core::error::Error>(vox_core::node::presence::NetPresence::start(shared))
        })
        .map_err(|e| AppError::Usage(format!("listen on {listen}: {e}")))?;
    presence.ledger().set_limits(limits);
    // Said once, at start, where this machine's network changes cannot be heard (ADR-012 N-49).
    if let Some(why) = presence.unwatched() {
        eprintln!(
            "vox daemon: {why}; a move to another network is noticed only when a peer is lost"
        );
    }
    let computer_identity =
        vox_core::node::computer::Computer::open(account, &crate::setup::host_name())
            .map_err(|e| AppError::Usage(format!("computer identity: {e}")))?;
    let computer = rt
        .block_on(async {
            vox_core::node::computer::Management::start(
                computer_identity,
                Arc::clone(&presence),
                anchors.clone(),
            )
        })
        .map_err(|e| AppError::Usage(format!("computer management: {e}")))?;
    let router = Router::new(
        account.clone(),
        rt.handle().clone(),
        Defaults {
            computer,
            bind: shared_presence(&presence),
            anchors,
            anchor_specs: anchor_specs.to_vec(),
            listen: listen.to_string(),
            patience: shutdown_patience(),
            proxy: Some(proxy),
        },
    );
    router.register_node_diagnostics();
    // The kept nodes are attaching from before the socket serves (#666): `attach_kept` starts
    // them once it does.
    router.mark_kept_attaching();
    // Staged in proofs only: the window in which a daemon holds the lock and serves nothing yet.
    #[cfg(feature = "test-knobs")]
    if let Some(ms) = std::env::var(TEST_SERVE_DELAY_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        std::thread::sleep(Duration::from_millis(ms).min(TEST_SERVE_DELAY_MAX));
    }
    // Unlike the TUI, a failure here is fatal: serving this socket is the whole job.
    let socket = rt
        .block_on(async {
            vox_core::node::ipc::bind_account(Arc::new(router.clone()), account.socket())
        })
        .map_err(|e| AppError::Usage(format!("control socket: {e}")))?;
    Ok(Some(Serving {
        router,
        presence,
        _socket: socket,
        _lock: lock,
    }))
}

/// Close every descriptor this process holds past stdin, stdout and stderr: what an auto-started
/// daemon inherited from the client that started it. Called before anything of its own is open.
fn close_inherited_fds() {
    #[cfg(target_os = "macos")]
    let dir = "/dev/fd";
    #[cfg(target_os = "linux")]
    let dir = "/proc/self/fd";
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        // Listed first, closed after: the listing's own descriptor is among them, and closing it
        // once the listing is dropped fails harmlessly.
        let fds: Vec<i32> = std::fs::read_dir(dir)
            .map(|d| {
                d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        for fd in fds.into_iter().filter(|fd| *fd > 2) {
            let _ = nix::unistd::close(fd);
        }
    }
}

/// The node `vox daemon` was named (C-3's first step): `--node` / `VOX_NODE`, or a `--profile`
/// other than the default while the clients still pass it.
fn named_node(args: &DaemonArgs) -> Result<Option<NodeName>, AppError> {
    args.node
        .clone()
        .map(|n| NodeName::parse(&n).map_err(|e| AppError::Usage(e.to_string())))
        .transpose()
}

/// The foreground node (C-3): the named one, else the only node on disk, else none. **A daemon
/// runs with zero nodes** (ADR-026 D-2): an empty data root, or several nodes and none named,
/// starts it with none, and nothing is asked for; a passphrase is read only for a node it attaches.
fn resolve(account: &Account, named: Option<NodeName>) -> Option<NodeName> {
    if named.is_some() {
        return named;
    }
    let mut on_disk = account.nodes_on_disk();
    match on_disk.len() {
        1 => on_disk.pop(),
        _ => None,
    }
}

/// Where each node binds: **the daemon's one presence**, for every node (ADR-026 D-3). Every
/// attached node is answered at the same ip:port, by the identity exchange; none binds a socket of
/// its own.
fn shared_presence(presence: &Arc<vox_core::node::presence::NetPresence>) -> crate::host::BindFor {
    let presence = Arc::clone(presence);
    Arc::new(move |_: &NodeName| Some(Bind::Shared(Arc::clone(&presence))))
}

/// The test-only variable that holds a daemon between taking the account lock and serving the
/// account socket, in milliseconds. **Test-only: for proofs; no shipped build reads it**
/// (V210-105). Daemons started together race, and the winner takes the lock before it binds the
/// socket (D-1); a proof stages that window wide, so a client whose own start lost the race is
/// seen waiting for the winner's socket (S-2) every time, not by chance. At most
/// [`TEST_SERVE_DELAY_MAX`], well inside a client's start bound.
#[cfg(feature = "test-knobs")]
const TEST_SERVE_DELAY_ENV: &str = "VOX_TEST_DAEMON_SERVE_DELAY_MS";

/// The longest [`TEST_SERVE_DELAY_ENV`] holds a daemon.
#[cfg(feature = "test-knobs")]
const TEST_SERVE_DELAY_MAX: Duration = Duration::from_secs(5);

/// Write this daemon's pid into the lock file, so a person (or a proof) can see which process
/// holds it.
fn write_pid(lock: &Arc<Mutex<std::fs::File>>) {
    use std::io::{Seek as _, Write as _};
    let mut f = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _ = f.set_len(0);
    let _ = f.seek(io::SeekFrom::Start(0));
    let _ = writeln!(f, "{}", std::process::id());
}

/// The passphrase source `--keep` records: the passphrase file, or none.
fn keep_source(args: &DaemonArgs) -> Option<KeepSource> {
    args.keep.then(|| match &args.passphrase_file {
        Some(p) => KeepSource::File(std::fs::canonicalize(p).unwrap_or_else(|_| p.clone())),
        None => KeepSource::None,
    })
}

/// Attach the foreground node with its passphrases and say what `vox daemon` has always said.
/// `Some(signal)` when a stop came while it asked for a passphrase.
fn attach_foreground(
    args: &DaemonArgs,
    account: &Account,
    rt: &tokio::runtime::Runtime,
    stop: &mut std::pin::Pin<Box<impl std::future::Future<Output = crate::app::StopSignal>>>,
    router: &Router,
    node: &NodeName,
    given: Option<(Zeroizing<String>, Vec<String>)>,
) -> Result<Option<crate::app::StopSignal>, AppError> {
    // Named and not here: refused before any passphrase is asked for.
    if !account.nodes_on_disk().contains(node) {
        return Err(AppError::Usage(format!(
            "there is no node {node} here, so there is no node to make Ready.\n\
             \x20      Make one:  vox node create {node}\n\
             \x20      Then start the daemon again."
        )));
    }
    let interactive = args.passphrase_file.is_none()
        && daemon_env_passphrase().is_none()
        && io::IsTerminal::is_terminal(&io::stdin());
    // Read already, by a start that waited for a stopping daemon: stdin is read once.
    let (identity, rooms) = match given {
        Some(got) => got,
        None => match daemon_passphrases(rt, stop, args.passphrase_file.clone())? {
            Asked::Got(got) => got,
            Asked::Stopped(signal) => return Ok(Some(signal)),
        },
    };
    let rooms: Vec<Zeroizing<String>> = rooms.into_iter().map(Zeroizing::new).collect();
    let attached =
        rt.block_on(router.attach(node, Some(identity), keep_source(args), rooms, Vec::new()));
    if let Err(r) = attached {
        return Err(AppError::Usage(refusal_words(&r, account, node)));
    }
    let Some(handle) = router.handle_of(node) else {
        return Err(AppError::Usage(format!("node {node} could not stay Ready")));
    };
    // **At a terminal, the rooms still closed are asked for** (V210-153), one passphrase at a
    // time, as a piped line would give them; an empty one starts the daemon without them.
    if interactive {
        loop {
            let shut = handle
                .view()
                .channels
                .iter()
                .filter(|c| !c.open && !c.preparing)
                .count();
            if shut == 0 {
                break;
            }
            let prompt = format!(
                "passphrase for a closed room ({shut} closed; Enter to start without them)"
            );
            let line = match ask_without_echo(rt, stop, &prompt) {
                Asked::Got(line) => line?.unwrap_or_default(),
                Asked::Stopped(signal) => return Ok(Some(signal)),
            };
            if line.is_empty() {
                break;
            }
            rt.block_on(open_rooms_by_line(&handle, &line));
        }
    }
    say_held(&handle, account, node);
    Ok(None)
}

/// The lines a started daemon prints: what is held, by id, because the names cannot be shown for
/// rooms that stayed closed and a silent daemon is how that went unnoticed.
fn say_held(handle: &vox_core::node::actor::NodeHandle, account: &Account, node: &NodeName) {
    let view = handle.view();
    let (open, shut) = (
        view.channels.iter().filter(|c| c.open).count(),
        view.channels
            .iter()
            .filter(|c| !c.open && !c.preparing)
            .count(),
    );
    let preparing = view.channels.iter().filter(|c| c.preparing).count();
    if preparing > 0 {
        eprintln!(
            "vox daemon: node {node} is Ready; {preparing} room(s) are preparing saved history"
        );
    }
    if shut > 0 {
        eprintln!(
            "vox daemon: node {node}: {open} room(s) open, {shut} still closed — a closed room \
             answers nothing but `room list`"
        );
    }
    let fp = view
        .identity
        .map(|i| vox_core::node::link::b32_encode(&i.fingerprint))
        .unwrap_or_default();
    println!("vox daemon: identity {fp} (node {node})");
    println!("vox daemon: control socket {}", account.socket().display());
    for room in view.open_channels {
        println!(
            "vox daemon: holding room {} open (node {node})",
            vox_core::node::link::b32_encode(&room.channel_id)
        );
    }
}

/// What a person is told when the foreground node will not attach: what to do, not which variant
/// lost.
pub(crate) fn refusal_words(r: &Refusal, account: &Account, node: &NodeName) -> String {
    match r {
        // A new person is sent here by `vox room list`'s "start one: vox daemon", and this is
        // the second thing they see: it says that `vox id` is what makes an identity.
        Refusal::NoIdentity { .. } | Refusal::NoSuchNode { .. } => format!(
            "this node has no identity yet, so there is nothing to unlock.\n\
             \x20      Make one:  vox id\n\
             \x20      Then start the daemon again. Node: {}",
            account.node_dir(node).display()
        ),
        Refusal::WrongPassphrase { .. } => "that identity passphrase is wrong.\n       The first \
             line piped to `vox daemon` is the identity passphrase; lines after it open rooms."
            .to_owned(),
        Refusal::Failed { why, .. } => why.clone(),
        other => other.to_string(),
    }
}

/// Keep SA_SIGINFO's sender without logging or process inspection in a signal handler.
fn daemon_stop_requested() -> Result<impl Future<Output = crate::app::StopSignal>, AppError> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    use signal_hook::iterator::{exfiltrator::WithOrigin, SignalsInfo};
    let mut signals = SignalsInfo::<WithOrigin>::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT])?;
    struct Close(signal_hook::iterator::Handle);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close();
        }
    }
    let close = Close(signals.handle());
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        if let Some(origin) = signals.forever().next() {
            let signal = match origin.signal {
                SIGINT => crate::app::StopSignal::Interrupt,
                SIGHUP => crate::app::StopSignal::Hangup,
                SIGQUIT => crate::app::StopSignal::Quit,
                _ => crate::app::StopSignal::Terminate,
            };
            match origin.process {
                Some(sender) => say(format_args!(
                    "vox daemon: stop requested by {}, sender pid {}",
                    signal.name(),
                    sender.pid
                )),
                None => say(format_args!(
                    "vox daemon: stop requested by {}, sender unavailable",
                    signal.name()
                )),
            }
            let _ = send.send(signal);
        }
    });
    Ok(async move {
        let _close = close;
        match receive.await {
            Ok(signal) => signal,
            Err(_) => std::future::pending().await,
        }
    })
}

fn signal_stop(signal: crate::app::StopSignal, managed: bool) -> Result<(), AppError> {
    if !managed {
        return Ok(());
    }
    Err(AppError::Refused {
        code: 71,
        message: format!(
            "daemon stopped by {}; a service manager may start it again",
            signal.name()
        ),
    })
}

/// Detach every node and end the daemon. A completed stop exits zero; the managed daemon's
/// caller applies the nonzero signal status after this clean shutdown.
pub(crate) fn stop_daemon(
    rt: tokio::runtime::Runtime,
    router: &Router,
    presence: &vox_core::node::presence::NetPresence,
    signal: Option<crate::app::StopSignal>,
) -> Result<(), AppError> {
    let why = signal.map_or_else(|| "request".to_owned(), |s| s.name().to_owned());
    if signal.is_some() {
        say(format_args!("vox daemon: shutting down on {why}"));
    }
    let patience = shutdown_patience();
    let finished = rt.block_on(async {
        let finished =
            tokio::time::timeout(patience + Duration::from_millis(500), router.stop_all())
                .await
                .unwrap_or(false);
        // Every node is detached: the presence goes, and with it the port mapping (N-43): what
        // became of each mapping is said (N-56).
        for line in presence.close().await {
            say(format_args!("vox daemon: {line}"));
        }
        finished
    });
    // The same bound on the runtime itself: dropping it waits for every blocking task, and a sync
    // session runs on one.
    rt.shutdown_timeout(SHUTDOWN_PATIENCE);
    if !finished {
        // **A stop that gave up is not a stop** (decider, V210-93). The daemon leaves, as it must,
        // but a node's ordered stop was cut short: the closes it had not yet sent never left, and
        // those peers learn it went only by their own timeouts.
        return Err(AppError::Refused {
            code: 1,
            message: format!(
                "the daemon did not finish stopping on {why} within {}s: its node was mid-way \
                 through a network exchange with a peer that is not answering. It left anyway, so \
                 a peer it had not yet said goodbye to learns it went only when its connection \
                 times out",
                patience.as_secs_f64()
            ),
        });
    }
    if signal.is_some() {
        say(format_args!("vox daemon: stopped by {why}"));
    } else {
        say(format_args!("vox daemon: stopped"));
    }
    Ok(())
}

/// Another daemon holds the account (D-1). Started by a client, there is nothing to do. Naming a
/// node, hand the node to the running daemon as a held session and stay until a stop signal.
/// What a `vox daemon` that found another running did.
enum Handed {
    /// It handed its node to the running daemon and held it there until it was stopped, or there
    /// was nothing to hand.
    Done,
    /// The running daemon is stopping, or stopped while this one held its node there: this one is
    /// to serve once the account is free, with the passphrases it has read.
    TakeOver {
        rt: tokio::runtime::Runtime,
        passphrases: Option<(Zeroizing<String>, Vec<String>)>,
    },
}

fn already_running(
    args: &DaemonArgs,
    account: &Account,
    rt: tokio::runtime::Runtime,
    stop: &mut std::pin::Pin<Box<impl std::future::Future<Output = crate::app::StopSignal>>>,
    named: Option<NodeName>,
) -> Result<Handed, AppError> {
    let running = |why: &str| {
        format!(
            "a daemon is already running for {}{why}",
            account.data_root.display()
        )
    };
    let socket = account.socket();
    // **The daemon that holds the lock may not be serving yet** (D-1): daemons started together
    // race, and the winner takes the lock before it binds the account socket. A loser waits for
    // the socket to answer, as a client starting a daemon does (S-2), before handing its node
    // over; it said "nothing is listening on the control socket" and exited.
    let answering = rt.block_on(async {
        let t0 = std::time::Instant::now();
        loop {
            if DaemonClient::open(&socket).await.is_ok() {
                return true;
            }
            if t0.elapsed() >= crate::daemon_client::START_WITHIN {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    if !answering {
        if crate::daemon_client::restarting(account)? {
            return Err(AppError::Usage(format!(
                "a daemon restart is in progress for {}, but it did not answer within {} s; see {} and retry",
                account.data_root.display(),
                crate::daemon_client::START_WITHIN.as_secs(),
                account.log_file().display()
            )));
        }
        return Err(AppError::Refused {
            code: 1,
            message: format!(
                "a daemon holds the account lock for {}, but nothing answered on {} within {} s; \
                 its log is {}",
                account.data_root.display(),
                socket.display(),
                crate::daemon_client::START_WITHIN.as_secs(),
                account.log_file().display()
            ),
        });
    }
    // Check the running release before asking for any passphrase or treating a detached start as done.
    if args.as_detached {
        eprintln!("vox daemon: {}", running(""));
        return Ok(Handed::Done);
    }
    let node = match named.or_else(|| {
        let mut d = account.nodes_on_disk();
        (d.len() == 1).then(|| d.pop()).flatten()
    }) {
        Some(n) => n,
        None => {
            return Err(AppError::Refused {
                code: 1,
                message: running("; name a node with --node to make it Ready"),
            })
        }
    };
    let (identity, rooms) = match daemon_passphrases(&rt, stop, args.passphrase_file.clone())? {
        Asked::Got(got) => got,
        Asked::Stopped(signal) => {
            say(format_args!("vox daemon: stopped by {}", signal.name()));
            return Ok(Handed::Done);
        }
    };
    // What this start read, for a takeover: stdin is read once.
    let read = (identity.clone(), rooms.clone());
    let stopping = |r: &Refusal| matches!(r, Refusal::Stopping);
    let held = rt.block_on(async {
        if let Some(keep) = keep_source(args) {
            let mut d = crate::account_client::AccountClient::open(account, None)
                .await
                .map_err(|e| AppError::Usage(e.to_string()))?;
            match d
                .request(DaemonRequest::Attach {
                    node: node.clone(),
                    passphrase: Some(identity.clone()),
                    keep: Some(keep),
                    rooms: Vec::new(),
                    anchors: args.profile.anchors.clone(),
                })
                .await
                .map_err(|e| AppError::Usage(e.to_string()))?
            {
                DaemonFrame::Attached(_, notes) => {
                    for note in &notes {
                        eprintln!("vox daemon: {note}");
                    }
                }
                DaemonFrame::Refused(r) if stopping(&r) => return Ok(None),
                DaemonFrame::Refused(r) => {
                    return Err(AppError::Usage(refusal_words(&r, account, &node)))
                }
                other => return Err(crate::client::unexpected_daemon(&other)),
            }
        }
        let at = vox_core::node::ipc::NodeSocket {
            using: UseNode {
                node: node.clone(),
                attach: AttachMode::Hold,
                passphrase: Some(identity),
                anchors: args.profile.anchors.clone(),
            },
            ..vox_core::node::ipc::NodeSocket::one_shot(socket.clone(), node.clone())
        };
        let client = crate::account_client::AccountClient::open_node(account, &at)
            .await
            .map_err(|e| AppError::Usage(e.to_string()))?;
        let mut client = match client {
            Ok(client) => client,
            Err(r) if stopping(&r) => return Ok(None),
            Err(r) => return Err(AppError::Usage(refusal_words(&r, account, &node))),
        };
        for line in &rooms {
            open_rooms_over_socket(&mut client, line).await;
        }
        Ok::<_, AppError>(Some(client))
    })?;
    let Some(held) = held else {
        return Ok(Handed::TakeOver {
            rt,
            passphrases: Some(read),
        });
    };
    let fp = held
        .me()
        .map(|f| vox_core::node::link::b32_encode(&f))
        .unwrap_or_default();
    println!("vox daemon: identity {fp} (node {node})");
    println!("vox daemon: control socket {}", socket.display());
    println!("vox daemon: node {node} is held by the daemon already running here");
    let mut held = held;
    let ended = rt.block_on(async {
        tokio::select! {
            signal = stop => Ok(signal),
            gone = held.closed() => Err(gone),
        }
    });
    match ended {
        Ok(signal) => {
            // Closing the connection lets the node go: it detaches unless something else holds
            // it, or it was kept.
            drop(held);
            rt.shutdown_timeout(SHUTDOWN_PATIENCE);
            say(format_args!("vox daemon: stopped by {}", signal.name()));
            Ok(Handed::Done)
        }
        // **The daemon holding the node stopped, and this one was not asked to**: it serves the
        // node itself once that daemon has let the account go (ADR-026 D-1), rather than ending
        // with it.
        Err(()) => Ok(Handed::TakeOver {
            rt,
            passphrases: Some(read),
        }),
    }
}

/// [`open_rooms_by_line`] over the socket: the whole line as a passphrase for every closed room,
/// then `<room> <passphrase>`.
async fn open_rooms_over_socket(client: &mut IpcClient, line: &str) {
    let Ok(Frame::Rooms { rooms }) = client.rooms().await else {
        return;
    };
    let mut opened = false;
    for (channel_id, _, open, _, preparing, ..) in &rooms {
        if *open || *preparing {
            continue;
        }
        if let Ok(Frame::Ok) = client
            .request(&Request::OpenRoom {
                channel_id: *channel_id,
                passphrase: Zeroizing::new(line.to_owned()),
            })
            .await
        {
            opened = true;
        }
    }
    if opened {
        return;
    }
    if let Some((room, pass)) = line.split_once(' ') {
        let ids: Vec<_> = rooms.iter().map(|(id, ..)| *id).collect();
        if let Ok(id) = crate::tunnel_cli::resolve_prefix(room, &ids) {
            let _ = client
                .request(&Request::OpenRoom {
                    channel_id: id,
                    passphrase: Zeroizing::new(pass.to_owned()),
                })
                .await;
        }
    }
}
