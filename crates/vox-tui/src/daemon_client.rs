//! Starting the account's daemon from a client (ADR-026 S-2).
//!
//! A client that may attach a node first respects any enrolled manager's startup authority.
//! Only an unenrolled account may start `vox daemon` detached. Detached startup captures output
//! privately, then in the bounded `<data root>/.daemon/log`, and waits up to [`START_WITHIN`].
//! Competing detached starters still converge on the account lock (D-1).

use std::path::Path;
use std::time::{Duration, Instant};

use vox_core::node::daemonipc::DaemonClient;
use vox_core::node::paths::Account;

#[cfg(target_os = "linux")]
use crate::account_client::AccountClient;
use crate::app::AppError;

/// How long a client waits for a daemon it started, or for a room first seen preparing.
pub const START_WITHIN: Duration = Duration::from_secs(15);

/// Cadence for a client checking whether the node has become available.
pub(crate) const NODE_WAIT_POLL: Duration = Duration::from_millis(50);

/// The whole time an agent hook gives a daemon probe and cold start before returning its bounded
/// answer. The daemon continues under its reaper and the next turn uses the saved registration.
const HOOK_WITHIN: Duration = Duration::from_millis(500);

/// The hidden flag a client starts the daemon with: no foreground node, its own session, and an
/// exit once it has no node and no connection (L-8).
pub const AS_DETACHED: &str = "--as-detached";

/// What [`ensure_daemon`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Daemon {
    /// One was running already.
    Running,
    /// This call started it.
    Started,
}

/// A bounded handoff observation. Terminal failures remain `Err(AppError)`.
#[derive(Debug)]
pub(crate) enum Handoff<T> {
    Completed(T),
    Pending(String),
    Unconfirmed(String),
}

impl<T> Handoff<T> {
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Handoff<U> {
        match self {
            Self::Completed(value) => Handoff::Completed(f(value)),
            Self::Pending(why) => Handoff::Pending(why),
            Self::Unconfirmed(why) => Handoff::Unconfirmed(why),
        }
    }

    pub(crate) fn report(&self) {
        match self {
            Self::Completed(_) => {}
            Self::Pending(why) => eprintln!("vox: daemon handoff pending: {why}; run `vox daemon --restart` to observe/retry"),
            Self::Unconfirmed(why) => eprintln!("vox: daemon handoff unconfirmed: {why}; inspect the daemon log and run `vox daemon --restart`"),
        }
    }
}

/// Observational identity only: never authority to signal a process recovered from disk.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ProcessIdentity {
    pub(crate) pid: u32,
    born: [u64; 2],
}

impl ProcessIdentity {
    pub(crate) fn capture(pid: u32) -> Result<Option<Self>, AppError> {
        #[cfg(target_os = "linux")]
        {
            let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
                Ok(stat) => stat,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            if stat
                .rsplit_once(") ")
                .and_then(|(_, fields)| fields.split_whitespace().next())
                .is_some_and(|state| matches!(state, "Z" | "X"))
            {
                return Ok(None);
            }
            let ticks = stat
                .rsplit_once(") ")
                .and_then(|(_, fields)| fields.split_whitespace().nth(19))
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| {
                    AppError::Usage("cannot establish replacement process birth identity".into())
                })?;
            Ok(Some(Self {
                pid,
                born: [ticks, 0],
            }))
        }
        #[cfg(target_os = "macos")]
        {
            let raw = i32::try_from(pid)
                .map_err(|_| AppError::Usage("invalid replacement PID".into()))?;
            match libproc::proc_pid::pidinfo::<libproc::bsd_info::BSDInfo>(raw, 0) {
                Ok(info) if info.pbi_status == 5 => Ok(None), // Darwin SZOMB: exited, not a live replacement.
                Ok(info) => Ok(Some(Self {
                    pid,
                    born: [info.pbi_start_tvsec, info.pbi_start_tvusec],
                })),
                Err(error) => {
                    let process = rustix::process::Pid::from_raw(raw)
                        .ok_or_else(|| AppError::Usage("invalid replacement PID".into()))?;
                    if matches!(
                        rustix::process::test_kill_process(process),
                        Err(rustix::io::Errno::SRCH)
                    ) {
                        Ok(None)
                    } else {
                        Err(AppError::Usage(format!(
                            "cannot inspect replacement process identity: {error}"
                        )))
                    }
                }
            }
        }
    }

    pub(crate) fn is_current(&self) -> Result<bool, AppError> {
        Ok(Self::capture(self.pid)?.as_ref() == Some(self))
    }
}

/// Request and terminal facts survive the bounded caller. Prepared/deferred is not a request.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum StartReceipt {
    Prepared,
    ManagerDeferred,
    Requesting,
    ManagerRequested,
    Started(ProcessIdentity),
    Failed(String),
    Exited {
        why: String,
        identity: Option<ProcessIdentity>,
    },
}

pub(crate) fn read_start_receipt(path: &Path) -> Result<StartReceipt, AppError> {
    serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|e| AppError::Usage(format!("cannot read daemon handoff request receipt: {e}")))
}

pub(crate) fn write_start_receipt(path: &Path, receipt: &StartReceipt) -> Result<(), AppError> {
    let dir = path
        .parent()
        .ok_or_else(|| AppError::Usage("invalid handoff receipt path".into()))?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(file.as_file_mut(), receipt)
        .map_err(|e| AppError::Usage(format!("cannot encode daemon handoff receipt: {e}")))?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// What the hook's bounded daemon path found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDaemon {
    /// A daemon greeted on this version.
    Ready,
    /// This hook started a daemon which is still preparing its control socket.
    Starting,
    /// The existing daemon socket did not answer within the hook's bound. It must not be raced by
    /// another daemon start.
    Unanswered,
    /// A restart owns startup: the hook may wait, but must never start a daemon.
    Restarting,
    /// This account's login item is starting the daemon: a restart the hook waits for, said as
    /// the login item's.
    #[cfg(target_os = "macos")]
    LoginItem,
    /// The login-item lookup did not finish; daemon ownership is unknown.
    #[cfg(target_os = "macos")]
    StartupUnchecked,
}

/// Make sure `account`'s daemon is running: if its socket does not answer, start one detached,
/// listening on `listen`, and wait for it.
///
/// # Errors
/// If the daemon cannot be started, or does not answer within [`START_WITHIN`]: the error says so
/// and quotes the end of the daemon's log.
pub async fn ensure_daemon(
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
) -> Result<Daemon, AppError> {
    #[cfg(target_os = "linux")]
    if AccountClient::try_existing(account).await?.is_some() {
        return Ok(Daemon::Running);
    }
    #[cfg(target_os = "linux")]
    let service_pid = wait_for_service(account).await?;
    let socket = account.socket();
    match DaemonClient::open_noting(&socket, Some(crate::client::say_daemon_waiting)).await {
        Ok(daemon) => {
            #[cfg(target_os = "linux")]
            if service_pid.is_some_and(|pid| pid != daemon.pid) {
                return Err(AppError::Usage(
                    "the daemon changed after the service ownership check; no daemon was started; retry".into(),
                ));
            }
            #[cfg(not(target_os = "linux"))]
            let _ = daemon;
            return Ok(Daemon::Running);
        }
        // **A daemon that took the connection and has not greeted is running**: busy, or stopped
        // (Ctrl-Z). Starting another would only meet its lock (D-1) and wait out the start bound
        // silently; this says what it is, and how to go on.
        Err(e @ vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Silent { .. })) => {
            return Err(AppError::Usage(format!("{e}")))
        }
        // **Root can use no daemon, and is told so at once** (ADR-026 C-1): starting one would
        // only wait out the start bound and blame the start.
        Err(e @ vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Root)) => {
            return Err(AppError::Usage(format!("{e}")))
        }
        Err(_) => {}
    }
    #[cfg(target_os = "linux")]
    if service_pid.is_some() {
        return Err(AppError::Usage(
            "the enrolled service stopped answering after its ownership check; no detached daemon was started; inspect `vox daemon service status` and retry".into(),
        ));
    }
    if restarting(account)? {
        if wait_for_restart(account, START_WITHIN).await? {
            return Ok(Daemon::Running);
        }
        return Err(AppError::Usage(format!(
            "the restarting daemon did not answer within {} s; see {} and retry",
            START_WITHIN.as_secs(),
            account.log_file().display()
        )));
    }
    #[cfg(target_os = "macos")]
    {
        let began = Instant::now();
        let manager = tokio::time::timeout(
            vox_core::node::ipc::ANSWER_WITHIN,
            crate::update::restart::pending_login_item(account),
        )
        .await
        .map_err(|_| AppError::Usage(
            "the login item did not answer the daemon startup check within 10 s; no daemon was started. Check Keep Running in Vox.app and the daemon log, then retry.".into(),
        ))??;
        if let Some(manager) = manager {
            manager.wait(&socket, None, true, began).await?;
            return Ok(Daemon::Running);
        }
    }
    start_daemon(
        &std::env::current_exe()?,
        account,
        listen,
        anchors,
        env!("CARGO_PKG_VERSION"),
    )
    .await
}

/// Find or begin a daemon for an agent hook, without making the model's turn wait for network
/// presence and computer management to finish. A newly started child is owned by a reaper thread
/// before this returns.
///
/// # Errors
/// As [`ensure_daemon`], when an existing daemon is unusable or the new child definitely failed
/// before the hook's short bound.
pub async fn ensure_daemon_for_hook(
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
) -> Result<HookDaemon, AppError> {
    let began = Instant::now();
    let socket = account.socket();
    #[cfg(target_os = "linux")]
    match tokio::time::timeout(HOOK_WITHIN, AccountClient::try_existing(account)).await {
        Ok(Ok(Some(_))) => return Ok(HookDaemon::Ready),
        Ok(Ok(None)) => {}
        Ok(Err(error)) => return Err(error),
        Err(_) => return Ok(HookDaemon::Unanswered),
    }
    #[cfg(target_os = "linux")]
    let service_pid = {
        use crate::daemon_service::ServiceObservation as Service;
        match tokio::time::timeout(
            HOOK_WITHIN.saturating_sub(began.elapsed()),
            crate::daemon_service::observe(account),
        )
        .await
        {
            Ok(Ok(Service::Unenrolled)) => None,
            Ok(Ok(Service::Active { main_pid })) => Some(main_pid),
            Ok(Ok(Service::Pending)) => return Ok(HookDaemon::Restarting),
            Ok(Ok(Service::Inactive)) => return Err(service_stopped(false)),
            Ok(Ok(Service::Failed)) => return Err(service_stopped(true)),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                eprintln!("vox: service ownership check did not finish; no daemon was started; retry next turn");
                return Ok(HookDaemon::Unanswered);
            }
        }
    };
    if restarting(account)? {
        eprintln!("vox: waiting for the daemon restart");
        return Ok(HookDaemon::Restarting);
    }
    let greeted = tokio::time::timeout(
        HOOK_WITHIN.saturating_sub(began.elapsed()),
        DaemonClient::open_noting(&socket, Some(crate::client::say_daemon_waiting)),
    )
    .await;
    match greeted {
        Err(_) if restarting(account)? => {
            eprintln!("vox: waiting for the daemon restart");
            return Ok(HookDaemon::Restarting);
        }
        Err(_) => return Ok(HookDaemon::Unanswered),
        Ok(Ok(daemon)) => {
            #[cfg(target_os = "linux")]
            if service_pid.is_some_and(|pid| pid != daemon.pid) {
                return Err(AppError::Usage(
                    "the daemon changed after the service ownership check; no daemon was started; retry next turn".into(),
                ));
            }
            #[cfg(not(target_os = "linux"))]
            let _ = daemon;
            return Ok(HookDaemon::Ready);
        }
        Ok(Err(e @ vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Silent { .. }))) => {
            return Err(AppError::Core(e))
        }
        Ok(Err(e @ vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Root))) => {
            return Err(AppError::Core(e))
        }
        Ok(Err(
            e @ vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Protocol { .. }),
        )) => return Err(AppError::Core(e)),
        Ok(Err(_)) => {}
    }
    #[cfg(target_os = "linux")]
    if service_pid.is_some() {
        return Ok(HookDaemon::Unanswered);
    }
    if restarting(account)? {
        eprintln!("vox: waiting for the daemon restart");
        return Ok(HookDaemon::Restarting);
    }
    #[cfg(target_os = "macos")]
    {
        let check = crate::update::restart::pending_login_item(account);
        let manager =
            tokio::time::timeout(HOOK_WITHIN.saturating_sub(began.elapsed()), check).await;
        match manager {
            Ok(Ok(None)) => {}
            Ok(Ok(Some(_))) => {
                eprintln!("vox: waiting for the daemon restart");
                return Ok(HookDaemon::LoginItem);
            }
            Err(_) => {
                eprintln!("vox: the login-item startup check did not finish; no daemon was started; retry on the next turn");
                return Ok(HookDaemon::StartupUnchecked);
            }
            Ok(Err(e)) => return Err(e),
        }
    }
    #[cfg(target_os = "linux")]
    let admission = {
        use crate::daemon_service::ServiceObservation as Service;
        let Some(admission) = try_startup_admission(account, StartupAccess::Shared)? else {
            return Ok(HookDaemon::Restarting);
        };
        match tokio::time::timeout(
            HOOK_WITHIN.saturating_sub(began.elapsed()),
            crate::daemon_service::observe(account),
        )
        .await
        {
            Ok(Ok(Service::Unenrolled)) => Some(admission),
            Ok(Ok(Service::Pending | Service::Active { .. })) => return Ok(HookDaemon::Restarting),
            Ok(Ok(Service::Inactive)) => return Err(service_stopped(false)),
            Ok(Ok(Service::Failed)) => return Err(service_stopped(true)),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(HookDaemon::Unanswered),
        }
    };
    #[cfg(not(target_os = "linux"))]
    let admission = None;
    let remaining = HOOK_WITHIN.saturating_sub(began.elapsed());
    start_daemon_bounded(
        &std::env::current_exe()?,
        account,
        listen,
        anchors,
        env!("CARGO_PKG_VERSION"),
        remaining,
        Start::Hook,
        None,
        admission,
    )
    .await
    .map(|answer| match answer {
        Handoff::Completed(_) => HookDaemon::Ready,
        Handoff::Pending(_) | Handoff::Unconfirmed(_) => HookDaemon::Starting,
    })
}

#[cfg(target_os = "linux")]
fn service_stopped(failed: bool) -> AppError {
    AppError::Usage(format!(
        "the enrolled Vox user service is {}; no detached daemon was started. Inspect `vox daemon service status`, then explicitly run `vox daemon service start`",
        if failed { "failed" } else { "inactive" }
    ))
}

#[cfg(target_os = "linux")]
async fn wait_for_service(account: &Account) -> Result<Option<u32>, AppError> {
    use crate::daemon_service::ServiceObservation as Service;
    let deadline = tokio::time::Instant::now() + START_WITHIN;
    let mut waiting = false;
    loop {
        let observed = tokio::time::timeout_at(deadline, crate::daemon_service::observe(account))
            .await.map_err(|_| AppError::Usage(
                "the service ownership/startup check did not finish; no detached daemon was started; inspect `vox daemon service status` and retry".into()
            ))??;
        match observed {
            Service::Unenrolled => return Ok(None),
            Service::Active { main_pid } => return Ok(Some(main_pid)),
            Service::Inactive => return Err(service_stopped(false)),
            Service::Failed => return Err(service_stopped(true)),
            Service::Pending => {
                if !waiting {
                    eprintln!("vox: waiting for the systemd user service");
                    waiting = true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(AppError::Usage(
                        "the service has not greeted yet; no detached daemon was started; inspect `vox daemon service status` and retry".into()
                    ));
                }
                tokio::time::sleep(NODE_WAIT_POLL).await;
            }
        }
    }
}

/// Start `exe` as `account`'s daemon, detached, listening on `listen`, and wait for `expected_version`:
/// [`ensure_daemon`]'s current version, or `vox update`'s selected upgrade or rollback version.
///
/// # Errors
/// As [`ensure_daemon`].
pub async fn start_daemon(
    exe: &Path,
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
    expected_version: &str,
) -> Result<Daemon, AppError> {
    // The decision and spawn share admission with explicit enrollment. The child inherits the
    // same flock through stdin and releases it only after taking its own account lock.
    #[cfg(target_os = "linux")]
    let admission = {
        let admission = try_startup_admission(account, StartupAccess::Shared)?
            .ok_or_else(|| AppError::Usage(
                "a service operation or daemon replacement owns startup; no daemon was started; retry".into()
            ))?;
        if let Some(pid) = wait_for_service(account).await? {
            let daemon = DaemonClient::open(&account.socket()).await?;
            if daemon.pid != pid || daemon.version != expected_version {
                return Err(AppError::Usage(
                    "the service daemon changed or is not the requested version; no daemon was started; retry".into(),
                ));
            }
            return Ok(Daemon::Running);
        }
        Some(admission)
    };
    #[cfg(not(target_os = "linux"))]
    let admission = None;
    // Ordinary interactive startup still requires a definitive answer.
    start_daemon_bounded(
        exe,
        account,
        listen,
        anchors,
        expected_version,
        START_WITHIN,
        Start::Client,
        None,
        admission,
    )
    .await
    .map(|answer| match answer {
        Handoff::Completed(daemon) => daemon,
        _ => unreachable!("interactive startup does not return pending"),
    })
}

/// Start for an update/restart without turning an observation bound into a failure.
pub(crate) async fn start_for_handoff(
    exe: &Path,
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
    expected_version: &str,
    admission: Option<std::fs::File>,
    receipt: Option<&Path>,
) -> Result<Handoff<Daemon>, AppError> {
    #[cfg(target_os = "linux")]
    let admission = {
        use crate::daemon_service::ServiceObservation as Service;
        let admission = match admission {
            Some(guard) => guard,
            None => match try_startup_admission(account, StartupAccess::Shared)? {
                Some(guard) => guard,
                None => return Ok(Handoff::Unconfirmed(
                    "startup admission is owned by another operation; no replacement was requested"
                        .into(),
                )),
            },
        };
        match crate::daemon_service::observe_for_install(account, exe).await? {
            Service::Unenrolled => Some(admission),
            Service::Inactive => {
                return Ok(Handoff::Unconfirmed(
                    "the enrolled service is stopped; no detached replacement was requested".into(),
                ))
            }
            Service::Failed => return Err(service_stopped(true)),
            Service::Pending | Service::Active { .. } => return Ok(Handoff::Unconfirmed(
                "service authority changed before detached startup; no replacement was requested"
                    .into(),
            )),
        }
    };
    start_daemon_bounded(
        exe,
        account,
        listen,
        anchors,
        expected_version,
        START_WITHIN,
        Start::Handoff,
        receipt,
        admission,
    )
    .await
}

/// The replacement owns the handoff before it signals the old daemon.
#[allow(clippy::too_many_arguments)] // Exact target, prior owner and original request receipt.
pub(crate) async fn replace_daemon(
    exe: &Path,
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
    expected_version: &str,
    old_pid: u32,
    within: Duration,
    receipt: Option<&Path>,
) -> Result<Handoff<Daemon>, AppError> {
    start_daemon_bounded(
        exe,
        account,
        listen,
        anchors,
        expected_version,
        within,
        Start::Replacement(old_pid),
        receipt,
        None,
    )
    .await
}

/// This flock is held by the replacement until it serves, not by its mortal caller.
pub(crate) fn restart_lock(account: &Account) -> Result<std::fs::File, AppError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    vox_core::node::layout::refuse_old_layout(account)
        .map_err(|e| AppError::Usage(e.to_string()))?;
    vox_core::node::paths::create_private_dir(&account.daemon_dir())
        .map_err(|e| AppError::Usage(e.to_string()))?;
    Ok(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(account.restart_lock_file())?)
}

/// All Linux enrollment and detached-start decisions use the existing restart admission flock.
/// Shared starters pass the same open file description to the child through stdin, so a hook's
/// exit cannot release admission before the child takes its account lock or exits.
/// Exclusive enrollment retains its guard through publication and the manager start request.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(crate) enum StartupAccess {
    Shared,
    Exclusive,
}

#[cfg(target_os = "linux")]
pub(crate) fn try_startup_admission(
    account: &Account,
    access: StartupAccess,
) -> Result<Option<std::fs::File>, AppError> {
    let file = restart_lock(account)?;
    let acquired = match access {
        StartupAccess::Shared => file.try_lock_shared(),
        StartupAccess::Exclusive => file.try_lock(),
    };
    match acquired {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(AppError::Usage(format!(
            "cannot acquire daemon startup admission: {e}"
        ))),
    }
}

pub(crate) fn restarting(account: &Account) -> Result<bool, AppError> {
    let file = restart_lock(account)?;
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(AppError::Usage(format!(
            "cannot check the daemon restart: {e}"
        ))),
    }
}

async fn wait_for_restart(account: &Account, within: Duration) -> Result<bool, AppError> {
    eprintln!("vox: waiting for the daemon restart");
    let began = Instant::now();
    loop {
        match tokio::time::timeout(
            within.saturating_sub(began.elapsed()),
            DaemonClient::open(&account.socket()),
        )
        .await
        {
            Ok(Ok(_)) => return Ok(true),
            Ok(Err(vox_core::error::Error::Ipc(
                vox_core::error::IpcHandshake::Unreachable { .. }
                | vox_core::error::IpcHandshake::ClosedBeforeHello,
            ))) => {}
            Ok(Err(error)) => return Err(AppError::Core(error)),
            Err(_) => return Ok(false),
        }
        if began.elapsed() >= within {
            return Ok(false);
        }
        tokio::time::sleep(NODE_WAIT_POLL).await;
    }
}

#[derive(Clone, Copy)]
enum Start {
    Client,
    Hook,
    Handoff,
    Replacement(u32),
}

/// Start the daemon within a bounded observation window. Hooks and handoffs may return
/// unconfirmed; ordinary interactive starts retain their definitive startup requirement.
/// The reaper owns the child before any bounded result can return.
#[allow(clippy::too_many_arguments)] // Startup authority and terminal observation travel together.
async fn start_daemon_bounded(
    exe: &Path,
    account: &Account,
    listen: std::net::SocketAddr,
    anchors: &[String],
    expected_version: &str,
    within: Duration,
    start: Start,
    receipt: Option<&Path>,
    admission: Option<std::fs::File>,
) -> Result<Handoff<Daemon>, AppError> {
    let pending_ok = !matches!(start, Start::Client);
    let replacing = match start {
        Start::Replacement(pid) => Some(pid),
        Start::Client | Start::Hook | Start::Handoff => None,
    };
    let socket = account.socket();
    let log_path = account.log_file();
    vox_core::node::paths::create_private_dir(&account.daemon_dir())
        .map_err(|e| AppError::Usage(e.to_string()))?;
    // Competing starters must not append raw lines to the winning daemon's log.
    // The winning daemon imports these startup diagnostics once it owns the lock.
    // An unlinked file also keeps a failed start's own output available to this caller.
    let startup = tempfile::tempfile()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("daemon")
        .arg(AS_DETACHED)
        .arg("--listen")
        .arg(listen.to_string())
        .arg("--data-dir")
        .arg(&account.data_root)
        .arg("--config-dir")
        .arg(&account.config_dir);
    if let Some(pid) = replacing {
        cmd.arg("--replace-pid").arg(pid.to_string());
    }
    for a in anchors {
        cmd.arg("--anchor").arg(a);
    }
    // Stdio transfers the same flock-bearing open file description through exec without unsafe
    // descriptor manipulation. The detached path never reads a credential from stdin.
    // Keep a duplicate only to release an older helper's admission after its authenticated
    // greeting; safety before then belongs to the child's inherited descriptor, not this caller.
    let parent_admission = admission
        .as_ref()
        .map(std::fs::File::try_clone)
        .transpose()?;
    let stdin = admission.map_or_else(std::process::Stdio::null, std::process::Stdio::from);
    // The daemon reads no passphrase from the client's environment: every node it attaches is
    // given its passphrase over the socket (C-6).
    cmd.env_remove("VOX_IDENTITY_PASSPHRASE")
        .env_remove("VOX_ROOM_PASSPHRASE")
        .stdin(stdin)
        .stdout(startup.try_clone()?)
        .stderr(startup.try_clone()?);
    // Where this start's lines begin: a daemon that fails is reported in its own words, not in
    // an earlier start's.
    let from = std::fs::metadata(&log_path).map_or(0, |m| m.len());
    if let Some(path) = receipt {
        write_start_receipt(path, &StartReceipt::Requesting)?;
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let why = format!(
                "could not start the daemon: {e}; its log is {}",
                log_path.display()
            );
            if let Some(path) = receipt {
                write_start_receipt(path, &StartReceipt::Failed(why.clone()))?;
            }
            return Err(AppError::Usage(why));
        }
    };
    // The child's stdin, not its mortal starter/reaper, owns startup admission.
    drop(cmd);
    // Own the child from the moment it exists. In particular, an agent hook may return while this
    // daemon is still starting; dropping its bounded future must not leave the child unreaped.
    let (ended_tx, ended_rx) = std::sync::mpsc::channel();
    let child_pid = child.id();
    let child_identity = if receipt.is_some() {
        ProcessIdentity::capture(child_pid)
    } else {
        Ok(None)
    };
    let recorded = if let Some(path) = receipt {
        match &child_identity {
            Ok(Some(identity)) => {
                write_start_receipt(path, &StartReceipt::Started(identity.clone()))
            }
            Ok(None) => Ok(()),
            Err(error) => Err(AppError::Usage(error.to_string())),
        }
    } else {
        Ok(())
    };
    let terminal_receipt = receipt.map(Path::to_path_buf);
    let child_identity = child_identity.ok().flatten();
    std::thread::spawn(move || {
        let finish = |result: std::io::Result<std::process::ExitStatus>| {
            if let Some(path) = terminal_receipt.as_ref().filter(|path| path.exists()) {
                let why = match &result {
                    Ok(status) => format!("replacement process {child_pid} exited: {status}"),
                    Err(error) => format!("replacement process observation failed: {error}"),
                };
                let _ = write_start_receipt(
                    path,
                    &StartReceipt::Exited {
                        why,
                        identity: child_identity.clone(),
                    },
                );
            }
            let _ = ended_tx.send(result);
        };
        finish(child.wait());
    });
    recorded?;
    let t0 = Instant::now();
    let mut lost = false;
    let outcome = loop {
        // Once a socket accepts but does not greet, `observe` has its own ten-second bound. Keep
        // that wait inside this caller's (shorter, for a hook) total bound too.
        let remaining = within.saturating_sub(t0.elapsed());
        if !remaining.is_zero() {
            match tokio::time::timeout(remaining, DaemonClient::observe(&socket)).await {
                Ok(Ok(daemon)) if Some(daemon.pid) == replacing => {}
                Ok(Ok(daemon)) => {
                    if daemon.pid == child_pid {
                        // An older target may not consume the inherited guard itself.
                        // Authentication proves this exact child now owns its account lock.
                        if let Some(admission) = &parent_admission {
                            admission.unlock()?;
                        }
                    }
                    if daemon.version != expected_version
                        || (expected_version == env!("CARGO_PKG_VERSION")
                            && daemon.protocol != vox_core::node::ipc::PROTOCOL_VERSION)
                    {
                        break Err(AppError::Usage(
                            "the replacement daemon has the wrong version or protocol".into(),
                        ));
                    }
                    break Ok(Handoff::Completed(Daemon::Started));
                }
                Ok(Err(vox_core::error::Error::Ipc(
                    vox_core::error::IpcHandshake::Unreachable { .. }
                    | vox_core::error::IpcHandshake::Silent { .. },
                )))
                | Err(_) => {}
                // The captured predecessor can accept and close while the owned child replaces it.
                Ok(Err(vox_core::error::Error::Ipc(
                    vox_core::error::IpcHandshake::ClosedBeforeHello,
                ))) if replacing.is_some() => {}
                Ok(Err(error)) => break Err(AppError::Core(error)),
            }
        }
        // **A daemon that ended is not waited for** (S-2): it said why in its log, and the
        // client says it at once. One that ended because another took the lock first left
        // that one answering.
        if !lost {
            match ended_rx.try_recv() {
                Ok(Ok(_)) => {
                    // A real child exit is terminal for this handoff, even if an unrelated
                    // daemon happens to greet on the account socket.
                    if !matches!(start, Start::Handoff | Start::Replacement(_)) {
                        let remaining = within.saturating_sub(t0.elapsed());
                        if !remaining.is_zero()
                            && matches!(
                                tokio::time::timeout(remaining, DaemonClient::observe(&socket)).await,
                                Ok(Ok(daemon)) if daemon.version == expected_version
                                    && (expected_version != env!("CARGO_PKG_VERSION")
                                        || daemon.protocol == vox_core::node::ipc::PROTOCOL_VERSION)
                            )
                        {
                            break Ok(Handoff::Completed(Daemon::Running));
                        }
                    }
                    // **Lost the race to another start** (D-1, S-2): that daemon holds the lock
                    // and may not have bound the socket yet. Its socket is waited for within the
                    // same bound.
                    if !matches!(start, Start::Handoff | Start::Replacement(_))
                        && startup_text(&startup).contains("a daemon is already running")
                    {
                        lost = true;
                        continue;
                    }
                    break Err(AppError::Usage(format!(
                        "the daemon stopped as it started; it said (its log is {}):\n{}",
                        log_path.display(),
                        format_args!("{}\n{}", startup_text(&startup), since(&log_path, from))
                    )));
                }
                Ok(Err(e)) => {
                    break Err(AppError::Usage(format!(
                        "could not wait for the daemon process: {e}; its log is {}",
                        log_path.display()
                    )));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    break Err(AppError::Usage(format!(
                        "could not observe the daemon process; its log is {}",
                        log_path.display()
                    )));
                }
            }
        }
        if t0.elapsed() >= within {
            if pending_ok {
                break Ok(Handoff::Unconfirmed(
                    "the started process has not authenticated on the selected version; startup continues under its owner".into(),
                ));
            }
            break Err(AppError::Usage(format!(
                "the daemon did not start within {} s. Its log, {}, ends:\n{}",
                within.as_secs(),
                log_path.display(),
                format_args!("{}\n{}", startup_text(&startup), tail(&log_path, 20))
            )));
        }
        tokio::time::sleep(NODE_WAIT_POLL).await;
    };
    outcome
}

/// What `path` holds past byte `from`: this start's lines.
fn since(path: &Path, from: u64) -> String {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(bytes.get(from as usize..).unwrap_or(&bytes))
            .trim_end()
            .to_owned(),
        Err(e) => format!("(it could not be read: {e})"),
    }
}

/// Read startup output without moving the child's shared descriptor offset.
fn startup_text(file: &std::fs::File) -> String {
    use std::os::unix::fs::FileExt as _;
    let len = file.metadata().map_or(0, |m| m.len());
    let mut bytes = vec![0; usize::try_from(len.min(64 * 1024)).unwrap_or(0)];
    let read = file
        .read_at(&mut bytes, len.saturating_sub(64 * 1024))
        .unwrap_or(0);
    String::from_utf8_lossy(&bytes[..read])
        .trim_end()
        .to_owned()
}

/// The last `n` lines of `path`, or a note that it could not be read.
fn tail(path: &Path, n: usize) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            lines[lines.len().saturating_sub(n)..].join("\n")
        }
        Err(e) => format!("(it could not be read: {e})"),
    }
}
