//! Explicit, account-owned Linux systemd user service.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use vox_core::node::daemonipc::{DaemonClient, DaemonFrame, DaemonRequest};
use vox_core::node::paths::Account;

use crate::app::AppError;
use crate::cli::DaemonServiceCommand;

const UNIT: &str = "vox-daemon.service";

/// Manager ownership and progress, independent of node readiness. Only Unenrolled permits
/// ordinary detached startup; an error never grants startup authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceObservation {
    Unenrolled,
    Inactive,
    Failed,
    Pending,
    Active { main_pid: u32 },
}

fn usage(message: impl Into<String>) -> AppError {
    AppError::Usage(message.into())
}

fn safe_path(path: &Path) -> Result<(), AppError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || path
            .to_str()
            .is_none_or(|s| s.chars().any(char::is_control))
    {
        return Err(usage(format!(
            "unsafe path {}: an absolute UTF-8 path without control characters or dot components is required",
            path.display()
        )));
    }
    Ok(())
}

// Missing final components are permitted; every existing ancestor must still be safe.
fn safe_ancestors(path: &Path) -> Result<(), AppError> {
    safe_path(path)?;
    let uid = vox_core::node::paths::my_uid();
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.uid() != 0 && meta.uid() != uid)
                    || meta.mode() & 0o022 != 0
                {
                    return Err(usage(format!(
                        "unsafe ownership or permissions on {}",
                        current.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn safe_root(path: &Path) -> Result<(), AppError> {
    safe_ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_dir() || meta.uid() != vox_core::node::paths::my_uid() => Err(usage(
            format!("{} is not an owned directory", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn unit_path() -> Result<PathBuf, AppError> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(std::env::var_os("HOME").ok_or_else(|| usage("HOME is not set"))?)
            .join(".config"),
    };
    safe_path(&base)?;
    Ok(base.join("systemd/user").join(UNIT))
}

fn installed_exe() -> Result<PathBuf, AppError> {
    let exe = std::env::current_exe()?;
    validated_installed_exe(&exe)
}

fn validated_installed_exe(exe: &Path) -> Result<PathBuf, AppError> {
    let requested = std::fs::canonicalize(exe)?;
    let crate::update::Channel::Standalone { install_dir, .. } =
        crate::update::detect_channel(&requested)?
    else {
        return Err(usage(
            "service enrollment requires a Vox standalone installation; run the installer first",
        ));
    };
    let exe = install_dir.join("vox");
    if std::fs::canonicalize(&exe)? != exe || requested != exe {
        return Err(usage(
            "the helper is not the canonical active installed executable",
        ));
    }
    safe_ancestors(&exe)?;
    let metadata = std::fs::symlink_metadata(&exe)?;
    if !metadata.is_file()
        || metadata.uid() != vox_core::node::paths::my_uid()
        || metadata.mode() & 0o111 == 0
    {
        return Err(usage(format!(
            "installed executable {} is not safely owned and executable",
            exe.display()
        )));
    }
    Ok(exe)
}

fn quote(path: &Path) -> Result<String, AppError> {
    safe_path(path)?;
    let text = path
        .to_str()
        .ok_or_else(|| usage("service paths must be UTF-8"))?;
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '%' => out.push_str("%%"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn unit_text(account: &Account) -> Result<String, AppError> {
    unit_text_at(account, &installed_exe()?)
}

fn unit_text_at(account: &Account, exe: &Path) -> Result<String, AppError> {
    safe_root(&account.data_root)?;
    safe_root(&account.config_dir)?;
    // ':' disables systemd's environment expansion, including '$' in literal paths.
    // Specifiers still expand, so quote() doubles '%' as well as escaping unit-string syntax.
    Ok(format!(
        "# Owned by vox daemon service; edits are not managed.\n\
         [Unit]\nDescription=Vox account daemon\n\n\
         [Service]\nType=simple\nExecStart=:{} daemon --no-node --data-dir {} --config-dir {}\n\
         UnsetEnvironment=VOX_IDENTITY_PASSPHRASE VOX_ROOM_PASSPHRASE VOX_NODE VOX_LISTEN VOX_PROXY VOX_ANCHORS\n\
         Restart=always\nSuccessExitStatus=71\n\n\
         [Install]\nWantedBy=default.target\n",
        quote(exe)?, quote(&account.data_root)?, quote(&account.config_dir)?
    ))
}

async fn systemctl_output(args: &[&str]) -> Result<std::process::Output, AppError> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new("systemctl")
            .arg("--user")
            .args(args)
            .env_remove("VOX_IDENTITY_PASSPHRASE")
            .env_remove("VOX_ROOM_PASSPHRASE")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| usage("systemd user manager did not answer; no detached daemon was started"))?
    .map_err(|e| usage(format!(
        "cannot contact systemd user manager: {e}; use a login with a working systemd --user manager and bus, then retry; no detached daemon was started"
    )))?;
    if !output.status.success() {
        return Err(usage(format!(
            "systemd user manager refused {}: {}; no detached daemon was started",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}

async fn systemctl(args: &[&str]) -> Result<String, AppError> {
    String::from_utf8(systemctl_output(args).await?.stdout)
        .map_err(|_| usage("systemd returned invalid text"))
}

struct Manager {
    load: String,
    active: String,
    sub: String,
    result: String,
    pid: u32,
    fragment: String,
    dropins: String,
    reload: String,
    enabled: String,
}

enum ManagerQuery {
    Available(Manager),
    Unavailable(AppError),
}

async fn manager() -> Result<Manager, AppError> {
    match query_manager().await? {
        ManagerQuery::Available(state) => Ok(state),
        ManagerQuery::Unavailable(error) => Err(error),
    }
}

async fn query_manager() -> Result<ManagerQuery, AppError> {
    let output = match systemctl_output(&[
        "show", "--all", UNIT,
        "--property=LoadState,ActiveState,SubState,Result,MainPID,FragmentPath,DropInPaths,NeedDaemonReload,UnitFileState",
    ]).await {
        Ok(output) => String::from_utf8(output.stdout)
            .map_err(|_| usage("systemd returned invalid text"))?,
        Err(error) => return Ok(ManagerQuery::Unavailable(error)),
    };
    let value = |name: &str| {
        output
            .lines()
            .find_map(|line| line.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
            .map(str::to_owned)
            .ok_or_else(|| usage(format!("systemd omitted {name}; ownership is unknown")))
    };
    Ok(ManagerQuery::Available(Manager {
        load: value("LoadState")?,
        active: value("ActiveState")?,
        sub: value("SubState")?,
        result: value("Result")?,
        pid: value("MainPID")?
            .parse()
            .map_err(|_| usage("systemd returned an invalid MainPID"))?,
        fragment: value("FragmentPath")?,
        dropins: value("DropInPaths")?,
        reload: value("NeedDaemonReload")?,
        enabled: value("UnitFileState")?,
    }))
}

// systemctl enable/disable also touches this path. Never let it replace a foreign link or
// traverse a writable/symlinked wants directory, even when the unit fragment itself is ours.
fn check_enable_link(unit: &Path) -> Result<bool, AppError> {
    let parent = unit.parent().ok_or_else(|| usage("invalid unit path"))?;
    let wants = parent.join("default.target.wants");
    safe_ancestors(&wants)?;
    let link = wants.join(UNIT);
    match std::fs::symlink_metadata(&link) {
        Ok(meta)
            if meta.file_type().is_symlink()
                && meta.uid() == vox_core::node::paths::my_uid()
                && std::fs::read_link(&link)? == unit =>
        {
            Ok(true)
        }
        Ok(_) => Err(usage(format!(
            "{} is a foreign enablement path; it was preserved",
            link.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn owned_file(account: &Account) -> Result<Option<PathBuf>, AppError> {
    owned_file_at(account, None)
}

fn owned_file_at(account: &Account, helper: Option<&Path>) -> Result<Option<PathBuf>, AppError> {
    let path = unit_path()?;
    safe_ancestors(path.parent().ok_or_else(|| usage("invalid unit path"))?)?;
    let enabled_link = check_enable_link(&path)?;
    let dropins = path.with_file_name(format!("{UNIT}.d"));
    match std::fs::symlink_metadata(&dropins) {
        Ok(_) => {
            return Err(usage(format!(
                "{} is an unmanaged drop-in path; it was preserved",
                dropins.display()
            )))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if enabled_link {
                return Err(usage(
                    "Vox service enablement exists without its owned unit; ownership is unknown and no daemon was started",
                ));
            }
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.uid() != vox_core::node::paths::my_uid() || meta.mode() & 0o077 != 0
    {
        return Err(usage(format!(
            "{} is not a private owned Vox unit; it was preserved",
            path.display()
        )));
    }
    let expected = match helper {
        Some(helper) => unit_text_at(account, &validated_installed_exe(helper)?)?,
        None => unit_text(account)?,
    };
    if std::fs::read(&path)? != expected.as_bytes() {
        return Err(usage(format!(
            "{} is foreign, edited, or enrolled for different roots/install; it was preserved",
            path.display()
        )));
    }
    Ok(Some(path))
}

fn require_manager_owner(file: Option<&Path>, state: &Manager) -> Result<(), AppError> {
    match file {
        None if state.load == "not-found" && state.fragment.is_empty() && state.dropins.is_empty() => {}
        Some(path) if state.load == "loaded"
            && state.fragment == path.to_string_lossy() && state.dropins.is_empty()
            && state.reload == "no" => {}
        Some(_) if state.reload == "yes" || state.load == "not-found" => {
            return Err(usage(
                "the owned Vox unit is not loaded as written; inspect it, run systemctl --user daemon-reload, and retry; no detached daemon was started",
            ));
        }
        _ => return Err(usage(
            "systemd unit ownership is foreign or uncertain; it was preserved; no detached daemon was started",
        )),
    }
    Ok(())
}

async fn checked_manager(account: &Account) -> Result<(Option<PathBuf>, Manager), AppError> {
    checked_manager_at(account, None).await
}

async fn checked_manager_at(
    account: &Account,
    helper: Option<&Path>,
) -> Result<(Option<PathBuf>, Manager), AppError> {
    let file = owned_file_at(account, helper)?;
    let state = manager().await?;
    require_manager_owner(file.as_deref(), &state)?;
    Ok((file, state))
}

/// Admit the actual authenticated request peer. The caller retains Shared admission through
/// the first request/Use acknowledgment; no reconnect may reuse this decision.
pub(crate) async fn admit_request(
    account: &Account,
    daemon: &DaemonClient,
) -> Result<(), AppError> {
    use crate::update::restart::{user_unit_membership, UserUnitMembership};
    let file = owned_file(account)?;
    match query_manager().await? {
        ManagerQuery::Available(state) => {
            require_manager_owner(file.as_deref(), &state)?;
            if file.is_some() {
                return match observe_loaded(account, &state, Some(daemon.pid)).await? {
                    ServiceObservation::Active { .. } => Ok(()),
                    ServiceObservation::Inactive => {
                        Err(usage("the enrolled service is inactive; no request sent"))
                    }
                    ServiceObservation::Failed => {
                        Err(usage("the enrolled service failed; no request sent"))
                    }
                    ServiceObservation::Pending => {
                        Err(usage("the enrolled service is preparing; no request sent"))
                    }
                    ServiceObservation::Unenrolled => unreachable!("an owned unit was checked"),
                };
            }
            if matches!(
                user_unit_membership(daemon.pid)?,
                UserUnitMembership::Service(_)
            ) {
                return Err(usage(
                    "the peer belongs to a foreign user service; no request sent",
                ));
            }
            Ok(())
        }
        ManagerQuery::Unavailable(error) => {
            if file.is_some() {
                return Err(error);
            }
            match user_unit_membership(daemon.pid)? {
                UserUnitMembership::Unmanaged => Ok(()),
                UserUnitMembership::Service(_) => Err(error),
            }
        }
    }
}

/// Active requires both actual manager authority and the authenticated IPC greeting.
pub(crate) async fn observe(account: &Account) -> Result<ServiceObservation, AppError> {
    observe_at(account, None).await
}

/// Observe the same enrolled authority while an authenticated update engine executes outside
/// the installation. The helper must resolve to the active owned standalone installation.
pub(crate) async fn observe_for_install(
    account: &Account,
    installed_helper: &Path,
) -> Result<ServiceObservation, AppError> {
    observe_at(account, Some(installed_helper)).await
}

async fn observe_at(
    account: &Account,
    helper: Option<&Path>,
) -> Result<ServiceObservation, AppError> {
    let file = owned_file_at(account, helper)?;
    let state = match query_manager().await? {
        ManagerQuery::Available(state) => state,
        ManagerQuery::Unavailable(error) => {
            if file.is_none() && matches!(Path::new("/run/systemd/system").try_exists(), Ok(false))
            {
                return Ok(ServiceObservation::Unenrolled);
            }
            return Err(error);
        }
    };
    require_manager_owner(file.as_deref(), &state)?;
    if file.is_none() {
        return Ok(ServiceObservation::Unenrolled);
    }
    observe_loaded(account, &state, None).await
}

async fn observe_loaded(
    account: &Account,
    state: &Manager,
    peer: Option<u32>,
) -> Result<ServiceObservation, AppError> {
    match state.active.as_str() {
        "inactive" if state.pid == 0 => Ok(ServiceObservation::Inactive),
        "failed" if state.pid == 0 => Ok(ServiceObservation::Failed),
        "activating" | "deactivating" | "reloading" => Ok(ServiceObservation::Pending),
        "active" if state.pid > 1 => {
            let greeting_pid = match peer {
                Some(pid) => pid,
                None => match tokio::time::timeout(
                    crate::daemon_client::NODE_WAIT_POLL,
                    DaemonClient::observe(&account.socket()),
                )
                .await
                {
                    Ok(Ok(greeting)) => greeting.pid,
                    Err(_)
                    | Ok(Err(vox_core::error::Error::Ipc(
                        vox_core::error::IpcHandshake::Unreachable { .. }
                        | vox_core::error::IpcHandshake::Silent { .. },
                    ))) => return Ok(ServiceObservation::Pending),
                    Ok(Err(error)) => {
                        return Err(usage(format!(
                            "cannot authenticate the service daemon: {error}"
                        )))
                    }
                },
            };
            if greeting_pid != state.pid {
                return Err(usage(
                    "the daemon greeting does not match systemd MainPID; no detached daemon was started",
                ));
            }
            let pid = state.pid;
            let unit = tokio::task::spawn_blocking(move || crate::update::restart::user_unit(pid))
                .await
                .map_err(|e| usage(format!("cannot inspect service ownership: {e}")))??;
            if unit.as_deref() != Some(UNIT) {
                return Err(usage(
                    "the daemon is not the systemd unit's confirmed main process",
                ));
            }
            Ok(ServiceObservation::Active { main_pid: pid })
        }
        "active" => Ok(ServiceObservation::Pending),
        _ => Err(usage(format!(
            "uncertain systemd state {} / pid {}; no detached daemon was started",
            state.active, state.pid
        ))),
    }
}

async fn refuse_existing_daemon(account: &Account) -> Result<(), AppError> {
    // A process which owns startup but has not bound its socket is not an empty account.
    let path = account.lock_file();
    safe_ancestors(&path)?;
    match std::fs::File::open(&path) {
        Ok(file) => match file.try_lock_shared() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(usage(
                "a daemon already owns this account; stop it explicitly before starting the service",
            )),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    match DaemonClient::observe(&account.socket()).await {
        Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Unreachable { .. })) => {
            Ok(())
        }
        Ok(d) => Err(usage(format!(
            "daemon pid {} already runs; stop it explicitly before starting the service",
            d.pid
        ))),
        Err(e) => Err(usage(format!(
            "cannot determine existing daemon ownership: {e}"
        ))),
    }
}

/// Explicit lifecycle only. Installation enables and starts; uninstall retains all account data.
pub(crate) async fn run(account: &Account, command: DaemonServiceCommand) -> Result<(), AppError> {
    use DaemonServiceCommand as Op;
    if vox_core::node::paths::my_uid() == 0 {
        return Err(usage("run the user service as an ordinary user, not root"));
    }
    let _admission = if matches!(command, Op::Status) {
        None
    } else {
        safe_root(&account.data_root)?;
        safe_root(&account.config_dir)?;
        Some(crate::daemon_client::try_startup_admission(
            account,
            crate::daemon_client::StartupAccess::Exclusive,
        )?.ok_or_else(|| usage(
            "a daemon start, replacement or service operation owns startup; no enrollment or manager change was made. If a daemon already runs, stop it explicitly before enrollment; otherwise inspect the daemon log and retry",
        ))?)
    };
    match command {
        Op::Install => {
            let (file, _) = checked_manager(account).await?;
            if file.is_some() {
                return Err(usage(
                    "the Vox service is already enrolled; use service status or start",
                ));
            }
            refuse_existing_daemon(account).await?;
            let text = unit_text(account)?;
            let path = unit_path()?;
            let dir = path.parent().ok_or_else(|| usage("invalid unit path"))?;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            safe_ancestors(dir)?;
            let mut temp = tempfile::Builder::new()
                .prefix(".vox-unit-")
                .tempfile_in(dir)?;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
            temp.write_all(text.as_bytes())?;
            temp.as_file().sync_all()?;
            std::fs::hard_link(temp.path(), &path).map_err(|e| {
                usage(format!(
                    "could not publish {} without replacing an existing unit: {e}",
                    path.display()
                ))
            })?;
            std::fs::File::open(dir)?.sync_all().map_err(|e| usage(format!(
                "{} was published but directory sync failed: {e}; the unit remains enrolled, with no manager action yet",
                path.display()
            )))?;
            println!(
                "installed {}; if a manager step fails, this unit remains enrolled",
                path.display()
            );
            systemctl(&["daemon-reload"]).await?;
            checked_manager(account).await?;
            systemctl(&["enable", UNIT]).await?;
            systemctl(&["start", UNIT]).await?;
            println!("service enabled and start requested; use vox daemon service status to inspect service and node state");
        }
        Op::Status => {
            let (file, state) = checked_manager(account).await?;
            if file.is_none() {
                println!("service: unenrolled");
                return Ok(());
            }
            println!(
                "service: enabled={} active={} sub={} result={} MainPID={}",
                state.enabled, state.active, state.sub, state.result, state.pid
            );
            match observe_loaded(account, &state, None).await? {
                ServiceObservation::Active { main_pid } => {
                    let mut daemon = DaemonClient::observe_held(&account.socket())
                        .await?
                        .into_client()
                        .map_err(|e| usage(format!("daemon greeting unavailable: {e}")))?;
                    if daemon.pid != main_pid {
                        return Err(usage("daemon changed while reading status; retry"));
                    }
                    println!(
                        "daemon: answering, pid {} (vox {})",
                        daemon.pid, daemon.version
                    );
                    let nodes = match daemon.request(DaemonRequest::Nodes).await? {
                        DaemonFrame::Nodes(nodes) => nodes,
                        DaemonFrame::Refused(reason) => return Err(usage(reason.to_string())),
                        other => {
                            return Err(usage(format!("unexpected node-state reply: {other:?}")))
                        }
                    };
                    for node in nodes {
                        let status = node.status.map_or("transitioning", |s| s.as_str());
                        println!("node {}: {}", node.name, status);
                        if status == "Locked" {
                            println!("  unlock with: vox node unlock {}", node.name);
                        }
                    }
                }
                observed => println!("daemon: {observed:?}; node readiness is unknown"),
            }
        }
        Op::Start => {
            match observe(account).await? {
                ServiceObservation::Unenrolled => return Err(usage("the Vox service is not enrolled")),
                ServiceObservation::Active { .. } => {
                    println!("service is already running");
                    return Ok(());
                }
                ServiceObservation::Pending => return Err(usage(
                    "the service is transitioning; no competing daemon was started; inspect service status and retry",
                )),
                ServiceObservation::Inactive | ServiceObservation::Failed => {}
            }
            refuse_existing_daemon(account).await?;
            systemctl(&["start", UNIT]).await?;
            println!("service start requested; use vox daemon service status to inspect it");
        }
        Op::Stop | Op::Uninstall => {
            let (file, _) = checked_manager(account).await?;
            let path = file.ok_or_else(|| usage("the Vox user service is not enrolled"))?;
            systemctl(&["stop", UNIT]).await?;
            if manager().await?.active == "failed" {
                systemctl(&["reset-failed", UNIT]).await?;
            }
            let (_, state) = checked_manager(account).await?;
            if state.active != "inactive" || state.pid != 0 || state.result != "success" {
                return Err(usage(format!(
                    "service stop did not reach inactive/nonfailed ({} / {} / pid {})",
                    state.active, state.result, state.pid
                )));
            }
            if matches!(command, Op::Uninstall) {
                systemctl(&["disable", UNIT]).await?;
                owned_file(account)?.ok_or_else(|| usage("unit disappeared before removal"))?;
                std::fs::remove_file(&path)?;
                std::fs::File::open(path.parent().ok_or_else(|| usage("invalid unit path"))?)?
                    .sync_all().map_err(|e| usage(format!(
                        "{} was removed but directory sync failed: {e}; systemd has not been reloaded",
                        path.display()
                    )))?;
                println!(
                    "removed {}; if reload fails, systemd may retain stale state",
                    path.display()
                );
                systemctl(&["daemon-reload"]).await?;
                println!("service uninstalled; account data retained; ordinary clients may now start a detached daemon");
            } else {
                println!("service stopped, inactive and nonfailed; clients will not start it");
            }
        }
    }
    Ok(())
}
