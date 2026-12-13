//! After `vox update` (or `--rollback`) puts a vox in place, Vox.app on a Mac or the standalone
//! binary elsewhere, the account's vox daemon is restarted onto it (decider, 2026-10-07: "I know
//! not to update something if I'm in the middle of a transaction"), so nothing keeps running the
//! version the update replaced.
//!
//! The daemon receives its normal termination signal, as `vox daemon`'s own stop does: every node detaches and its keys
//! are wiped. The new one attaches again every node whose passphrase it keeps (`--keep`, or the
//! Keychain the app stores it in). Any other node that was attached stays detached, and the update
//! names each one with the command that attaches it again.
//!
//! How the daemon was started decides how it is started again:
//!
//! - by a client (`--as-detached`): the new vox is started the same way, on the same address and
//!   anchors;
//! - as the app's login item (macOS): launchd starts it again, from the bundle now in place;
//! - as the main process of a systemd user unit (Linux): `systemctl --user restart` that unit;
//! - in a terminal, or by anything else (`vox daemon`): the installed binary starts it detached
//!   on the same configured address and anchors; the terminal's old daemon ends.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use vox_core::node::daemonipc::{DaemonClient, DaemonObservation, NodeState};
use vox_core::node::paths::{Account, NodeName};

pub(crate) use crate::daemon_client::Handoff;
use crate::daemon_client::{
    read_start_receipt, write_start_receipt, ProcessIdentity, StartReceipt,
};

macro_rules! completed {
    ($observation:expr) => {
        match $observation {
            Handoff::Completed(value) => value,
            Handoff::Pending(why) => return Ok(Handoff::Pending(why)),
            Handoff::Unconfirmed(why) => return Ok(Handoff::Unconfirmed(why)),
        }
    };
}

/// A retained request is repair authority for observation, never recovered-PID signal authority.
#[derive(PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PendingHandoff {
    helper: Vec<u8>,
    digest: Vec<u8>,
    version: String,
    data: Vec<u8>,
    config: Vec<u8>,
    previous: Option<u32>,
    owner: Started,
    listen: std::net::SocketAddr,
    anchors: Vec<String>,
    attached: Vec<String>,
    kept: Vec<String>,
    request_receipt: String,
}

fn helper_digest(helper: &Path) -> Result<Vec<u8>, crate::app::AppError> {
    use sha2::Digest as _;
    let mut file = std::fs::File::open(helper)?;
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0_u8; 32 * 1024];
    loop {
        use std::io::Read as _;
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(hash.finalize().to_vec())
}

#[allow(clippy::too_many_arguments)] // Capture the original handoff owner, target and request.
fn remember_handoff(
    account: &Account,
    helper: &Path,
    now: &str,
    previous: Option<u32>,
    owner: Started,
    attached: Vec<NodeName>,
    listen: std::net::SocketAddr,
    anchors: &[String],
    kept: &[NodeName],
    request: StartReceipt,
) -> Result<std::path::PathBuf, crate::app::AppError> {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = account.daemon_dir();
    vox_core::node::paths::create_private_dir(&dir)
        .map_err(|e| crate::app::AppError::Usage(e.to_string()))?;
    let superseded = read_handoff(account, helper)?
        .map(|record| receipt_path(account, &record))
        .transpose()?;
    let receipt = tempfile::Builder::new()
        .prefix("handoff-start-")
        .tempfile_in(&dir)?;
    let (file, receipt_path) = receipt.keep().map_err(|e| e.error)?;
    drop(file);
    write_start_receipt(&receipt_path, &request)?;
    let record = PendingHandoff {
        helper: std::fs::canonicalize(helper)?
            .as_os_str()
            .as_bytes()
            .to_vec(),
        digest: helper_digest(helper)?,
        version: now.to_owned(),
        data: account.data_root.as_os_str().as_bytes().to_vec(),
        config: account.config_dir.as_os_str().as_bytes().to_vec(),
        previous,
        owner,
        attached: attached
            .iter()
            .map(|name| name.as_str().to_owned())
            .collect(),
        listen,
        anchors: anchors.to_vec(),
        kept: kept.iter().map(|name| name.as_str().to_owned()).collect(),
        request_receipt: receipt_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| crate::app::AppError::Usage("invalid handoff receipt name".into()))?
            .to_owned(),
    };
    write_handoff_record(account, &record)?;
    if let Some(old) = superseded {
        match std::fs::remove_file(old) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(receipt_path)
}

fn write_handoff_record(
    account: &Account,
    record: &PendingHandoff,
) -> Result<(), crate::app::AppError> {
    let dir = account.daemon_dir();
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    serde_json::to_writer(file.as_file_mut(), record)
        .map_err(|e| crate::app::AppError::Usage(e.to_string()))?;
    file.as_file().sync_all()?;
    file.persist(dir.join("handoff.json"))
        .map_err(|e| e.error)?;
    std::fs::File::open(&dir)?.sync_all()?;
    Ok(())
}

fn receipt_path(
    account: &Account,
    record: &PendingHandoff,
) -> Result<std::path::PathBuf, crate::app::AppError> {
    if !record.request_receipt.starts_with("handoff-start-")
        || Path::new(&record.request_receipt).components().count() != 1
    {
        return Err(crate::app::AppError::Usage(
            "invalid retained handoff request authority".into(),
        ));
    }
    Ok(account.daemon_dir().join(&record.request_receipt))
}

fn read_handoff_record(account: &Account) -> Result<Option<PendingHandoff>, crate::app::AppError> {
    let bytes = match std::fs::read(account.daemon_dir().join("handoff.json")) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    serde_json::from_slice(&bytes).map(Some).map_err(|e| {
        crate::app::AppError::Usage(format!("cannot read pending daemon handoff: {e}"))
    })
}

fn read_handoff(
    account: &Account,
    helper: &Path,
) -> Result<Option<PendingHandoff>, crate::app::AppError> {
    use std::os::unix::ffi::OsStrExt as _;
    let Some(record) = read_handoff_record(account)? else {
        return Ok(None);
    };
    if record.helper != std::fs::canonicalize(helper)?.as_os_str().as_bytes()
        || record.digest != helper_digest(helper)?
        || record.data != account.data_root.as_os_str().as_bytes()
        || record.config != account.config_dir.as_os_str().as_bytes()
    {
        return Err(crate::app::AppError::Usage(
            "pending daemon handoff target/account changed; journal retained; restore the selected installation before retrying".into(),
        ));
    }
    receipt_path(account, &record)?;
    Ok(Some(record))
}

fn clear_handoff(account: &Account, helper: &Path) -> Result<(), crate::app::AppError> {
    if let Some(record) = read_handoff(account, helper)? {
        std::fs::remove_file(account.daemon_dir().join("handoff.json"))?;
        std::fs::File::open(account.daemon_dir())?.sync_all()?;
        match std::fs::remove_file(receipt_path(account, &record)?) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Terminal receipts and process birth identity remain useful after the starter exits.
/// None of these facts authorizes a signal.
fn observed_child(path: Option<&Path>) -> Result<Option<ProcessIdentity>, crate::app::AppError> {
    let Some(path) = path else {
        return Ok(None);
    };
    match read_start_receipt(path)? {
        StartReceipt::Failed(why) | StartReceipt::Exited { why, .. } => {
            Err(crate::app::AppError::Usage(why))
        }
        StartReceipt::Started(identity) => {
            if !identity.is_current()? {
                let why = format!(
                    "replacement process {} exited before handoff completed",
                    identity.pid
                );
                write_start_receipt(
                    path,
                    &StartReceipt::Exited {
                        why: why.clone(),
                        identity: Some(identity.clone()),
                    },
                )?;
                return Err(crate::app::AppError::Usage(why));
            }
            Ok(Some(identity))
        }
        _ => Ok(None),
    }
}

pub(super) fn handoff_lock(account: &Account) -> Result<std::fs::File, crate::app::AppError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    vox_core::node::paths::create_private_dir(&account.daemon_dir())
        .map_err(|e| crate::app::AppError::Usage(e.to_string()))?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(account.daemon_dir().join("handoff.lock"))?;
    lock.try_lock().map_err(|e| {
        crate::app::AppError::Usage(format!("another daemon handoff owns repair: {e}"))
    })?;
    Ok(lock)
}

/// Serialize publication with explicit restart intent, using the same repair lock as restart.
/// Startup admission remains a separate, single shared manager/startup guard.
pub(super) fn prepare_publication_handoff(
    account: &Account,
) -> Result<std::fs::File, crate::app::AppError> {
    let lock = handoff_lock(account)?;
    if account.daemon_dir().join("handoff.json").try_exists()? {
        return Err(crate::app::AppError::Usage("a daemon handoff awaits observation/repair; installation unchanged; run `vox update` to reconcile it first".into()));
    }
    Ok(lock)
}

/// The existing bundle transition owns this exact original request after transfer.
/// Its receipt/attempt name, phase and birth identities remain durable across a swap.
#[cfg(target_os = "macos")]
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct BundleRequestDebt {
    record: PendingHandoff,
    request: StartReceipt,
    observed: Option<ProcessIdentity>,
}

#[cfg(target_os = "macos")]
impl BundleRequestDebt {
    pub(super) fn valid_for_roots(&self, data: &[u8], config: &[u8]) -> bool {
        let record = &self.record;
        let owner = match &record.owner {
            Started::LoginItem(target) => {
                *target == format!("gui/{}/{LOGIN_ITEM}", rustix::process::getuid().as_raw())
            }
            Started::ByClient | Started::ByHand => true,
        };
        record.data == data
            && record.config == config
            && record.digest.len() == 32
            && record.helper.first() == Some(&b'/')
            && !record.helper.contains(&0)
            && semver::Version::parse(&record.version).is_ok()
            && record.request_receipt.starts_with("handoff-start-")
            && Path::new(&record.request_receipt).components().count() == 1
            && record
                .attached
                .iter()
                .chain(&record.kept)
                .all(|name| NodeName::parse(name).is_ok())
            && record
                .anchors
                .iter()
                .all(|anchor| !anchor.is_empty() && !anchor.contains('\0'))
            && owner
    }

    pub(super) fn intent(&self) -> DaemonIntent {
        DaemonIntent::Running {
            started: self.record.owner.clone(),
            listen: self.record.listen,
            anchors: self.record.anchors.clone(),
            attached: self.record.attached.clone(),
        }
    }

    pub(super) fn same_attempt(&self, previous: &Self) -> bool {
        self.record.request_receipt == previous.record.request_receipt
    }

    pub(super) fn can_follow(&mut self, previous: &Self) -> Result<bool, crate::app::AppError> {
        if self.record == previous.record {
            if self.observed.is_none() {
                self.observed = previous.observed.clone();
            }
            return Ok(true);
        }
        if let Some(identity) = previous.observed.as_ref() {
            return identity.is_current().map(|alive| !alive);
        }
        match &previous.request {
            StartReceipt::Started(identity) => identity.is_current().map(|alive| !alive),
            StartReceipt::Requesting
            | StartReceipt::ManagerRequested
            | StartReceipt::Exited { identity: None, .. } => Ok(false),
            _ => Ok(true),
        }
    }
}

/// Called under handoff_lock after the successor transition captured the source process.
/// This only snapshots authority; retirement must follow a durable write of that snapshot.
#[cfg(target_os = "macos")]
pub(super) fn capture_bundle_handoff(
    account: &Account,
    source_helper: &Path,
    intent: &DaemonIntent,
    captured: Option<&DaemonProcess>,
) -> Result<Handoff<Option<BundleRequestDebt>>, crate::app::AppError> {
    use crate::app::AppError;
    let Some(record) = read_handoff(account, source_helper)? else {
        return Ok(Handoff::Completed(None));
    };
    let request = read_start_receipt(&receipt_path(account, &record)?)?;
    let (identity, uncertain_request) = match &request {
        StartReceipt::Started(identity) if identity.is_current()? => {
            (Some(identity.clone()), false)
        }
        StartReceipt::Requesting | StartReceipt::ManagerRequested => (None, true),
        StartReceipt::Started(identity)
        | StartReceipt::Exited {
            identity: Some(identity),
            ..
        } => {
            let observed = Some(identity.clone());
            return Ok(Handoff::Completed(Some(BundleRequestDebt {
                record,
                request,
                observed,
            })));
        }
        _ => {
            return Ok(Handoff::Completed(Some(BundleRequestDebt {
                record,
                request,
                observed: None,
            })))
        }
    };
    let Some(expected) = captured else {
        return Ok(Handoff::Unconfirmed("prior request has no captured source identity; no swap performed; both authorities retained".into()));
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let observed = rt.block_on(async {
        tokio::time::timeout(
            crate::daemon_client::START_WITHIN,
            DaemonClient::observe(&account.socket()),
        )
        .await
    });
    let daemon = match observed {
        Ok(Ok(daemon)) => daemon,
        Err(_) | Ok(Err(vox_core::error::Error::Ipc(
            vox_core::error::IpcHandshake::Unreachable { .. } | vox_core::error::IpcHandshake::Silent { .. },
        ))) => return Ok(Handoff::Unconfirmed("prior request has no current authenticated greeting; no swap performed; both authorities retained".into())),
        Ok(Err(error)) => return Err(AppError::Core(error)),
    };
    if daemon.pid != expected.pid
        || !same_daemon_process(expected, &daemon_process(daemon.pid)?)
        || daemon.version != record.version
        || identity
            .as_ref()
            .is_some_and(|identity| identity.pid != daemon.pid)
        || (uncertain_request && Some(daemon.pid) == record.previous)
    {
        return Ok(Handoff::Unconfirmed("prior replacement is not covered by the fresh captured source; no swap performed; both authorities retained".into()));
    }
    require_daemon_executable(daemon.pid, source_helper)?;
    let actual = how_started(daemon.pid)?;
    let same_owner = |left: &Started, right: &Started| match (left, right) {
        (Started::ByClient | Started::ByHand, Started::ByClient | Started::ByHand) => true,
        (Started::LoginItem(left), Started::LoginItem(right)) => left == right,
        _ => false,
    };
    let DaemonIntent::Running { started, .. } = intent else {
        return Err(AppError::Usage(
            "live request has no captured bundle owner; both authorities retained".into(),
        ));
    };
    if !same_owner(&actual, started) || !same_owner(&actual, &record.owner) {
        return Err(AppError::Usage(
            "startup owner changed before publication; both authorities retained".into(),
        ));
    }
    let observed = ProcessIdentity::capture(daemon.pid)?
        .ok_or_else(|| AppError::Usage("source process exited during request capture".into()))?;
    if identity
        .as_ref()
        .is_some_and(|identity| *identity != observed)
    {
        return Ok(Handoff::Unconfirmed(
            "source process changed during request capture; no swap performed".into(),
        ));
    }
    Ok(Handoff::Completed(Some(BundleRequestDebt {
        record,
        request,
        observed: Some(observed),
    })))
}

/// Bundle transition has durably accepted this debt. Keep the original receipt alive:
/// its reaper may still add terminal facts, and source restoration may republish it.
#[cfg(target_os = "macos")]
pub(super) fn retire_bundle_handoff(
    account: &Account,
    source_helper: &Path,
    debt: &BundleRequestDebt,
) -> Result<(), crate::app::AppError> {
    if let Some(current) = read_handoff(account, source_helper)? {
        if current != debt.record {
            return Err(crate::app::AppError::Usage(
                "account request changed before authority transfer; both journals retained".into(),
            ));
        }
        std::fs::remove_file(account.daemon_dir().join("handoff.json"))?;
        std::fs::File::open(account.daemon_dir())?.sync_all()?;
    }
    Ok(())
}

/// Idempotent recovery on either side of retirement. Never retarget a digest: restore
/// the exact record only on its authenticated source, or leave it in bundle custody.
#[cfg(target_os = "macos")]
fn restore_bundle_handoff(
    account: &Account,
    helper: &Path,
    debt: &BundleRequestDebt,
) -> Result<(), crate::app::AppError> {
    use std::os::unix::ffi::OsStrExt as _;
    if !debt.valid_for_roots(
        account.data_root.as_os_str().as_bytes(),
        account.config_dir.as_os_str().as_bytes(),
    ) {
        return Err(crate::app::AppError::Usage(
            "bundle request account/authority changed; all journals retained".into(),
        ));
    }
    let on_source = debt.record.helper == std::fs::canonicalize(helper)?.as_os_str().as_bytes()
        && debt.record.digest == helper_digest(helper)?;
    match read_handoff_record(account)? {
        Some(current) if current == debt.record => {
            if !on_source {
                std::fs::remove_file(account.daemon_dir().join("handoff.json"))?;
                std::fs::File::open(account.daemon_dir())?.sync_all()?;
            }
        }
        Some(_) => {
            read_handoff(account, helper)?;
        }
        None if on_source => {
            if let Some(identity) = debt.observed.as_ref() {
                if identity.is_current()? {
                    let path = receipt_path(account, &debt.record)?;
                    if !path.try_exists()? {
                        write_start_receipt(&path, &debt.request)?;
                    }
                    write_handoff_record(account, &debt.record)?;
                }
            }
            // With no admitted live source child, captured bundle intent is the retry
            // authority. Do not resurrect a terminal receipt as a permanently failed start.
        }
        None => {}
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn finish_bundle_handoff(
    account: &Account,
    debt: &BundleRequestDebt,
    _serialization: &std::fs::File,
) -> Result<(), crate::app::AppError> {
    use std::os::unix::ffi::OsStrExt as _;
    if !debt.valid_for_roots(
        account.data_root.as_os_str().as_bytes(),
        account.config_dir.as_os_str().as_bytes(),
    ) {
        return Err(crate::app::AppError::Usage(
            "completed bundle request authority changed; journal retained".into(),
        ));
    }
    if read_handoff_record(account)?
        .is_some_and(|record| record.request_receipt == debt.record.request_receipt)
    {
        return Ok(());
    }
    match std::fs::remove_file(receipt_path(account, &debt.record)?) {
        Ok(()) => std::fs::File::open(account.daemon_dir())?.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Existing admission and repair guards retain one handoff.
async fn restart_observed(
    account: &Account,
    helper: &Path,
    now: &str,
    start_if_absent: bool,
    admission: Option<std::fs::File>,
    repair: Option<std::fs::File>,
    intent: Option<&DaemonIntent>,
    #[cfg(target_os = "macos")] captured: Option<&DaemonProcess>,
    explicit_retry: bool,
) -> Result<Handoff<Vec<NodeName>>, crate::app::AppError> {
    let _lock = match repair {
        Some(lock) => lock,
        None => handoff_lock(account)?,
    };
    let retained = read_handoff(account, helper)?;
    let mut fresh = retained.is_none();
    if let Some(record) = retained.as_ref() {
        let receipt = receipt_path(account, record)?;
        let mut terminal_failure = None;
        let request = match read_start_receipt(&receipt)? {
            StartReceipt::Started(identity) if !identity.is_current()? => {
                let why = format!(
                    "replacement process {} exited before handoff completed",
                    identity.pid
                );
                write_start_receipt(
                    &receipt,
                    &StartReceipt::Exited {
                        why: why.clone(),
                        identity: Some(identity.clone()),
                    },
                )?;
                StartReceipt::Exited {
                    why,
                    identity: Some(identity),
                }
            }
            request => request,
        };
        match request {
            StartReceipt::Prepared | StartReceipt::Failed(_) | StartReceipt::Exited { .. } if explicit_retry => {
                // Recapture the live socket/manager below. Recovered old/child PIDs are
                // deliberately not passed to the new operation.
                fresh = true;
                #[cfg(target_os = "linux")]
                if matches!(&record.owner, Started::UserUnit(_))
                    && matches!(crate::daemon_service::observe_for_install(account, helper).await?,
                        crate::daemon_service::ServiceObservation::Unenrolled) {
                    return Err(crate::app::AppError::Usage("captured service authority was removed; no detached retry attempted".into()));
                }
                #[cfg(target_os = "macos")]
                if let Started::LoginItem(target) = &record.owner {
                    let manager = tokio::time::timeout(crate::daemon_client::START_WITHIN,
                        pending_login_item(account)).await
                        .map_err(|_| crate::app::AppError::Usage("login item retry authority is unconfirmed; no startup requested".into()))??
                        .ok_or_else(|| crate::app::AppError::Usage("captured login item is stopped, disabled or foreign; no detached retry attempted".into()))?;
                    if !matches!(&manager.0, Started::LoginItem(actual) if actual == target) {
                        return Err(crate::app::AppError::Usage("login item retry owner changed; no restart attempted".into()));
                    }
                }
            }
            StartReceipt::Prepared => return Ok(Handoff::Unconfirmed(
                "no replacement was requested; explicitly run `vox daemon --restart` for a fresh verified attempt".into(),
            )),
            StartReceipt::ManagerDeferred => {
                #[cfg(target_os = "linux")]
                {
                    use crate::daemon_service::ServiceObservation as Service;
                    if !matches!(&record.owner, Started::UserUnit(unit) if unit == "vox-daemon.service") {
                        return Err(crate::app::AppError::Usage("deferred startup owner changed; no restart attempted".into()));
                    }
                    match crate::daemon_service::observe_for_install(account, helper).await? {
                        Service::Active { .. } => fresh = true,
                        Service::Pending => return Ok(Handoff::Unconfirmed(
                            "the original service is still preparing; its replacement has not been requested".into(),
                        )),
                        Service::Inactive => {
                            clear_handoff(account, helper)?;
                            eprintln!("vox: the service was intentionally stopped; no replacement requested");
                            return Ok(Handoff::Completed(Vec::new()));
                        }
                        _ => return Err(crate::app::AppError::Usage("deferred service is failed, unenrolled or foreign; no restart attempted".into())),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                return Err(crate::app::AppError::Usage("invalid deferred manager authority".into()));
            }
            StartReceipt::Failed(why) | StartReceipt::Exited { why, .. } => {
                terminal_failure = Some(why);
            }
            _ => { observed_child(Some(&receipt))?; }
        }
        if !fresh {
            let parse = |names: &[String]| {
                names
                    .iter()
                    .map(|name| {
                        NodeName::parse(name)
                            .map_err(|e| crate::app::AppError::Usage(e.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()
            };
            let kept = parse(&record.kept)?;
            let attached = parse(&record.attached)?;
            let answer = wait_for_replacement(
                account,
                helper,
                &record.version,
                record.previous,
                &kept,
                Some(&record.owner),
                terminal_failure.is_none().then_some(receipt.as_path()),
            )
            .await
            .map_err(|error| match terminal_failure.as_deref() {
                Some(why) => crate::app::AppError::Usage(format!(
                    "{why}; current replacement could not be confirmed: {error}; run `vox daemon --restart` for a fresh verified attempt"
                )),
                None => error,
            })?
            .map(|daemon| {
                attached
                    .into_iter()
                    .filter(|name| {
                        !daemon
                            .attached
                            .iter()
                            .any(|node| node.name == *name && node.state == NodeState::Attached)
                    })
                    .collect()
            });
            if matches!(answer, Handoff::Completed(_)) {
                clear_handoff(account, helper)?;
            } else if let Some(why) = terminal_failure {
                return Err(crate::app::AppError::Usage(format!(
                    "{why}; run `vox daemon --restart` for a fresh verified attempt"
                )));
            }
            return Ok(answer);
        }
    }
    let selected = retained
        .as_ref()
        .map_or(now, |record| record.version.as_str());
    let answer = restart_checked(
        account,
        helper,
        selected,
        start_if_absent,
        intent,
        #[cfg(target_os = "macos")]
        captured,
        admission,
    )
    .await?;
    if matches!(answer, Handoff::Completed(_)) {
        clear_handoff(account, helper)?;
    }
    Ok(answer)
}

pub(super) fn repair_pending(
    helper: &Path,
) -> Result<Option<Handoff<Vec<NodeName>>>, crate::app::AppError> {
    let account = Account::of(None, None)?;
    if !account.daemon_dir().join("handoff.json").try_exists()? {
        return Ok(None);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(restart_observed(
        &account,
        helper,
        "",
        false,
        None,
        None,
        None,
        #[cfg(target_os = "macos")]
        None,
        false,
    ))
    .map(Some)
}

/// How long the old daemon is given to stop: it detaches every node first, each within its own
/// bound (`SHUTDOWN_PATIENCE`).
const STOP_WITHIN: Duration = Duration::from_secs(30);
/// How long the new daemon is given to attach again the nodes it keeps.
const REATTACH_WITHIN: Duration = Duration::from_secs(30);
/// The app's login item (`Contents/Library/LaunchAgents/us.vox.daemon.plist`).
#[cfg(target_os = "macos")]
const LOGIN_ITEM: &str = "us.vox.daemon";

/// How the running daemon was started, and so how it is started again.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Started {
    /// By a client.
    ByClient,
    /// By launchd, as the app's login item: its `gui/<uid>/<label>` target.
    #[cfg(target_os = "macos")]
    LoginItem(String),
    /// By systemd, as the main process of this user unit.
    #[cfg(target_os = "linux")]
    UserUnit(String),
    /// In a terminal, or by anything else.
    ByHand,
}

/// Original daemon startup authority, captured before a transition can stop it.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum DaemonIntent {
    Absent,
    Running {
        started: Started,
        listen: std::net::SocketAddr,
        anchors: Vec<String>,
        attached: Vec<String>,
    },
}

#[cfg(target_os = "macos")]
impl DaemonIntent {
    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Absent => true,
            Self::Running {
                started,
                anchors,
                attached,
                ..
            } => {
                let authority = match started {
                    Started::LoginItem(target) => {
                        *target
                            == format!("gui/{}/{LOGIN_ITEM}", rustix::process::getuid().as_raw())
                    }
                    Started::ByClient | Started::ByHand => true,
                };
                authority
                    && anchors
                        .iter()
                        .all(|anchor| !anchor.is_empty() && !anchor.contains('\0'))
                    && attached.iter().all(|name| NodeName::parse(name).is_ok())
            }
        }
    }
}

/// Identity of the exact daemon observed when its startup intent was captured.
#[cfg(target_os = "macos")]
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct DaemonProcess {
    pid: u32,
    start_seconds: u64,
    start_microseconds: u64,
}

#[cfg(target_os = "macos")]
impl DaemonProcess {
    pub(super) fn is_valid(&self) -> bool {
        self.pid > 1
            && self.pid <= i32::MAX as u32
            && self.start_seconds > 0
            && self.start_microseconds < 1_000_000
    }
}

#[cfg(target_os = "macos")]
fn daemon_process(pid: u32) -> Result<DaemonProcess, crate::app::AppError> {
    let raw = i32::try_from(pid)
        .map_err(|_| crate::app::AppError::Usage("invalid daemon process id".into()))?;
    let info = libproc::proc_pid::pidinfo::<libproc::bsd_info::BSDInfo>(raw, 0).map_err(|e| {
        crate::app::AppError::Usage(format!("cannot inspect daemon pid {pid}: {e}"))
    })?;
    Ok(DaemonProcess {
        pid,
        start_seconds: info.pbi_start_tvsec,
        start_microseconds: info.pbi_start_tvusec,
    })
}

#[cfg(target_os = "macos")]
fn same_daemon_process(a: &DaemonProcess, b: &DaemonProcess) -> bool {
    a.pid == b.pid
        && a.start_seconds == b.start_seconds
        && a.start_microseconds == b.start_microseconds
}

#[cfg(target_os = "macos")]
fn require_daemon_executable(pid: u32, helper: &Path) -> Result<(), crate::app::AppError> {
    use crate::app::AppError;
    let expected = std::fs::canonicalize(helper).map_err(|e| {
        AppError::Usage(format!(
            "cannot inspect installed daemon helper {}: {e}",
            helper.display()
        ))
    })?;
    let actual = crate::claude_injector::exe_of(pid)
        .ok_or_else(|| AppError::Usage(format!("cannot inspect executable of daemon pid {pid}")))?;
    if actual != expected {
        return Err(AppError::Usage(format!(
            "daemon pid {pid} runs {} rather than installed helper {}; refusing to stop it",
            actual.display(),
            expected.display()
        )));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn capture_daemon_state(
    account: &Account,
    helper: &Path,
) -> Result<(DaemonIntent, Option<DaemonProcess>), crate::app::AppError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let daemon = match DaemonClient::observe(&account.socket()).await {
            Ok(daemon) => daemon,
            Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Unreachable {
                ..
            })) => return Ok((DaemonIntent::Absent, None)),
            Err(e) => return Err(crate::app::AppError::Usage(e.to_string())),
        };
        let process = daemon_process(daemon.pid)?;
        require_daemon_executable(daemon.pid, helper)?;
        let words = arguments(daemon.pid);
        if words.is_empty() {
            return Err(crate::app::AppError::Usage(
                "cannot inspect the original daemon's startup arguments".into(),
            ));
        }
        let value = words
            .windows(2)
            .find(|words| words[0] == "--listen")
            .map(|words| words[1].as_str())
            .or_else(|| words.iter().find_map(|word| word.strip_prefix("--listen=")))
            .unwrap_or(crate::client::DEFAULT_LISTEN);
        let listen = value.parse().map_err(|e| {
            crate::app::AppError::Usage(format!(
                "cannot parse the original daemon's listen address: {e}"
            ))
        })?;
        let anchors = words
            .iter()
            .enumerate()
            .filter_map(|(index, word)| {
                if word == "--anchor" {
                    words.get(index + 1).cloned()
                } else {
                    word.strip_prefix("--anchor=").map(str::to_owned)
                }
            })
            .collect();
        let started = how_started(daemon.pid)?;
        let again = DaemonClient::observe(&account.socket())
            .await
            .map_err(|e| {
                crate::app::AppError::Usage(format!(
                    "daemon changed while capturing startup intent: {e}"
                ))
            })?;
        if again.pid != process.pid || !same_daemon_process(&process, &daemon_process(again.pid)?) {
            return Err(crate::app::AppError::Usage(
                "daemon changed while capturing startup intent".into(),
            ));
        }
        require_daemon_executable(again.pid, helper)?;
        Ok((
            DaemonIntent::Running {
                started,
                listen,
                anchors,
                attached: daemon
                    .attached
                    .iter()
                    .map(|node| node.name.as_str().to_owned())
                    .collect(),
            },
            Some(process),
        ))
    })
}

/// Validate the captured daemon; stop it only when no login item owns its replacement.
#[cfg(target_os = "macos")]
pub(super) fn stop_captured_daemon(
    account: &Account,
    intent: &DaemonIntent,
    process: Option<&DaemonProcess>,
    helper: &Path,
) -> Result<(), crate::app::AppError> {
    use crate::app::AppError;
    if process.is_some_and(|process| !process.is_valid()) {
        return Err(AppError::Usage(
            "invalid captured daemon process identity".into(),
        ));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let daemon = match DaemonClient::observe(&account.socket()).await {
            Ok(daemon) => Some(daemon),
            Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Unreachable { .. })) => None,
            Err(e) => return Err(AppError::Usage(format!("cannot observe daemon before stopping it: {e}"))),
        };
        match (intent, process, daemon) {
            (DaemonIntent::Absent, None, None) => Ok(()),
            (DaemonIntent::Running { .. }, Some(expected), None) => {
                if gone_within(expected.pid, Duration::ZERO).await {
                    Ok(())
                } else {
                    Err(AppError::Usage("captured daemon process is still present but its socket is unreachable".into()))
                }
            }
            (DaemonIntent::Running { .. }, Some(expected), Some(current))
                if current.pid == expected.pid
                    && same_daemon_process(expected, &daemon_process(current.pid)?) =>
            {
                require_daemon_executable(current.pid, helper)?;
                if let DaemonIntent::Running { started: Started::LoginItem(target), .. } = intent {
                    if !matches!(how_started(current.pid)?, Started::LoginItem(actual) if actual == *target) {
                        return Err(AppError::Usage(
                            "the captured login-item daemon is no longer launchd's matching job".into(),
                        ));
                    }
                    return Ok(());
                }
                if !same_daemon_process(expected, &daemon_process(current.pid)?) {
                    return Err(AppError::Usage("daemon changed before it could be stopped".into()));
                }
                request_stop(account, expected.pid).await?;
                if !gone_within(expected.pid, STOP_WITHIN).await {
                    return Err(AppError::Usage(format!(
                        "the captured daemon (pid {}) did not stop within {} s",
                        expected.pid, STOP_WITHIN.as_secs()
                    )));
                }
                match DaemonClient::observe(&account.socket()).await {
                    Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Unreachable { .. })) => Ok(()),
                    Ok(_) => Err(AppError::Usage("a daemon appeared after the captured daemon stopped".into())),
                    Err(e) => Err(AppError::Usage(format!("cannot confirm daemon stopped: {e}"))),
                }
            }
            _ => Err(AppError::Usage(
                "daemon identity changed or was not captured; refusing to stop it".into(),
            )),
        }
    })
}

/// Restart the account's daemon, if one runs, onto `helper`, the vox now in place, and say what that did: the version it runs, and each node it no longer has attached.
///
/// Returns completion (including nodes left Locked), a pending/unconfirmed observation,
/// or a demonstrated failure. An absent daemon is deliberately left absent.
pub(super) fn restart_daemon(
    helper: &Path,
    now: &str,
    admission: Option<std::fs::File>,
    repair: Option<std::fs::File>,
) -> Result<Handoff<Vec<NodeName>>, crate::app::AppError> {
    let account = Account::of(None, None)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(restart_observed(
        &account,
        helper,
        now,
        false,
        admission,
        repair,
        None,
        #[cfg(target_os = "macos")]
        None,
        false,
    ))
}

/// Restart a particular account and propagate failures to the app handoff.
#[cfg(target_os = "macos")]
pub(super) fn restart_daemon_checked(
    account: &Account,
    helper: &Path,
    now: &str,
    intent: Option<&DaemonIntent>,
    captured: Option<&DaemonProcess>,
    debt: Option<&BundleRequestDebt>,
) -> Result<Handoff<Vec<NodeName>>, crate::app::AppError> {
    let serialization = handoff_lock(account)?;
    if let Some(debt) = debt {
        restore_bundle_handoff(account, helper, debt)?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let required = matches!(intent, Some(DaemonIntent::Running { .. }));
    let detached = rt.block_on(restart_observed(
        account,
        helper,
        now,
        required,
        None,
        Some(serialization),
        intent,
        captured,
        false,
    ))?;
    if let Handoff::Completed(nodes) = &detached {
        say_detached(nodes);
    }
    Ok(detached)
}

/// The explicit repair offered when a client finds a daemon of a different release.
pub(crate) fn restart_current(account: &Account) -> Result<(), crate::app::AppError> {
    let helper = std::env::current_exe()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let detached = rt.block_on(restart_observed(
        account,
        &helper,
        env!("CARGO_PKG_VERSION"),
        true,
        None,
        None,
        None,
        #[cfg(target_os = "macos")]
        None,
        true,
    ))?;
    detached.report();
    if let Handoff::Completed(nodes) = &detached {
        say_detached(nodes);
    }
    Ok(())
}

async fn restart_checked(
    account: &Account,
    helper: &Path,
    now: &str,
    start_if_absent: bool,
    intent: Option<&DaemonIntent>,
    #[cfg(target_os = "macos")] captured: Option<&DaemonProcess>,
    admission: Option<std::fs::File>,
) -> Result<Handoff<Vec<NodeName>>, crate::app::AppError> {
    use crate::app::AppError;
    let default_listen = crate::client::DEFAULT_LISTEN.parse().map_err(|e| {
        AppError::Usage(format!("the default daemon listen address is invalid: {e}"))
    })?;
    let socket = account.socket();
    #[cfg(target_os = "linux")]
    let admission = match admission {
        Some(guard) => Some(guard),
        None => match crate::daemon_client::try_startup_admission(
            account,
            crate::daemon_client::StartupAccess::Shared,
        )? {
            Some(guard) => Some(guard),
            None => {
                return Ok(Handoff::Unconfirmed(
                    "another startup operation owns admission; no replacement requested".into(),
                ))
            }
        },
    };
    #[cfg(target_os = "linux")]
    let service = crate::daemon_service::observe_for_install(account, helper).await?;
    #[cfg(target_os = "linux")]
    match service {
        crate::daemon_service::ServiceObservation::Inactive => return Ok(Handoff::Completed(Vec::new())),
        crate::daemon_service::ServiceObservation::Failed => return Err(AppError::Usage(
            "the enrolled daemon service failed; inspect `vox daemon service status`; no detached daemon was started".into(),
        )),
        crate::daemon_service::ServiceObservation::Pending => {
            remember_handoff(account, helper, now, None, Started::UserUnit("vox-daemon.service".into()), Vec::new(), default_listen, &[], &remembered_nodes(account)?, StartReceipt::ManagerDeferred)?;
            return Ok(Handoff::Unconfirmed("the original systemd service is still preparing; replacement has not been requested".into()));
        }
        _ => {}
    }
    // Read only Hello, then close. An optional absent daemon needs no node inspection.
    let before = match DaemonClient::observe(&socket).await {
        Ok(daemon) => Some(daemon),
        Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Unreachable { .. })) => {
            if !start_if_absent {
                return Ok(Handoff::Completed(Vec::new()));
            }
            None
        }
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    #[cfg(target_os = "linux")]
    if let crate::daemon_service::ServiceObservation::Active { main_pid } = service {
        if before.as_ref().is_none_or(|daemon| daemon.pid != main_pid) {
            return Err(AppError::Usage(
                "daemon changed after the systemd ownership check; no replacement started".into(),
            ));
        }
    }
    let kept = remembered_nodes(account)?;
    #[cfg(target_os = "macos")]
    if let (Some(intent), Some(existing)) = (intent, before.as_ref()) {
        let DaemonIntent::Running {
            started,
            attached,
            listen,
            anchors,
        } = intent
        else {
            return Err(AppError::Usage(
                "a daemon appeared although the captured startup intent was absent".into(),
            ));
        };
        let process = daemon_process(existing.pid)?;
        let original = captured.is_some_and(|expected| same_daemon_process(expected, &process));
        let replacing = existing.version != now;
        if replacing {
            if !original {
                return Err(AppError::Usage(format!(
                    "an unexpected daemon runs vox {} rather than {now}; refusing to stop it",
                    existing.version
                )));
            }
        } else if !original {
            require_daemon_executable(existing.pid, helper)?;
        }
        if let Started::LoginItem(target) = started {
            if !matches!(how_started(existing.pid)?, Started::LoginItem(actual) if actual == *target)
            {
                return Err(AppError::Usage(
                    "the replacement daemon is not the captured launchd login item".into(),
                ));
            }
        }
        // Restoring an archive can retire the captured helper without changing its version.
        // Replace that process before discarding the journal that identifies it.
        let retired = original
            && !replacing
            && crate::claude_injector::exe_of(existing.pid).as_ref()
                != Some(&std::fs::canonicalize(helper)?);
        let replacing = replacing || retired;
        let receipt;
        if replacing {
            let DaemonIntent::Running {
                started,
                listen,
                anchors,
                ..
            } = intent
            else {
                return Err(AppError::Usage(
                    "the captured old daemon has no login item to replace it".into(),
                ));
            };
            let prior_attached = attached
                .iter()
                .map(|name| NodeName::parse(name).map_err(|e| AppError::Usage(e.to_string())))
                .collect::<Result<Vec<_>, _>>()?;
            receipt = Some(remember_handoff(
                account,
                helper,
                now,
                Some(existing.pid),
                started.clone(),
                prior_attached,
                *listen,
                anchors,
                &kept,
                StartReceipt::Prepared,
            )?);
            if !matches!(started, Started::LoginItem(_)) {
                if !retired {
                    return Err(AppError::Usage(
                        "the captured old daemon has no login item to replace it".into(),
                    ));
                }
                request_stop(account, existing.pid).await?;
                if !gone_within(existing.pid, STOP_WITHIN).await {
                    return Err(AppError::Usage(format!(
                        "the captured daemon (pid {}) did not stop within {} s",
                        existing.pid,
                        STOP_WITHIN.as_secs()
                    )));
                }
            }
            completed!(
                start_selected(
                    account,
                    helper,
                    *listen,
                    anchors,
                    started,
                    now,
                    admission,
                    receipt.as_deref()
                )
                .await?
            );
        } else {
            drop(admission);
            let identity = ProcessIdentity::capture(existing.pid)?
                .ok_or_else(|| AppError::Usage("observed target daemon exited".into()))?;
            let prior_attached = attached
                .iter()
                .map(|name| NodeName::parse(name).map_err(|e| AppError::Usage(e.to_string())))
                .collect::<Result<Vec<_>, _>>()?;
            receipt = Some(remember_handoff(
                account,
                helper,
                now,
                None,
                started.clone(),
                prior_attached,
                *listen,
                anchors,
                &kept,
                StartReceipt::Started(identity),
            )?);
        }
        let after = completed!(
            wait_for_replacement(
                account,
                helper,
                now,
                replacing.then_some(existing.pid),
                &kept,
                Some(started),
                receipt.as_deref(),
            )
            .await?
        );
        if !replacing
            && (after.pid != process.pid
                || !same_daemon_process(&process, &daemon_process(after.pid)?))
        {
            return Err(AppError::Usage(
                "the replacement daemon changed during handoff".into(),
            ));
        }
        if !(original && after.pid == process.pid) {
            require_daemon_executable(after.pid, helper)?;
        }
        println!(
            "the vox daemon runs vox {} (pid {}), and its remembered nodes are Ready",
            after.version, after.pid,
        );
        let missing = attached
            .iter()
            .filter(|name| {
                !after.attached.iter().any(|node| {
                    node.name.as_str() == name.as_str() && node.state == NodeState::Attached
                })
            })
            .map(|name| NodeName::parse(name).map_err(|e| AppError::Usage(e.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Handoff::Completed(missing));
    }
    let Some(before) = before else {
        #[cfg(target_os = "macos")]
        if let Some(expected) = captured {
            if ProcessIdentity::capture(expected.pid)?.is_some()
                && same_daemon_process(expected, &daemon_process(expected.pid)?)
            {
                return Ok(Handoff::Unconfirmed(
                    "captured daemon is still present but has no authenticated greeting; no additional daemon requested".into(),
                ));
            }
        }
        #[cfg(target_os = "macos")]
        let fresh_manager_intent = if intent.is_none() {
            tokio::time::timeout(
                crate::daemon_client::START_WITHIN,
                pending_login_item(account),
            )
            .await
            .map_err(|_| {
                AppError::Usage(
                    "login item startup authority did not answer; no daemon started".into(),
                )
            })??
            .map(|manager| DaemonIntent::Running {
                started: manager.0,
                listen: default_listen,
                anchors: Vec::new(),
                attached: Vec::new(),
            })
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        let intent = intent.or(fresh_manager_intent.as_ref());
        let (attached, receipt) = if let Some(DaemonIntent::Running {
            started,
            listen,
            anchors,
            attached,
        }) = intent
        {
            let prior_attached = attached
                .iter()
                .map(|name| NodeName::parse(name).map_err(|e| AppError::Usage(e.to_string())))
                .collect::<Result<Vec<_>, _>>()?;
            let receipt = remember_handoff(
                account,
                helper,
                now,
                None,
                started.clone(),
                prior_attached,
                *listen,
                anchors,
                &kept,
                StartReceipt::Prepared,
            )?;
            completed!(
                start_selected(
                    account,
                    helper,
                    *listen,
                    anchors,
                    started,
                    now,
                    admission,
                    Some(&receipt)
                )
                .await?
            );
            (attached.as_slice(), receipt)
        } else {
            let receipt = remember_handoff(
                account,
                helper,
                now,
                None,
                Started::ByClient,
                Vec::new(),
                default_listen,
                &[],
                &kept,
                StartReceipt::Prepared,
            )?;
            completed!(
                crate::daemon_client::start_for_handoff(
                    helper,
                    account,
                    default_listen,
                    &[],
                    now,
                    admission,
                    Some(&receipt),
                )
                .await?
            );
            (&[][..], receipt)
        };
        let after = completed!(
            wait_for_replacement(
                account,
                helper,
                now,
                None,
                &kept,
                intent.and_then(|intent| match intent {
                    DaemonIntent::Running { started, .. } => Some(started),
                    DaemonIntent::Absent => None,
                }),
                Some(&receipt),
            )
            .await?
        );
        #[cfg(target_os = "macos")]
        if intent.is_some() {
            require_daemon_executable(after.pid, helper)?;
        }
        println!(
            "the vox daemon was started and runs vox {} (pid {}), and its remembered nodes are Ready",
            after.version, after.pid,
        );
        let missing = attached
            .iter()
            .filter(|name| {
                !after.attached.iter().any(|node| {
                    node.name.as_str() == name.as_str() && node.state == NodeState::Attached
                })
            })
            .map(|name| NodeName::parse(name).map_err(|e| AppError::Usage(e.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Handoff::Completed(missing));
    };
    #[cfg(target_os = "linux")]
    let started = match service {
        crate::daemon_service::ServiceObservation::Active { .. } => {
            Started::UserUnit("vox-daemon.service".into())
        }
        _ => how_started(before.pid)?,
    };
    #[cfg(not(target_os = "linux"))]
    let started = how_started(before.pid)?;
    let words = arguments(before.pid);
    if words.is_empty() {
        return Err(AppError::Usage(
            "cannot inspect the captured daemon's startup intent; no restart attempted".into(),
        ));
    }
    let anchors = words
        .windows(2)
        .filter(|w| w[0] == "--anchor")
        .map(|w| w[1].clone())
        .collect::<Vec<_>>();
    let listen = words
        .windows(2)
        .find(|w| w[0] == "--listen")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(default_listen);
    let attached = before
        .attached
        .iter()
        .map(|n| n.name.clone())
        .collect::<Vec<_>>();
    let receipt = remember_handoff(
        account,
        helper,
        now,
        Some(before.pid),
        started.clone(),
        attached.clone(),
        listen,
        &anchors,
        &kept,
        StartReceipt::Prepared,
    )?;
    // The updater still runs its original release after replacement. Conservatively ask
    // only a matching release for held names; a repair across releases reads Hello only.
    let held = if before.version == env!("CARGO_PKG_VERSION") {
        match tokio::time::timeout(Duration::from_secs(10), held_names(account, &attached)).await {
            Ok(Ok(names)) => names,
            result => {
                let why = match result {
                    Ok(Err(e)) => e.to_string(),
                    Err(_) => "the daemon did not answer within 10 s".to_owned(),
                    Ok(Ok(_)) => unreachable!("successful snapshot handled above"),
                };
                println!(
                    "held session names could not be determined for nodes {}: {why}; restarting the daemon",
                    attached.iter().map(NodeName::as_str).collect::<Vec<_>>().join(", ")
                );
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    // This binary and newer releases understand --replace-pid. An older rollback target may
    // not. A development build paired with an unmodified release of the same version is not
    // supported by this comparison; release versions change when the feature ships.
    let can_replace = semver::Version::parse(now)
        .and_then(|target| {
            semver::Version::parse(env!("CARGO_PKG_VERSION")).map(|current| target >= current)
        })
        .unwrap_or(false);
    if matches!(started, Started::ByClient | Started::ByHand) && can_replace {
        // The authenticated old account owner still excludes enrollment. The replacement
        // child must acquire Exclusive itself, not inherit a parent's Shared lock.
        let current = DaemonClient::observe(&socket).await?;
        if current.pid != before.pid || current.version != before.version {
            return Err(AppError::Usage(
                "daemon changed before replacement admission; no replacement requested".into(),
            ));
        }
        drop(admission);
        completed!(
            crate::daemon_client::replace_daemon(
                helper,
                account,
                listen,
                &anchors,
                now,
                before.pid,
                STOP_WITHIN + crate::daemon_client::START_WITHIN,
                Some(&receipt),
            )
            .await?
        );
    } else {
        if matches!(started, Started::ByClient | Started::ByHand) {
            let current = DaemonClient::observe(&socket).await?;
            if current.pid != before.pid || current.version != before.version {
                return Err(AppError::Usage(
                    "daemon changed before stopping; no replacement requested".into(),
                ));
            }
            let pid = i32::try_from(before.pid)
                .ok()
                .and_then(rustix::process::Pid::from_raw)
                .ok_or_else(|| AppError::Usage("the daemon gave an invalid process id".into()))?;
            rustix::process::kill_process(pid, rustix::process::Signal::TERM)
                .map_err(|e| AppError::Usage(format!("the daemon could not be stopped: {e}")))?;
            if !gone_within(before.pid, STOP_WITHIN).await {
                return Err(AppError::Usage(format!(
                    "the daemon (pid {}) did not stop within {} s; it still runs vox {}",
                    before.pid,
                    STOP_WITHIN.as_secs(),
                    before.version,
                )));
            }
        }
        completed!(
            start_selected(
                account,
                helper,
                listen,
                &anchors,
                &started,
                now,
                admission,
                Some(&receipt)
            )
            .await?
        );
    }
    let after = completed!(
        wait_for_replacement(
            account,
            helper,
            now,
            Some(before.pid),
            &kept,
            Some(&started),
            Some(&receipt),
        )
        .await?
    );
    let ended = match (held.is_empty(), attached.is_empty()) {
        (false, _) => format!(
            "; held sessions {} ended, along with other connections on nodes {}",
            held.join(", "),
            attached
                .iter()
                .map(NodeName::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (true, false) => format!(
            "; any held sessions on nodes {} ended",
            attached
                .iter()
                .map(NodeName::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (true, true) => String::new(),
    };
    println!(
        "the vox daemon was restarted and runs vox {} (pid {}), and its remembered nodes are \
         Ready{ended}",
        after.version, after.pid,
    );
    let missing = attached
        .into_iter()
        .filter(|a| {
            !after
                .attached
                .iter()
                .any(|n| &n.name == a && n.state == NodeState::Attached)
        })
        .collect::<Vec<_>>();
    Ok(Handoff::Completed(missing))
}

#[allow(clippy::too_many_arguments)] // Selected owner, original receipt and startup admission.
async fn start_selected(
    account: &Account,
    helper: &Path,
    listen: std::net::SocketAddr,
    anchors: &[String],
    started: &Started,
    expected_version: &str,
    admission: Option<std::fs::File>,
    receipt: Option<&Path>,
) -> Result<Handoff<()>, crate::app::AppError> {
    use crate::app::AppError;
    match started {
        #[cfg(target_os = "macos")]
        Started::LoginItem(target) => {
            let manager = tokio::time::timeout(
                crate::daemon_client::START_WITHIN, pending_login_item(account),
            ).await.map_err(|_| AppError::Usage("login item ownership check did not finish; no restart attempted".into()))??
                .ok_or_else(|| AppError::Usage("captured login item is stopped, disabled, foreign or unknown; no restart attempted".into()))?;
            if !matches!(&manager.0, Started::LoginItem(actual) if actual == target) {
                return Err(AppError::Usage(
                    "login item ownership changed; no restart attempted".into(),
                ));
            }
            #[cfg(feature = "test-knobs")]
            if let Some(dir) = std::env::var_os("VOX_TEST_HOLD_BEFORE_BUNDLE_HANDOFF") {
                let dir = std::path::PathBuf::from(dir);
                std::fs::write(dir.join("ready"), b"ready\n")?;
                while !dir.join("release").exists() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            drop(admission);
            let mut command = Command::new("/bin/launchctl");
            command.args(["kickstart", "-k", target]);
            request_manager_restart(command, receipt)
        }
        #[cfg(target_os = "linux")]
        Started::UserUnit(unit) => {
            match crate::daemon_service::observe_for_install(account, helper).await? {
                crate::daemon_service::ServiceObservation::Active { .. } => {}
                crate::daemon_service::ServiceObservation::Pending => {
                    if let Some(path) = receipt {
                        write_start_receipt(path, &StartReceipt::ManagerDeferred)?;
                    }
                    return Ok(Handoff::Unconfirmed(
                        "the original systemd service is still preparing; no replacement requested"
                            .into(),
                    ));
                }
                crate::daemon_service::ServiceObservation::Inactive => {
                    return Ok(Handoff::Unconfirmed(
                        "the service was deliberately stopped; it was not restarted".into(),
                    ))
                }
                _ => {
                    return Err(AppError::Usage(
                        "service ownership or health changed; no restart attempted".into(),
                    ))
                }
            }
            if unit != "vox-daemon.service" {
                return Err(AppError::Usage(
                    "the daemon belongs to a different systemd unit; no restart attempted".into(),
                ));
            }
            drop(admission);
            // Replace Shared with the same Exclusive admission used by explicit service
            // mutations, then revalidate. No enrollment/uninstall can change the unit
            // between this ownership check and the actual manager restart request.
            let Some(_exclusive) = crate::daemon_client::try_startup_admission(
                account,
                crate::daemon_client::StartupAccess::Exclusive,
            )?
            else {
                if let Some(path) = receipt {
                    write_start_receipt(path, &StartReceipt::ManagerDeferred)?;
                }
                return Ok(Handoff::Unconfirmed(
                    "a service operation owns admission; replacement has not been requested".into(),
                ));
            };
            match crate::daemon_service::observe_for_install(account, helper).await? {
                crate::daemon_service::ServiceObservation::Active { .. } => {}
                crate::daemon_service::ServiceObservation::Pending => {
                    if let Some(path) = receipt {
                        write_start_receipt(path, &StartReceipt::ManagerDeferred)?;
                    }
                    return Ok(Handoff::Unconfirmed(
                        "original service is transitioning; replacement has not been requested"
                            .into(),
                    ));
                }
                crate::daemon_service::ServiceObservation::Inactive => {
                    return Ok(Handoff::Unconfirmed(
                        "the service was deliberately stopped; no restart requested".into(),
                    ))
                }
                _ => {
                    return Err(AppError::Usage(
                        "service ownership/health changed before restart request".into(),
                    ))
                }
            }
            let mut command = Command::new("systemctl");
            command.args(["--user", "restart", unit]);
            request_manager_restart(command, receipt)
        }
        Started::ByClient | Started::ByHand => crate::daemon_client::start_for_handoff(
            helper,
            account,
            listen,
            anchors,
            expected_version,
            admission,
            receipt,
        )
        .await
        .map(|answer| answer.map(|_| ())),
    }
}

fn request_manager_restart(
    mut command: Command,
    receipt: Option<&Path>,
) -> Result<Handoff<()>, crate::app::AppError> {
    use crate::app::AppError;
    if let Some(path) = receipt {
        write_start_receipt(path, &StartReceipt::Requesting)?;
    }
    // A helper timeout is an unknown request, not proof the manager did nothing.
    let out = command.bounded_output()?;
    if !out.status.success() {
        let why = format!(
            "service manager restart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        if let Some(path) = receipt {
            write_start_receipt(path, &StartReceipt::Failed(why.clone()))?;
        }
        return Err(AppError::Usage(why));
    }
    if let Some(path) = receipt {
        write_start_receipt(path, &StartReceipt::ManagerRequested)?;
    }
    Ok(Handoff::Completed(()))
}

fn remembered_nodes(account: &Account) -> Result<Vec<NodeName>, crate::app::AppError> {
    let mut kept = crate::host::read_attach_file(&account.attach_file())
        .into_iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    for name in account.nodes_on_disk() {
        let paths = account.node_paths_as_they_are(&name);
        let headless = !paths.vault_file().is_file()
            && vox_core::node::headless::identity_file(&paths).is_file();
        if (headless || !paths.requires_passphrase()?) && !kept.contains(&name) {
            kept.push(name);
        }
    }
    Ok(kept)
}

async fn wait_for_replacement(
    account: &Account,
    helper: &Path,
    now: &str,
    previous_pid: Option<u32>,
    kept: &[NodeName],
    owner: Option<&Started>,
    receipt: Option<&Path>,
) -> Result<Handoff<DaemonObservation>, crate::app::AppError> {
    use crate::app::AppError;
    let socket = account.socket();
    let deadline = tokio::time::Instant::now() + REATTACH_WITHIN;
    let mut held: Option<DaemonObservation> = None;
    let mut witnessed = observed_child(receipt)?;
    #[cfg(target_os = "macos")]
    let mut first_manager_run = None;
    loop {
        // A current unavailable greeting is never upgraded by historical progress.
        // Birth identity/terminal receipts can still establish a real process exit.
        observed_child(receipt)?;
        if let Some(identity) = witnessed.as_ref() {
            if !identity.is_current()? {
                return Err(AppError::Usage(
                    "the observed replacement exited before handoff completed".into(),
                ));
            }
        }
        let waiting_for_first_replacement = previous_pid.is_some() && held.is_none();
        let observed = tokio::time::timeout_at(deadline, async {
            #[cfg(target_os = "linux")]
            {
                use crate::daemon_service::ServiceObservation as Service;
                match crate::daemon_service::observe_for_install(account, helper).await? {
                    Service::Failed => {
                        let why = "replacement systemd service failed; inspect `vox daemon service status`";
                        if let Some(path) = receipt { write_start_receipt(path, &StartReceipt::Failed(why.into()))?; }
                        return Err(AppError::Usage(why.into()));
                    }
                    Service::Inactive => return Err(AppError::Usage("replacement service stopped; no further restart attempted".into())),
                    Service::Unenrolled if matches!(owner, Some(Started::UserUnit(_))) =>
                        return Err(AppError::Usage("captured systemd owner is no longer enrolled".into())),
                    Service::Active { main_pid } => {
                        if matches!(owner, Some(Started::ByClient | Started::ByHand)) {
                            return Err(AppError::Usage("replacement startup authority changed to systemd".into()));
                        }
                        return match DaemonClient::observe_held(&socket).await {
                            Ok(daemon) if daemon.pid == main_pid => Ok(Some(daemon)),
                            Ok(_) => Err(AppError::Usage("replacement differs from systemd MainPID".into())),
                            Err(vox_core::error::Error::Ipc(
                                vox_core::error::IpcHandshake::Unreachable { .. }
                                | vox_core::error::IpcHandshake::Silent { .. },
                            )) => Ok(None),
                            Err(vox_core::error::Error::Ipc(
                                vox_core::error::IpcHandshake::ClosedBeforeHello,
                            )) if waiting_for_first_replacement => Ok(None),
                            Err(error) => Err(AppError::Core(error)),
                        };
                    }
                    Service::Pending => return Ok(None),
                    Service::Unenrolled => {}
                }
            }
            #[cfg(target_os = "macos")]
            if let Some(Started::LoginItem(target)) = owner {
                let state = DaemonManager(Started::LoginItem(target.clone())).progress().await?
                    .ok_or_else(|| AppError::Usage("captured login item stopped or was disabled; no daemon was started".into()))?;
                if !state.pending { return Err(AppError::Usage("login item replacement stopped".into())); }
                if let Some(runs) = state.runs {
                    let first = first_manager_run.get_or_insert_with(|| {
                        if state.pid.is_some() && state.pid != previous_pid { runs } else { runs.saturating_add(1) }
                    });
                    if runs > *first {
                        return Err(AppError::Usage("login item replacement exited before handoff completed".into()));
                    }
                }
            }
            match DaemonClient::observe_held(&socket).await {
                Ok(daemon) => Ok(Some(daemon)),
                Err(vox_core::error::Error::Ipc(
                    vox_core::error::IpcHandshake::Unreachable { .. }
                    | vox_core::error::IpcHandshake::Silent { .. },
                )) => Ok(None),
                Err(vox_core::error::Error::Ipc(
                    vox_core::error::IpcHandshake::ClosedBeforeHello,
                )) if waiting_for_first_replacement => Ok(None),
                Err(error) => Err(AppError::Core(error)),
            }
        }).await;
        observed_child(receipt)?;
        if let Some(identity) = witnessed.as_ref() {
            if !identity.is_current()? {
                return Err(AppError::Usage(
                    "replacement exited during the current observation".into(),
                ));
            }
        }
        let current = match observed {
            Ok(Ok(Some(daemon))) if Some(daemon.pid) != previous_pid => {
                if daemon.version != now
                    || (now == env!("CARGO_PKG_VERSION")
                        && daemon.protocol != vox_core::node::ipc::PROTOCOL_VERSION)
                {
                    return Err(AppError::Usage(
                        "replacement daemon version/protocol does not match the selected target"
                            .into(),
                    ));
                }
                #[cfg(target_os = "macos")]
                require_daemon_executable(daemon.pid, helper)?;
                #[cfg(target_os = "linux")]
                if std::fs::read_link(format!("/proc/{}/exe", daemon.pid))?
                    != std::fs::canonicalize(helper)?
                {
                    return Err(AppError::Usage(
                        "replacement executable differs from the selected target".into(),
                    ));
                }
                if witnessed
                    .as_ref()
                    .is_some_and(|identity| identity.pid != daemon.pid)
                {
                    return Err(AppError::Usage(
                        "a different daemon appeared in place of the recorded replacement".into(),
                    ));
                }
                #[cfg(target_os = "macos")]
                if let Some(Started::LoginItem(target)) = owner {
                    if !matches!(how_started(daemon.pid)?, Started::LoginItem(actual) if actual == *target)
                    {
                        return Err(AppError::Usage(
                            "replacement is not the captured login item".into(),
                        ));
                    }
                }
                if witnessed.is_none() {
                    let identity = ProcessIdentity::capture(daemon.pid)?.ok_or_else(|| {
                        AppError::Usage(
                            "replacement exited while authenticating its identity".into(),
                        )
                    })?;
                    if let Some(path) = receipt {
                        write_start_receipt(path, &StartReceipt::Started(identity.clone()))?;
                    }
                    witnessed = Some(identity);
                }
                observed_child(receipt)?;
                if kept.iter().all(|name| {
                    daemon
                        .attached
                        .iter()
                        .any(|node| node.name == *name && node.state == NodeState::Attached)
                }) {
                    return Ok(Handoff::Completed(daemon));
                }
                let preparing = daemon
                    .attached
                    .iter()
                    .any(|node| node.state == NodeState::Attaching);
                held = Some(daemon);
                if preparing {
                    Handoff::Pending(
                        "authenticated replacement is currently attaching remembered nodes".into(),
                    )
                } else {
                    Handoff::Unconfirmed("replacement authenticated, but remembered nodes are not Ready; inspect Locked nodes and daemon log".into())
                }
            }
            Ok(Err(error)) => return Err(error),
            Ok(Ok(_)) => Handoff::Unconfirmed(
                "no current authenticated replacement greeting; request authority retained".into(),
            ),
            Err(_) => {
                observed_child(receipt)?;
                if let Some(identity) = witnessed.as_ref() {
                    if !identity.is_current()? {
                        return Err(AppError::Usage(
                            "replacement exited while its greeting was unavailable".into(),
                        ));
                    }
                }
                return Ok(Handoff::Unconfirmed("current replacement observation did not finish; earlier progress is not a completion or pending verdict".into()));
            }
        };
        // Return only the latest completed probe, not an older held greeting. The held stream
        // keeps a detached replacement alive while the next current probe is made.
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining <= crate::daemon_client::NODE_WAIT_POLL {
            return Ok(current);
        }
        tokio::time::sleep(crate::daemon_client::NODE_WAIT_POLL.min(remaining)).await;
        let _ = &held;
    }
}

/// Named services and forwards on the matching daemon, before ending their held connections.
async fn held_names(
    account: &Account,
    nodes: &[NodeName],
) -> Result<Vec<String>, crate::app::AppError> {
    use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};
    let mut names = Vec::new();
    for node in nodes {
        let at = NodeSocket::one_shot(account.socket(), node.clone());
        let report = vox_core::node::status::request(&at)
            .await
            .map_err(|e| crate::app::AppError::Usage(e.to_string()))?;
        let report: serde_json::Value = serde_json::from_str(&report).map_err(|e| {
            crate::app::AppError::Usage(format!("the daemon's status did not parse: {e}"))
        })?;
        let mut client = IpcClient::open_at(&at)
            .await
            .map_err(|e| crate::app::AppError::Usage(e.to_string()))?;
        if let Some(rooms) = report["rooms"].as_array() {
            for room in rooms {
                let Some(id) = room["id"]
                    .as_str()
                    .and_then(|r| vox_core::node::link::b32_decode(r, "room").ok())
                else {
                    continue;
                };
                if let Frame::Services { room, services, .. } = client
                    .request(&Request::Services {
                        channel_id: id,
                        after: None,
                        revision: None,
                    })
                    .await
                    .map_err(|e| crate::app::AppError::Usage(e.to_string()))?
                {
                    for (service, _) in services {
                        names.push(format!("{node}/{room}/{service}"));
                    }
                }
            }
        }
        if let Some(forwards) = report["forwards"].as_array() {
            for f in forwards {
                names.push(format!(
                    "{node} forward {} at {}",
                    f["service"].as_str().unwrap_or("unknown"),
                    f["local"].as_str().unwrap_or("unknown")
                ));
            }
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Name each node the restart left detached, with the command that attaches it again.
pub(super) fn say_detached(nodes: &[NodeName]) {
    if nodes.is_empty() {
        return;
    }
    eprintln!("\nACTION REQUIRED ON THIS COMPUTER");
    eprintln!("These previously Ready nodes are now Locked; no passphrase was remembered:");
    for node in nodes {
        eprintln!("  {node}: vox node unlock -- {node}");
    }
    eprintln!("Unlock them on this computer to resume their rooms and connections.\n");
}

/// Whether process `pid` has ended within `bound`.
async fn gone_within(pid: u32, bound: Duration) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return true;
    };
    let Some(process) = rustix::process::Pid::from_raw(raw_pid) else {
        return true;
    };
    let t0 = Instant::now();
    loop {
        let alive = !matches!(
            rustix::process::test_kill_process(process),
            Err(rustix::io::Errno::SRCH)
        );
        #[cfg(target_os = "macos")]
        if alive {
            let stopped = match libproc::proc_pid::pidinfo::<libproc::bsd_info::BSDInfo>(raw_pid, 0)
            {
                Ok(info) => info.pbi_status == nix::libc::SZOMB,
                // The pinned libproc wrapper captures return code and numeric errno in this format.
                // A zombie can return ESRCH here while kill(pid, 0) still sees its retained PID.
                // Never interpret an unavailable/permission-denied/unknown query as an exit.
                Err(error) => {
                    error
                        .strip_prefix("return code = 0, errno = ")
                        .and_then(|value| value.split_once(", message = "))
                        .and_then(|(code, _)| code.parse::<i32>().ok())
                        == Some(nix::libc::ESRCH)
                }
            };
            if stopped {
                return true;
            }
        }
        if !alive {
            return true;
        }
        if t0.elapsed() >= bound {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Only a systemd unit needs an ownership probe; macOS login items identify themselves.
pub(crate) fn is_managed_daemon(pid: u32) -> Result<bool, crate::app::AppError> {
    #[cfg(target_os = "linux")]
    return user_unit(pid).map(|unit| unit.is_some());
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
async fn request_stop(account: &Account, pid: u32) -> Result<(), crate::app::AppError> {
    use crate::app::AppError;
    use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest};
    use vox_core::node::ipc::PROTOCOL_VERSION;
    tokio::time::timeout(STOP_WITHIN, async {
        let greeting = DaemonClient::observe(&account.socket())
            .await
            .map_err(|e| AppError::Usage(format!("cannot confirm the daemon to stop: {e}")))?;
        if greeting.pid != pid {
            return Err(AppError::Usage(
                "the daemon changed before the stop request; it was not stopped".into(),
            ));
        }
        if greeting.protocol != PROTOCOL_VERSION {
            // Released daemons on older protocols predate managed exit 71: TERM exits zero.
            let process = i32::try_from(pid)
                .ok()
                .and_then(rustix::process::Pid::from_raw)
                .ok_or_else(|| AppError::Usage("the daemon gave an invalid process id".into()))?;
            return rustix::process::kill_process(process, rustix::process::Signal::TERM)
                .map_err(|e| AppError::Usage(format!("the daemon could not be stopped: {e}")));
        }
        let mut client = DaemonClient::open(&account.socket())
            .await
            .map_err(|e| AppError::Usage(format!("cannot request the daemon stop: {e}")))?;
        if client.pid != pid {
            return Err(AppError::Usage(
                "the daemon changed before the stop request; it was not stopped".into(),
            ));
        }
        match client.request(DaemonRequest::Stop).await {
            Ok(DaemonFrame::Ok) => Ok(()),
            Ok(reply) => Err(AppError::Usage(format!(
                "the daemon refused the stop request: {reply:?}"
            ))),
            Err(e) => Err(AppError::Usage(format!(
                "the daemon did not acknowledge the stop request: {e}"
            ))),
        }
    })
    .await
    .map_err(|_| {
        AppError::Usage(format!(
            "the daemon did not acknowledge the stop request within {} s",
            STOP_WITHIN.as_secs()
        ))
    })?
}

#[cfg(target_os = "macos")]
fn launchd_unknown(why: impl std::fmt::Display) -> crate::app::AppError {
    crate::app::AppError::Usage(format!("cannot establish daemon startup authority: {why}"))
}

/// The name of the section a launchctl print line opens at `depth`. A section is `name = {`.
/// Inside one, and only there, launchd prints a nested dictionary as `"key" => {` (the
/// launch-constraint block `LWCR` of a signed app's login item holds `"reqs" => {`); at a print's
/// root that form stays unsupported, so it cannot wrap root fields out of sight. Both close with
/// a line that is `}` alone.
#[cfg(target_os = "macos")]
fn launchd_opens(line: &str, depth: usize) -> Option<&str> {
    line.strip_suffix(" = {")
        .or_else(|| line.strip_suffix(" => {").filter(|_| depth != 0))
}

/// The one line launchd prints among a job's root fields that is not `name = value`: a login
/// item submitted through ServiceManagement carries it. Named exactly, so a bare field name
/// (`state`, `pid`) is never taken for a note.
#[cfg(target_os = "macos")]
const LAUNCHD_SUBMITTED_NOTE: &str = "submitted job. ignore execute allowed";

/// Accept only a complete launchctl print root. Braces delimit whole lines in this format;
/// an unsupported shape is uncertainty, never evidence that a job or domain is absent.
#[cfg(target_os = "macos")]
fn launchd_text<'a>(bytes: &'a [u8], target: &str) -> Result<&'a str, crate::app::AppError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| launchd_unknown("launchd returned invalid UTF-8"))?
        .trim();
    let (contents, close) = text
        .rsplit_once('\n')
        .ok_or_else(|| launchd_unknown("launchd returned an incomplete print root"))?;
    if close.trim() != "}" {
        return Err(launchd_unknown("launchd returned an incomplete print root"));
    }
    let (root, body) = contents.split_once('\n').unwrap_or((contents, ""));
    if root.trim().strip_suffix(" = {") != Some(target) {
        return Err(launchd_unknown("launchd returned a different print root"));
    }
    let mut depth = 0usize;
    for line in body.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line == "}" {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| launchd_unknown("launchd returned an extra closing brace"))?;
        } else if let Some(name) = launchd_opens(line, depth) {
            if name.is_empty() || name.contains(['{', '}']) {
                return Err(launchd_unknown("launchd returned a malformed section"));
            }
            depth += 1;
        } else if !(depth != 0
            || line.contains(" = ")
            || line.ends_with(" =")
            || (target == "disabled services" && line.contains("\" => "))
            || line == LAUNCHD_SUBMITTED_NOTE)
        {
            return Err(launchd_unknown(
                "launchd returned an unsupported print shape",
            ));
        }
    }
    if depth != 0 {
        return Err(launchd_unknown("launchd returned an incomplete section"));
    }
    Ok(body)
}

/// The validated print body's fields, with root fields at depth zero.
#[cfg(target_os = "macos")]
fn launchd_lines(body: &str) -> impl Iterator<Item = (usize, &str)> {
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .scan(0usize, |depth, line| {
            let at = *depth;
            if line == "}" {
                *depth -= 1;
            } else if launchd_opens(line, at).is_some() {
                *depth += 1;
            }
            Some((at, line))
        })
}

#[cfg(target_os = "macos")]
fn launchd_value<'a>(body: &'a str, prefix: &str) -> Result<Option<&'a str>, crate::app::AppError> {
    let mut found = None;
    for (_, line) in launchd_lines(body).filter(|(depth, _)| *depth == 0) {
        if let Some(value) = line.strip_prefix(prefix) {
            if found.replace(value).is_some() {
                return Err(launchd_unknown(
                    "launchd returned a duplicate ownership field",
                ));
            }
        } else if line.starts_with(prefix.trim_end()) {
            return Err(launchd_unknown(
                "launchd returned a malformed ownership field",
            ));
        }
    }
    Ok(found)
}

#[cfg(target_os = "macos")]
fn launchd_job<'a>(
    out: &'a std::process::Output,
    target: &str,
) -> Result<Option<&'a str>, crate::app::AppError> {
    if out.status.code() == Some(113) {
        return Ok(None);
    }
    if !out.status.success() {
        return Err(launchd_unknown(format!(
            "launchd ownership query failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let body = launchd_text(&out.stdout, target)?;
    if launchd_value(body, "type = ")?.is_none_or(str::is_empty)
        || launchd_value(body, "active count = ")?
            .and_then(|value| value.parse::<u64>().ok())
            .is_none()
    {
        return Err(launchd_unknown("launchd returned incomplete job metadata"));
    }
    let phase = launchd_value(body, "state = ")?;
    // A stopped job can omit its PID. An invalid or duplicate PID is not an absent owner.
    let pid = launchd_value(body, "pid = ")?;
    if pid.is_some_and(|value| value.parse::<u32>().ok().is_none_or(|pid| pid == 0))
        || (matches!(phase, Some("running" | "SIGTERMed")) && pid.is_none())
    {
        return Err(launchd_unknown("launchd returned an invalid owner PID"));
    }
    for prefix in ["runs = ", "exit timeout = ", "minimum runtime = "] {
        if launchd_value(body, prefix)?.is_some_and(|value| value.parse::<u64>().is_err()) {
            return Err(launchd_unknown("launchd returned invalid job progress"));
        }
    }
    Ok(Some(body))
}

/// Exit 125 is ambiguous. Only a successful, complete matching user inventory with neither
/// GUI marker corroborates absence. Native no-GUI inventories omit the subdomains block.
#[cfg(target_os = "macos")]
fn absent_gui(out: &std::process::Output, uid: u32) -> Result<bool, crate::app::AppError> {
    if !out.status.success() {
        return Err(launchd_unknown(format!(
            "launchd user-domain inventory failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let body = launchd_text(&out.stdout, &format!("user/{uid}"))?;
    if launchd_value(body, "type = ")? != Some("user")
        || launchd_value(body, "handle = ")?.and_then(|value| value.parse::<u32>().ok())
            != Some(uid)
    {
        return Err(launchd_unknown(
            "launchd returned mismatched user-domain metadata",
        ));
    }
    let gui_asid = launchd_value(body, "gui asid = ")?;
    if gui_asid.is_some_and(|value| value.parse::<u64>().ok().is_none_or(|asid| asid == 0)) {
        return Err(launchd_unknown(
            "launchd returned an invalid GUI session marker",
        ));
    }
    let mut security = false;
    let mut security_uid = None;
    let mut security_asid = None;
    let mut subdomains = false;
    let mut gui = false;
    let mut section = "";
    for (depth, line) in launchd_lines(body) {
        // A marker hidden in an unsupported wrapper is uncertainty, not GUI absence.
        // Recognize its name conservatively even when the malformed field uses quoting or =>.
        let key = line
            .split_once('=')
            .map_or(line, |(key, _)| key)
            .trim()
            .trim_matches('"');
        if (key == "gui asid" && (depth != 0 || !line.starts_with("gui asid = ")))
            || (key == "subdomains" && (depth != 0 || line != "subdomains = {"))
            || (key.starts_with("gui/") && (depth != 1 || section != "subdomains"))
        {
            return Err(launchd_unknown(
                "launchd returned GUI markers in an unsupported section",
            ));
        }
        if depth == 0 {
            section = match line {
                "security context = {" if !security => {
                    security = true;
                    "security"
                }
                "subdomains = {" if !subdomains => {
                    subdomains = true;
                    "subdomains"
                }
                "security context = {" | "subdomains = {" => {
                    return Err(launchd_unknown(
                        "launchd returned duplicate domain sections",
                    ));
                }
                _ if line.starts_with("security context =") || line.starts_with("subdomains =") => {
                    return Err(launchd_unknown(
                        "launchd returned malformed domain sections",
                    ));
                }
                _ => "",
            };
        } else if section == "security" && line != "}" {
            let (key, value) = line
                .split_once(" = ")
                .ok_or_else(|| launchd_unknown("launchd returned malformed security metadata"))?;
            if depth != 1 {
                return Err(launchd_unknown(
                    "launchd returned unsupported security metadata",
                ));
            }
            let duplicate = match key {
                "uid" => security_uid
                    .replace(value.parse::<u32>().map_err(|_| {
                        launchd_unknown("launchd returned an invalid security-context UID")
                    })?)
                    .is_some(),
                "asid" => security_asid
                    .replace(value.parse::<u64>().map_err(|_| {
                        launchd_unknown("launchd returned an invalid security-context session")
                    })?)
                    .is_some(),
                _ => {
                    return Err(launchd_unknown(
                        "launchd returned unsupported security metadata",
                    ))
                }
            };
            if duplicate {
                return Err(launchd_unknown(
                    "launchd returned duplicate security metadata",
                ));
            }
        } else if section == "subdomains" && line != "}" {
            if depth != 1
                || line
                    .strip_prefix("gui/")
                    .and_then(|value| value.parse::<u32>().ok())
                    != Some(uid)
                || gui
            {
                return Err(launchd_unknown(
                    "launchd returned an unsupported subdomain inventory",
                ));
            }
            gui = true;
        }
    }
    if !security || security_uid != Some(uid) {
        return Err(launchd_unknown(
            "launchd returned incomplete security-context metadata",
        ));
    }
    Ok(gui_asid.is_none() && !gui)
}

#[cfg(target_os = "macos")]
async fn launchctl_output(args: &[&str]) -> Result<std::process::Output, crate::app::AppError> {
    tokio::time::timeout(
        STOP_WITHIN,
        tokio::process::Command::new("/bin/launchctl")
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| launchd_unknown("launchd query timed out"))?
    .map_err(|error| launchd_unknown(format!("launchd query could not run: {error}")))
}

#[cfg(target_os = "macos")]
async fn login_item_output(
    target: &str,
) -> Result<Option<std::process::Output>, crate::app::AppError> {
    let out = launchctl_output(&["print", target]).await?;
    if out.status.code() == Some(125) {
        let uid = rustix::process::getuid().as_raw();
        let inventory = launchctl_output(&["print", &format!("user/{uid}")]).await?;
        if absent_gui(&inventory, uid)? {
            return Ok(None);
        }
    }
    launchd_job(&out, target)?;
    Ok(out.status.success().then_some(out))
}

/// A service manager whose ownership was confirmed against the refusing daemon's PID.
#[cfg(target_os = "macos")]
pub(crate) struct DaemonManager(Started);

#[cfg(target_os = "macos")]
pub(crate) struct ManagerProgress {
    pub(crate) runs: Option<u64>,
    pub(crate) within: Duration,
    pub(crate) pid: Option<u32>,
    pub(crate) pending: bool,
    /// launchd holds the job's next start: its last run has ended.
    pub(crate) scheduled: bool,
}

#[cfg(target_os = "macos")]
impl DaemonManager {
    pub(crate) async fn progress(&self) -> Result<Option<ManagerProgress>, crate::app::AppError> {
        use vox_core::node::ipc::ANSWER_WITHIN;
        if let Started::LoginItem(target) = &self.0 {
            let Some(out) = login_item_output(target).await? else {
                return Ok(None);
            };
            let text = launchd_text(&out.stdout, target)?;
            #[cfg(feature = "test-knobs")]
            let omit =
                std::env::var_os("VOX_TEST_MANAGER_FIELDS_ABSENT").is_some_and(|v| !v.is_empty());
            #[cfg(feature = "test-knobs")]
            if omit {
                eprintln!("vox: test omitting manager phase and patience fields; using the fixed greeting wait");
            }
            let value = |prefix: &str| {
                #[cfg(feature = "test-knobs")]
                if omit
                    && matches!(
                        prefix,
                        "state = " | "minimum runtime = " | "exit timeout = "
                    )
                {
                    return Ok(None);
                }
                launchd_value(text, prefix)
            };
            let phase = match value("state = ")? {
                phase @ Some(
                    "running" | "SIGTERMed" | "spawn scheduled" | "spawning" | "spawn requested"
                    | "not running",
                ) => phase,
                _ => None,
            };
            let number = |prefix| {
                value(prefix)?
                    .map(|value| {
                        value
                            .parse::<u64>()
                            .map_err(|_| launchd_unknown("launchd returned invalid job progress"))
                    })
                    .transpose()
            };
            let pid = value("pid = ")?
                .map(|value| {
                    value
                        .parse::<u32>()
                        .map_err(|_| launchd_unknown("launchd returned an invalid owner PID"))
                })
                .transpose()?;
            if matches!(phase, Some("running" | "SIGTERMed")) && pid.is_none() {
                return Err(launchd_unknown(
                    "launchd omitted the running job's owner PID",
                ));
            }
            let runs = number("runs = ")?;
            let stop = number("exit timeout = ")?;
            let spawn = number("minimum runtime = ")?;
            let seconds = match stop.zip(spawn) {
                Some((stop, spawn)) => Some(
                    stop.checked_add(spawn)
                        .and_then(|seconds| seconds.checked_add(ANSWER_WITHIN.as_secs()))
                        .ok_or_else(|| {
                            launchd_unknown("launchd returned overflowing job patience")
                        })?,
                ),
                None => None,
            };
            let known = phase.is_some() && runs.is_some() && seconds.is_some();
            let (domain, label) = target
                .rsplit_once('/')
                .ok_or_else(|| launchd_unknown("the login item target is malformed"))?;
            let disabled = launchctl_output(&["print-disabled", domain]).await?;
            if !disabled.status.success() {
                return Err(launchd_unknown(format!(
                    "launchd disabled-job query failed ({}): {}",
                    disabled.status,
                    String::from_utf8_lossy(&disabled.stderr).trim()
                )));
            }
            let disabled_text = launchd_text(&disabled.stdout, "disabled services")?;
            let mut job_disabled = None;
            for (depth, line) in launchd_lines(disabled_text) {
                let (name, value) = line
                    .strip_prefix('"')
                    .and_then(|line| line.split_once("\" => "))
                    .ok_or_else(|| {
                        launchd_unknown("launchd returned malformed disabled-job metadata")
                    })?;
                if depth != 0 || name.is_empty() {
                    return Err(launchd_unknown(
                        "launchd returned malformed disabled-job metadata",
                    ));
                }
                let is_disabled = match value {
                    "true" | "disabled" => true,
                    "false" | "enabled" => false,
                    _ => {
                        return Err(launchd_unknown(
                            "launchd returned an unknown disabled-job value",
                        ))
                    }
                };
                if name == label && job_disabled.replace(is_disabled).is_some() {
                    return Err(launchd_unknown(
                        "launchd returned duplicate disabled-job metadata",
                    ));
                }
            }
            if job_disabled == Some(true) {
                return Ok(None);
            }
            return Ok(Some(ManagerProgress {
                runs: known.then_some(runs).flatten(),
                within: if known {
                    Duration::from_secs(seconds.unwrap_or(0)).max(ANSWER_WITHIN)
                } else {
                    ANSWER_WITHIN
                },
                pid,
                pending: phase != Some("not running")
                    && (!known
                        || pid.is_some()
                        || matches!(
                            phase,
                            Some("spawn scheduled" | "spawning" | "spawn requested")
                        )),
                scheduled: phase == Some("spawn scheduled"),
            }));
        }
        Ok(None)
    }

    /// Observe one manager-owned replacement, never starting a daemon or extending the cap.
    pub(crate) async fn wait(
        &self,
        socket: &Path,
        previous: Option<u32>,
        announce: bool,
        began: Instant,
    ) -> Result<(), crate::app::AppError> {
        use crate::app::AppError;
        use vox_core::error::{Error, IpcHandshake};
        use vox_core::node::ipc::ANSWER_WITHIN;
        let mut within = ANSWER_WITHIN;
        let mut first_replacement = None;
        let mut observed = false;
        let mut announced = false;
        let mut current = previous;
        loop {
            let remaining = within.saturating_sub(began.elapsed());
            if remaining.is_zero() {
                return Err(Self::not_ready(previous, current));
            }
            match tokio::time::timeout(remaining, DaemonClient::observe(socket)).await {
                Ok(Ok(hello)) if Some(hello.pid) != previous => return Ok(()),
                Ok(Ok(hello)) => current = Some(hello.pid),
                Ok(Err(Error::Ipc(IpcHandshake::Unreachable { .. }))) => current = None,
                Ok(Err(Error::Ipc(IpcHandshake::ClosedBeforeHello))) if previous.is_some() => {
                    current = None;
                }
                Ok(Err(error)) => return Err(AppError::Core(error)),
                Err(_) => return Err(Self::not_ready(previous, current)),
            }
            let state =
                tokio::time::timeout(within.saturating_sub(began.elapsed()), self.progress())
                    .await
                    .map_err(|_| Self::not_ready(previous, current))??;
            let Some(state) = state else {
                return Err(Self::stopped());
            };
            current = state.pid;
            if !state.pending {
                return Err(Self::stopped());
            }
            if !observed {
                within = state.within;
                first_replacement = state.runs.and_then(|runs| {
                    if state.pid.is_some() && state.pid != previous {
                        Some(runs)
                    } else {
                        runs.checked_add(1)
                    }
                });
                observed = true;
            } else {
                within = within.min(state.within);
            }
            if state
                .runs
                .zip(first_replacement)
                .is_some_and(|(runs, first)| runs > first)
            {
                return Err(AppError::Usage(
                    "the login item's replacement daemon exited before it answered; see the daemon log, then run `vox daemon` or reopen Vox.app to retry".into(),
                ));
            }
            if began.elapsed() >= within {
                return Err(Self::not_ready(previous, current));
            }
            if !announced && began.elapsed() >= vox_core::node::profile::LOCK_PATIENCE {
                if announce {
                    eprintln!("vox: waiting for the login item to start or replace the daemon");
                }
                announced = true;
            }
            tokio::time::sleep(
                Duration::from_millis(50).min(within.saturating_sub(began.elapsed())),
            )
            .await;
        }
    }

    fn stopped() -> crate::app::AppError {
        crate::app::AppError::Usage(
            "the daemon was stopped; its login item is not starting a replacement. Open Vox.app with Keep Running enabled, or run `vox daemon` to start it again.".into(),
        )
    }

    fn not_ready(previous: Option<u32>, current: Option<u32>) -> crate::app::AppError {
        let advice =
            "Check Keep Running in Vox.app and the daemon log, or run `vox daemon` to start one.";
        crate::app::AppError::Usage(match current {
            Some(pid) if Some(pid) == previous => format!("the daemon is still stopping; its login item has not provided a replacement. {advice}"),
            Some(pid) => format!("the login item started daemon pid {pid}, but it has not greeted this client. {advice}"),
            None => format!("no daemon has answered; its login item has not provided a replacement. {advice}"),
        })
    }
}

/// Keep the confirmed manager identity, not a lock owned by the restart caller.
#[cfg(target_os = "macos")]
pub(crate) fn managed_daemon(pid: u32) -> Result<Option<DaemonManager>, crate::app::AppError> {
    let started = how_started(pid)?;
    Ok(if matches!(started, Started::ByClient | Started::ByHand) {
        None
    } else {
        Some(DaemonManager(started))
    })
}

/// Find a loaded login item due to start this account's daemon.
#[cfg(target_os = "macos")]
pub(crate) async fn pending_login_item(
    account: &Account,
) -> Result<Option<DaemonManager>, crate::app::AppError> {
    #[cfg(feature = "test-knobs")]
    if let Some(path) = std::env::var_os("VOX_TEST_LOGIN_ITEM_CHECK_HOLD") {
        let path = std::path::PathBuf::from(path);
        std::fs::write(path.with_extension("entered"), b"checking login item")?;
        while path.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    let target = format!("gui/{}/{LOGIN_ITEM}", rustix::process::getuid().as_raw());
    let Some(out) = login_item_output(&target).await? else {
        return Ok(None);
    };
    let text = launchd_text(&out.stdout, &target)?;

    // launchctl prints inherited, default and job environment separately, in precedence order.
    // Do not infer ownership from the label: another profile can load the same job.
    let mut data = None;
    let mut config = None;
    let mut job_home = None;
    let mut xdg_data = None;
    let mut xdg_config = None;
    let mut argument_data = None;
    let mut argument_config = None;
    let mut value_for = "";
    let mut section = "";
    let mut environments = 0;
    let mut saw_arguments = false;
    let mut environment_fields = 0u8;
    for (depth, line) in launchd_lines(text) {
        if depth == 0 {
            section = match line {
                "inherited environment = {" | "default environment = {" | "environment = {" => {
                    let expected = [
                        "inherited environment = {",
                        "default environment = {",
                        "environment = {",
                    ];
                    if expected.get(environments) != Some(&line) {
                        return Err(launchd_unknown(
                            "launchd returned duplicate or unordered job environments",
                        ));
                    }
                    environments += 1;
                    environment_fields = 0;
                    "environment"
                }
                "arguments = {" if !saw_arguments => {
                    saw_arguments = true;
                    "arguments"
                }
                "arguments = {" => {
                    return Err(launchd_unknown("launchd returned duplicate job arguments"))
                }
                _ if line.starts_with("inherited environment =")
                    || line.starts_with("default environment =")
                    || line.starts_with("environment =")
                    || line.starts_with("arguments =") =>
                {
                    return Err(launchd_unknown(
                        "launchd returned malformed job startup sections",
                    ));
                }
                _ => "",
            };
        } else if line == "}" {
            if !value_for.is_empty() {
                return Err(launchd_unknown(
                    "launchd returned an incomplete profile argument",
                ));
            }
            section = "";
        } else if !section.is_empty() && (depth != 1 || launchd_opens(line, depth).is_some()) {
            return Err(launchd_unknown(
                "launchd returned malformed job startup metadata",
            ));
        } else if section == "environment" {
            let (name, value) = line
                .split_once(" => ")
                .ok_or_else(|| launchd_unknown("launchd returned malformed job environment"))?;
            let (slot, bit) = match name {
                "VOX_DATA_DIR" => (&mut data, 1),
                "VOX_CONFIG_DIR" => (&mut config, 2),
                "HOME" => (&mut job_home, 4),
                "XDG_DATA_HOME" => (&mut xdg_data, 8),
                "XDG_CONFIG_HOME" => (&mut xdg_config, 16),
                _ => continue,
            };
            if environment_fields & bit != 0 {
                return Err(launchd_unknown(
                    "launchd returned duplicate profile environment fields",
                ));
            }
            environment_fields |= bit;
            *slot = Some(value);
        } else if section == "arguments" {
            if value_for == "--data-dir" {
                if argument_data.replace(line).is_some() {
                    return Err(launchd_unknown(
                        "launchd returned duplicate data-root arguments",
                    ));
                }
                value_for = "";
            } else if value_for == "--config-dir" {
                if argument_config.replace(line).is_some() {
                    return Err(launchd_unknown(
                        "launchd returned duplicate config-root arguments",
                    ));
                }
                value_for = "";
            } else if matches!(line, "--data-dir" | "--config-dir") {
                value_for = line;
            } else if let Some(value) = line.strip_prefix("--data-dir=") {
                if value.is_empty() || argument_data.replace(value).is_some() {
                    return Err(launchd_unknown(
                        "launchd returned invalid data-root arguments",
                    ));
                }
            } else if let Some(value) = line.strip_prefix("--config-dir=") {
                if value.is_empty() || argument_config.replace(value).is_some() {
                    return Err(launchd_unknown(
                        "launchd returned invalid config-root arguments",
                    ));
                }
            }
        }
    }
    if !section.is_empty() || !value_for.is_empty() || environments != 3 || !saw_arguments {
        return Err(launchd_unknown(
            "launchd returned incomplete job startup metadata",
        ));
    }
    let home = if argument_data.or(data).is_none() || argument_config.or(config).is_none() {
        job_home.map(std::path::PathBuf::from).or_else(|| {
            nix::unistd::User::from_uid(nix::unistd::Uid::current())
                .ok()
                .flatten()
                .map(|user| user.dir)
        })
    } else {
        None
    };
    let resolved = vox_core::node::paths::roots_with(
        argument_data.map(Path::new),
        argument_config.map(Path::new),
        |name| match name {
            "VOX_DATA_DIR" => data.map(Into::into),
            "VOX_CONFIG_DIR" => config.map(Into::into),
            "XDG_DATA_HOME" => xdg_data.map(Into::into),
            "XDG_CONFIG_HOME" => xdg_config.map(Into::into),
            "HOME" => home.as_ref().map(|path| path.as_os_str().to_owned()),
            _ => None,
        },
    );
    let (data, config) = resolved.map_err(|error| {
        launchd_unknown(format!("cannot resolve the login item's profile: {error}"))
    })?;
    if !data.is_absolute() || !config.is_absolute() {
        return Err(launchd_unknown("launchd returned relative profile roots"));
    }
    if data != account.data_root || config != account.config_dir {
        return Ok(None);
    }
    let manager = DaemonManager(Started::LoginItem(target));
    if manager.progress().await?.is_some_and(|state| state.pending) {
        Ok(Some(manager))
    } else {
        Ok(None)
    }
}

/// How the daemon `pid` was started: by launchd's login item or a systemd user unit when either
/// names it, by a client when its arguments carry the flag a client starts it with, by hand
/// otherwise.
fn how_started(pid: u32) -> Result<Started, crate::app::AppError> {
    #[cfg(target_os = "macos")]
    {
        let uid = rustix::process::getuid().as_raw();
        let target = format!("gui/{uid}/{LOGIN_ITEM}");
        let out = Command::new("/bin/launchctl")
            .args(["print", &target])
            .bounded_output()
            .map_err(|error| launchd_unknown(format!("launchd query could not run: {error}")))?;
        let absent = if out.status.code() == Some(125) {
            let inventory = Command::new("/bin/launchctl")
                .args(["print", &format!("user/{uid}")])
                .bounded_output()
                .map_err(|error| {
                    launchd_unknown(format!("launchd inventory could not run: {error}"))
                })?;
            absent_gui(&inventory, uid)?
        } else {
            false
        };
        if !absent {
            if let Some(text) = launchd_job(&out, &target)? {
                if launchd_value(text, "pid = ")?.and_then(|value| value.parse::<u32>().ok())
                    == Some(pid)
                {
                    return Ok(Started::LoginItem(target));
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(unit) = user_unit(pid)? {
        return Ok(Started::UserUnit(unit));
    }
    let words = arguments(pid);
    if words.is_empty() {
        return Err(crate::app::AppError::Usage(
            "cannot inspect daemon startup authority".into(),
        ));
    }
    if !words.iter().any(|w| w == crate::daemon_client::AS_DETACHED) {
        return Ok(Started::ByHand);
    }
    Ok(Started::ByClient)
}

/// Process `pid`'s arguments.
#[cfg(target_os = "linux")]
fn arguments(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|w| !w.is_empty())
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Process `pid`'s arguments, as `ps` gives them: joined by spaces, so split at them. An anchor
/// spec (`<fingerprint>@<multiaddr>`) and the flag holds no space, so each is one word.
#[cfg(not(target_os = "linux"))]
fn arguments(pid: u32) -> Vec<String> {
    Command::new("/bin/ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .bounded_output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .split_whitespace()
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Kernel membership, not manager MainPID authority. Only a successfully read systemd hierarchy
/// outside a user service proves Unmanaged; unknown or unreadable membership is an error.
#[cfg(target_os = "linux")]
pub(crate) enum UserUnitMembership {
    Unmanaged,
    Service(String),
}

#[cfg(target_os = "linux")]
pub(crate) fn user_unit_membership(pid: u32) -> Result<UserUnitMembership, crate::app::AppError> {
    let unknown = || {
        crate::app::AppError::Usage(
            "cannot establish the daemon's systemd cgroup membership".into(),
        )
    };
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let uid = vox_core::node::paths::my_uid();
    let manager = format!("/user@{uid}.service/");
    let user_slice = format!("/user-{uid}.slice");
    let mut saw_hierarchy = false;
    let mut service: Option<String> = None;
    for line in cgroup.lines() {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next().ok_or_else(unknown)?;
        let controllers = fields.next().ok_or_else(unknown)?;
        let path = fields.next().ok_or_else(unknown)?;
        let hierarchy_id = hierarchy.parse::<u32>().map_err(|error| {
            crate::app::AppError::Usage(format!("invalid daemon cgroup hierarchy: {error}"))
        })?;
        if !path.starts_with('/') || (hierarchy_id == 0) != controllers.is_empty() {
            return Err(unknown());
        }
        if !((hierarchy_id == 0 && controllers.is_empty())
            || controllers.split(',').any(|name| name == "name=systemd"))
        {
            continue;
        }
        saw_hierarchy = true;
        let Some((outside, inside)) = path.split_once(manager.as_str()) else {
            // SSH/session scopes and system-parent services are not user-manager services.
            // A different or unrecognizable user-manager ancestry is uncertain, not unmanaged.
            if path
                .split('/')
                .any(|part| part.starts_with("user@") && part.ends_with(".service"))
            {
                return Err(unknown());
            }
            continue;
        };
        if !outside.ends_with(user_slice.as_str()) {
            return Err(unknown());
        }
        // A nested delegated cgroup is still inside its containing service.
        if let Some(unit) = inside.rsplit('/').find(|part| part.ends_with(".service")) {
            if unit.starts_with("user@") || service.as_deref().is_some_and(|seen| seen != unit) {
                return Err(unknown());
            }
            if service.is_none() {
                service = Some(unit.to_owned());
            }
        }
    }
    if !saw_hierarchy {
        return Err(unknown());
    }
    Ok(match service {
        Some(unit) => UserUnitMembership::Service(unit),
        None => UserUnitMembership::Unmanaged,
    })
}

/// Confirm actual user-manager MainPID authority using the same typed kernel observation.
#[cfg(target_os = "linux")]
pub(crate) fn user_unit(pid: u32) -> Result<Option<String>, crate::app::AppError> {
    let unit = match user_unit_membership(pid)? {
        UserUnitMembership::Unmanaged => return Ok(None),
        UserUnitMembership::Service(unit) => unit,
    };
    let main = Command::new("systemctl")
        .args(["--user", "show", "--property=MainPID", "--value", &unit])
        .bounded_output()?;
    if !main.status.success() {
        return Err(crate::app::AppError::Usage(format!(
            "cannot confirm systemd MainPID ownership: {}",
            String::from_utf8_lossy(&main.stderr).trim(),
        )));
    }
    let text = std::str::from_utf8(&main.stdout).map_err(|error| {
        crate::app::AppError::Usage(format!("systemd returned invalid MainPID text: {error}"))
    })?;
    let main_pid = text.trim().parse::<u32>().map_err(|error| {
        crate::app::AppError::Usage(format!("systemd returned an invalid MainPID: {error}"))
    })?;
    Ok((main_pid == pid).then_some(unit))
}

/// OS service managers and process inspection are bounded too: a stalled helper cannot leave
/// an update (or the app's Restart Daemon action) waiting forever.
trait BoundedOutput {
    fn bounded_output(&mut self) -> std::io::Result<std::process::Output>;
}
impl BoundedOutput for Command {
    fn bounded_output(&mut self) -> std::io::Result<std::process::Output> {
        fn collect(mut stream: impl std::io::Read) -> std::io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes)?;
            Ok(bytes)
        }

        let mut child = self
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("helper stdout was not captured"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| std::io::Error::other("helper stderr was not captured"))?;
        std::thread::scope(|scope| {
            // Drain both pipes while the helper runs; a full inventory can exceed pipe capacity.
            let stdout = scope.spawn(move || collect(stdout));
            let stderr = scope.spawn(move || collect(stderr));
            let began = Instant::now();
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) if began.elapsed() < STOP_WITHIN => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Ok(None) => {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "the service manager or process lookup did not answer within 30 s",
                        ))
                    }
                    Err(error) => break Err(error),
                }
            };
            if status.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let stdout = stdout
                .join()
                .map_err(|_| std::io::Error::other("helper stdout reader panicked"));
            let stderr = stderr
                .join()
                .map_err(|_| std::io::Error::other("helper stderr reader panicked"));
            Ok(std::process::Output {
                status: status?,
                stdout: stdout??,
                stderr: stderr??,
            })
        })
    }
}
