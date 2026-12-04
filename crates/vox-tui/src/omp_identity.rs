//! Native OMP identity proof and the content-free, explicit first-binding client.
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use vox_core::node::paths::Account;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativePin {
    pub file: String,
    pub entry: String,
    pub proposal: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bootstrap {
    pub account: String,
    pub config: String,
    pub session: String,
    pub fingerprint: String,
    pub instance: String,
    pub endpoint: String,
    pub token: String,
    pub route: String,
    pub transition: u64,
    pub challenge: String,
}

pub(crate) fn account_identity(account: &Account) -> Result<(String, String), String> {
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .map_err(|_| "the account directory is unavailable".to_owned())?
            .into_os_string()
            .into_string()
            .map_err(|_| "the account path is not UTF-8".to_owned())
    };
    Ok((
        canonical(&account.data_root)?,
        canonical(&account.config_dir)?,
    ))
}

pub(crate) fn full_fingerprint(value: &str) -> bool {
    vox_core::node::link::b32_decode(value, "fingerprint")
        .is_ok_and(|fp| vox_core::node::link::b32_encode(&fp) == value)
}

// Installed OMP 19.4.1 writes a fixed 256-byte title slot (including LF), followed
// immediately by its native header. Its header reader bounds that header at 1 MiB.
const NATIVE_TITLE_SLOT_BYTES: usize = 256;
const NATIVE_HEADER_MAX_BYTES: usize = 1024 * 1024;

#[derive(Default, serde::Serialize, serde::Deserialize)]
enum NativeTitleSource {
    #[default]
    #[serde(skip)]
    Absent,
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "user")]
    User,
}

impl NativeTitleSource {
    fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeTitle {
    #[serde(rename = "type")]
    kind: String,
    v: u64,
    title: String,
    #[serde(default, skip_serializing_if = "NativeTitleSource::is_absent")]
    source: NativeTitleSource,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    pad: String,
}

fn verify_native_title(line: &str) -> Result<(), String> {
    if line.len() != NATIVE_TITLE_SLOT_BYTES {
        return Err("native title slot has an invalid bound".into());
    }
    let title: NativeTitle =
        serde_json::from_str(line).map_err(|_| "native title slot is malformed or unsupported")?;
    if title.kind != "title"
        || title.v != 1
        || !title.pad.bytes().all(|byte| byte == b' ')
        || serde_json::to_string(&title).map_err(|_| "native title slot is malformed")?
            != line
                .strip_suffix('\n')
                .ok_or("native title slot is incomplete")?
    {
        return Err("native title slot is malformed or unsupported".into());
    }
    Ok(())
}

fn legacy_native_version() -> u64 {
    1
}

#[derive(serde::Deserialize)]
struct NativeHeader {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default = "legacy_native_version")]
    version: u64,
    id: String,
}

/// Read all native entries, not just the selected branch. The exact entry and proposal must
/// occur once; malformed or conflicting identity records cannot be replaced by a later pin.
pub(crate) fn verify_native(pin: &NativePin, session: &str) -> Result<(), String> {
    if !Path::new(&pin.file).is_absolute()
        || pin.entry.is_empty()
        || pin.proposal.len() != 64
        || !pin
            .proposal
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || !full_fingerprint(&pin.fingerprint)
    {
        return Err("invalid native identity reference".into());
    }
    let fd = rustix::fs::open(
        Path::new(&pin.file),
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| "native conversation is not on disk")?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| "native conversation is unavailable")?;
    if !meta.is_file() || meta.uid() != rustix::process::geteuid().as_raw() || meta.nlink() != 1 {
        return Err("native conversation ownership is invalid".into());
    }
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut header = false;
    let mut title = false;
    let mut exact = 0;
    let mut proposal = 0;
    let mut entry_ids = std::collections::HashSet::new();
    let mut proposals = std::collections::HashSet::new();
    let mut exact_ids = 0;
    loop {
        line.clear();
        let read = if header {
            reader.read_line(&mut line)
        } else {
            // Only the optional title slot and exact following header precede entries.
            // Do not allocate an unbounded first record while looking for authority.
            reader
                .by_ref()
                .take((NATIVE_HEADER_MAX_BYTES + 1) as u64)
                .read_line(&mut line)
        }
        .map_err(|_| "native readback failed")?;
        if read == 0 {
            break;
        }
        if !header && line.len() > NATIVE_HEADER_MAX_BYTES {
            return Err("native conversation header exceeds its bound".into());
        }
        // A partially appended record is not durable authority.
        if !line.ends_with('\n') {
            return Err("native conversation has an incomplete record".into());
        }
        let value: NativeRecord =
            serde_json::from_str(&line).map_err(|_| "native conversation is malformed")?;
        if !header {
            if !title && value.kind == "title" {
                verify_native_title(&line)?;
                title = true;
                continue;
            }
            let native: NativeHeader = serde_json::from_str(&line)
                .map_err(|_| "native conversation header is malformed")?;
            // OMP migrates native versions 1/2 (including an omitted legacy version)
            // to its current version 3. Unknown versions are not identity authority.
            if native.kind != "session"
                || native.id != session
                || !(1..=3).contains(&native.version)
            {
                return Err("native conversation ID changed".into());
            }
            header = true;
            continue;
        }
        if value.kind == "session" || value.kind == "title" {
            return Err("ambiguous native conversation header".into());
        }
        if value.id.as_deref() == Some(pin.entry.as_str()) {
            exact_ids += 1;
        }
        if value.kind != "custom" || value.custom_type.as_deref() != Some("vox-identity") {
            continue;
        }
        let data = &value.data;
        let nonce = data["proposal"]
            .as_str()
            .ok_or("malformed native identity")?;
        let entry_id = value.id.as_deref().ok_or("malformed native identity")?;
        if !entry_ids.insert(entry_id.to_owned()) || !proposals.insert(nonce.to_owned()) {
            return Err("duplicate native identity record".into());
        }
        let provenance = &data["provenance"];
        let valid_origin = provenance["kind"] == "explicit-unknown"
            || (provenance["kind"] == "inherited"
                && provenance["session"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty())
                && provenance["entry"].as_str().is_some_and(|s| !s.is_empty())
                && provenance["file"]
                    .as_str()
                    .is_some_and(|s| Path::new(s).is_absolute()));
        if data["version"] != 1
            || data["fingerprint"] != pin.fingerprint
            || !valid_origin
            || nonce.len() != 64
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || value.id.as_deref().is_none_or(str::is_empty)
        {
            return Err(
                "malformed or conflicting native identity; start a new conversation".into(),
            );
        }
        if nonce == pin.proposal {
            proposal += 1;
        }
        if value.id.as_deref() == Some(pin.entry.as_str()) {
            if nonce != pin.proposal {
                return Err("native identity entry changed".into());
            }
            exact += 1;
        }
    }
    if !header || exact != 1 || proposal != 1 || exact_ids != 1 {
        return Err("the exact native identity was not persisted uniquely".into());
    }
    Ok(())
}

/// This endpoint only persists the explicitly named binding. It has no registration or room API.
pub(crate) fn bind(account: &Account, session: &str, fingerprint: &str) -> Result<(), String> {
    if std::env::var_os("PI_SESSION_ID").is_some()
        || std::env::var("VOX_HARNESS").as_deref() == Ok("omp")
    {
        return Err("first binding requires the person's explicit command in a separate terminal, not an agent tool".into());
    }
    if session.is_empty() || session.len() > 4096 || !full_fingerprint(fingerprint) {
        return Err("provide the exact native session ID and full lowercase fingerprint".into());
    }
    let record = crate::omp_fence::discover_binding(account, session)
        .map_err(|_| "no unique secure live OMP binding request for this account/session")?;
    if record.fingerprint != fingerprint {
        return Err(format!(
            "fingerprint differs: expected {}, requested {}; nothing was bound",
            record.fingerprint, fingerprint
        ));
    }
    let socket =
        std::fs::symlink_metadata(&record.endpoint).map_err(|_| "binding socket is unavailable")?;
    let parent = Path::new(&record.endpoint)
        .parent()
        .ok_or("invalid binding socket")?;
    let directory =
        std::fs::symlink_metadata(parent).map_err(|_| "binding socket directory is unavailable")?;
    let uid = rustix::process::geteuid().as_raw();
    if !socket.file_type().is_socket()
        || socket.uid() != uid
        || socket.permissions().mode() & 0o7777 != 0o600
        || !directory.is_dir()
        || directory.uid() != uid
        || directory.permissions().mode() & 0o7777 != 0o700
    {
        return Err("binding socket is not private to this account".into());
    }
    let mut stream =
        UnixStream::connect(&record.endpoint).map_err(|_| "binding socket is unavailable")?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "cannot bound binding read")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "cannot bound binding write")?;
    let auth = serde_json::json!({"type":"auth", "token":record.token});
    let request = serde_json::json!({"type":"bind-bootstrap", "binding":record, "explicit":true});
    for value in [auth, request] {
        serde_json::to_writer(&mut stream, &value).map_err(|_| "binding write failed")?;
        stream
            .write_all(b"\n")
            .map_err(|_| "binding write failed")?;
    }
    let mut response = String::new();
    BufReader::new(stream).take(65537).read_line(&mut response).map_err(|_| "binding acknowledgement lost; retry only this exact command while the same conversation remains open")?;
    if response.len() > 65536 {
        return Err("invalid binding response".into());
    }
    let value: serde_json::Value = serde_json::from_str(&response)
        .map_err(|_| "binding acknowledgement lost; retry the same exact command")?;
    if value["status"] != "bound" || value["fingerprint"] != fingerprint {
        return Err(value["error"]
            .as_str()
            .unwrap_or("binding refused; nothing was authorized")
            .to_owned());
    }
    println!("Vox: conversation {session} bound to {fingerprint}. Prior identity and ancestry are unknown unless verified native fork provenance was retained; this does not establish historical continuity.");
    Ok(())
}

pub(crate) fn registration_guard(
    paths: &vox_core::node::paths::Paths,
    saved: &crate::wake::Session,
) -> Result<crate::omp_fence::MutationGuard, crate::app::AppError> {
    use crate::app::AppError;
    let invalid = || {
        AppError::Usage(
            "Vox OMP durable identity or native route is unavailable; nothing was authorized"
                .into(),
        )
    };
    let reference = saved.omp_fence.as_ref().ok_or_else(invalid)?;
    let route = saved.attention.as_ref().ok_or_else(invalid)?;
    let fp = paths.shown_fingerprint().ok_or_else(invalid)?;
    crate::omp_fence::validate(
        &paths.account(),
        reference,
        &vox_core::node::link::b32_encode(&fp),
        &saved.session,
        route,
    )
    .map_err(|error| match error {
        crate::omp_fence::FenceError::Busy => AppError::Refused {
            code: 75,
            message: "Vox OMP mutation is busy; retry this exact operation".into(),
        },
        crate::omp_fence::FenceError::Invalid => invalid(),
    })
}

/// Native tools must carry their own exact route, not borrow a currently registered generation.
pub(crate) fn environment_guard(
    paths: &vox_core::node::paths::Paths,
) -> Result<Option<crate::omp_fence::MutationGuard>, crate::app::AppError> {
    NativeAuthority::from_environment(paths, None)?
        .map(|native| {
            native
                .guard_registered(paths, &native.session)
                .map_err(guard_error)
        })
        .transpose()
}

// Serde skips unrelated native messages instead of allocating their private content for a pin
// check. Only custom-entry data and the fields needed for exact ID matching are materialized.
#[derive(serde::Deserialize)]
struct NativeRecord {
    #[serde(rename = "type")]
    kind: String,
    id: Option<String>,
    #[serde(rename = "customType")]
    custom_type: Option<String>,
    #[serde(default)]
    data: serde_json::Value,
}

/// Exact native command scope. This is evidence to revalidate under the host's one mutation
/// guard, never a transferable registration or a reason to adopt the latest saved generation.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeAuthority {
    version: u8,
    account: String,
    config: String,
    pub session: String,
    fingerprint: String,
    reference: crate::omp_fence::OmpFenceRef,
    endpoint: String,
    token: String,
    route: [u8; 32],
    pub tool: Option<String>,
}

pub(crate) fn guard_error(error: crate::omp_fence::FenceError) -> crate::app::AppError {
    use crate::{app::AppError, omp_fence::FenceError};
    match error {
        FenceError::Busy => AppError::Refused { code: 75, message: "Vox OMP mutation is busy; retry this exact operation".into() },
        FenceError::Invalid => AppError::Usage("the exact native OMP identity, Session or tool permit is unavailable or retired; nothing was authorized".into()),
    }
}

impl NativeAuthority {
    pub(crate) fn from_environment(
        paths: &vox_core::node::paths::Paths,
        supplied: Option<&str>,
    ) -> Result<Option<Self>, crate::app::AppError> {
        use crate::app::AppError;
        let pi_session = std::env::var("PI_SESSION_ID")
            .ok()
            .filter(|id| !id.is_empty());
        if pi_session.is_none() && std::env::var("VOX_HARNESS").as_deref() != Ok("omp") {
            return Ok(None);
        }
        let tool = std::env::var("PI_TOOL_CALL_ID")
            .ok()
            .filter(|id| !id.is_empty());
        if pi_session.is_some() && tool.is_none() {
            return Err(AppError::Usage(
                "OMP did not supply this native tool's exact invocation ID".into(),
            ));
        }
        let id = pi_session
            .or_else(|| std::env::var("VOX_SESSION").ok())
            .filter(|id| !id.is_empty() && id.trim() == id)
            .ok_or_else(|| AppError::Usage("OMP did not supply its exact native Session".into()))?;
        if supplied.is_some_and(|value| value != id) {
            return Err(AppError::Usage("the requested Session differs from the actual native OMP Session; nothing was authorized".into()));
        }
        let record = if tool.is_some() {
            crate::wake::pause_registration(paths, &id).map_err(AppError::Usage)?
                .filter(|saved| saved.harness == "omp")
                .ok_or_else(|| AppError::Usage("this native OMP Session is not registered; bind it through its native extension first".into()))?
        } else {
            crate::wake::Session::from_env(&id, false)
        };
        let reference = record
            .omp_fence
            .ok_or_else(|| guard_error(crate::omp_fence::FenceError::Invalid))?;
        let route = record
            .attention
            .ok_or_else(|| guard_error(crate::omp_fence::FenceError::Invalid))?;
        let (account, config) = account_identity(&paths.account()).map_err(AppError::Usage)?;
        let fingerprint = paths
            .shown_fingerprint()
            .map(|fp| vox_core::node::link::b32_encode(&fp))
            .ok_or_else(|| guard_error(crate::omp_fence::FenceError::Invalid))?;
        Ok(Some(Self {
            version: 1,
            account,
            config,
            session: id,
            fingerprint,
            reference,
            endpoint: route.endpoint,
            token: route.token,
            route: route.route,
            tool,
        }))
    }

    pub(crate) fn encode(&self) -> Result<String, crate::app::AppError> {
        let text = serde_json::to_string(self)
            .map_err(|error| crate::app::AppError::Usage(error.to_string()))?;
        if text.len() > vox_core::node::daemonipc::MAX_NATIVE_SESSION_PROOF_BYTES {
            return Err(crate::app::AppError::Usage(
                "native OMP command authority exceeds its bound".into(),
            ));
        }
        Ok(text)
    }

    pub(crate) fn decode(text: &str) -> Result<Self, crate::omp_fence::FenceError> {
        use crate::omp_fence::FenceError;
        if text.is_empty() || text.len() > vox_core::node::daemonipc::MAX_NATIVE_SESSION_PROOF_BYTES
        {
            return Err(FenceError::Invalid);
        }
        let native: Self = serde_json::from_str(text).map_err(|_| FenceError::Invalid)?;
        if native.version != 1 || native.tool.is_none() {
            return Err(FenceError::Invalid);
        }
        Ok(native)
    }

    pub(crate) fn matches(&self, saved: &crate::wake::Session) -> bool {
        saved.harness == "omp"
            && saved.session == self.session
            && saved.omp_fence.as_ref() == Some(&self.reference)
            && saved.attention.as_ref().is_some_and(|route| {
                route.endpoint == self.endpoint
                    && route.token == self.token
                    && route.route == self.route
            })
    }

    pub(crate) fn guard_owner(
        &self,
        paths: &vox_core::node::paths::Paths,
        session: &str,
    ) -> Result<crate::omp_fence::MutationGuard, crate::omp_fence::FenceError> {
        use crate::omp_fence::FenceError;
        let account = paths.account();
        let identity = account_identity(&account).map_err(|_| FenceError::Invalid)?;
        if self.version != 1
            || self.session != session
            || self.account != identity.0
            || self.config != identity.1
            || !full_fingerprint(&self.fingerprint)
            || paths
                .shown_fingerprint()
                .map(|fp| vox_core::node::link::b32_encode(&fp))
                .as_deref()
                != Some(self.fingerprint.as_str())
            || self
                .tool
                .as_ref()
                .is_some_and(|tool| tool.is_empty() || tool.len() > 4096)
        {
            return Err(FenceError::Invalid);
        }
        let route = crate::wake::AttentionRoute {
            endpoint: self.endpoint.clone(),
            token: self.token.clone(),
            route: self.route,
        };
        match self.tool.as_deref() {
            Some(tool) => crate::omp_fence::validate_tool(
                &account,
                &self.reference,
                &self.fingerprint,
                session,
                &route,
                tool,
            ),
            None => crate::omp_fence::validate(
                &account,
                &self.reference,
                &self.fingerprint,
                session,
                &route,
            ),
        }
    }

    pub(crate) fn checked_registration(
        &self,
        paths: &vox_core::node::paths::Paths,
        session: &str,
    ) -> Result<(crate::wake::Session, crate::omp_fence::MutationGuard), crate::omp_fence::FenceError>
    {
        let guard = self.guard_owner(paths, session)?;
        let saved = crate::wake::pause_registration(paths, session)
            .map_err(|_| crate::omp_fence::FenceError::Invalid)?
            .filter(|saved| self.matches(saved))
            .ok_or(crate::omp_fence::FenceError::Invalid)?;
        Ok((saved, guard))
    }

    pub(crate) fn guard_registered(
        &self,
        paths: &vox_core::node::paths::Paths,
        session: &str,
    ) -> Result<crate::omp_fence::MutationGuard, crate::omp_fence::FenceError> {
        self.checked_registration(paths, session)
            .map(|(_, guard)| guard)
    }
}
