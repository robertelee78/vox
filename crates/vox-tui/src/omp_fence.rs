//! Private, process-lifetime ownership for OMP registration writes.
use crate::omp_identity::{verify_native, NativePin};
use crate::wake::AttentionRoute;
use rustix::fs::{flock, mkdirat, open, openat, unlinkat, AtFlags, FlockOperation, Mode, OFlags};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use vox_core::node::paths::Account;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OmpFenceRef {
    pub instance_id: String,
    pub generation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceError {
    Busy,
    Invalid,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Binding {
    generation: String,
    node: String,
    session: String,
    route: AttentionRoute,
    node_name: String,
    pin: NativePin,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ToolPermit {
    tool: String,
    generation: String,
}

fn read_tools(dir: &File) -> Result<Vec<ToolPermit>, FenceError> {
    let file = private_file(dir, "tools", false)?;
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut permits = Vec::new();
    loop {
        line.clear();
        if reader
            .by_ref()
            .take(65537)
            .read_line(&mut line)
            .map_err(|_| FenceError::Invalid)?
            == 0
        {
            break;
        }
        if line.len() > 65536 || !line.ends_with('\n') || permits.len() >= 256 {
            return Err(FenceError::Invalid);
        }
        permits.push(serde_json::from_str(&line).map_err(|_| FenceError::Invalid)?);
    }
    Ok(permits)
}

fn write_tools(dir: &File, permits: &[ToolPermit]) -> Result<(), FenceError> {
    let mut file = private_file(dir, "tools", false)?;
    file.set_len(0).map_err(|_| FenceError::Invalid)?;
    for permit in permits {
        serde_json::to_writer(&mut file, permit).map_err(|_| FenceError::Invalid)?;
        file.write_all(b"\n").map_err(|_| FenceError::Invalid)?;
    }
    Ok(())
}

fn tool_permitted(dir: &File, tool: &str, generation: &str) -> Result<bool, FenceError> {
    let permits = read_tools(dir)?;
    let mut matches = permits.iter().filter(|permit| permit.tool == tool);
    let Some(permit) = matches.next() else {
        return Ok(false);
    };
    if permit.generation != generation || matches.next().is_some() {
        return Err(FenceError::Invalid);
    }
    Ok(true)
}

fn opaque(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn random_id() -> Result<String, FenceError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| FenceError::Invalid)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(64);
    for byte in bytes {
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(id)
}
fn checked(file: File, dir: bool, private: bool) -> Result<File, FenceError> {
    let m = file.metadata().map_err(|_| FenceError::Invalid)?;
    if m.uid() != rustix::process::geteuid().as_raw()
        || (dir && !m.is_dir())
        || (!dir && (!m.is_file() || m.nlink() != 1))
        || (private && m.permissions().mode() & 0o7777 != if dir { 0o700 } else { 0o600 })
    {
        return Err(FenceError::Invalid);
    }
    Ok(file)
}
fn flags(dir: bool) -> OFlags {
    OFlags::CLOEXEC
        | OFlags::NOFOLLOW
        | if dir {
            OFlags::RDONLY | OFlags::DIRECTORY
        } else {
            OFlags::RDWR | OFlags::NONBLOCK
        }
}
fn directory(parent: &File, name: &str, create: bool) -> Result<File, FenceError> {
    if create {
        match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => (),
            Err(_) => return Err(FenceError::Invalid),
        }
    }
    let fd = openat(parent, name, flags(true), Mode::empty()).map_err(|_| FenceError::Invalid)?;
    checked(File::from(fd), true, true)
}
fn private_file(parent: &File, name: &str, create: bool) -> Result<File, FenceError> {
    let f = flags(false)
        | if create {
            OFlags::CREATE | OFlags::EXCL
        } else {
            OFlags::empty()
        };
    let fd =
        openat(parent, name, f, Mode::from_raw_mode(0o600)).map_err(|_| FenceError::Invalid)?;
    checked(File::from(fd), false, true)
}
fn root(account: &Account, create: bool) -> Result<File, FenceError> {
    let fd =
        open(&account.data_root, flags(true), Mode::empty()).map_err(|_| FenceError::Invalid)?;
    let root = checked(File::from(fd), true, false)?;
    let daemon = directory(&root, ".daemon", create)?;
    directory(&daemon, "omp-instances", create)
}
fn lock(file: &File, nonblocking: bool) -> Result<(), FenceError> {
    let op = if nonblocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    flock(file, op).map_err(|e| {
        if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::WOULDBLOCK {
            FenceError::Busy
        } else {
            FenceError::Invalid
        }
    })
}
fn read_binding(dir: &File) -> Result<Option<Binding>, FenceError> {
    let mut file = private_file(dir, "binding", false)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| FenceError::Invalid)?;
    if bytes.len() > 65536 {
        return Err(FenceError::Invalid);
    }
    if bytes.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| FenceError::Invalid)
}
fn write_binding(dir: &File, binding: Option<&Binding>) -> Result<(), FenceError> {
    let mut file = private_file(dir, "binding", false)?;
    let bytes = binding
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|_| FenceError::Invalid)?
        .unwrap_or_default();
    if bytes.len() > 65536 {
        return Err(FenceError::Invalid);
    }
    file.set_len(0).map_err(|_| FenceError::Invalid)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| FenceError::Invalid)?;
    file.write_all(&bytes).map_err(|_| FenceError::Invalid)?;
    file.sync_data().map_err(|_| FenceError::Invalid)
}

fn current_identity(account: &Account, node: &str) -> Result<String, FenceError> {
    let node = vox_core::node::paths::NodeName::parse(node).map_err(|_| FenceError::Invalid)?;
    account
        .node_paths_as_they_are(&node)
        .shown_fingerprint()
        .map(|fp| vox_core::node::link::b32_encode(&fp))
        .ok_or(FenceError::Invalid)
}

/// Holds the stable mutation inode locked until the registration write finishes.
pub struct MutationGuard {
    _lock: File,
}

pub fn validate(
    account: &Account,
    reference: &OmpFenceRef,
    node: &str,
    session: &str,
    route: &AttentionRoute,
) -> Result<MutationGuard, FenceError> {
    validate_locked(account, reference, node, session, route, true)
}

/// Waits for the current mutation to release its inode. Never called on a daemon runtime
/// worker except through a bounded admission's blocking worker; the kernel wakes it, and no
/// polling or replacement authority is involved.
pub(crate) fn validate_after_release(
    account: &Account,
    reference: &OmpFenceRef,
    node: &str,
    session: &str,
    route: &AttentionRoute,
) -> Result<MutationGuard, FenceError> {
    validate_locked(account, reference, node, session, route, false)
}

fn validate_locked(
    account: &Account,
    reference: &OmpFenceRef,
    node: &str,
    session: &str,
    route: &AttentionRoute,
    nonblocking: bool,
) -> Result<MutationGuard, FenceError> {
    if !opaque(&reference.instance_id) || !opaque(&reference.generation) {
        return Err(FenceError::Invalid);
    }
    let dir = directory(&root(account, false)?, &reference.instance_id, false)?;
    let mutation = private_file(&dir, "mutation", false)?;
    lock(&mutation, nonblocking)?;
    let lifetime = private_file(&dir, "lifetime", false)?;
    match lock(&lifetime, true) {
        Err(FenceError::Busy) => (),
        _ => return Err(FenceError::Invalid),
    }
    let mut compatibility = private_file(&dir, "compatibility", false)?;
    let mut enabled = [0u8; 1];
    if compatibility.read_exact(&mut enabled).is_err() || enabled != [1] {
        return Err(FenceError::Invalid);
    }
    let binding = read_binding(&dir)?.ok_or(FenceError::Invalid)?;
    if binding.generation != reference.generation
        || binding.node != node
        || binding.session != session
        || binding.route != *route
        || binding.pin.fingerprint != node
        || current_identity(account, &binding.node_name)? != node
        || verify_native(&binding.pin, session).is_err()
    {
        return Err(FenceError::Invalid);
    }
    Ok(MutationGuard { _lock: mutation })
}

/// A native tool can use only the generation stamped before that exact tool invocation.
/// `wait` is for a command the tool runs outside the daemon: it runs right after the step whose
/// context decision the prepare hook is still committing, and that short hold is not a refusal.
pub(crate) fn validate_tool(
    account: &Account,
    reference: &OmpFenceRef,
    node: &str,
    session: &str,
    route: &AttentionRoute,
    tool: &str,
    wait: bool,
) -> Result<MutationGuard, FenceError> {
    let guard = validate_locked(account, reference, node, session, route, !wait)?;
    let dir = directory(&root(account, false)?, &reference.instance_id, false)?;
    if tool.is_empty() || !tool_permitted(&dir, tool, &reference.generation)? {
        return Err(FenceError::Invalid);
    }
    Ok(guard)
}
/// Remove an instance only after the extension has confirmed owner exit and drained every
/// registration child without an unknown daemon outcome. Otherwise it must retain the files.
pub(crate) fn cleanup(account: &Account, id: &str) -> Result<(), FenceError> {
    if !opaque(id) {
        return Err(FenceError::Invalid);
    }
    let root = root(account, false)?;
    let dir = directory(&root, id, false)?;
    let mutation = private_file(&dir, "mutation", false)?;
    lock(&mutation, true)?;
    let lifetime = private_file(&dir, "lifetime", false)?;
    lock(&lifetime, true)?;
    for name in [
        "binding",
        "identity",
        "generations",
        "compatibility",
        "tools",
    ] {
        drop(private_file(&dir, name, false)?);
    }
    write_binding(&dir, None)?;
    drop(lifetime);
    drop(mutation);
    // An instance made by v0.4.37 also holds a `bootstrap` file; it carries no authority.
    match unlinkat(&dir, "bootstrap", AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => (),
        Err(_) => return Err(FenceError::Invalid),
    }
    for name in [
        "binding",
        "identity",
        "generations",
        "compatibility",
        "tools",
        "lifetime",
        "mutation",
    ] {
        unlinkat(&dir, name, AtFlags::empty()).map_err(|_| FenceError::Invalid)?;
    }
    drop(dir);
    unlinkat(&root, id, AtFlags::REMOVEDIR).map_err(|_| FenceError::Invalid)
}

/// Whether the OMP process that owned instance `id` is gone: the lifetime lock its watcher
/// holds for as long as that process lives is free, or the instance has been removed, which
/// only [`cleanup`] does and only once it has taken that lock. `false` whenever neither can
/// be told, so a fence that cannot be read is never an exit. The lock is held only for this
/// call.
pub(crate) fn owner_gone(account: &Account, id: &str) -> bool {
    if !opaque(id) {
        return false;
    }
    let Ok(root) = root(account, false) else {
        return false;
    };
    match openat(&root, id, flags(true), Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => true,
        Err(_) => false,
        Ok(fd) => checked(File::from(fd), true, true)
            .and_then(|dir| private_file(&dir, "lifetime", false))
            .is_ok_and(|lifetime| lock(&lifetime, true).is_ok()),
    }
}

/// Lifetime owner; lock inodes are retained unless the extension proves cleanup is safe.
pub(crate) struct Owner {
    pub instance_id: String,
    dir: File,
    _lifetime: File,
}
impl Owner {
    pub(crate) fn acquire(account: &Account, previous: Option<&str>) -> Result<Self, FenceError> {
        let root = root(account, true)?;
        let (instance_id, dir) = if let Some(id) = previous {
            if !opaque(id) {
                return Err(FenceError::Invalid);
            }
            (id.to_owned(), directory(&root, id, false)?)
        } else {
            let id = random_id()?;
            mkdirat(&root, id.as_str(), Mode::from_raw_mode(0o700))
                .map_err(|_| FenceError::Invalid)?;
            let dir = directory(&root, &id, false)?;
            for name in [
                "mutation",
                "lifetime",
                "binding",
                "identity",
                "generations",
                "compatibility",
                "tools",
            ] {
                private_file(&dir, name, true)?;
            }
            (id, dir)
        };
        let mutation = private_file(&dir, "mutation", false)?;
        lock(&mutation, true)?;
        let lifetime = private_file(&dir, "lifetime", false)?;
        lock(&lifetime, true)?;
        let compatibility = private_file(&dir, "compatibility", false)?;
        compatibility.set_len(0).map_err(|_| FenceError::Invalid)?;
        write_binding(&dir, None)?;
        private_file(&dir, "tools", false)?
            .set_len(0)
            .map_err(|_| FenceError::Invalid)?;
        drop(mutation);
        Ok(Self {
            instance_id,
            dir,
            _lifetime: lifetime,
        })
    }
    pub(crate) fn set_compatible(&self, compatible: bool) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, true)?;
        let mut file = private_file(&self.dir, "compatibility", false)?;
        file.set_len(0).map_err(|_| FenceError::Invalid)?;
        file.write_all(&[u8::from(compatible)])
            .map_err(|_| FenceError::Invalid)?;
        Ok(())
    }
    pub(crate) fn pin(&self, identity: &str) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, true)?;
        let mut file = private_file(&self.dir, "identity", false)?;
        let mut saved = String::new();
        (&mut file)
            .take(128)
            .read_to_string(&mut saved)
            .map_err(|_| FenceError::Invalid)?;
        if saved.is_empty() {
            file.write_all(identity.as_bytes())
                .map_err(|_| FenceError::Invalid)?;
            file.sync_data().map_err(|_| FenceError::Invalid)?;
        } else if saved != identity {
            return Err(FenceError::Invalid);
        }
        Ok(())
    }
    pub(crate) fn inspect(&self, account: &Account, node: &str) -> Result<String, FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, true)?;
        current_identity(account, node)
    }
    pub(crate) fn verify(
        &self,
        account: &Account,
        node: &str,
        session: &str,
        pin: &NativePin,
    ) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        // A hook that just published its envelope still holds the inode for a moment; the
        // provider request this verifies must wait for it, not abort the turn as uncertain.
        lock(&mutation, false)?;
        if current_identity(account, node)? != pin.fingerprint
            || verify_native(pin, session).is_err()
        {
            return Err(FenceError::Invalid);
        }
        Ok(())
    }
    pub(crate) fn authorize_tool(
        &self,
        account: &Account,
        node: &str,
        generation: &str,
        session: &str,
        route: &AttentionRoute,
        tool: &str,
    ) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        // The watcher is a dedicated process, not an actor/runtime thread. Await the
        // preceding physical admission rather than losing this native tool's permit.
        lock(&mutation, false)?;
        let binding = read_binding(&self.dir)?.ok_or(FenceError::Invalid)?;
        if binding.generation != generation
            || binding.session != session
            || binding.route != *route
            || current_identity(account, node)? != binding.pin.fingerprint
            || verify_native(&binding.pin, session).is_err()
            || tool.is_empty()
            || tool.len() > 4096
        {
            return Err(FenceError::Invalid);
        }
        let mut permits = read_tools(&self.dir)?;
        let mut matching = permits.iter().filter(|permit| permit.tool == tool);
        if let Some(permit) = matching.next() {
            return if permit.generation == generation && matching.next().is_none() {
                Ok(())
            } else {
                Err(FenceError::Invalid)
            };
        }
        if permits.len() >= 256 {
            return Err(FenceError::Busy);
        }
        permits.push(ToolPermit {
            tool: tool.to_owned(),
            generation: generation.to_owned(),
        });
        write_tools(&self.dir, &permits)
    }
    pub(crate) fn retire_tool(&self, generation: &str, tool: &str) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, false)?;
        let mut permits = read_tools(&self.dir)?;
        permits.retain(|permit| permit.generation != generation || permit.tool != tool);
        write_tools(&self.dir, &permits)
    }
    pub(crate) fn revoke(&self) -> Result<(), FenceError> {
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, false)?;
        private_file(&self.dir, "tools", false)?
            .set_len(0)
            .map_err(|_| FenceError::Invalid)?;
        write_binding(&self.dir, None)
    }
    #[allow(clippy::too_many_arguments)] // One exact durable native binding and its live route.
    pub(crate) fn install(
        &self,
        account: &Account,
        generation: String,
        node: String,
        node_name: String,
        session: String,
        route: AttentionRoute,
        pin: NativePin,
    ) -> Result<(), FenceError> {
        if !opaque(&generation)
            || node.is_empty()
            || session.is_empty()
            || session.len() > 4096
            || route.endpoint.is_empty()
            || route.token.is_empty()
        {
            return Err(FenceError::Invalid);
        }
        let mutation = private_file(&self.dir, "mutation", false)?;
        lock(&mutation, true)?;
        if pin.fingerprint != node
            || current_identity(account, &node_name)? != node
            || verify_native(&pin, &session).is_err()
        {
            return Err(FenceError::Invalid);
        }
        if read_binding(&self.dir)?.is_some() {
            return Err(FenceError::Invalid);
        }
        // Retain bounded used references across helper succession; even a late command cannot
        // reactivate one whose lifetime owner died.
        let mut history = private_file(&self.dir, "generations", false)?;
        let mut used = String::new();
        (&mut history)
            .take(65 * 4096 + 1)
            .read_to_string(&mut used)
            .map_err(|_| FenceError::Invalid)?;
        if used.len() >= 65 * 4096 || used.lines().any(|old| old == generation) {
            return Err(FenceError::Invalid);
        }
        history
            .write_all(generation.as_bytes())
            .map_err(|_| FenceError::Invalid)?;
        history.write_all(b"\n").map_err(|_| FenceError::Invalid)?;
        history.sync_data().map_err(|_| FenceError::Invalid)?;
        write_binding(
            &self.dir,
            Some(&Binding {
                generation,
                node,
                session,
                route,
                node_name,
                pin,
            }),
        )
    }
}
