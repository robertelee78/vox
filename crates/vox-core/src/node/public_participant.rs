//! Own, room-scoped public identities. These private bindings outlive wake registrations:
//! ending a private Session must neither retire its public ownership nor leave a wake route.
//! A profile belongs to one signing author; no binding is a private Session lookup alias.

use crate::hash::{sha256, Digest32};
use crate::node::link::b32_encode;
use crate::node::paths::{create_private_dir, write_private_file_unique, Paths};
use std::path::PathBuf;

/// An author's private binding between a room-public participant and its local Session.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LocalSource {
    /// The room in which the public participant is meaningful.
    pub room: Digest32,
    /// The locally selected private Session; never a public participant identifier.
    pub session: String,
    /// The independently minted public participant handle.
    pub handle: String,
    /// Only an explicitly unmarked terminal actor can post without a registration.
    pub terminal: bool,
}

fn lock(paths: &Paths) -> Result<std::fs::File, String> {
    paths.verify_profile().map_err(|e| e.to_string())?;
    create_private_dir(&paths.public_participants_dir()).map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let lock = options
        .open(paths.public_participants_dir().join("lock"))
        .map_err(|e| e.to_string())?;
    lock.lock().map_err(|e| e.to_string())?;
    Ok(lock)
}

/// Room removal retires both private directions under the same lock as allocation.
pub(crate) fn remove_room(paths: &Paths, room: &Digest32) -> Result<(), String> {
    let _lock = lock(paths)?;
    let directory = paths.public_participants_dir().join(b32_encode(room));
    match std::fs::remove_dir_all(directory) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn source_file(paths: &Paths, room: &Digest32, source: &str) -> PathBuf {
    paths
        .public_participants_dir()
        .join(b32_encode(room))
        .join("sources")
        .join(b32_encode(&sha256(source.as_bytes())))
}
fn handle_file(paths: &Paths, room: &Digest32, handle: &str) -> PathBuf {
    paths
        .public_participants_dir()
        .join(b32_encode(room))
        .join("handles")
        .join(handle)
}
fn read(path: &std::path::Path) -> Result<Option<LocalSource>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
/// A public handle is independent CSPRNG output, never a private identifier or its hash.
pub fn is_handle(handle: &str) -> bool {
    vox_agentcomms::envelope::is_public_participant(handle)
}
/// Original legacy public attribution remains authentic. Recognizing one's own historical
/// posts is read-only; this never accepts a legacy identifier as a new sender or target.
pub fn matches_own(handle: &str, source: &str, origin: &str) -> bool {
    (!handle.is_empty() && origin == handle)
        || (!source.is_empty() && !is_handle(origin) && origin == source)
}

/// Read only: private turns and registration refreshes must never allocate public identities.
pub fn existing(paths: &Paths, room: &Digest32, source: &str) -> Result<Option<String>, String> {
    paths.verify_profile().map_err(|e| e.to_string())?;
    let Some(binding) = read(&source_file(paths, room, source))? else {
        return Ok(None);
    };
    if binding.room != *room || binding.session != source || !is_handle(&binding.handle) {
        return Err("invalid local public participant binding".into());
    }
    Ok(Some(binding.handle))
}
/// Resolve only an own public identity, with one indexed lookup and no Session inventory scan.
pub fn local_source(
    paths: &Paths,
    room: &Digest32,
    handle: &str,
) -> Result<Option<LocalSource>, String> {
    paths.verify_profile().map_err(|e| e.to_string())?;
    if !is_handle(handle) {
        return Ok(None);
    }
    let Some(binding) = read(&handle_file(paths, room, handle))? else {
        return Ok(None);
    };
    if binding.room != *room || binding.handle != handle {
        return Err("invalid local public participant binding".into());
    }
    Ok(Some(binding))
}
/// Apply authority to the actual source, not to a handle-shaped registration filename.
pub fn check_source(paths: &Paths, binding: &LocalSource) -> Result<(), String> {
    match std::fs::read(paths.session_file(&binding.session)) {
        Ok(bytes) => {
            let registration: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if registration
                .get("session")
                .and_then(serde_json::Value::as_str)
                != Some(binding.session.as_str())
            {
                return Err("the public participant's local registration changed".into());
            }
            crate::node::sessions::check_working_room(paths, &binding.session, &binding.room)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && binding.terminal => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err("the public participant has no registered local source".into())
        }
        Err(e) => Err(e.to_string()),
    }
}
/// Allocate only for a public action, before operation semantics/signing. The retained source
/// record makes retries/resume stable; its direct reverse index never makes an ended source wakeable.
pub fn for_public_action(paths: &Paths, room: &Digest32, source: &str) -> Result<String, String> {
    if source.is_empty() {
        return Ok(String::new());
    }
    if !vox_agentcomms::envelope::is_valid_name(source, vox_agentcomms::envelope::MAX_NAME) {
        return Err("invalid local sending identity".into());
    }
    let _lock = lock(paths)?;
    let registered = match std::fs::metadata(paths.session_file(source)) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
    };
    let mut binding = match read(&source_file(paths, room, source))? {
        Some(binding)
            if binding.room == *room && binding.session == source && is_handle(&binding.handle) =>
        {
            binding
        }
        Some(_) => return Err("invalid local public participant binding".into()),
        None => {
            let mut random = [0u8; 32];
            getrandom::fill(&mut random).map_err(|e| e.to_string())?;
            LocalSource {
                room: *room,
                session: source.to_owned(),
                handle: format!("ph-{}", b32_encode(&random)),
                terminal: !registered,
            }
        }
    };
    if registered {
        binding.terminal = false;
    }
    check_source(paths, &binding)?;
    let bytes = serde_json::to_vec(&binding).map_err(|e| e.to_string())?;
    let forward = source_file(paths, room, source);
    let reverse = handle_file(paths, room, &binding.handle);
    for path in [&forward, &reverse] {
        create_private_dir(
            path.parent()
                .ok_or("public participant binding has no directory")?,
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(other) = read(&reverse)? {
        if other.session != source || other.room != *room {
            return Err("public participant identity collision".into());
        }
    }
    write_private_file_unique(&reverse, &bytes).map_err(|e| e.to_string())?;
    write_private_file_unique(&forward, &bytes).map_err(|e| e.to_string())?;
    Ok(binding.handle)
}
/// Validate the signed public custody witness locally before authoring adoption. The fold
/// separately checks that this exact acquisition/reservation is still current.
pub fn check_adoption_witness(
    paths: &Paths,
    room: &Digest32,
    author: Digest32,
    env: &vox_agentcomms::envelope::Envelope,
    original: &crate::node::api::MessageRow,
) -> Result<(), String> {
    use vox_agentcomms::{claim, envelope::Envelope, version};
    let binding = local_source(paths, room, &env.from)?.ok_or("unknown public participant")?;
    check_source(paths, &binding)?;
    let op = claim::parse_op(env)?;
    let old = Envelope::parse(&original.text).map_err(|e| e.to_string())?;
    if version::stamp_of(&old, "1") != version::Stamp::Match
        || old.data.get("resource").and_then(serde_json::Value::as_str) != Some(op.resource())
    {
        return Err("adoption does not name original legacy work for this resource".into());
    }
    let owns = match old.kind.as_str() {
        claim::CLAIM => {
            original.author == author && !is_handle(&old.from) && old.from == binding.session
        }
        claim::HANDOFF => {
            old.data
                .get("to_fp")
                .and_then(serde_json::Value::as_str)
                .and_then(claim::from_b32)
                == Some(author)
                && old
                    .data
                    .get("to_session")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|target| !is_handle(target) && target == binding.session)
        }
        _ => false,
    };
    if !owns {
        return Err("the legacy public work belongs to another local source".into());
    }
    Ok(())
}

/// A public origin must be an own binding. Missing handles cannot exploit the legacy
/// unregistered-terminal allowance in `check_working_room`.
pub fn check_origin(paths: &Paths, room: &Digest32, handle: &str) -> Result<(), String> {
    if handle.is_empty() {
        return Ok(());
    }
    let binding = local_source(paths, room, handle)?.ok_or("unknown public participant")?;
    check_source(paths, &binding)
}
