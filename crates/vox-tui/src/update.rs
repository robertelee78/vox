//! `vox update` — self-update from GitHub Releases (ADR-015 §"Install and update").
//!
//! Modelled on `hf2q`'s standalone updater (`src/distribution/standalone{,/update}.rs`), which
//! is the reference implementation in this account. The shape is deliberately the same:
//!
//! 1. Fetch one small **release record** and parse it as strict schema-1 JSON.
//! 2. Compare versions as SemVer, not as text.
//! 3. Stream the asset from the exact tag the record named, hashing as the bytes arrive and
//!    aborting the moment they exceed the size the record promised.
//! 4. **Authenticate the bytes through Apple trust before publishing them**, and require the
//!    candidate to carry the *same Developer ID as the binary it would replace*.
//! 5. Publish under a lock: one candidate, one retained previous, an atomic rename.
//!
//! ## Two deliberate divergences from hf2q
//!
//! **The record is on GitHub, not a vanity domain.** hf2q pins an exact URL and uses
//! `redirect::Policy::none()`, so "the response came from where I asked" is a string equality.
//! vox is GitHub-only by decision, and `releases/latest/download/<name>` *is* a redirect chain,
//! so vox must follow redirects and check the final origin instead. Strictly weaker, and the
//! reason the origin whitelist below is load-bearing rather than belt-and-braces.
//!
//! **vox ships Linux.** hf2q is Apple-Silicon-only and refuses to update anywhere else, so
//! every release it installs is Apple-authenticated. vox cannot do that on Linux: there the
//! only things standing behind an update are TLS to GitHub and the digest in the record. That
//! asymmetry is real, is recorded in ADR-015, and is why a detached release signature stays on
//! the list — it would be what Linux gets instead of Gatekeeper.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use reqwest::blocking::{Client, Response};
use reqwest::header::{ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::app::AppError;

#[cfg(target_os = "macos")]
mod bundle;
pub(crate) mod restart;

/// The repository releases are published from.
const REPO: &str = "robertelee78/vox";

// Keep equal to install.sh's LINUX_GLIBC_FLOOR (ADR-051).
#[cfg(not(target_os = "macos"))]
const LINUX_GLIBC_FLOOR: &str = "2.28";

/// Record identity. A file that does not say exactly this is not a vox release record.
const RECORD_KIND: &str = "vox.standalone-release";
/// The app's record identity (ADR-014 M-27): `app-<channel>-<triple>.json`, the same schema.
#[cfg(target_os = "macos")]
const APP_RECORD_KIND: &str = "vox.app-release";
#[cfg(target_os = "macos")]
const APP_PACKAGE: &str = "Vox.app";
/// The record schema this binary understands.
const RECORD_SCHEMA: u32 = 1;
/// Marker identity.
const MARKER_KIND: &str = "vox.install-channel";
/// The marker schema this binary writes and understands.
const MARKER_SCHEMA: u32 = 1;
/// The channel an install follows unless its marker names another.
const DEFAULT_CHANNEL: &str = "stable";

/// The installed binary's file name inside the install directory.
const ACTIVE_NAME: &str = "vox";
/// The marker that says "this install is ours" and names the channel it follows.
const MARKER_NAME: &str = ".vox-standalone.json";
/// The binary this one replaced, kept for `--rollback`.
const PREVIOUS_NAME: &str = ".vox-previous";
/// Held for the whole publish, so two transitions cannot interleave.
const LOCK_NAME: &str = ".vox-standalone.lock";
/// One partial name per transition, so an interrupted download and an interrupted rollback can
/// never be mistaken for one another.
const CANDIDATE_PARTIAL: &str = ".vox-candidate.partial";
const PREVIOUS_PARTIAL: &str = ".vox-previous.partial";
const ROLLBACK_PARTIAL: &str = ".vox-rollback.partial";

const MAX_RECORD_BYTES: usize = 4 * 1024;
const MAX_MARKER_BYTES: usize = 4 * 1024;
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
#[cfg(target_os = "macos")]
const MAX_APP_BYTES: u64 = 512 * 1024 * 1024;
const IO_BUFFER_BYTES: usize = 64 * 1024;
/// Only the macOS trust path reads a signature report, so this bound is macOS-only too.
#[cfg(target_os = "macos")]
const MAX_SIGNING_INFO_BYTES: usize = 64 * 1024;
const MAX_VERSION_OUTPUT_BYTES: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RECORD_TIMEOUT: Duration = Duration::from_secs(60);
const ASSET_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long a candidate, or the retained previous a rollback puts back, has to answer
/// `--version` (ADR-051 LB-5 raised the run check's 5 s to 20 s for these uses).
#[cfg(not(target_os = "macos"))]
const ANSWERS_WITHIN: Duration = Duration::from_secs(20);
/// How long an interrupted rollback's leftover has to answer `--version` before it is not a
/// `vox` (V210-59, #247); ADR-051 leaves that recovery unchanged.
const RUNS_WITHIN: Duration = Duration::from_secs(5);

fn usage(message: impl Into<String>) -> AppError {
    AppError::Usage(message.into())
}

// ---------------------------------------------------------------- the release record

/// `<channel>-<triple>.json`, as the release workflow writes it.
///
/// `deny_unknown_fields` is the point: a differently shaped JSON file — an error page, another
/// project's record, a future schema — is rejected rather than partially understood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRecord {
    /// Record kind — MUST be `vox.standalone-release`.
    pub kind: String,
    /// Record schema — MUST be `1`.
    pub schema_version: u32,
    /// Package name — MUST be `vox`.
    pub package: String,
    /// Release channel — MUST be the channel that was asked for.
    pub channel: String,
    /// Target triple — MUST be the one this binary was built for.
    pub target: String,
    /// The released version, which also names the tag (`v<version>`).
    pub version: String,
    /// Exact byte length of the binary.
    pub size: u64,
    /// Lowercase hex SHA-256 of the binary.
    pub sha256: String,
}

/// A record that has been checked against what was asked for.
struct Validated {
    version: semver::Version,
    version_text: String,
    target: String,
    size: u64,
    record: ReleaseRecord,
    sha256: [u8; 32],
}

impl ReleaseRecord {
    /// Parse and validate a record for `channel` and `target`.
    ///
    /// # Errors
    /// [`AppError::Usage`] if the bytes are not strict schema-1 JSON, if the record's identity
    /// is not `vox`/`channel`/`target`, or if any field is not canonical.
    fn validate(
        bytes: &[u8],
        identity: (&str, &str),
        channel: &str,
        target: &str,
        max_size: u64,
    ) -> Result<Validated, AppError> {
        let (kind, package) = identity;
        if bytes.is_empty() || bytes.len() > MAX_RECORD_BYTES {
            return Err(usage("release record size is outside the supported bound"));
        }
        let record: Self = serde_json::from_slice(bytes)
            .map_err(|_| usage("release record is not strict schema-1 JSON"))?;
        if record.kind != kind
            || record.schema_version != RECORD_SCHEMA
            || record.package != package
            || record.channel != channel
            || record.target != target
        {
            return Err(usage(format!(
                "release record identity does not match {package}/{channel}/{target}"
            )));
        }
        let version = semver::Version::parse(&record.version)
            .map_err(|_| usage("release record version is not SemVer"))?;
        if record.size == 0 || record.size > max_size {
            return Err(usage("release record size is outside the supported bound"));
        }
        let mut sha256 = [0_u8; 32];
        if record.sha256.len() != 64 {
            return Err(usage("release record sha256 is not 64 hex characters"));
        }
        for (slot, pair) in sha256.iter_mut().zip(record.sha256.as_bytes().chunks(2)) {
            let hex = core::str::from_utf8(pair)
                .map_err(|_| usage("release record sha256 is not hexadecimal"))?;
            if hex
                .bytes()
                .any(|b| !b.is_ascii_hexdigit() || b.is_ascii_uppercase())
            {
                return Err(usage("release record sha256 is not lowercase hexadecimal"));
            }
            *slot = u8::from_str_radix(hex, 16)
                .map_err(|_| usage("release record sha256 is not hexadecimal"))?;
        }
        Ok(Validated {
            version,
            version_text: record.version.clone(),
            target: record.target.clone(),
            size: record.size,
            sha256,
            record,
        })
    }
}

// ---------------------------------------------------------------- the install marker

/// `.vox-standalone.json`: proof the install is ours, and the channel it follows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    kind: String,
    schema_version: u32,
    package: String,
    channel: String,
}

impl Marker {
    fn read(path: &Path) -> Result<Self, AppError> {
        let bytes = fs::read(path).map_err(AppError::Io)?;
        if bytes.is_empty() || bytes.len() > MAX_MARKER_BYTES {
            return Err(usage("install marker size is outside the supported bound"));
        }
        let marker: Self = serde_json::from_slice(&bytes)
            .map_err(|_| usage("install marker is not strict schema-1 JSON"))?;
        if marker.kind != MARKER_KIND
            || marker.schema_version != MARKER_SCHEMA
            || marker.package != "vox"
        {
            return Err(usage("install marker identity is not vox's"));
        }
        if marker.channel.is_empty()
            || marker.channel.len() > 32
            || !marker
                .channel
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(usage("the install marker's release line is not canonical"));
        }
        Ok(marker)
    }
}

/// The target triple this binary was built for, or `"unsupported"`.
#[must_use]
pub fn target_triple() -> &'static str {
    // Only the targets a release ships are recognised (ADR-014 M-26a: no Intel macOS); anything
    // else has no release and says so rather than guessing at an asset name.
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else {
        "unsupported"
    }
}

/// How the running binary got here — which decides what `update` may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    /// Installed by `install.sh` or a previous `vox update`: the marker is beside the binary.
    Standalone {
        /// The directory holding `vox`, the marker, and `.vox-previous`.
        install_dir: PathBuf,
        /// The release channel the marker names.
        channel: String,
    },
    /// On macOS, the `vox` inside a Vox.app that `install.sh` installed (ADR-014 M-28): the
    /// marker is beside the bundle, and an update replaces the whole bundle (M-29).
    Bundle {
        /// The folder holding `Vox.app`, the marker, and `.Vox.app.previous`.
        apps_dir: PathBuf,
        /// The release channel the marker names.
        channel: String,
    },
    /// A `cargo build` output. Never overwritten — it is the developer's own artifact.
    Source {
        /// The binary that is running.
        exe: PathBuf,
    },
    /// Anything else: copied by hand, packaged by a distribution, installed by a manager.
    Unmanaged {
        /// The binary that is running.
        exe: PathBuf,
    },
}

/// Classify the running binary. Symlinks are resolved first, so a `~/.local/bin/vox` that
/// points into a real install directory is recognised as that install.
///
/// # Errors
/// [`AppError::Usage`] if a marker is present but is not a canonical vox marker — a corrupt
/// marker is a broken install, not an unmanaged binary, and saying so beats guessing.
pub fn detect_channel(exe: &Path) -> Result<Channel, AppError> {
    let exe = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    if let Some(apps_dir) = bundle_apps_dir(&exe) {
        let marker = apps_dir.join(MARKER_NAME);
        if marker.is_file() {
            return Ok(Channel::Bundle {
                channel: Marker::read(&marker)?.channel,
                apps_dir,
            });
        }
    }
    if let Some(dir) = exe.parent() {
        let marker = dir.join(MARKER_NAME);
        if marker.is_file() {
            return Ok(Channel::Standalone {
                install_dir: dir.to_path_buf(),
                channel: Marker::read(&marker)?.channel,
            });
        }
    }
    let text = exe.to_string_lossy();
    if text.contains("/target/debug/")
        || text.contains("/target/release/")
        || text.contains("/target/deps/")
    {
        return Ok(Channel::Source { exe });
    }
    Ok(Channel::Unmanaged { exe })
}

/// The folder holding the bundle, when `exe` is `<folder>/Vox.app/Contents/Helpers/vox` on macOS.
fn bundle_apps_dir(exe: &Path) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let helpers = exe.parent()?;
    let contents = helpers.parent()?;
    let bundle = contents.parent()?;
    let named = |p: &Path, name: &str| p.file_name().is_some_and(|n| n == name);
    (named(exe, ACTIVE_NAME)
        && named(helpers, "Helpers")
        && named(contents, "Contents")
        && named(bundle, "Vox.app"))
    .then(|| bundle.parent().map(Path::to_path_buf))
    .flatten()
}

// ---------------------------------------------------------------- where releases come from

/// The releases every request is made under: GitHub's, in every build a person installs.
///
/// A build with `test-knobs` reads `VOX_TEST_RELEASE_BASE`, a loopback
/// `http://127.0.0.1:<port>/releases`, so `update_proof` can drive a real update against a local
/// release (#453). An environment variable that moves where a binary fetches its own replacement
/// would be a vulnerability in a shipped build; no shipped build has this one (V210-105).
fn releases_base() -> String {
    #[cfg(feature = "test-knobs")]
    if let Some(base) = test_release_base() {
        return base;
    }
    format!("https://github.com/{REPO}/releases")
}

#[cfg(feature = "test-knobs")]
fn test_release_base() -> Option<String> {
    std::env::var("VOX_TEST_RELEASE_BASE")
        .ok()
        .filter(|b| b.starts_with("http://127.0.0.1:"))
}

/// Whether this run fetches from a test-knobs loopback release rather than GitHub.
fn testing_against_loopback() -> bool {
    #[cfg(feature = "test-knobs")]
    {
        test_release_base().is_some()
    }
    #[cfg(not(feature = "test-knobs"))]
    {
        false
    }
}

/// Whether Apple must vouch for a candidate. Always, except against a test-knobs loopback
/// release, whose bytes are a fixture rather than a release; there `VOX_TEST_APPLE_VERIFY=1`
/// turns the check back on, which is how the proof measures that it refuses unsigned bytes.
#[cfg(target_os = "macos")]
fn apple_required() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var_os("VOX_TEST_APPLE_VERIFY").is_some() {
        return true;
    }
    !testing_against_loopback()
}

// ---------------------------------------------------------------- transport

fn network(message: impl Into<String>) -> AppError {
    AppError::Usage(format!("update transport failed: {}", message.into()))
}

fn client(timeout: Duration, redirects: reqwest::redirect::Policy) -> Result<Client, AppError> {
    Client::builder()
        .use_rustls_tls()
        .redirect(redirects)
        .referer(false)
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .no_deflate()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout)
        .user_agent(concat!("vox/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| network(e.to_string()))
}

/// GitHub serves both the `latest/download` record and the pinned asset through redirects, so
/// unlike hf2q this cannot be `Policy::none()`. Every hop is confined to GitHub's own origins
/// and the chain is bounded.
fn github_redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many release redirects");
        }
        let url = attempt.url();
        let allowed = url.scheme() == "https"
            && matches!(
                url.host_str(),
                Some(
                    "github.com"
                        | "release-assets.githubusercontent.com"
                        | "objects.githubusercontent.com"
                )
            );
        if allowed {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// The final URL must still be a GitHub origin — the redirect policy stops elsewhere rather
/// than erroring, so without this a stopped redirect would be read as a response body.
fn require_github_origin(response: &Response) -> Result<(), AppError> {
    let url = response.url();
    if testing_against_loopback() && url.as_str().starts_with(&releases_base()) {
        return Ok(());
    }
    if url.scheme() != "https"
        || !matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
    {
        return Err(network(format!("response left GitHub's origins: {url}")));
    }
    Ok(())
}

fn require_success(response: &Response, expected_length: Option<u64>) -> Result<(), AppError> {
    let status = response.status();
    if !status.is_success() {
        // A 404 is the ordinary "there is no release for this target yet".
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(usage("that release asset is not published"));
        }
        return Err(network(format!("server answered {status}")));
    }
    if response.headers().contains_key(CONTENT_ENCODING) {
        return Err(network("encoded responses are not accepted"));
    }
    if let Some(expected) = expected_length {
        let actual = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if actual != Some(expected) {
            return Err(usage(
                "the asset's length does not match the release record".to_owned(),
            ));
        }
    }
    Ok(())
}

fn read_bounded(response: Response, maximum: usize) -> Result<Vec<u8>, AppError> {
    let mut bytes = Vec::with_capacity(maximum.min(1024));
    response
        .take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| network("read failed"))?;
    if bytes.len() > maximum {
        return Err(usage("release record size is outside the supported bound"));
    }
    Ok(bytes)
}

/// Fetch and validate the newest release record for `channel` and this target.
///
/// # Errors
/// [`AppError::Usage`] if the platform has no release, the transfer fails or leaves GitHub, or
/// the record does not validate.
fn fetch_record(channel: &str, target: &str) -> Result<Validated, AppError> {
    fetch_named(
        &format!("{channel}-{target}.json"),
        (RECORD_KIND, "vox"),
        channel,
        target,
        MAX_BINARY_BYTES,
        None,
    )
}

/// Fetch the app record from the already selected release, never from latest again.
#[cfg(target_os = "macos")]
fn fetch_app_record_at(channel: &str, target: &str, version: &str) -> Result<Validated, AppError> {
    let parsed = semver::Version::parse(version)
        .map_err(|_| usage("selected release version is not SemVer"))?;
    if parsed.to_string() != version {
        return Err(usage("selected release version is not canonical"));
    }
    let record = fetch_named(
        &format!("app-{channel}-{target}.json"),
        (APP_RECORD_KIND, APP_PACKAGE),
        channel,
        target,
        MAX_APP_BYTES,
        Some(version),
    )?;
    if record.version_text != version {
        return Err(usage(
            "app release record does not match the selected version",
        ));
    }
    Ok(record)
}

fn fetch_named(
    name: &str,
    identity: (&str, &str),
    channel: &str,
    target: &str,
    max_size: u64,
    version: Option<&str>,
) -> Result<Validated, AppError> {
    let url = match version {
        Some(version) => format!("{}/download/v{version}/{name}", releases_base()),
        None => format!("{}/latest/download/{name}", releases_base()),
    };
    let response = client(RECORD_TIMEOUT, github_redirects())?
        .get(&url)
        .header(ACCEPT_ENCODING, "identity")
        .header(CACHE_CONTROL, "no-cache")
        .send()
        .map_err(|e| network(e.to_string()))?;
    require_github_origin(&response)?;
    require_success(&response, None).map_err(|e| match e {
        AppError::Usage(m) if m == "that release asset is not published" => usage(format!(
            "the {channel} release record for {target} ({name}) is not published"
        )),
        other => other,
    })?;
    let bytes = read_bounded(response, MAX_RECORD_BYTES)?;
    ReleaseRecord::validate(&bytes, identity, channel, target, max_size)
}

/// Stream the asset into `destination`, hashing as it arrives.
///
/// The size bound is enforced **during** the transfer, not after it: a server that keeps
/// sending is cut off at the first byte past what the record promised, rather than being
/// allowed to fill the disk and fail the comparison afterwards.
fn download_asset(
    release: &Validated,
    asset: &str,
    destination: &mut fs::File,
) -> Result<(), AppError> {
    let url = format!(
        "{}/download/v{}/{asset}",
        releases_base(),
        release.version_text
    );
    let mut response = client(ASSET_TIMEOUT, github_redirects())?
        .get(&url)
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .map_err(|e| network(e.to_string()))?;
    require_github_origin(&response)?;
    require_success(&response, Some(release.size))?;

    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; IO_BUFFER_BYTES];
    loop {
        let read = response
            .read(&mut buffer)
            .map_err(|_| network("release asset read failed"))?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| usage("release asset byte count overflowed"))?;
        if total > release.size {
            return Err(usage("the download is larger than the release record says"));
        }
        hasher.update(&buffer[..read]);
        destination
            .write_all(&buffer[..read])
            .map_err(AppError::Io)?;
    }
    destination.flush().map_err(AppError::Io)?;
    let digest: [u8; 32] = hasher.finalize().into();
    if total != release.size || digest != release.sha256 {
        return Err(usage(
            "the download does not match the release record's size and digest",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------- Apple trust (macOS)

/// What a Developer ID signature says about who signed, and as what.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct SigningIdentity {
    team_id: String,
    identifier: String,
}

#[cfg(target_os = "macos")]
fn trust(message: &'static str) -> AppError {
    AppError::Usage(format!("release trust check failed: {message}"))
}

#[cfg(target_os = "macos")]
fn codesign_ok(path: &Path, args: &[&str], message: &'static str) -> Result<(), AppError> {
    let output = Command::new("/usr/bin/codesign")
        .args(args)
        .arg(path)
        .output()
        .map_err(AppError::Io)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(trust(message))
    }
}

/// Exactly one line with this prefix, or it is not a signature we will reason about.
#[cfg(target_os = "macos")]
fn unique_value<'a>(text: &'a str, prefix: &str) -> Result<&'a str, AppError> {
    let mut found = text.lines().filter_map(|line| line.strip_prefix(prefix));
    let value = found
        .next()
        .ok_or_else(|| trust("signing identity is incomplete"))?;
    if found.next().is_some() {
        return Err(trust("signing identity contains duplicate fields"));
    }
    Ok(value)
}

/// Parse `codesign --display --verbose=4` output into the identity it attests, refusing
/// anything that is not a complete Developer ID signature with a hardened runtime and a secure
/// timestamp.
#[cfg(target_os = "macos")]
fn parse_signing_identity(text: &str) -> Result<SigningIdentity, AppError> {
    let team_id = unique_value(text, "TeamIdentifier=")?;
    if team_id.len() != 10
        || !team_id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(trust("Developer ID team is not canonical"));
    }
    let identifier = unique_value(text, "Identifier=")?;
    if identifier.is_empty()
        || !identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(trust("signing identifier is not canonical"));
    }
    let authorities: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("Authority="))
        .collect();
    let prefix = "Developer ID Application: ";
    let suffix = format!(" ({team_id})");
    if authorities.len() != 3
        || !authorities[0].starts_with(prefix)
        || !authorities[0].ends_with(&suffix)
        || authorities[0].len() <= prefix.len() + suffix.len()
        || authorities[1] != "Developer ID Certification Authority"
        || authorities[2] != "Apple Root CA"
    {
        return Err(trust(
            "Developer ID authority chain is incomplete or ambiguous",
        ));
    }
    let code_directory: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("CodeDirectory "))
        .collect();
    let runtime = code_directory.len() == 1
        && code_directory[0]
            .split_ascii_whitespace()
            .find_map(|field| field.strip_prefix("flags=0x"))
            .and_then(|flags| flags.split_once('('))
            .is_some_and(|(hex, names)| {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) && names == "runtime)"
            });
    if !runtime {
        return Err(trust("signature does not enable the hardened runtime"));
    }
    if unique_value(text, "Timestamp=")?.is_empty() {
        return Err(trust("signature has no secure timestamp"));
    }
    Ok(SigningIdentity {
        team_id: team_id.to_owned(),
        identifier: identifier.to_owned(),
    })
}

#[cfg(target_os = "macos")]
fn signing_identity(path: &Path) -> Result<SigningIdentity, AppError> {
    let output = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=4"])
        .arg(path)
        .output()
        .map_err(AppError::Io)?;
    // `codesign --display` writes its report to stderr and nothing to stdout.
    if !output.status.success()
        || output.stderr.len() > MAX_SIGNING_INFO_BYTES
        || !output.stdout.is_empty()
    {
        return Err(trust("Apple signing identity could not be read"));
    }
    let text = core::str::from_utf8(&output.stderr)
        .map_err(|_| trust("Apple signing identity was not UTF-8"))?;
    parse_signing_identity(text)
}

/// Authenticate the downloaded bytes before anything is published.
///
/// The load-bearing check is **continuity**: the candidate must carry the same Developer ID as
/// the binary it would replace. A correct record digest only proves the bytes are the ones
/// GitHub is serving; this proves they were signed by whoever signed the vox already installed,
/// and that Apple will still vouch for them.
#[cfg(target_os = "macos")]
fn verify_apple_release(active: &Path, candidate: &Path, version: &str) -> Result<(), AppError> {
    codesign_ok(
        candidate,
        &["--verify", "--strict", "--all-architectures"],
        "candidate code-signature verification failed",
    )?;
    codesign_ok(
        active,
        &["--verify", "--strict", "--all-architectures"],
        "the installed binary's own signature does not verify",
    )?;
    if signing_identity(active)? != signing_identity(candidate)? {
        return Err(trust(
            "the candidate's Developer ID is not the one that signed the installed vox",
        ));
    }
    codesign_ok(
        candidate,
        &[
            "--verify",
            "--strict",
            "--all-architectures",
            "--check-notarization",
            "--test-requirement",
            "=notarized",
        ],
        "Apple did not confirm the candidate's notarization ticket",
    )?;
    let output = Command::new(candidate)
        .arg("--version")
        .env_clear()
        .output()
        .map_err(AppError::Io)?;
    if !output.status.success()
        || output.stdout.len() > MAX_VERSION_OUTPUT_BYTES
        || !output.stderr.is_empty()
        || output.stdout != format!("vox {version}\n").into_bytes()
    {
        return Err(trust(
            "the candidate's version is not the one the record named",
        ));
    }
    Ok(())
}

/// On Linux there is no Apple trust service, so an update rests on TLS to GitHub and the
/// record's digest alone. Stated here rather than silently skipped — see the module docs.
#[cfg(not(target_os = "macos"))]
fn verify_apple_release(active: &Path, candidate: &Path, version: &str) -> Result<(), AppError> {
    let checked = run_check(candidate, Some(version), ANSWERS_WITHIN);
    if checked.verdict == RunVerdict::Ran {
        return Ok(());
    }
    if checked.success && checked.stderr.is_empty() && says_vox_version(&checked.stdout) {
        return Err(usage(
            "release trust check failed: the candidate's version is not the one the record named",
        ));
    }
    Err(not_running(&checked, active, Some(version), false))
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RunVerdict {
    Ran,
    DidNotAnswer,
    CouldNotStart,
    DidNotRun,
}

struct RunCheck {
    #[cfg(not(target_os = "macos"))]
    verdict: RunVerdict,
    success: bool,
    stdout: Vec<u8>,
    #[cfg(not(target_os = "macos"))]
    stderr: Vec<u8>,
}

/// Drain both pipes while the child runs, retaining only the bounded diagnostic.
fn captured(mut pipe: impl std::io::Read, maximum: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let _ = pipe.by_ref().take(maximum as u64).read_to_end(&mut bytes);
    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
    bytes
}

fn run_check(path: &Path, expected: Option<&str>, within: Duration) -> RunCheck {
    use std::os::unix::process::CommandExt as _;
    #[cfg(target_os = "macos")]
    let _ = expected;
    use std::process::Stdio;
    let mut command = Command::new(path);
    command
        .arg("--version")
        .env_clear()
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(_error) => {
            return RunCheck {
                #[cfg(not(target_os = "macos"))]
                verdict: if matches!(
                    _error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) {
                    RunVerdict::CouldNotStart
                } else {
                    RunVerdict::DidNotRun
                },
                success: false,
                stdout: Vec::new(),
                #[cfg(not(target_os = "macos"))]
                stderr: _error.to_string().into_bytes(),
            }
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out = std::thread::spawn(move || {
        stdout.map_or_else(Vec::new, |pipe| {
            captured(pipe, MAX_VERSION_OUTPUT_BYTES + 1)
        })
    });
    let err =
        std::thread::spawn(move || stderr.map_or_else(Vec::new, |pipe| captured(pipe, 64 * 1024)));
    let started = std::time::Instant::now();
    #[cfg(not(target_os = "macos"))]
    let mut expired = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if started.elapsed() < within => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                #[cfg(not(target_os = "macos"))]
                {
                    expired = true;
                }
                break None;
            }
            Err(_) => break None,
        }
    };
    // Kill the group even after its leader exits: no child may keep the pipes open.
    if let Ok(pid) = i32::try_from(child.id()) {
        if let Some(pid) = rustix::process::Pid::from_raw(pid) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
    if status.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    let stdout = out.join().unwrap_or_default();
    let _stderr = err.join().unwrap_or_default();
    let success = status.is_some_and(|status| status.success());
    #[cfg(not(target_os = "macos"))]
    let answer = expected.map_or_else(
        || {
            std::str::from_utf8(&stdout)
                .ok()
                .and_then(|s| s.strip_suffix('\n'))
                .and_then(|s| s.strip_prefix("vox "))
                .is_some_and(|v| !v.is_empty() && !v.chars().any(char::is_whitespace))
        },
        |version| stdout == format!("vox {version}\n").as_bytes(),
    );
    RunCheck {
        #[cfg(not(target_os = "macos"))]
        verdict: if expired {
            RunVerdict::DidNotAnswer
        } else if success && answer {
            RunVerdict::Ran
        } else {
            RunVerdict::DidNotRun
        },
        success,
        stdout,
        #[cfg(not(target_os = "macos"))]
        stderr: _stderr,
    }
}

#[cfg(not(target_os = "macos"))]
fn version_components(version: &str) -> impl Iterator<Item = u64> + '_ {
    version.split('.').map(|n| n.parse().unwrap_or(u64::MAX))
}

#[cfg(not(target_os = "macos"))]
fn version_above(left: &str, right: &str) -> bool {
    let mut left = version_components(left);
    let mut right = version_components(right);
    loop {
        let (a, b) = (left.next(), right.next());
        if a.is_none() && b.is_none() {
            return false;
        }
        match a.unwrap_or(0).cmp(&b.unwrap_or(0)) {
            std::cmp::Ordering::Greater => return true,
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn explain_not_running(
    verdict: RunVerdict,
    stderr: &[u8],
    system_glibc: Option<&str>,
    floor: &str,
) -> String {
    let systems = format!("glibc {floor} or newer (Ubuntu 20.04, Debian 10, RHEL 8 and newer)");
    let text = String::from_utf8_lossy(stderr);
    let need = text
        .split("version `GLIBC_")
        .skip(1)
        .filter_map(|s| s.split_once("' not found").map(|(name, _)| name))
        .filter(|name| {
            name.split('.')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .reduce(|a, b| if version_above(a, b) { a } else { b });
    if let Some(need) = need {
        let system = system_glibc.map_or_else(
            || "and this system's glibc version could not be read".to_owned(),
            |version| format!("and this system has glibc {version}"),
        );
        let reason = if version_above(need, floor) {
            "a release that needs more than that is a defect in Vox, not in this machine: please report it."
        } else {
            "this system is older than that."
        };
        format!("this build needs glibc {need} {system}. Vox supports {systems}; {reason}")
    } else if verdict == RunVerdict::DidNotAnswer {
        format!("a vox that does not answer `--version` is not installed. Vox supports {systems}; if this system is one of those, this is a defect in Vox: please report it with the lines above.")
    } else {
        format!("the cause is not one this updater can name. Vox supports {systems}; if this system is one of those, this is a defect in Vox: please report it with the lines above.")
    }
}

#[cfg(not(target_os = "macos"))]
fn not_running(check: &RunCheck, active: &Path, version: Option<&str>, rollback: bool) -> AppError {
    let first = if rollback {
        format!("the retained previous vox ({}) does not run on this machine; it is not put back. It said:", active.with_file_name(PREVIOUS_NAME).display())
    } else if check.verdict == RunVerdict::DidNotAnswer {
        format!("vox {} did not answer `--version` within 20 seconds and was stopped. Before that it said:", version.unwrap_or("unknown"))
    } else {
        format!(
            "vox {} did not run on this machine. It said:",
            version.unwrap_or("unknown")
        )
    };
    let mut message = format!("vox update: {first}\n");
    if !check.stderr.is_empty() {
        for line in String::from_utf8_lossy(&check.stderr).lines().take(20) {
            message.push_str(&format!("  {line}\n"));
        }
    } else if !check.stdout.is_empty() {
        message.push_str(&format!(
            "  it printed: {}\n",
            String::from_utf8_lossy(&check.stdout[..check.stdout.len().min(256)])
        ));
    } else {
        message.push_str("  (nothing)\n");
    }
    let mut getconf = Command::new("getconf");
    getconf.arg("GNU_LIBC_VERSION").env_clear();
    for key in ["PATH", "HOME", "VOX_DATA_DIR", "VOX_CONFIG_DIR"] {
        if let Some(value) = std::env::var_os(key) {
            getconf.env(key, value);
        }
    }
    let system = getconf
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| String::from_utf8(out.stdout).ok());
    let glibc = system
        .as_deref()
        .and_then(|s| s.trim().strip_prefix("glibc "))
        .filter(|v| {
            v.split('.').count() == 2
                && v.split('.')
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        });
    message.push_str("vox update: ");
    message.push_str(&explain_not_running(
        check.verdict,
        &check.stderr,
        glibc,
        LINUX_GLIBC_FLOOR,
    ));
    let current = binary_version(active).unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    message.push_str(&format!(
        "\nvox update: nothing was changed: {} is still vox {current}{}",
        active.display(),
        if rollback {
            "; there is nothing to roll back to."
        } else {
            "."
        }
    ));
    usage(message)
}

// ---------------------------------------------------------------- local publication

/// An exclusive lock on the install directory, held for the whole transition.
struct InstallLock {
    _file: fs::File,
}

impl InstallLock {
    fn acquire(install_dir: &Path) -> Result<Self, AppError> {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(install_dir.join(LOCK_NAME))
            .map_err(|e| {
                usage(format!(
                    "cannot open {}: {e}\n       is this install another account's? it is changed \
                     only by the account that installed it",
                    install_dir.join(LOCK_NAME).display()
                ))
            })?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| usage("another vox install transition is already running"))?;
        Ok(Self { _file: file })
    }
}

fn sync_dir(dir: &Path) -> Result<(), AppError> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(AppError::Io)
}

/// Copy `from` to `to` and **flush the copy** before anyone renames it into place (V210-56, #242).
///
/// `fs::copy` returns once the bytes are handed to the kernel — on APFS it is a clone — and a
/// rename that publishes the copy can reach the disk before the copy's own data and metadata do.
/// A power loss in between left an empty or partial file under the name `vox` or `.vox-previous`:
/// the one binary that had to survive. Every copy that is about to be renamed goes through here.
/// `mode`, when given, is set before the flush, so the flush covers it too.
///
/// **A leftover at `to` is removed first** (V210-83). `to` is always a partial name, so whatever
/// is there is scratch from a transition that was cut short. `fs::copy` carries the source's mode,
/// and the download is `0555`, so a cut-short copy left a read-only partial that the next copy
/// could not open for writing: every later `vox update` failed with a bare "Permission denied".
/// Removing it needs only the directory to be writable, which the rename after it needs anyway.
fn copy_durably(from: &Path, to: &Path, mode: Option<u32>) -> Result<(), AppError> {
    match fs::remove_file(to) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(usage(format!(
                "cannot clear {}, left over from an update that was cut short: {e}\n       \
                 remove it by hand, then run this again",
                to.display()
            )))
        }
    }
    fs::copy(from, to).map_err(AppError::Io)?;
    if let Some(mode) = mode {
        fs::set_permissions(to, fs::Permissions::from_mode(mode)).map_err(AppError::Io)?;
    }
    fs::File::open(to)
        .and_then(|f| f.sync_all())
        .map_err(AppError::Io)
}

/// Make a verified candidate the active binary, keeping exactly one previous.
///
/// The previous copy is completed *before* the rename, so a crash anywhere in here leaves a
/// runnable `vox` — the old one or the new one, never a partial file. **Durably** (V210-56): each
/// copy is flushed before the rename that publishes it, and the directory after each rename, so a
/// power loss at any point leaves the same — not an empty file under a name that looked
/// published.
fn publish(install_dir: &Path, candidate: &Path) -> Result<(), AppError> {
    let active = install_dir.join(ACTIVE_NAME);
    let previous_partial = install_dir.join(PREVIOUS_PARTIAL);
    copy_durably(&active, &previous_partial, None)?;
    fs::rename(&previous_partial, install_dir.join(PREVIOUS_NAME)).map_err(AppError::Io)?;
    sync_dir(install_dir)?;

    // The download lives in a temporary directory that may be on another filesystem, so it is
    // copied next to the destination before the rename, which must be same-filesystem to be
    // atomic.
    let staged = install_dir.join(CANDIDATE_PARTIAL);
    copy_durably(candidate, &staged, Some(0o755))?;
    fs::rename(&staged, &active).map_err(AppError::Io)?;
    sync_dir(install_dir)
}

// ---------------------------------------------------------------- the command

/// `vox update [--check] [--rollback]`.
///
/// # Errors
/// [`AppError::Usage`] with a reason for the person: no release for this platform, a transfer,
/// verification or trust failure, or an install this tooling does not own.
pub fn run(check_only: bool, rollback: bool) -> Result<u8, AppError> {
    use std::os::unix::process::ExitStatusExt as _;

    let exe =
        fs::canonicalize(std::env::current_exe().map_err(AppError::Io)?).map_err(AppError::Io)?;
    let installed = detect_channel(&exe)?;
    if !check_only && !rollback {
        if let Channel::Standalone { install_dir, .. } = &installed {
            let _lock = InstallLock::acquire(install_dir)?;
            if let Some(outcome) = restart::repair_pending(&exe)? {
                outcome.report();
                if let restart::Handoff::Completed(nodes) = outcome {
                    println!("daemon handoff completed on the installed version");
                    restart::say_detached(&nodes);
                }
                return Ok(0);
            }
        }
    }
    if rollback {
        if let Channel::Bundle { apps_dir, channel } = &installed {
            run_bundle(apps_dir, channel, &exe, false, true)?;
        } else {
            let (dir, _) = owned(installed, "`vox update --rollback` will not touch it")?;
            do_rollback(&dir)?;
        }
        return Ok(0);
    }
    let channel = match &installed {
        Channel::Standalone { channel, .. } | Channel::Bundle { channel, .. } => channel.clone(),
        Channel::Source { .. } | Channel::Unmanaged { .. } => DEFAULT_CHANNEL.to_owned(),
    };
    let target = target_triple();
    if target == "unsupported" {
        return Err(usage(
            "this platform has no vox release (releases are built for x86_64 Linux and for Apple \
             Silicon Macs on macOS 13 or later)",
        ));
    }
    if cfg!(target_os = "macos") && matches!(installed, Channel::Standalone { .. }) {
        println!(
            "vox: on a Mac, vox now comes with Vox.app; to move to it, run the installer again: \
             curl -fsSL https://raw.githubusercontent.com/{REPO}/main/install.sh | sh"
        );
    }
    let current_text = match &installed {
        Channel::Standalone { .. } | Channel::Bundle { .. } => binary_version(&exe)
            .ok_or_else(|| usage("cannot identify the installed vox version"))?,
        _ => env!("CARGO_PKG_VERSION").to_owned(),
    };
    let current = semver::Version::parse(&current_text)
        .map_err(|_| usage("installed vox version is not SemVer"))?;
    let release = match fetch_record(&channel, target) {
        Ok(release) => release,
        Err(error) => {
            #[cfg(target_os = "macos")]
            if !check_only {
                if let Channel::Bundle { apps_dir, .. } = &installed {
                    let outcome = bundle::repair(apps_dir, &exe)?;
                    outcome.report();
                    if !matches!(outcome, restart::Handoff::Completed(false)) {
                        return Ok(0);
                    }
                }
            }
            return Err(error);
        }
    };
    if release.version <= current {
        if let Channel::Bundle { apps_dir, channel } = &installed {
            if check_only {
                println!(
                    "Vox {current} is current (the newest {channel} release is {})",
                    release.version_text
                );
            } else {
                run_bundle(apps_dir, channel, &exe, false, false)?;
            }
        } else {
            if !check_only {
                if let Ok((dir, _)) = owned(installed, "") {
                    run_shell_setup(&dir.join(ACTIVE_NAME))?;
                }
            }
            println!(
                "vox {current} is current (the newest {channel} release is {})",
                release.version_text
            );
        }
        return Ok(0);
    }
    println!(
        "vox {} is available on {channel} (this is {current})",
        release.version_text
    );
    if check_only {
        return Ok(0);
    }
    match &installed {
        Channel::Standalone { install_dir, .. } if exe == install_dir.join(ACTIVE_NAME) => {}
        Channel::Bundle { .. } => {}
        _ => {
            let _ = owned(installed, "`vox update` will not replace it")?;
            return Err(usage(
                "the install marker does not identify the active vox binary",
            ));
        }
    }
    let dir = tempfile::Builder::new()
        .prefix("vox-update.")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(AppError::Io)?;
    let candidate = dir.path().join("vox");
    let mut downloading = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&candidate)
        .map_err(AppError::Io)?;
    let downloaded = download_asset(
        &release,
        &format!("vox-{}", release.target),
        &mut downloading,
    );
    #[cfg(target_os = "macos")]
    if let Err(error) = downloaded {
        if let Channel::Bundle { apps_dir, .. } = &installed {
            let outcome = bundle::repair(apps_dir, &exe)?;
            outcome.report();
            if !matches!(outcome, restart::Handoff::Completed(false)) {
                eprintln!("vox: newer updater download failed: {error}; local handoff observation retained");
                return Ok(0);
            }
        }
        return Err(error);
    }
    #[cfg(not(target_os = "macos"))]
    downloaded?;
    downloading
        .set_permissions(fs::Permissions::from_mode(0o555))
        .map_err(AppError::Io)?;
    downloading.sync_all().map_err(AppError::Io)?;
    drop(downloading);
    verify_candidate(&exe, &candidate, &release.version_text)?;
    let request = ApplyRequest {
        installed_exe: exe.as_os_str().as_bytes().to_vec(),
        record: release.record,
        app_archive: None,
    };
    let bytes = serde_json::to_vec(&request).map_err(|_| usage("cannot encode update request"))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(usage("update request exceeds its size bound"));
    }
    let request_path = dir.path().join("request.json");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&request_path)
        .map_err(AppError::Io)?;
    file.write_all(&bytes).map_err(AppError::Io)?;
    drop(file);
    let status = Command::new(&candidate)
        .arg("update-apply")
        .arg(&request_path)
        .status()
        .map_err(AppError::Io)?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
        .clamp(0, 255) as u8)
}

const MAX_REQUEST_BYTES: usize = MAX_RECORD_BYTES + 32 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyRequest {
    installed_exe: Vec<u8>,
    record: ReleaseRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_archive: Option<Vec<u8>>,
}

fn verify_candidate(active: &Path, candidate: &Path, version: &str) -> Result<(), AppError> {
    #[cfg(target_os = "macos")]
    if !apple_required() {
        if binary_version(candidate).as_deref() != Some(version) {
            return Err(usage(
                "candidate version does not match the selected release",
            ));
        }
        return Ok(());
    }
    verify_apple_release(active, candidate, version)
}

/// Apply a bootstrap request using this release's updater.
pub(crate) fn apply_request(path: &Path) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt as _;

    let uid = rustix::process::getuid().as_raw();
    let directory = path
        .parent()
        .ok_or_else(|| usage("update request has no directory"))?;
    let directory_meta = fs::symlink_metadata(directory).map_err(AppError::Io)?;
    let request_meta = fs::symlink_metadata(path).map_err(AppError::Io)?;
    if !directory_meta.is_dir()
        || directory_meta.uid() != uid
        || directory_meta.mode() & 0o077 != 0
        || !request_meta.is_file()
        || request_meta.uid() != uid
        || request_meta.mode() & 0o077 != 0
    {
        return Err(usage("update request is not in an owned private directory"));
    }
    let file = fs::File::open(path).map_err(AppError::Io)?;
    if !file.metadata().map_err(AppError::Io)?.is_file() {
        return Err(usage("update request is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take((MAX_REQUEST_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(AppError::Io)?;
    if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
        return Err(usage("update request size is outside the supported bound"));
    }
    let request: ApplyRequest =
        serde_json::from_slice(&bytes).map_err(|_| usage("invalid update request"))?;
    let installed_exe = PathBuf::from(std::ffi::OsString::from_vec(request.installed_exe));
    let active = fs::canonicalize(&installed_exe).map_err(AppError::Io)?;
    if active != installed_exe {
        return Err(usage("update request executable is not canonical"));
    }
    let installed = detect_channel(&active)?;
    let channel = match &installed {
        Channel::Standalone {
            install_dir,
            channel,
        } if active == install_dir.join(ACTIVE_NAME) => channel.clone(),
        Channel::Bundle { channel, .. } => channel.clone(),
        _ => return Err(usage("update request does not name an owned installation")),
    };
    let record_bytes =
        serde_json::to_vec(&request.record).map_err(|_| usage("invalid release record"))?;
    let release = ReleaseRecord::validate(
        &record_bytes,
        (RECORD_KIND, "vox"),
        &channel,
        target_triple(),
        MAX_BINARY_BYTES,
    )?;
    if release.version_text != env!("CARGO_PKG_VERSION") {
        return Err(usage(
            "update engine version does not match the selected release",
        ));
    }
    let engine =
        fs::canonicalize(std::env::current_exe().map_err(AppError::Io)?).map_err(AppError::Io)?;
    let request_dir = fs::canonicalize(directory).map_err(AppError::Io)?;
    if engine.parent() != Some(request_dir.as_path())
        || engine.file_name().is_none_or(|name| name != "vox")
    {
        return Err(usage(
            "update engine is not in the request's private directory",
        ));
    }
    let mut engine_file = fs::File::open(&engine).map_err(AppError::Io)?;
    let mut hasher = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; IO_BUFFER_BYTES];
    loop {
        let n = engine_file.read(&mut buffer).map_err(AppError::Io)?;
        if n == 0 {
            break;
        }
        size = size
            .checked_add(n as u64)
            .ok_or_else(|| usage("engine size overflow"))?;
        if size > release.size {
            return Err(usage("update engine exceeds release size"));
        }
        hasher.update(&buffer[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if size != release.size || digest != release.sha256 {
        return Err(usage("update engine does not match the release record"));
    }
    verify_candidate(&active, &engine, &release.version_text)?;
    let app_archive = request
        .app_archive
        .map(|bytes| PathBuf::from(std::ffi::OsString::from_vec(bytes)));
    if let Some(archive) = &app_archive {
        let canonical = fs::canonicalize(archive).map_err(AppError::Io)?;
        if canonical != *archive || canonical.parent() != Some(request_dir.as_path()) {
            return Err(usage(
                "installer archive is not in the request's private directory",
            ));
        }
        if !matches!(installed, Channel::Bundle { .. }) {
            return Err(usage(
                "an installer app archive requires a Vox.app installation",
            ));
        }
    }
    match installed {
        #[cfg(target_os = "macos")]
        Channel::Bundle { apps_dir, .. } => {
            bundle::apply(&apps_dir, &active, &release, app_archive.as_deref())
        }
        Channel::Standalone { install_dir, .. } => {
            let _lock = InstallLock::acquire(&install_dir)?;
            if detect_channel(&active)?
                != (Channel::Standalone {
                    install_dir: install_dir.clone(),
                    channel: channel.to_owned(),
                })
            {
                return Err(usage("installation ownership changed during update"));
            }
            let current = binary_version(&active)
                .and_then(|v| semver::Version::parse(&v).ok())
                .ok_or_else(|| usage("cannot identify the installed vox version"))?;
            if current >= release.version {
                println!("vox {current} is already installed; no downgrade performed");
                return Ok(());
            }
            if let Some(outcome) = restart::repair_pending(&active)? {
                outcome.report();
                if !matches!(outcome, restart::Handoff::Completed(_)) {
                    return Ok(());
                }
            }
            let account = vox_core::node::paths::Account::of(None, None)?;
            let repair = Some(restart::prepare_publication_handoff(&account)?);
            #[cfg(target_os = "linux")]
            let admission = Some(crate::daemon_client::try_startup_admission(
                &account,
                crate::daemon_client::StartupAccess::Shared,
            )?.ok_or_else(|| usage("another service/startup operation owns admission; current installation and data unchanged; retry after it finishes"))?);
            #[cfg(not(target_os = "linux"))]
            let admission = None;
            publish(&install_dir, &engine)?;
            let outcome =
                restart::restart_daemon(&active, &release.version_text, admission, repair)?;
            run_shell_setup(&active)?;
            outcome.report();
            if let restart::Handoff::Completed(detached) = outcome {
                println!("updated: {} -> {}", active.display(), release.version_text);
                println!(
                    "         previous kept at {}",
                    install_dir.join(PREVIOUS_NAME).display()
                );
                restart::say_detached(&detached);
            } else {
                println!("vox {} is installed; daemon handoff is not complete; saved repair authority retained", release.version_text);
            }
            Ok(())
        }
        _ => Err(usage("update request does not name an owned installation")),
    }
}

/// A Vox.app install: the whole bundle is updated or rolled back (ADR-014 M-29).
#[cfg(target_os = "macos")]
fn run_bundle(
    apps_dir: &Path,
    channel: &str,
    exe: &Path,
    check_only: bool,
    rollback: bool,
) -> Result<(), AppError> {
    if rollback {
        bundle::rollback(apps_dir, exe)
    } else {
        bundle::update(apps_dir, channel, exe, check_only)
    }
}

#[cfg(not(target_os = "macos"))]
fn run_bundle(_: &Path, _: &str, _: &Path, _: bool, _: bool) -> Result<(), AppError> {
    Err(usage("a Vox.app install exists only on macOS"))
}

/// The install directory and channel this tooling owns, or a refusal naming the way forward.
fn owned(installed: Channel, what: &str) -> Result<(PathBuf, String), AppError> {
    match installed {
        Channel::Standalone {
            install_dir,
            channel,
        } => Ok((install_dir, channel)),
        Channel::Bundle { apps_dir, .. } => Err(usage(format!(
            "{} holds Vox.app, which is updated as a whole, so {what}",
            apps_dir.display()
        ))),
        Channel::Source { exe } => Err(usage(format!(
            "{} is a build from source, so {what}.\n       \
             Update it the way you built it:  git pull && cargo build --release",
            exe.display()
        ))),
        Channel::Unmanaged { exe } => Err(usage(format!(
            "{} was not installed by vox's installer (no {MARKER_NAME} beside it), so {what}.\n\
             \x20      To get a self-updating install:  \
             curl -fsSL https://raw.githubusercontent.com/{REPO}/main/install.sh | sh",
            exe.display()
        ))),
    }
}

/// Swap the active binary and `.vox-previous`, so a rollback is itself reversible.
fn do_rollback(install_dir: &Path) -> Result<(), AppError> {
    let active = install_dir.join(ACTIVE_NAME);
    let previous = install_dir.join(PREVIOUS_NAME);
    let scratch = install_dir.join(ROLLBACK_PARTIAL);
    let _lock = InstallLock::acquire(install_dir)?;
    if let Some(outcome) = restart::repair_pending(&active)? {
        outcome.report();
        if !matches!(outcome, restart::Handoff::Completed(_)) {
            return Err(usage(
                "rollback not performed: an earlier daemon handoff is not complete; current installation and data unchanged",
            ));
        }
    }
    // **A rollback a power loss interrupted is finished, not refused** (#242, verifier). The steps
    // below leave two states behind them. Between the renames, the previous binary is already
    // `vox` and the other one is still the scratch copy, with no `.vox-previous`. That rollback
    // happened: its swap is completed, and this one stops there rather than swapping back. Before
    // the first rename, both names are intact and the scratch is only a copy of `vox`: it goes.
    // A scratch that does not run (a copy cut short before its flush) is never installed.
    if scratch.is_file() {
        if !previous.is_file() && runs_as_vox(&scratch) {
            fs::rename(&scratch, &previous).map_err(AppError::Io)?;
            sync_dir(install_dir)?;
            // As any rollback does: restart the daemon and refresh integrations first.
            let outcome = restart_onto(&active)?;
            run_shell_setup(&active)?;
            outcome.report();
            if let restart::Handoff::Completed(detached) = outcome {
                println!(
                    "finished a rollback that was interrupted: {} is {}, and {} is retained",
                    active.display(),
                    binary_version(&active).unwrap_or_else(|| "unknown".to_owned()),
                    previous.display()
                );
                restart::say_detached(&detached);
            }
            return Ok(());
        }
        fs::remove_file(&scratch).map_err(AppError::Io)?;
        sync_dir(install_dir)?;
    }
    if !previous.is_file() {
        return Err(usage(format!(
            "no previous vox was retained in {} — nothing to roll back to",
            install_dir.display()
        )));
    }
    Err(usage(
        "rollback compatibility cannot be established; current installation and data unchanged.\n\
         Keep the current installation and saved data. Run `vox update` to repair/advance the current release, \
         or contact Vox support for recovery; do not run the retained older executable on this data.",
    ))
}

/// Restart the daemon onto the binary a rollback put in place, as the version it says it is.
fn restart_onto(
    active: &Path,
) -> Result<restart::Handoff<Vec<vox_core::node::paths::NodeName>>, AppError> {
    let now = binary_version(active).unwrap_or_else(|| "unknown".to_owned());
    restart::restart_daemon(active, &now, None, None)
}

/// Whether an interrupted rollback's retained binary is a runnable vox.
fn runs_as_vox(path: &Path) -> bool {
    let checked = run_check(path, None, RUNS_WITHIN);
    checked.success && says_vox_version(&checked.stdout)
}

/// Whether `out` is exactly `vox <major>.<minor>.<patch>[-<pre-release>]` and a line end.
fn says_vox_version(out: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(out) else {
        return false;
    };
    let Some(version) = text.strip_suffix('\n').unwrap_or(text).strip_prefix("vox ") else {
        return false;
    };
    let (core, pre) = match version.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (version, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

/// What `vox --version` on `path` reports, as a bare version string.
fn binary_version(path: &Path) -> Option<String> {
    #[cfg(not(target_os = "macos"))]
    {
        let checked = run_check(path, None, ANSWERS_WITHIN);
        (checked.verdict == RunVerdict::Ran).then(|| {
            String::from_utf8_lossy(&checked.stdout)
                .trim()
                .trim_start_matches("vox ")
                .to_owned()
        })
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new(path)
            .arg("--version")
            .env_clear()
            .output()
            .ok()?;
        if !out.status.success() || out.stdout.len() > MAX_VERSION_OUTPUT_BYTES {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .nth(1)
            .map(str::to_owned)
    }
}

/// Completions are generated from the CLI model, and the agent skill pack is the CLI's, so both
/// are refreshed with the CLI: this runs the binary that is now in place — the new one is the one
/// that matters — as every earlier release's update runs it. It honours `VOX_NO_SHELL_SETUP` and
/// `VOX_NO_SKILL_INSTALL` itself, each for its own part.
fn run_shell_setup(active: &Path) -> Result<(), AppError> {
    run_integration(active, &["shell-setup"])
}

fn run_integration(active: &Path, args: &[&str]) -> Result<(), AppError> {
    let output = Command::new(active)
        .args(args)
        .stdout(std::process::Stdio::null())
        .output()
        .map_err(|e| {
            usage(format!(
                "could not run {} {}: {e}",
                active.display(),
                args.join(" ")
            ))
        })?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(usage(format!(
            "{} {} failed ({}): {}",
            active.display(),
            args.join(" "),
            output.status,
            stderr.trim()
        )));
    }
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }
    Ok(())
}

/// The agent skill pack and missing light hooks, where `vox shell-setup` is not run (a Vox.app
/// update run from inside the bundle). The binary now in place refreshes every harness here,
/// keeping operator changes. `VOX_NO_SKILL_INSTALL` skips only the skill pack.
#[cfg(target_os = "macos")]
fn run_skill_install(active: &Path) -> Result<(), AppError> {
    let mut errors = Vec::new();
    for command in ["skill", "plugin"] {
        if command == "skill"
            && std::env::var_os("VOX_NO_SKILL_INSTALL").is_some_and(|v| !v.is_empty())
        {
            continue;
        }
        if let Err(error) = run_integration(active, &["agent", command, "--install"]) {
            errors.push(error.to_string());
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(usage(errors.join("; ")))
    }
}

// There are no unit tests here, deliberately (ADR-018 §2).
//
// The feature is "a released vox replaces itself with the next release, and refuses anything
// that does not verify". `tests/update_proof.rs` measures exactly that through the shipped
// binary against real GitHub, including the cases that must refuse.
