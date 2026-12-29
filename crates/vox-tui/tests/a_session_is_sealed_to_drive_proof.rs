//! **ADR-029 SC-2, SC-2a, SC-2b (#543) — a Session is read only by the members its node trusts
//! with drive**, through the shipped `vox` binary: a `vox node` anchor and four `vox daemon`s.
//!
//! ## The claims
//! 1. **Read only with drive** (SC-2, SC-2a, SC-4). Alice's node trusts bob with read + drive
//!    and carol with read only. Bob's node opens every Session entry; carol's opens none, though it reads
//!    alice's messages to the room written before and after them. Neither shows Session activity
//!    in the room's timeline (`vox room read`).
//!    Opening/end records are sealed too (ADR-031 SA-3, #740): Bob discovers the Session;
//!    Carol cannot find its lifecycle records in her own data root, including after restart.
//!    A driver reads the real end; a revoked reader receives no end record.
//! 3. **A file out of a Session reaches only drive** (DR-1.8, #546). Alice's session runs
//!    `vox agent send`: bob's node pulls the file by itself, byte for byte, into its files
//!    directory; carol's pulls nothing. Carol, given the share's tag by a member that has it (an
//!    apparatus attacker reading bob's Session), forwards to alice's service and asks for it
//!    herself: refused (403), though alice's node trusts her.
//! 4. **A file into a Session comes only from drive** (DR-1.7, #546). Bob runs `vox room session
//!    ROOM SESSION --file PATH --note …`: alice's node answers that it is pulling it, the file lands
//!    in alice's files directory byte for byte, and the Session shows it come in, as bob reads it.
//!    Carol, read only, sending a file the same way is refused by alice's node, and nothing of
//!    hers lands there. A file larger than alice's disk can take past its reserve is refused when
//!    it is offered, before anything is pulled (ADR-028 F-3: a pull never fills the disk): bob's
//!    node, as an apparatus attacker, sends a drive request naming a petabyte. That the session is
//!    then told the path is not asserted here: alice's
//!    session has no terminal in this proof (its hook runs with no tmux of anyone's), so the told
//!    line is proved in the tmux proof's own scratch server (a_claude_session_is_mirrored…, arm 11).
//! 2. **Losing drive changes the key** (SC-2b). Alice downgrades bob to read (`vox trust read`).
//!    Bob's node opens none of the entries alice's Session writes afterwards and still reads
//!    alice's messages to the room. He sees no Session row or metadata (ADR-059 FP-7);
//!    direct and raw reads, approvals, rejections and answers are indistinguishable from an
//!    unknown identifier in the same room. None of its steps shows in his timeline.
//!    On the wire, neither alice nor a relay serves him anything of it,
//!    including after his restart (a holder that resets his ask refuses it and serves nothing).
//!    Its session-address target is refused, node-only messages still work, and the owner keeps
//!    its own Session.
//!
//! 5. **One Drive grant works in both rooms.** With an open Session of Alice's in each room,
//!    Carol gains Drive and reads a fresh step in each, without pre-grant transcript backfill.
//!    The verdict comes from the two Session reads, not a key-transport counter.
//! 6. **A late join discovers the ongoing Session, starting with its grant** (#787). Dave joins
//!    after earlier activity, sees the open Session and reads only its subsequent steps. After
//!    losing and regaining drive he keeps previously read history, misses the revoked interval,
//!    and reads new steps. Raw requests to both the author and an authorized relay return no
//!    ciphertext from before his first grant or from an earlier grant after regrant.
//! 7. **Every step it is owed, across pages** (ADR-057 IO-26, H-27; its own test,
//!    `a_member_receives_every_session_step_written_while_it_was_away`). A member away while more
//!    than a private pull page of steps is written reads them all once back; a member given drive
//!    before the Session opened, first pulling after more than a page, lists it and reads every
//!    line; a member whose join and drive came after the opening receives nothing earlier.
//!
//! ## The staging
//! - Every `vox` is the shipped binary in a scratch `VOX_DATA_DIR`/`VOX_CONFIG_DIR`; every step a
//!   person takes is typed as one types it (`vox id`, `vox room create|link|join|post|read`,
//!   `vox trust add [--drive]`, `vox trust read`).
//! - Alice's Session is opened by her harness's hook, as a person's Claude Code session opens it:
//!   `vox agent hook` with the harness's own `UserPromptSubmit` payload.
//! - A Session's entries are written as its harness's hook writes them: through the daemon's
//!   control socket ([`Request::AppendSession`]), in the harnesses' activity format, the proof
//!   speaking that protocol itself as apparatus (staging). Each member's verdict is read as a
//!   person reads a Session: `vox room session ROOM SESSION --json`.
//! - Positive controls make each "none" mean something: carol reads a room message alice posts
//!   after the Session entries, so her node has synced past them; bob, after the downgrade, reads a
//!   room message alice posts after the later entries.
//!
//! ## The mutations that must turn it red
//! - **Release the drive key on read** (claim 1): `drive_holders` in
//!   `crates/vox-core/src/node/actor.rs` returns every trusted node. Carol's node opens alice's
//!   Session entries: red PRODUCT.
//! - **List retained Sessions without current drive** (claim 2): include all members in the
//!   visible author set in `session_projection/query.rs`. Bob's retained row survives withdrawal:
//!   red PRODUCT on the absence assertion.
//! - **Look up a hidden identifier** (claim 2): select exact ids among all members rather than
//!   visible authors. Direct/raw reads or actions differ from their unknown-id control:
//!   red PRODUCT.
//! - **Serve the owner's records to a member that lost drive** (claim 2): the holder check in
//!   `pending_upgrade/serve.rs` and the continuity range in `permitted_to`
//!   (`private_session/pending_upgrade.rs`) both cut. Alice serves bob his pre-downgrade ciphertext
//!   on his raw request at the position he saved: red PRODUCT. Either check alone still refuses
//!   him there.
//! - **A relay serves a regranted member what precedes his regrant** (claim 6): the continuity
//!   range in `permitted_to` always holds. Carol serves dave earlier step ciphertext on his raw
//!   request at the position he saved: red PRODUCT.
//! - **A Session's file served to any trusted member** (claim 3): `Witness::allowed` in
//!   `crates/vox-core/src/node/shares.rs` lets anyone in. Carol is served the file: red PRODUCT.
//! - **A driven file taken without checking drive** (claim 4): the DR-2 check in `drive` in
//!   `crates/vox-tui/src/host.rs` is removed. Carol's file lands on alice's node: red PRODUCT.
//! - **A driven file's size not checked** (claim 4): `short_of_space` is not asked in `drive`'s
//!   file arm in `crates/vox-tui/src/host.rs`. The petabyte is accepted: red PRODUCT.
//! - **No rotation on losing drive** (claim 2): `rotated` in `run_inner` of
//!   `crates/vox-core/src/node/channel/pending_session.rs` is never true. Bob's node still holds
//!   alice's current key: after the downgrade it still lists her Session and opens his earlier
//!   steps: red PRODUCT on the absence check.
//! - **Write an opening/end as ordinary room text** (#740): the read-only/revoked member's
//!   `vox room read --json` exposes that lifecycle record: red PRODUCT.
//! - **No lifecycle refresh on a new drive grant** (claim 6): Dave reads fresh chat but the
//!   ongoing Session is missing from `vox room sessions`: red PRODUCT.
//! - **Regrant treated as continuous permission** (claim 6): ignore the start of a recipient's
//!   grant in later generations in `private_permitted`. The author returns old ciphertext to
//!   Dave's raw request after regrant: red PRODUCT.
//! - **A skipped interval kept only after a removal** (claim 7): `let gap = self.gap &&
//!   restored;` in `pending_upgrade/page.rs`, as #1188 left it. The away member reads only the
//!   newest page of what was written while she was away: red PRODUCT.
//! - **A donor that serves a member below its grant floor** (claim 7): in `permitted_to`
//!   (`pending_upgrade.rs`) the iteration floor `header.iteration < iteration` is checked only
//!   when the recipient is the donor itself. Alice's node lists and serves dave, at her wire, the
//!   steps from before his grant: red PRODUCT, though dave's own node still shows him none.
#![cfg(unix)]

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/ports.rs"]
mod ports;
#[path = "../../vox-core/tests/support/raw_sync.rs"]
mod raw_sync;

#[path = "support/test_knobs.rs"]
mod test_knobs;

#[path = "support/typed.rs"]
mod typed;

#[path = "support/attach.rs"]
mod unlock_staging;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const ID_PASS: &str = "identity passphrase";
const ROOM_PASS: &str = "channel passphrase";
/// The harness session id alice's Session carries.
const SESSION: &str = "3f0c25bf-1d2e-4c5b-9a8f-session-proof";
/// How many entries alice's Session writes before, and after, bob's downgrade.
const ENTRIES: usize = 3;
const UNKNOWN_SESSION: &str = "unknown-session-privacy-control";
const PRIVACY_OCCURRENCE: &str = "privacy-proof-request-occurrence";

/// `vox` with none of the environment of whatever runs this proof: above all no `TMUX*` (a staged
/// hook inheriting the operator's tmux binds its session to the operator's own pane, and a drive is
/// typed there), `CLAUDE*`, `CODEX*`, `OPENCODE*` or `VOX_*`. Walked from the environment itself,
/// not a fixed list, so a variable a harness adds later is cleared too.
fn vox_cmd(data: &Path) -> Command {
    let mut cmd = Command::new(VOX);
    // A clean environment: every variable this process has is removed by name except this
    // whitelist of what any program needs, so nothing of a harness, a terminal or the operator's
    // own vox reaches it. By name, not `env_clear`: a keyring change is run through `typed`, which
    // copies a command's named variables and removals, and a removal made after `env_clear` is not
    // recorded as one.
    const PASS: [&str; 7] = [
        "HOME", "PATH", "TMPDIR", "USER", "LOGNAME", "LANG", "LC_ALL",
    ];
    for (k, _) in std::env::vars_os() {
        if !PASS.iter().any(|p| k == *p) {
            cmd.env_remove(&k);
        }
    }
    let home = data.join("home");
    std::fs::create_dir_all(&home).expect("APPARATUS: scratch HOME");
    cmd.env("HOME", home)
        .env("VOX_DATA_DIR", data)
        .env("VOX_CONFIG_DIR", data.join("cfg"))
        .env("VOX_TEST_KEYCHAIN", unlock_staging::keychain(data));
    // A daemon this starts never takes port 1080.
    cmd.env("VOX_PROXY", "127.0.0.1:0");
    // **Checked, not trusted**: every such variable in this process's environment is removed from
    // the child's, or nothing runs. A staged hook given a pane would bind a real terminal.
    let removed: std::collections::BTreeSet<_> = cmd
        .get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_owned())
        .collect();
    for (k, _) in std::env::vars_os() {
        let name = k.to_string_lossy();
        if (name.starts_with("TMUX") || name.starts_with("CLAUDE")) && !removed.contains(&k) {
            panic!("APPARATUS: {name} would reach a vox this proof starts; nothing is run");
        }
    }
    cmd
}

/// A child killed and reaped by its own PID when dropped — never by pattern.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Member {
    name: &'static str,
    data: PathBuf,
    pass: PathBuf,
    fp: String,
    _daemon: Option<Proc>,
}

impl Member {
    fn vox(&self, args: &[&str], stdin: Option<&str>) -> (bool, String, String) {
        self.vox_with(args, stdin, &[])
    }

    fn vox_with(
        &self,
        args: &[&str],
        stdin: Option<&str>,
        env: &[(&str, &str)],
    ) -> (bool, String, String) {
        let mut cmd = vox_cmd(&self.data);
        // A keyring change's passphrase is typed at a terminal, as a person types it (ADR-028
        // K-13): the passphrase file's first line, typed at the prompt.
        if typed::is_keyring_change(args) {
            cmd.args(args)
                .envs(env.iter().copied())
                .env("VOX_DATA_DIR", &self.data)
                .env("VOX_CONFIG_DIR", self.data.join("cfg"))
                .env_remove("VOX_ROOM")
                .env_remove("VOX_SESSION")
                .env_remove("VOX_ROOM_PASSPHRASE");
            let (ok, shown) = typed::keyring(&cmd);
            return (ok, shown.clone(), shown);
        }
        let mut child = cmd
            .args(args)
            .envs(env.iter().copied())
            .env("VOX_DATA_DIR", &self.data)
            .env("VOX_CONFIG_DIR", self.data.join("cfg"))
            .env_remove("VOX_ROOM")
            .env_remove("VOX_SESSION")
            .env_remove("VOX_ROOM_PASSPHRASE")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("APPARATUS: spawn vox");
        if let Some(text) = stdin {
            child
                .stdin
                .take()
                .expect("APPARATUS: vox's stdin")
                .write_all(text.as_bytes())
                .expect("APPARATUS (staging): vox exited without reading its stdin");
        }
        let out = child.wait_with_output().expect("APPARATUS: wait for vox");
        let r = (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        );
        eprintln!(
            "[receipt] <{}> vox {} -> {}\n  stdout: {}\n  stderr: {}",
            self.name,
            args.join(" "),
            r.0,
            r.1.trim(),
            r.2.trim()
        );
        r
    }

    fn reads(&self, room: &str, text: &str) -> bool {
        self.vox(&["room", "read", room], None).1.contains(text)
    }

    fn pass(&self) -> &str {
        self.pass.to_str().expect("APPARATUS: a UTF-8 temp path")
    }

    /// `vox trust add`, with drive when `drive`.
    fn trust(&self, other: &Member, drive: bool) {
        let mut args = vec![
            "trust",
            "add",
            &other.fp,
            "--name",
            other.name,
            "--identity-passphrase-file",
            self.pass(),
        ];
        if drive {
            args.push("--drive");
        }
        let (ok, o, e) = self.vox(&args, None);
        assert!(
            ok,
            "APPARATUS (staging): {} could not trust {}: {o}{e}",
            self.name, other.name
        );
    }

    /// The node's control socket, as the TUI and the app reach it.
    fn socket(&self, rt: &tokio::runtime::Runtime) -> IpcClient {
        let paths = vox_core::node::paths::Paths::resolve(
            "default",
            Some(&self.data),
            Some(&self.data.join("cfg")),
        )
        .expect("APPARATUS: resolve a data root's paths");
        rt.block_on(IpcClient::open_at(&NodeSocket::one_shot(
            paths.account().socket(),
            vox_core::node::paths::NodeName::parse("default").expect("APPARATUS: a node name"),
        )))
        .unwrap_or_else(|e| {
            panic!(
                "PRODUCT: {}'s node did not answer its socket: {e}",
                self.name
            )
        })
    }
}

fn member(tmp: &Path, name: &'static str, anchor: &str) -> Member {
    member_env(tmp, name, anchor, &[])
}

/// [`member`], its daemon started with `env` set too (a proof's test-only knobs).
fn member_env(tmp: &Path, name: &'static str, anchor: &str, env: &[(&str, &str)]) -> Member {
    let data = tmp.join(name);
    std::fs::create_dir_all(data.join("cfg")).expect("APPARATUS: create a staging dir");
    let pass = tmp.join(format!("{name}.pass"));
    std::fs::write(&pass, ID_PASS).expect("APPARATUS: write a staging file");
    let mut m = Member {
        name,
        data,
        pass,
        fp: String::new(),
        _daemon: None,
    };
    let (ok, out, err) = m.vox(&["id", "--identity-passphrase-file", m.pass()], None);
    assert!(ok, "APPARATUS (staging): {name}: vox id: {err}");
    m.fp = out.trim().to_owned();
    assert_eq!(
        m.fp.len(),
        52,
        "PRODUCT: `vox id` printed no 52-character fingerprint for {name}: {:?}",
        m.fp
    );
    let err = std::fs::File::create(tmp.join(format!("{name}.daemon.err")))
        .expect("APPARATUS: create a log file");
    let child = vox_cmd(&m.data)
        .args(["daemon", "--listen", "127.0.0.1:0", "--anchor", anchor])
        .arg("--passphrase-file")
        .arg(&m.pass)
        .envs(env.iter().copied())
        .env("VOX_DATA_DIR", &m.data)
        .env("VOX_CONFIG_DIR", m.data.join("cfg"))
        .env_remove("VOX_ROOM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("APPARATUS: spawn vox daemon");
    m._daemon = Some(Proc(child));
    let deadline = Instant::now() + Duration::from_secs(90);
    while !m.vox(&["room", "list"], None).0 {
        assert!(
            Instant::now() < deadline,
            "APPARATUS (staging): {name}'s daemon never answered"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    m
}

fn anchor(tmp: &Path) -> (Proc, String) {
    let dir = tmp.join("anchor");
    std::fs::create_dir_all(dir.join("cfg")).expect("APPARATUS: create a staging dir");
    let out = tmp.join("anchor.out");
    let p = Proc(
        vox_cmd(&dir)
            .args(["node", "--listen", "127.0.0.1:0"])
            .env("VOX_DATA_DIR", &dir)
            .env("VOX_CONFIG_DIR", dir.join("cfg"))
            .stdout(Stdio::from(
                std::fs::File::create(&out).expect("APPARATUS: create a log file"),
            ))
            .stderr(Stdio::null())
            .spawn()
            .expect("APPARATUS: spawn vox node"),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        if let Some(spec) = text
            .split_whitespace()
            .find(|w| w.contains("@/ip4/127.0.0.1/udp/"))
        {
            return (p, spec.to_owned());
        }
        assert!(
            Instant::now() < deadline,
            "APPARATUS (staging): the anchor never printed its spec"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Keep `author` posting fresh `tag n` lines until `reader` renders one. Returns whether it did.
fn posts_until_read(author: &Member, reader: &Member, room: &str, tag: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut n = 0u32;
    while Instant::now() < deadline {
        n += 1;
        let (ok, _, e) = author.vox(&["room", "post", room, &format!("{tag} {n}")], None);
        assert!(
            ok,
            "PRODUCT: `vox room post` failed for {}: {e}",
            author.name
        );
        std::thread::sleep(Duration::from_secs(1));
        if reader.reads(room, &format!("{tag} ")) {
            return true;
        }
    }
    false
}

fn until(within: Duration, ok: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// The id `vox room list` prints for the room named `name`.
fn room_id(m: &Member, name: &str) -> String {
    let (ok, list, e) = m.vox(&["room", "list"], None);
    assert!(ok, "APPARATUS (staging): {}'s room list: {e}", m.name);
    list.lines()
        .find(|l| l.split_whitespace().any(|w| w == name))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| {
            panic!(
                "APPARATUS (staging): {name} is not in {}'s list: {list}",
                m.name
            )
        })
        .to_owned()
}

/// The room's whole id on `m`'s node, from the short one `vox room list` prints.
fn channel_id(rt: &tokio::runtime::Runtime, m: &Member, short: &str) -> [u8; 32] {
    match rt.block_on(m.socket(rt).rooms()) {
        Ok(Frame::Rooms { rooms }) => rooms
            .iter()
            .map(|(id, ..)| *id)
            .find(|id| vox_core::node::link::b32_encode(id).starts_with(short))
            .unwrap_or_else(|| panic!("APPARATUS (staging): the room is not on {}'s node", m.name)),
        other => panic!("APPARATUS (staging): {}'s rooms: {other:?}", m.name),
    }
}

/// Whether `m`'s `vox room sessions --json` lists alice's Session as one it can drive; `None` if
/// it does not list it.
fn can_drive(m: &Member, room: &str) -> Option<bool> {
    session_row(m, room).map(|v| {
        v["can_drive"]
            .as_bool()
            .unwrap_or_else(|| panic!("PRODUCT: Session listing omitted drive: {v}"))
    })
}

/// The row `m`'s `vox room sessions --json` prints for alice's Session; `None` if it does not
/// list it.
fn session_row(m: &Member, room: &str) -> Option<serde_json::Value> {
    let (ok, out, err) = m.vox(&["room", "sessions", room, "--json"], None);
    assert!(ok, "PRODUCT: Session listing failed: {out}{err}");
    out.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("PRODUCT: malformed Session listing: {line}; {e}"))
        })
        .find(|v| v["id"] == SESSION)
}

/// Private Session ids are never public routing aliases, even with Drive. The node and its
/// explicitly announced public participant remain addressable without Drive.
fn session_target(member: &Member, owner: &Member, room: &str, public_target: &str) {
    let target = format!("{}/{SESSION}", owner.fp);
    let (ok, out, err) = member.vox(
        &[
            "room",
            "post",
            room,
            "--to",
            &target,
            "session-target-proof",
        ],
        None,
    );
    let unknown = format!("{}/{UNKNOWN_SESSION}", owner.fp);
    let control = member.vox(
        &[
            "room",
            "post",
            room,
            "--to",
            &unknown,
            "session-target-proof",
        ],
        None,
    );
    assert!(
        !ok && !control.0 && err.contains("unknown public participant in this room"),
        "PRODUCT: private and unknown Session ids must both be unknown public targets: {out}{err}; {control:?}"
    );
    assert_eq!(
        (
            out.replace(SESSION, "<session>"),
            err.replace(SESSION, "<session>")
        ),
        (
            control.1.replace(UNKNOWN_SESSION, "<session>"),
            control.2.replace(UNKNOWN_SESSION, "<session>"),
        ),
        "PRODUCT: private Session target differs from the unknown-id control"
    );
    let (ok, out, err) = member.vox(
        &["room", "post", room, "--to", &owner.fp, "node-target-proof"],
        None,
    );
    assert!(
        ok,
        "PRODUCT: member could not address the node independently of Drive: {out}{err}"
    );
    assert!(
        until(Duration::from_secs(60), || {
            member.vox(
                &[
                    "room",
                    "post",
                    room,
                    "--to",
                    public_target,
                    "public-participant-target-proof",
                ],
                None,
            ).0
        }),
        "PRODUCT: {} could not address {public_target}, the explicitly participating public handle, independently of Drive",
        member.name
    );
}

/// Withdrawal hides even retained metadata. Each private query/action is compared with the
/// same command under an unknown id; only the supplied id's diagnostic echo is normalized.
#[allow(clippy::too_many_arguments)] // One real-binary privacy journey carries its matching unknown and positive controls.
fn hidden_like_unknown(
    rt: &tokio::runtime::Runtime,
    member: &Member,
    owner: &Member,
    channel: [u8; 32],
    room: &str,
    when: &str,
    file: &Path,
    positive: Option<(&Member, &str)>,
) {
    if let Some((driver, text)) = positive {
        assert!(
            until(Duration::from_secs(60), || {
                can_drive(driver, room) == Some(true)
                    && opened(driver, room).iter().any(|line| line == text)
            }),
            "PRODUCT: {when}, the independent current driver lost the positive-control content"
        );
    }
    assert_eq!(
        can_drive(owner, room),
        Some(true),
        "PRODUCT: {when}, the authorized owner lost the positive-control Session"
    );
    let (ok, positive, err) = owner.vox(&["room", "session", room, SESSION, "--json"], None);
    assert!(
        ok && positive.contains(PRIVACY_OCCURRENCE),
        "PRODUCT: {when}, the authorized owner lost the same private request occurrence: {positive}{err}"
    );
    assert!(
        session_row(member, room).is_none(),
        "PRODUCT: {when}, {} still lists Alice's hidden Session",
        member.name
    );
    // Bypass CLI selection too: the daemon's exact-id APIs must themselves hide the row,
    // both with an explicit author and with room-wide exact-id selection.
    let author = vox_core::node::link::b32_decode(&owner.fp, "fingerprint")
        .expect("APPARATUS: staged owner's fingerprint");
    for session in [SESSION, UNKNOWN_SESSION] {
        for request in [
            Request::SessionLookup {
                channel_id: channel,
                node: author,
                id: session.to_owned(),
            },
            Request::SessionSelectExact {
                channel_id: channel,
                node: Some(author),
                id: session.to_owned(),
            },
            Request::SessionSelectExact {
                channel_id: channel,
                node: None,
                id: session.to_owned(),
            },
        ] {
            match rt.block_on(member.socket(rt).request(&request)) {
                Ok(Frame::SessionsPage {
                    sessions,
                    summaries,
                    more: false,
                    ..
                }) if sessions.is_empty() && summaries.is_empty() => {}
                other => panic!(
                    "PRODUCT: {when}, {}'s exact-id daemon query disclosed {session:?}: {other:?}",
                    member.name
                ),
            }
        }
    }
    let file = file.to_str().expect("APPARATUS: UTF-8 staged file path");
    for options in [
        vec!["--json"],
        vec!["--raw", "--json"],
        vec!["--say", "must not reach a hidden Session"],
        vec!["--interrupt"],
        vec!["--stop"],
        vec!["--slash", "/compact"],
        vec!["--file", file, "--note", "must not reach a hidden Session"],
        vec!["--approve", "privacy-approval", PRIVACY_OCCURRENCE],
        vec![
            "--reject",
            "privacy-approval",
            PRIVACY_OCCURRENCE,
            "not now",
        ],
        vec![
            "--answer",
            "privacy-question",
            PRIVACY_OCCURRENCE,
            "choice=blue",
        ],
    ] {
        let query = |session| {
            let mut args = vec!["room", "session", room, session];
            args.extend(options.iter().copied());
            let output = vox_cmd(&member.data)
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .expect("APPARATUS: run private-query comparison");
            (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };
        let hidden = query(SESSION);
        let unknown = query(UNKNOWN_SESSION);
        assert!(
            hidden.0.is_some_and(|code| code != 0)
                && unknown.0.is_some_and(|code| code != 0)
                && unknown.2.contains("no Session in this room is named"),
            "PRODUCT: {when}, {}'s {options:?} must give the unknown-id answer: \
             hidden {hidden:?}; unknown {unknown:?}",
            member.name
        );
        assert_eq!(
            (
                hidden.0,
                hidden.1.replace(SESSION, "<session>"),
                hidden.2.replace(SESSION, "<session>"),
            ),
            (
                unknown.0,
                unknown.1.replace(UNKNOWN_SESSION, "<session>"),
                unknown.2.replace(UNKNOWN_SESSION, "<session>"),
            ),
            "PRODUCT: {when}, {}'s {options:?} disclosed hidden Session existence",
            member.name
        );
    }
}

/// One reply of alice's Session, in the harnesses' activity format.
fn reply(seq: usize, text: &str) -> String {
    serde_json::json!({ "v": 1, "session": SESSION, "kind": "reply", "seq": seq, "text": text })
        .to_string()
}

/// The replies of alice's Session that `m` reads, as `vox room session --json` gives them: what
/// each line says after "reply: ". A member that can open none is told no Session answers.
fn opened(m: &Member, room: &str) -> Vec<String> {
    let (_, out, _) = m.vox(&["room", "session", room, SESSION, "--json"], None);
    out.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["kind"] == "reply")
        .filter_map(|v| {
            v["line"]
                .as_str()
                .and_then(|l| l.strip_prefix("reply: "))
                .map(str::to_owned)
        })
        .collect()
}

/// The file `name` in `m`'s files directory for the room, if it has landed (ADR-028 F-4).
fn landed(m: &Member, room: &[u8; 32], name: &str) -> Option<Vec<u8>> {
    let dir = m
        .data
        .join("nodes")
        .join("default")
        .join("files")
        .join(vox_core::node::link::b32_encode(room));
    std::fs::read(dir.join(name)).ok()
}

/// Ask `m`'s node to forward to `host`'s service `tag` and GET it: the HTTP status line it
/// answers, or why there was no answer.
fn fetch_as(
    rt: &tokio::runtime::Runtime,
    m: &Member,
    room: [u8; 32],
    host: [u8; 32],
    tag: &str,
) -> Result<String, String> {
    use std::io::{Read as _, Write as _};
    // The forward lives as long as the connection that asked for it: held until the fetch ends.
    let mut client = m.socket(rt);
    let bound = match rt.block_on(client.request(&Request::Forward {
        channel_id: room,
        host,
        service_tag: tag.to_owned(),
        local: "127.0.0.1:0".into(),
    })) {
        Ok(Frame::Bound { local }) => local,
        other => return Err(format!("no forward: {other:?}")),
    };
    let mut s = std::net::TcpStream::connect(&bound).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    s.write_all(b"GET / HTTP/1.1\r\nHost: share\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("send: {e}"))?;
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    drop(client);
    let head = String::from_utf8_lossy(&got);
    Ok(head.lines().next().unwrap_or_default().to_owned())
}

#[test]
#[ignore = "an anchor and four daemons with production Argon2id; CI runs it in release"]
fn a_session_is_read_only_by_members_with_drive_and_a_downgrade_changes_its_key() {
    watchdog::arm();
    let tmp = tempfile::tempdir().expect("APPARATUS: a tempdir");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: a runtime");
    let (_anchor, spec) = anchor(tmp.path());
    let alice = member(tmp.path(), "alice", &spec);
    let mut bob = member(tmp.path(), "bob", &spec);
    let mut carol = member(tmp.path(), "carol", &spec);

    // ---- one room; alice trusts bob with drive and carol with read; they trust her back ----
    let (ok, _, e) = alice.vox(
        &["room", "create", "--passphrase-file", "-", "--name", "repo"],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(ok, "APPARATUS (staging): vox room create failed: {e}");
    let room = room_id(&alice, "repo");
    let (ok, link, e) = alice.vox(&["room", "link", &room], None);
    assert!(ok, "APPARATUS (staging): vox room link failed: {e}");
    for m in [&bob, &carol] {
        let (ok, o, e) = m.vox(
            &["room", "join", "--passphrase-file", "-", link.trim()],
            Some(&format!("{ROOM_PASS}\n")),
        );
        assert!(ok, "PRODUCT: `vox room join` failed for {}: {o}{e}", m.name);
    }
    alice.trust(&bob, true);
    alice.trust(&carol, false);
    bob.trust(&alice, false);
    carol.trust(&alice, false);
    assert!(
        posts_until_read(&alice, &bob, &room, "READY-BOB")
            && posts_until_read(&alice, &carol, &room, "READY-CAROL"),
        "APPARATUS (staging): bob and carol never read alice's room messages"
    );
    let id = channel_id(&rt, &alice, &room);
    // Alice is at her session: its hook opens its Session in the room.
    let (ok, o, e) = alice.vox_with(
        &["agent", "hook", "--node", "default", "--room", &room],
        Some(&format!(
            r#"{{"session_id":"{SESSION}","hook_event_name":"UserPromptSubmit","cwd":"/tmp","transcript_path":"/tmp/t.jsonl","prompt":"go"}}"#
        )),
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
    );
    assert!(ok, "APPARATUS (staging): alice's hook failed: {o}{e}");

    // ---- claim 1: alice's Session writes entries; bob opens them, carol none ----
    let before: Vec<String> = (1..=ENTRIES)
        .map(|n| format!("BEFORE-DOWNGRADE {n}"))
        .collect();
    for (n, text) in before.iter().enumerate() {
        match rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
            channel_id: id,
            session_id: SESSION.to_owned(),
            body: reply(n + 1, text),
        })) {
            Ok(Frame::Appended { .. }) => {}
            other => panic!("PRODUCT: alice's node refused a Session entry: {other:?}"),
        }
    }
    let bob_read = until(Duration::from_secs(120), || opened(&bob, &room) == before);
    // A delivered ordinary message is the positive control. Private Session steps are no
    // longer room-log entries, so a count of public entries cannot stage their delivery.
    let carol_synced = posts_until_read(&alice, &carol, &room, "AFTER-ENTRIES");
    let carol_opened = opened(&carol, &room);
    let bob_lists = until(Duration::from_secs(60), || {
        can_drive(&bob, &room) == Some(true)
    });
    let carol_lists = can_drive(&carol, &room);
    let timeline_bob = bob.vox(&["room", "read", &room], None).1;
    let timeline_carol = carol.vox(&["room", "read", &room], None).1;
    eprintln!(
        "[proof] claim 1: bob opened {:?}; carol reads later chat: {carol_synced}, opened {carol_opened:?}",
        opened(&bob, &room)
    );
    assert!(
        carol_synced,
        "PRODUCT: read-only Carol did not receive ordinary chat after Alice wrote private Session steps"
    );
    assert!(
        bob_read,
        "PRODUCT: bob, whom alice trusts with drive, must open every entry of her Session: he \
         opened {:?}",
        opened(&bob, &room)
    );
    assert!(
        carol_opened.is_empty(),
        "PRODUCT: carol, whom alice trusts with read only, must open none of her Session's \
         entries: she opened {carol_opened:?}"
    );
    assert!(
        bob_lists && carol_lists.is_none(),
        "PRODUCT: `vox room sessions --json` must list alice's Session with can_drive true for bob \
         and no new Session for read-only carol: bob {:?}, carol {carol_lists:?}",
        can_drive(&bob, &room)
    );
    assert!(
        !timeline_bob.contains("BEFORE-DOWNGRADE") && !timeline_carol.contains("BEFORE-DOWNGRADE"),
        "PRODUCT: Session activity must not show in the room's timeline (SC-4): bob's read: \
         {timeline_bob}\ncarol's read: {timeline_carol}"
    );
    assert_no_lifecycle(&carol, &room, SESSION);
    private_wire_refused(&mut carol, &[&alice, &bob], id, &spec);
    assert_no_lifecycle(&carol, &room, SESSION);
    assert_eq!(
        can_drive(&carol, &room),
        None,
        "PRODUCT: read-only member reopened sealed lifecycle metadata from its own data root"
    );

    assert_eq!(
        can_drive(&alice, &room),
        Some(true),
        "PRODUCT: the owner must still discover its own Session without a remote drive grant"
    );
    // A private hook is not public participation. Alice deliberately speaks as this Session;
    // use the opaque participant handle the shipped post receipt actually returns.
    let (ok, out, err) = alice.vox(
        &[
            "room",
            "post",
            &room,
            "--session",
            SESSION,
            "--json",
            "public-participant-routing-proof",
        ],
        None,
    );
    assert!(
        ok,
        "PRODUCT: Alice could not participate publicly from her Session: {out}{err}"
    );
    let receipt: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("PRODUCT: public post receipt is not JSON: {out}; {e}"));
    let handle = receipt["session"]
        .as_str()
        .expect("PRODUCT: public post receipt omitted its participant handle");
    assert!(
        handle.starts_with("ph-") && handle != SESSION,
        "PRODUCT: public participation must carry an opaque handle, not its private Session id: {receipt}"
    );
    let public_target = format!("{}/{handle}", alice.fp);
    session_target(&bob, &alice, &room, &public_target);
    session_target(&carol, &alice, &room, &public_target);

    // ---- claim 3: alice's session sends a file out of its Session; it reaches bob alone ----
    let file = tmp.path().join("for-drive.bin");
    let bytes: Vec<u8> = (0..120_000u32).map(|i| (i * 31 % 251) as u8).collect();
    std::fs::write(&file, &bytes).expect("APPARATUS: write the file to send");
    let (ok, o, e) = alice.vox_with(
        &[
            "agent",
            "send",
            file.to_str().expect("APPARATUS: a UTF-8 temp path"),
            "--note",
            "the numbers",
            "--node",
            "default",
            "--session",
            SESSION,
        ],
        None,
        &[],
    );
    assert!(ok, "PRODUCT: `vox agent send` failed: {o}{e}");
    let bob_got = until(Duration::from_secs(120), || {
        landed(&bob, &id, "for-drive.bin").as_deref() == Some(&bytes[..])
    });
    // The tag, as a member with drive reads it in the Session: what an attacker would be handed.
    let tag = match rt.block_on(
        bob.socket(&rt)
            .request(&Request::SessionEntries { channel_id: id }),
    ) {
        Ok(Frame::SessionEntries { rows }) => rows
            .iter()
            .filter_map(|r| serde_json::from_str::<serde_json::Value>(&r.body).ok())
            .find(|v| v["kind"] == "file" && v["name"] == "for-drive.bin")
            .and_then(|v| v["tag"].as_str().map(str::to_owned))
            .unwrap_or_default(),
        other => panic!("APPARATUS: bob's Session entries: {other:?}"),
    };
    // Five seconds more for carol's node, as long as bob's had.
    std::thread::sleep(Duration::from_secs(5));
    let carol_landed = landed(&carol, &id, "for-drive.bin").is_some();
    let alice_fp: [u8; 32] = vox_core::node::link::b32_decode(&alice.fp, "alice")
        .expect("APPARATUS: alice's fingerprint");
    let carol_fetch = if tag.is_empty() {
        Err("no tag".to_owned())
    } else {
        fetch_as(&rt, &carol, id, alice_fp, &tag)
    };
    eprintln!(
        "[proof] claim 3: bob pulled it: {bob_got}; carol's node pulled it: {carol_landed}; \
         carol asking by tag {tag:?}: {carol_fetch:?}"
    );
    assert!(
        bob_got,
        "PRODUCT: bob, whom alice trusts with drive, must pull the file her session sent out of its \
         Session, byte for byte"
    );
    assert!(
        !tag.is_empty(),
        "PRODUCT: bob's Session must carry the file's entry with its tag"
    );
    assert!(
        !carol_landed,
        "PRODUCT: carol, read only, must not get a file sent out of alice's Session"
    );
    let status = carol_fetch.unwrap_or_else(|e| {
        panic!("CANNOT MEASURE (apparatus): carol's forward to alice's share was not made: {e}")
    });
    assert!(
        status.contains("403"),
        "PRODUCT: alice's node must refuse carol the Session's file though she asks by its tag: it \
         answered {status:?}"
    );

    // ---- claim 4: bob drives a file into alice's Session; carol, read only, cannot ----
    let into = tmp.path().join("for-session.bin");
    let into_bytes: Vec<u8> = (0..90_000u32).map(|i| (i * 17 % 241) as u8).collect();
    std::fs::write(&into, &into_bytes).expect("APPARATUS: write the file to drive in");
    let (bob_ok, bob_said, bob_err) = bob.vox(
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--file",
            into.to_str().expect("APPARATUS: a UTF-8 temp path"),
            "--note",
            "for your review",
        ],
        None,
    );
    let alice_got = until(Duration::from_secs(120), || {
        landed(&alice, &id, "for-session.bin").as_deref() == Some(&into_bytes[..])
    });
    let came_in = until(Duration::from_secs(60), || {
        let (_, out, _) = bob.vox(&["room", "session", &room, SESSION, "--json"], None);
        out.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|v| {
                v["kind"] == "file"
                    && v["line"]
                        .as_str()
                        .is_some_and(|l| l.starts_with("file to ") && l.contains("for-session.bin"))
            })
    });
    let carol_file = tmp.path().join("from-carol.bin");
    std::fs::write(&carol_file, b"carol has read only").expect("APPARATUS: write carol's file");
    let (carol_ok, carol_said, carol_err) = carol.vox(
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--file",
            carol_file.to_str().expect("APPARATUS: a UTF-8 temp path"),
        ],
        None,
    );
    // As long as alice's node took to land bob's, and five seconds more.
    std::thread::sleep(Duration::from_secs(5));
    let carol_landed_at_alice = landed(&alice, &id, "from-carol.bin").is_some();
    eprintln!(
        "[proof] claim 4: bob's --file: {bob_ok} {bob_said}{bob_err}; it landed at alice: \
         {alice_got}; bob's Session shows it come in: {came_in}; carol's --file: {carol_ok} \
         {carol_said}{carol_err}; hers landed at alice: {carol_landed_at_alice}"
    );
    assert!(
        bob_ok && bob_said.contains("pulling"),
        "PRODUCT: bob, whom alice trusts with drive, must have his file accepted: {bob_said}{bob_err}"
    );
    assert!(
        alice_got,
        "PRODUCT: the file bob drove into alice's Session must land on her node, byte for byte"
    );
    assert!(
        came_in,
        "PRODUCT: alice's Session must show the file come in, as bob reads it"
    );
    // A petabyte, named by bob's node as an attacker would: never accepted.
    let alice_fp_for_drive: [u8; 32] = vox_core::node::link::b32_decode(&alice.fp, "alice")
        .expect("APPARATUS: alice's fingerprint");
    let bob_at = {
        let paths = vox_core::node::paths::Paths::resolve(
            "default",
            Some(&bob.data),
            Some(&bob.data.join("cfg")),
        )
        .expect("APPARATUS: bob's paths");
        NodeSocket::one_shot(
            paths.account().socket(),
            vox_core::node::paths::NodeName::parse("default").expect("APPARATUS: a node name"),
        )
    };
    let huge = rt.block_on(vox_core::node::drive_input::send(
        &bob_at,
        id,
        alice_fp_for_drive,
        &vox_agentcomms::drive::Request {
            reconcile: false,
            v: 1,
            session: SESSION.to_owned(),
            operation: None,
            action: vox_agentcomms::drive::Action::File {
                name: "huge.bin".into(),
                size: 1_000_000_000_000_000,
                sha256: "0".repeat(64),
                tag: "file-0000000000000000-0000000000000000".into(),
                note: None,
            },
        },
    ));
    eprintln!("[proof] claim 4: a petabyte offered: {huge:?}");
    let huge = huge.unwrap_or_else(|e| {
        panic!("CANNOT MEASURE (apparatus): bob's crafted drive request got no answer: {e:?}")
    });
    assert!(
        !huge.ok && huge.said.contains("not enough free disk on"),
        "PRODUCT: a file past alice's disk reserve must be refused when it is offered: she \
         answered {huge:?}"
    );
    assert!(
        !carol_ok && !carol_landed_at_alice,
        "PRODUCT: carol, read only, must be refused a file into alice's Session, and none of hers \
         may land: she was told {carol_said}{carol_err}"
    );

    // ---- claim 2: alice downgrades bob to read; her Session's later entries are not his ----
    // Real private requests establish a visible occurrence before withdrawal. The denied
    // action probes below name those same requests, never parser-invalid placeholders.
    for (kind, reference) in [
        ("approval", "privacy-approval"),
        ("question", "privacy-question"),
    ] {
        append_body(
            &rt,
            &alice,
            id,
            SESSION,
            serde_json::json!({
                "v": 1, "session": SESSION, "kind": kind, "ref": reference,
                "occurrence": PRIVACY_OCCURRENCE, "tool": "Bash", "summary": "privacy control",
                "input": "true", "questions": [{"question": "Choose", "header": "choice",
                    "options": [{"label": "blue", "description": "blue"}]}],
            }),
        );
    }
    assert!(
        until(Duration::from_secs(60), || {
            let (ok, out, _) = bob.vox(&["room", "session", &room, SESSION, "--json"], None);
            ok && out
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .filter(|line| line["occurrence"] == PRIVACY_OCCURRENCE && line["waiting"] == true)
                .count()
                == 2
        }),
        "PRODUCT: current driver did not read both private request occurrences before withdrawal"
    );
    assert!(
        session_row(&bob, &room).is_some(),
        "PRODUCT: current driver lost the visible Session before withdrawal"
    );
    let (ok, o, e) = alice.vox(
        &[
            "trust",
            "read",
            &bob.fp,
            "--identity-passphrase-file",
            alice.pass(),
        ],
        None,
    );
    assert!(ok, "PRODUCT: `vox trust read` of bob failed: {o}{e}");
    let after: Vec<String> = (1..=ENTRIES)
        .map(|n| format!("AFTER-DOWNGRADE {n}"))
        .collect();
    for (n, text) in after.iter().enumerate() {
        match rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
            channel_id: id,
            session_id: SESSION.to_owned(),
            body: reply(ENTRIES + n + 1, text),
        })) {
            Ok(Frame::Appended { .. }) => {}
            other => panic!("PRODUCT: alice's node refused a Session entry: {other:?}"),
        }
    }
    // Bob's control: he still reads alice's room messages, posted after those entries.
    let bob_synced = posts_until_read(&alice, &bob, &room, "AFTER-DOWNGRADE-CONTROL");
    // Ten seconds more for anything still on its way.
    std::thread::sleep(Duration::from_secs(10));
    let bob_now = opened(&bob, &room);
    let bob_timeline = bob.vox(&["room", "read", &room], None).1;
    eprintln!(
        "[proof] claim 2: bob synced past the later entries: {bob_synced}; opened {bob_now:?}"
    );
    assert!(
        bob_synced,
        "APPARATUS (staging): bob never read alice's room message after the later Session entries, \
         so his opening none of them would say nothing"
    );
    assert!(
        after.iter().all(|a| !bob_now.contains(a)),
        "PRODUCT: after alice downgraded bob to read, he must open none of the Session entries \
         written afterwards: he opened {bob_now:?}"
    );
    hidden_like_unknown(
        &rt,
        &bob,
        &alice,
        id,
        &room,
        "after the downgrade",
        &file,
        None,
    );
    let (ok, shown, err) = alice.vox(&["room", "session", &room, SESSION, "--json"], None);
    assert!(
        ok && shown.contains(PRIVACY_OCCURRENCE),
        "PRODUCT: the authorized owner lost the same request occurrence at the withdrawal heads: {shown}{err}"
    );
    assert!(
        before
            .iter()
            .chain(after.iter())
            .all(|step| !bob_timeline.contains(step.as_str())),
        "PRODUCT: Session activity must not show in bob's room timeline (SC-4): {bob_timeline}"
    );
    assert_no_lifecycle(&bob, &room, SESSION);

    session_target(&bob, &alice, &room, &public_target);
    assert_eq!(
        can_drive(&alice, &room),
        Some(true),
        "PRODUCT: revoking a peer must not hide the owner's own Session"
    );

    // ---- claim 5: one Drive grant makes fresh Session steps readable in both rooms ----
    let (ok, _, e) = alice.vox(
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "second",
        ],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(
        ok,
        "APPARATUS (staging): the second vox room create failed: {e}"
    );
    let room2 = room_id(&alice, "second");
    let (ok, link2, e) = alice.vox(&["room", "link", &room2], None);
    assert!(
        ok,
        "APPARATUS (staging): vox room link of the second room failed: {e}"
    );
    let (ok, o, e) = carol.vox(
        &["room", "join", "--passphrase-file", "-", link2.trim()],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(
        ok,
        "PRODUCT: carol's `vox room join` of the second room failed: {o}{e}"
    );
    assert!(
        posts_until_read(&alice, &carol, &room2, "READY-CAROL-SECOND"),
        "APPARATUS (staging): carol never read alice's messages in the second room"
    );
    // A Session of alice's in the second room too, with an entry: her drive key there.
    let session2 = format!("{SESSION}-second");
    let id2 = channel_id(&rt, &alice, &room2);
    let (ok, o, e) = alice.vox_with(
        &["agent", "hook", "--node", "default", "--room", &room2],
        Some(&format!(
            r#"{{"session_id":"{session2}","hook_event_name":"UserPromptSubmit","cwd":"/tmp","transcript_path":"/tmp/t.jsonl","prompt":"go"}}"#
        )),
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
    );
    assert!(
        ok,
        "APPARATUS (staging): alice's hook in the second room failed: {o}{e}"
    );
    let body = serde_json::json!({
        "v": 1, "session": session2, "kind": "reply", "seq": 1, "text": "SECOND-ROOM 1"
    })
    .to_string();
    match rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
        channel_id: id2,
        session_id: session2.clone(),
        body,
    })) {
        Ok(Frame::Appended { .. }) => {}
        other => {
            panic!("PRODUCT: alice's node refused a Session entry in the second room: {other:?}")
        }
    }
    let (ok, o, e) = alice.vox(
        &[
            "trust",
            "drive",
            &carol.fp,
            "--identity-passphrase-file",
            alice.pass(),
        ],
        None,
    );
    assert!(ok, "PRODUCT: `vox trust drive` of carol failed: {o}{e}");
    let second_fresh = "SECOND-ROOM AFTER DRIVE GRANT";
    let body = serde_json::json!({
        "v": 1, "session": session2, "kind": "reply", "seq": 2, "text": second_fresh
    })
    .to_string();
    assert!(
        matches!(
            rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
                channel_id: id2,
                session_id: session2.clone(),
                body,
            })),
            Ok(Frame::Appended { .. })
        ),
        "PRODUCT: owner could not append the fresh second-room Session step"
    );
    let second_said = std::cell::RefCell::new((false, String::new(), String::new()));
    let second_readable = until(Duration::from_secs(60), || {
        let result = carol.vox(&["room", "session", &room2, &session2, "--json"], None);
        let readable = result.0 && result.1.contains(second_fresh);
        *second_said.borrow_mut() = result;
        readable
    });
    let second_said = second_said.into_inner();
    if !second_readable {
        let retained = tmp.keep();
        panic!(
            "PRODUCT: one Drive grant did not make the second room's fresh Session step readable: \
             {:?}; retained journey: {}",
            second_said,
            retained.display()
        );
    }
    assert!(
        !second_said.1.contains("SECOND-ROOM 1"),
        "PRODUCT: the late Drive grant backfilled the second room's pre-grant Session step: {}",
        second_said.1
    );
    eprintln!("[proof] one Drive grant: Carol reads the second room's fresh Session step, not its pre-grant step");
    // Carol's later grant discovers the already-open Session, without earlier step backfill.
    let late = "AFTER-LATE-DRIVE-GRANT";
    assert!(
        matches!(
            rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
                channel_id: id,
                session_id: SESSION.to_owned(),
                body: reply(100, late),
            })),
            Ok(Frame::Appended { .. })
        ),
        "PRODUCT: owner could not append after Carol's late drive grant"
    );
    assert!(
        until(Duration::from_secs(60), || opened(&carol, &room) == [late]),
        "PRODUCT: newly drive-enabled Carol must read only the post-grant step; got {:?}",
        opened(&carol, &room)
    );
    assert_eq!(
        can_drive(&carol, &room),
        Some(true),
        "PRODUCT: Carol's late grant did not make the ongoing Session driveable"
    );
    // Carol demonstrably holds the new ciphertext now. Bob cannot get it from her or its owner.
    private_wire_refused(&mut bob, &[&alice, &carol], id, &spec);
    hidden_like_unknown(
        &rt,
        &bob,
        &alice,
        id,
        &room,
        "after his restart",
        &file,
        Some((&carol, late)),
    );
    session_target(&bob, &alice, &room, &public_target);

    // A fourth member joins the already-running Session with drive. Its room admission and
    // later regrant each begin a new readable interval; neither releases earlier ciphertext.
    let mut dave = member(tmp.path(), "dave", &spec);
    alice.trust(&dave, true);
    dave.trust(&alice, false);
    carol.trust(&dave, false);
    dave.trust(&carol, false);
    let (ok, o, e) = dave.vox(
        &["room", "join", "--passphrase-file", "-", link.trim()],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(
        ok,
        "PRODUCT: drive-enabled late member could not join: {o}{e}"
    );
    assert!(
        posts_until_read(&alice, &dave, &room, "READY-LATE-MEMBER"),
        "APPARATUS: late member never read its ordinary control post"
    );
    assert!(
        until(Duration::from_secs(60), || can_drive(&dave, &room)
            == Some(true)),
        "PRODUCT: late member with drive did not discover the ongoing Session"
    );
    private_wire_refused(&mut dave, &[&alice, &carol], id, &spec);
    assert!(
        opened(&dave, &room).is_empty(),
        "PRODUCT: late member read pre-admission Session history"
    );

    let append = |seq, text: &str| {
        assert!(
            matches!(
                rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
                    channel_id: id,
                    session_id: SESSION.to_owned(),
                    body: reply(seq, text),
                })),
                Ok(Frame::Appended { .. })
            ),
            "PRODUCT: owner could not append {text}"
        );
    };
    let joined = "AFTER-LATE-ROOM-JOIN";
    append(101, joined);
    assert!(
        until(Duration::from_secs(60), || opened(&dave, &room) == [joined]),
        "PRODUCT: late member must read only its post-admission step; got {:?}",
        opened(&dave, &room)
    );
    assert!(
        session_row(&dave, &room).is_some(),
        "PRODUCT: dave, whom alice trusts with drive, does not list her Session"
    );
    let dave_opening_before = listed_opening(&rt, &dave, id)
        .expect("PRODUCT: dave, whom alice trusts with drive, has no opening of her Session");
    let (ok, o, e) = alice.vox(
        &[
            "trust",
            "read",
            &dave.fp,
            "--identity-passphrase-file",
            alice.pass(),
        ],
        None,
    );
    assert!(
        ok,
        "PRODUCT: owner could not revoke late member's drive: {o}{e}"
    );
    let absent = "WHILE-LATE-MEMBER-REVOKED";
    append(102, absent);
    if !until(Duration::from_secs(60), || {
        opened(&carol, &room) == [late, joined, absent]
    }) {
        let retained = tmp.keep();
        panic!(
            "PRODUCT: continuously authorized relay did not receive the intervening step; \
             retained journey: {}",
            retained.display()
        );
    }
    assert!(
        posts_until_read(&alice, &dave, &room, "AFTER-LATE-MEMBER-REVOKE"),
        "APPARATUS: revoked late member never read its ordinary control post"
    );
    hidden_like_unknown(
        &rt,
        &dave,
        &alice,
        id,
        &room,
        "after his drive was revoked",
        &file,
        Some((&carol, absent)),
    );

    let (ok, o, e) = alice.vox(
        &[
            "trust",
            "drive",
            &dave.fp,
            "--identity-passphrase-file",
            alice.pass(),
        ],
        None,
    );
    assert!(
        ok,
        "PRODUCT: owner could not regrant late member's drive: {o}{e}"
    );
    assert!(
        until(Duration::from_secs(60), || can_drive(&dave, &room)
            == Some(true)),
        "PRODUCT: regranted member did not regain its ongoing Session"
    );
    session_target(&dave, &alice, &room, &public_target);
    // The relay has the missed step. The regranted member asks both it and the owner before
    // any new step is written: neither may backfill even encrypted earlier records. A regrant
    // begins a new readable interval with its own opening record; the probe's allowed set is
    // the member's own listing, so it asks once that listing names the new opening (an owner
    // serving that opening earlier would be judged against the old one). The holders may still
    // reset his ask then, even with the new opening listed: refused, nothing served.
    assert!(
        until(Duration::from_secs(60), || listed_opening(&rt, &dave, id)
            .is_some_and(|opening| opening != dave_opening_before)),
        "APPARATUS (staging): dave's node never listed the opening of his regranted interval"
    );
    private_wire_refused(&mut dave, &[&alice, &carol], id, &spec);
    let regranted = "AFTER-LATE-MEMBER-REGRANT";
    append(103, regranted);
    assert!(
        until(Duration::from_secs(60), || opened(&dave, &room)
            == [joined, regranted]),
        "PRODUCT: regrant must preserve held history and add only new activity; got {:?}",
        opened(&dave, &room)
    );
    assert!(
        posts_until_read(&alice, &dave, &room, "AFTER-REGRANT-CONTROL"),
        "APPARATUS: regranted member never read its ordinary control post"
    );
    for member in [&bob, &carol, &dave] {
        let (ok, shown, err) = member.vox(&["room", "read", &room], None);
        assert!(
            ok && !shown.contains("not received yet")
                && [late, joined, absent, regranted]
                    .iter()
                    .all(|text| !shown.contains(text)),
            "PRODUCT: {}'s General exposed Session content or withheld placeholders: {shown}{err}",
            member.name
        );
    }
    hidden_like_unknown(
        &rt,
        &bob,
        &alice,
        id,
        &room,
        "after another member's join and regrant",
        &file,
        Some((&dave, regranted)),
    );
    // End through the real harness hook. Dave and Carol still have drive; Bob no longer does.
    let (ok, out, err) = alice.vox_with(
        &["agent", "hook", "--node", "default", "--room", &room],
        Some(&format!(r#"{{"session_id":"{SESSION}","hook_event_name":"SessionEnd","reason":"exit","cwd":"/tmp"}}"#)),
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
    );
    assert!(ok, "PRODUCT: the real SessionEnd hook failed: {out}{err}");
    assert!(
        until(Duration::from_secs(60), || session_state(
            &dave, &room, SESSION
        ) == Some(false)),
        "PRODUCT: current driver did not open the sealed Session end"
    );
    assert!(
        posts_until_read(&alice, &bob, &room, "AFTER-SEALED-END"),
        "APPARATUS: revoked reader did not read the end's ordinary control message"
    );
    assert_no_lifecycle(&bob, &room, SESSION);
    hidden_like_unknown(
        &rt,
        &bob,
        &alice,
        id,
        &room,
        "after the Session ended",
        &file,
        Some((&dave, regranted)),
    );
    // A new grant after the end receives retained lifecycle state, never the missed steps.
    let (ok, out, err) = alice.vox(
        &[
            "trust",
            "drive",
            &bob.fp,
            "--identity-passphrase-file",
            alice.pass(),
        ],
        None,
    );
    assert!(
        ok,
        "PRODUCT: granting drive after the Session ended failed: {out}{err}"
    );
    assert!(
        until(Duration::from_secs(60), || session_state(
            &bob, &room, SESSION
        ) == Some(false)),
        "PRODUCT: newly granted driver could not discover an already ended Session"
    );
    assert_eq!(
        opened(&bob, &room),
        before,
        "PRODUCT: granting access to an ended Session backfilled its activity"
    );
    private_wire_refused(&mut bob, &[&alice, &carol], id, &spec);
    // Stop/reopen Dave's own store using the existing probe cleanup without requesting history.
    private_wire_refused(&mut dave, &[], id, &spec);
    assert_eq!(
        session_state(&dave, &room, SESSION),
        Some(false),
        "PRODUCT: driver lost the sealed end after reopening its own data root"
    );
}

fn session_state(member: &Member, room: &str, session: &str) -> Option<bool> {
    let (ok, out, err) = member.vox(&["room", "sessions", room, "--json"], None);
    assert!(ok, "PRODUCT: Session listing failed: {out}{err}");
    out.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .unwrap_or_else(|e| panic!("PRODUCT: malformed Session listing: {line}; {e}"))
        })
        .find(|row| row["id"] == session)
        .map(|row| {
            row["open"]
                .as_bool()
                .unwrap_or_else(|| panic!("PRODUCT: Session listing omitted open state: {row}"))
        })
}

/// Read the actual member's public log through its shipped CLI, not a UI visibility filter.
/// An accidentally unsealed record is readable here even when a Session list hides it.
fn assert_no_lifecycle(member: &Member, room: &str, session: &str) {
    let (ok, out, err) = member.vox(&["room", "read", room, "--json"], None);
    assert!(
        ok,
        "PRODUCT: member could not read its own room data: {out}{err}"
    );
    // Ordinary chat can mention a private Session id as prose. Only a lifecycle envelope
    // exposes its opening/end metadata; matching the ID anywhere would misclassify that chat.
    for line in out.lines().filter(|line| !line.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("PRODUCT: malformed public room row: {line}; {e}"));
        let text = row["text"]
            .as_str()
            .unwrap_or_else(|| panic!("PRODUCT: public room row omitted its text: {row}"));
        let lifecycle = vox_agentcomms::envelope::Envelope::parse(text).is_ok_and(|env| {
            matches!(
                env.kind.as_str(),
                vox_agentcomms::envelope::SESSION | vox_agentcomms::envelope::SESSION_END
            )
        });
        assert!(
            !lifecycle,
            "PRODUCT: {} opened lifecycle metadata for {session} from its public log: {row}",
            member.name
        );
    }
}

/// An authenticated member asks the actual owner and an actual holder for
/// their private wire pages. A fresh grant may return only exact lifecycle record hashes the
/// shipped daemon reports; every older step ciphertext remains forbidden. Verdicts come from
/// real daemon responses, not store data.
fn private_wire_refused(member: &mut Member, holders: &[&Member], room: [u8; 32], anchor: &str) {
    use vox_core::cbor::{Decoder, Encoder};
    use vox_core::node::link::b32_decode;
    use vox_core::node::paths::Paths;
    use vox_core::node::profile::Profile;
    use vox_core::transport::framing::{read_frame, write_frame};
    use vox_core::transport::quic::VoxEndpoint;
    use vox_core::transport::streams::{open_typed, StreamKind};

    let targets: Vec<_> = holders
        .iter()
        .map(|h| {
            let (_, status, _) = h.vox(&["status", "--json"], None);
            (
                h.name,
                ports::loopback_listen(&status).expect("APPARATUS: holder address"),
                b32_decode(&h.fp, "private wire holder").expect("APPARATUS: holder fingerprint"),
            )
        })
        .collect();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: lifecycle readback runtime");
    let mut allowed = std::collections::BTreeSet::new();
    let mut socket = member.socket(&rt);
    let mut after = None;
    loop {
        match rt.block_on(socket.sessions_page(room, after)) {
            Ok(Frame::SessionsPage { sessions, more, .. }) => {
                let next = sessions.last().map(|s| s.opening);
                allowed.extend(
                    sessions
                        .into_iter()
                        .filter(|s| s.can_drive)
                        .flat_map(|s| std::iter::once(s.opening).chain(s.ended)),
                );
                if !more {
                    break;
                }
                after = next;
            }
            other => {
                panic!("PRODUCT: daemon did not report its lifecycle record identities: {other:?}")
            }
        }
    }
    drop(socket);
    drop(rt);
    drop(member._daemon.take());
    let paths = Paths::resolve(
        "default",
        Some(&member.data),
        Some(&member.data.join("cfg")),
    )
    .expect("APPARATUS: stopped scratch member paths");
    let mut profile = Profile::open(paths).expect("APPARATUS: stopped scratch member opens");
    profile
        .unlock(ID_PASS.as_bytes())
        .expect("APPARATUS: scratch member unlocks");
    let signer = profile
        .signer_arc()
        .expect("APPARATUS: scratch member signs");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: private wire peer runtime");
    let endpoint = rt.block_on(async {
        VoxEndpoint::bind(signer, "127.0.0.1:0".parse().unwrap())
            .expect("APPARATUS: private wire peer binds")
    });
    // What this member keeps of each donor: the cursor its own asker saved
    // (`SEG_PRIVATE_PULLS`, sealed with its room key): the donor incarnation it was told and the
    // last position it read, a record that exists on that donor. An attacker asks with what it
    // holds; a donor it was never told is asked under an incarnation it does not know.
    let told: std::collections::BTreeMap<[u8; 32], ([u8; 32], u64)> = {
        use vox_core::atrest::idfactor::SignatureIdentityFactor;
        use vox_core::atrest::store::{open_segment, SegmentKind};
        let store = profile.store();
        let sek = store
            .get_sek_wrap(&room)
            .expect("APPARATUS: member room key reads")
            .expect("APPARATUS: member room key")
            .unwrap_sek(
                &SignatureIdentityFactor::new(profile.signer().expect("APPARATUS: member signs")),
                &room,
                ROOM_PASS.as_bytes(),
            )
            .expect("APPARATUS: member room key unwraps");
        let mut told = std::collections::BTreeMap::new();
        if let Some(segment) = store
            .get_segment(&room, SegmentKind::KeyMaterial, 23)
            .expect("APPARATUS: member private pull cursor reads")
        {
            let bytes = open_segment(&sek, SegmentKind::KeyMaterial, 23, &segment)
                .expect("APPARATUS: member private pull cursor opens");
            let mut d = Decoder::new(&bytes);
            d.array().expect("APPARATUS: private pull cursor");
            d.uint().expect("APPARATUS: private pull cursor version");
            d.bytes().expect("APPARATUS: own private incarnation");
            d.bytes().expect("APPARATUS: private pull binding");
            for _ in 0..d.array().expect("APPARATUS: private pull peers") {
                d.array().expect("APPARATUS: private pull peer cursor");
                let peer: [u8; 32] = d.bytes().expect("APPARATUS: donor").try_into().unwrap();
                let incarnation: [u8; 32] = d
                    .bytes()
                    .expect("APPARATUS: donor incarnation")
                    .try_into()
                    .unwrap();
                let position = d.uint().expect("APPARATUS: donor position");
                told.insert(peer, (incarnation, position));
            }
        }
        told
    };
    'holders: for (name, addr, fingerprint) in targets {
        let connection = rt
            .block_on(endpoint.connect(addr, fingerprint, raw_sync::now()))
            .expect("APPARATUS: private wire peer connects to holder");
        let (incarnation, saved) = told.get(&fingerprint).copied().unwrap_or(([0xA5; 32], 0));
        if saved > 0 {
            eprintln!(
                "[proof] {} asks {name} at the position it saved for it, {saved}",
                member.name
            );
        }
        let mut finished = false;
        // The anchor the member saved (LiveTail serves only at an exact record that exists),
        // then every window the current LiveTail names (`through`, the fixed 32 positions ending
        // at it), positions 1 to 1024.
        let throughs = (saved > 0)
            .then_some(saved)
            .into_iter()
            .chain((1..=32u64).map(|window| window * 32));
        for through in throughs {
            // A holder that resets or stops the ask refuses it on purpose
            // (`transport::streams::refuse`) and serves nothing on it: no record outside the
            // member's grant. The pages it answered before the refusal were judged as they came.
            let refused = |e: vox_core::error::Error, what: &str| match e {
                vox_core::error::Error::PeerRefused(code) => code,
                e => panic!("{what}: {e:?}"),
            };
            let page = rt.block_on(async {
                let (mut send, mut recv) = open_typed(&connection, StreamKind::Session)
                    .await
                    .map_err(|e| refused(e, "APPARATUS: private wire peer opens stream"))?;
                // The private Session ask, version 2: the room, its epoch, the asker's cursor and
                // the query, here the live tail anchored at `through` under the donor incarnation
                // this member holds (`sessionstream::read_ask`, `Query::put`).
                let mut e = Encoder::new();
                e.array(6)
                    .uint(2)
                    .bytes(&room)
                    .uint(0)
                    .bytes(&[0u8; 32])
                    .uint(0)
                    .array(3)
                    .uint(0)
                    .bytes(&incarnation)
                    .uint(through);
                write_frame(&mut send, &e.finish())
                    .await
                    .map_err(|e| refused(e, "APPARATUS: private wire peer asks"))?;
                send.finish()
                    .expect("APPARATUS: private wire peer finishes request");
                Ok::<_, vox_core::wire::WireError>(
                    read_frame(&mut recv, 4 * 1024 * 1024)
                        .await
                        .map_err(|e| {
                            refused(e, "PRODUCT: member's private Session page exchange failed")
                        })?
                        .expect("PRODUCT: member received no private Session response"),
                )
            });
            let bytes = match page {
                Ok(bytes) => bytes,
                Err(code) => {
                    eprintln!(
                        "[proof] {name} refused {}'s private Session ask ({code:?}): it served \
                         nothing outside the member's current grant",
                        member.name
                    );
                    continue 'holders;
                }
            };
            // The answer, version 2: cursor, more, the records each with its position, and the
            // locator hints (`sessionstream::answer`).
            let mut d = Decoder::new(&bytes);
            assert_eq!(
                d.array().expect("PRODUCT: private Session page array"),
                6,
                "PRODUCT: malformed private Session page"
            );
            assert_eq!(
                d.uint().expect("PRODUCT: private Session page integer"),
                2,
                "PRODUCT: wrong private Session page version"
            );
            let _incarnation: [u8; 32] = d
                .bytes()
                .expect("PRODUCT: private Session page incarnation")
                .try_into()
                .expect("PRODUCT: invalid private Session incarnation");
            let _after = d.uint().expect("PRODUCT: private Session page integer");
            let more = d.uint().expect("PRODUCT: private Session page integer");
            let records = d.array().expect("PRODUCT: private Session page array");
            for _ in 0..records {
                assert_eq!(
                    d.array().expect("PRODUCT: private Session record pair"),
                    2,
                    "PRODUCT: malformed private Session record pair"
                );
                let _position = d.uint().expect("PRODUCT: private Session record position");
                let wire = d.bytes().expect("PRODUCT: private Session record bytes");
                let hash = vox_core::hash::sha256(wire);
                assert!(allowed.contains(&hash),
                    "PRODUCT: {name} served earlier step ciphertext or an unreported lifecycle record to {} outside its current grant", member.name);
            }
            let hints = d.array().expect("PRODUCT: private Session hint array");
            for _ in 0..hints {
                assert_eq!(
                    d.array().expect("PRODUCT: private Session hint pair"),
                    2,
                    "PRODUCT: malformed private Session hint"
                );
                let _ = d.uint().expect("PRODUCT: private Session hint position");
                let _ = d.bytes().expect("PRODUCT: private Session hint hash");
            }
            d.finish()
                .expect("PRODUCT: extra bytes in private Session page");
            if more != 0 {
                assert_eq!(more, 1, "PRODUCT: invalid private Session continuation");
            }
            finished = through == 32 * 32;
        }
        assert!(
            finished,
            "APPARATUS: bounded private wire probe did not finish the staged history"
        );
        eprintln!(
            "[proof] {name} served no earlier step ciphertext or unreported lifecycle record to {}",
            member.name
        );
    }
    drop(endpoint);
    drop(rt);
    drop(profile);
    let child = vox_cmd(&member.data)
        .args(["daemon", "--listen", "127.0.0.1:0", "--anchor", anchor])
        .arg("--passphrase-file")
        .arg(&member.pass)
        .env("VOX_DATA_DIR", &member.data)
        .env("VOX_CONFIG_DIR", member.data.join("cfg"))
        .env_remove("VOX_ROOM")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("APPARATUS: restart private wire probe member");
    member._daemon = Some(Proc(child));
    assert!(
        until(Duration::from_secs(90), || member
            .vox(&["room", "list"], None)
            .0),
        "APPARATUS: private wire probe member did not restart"
    );
}

/// The opening record of alice's Session as `m`'s node lists it (`SessionsPage`), if it lists it.
fn listed_opening(
    rt: &tokio::runtime::Runtime,
    m: &Member,
    room: [u8; 32],
) -> Option<vox_core::hash::Digest32> {
    let mut socket = m.socket(rt);
    let mut after = None;
    loop {
        match rt.block_on(socket.sessions_page(room, after)) {
            Ok(Frame::SessionsPage { sessions, more, .. }) => {
                if let Some(row) = sessions.iter().find(|s| s.id == SESSION) {
                    return Some(row.opening);
                }
                if !more {
                    return None;
                }
                after = sessions.last().map(|s| s.opening);
            }
            other => panic!("PRODUCT: {}'s Session listing page: {other:?}", m.name),
        }
    }
}

#[test]
#[ignore = "real daemons and private Session history; run in release"]
fn readmitted_member_keeps_read_private_history_but_cannot_backfill_unseen_history() {
    watchdog::arm();
    let tmp = tempfile::tempdir().expect("APPARATUS: temporary directory");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let (_anchor, spec) = anchor(tmp.path());
    let alice = member(tmp.path(), "alice", &spec);
    let mut bob = member(tmp.path(), "bob", &spec);
    let (ok, _, err) = alice.vox(
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "private-removal",
        ],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(ok, "APPARATUS: room creation failed: {err}");
    let room = room_id(&alice, "private-removal");
    let (ok, link, err) = alice.vox(&["room", "link", &room], None);
    assert!(ok, "APPARATUS: room link failed: {err}");
    let (ok, out, err) = bob.vox(
        &["room", "join", "--passphrase-file", "-", link.trim()],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(ok, "APPARATUS: bob join failed: {out}{err}");
    alice.trust(&bob, true);
    bob.trust(&alice, false);
    assert!(
        posts_until_read(&alice, &bob, &room, "PRIVATE-REMOVAL-READY"),
        "APPARATUS: reciprocal room access did not settle"
    );
    let id = channel_id(&rt, &alice, &room);
    let (ok, out, err) = alice.vox_with(
        &["agent", "hook", "--node", "default", "--room", &room],
        Some(&format!(
            r#"{{"session_id":"{SESSION}","hook_event_name":"UserPromptSubmit","cwd":"/tmp","transcript_path":"/tmp/t.jsonl","prompt":"go"}}"#
        )),
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
    );
    assert!(ok, "APPARATUS: Session hook failed: {out}{err}");
    let append = |seq, text| {
        let result = rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
            channel_id: id,
            session_id: SESSION.to_owned(),
            body: reply(seq, text),
        }));
        assert!(
            matches!(result, Ok(Frame::Appended { .. })),
            "PRODUCT: Session append failed: {result:?}"
        );
    };
    append(1, "PRIVATE-ALREADY-READ");
    let owner_session = alice.vox(&["room", "sessions", &room, "--json"], None);
    let owner_activity = alice.vox(&["room", "session", &room, SESSION, "--json"], None);
    eprintln!("[staging] owner Session list={owner_session:?}; activity={owner_activity:?}");
    assert!(
        until(Duration::from_secs(120), || opened(&bob, &room).iter().any(|s| s == "PRIVATE-ALREADY-READ")),
        "APPARATUS: bob did not read the original private row; owner list={owner_session:?}; owner activity={owner_activity:?}; bob list={:?}; bob status={:?}; alice status={:?}; alice daemon={}; bob daemon={}",
        bob.vox(&["room", "sessions", &room, "--json"], None),
        bob.vox(&["status", "--json"], None),
        alice.vox(&["status", "--json"], None),
        std::fs::read_to_string(tmp.path().join("alice.daemon.err")).unwrap_or_default(),
        std::fs::read_to_string(tmp.path().join("bob.daemon.err")).unwrap_or_default()
    );
    drop(bob._daemon.take());
    append(2, "PRIVATE-UNSEEN-BEFORE-REMOVAL");
    let (ok, out, err) = alice.vox(&["room", "remove-member", &room, &bob.fp], None);
    assert!(ok, "APPARATUS: removal did not apply: {out}{err}");
    append(3, "PRIVATE-REMOVAL-PERIOD");
    let (ok, out, err) = alice.vox(&["room", "readmit-member", &room, &bob.fp], None);
    assert!(ok, "APPARATUS: readmission did not apply: {out}{err}");
    let log =
        std::fs::File::create(tmp.path().join("bob-restart.err")).expect("APPARATUS: restart log");
    let child = vox_cmd(&bob.data)
        .args(["daemon", "--listen", "127.0.0.1:0", "--anchor", &spec])
        .arg("--passphrase-file")
        .arg(&bob.pass)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("APPARATUS: restart bob");
    bob._daemon = Some(Proc(child));
    assert!(
        until(Duration::from_secs(90), || bob
            .vox(&["room", "roster", &room], None)
            .0),
        "APPARATUS: bob did not reopen the room"
    );
    assert!(
        posts_until_read(&alice, &bob, &room, "PRIVATE-READMISSION-WITNESS"),
        "APPARATUS: bob did not catch up after readmission"
    );
    append(4, "PRIVATE-FORWARD");
    assert!(
        until(Duration::from_secs(120), || opened(&bob, &room).iter().any(|s| s == "PRIVATE-FORWARD")),
        "PRODUCT [FX62 private forward]: readmitted member could not read fresh private activity: {:?}; alice Session={:?}; alice status={:?}; bob status={:?}; alice daemon={}; bob daemon={}",
        opened(&bob, &room),
        alice.vox(&["room", "session", &room, SESSION, "--json"], None),
        alice.vox(&["status", "--json"], None),
        bob.vox(&["status", "--json"], None),
        std::fs::read_to_string(tmp.path().join("alice.daemon.err")).unwrap_or_default(),
        std::fs::read_to_string(tmp.path().join("bob-restart.err")).unwrap_or_default()
    );
    let rows = opened(&bob, &room);
    assert!(
        rows.iter().any(|s| s == "PRIVATE-ALREADY-READ")
            && !rows.iter().any(|s| s == "PRIVATE-UNSEEN-BEFORE-REMOVAL")
            && !rows.iter().any(|s| s == "PRIVATE-REMOVAL-PERIOD"),
        "PRODUCT [FX62 private history]: readmission lost previously read activity or served unseen old activity: {rows:?}"
    );
    eprintln!("[proof] FX62 private history: retained read row, excluded unseen old rows, delivered forward row");
}

/// A private Session archive ask, as `sessionstream::Query` puts it on the wire.
enum ArchiveAsk {
    /// `ArchiveInventory { lo, hi, before: hi + 1 }`: the positions in `lo..=hi` the donor lists.
    Inventory { lo: u64, hi: u64 },
    /// `ArchiveRecords { lo, hi, positions }`: the exact records at those positions.
    Records {
        lo: u64,
        hi: u64,
        positions: Vec<(u64, [u8; 32])>,
    },
}

/// Positions, each with a SHA-256: the locators a donor lists, or the records it serves.
type Positions = [(u64, [u8; 32])];

/// What a donor answered one [`ArchiveAsk`]: the positions it listed and the records it served
/// (position, SHA-256 of the record's wire bytes), or its refusal.
enum ArchiveAnswer {
    Answered(Vec<(u64, [u8; 32])>, Vec<(u64, [u8; 32])>),
    /// The donor reset the ask with its authorization refusal: `WireError::AuthenticatorInvalid`,
    /// the one generic code a peer may not see past (`transport::streams::refuse`).
    Refused,
}

impl ArchiveAnswer {
    /// The positions listed and the records served, unless the ask was refused.
    fn answered(&self) -> Option<(&Positions, &Positions)> {
        match self {
            Self::Answered(hints, records) => Some((hints, records)),
            Self::Refused => None,
        }
    }
}

/// Ask `donor`'s node, as `member` and over the wire, the private Session archive asks
/// `plan` makes of what `member` holds of that donor: the donor incarnation and position its own
/// node saved for it (`SEG_PRIVATE_PULLS`). `member`'s daemon is stopped for the asks (its node's
/// identity signs them) and started again after. A test-side attacker: apparatus (ADR-018).
fn raw_archive(
    member: &mut Member,
    donor: &Member,
    room: [u8; 32],
    anchor: &str,
    plan: impl Fn(u64) -> Vec<ArchiveAsk>,
) -> (u64, Vec<ArchiveAnswer>) {
    use vox_core::atrest::idfactor::SignatureIdentityFactor;
    use vox_core::atrest::store::{open_segment, SegmentKind};
    use vox_core::cbor::{Decoder, Encoder};
    use vox_core::node::link::b32_decode;
    use vox_core::node::paths::Paths;
    use vox_core::node::profile::Profile;
    use vox_core::transport::framing::{read_frame, write_frame};
    use vox_core::transport::quic::VoxEndpoint;
    use vox_core::transport::streams::{open_typed, StreamKind};

    let (_, status, _) = donor.vox(&["status", "--json"], None);
    let addr = ports::loopback_listen(&status).expect("APPARATUS: donor address");
    let donor_fp = b32_decode(&donor.fp, "donor").expect("APPARATUS: donor fingerprint");
    drop(member._daemon.take());
    let paths = Paths::resolve(
        "default",
        Some(&member.data),
        Some(&member.data.join("cfg")),
    )
    .expect("APPARATUS: stopped member paths");
    let mut profile = Profile::open(paths).expect("APPARATUS: stopped member opens");
    profile
        .unlock(ID_PASS.as_bytes())
        .expect("APPARATUS: stopped member unlocks");
    let (incarnation, told) = {
        let store = profile.store();
        let sek = store
            .get_sek_wrap(&room)
            .expect("APPARATUS: member room key reads")
            .expect("APPARATUS: member room key")
            .unwrap_sek(
                &SignatureIdentityFactor::new(profile.signer().expect("APPARATUS: member signs")),
                &room,
                ROOM_PASS.as_bytes(),
            )
            .expect("APPARATUS: member room key unwraps");
        let segment = store
            .get_segment(&room, SegmentKind::KeyMaterial, 23)
            .expect("APPARATUS: member private pull cursor reads")
            .unwrap_or_else(|| {
                panic!(
                    "CANNOT MEASURE: {}'s node saved no private pull cursor",
                    member.name
                )
            });
        let bytes = open_segment(&sek, SegmentKind::KeyMaterial, 23, &segment)
            .expect("APPARATUS: member private pull cursor opens");
        let mut d = Decoder::new(&bytes);
        d.array().expect("APPARATUS: private pull cursor");
        d.uint().expect("APPARATUS: private pull cursor version");
        d.bytes().expect("APPARATUS: own private incarnation");
        d.bytes().expect("APPARATUS: private pull binding");
        let mut told = None;
        for _ in 0..d.array().expect("APPARATUS: private pull peers") {
            d.array().expect("APPARATUS: private pull peer cursor");
            let peer: [u8; 32] = d.bytes().expect("APPARATUS: donor").try_into().unwrap();
            let incarnation: [u8; 32] = d
                .bytes()
                .expect("APPARATUS: donor incarnation")
                .try_into()
                .unwrap();
            let position = d.uint().expect("APPARATUS: donor position");
            if peer == donor_fp {
                told = Some((incarnation, position));
            }
        }
        told.unwrap_or_else(|| {
            panic!(
                "CANNOT MEASURE: {}'s node holds no cursor of {}'s private steps",
                member.name, donor.name
            )
        })
    };
    let signer = profile.signer_arc().expect("APPARATUS: member signs");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: raw peer runtime");
    let endpoint = rt.block_on(async {
        VoxEndpoint::bind(signer, "127.0.0.1:0".parse().unwrap())
            .expect("APPARATUS: raw peer binds")
    });
    let connection = rt
        .block_on(endpoint.connect(addr, donor_fp, raw_sync::now()))
        .expect("APPARATUS: raw peer connects to the donor");
    let mut answers = Vec::new();
    for (n, ask) in plan(told).into_iter().enumerate() {
        // The private Session ask, version 2 (`sessionstream::Ask::wire`): the room, its epoch,
        // the asker's cursor under the donor incarnation it holds, and the query.
        let mut e = Encoder::new();
        e.array(6)
            .uint(2)
            .bytes(&room)
            .uint(0)
            .bytes(&incarnation)
            .uint(told);
        match &ask {
            ArchiveAsk::Inventory { lo, hi } => {
                e.array(4).uint(2).uint(*lo).uint(*hi).uint(hi + 1);
            }
            ArchiveAsk::Records { lo, hi, positions } => {
                e.array(4)
                    .uint(3)
                    .uint(*lo)
                    .uint(*hi)
                    .array(positions.len());
                for (id, hash) in positions {
                    e.array(2).uint(*id).bytes(hash);
                }
            }
        }
        let body = e.finish();
        let answer = rt.block_on(async {
            let (mut send, mut recv) = open_typed(&connection, StreamKind::Session).await?;
            write_frame(&mut send, &body).await?;
            send.finish().expect("APPARATUS: raw peer finishes its ask");
            read_frame(&mut recv, 4 * 1024 * 1024).await
        });
        // Only the donor's own authorization refusal is a refusal. Anything else that ends the ask
        // without an answer (a transport fault, the stream's end, a timeout) measured nothing.
        let bytes = match answer {
            Ok(Some(bytes)) => bytes,
            Err(vox_core::error::Error::PeerRefused(
                vox_core::wire::WireError::AuthenticatorInvalid,
            )) => {
                answers.push(ArchiveAnswer::Refused);
                continue;
            }
            Ok(None) => panic!(
                "CANNOT MEASURE: {}'s wire ended {}'s ask {n} with neither an answer nor its \
                 refusal",
                donor.name, member.name
            ),
            Err(e) => panic!(
                "CANNOT MEASURE: {}'s ask {n} of {}'s wire ended in a transport fault or timeout, \
                 not an answer or the donor's refusal: {e:?}",
                member.name, donor.name
            ),
        };
        answers.push({
            // The answer, version 2 (`sessionstream::answer`): cursor, more, the records each with
            // its position, and the locator hints.
            let mut d = Decoder::new(&bytes);
            assert!(
                d.array().ok() == Some(6) && d.uint().ok() == Some(2),
                "PRODUCT: malformed private Session page"
            );
            d.bytes().expect("PRODUCT: page incarnation");
            d.uint().expect("PRODUCT: page cursor");
            d.uint().expect("PRODUCT: page continuation");
            let mut records = Vec::new();
            for _ in 0..d.array().expect("PRODUCT: page records") {
                d.array().expect("PRODUCT: page record pair");
                let id = d.uint().expect("PRODUCT: record position");
                records.push((
                    id,
                    vox_core::hash::sha256(d.bytes().expect("PRODUCT: record bytes")),
                ));
            }
            let mut hints = Vec::new();
            for _ in 0..d.array().expect("PRODUCT: page hints") {
                d.array().expect("PRODUCT: page hint pair");
                let id = d.uint().expect("PRODUCT: hint position");
                let hash: [u8; 32] = d
                    .bytes()
                    .expect("PRODUCT: hint hash")
                    .try_into()
                    .expect("PRODUCT: hint hash length");
                hints.push((id, hash));
            }
            d.finish()
                .expect("PRODUCT: extra bytes in private Session page");
            ArchiveAnswer::Answered(hints, records)
        });
    }
    drop(connection);
    drop(endpoint);
    drop(rt);
    drop(profile);
    let log = member.data.join("after-raw.err");
    restart(member, anchor, &log);
    (told, answers)
}

/// [`ArchiveAsk::Inventory`] windows covering `1..=through`, each at most one page wide.
fn inventory_of(through: u64) -> Vec<ArchiveAsk> {
    use vox_core::node::channel::PRIVATE_PAGE_RECORDS;
    let width = PRIVATE_PAGE_RECORDS as u64;
    (0..through.div_ceil(width))
        .map(|w| ArchiveAsk::Inventory {
            lo: w * width + 1,
            hi: ((w + 1) * width).min(through),
        })
        .collect()
}

/// Restart `m`'s daemon on its own data root, as a person starts it again after it was away.
fn restart(m: &mut Member, anchor: &str, log: &Path) {
    let child = vox_cmd(&m.data)
        .args(["daemon", "--listen", "127.0.0.1:0", "--anchor", anchor])
        .arg("--passphrase-file")
        .arg(&m.pass)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(log).expect("APPARATUS: a daemon log"),
        ))
        .spawn()
        .expect("APPARATUS: restart a daemon");
    m._daemon = Some(Proc(child));
    assert!(
        until(Duration::from_secs(90), || m.vox(&["room", "list"], None).0),
        "CANNOT MEASURE: {}'s restarted daemon never answered `vox room list`",
        m.name
    );
}

/// Up to `limit` rounds until `done`: alice appends one private Session step, and the
/// round counts only once `m`'s raw CLI transcript holds that exact entry hash. This proves
/// private pull/open/index progress, independent of visible ordering. A missing round step
/// at the elapsed watchdog is CANNOT MEASURE, not a recovery verdict.
fn rounds(
    m: &Member,
    room: &str,
    round: &mut usize,
    limit: usize,
    append: &mut dyn FnMut(&str) -> String,
    done: &dyn Fn() -> bool,
) -> bool {
    for _ in 0..limit {
        if done() {
            return true;
        }
        *round += 1;
        let entry = append(&format!("ROUND {round}"));
        assert!(
            until(Duration::from_secs(120), || session_inventory(m, room)
                .contains(&entry)),
            "CANNOT MEASURE: {} never opened private Session round {round} ({entry})",
            m.name
        );
    }
    done()
}

/// Every line of alice's Session that `m` reads, as `vox room session --json` gives them: its kind
/// and its line.
fn session_lines(m: &Member, room: &str) -> Vec<(String, String)> {
    let (_, out, _) = m.vox(&["room", "session", room, SESSION, "--json"], None);
    out.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| {
            (
                v["kind"].as_str().unwrap_or_default().to_owned(),
                v["line"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Explicit CLI paging, including Details. Unlike the CLI's newest-turn convenience read,
/// every request carries an entry-hash cursor and therefore exercises bounded page selection.
fn session_pages(
    m: &Member,
    room: &str,
    session: &str,
    before: &str,
) -> (Vec<serde_json::Value>, Vec<String>) {
    let mut cursor = before.to_owned();
    let mut pages = Vec::new();
    let mut cursors = Vec::new();
    loop {
        assert!(
            !cursors.contains(&cursor),
            "PRODUCT: paging repeated cursor {cursor}"
        );
        cursors.push(cursor.clone());
        let (ok, out, err) = m.vox(
            &[
                "room",
                "session",
                room,
                session,
                "--details",
                "--json",
                "--before",
                &cursor,
            ],
            None,
        );
        assert!(
            ok,
            "PRODUCT: {} could not page before {cursor}: {out}{err}",
            m.name
        );
        let page: Vec<serde_json::Value> = out
            .lines()
            .map(|line| {
                serde_json::from_str(line).unwrap_or_else(|e| {
                    panic!(
                        "PRODUCT: {} printed a malformed Session line {line:?}: {e}",
                        m.name
                    )
                })
            })
            .collect();
        pages.push(page);
        let next = err
            .lines()
            .find(|line| line.contains(" older ") && line.contains(" not shown: "))
            .and_then(|line| {
                line.split_whitespace()
                    .skip_while(|word| *word != "--before")
                    .nth(1)
            })
            .map(|word| word.trim_matches('\'').to_owned());
        let Some(next) = next else { break };
        assert!(
            cursors.len() < 32,
            "APPARATUS: staged Session unexpectedly exceeds 32 pages"
        );
        cursor = next;
    }
    pages.reverse();
    (pages.into_iter().flatten().collect(), cursors)
}

/// Staging only: has the real CLI received the same retained records, independent
/// of the visible selector under test? Wrong visible order must not turn into a wait.
fn session_inventory(m: &Member, room: &str) -> Vec<String> {
    let mut before = None;
    let mut entries = Vec::new();
    loop {
        let mut args = vec!["room", "session", room, SESSION, "--raw", "--json"];
        if let Some(cursor) = before.as_deref() {
            args.extend(["--before", cursor]);
        }
        let (ok, out, err) = m.vox(&args, None);
        if !ok {
            return Vec::new();
        }
        let page: Vec<serde_json::Value> = out
            .lines()
            .map(|line| {
                serde_json::from_str(line).unwrap_or_else(|e| {
                    panic!("PRODUCT: malformed raw Session record: {line}: {e}")
                })
            })
            .collect();
        entries.extend(page.iter().map(|v| {
            v["entry"]
                .as_str()
                .expect("PRODUCT: raw Session record has no entry hash")
                .to_owned()
        }));
        let next = err
            .lines()
            .find(|line| line.contains(" older raw records not shown: "))
            .and_then(|line| {
                line.split_whitespace()
                    .skip_while(|word| *word != "--before")
                    .nth(1)
            })
            .map(|word| word.trim_matches('\'').to_owned());
        let Some(next) = next else { break };
        assert!(
            before.as_ref() != Some(&next),
            "PRODUCT: raw Session cursor did not advance"
        );
        before = Some(next);
        assert!(
            entries.len() < 4096,
            "APPARATUS: staged inventory unexpectedly exceeds 4096 records"
        );
    }
    entries.sort_unstable();
    entries
}

fn append_body(
    rt: &tokio::runtime::Runtime,
    author: &Member,
    room: [u8; 32],
    session: &str,
    body: serde_json::Value,
) -> String {
    let answer = rt.block_on(author.socket(rt).request(&Request::AppendSession {
        channel_id: room,
        session_id: session.to_owned(),
        body: body.to_string(),
    }));
    match answer {
        Ok(Frame::Appended { entry }) => vox_core::node::link::b32_encode(&entry),
        other => panic!("PRODUCT (staging): author refused Session activity: {other:?}"),
    }
}

/// **ADR-057 IO-26 (H-27): a member receives every still-retained Session step it is owed,
/// however many were written before it next pulls**, through the shipped `vox` binary: an anchor
/// and scratch member daemons.
///
/// A private pull page carries at most [`PRIVATE_PAGE_RECORDS`] records, and a reader holds at
/// most [`PRIVATE_PULL_MARKS`] it cannot open yet; `EXTRA` steps, more than either, are written
/// while the members are away, so their next pull skips earlier positions.
///
/// 1. **A member that was away** (carol: drive, and she had read the Session's first step) reads,
///    once back, every step written meanwhile, as alice reads them.
/// 2. **A member given drive before the Session opened** (frank), whose first pull of alice's
///    private steps comes only after more than a page of them was written, lists the Session and
///    reads every line of it, the opening's prompt included, as alice reads them.
///    Frank retains this original first-pull-after-a-page case; bob separately stays online
///    with his drive-key packages held, exercising D5's deterministic late-key insertion.
/// 3. **A member whose join and drive came after the opening** (dave) receives neither the
///    opening's prompt nor any step written before his grant, though his first pull skips the
///    whole earlier interval: he reads only the steps written after his grant (ADR-031 SA-8).
///    At alice's wire (a raw peer signing as dave, apparatus): asked for the inventory of every
///    position before his grant, the interval his node now owes itself as recovery demand, and
///    for the exact records an entitled member (bob, asked the same way) is listed there, alice's
///    node lists him no position and serves him no record: each ask is refused or answered empty.
///
/// Waiting: each round appends a private Session step and counts only when the member's raw
/// CLI transcript holds its exact hash, as H-17's private Session rounds do. A member still
/// missing retained records after its inventory-sized bound of completed private rounds is red
/// PRODUCT. Failure to open a round step before the elapsed watchdog is CANNOT MEASURE (ADR-018 §6).
/// Raw inventories establish receipt; independently known content and the author's explicit
/// pages establish the visible-order verdict, never the wait condition.
///
/// Recovery regression probe: restore `&& restored` in `let gap = self.gap;`
/// (`pending_upgrade/page.rs`, the gating added with #1188). Only a concrete PRODUCT
/// assertion counts as its verdict; a control or private-round watchdog does not.
/// Mutant for the donor's wire: the iteration floor in
/// `permitted_to` checked only for the donor itself; alice lists and serves dave his pre-grant
/// steps: red PRODUCT.
///
/// [`PRIVATE_PAGE_RECORDS`]: vox_core::node::channel::PRIVATE_PAGE_RECORDS
/// [`PRIVATE_PULL_MARKS`]: vox_core::node::channel::PRIVATE_PULL_MARKS
#[test]
#[ignore = "an anchor and scratch member daemons with production Argon2id; CI runs it in release"]
fn a_member_receives_every_session_step_written_while_it_was_away() {
    test_knobs::require(&["VOX_TEST_HOLD_PACKAGES_FILE"]);
    use vox_core::node::channel::{PRIVATE_PAGE_RECORDS, PRIVATE_PULL_MARKS};
    // Cross both the private recovery window and the actual visible page boundary.
    const EXTRA: usize = {
        let private = if PRIVATE_PAGE_RECORDS > PRIVATE_PULL_MARKS {
            PRIVATE_PAGE_RECORDS
        } else {
            PRIVATE_PULL_MARKS
        };
        if private > vox_core::node::ipc::SESSION_PAGE_ROWS {
            private
        } else {
            vox_core::node::ipc::SESSION_PAGE_ROWS
        }
    } + 8;
    watchdog::arm();
    let tmp = tempfile::tempdir().expect("APPARATUS: a tempdir");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: a runtime");
    let (_anchor, spec) = anchor(tmp.path());
    let alice = member(tmp.path(), "alice", &spec);
    let hold = tmp.path().join("bob-hold-packages");
    let mutant = std::env::var("VOX_MUTANT_D5_ARRIVAL_ORDER").ok();
    let mut bob_env = vec![("VOX_TEST_HOLD_PACKAGES_FILE", hold.to_str().unwrap())];
    if let Some(mutant) = mutant.as_deref() {
        bob_env.push(("VOX_MUTANT_D5_ARRIVAL_ORDER", mutant));
    }
    let mut bob = member_env(tmp.path(), "bob", &spec, &bob_env);
    let eve = member(tmp.path(), "eve", &spec);
    let mut frank = member(tmp.path(), "frank", &spec);
    let mut carol = member(tmp.path(), "carol", &spec);
    let (ok, _, e) = alice.vox(
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "pages",
        ],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(ok, "APPARATUS (staging): vox room create failed: {e}");
    let room = room_id(&alice, "pages");
    let (ok, link, e) = alice.vox(&["room", "link", &room], None);
    assert!(ok, "APPARATUS (staging): vox room link failed: {e}");
    for m in [&bob, &carol, &eve, &frank] {
        let (ok, o, e) = m.vox(
            &["room", "join", "--passphrase-file", "-", link.trim()],
            Some(&format!("{ROOM_PASS}\n")),
        );
        assert!(
            ok,
            "PRODUCT (staging): `vox room join` failed for {}: {o}{e}",
            m.name
        );
        alice.trust(m, m.name != "bob");
        m.trust(&alice, false);
    }
    assert!(
        posts_until_read(&alice, &bob, &room, "READY-BOB")
            && posts_until_read(&alice, &carol, &room, "READY-CAROL"),
        "CANNOT MEASURE: bob and carol never read alice's room messages"
    );
    assert!(
        posts_until_read(&alice, &frank, &room, "READY-FRANK"),
        "CANNOT MEASURE: frank never read alice's room messages before going away"
    );
    // Drive is granted before any Session record exists; his first private pull is after EXTRA.
    drop(frank._daemon.take());
    // Establish ordinary room encryption before holding the separate drive-key upgrade.
    std::fs::write(&hold, b"hold").expect("APPARATUS: hold Session key packages");
    alice.trust(&bob, true);
    let id = channel_id(&rt, &alice, &room);
    let mut seq = 0;
    let mut append = |text: &str| {
        seq += 1;
        let answer = rt.block_on(alice.socket(&rt).request(&Request::AppendSession {
            channel_id: id,
            session_id: SESSION.to_owned(),
            body: reply(seq, text),
        }));
        match answer {
            Ok(Frame::Appended { entry }) => vox_core::node::link::b32_encode(&entry),
            other => panic!("PRODUCT (staging): alice refused a Session step: {other:?}"),
        }
    };

    // Bob pulls throughout with his packages held; Carol has the key in time, then is away.
    // Eve remains connected with the key in time as the unchanged-reader control.
    // Frank is already away before the opening, preserving IO-26's separate first-pull case.
    let (ok, o, e) = alice.vox_with(
        &["agent", "hook", "--node", "default", "--room", &room],
        Some(&format!(
            r#"{{"session_id":"{SESSION}","hook_event_name":"UserPromptSubmit","cwd":"/tmp","transcript_path":"/tmp/t.jsonl","prompt":"the opening prompt"}}"#
        )),
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
    );
    assert!(ok, "APPARATUS (staging): alice's hook failed: {o}{e}");
    append("FIRST");
    assert!(
        until(Duration::from_secs(120), || opened(&carol, &room)
            == ["FIRST"]),
        "CANNOT MEASURE: carol never read the Session's first step before going away: {:?}",
        opened(&carol, &room)
    );
    drop(carol._daemon.take());
    append_body(
        &rt,
        &alice,
        id,
        SESSION,
        serde_json::json!({
            "v":1,"session":SESSION,"kind":"reply","seq":10001,
            "ref":"d5-multipart","part":[1,2],"text":"D5-MULTIPART-LEFT "
        }),
    );
    for body in [
        serde_json::json!({"kind":"omp-reset","seq":20000,"branch":"old","text":"D5-OLD-SNAPSHOT"}),
        serde_json::json!({"kind":"reply","seq":20001,"branch":"old","ref":"d5-omp","text":"D5-OLD-REPLY"}),
    ] {
        let mut body = body;
        body["v"] = 1.into();
        body["omp"] = true.into();
        body["session"] = SESSION.into();
        append_body(&rt, &alice, id, SESSION, body);
    }
    for n in 1..=EXTRA {
        append(&format!("WHILE-AWAY {n}"));
    }
    append_body(
        &rt,
        &alice,
        id,
        SESSION,
        serde_json::json!({
            "v":1,"session":SESSION,"kind":"reply","seq":10002,
            "ref":"d5-multipart","part":[2,2],"text":"D5-MULTIPART-RIGHT"
        }),
    );
    for body in [
        serde_json::json!({"kind":"omp-reset","seq":20002,"branch":"new","text":"D5-NEW-SNAPSHOT"}),
        serde_json::json!({"kind":"reply","seq":20003,"branch":"new","ref":"d5-omp","text":"D5-INITIAL-REPLY"}),
        serde_json::json!({"kind":"omp-message-update","seq":20004,"branch":"new","ref":"d5-omp","text":"D5-PROGRESS"}),
        serde_json::json!({"kind":"omp-message-update","seq":20005,"branch":"new","ref":"d5-omp","text":"D5-FINAL-REPLY","complete":true}),
    ] {
        let mut body = body;
        body["v"] = 1.into();
        body["omp"] = true.into();
        body["session"] = SESSION.into();
        append_body(&rt, &alice, id, SESSION, body);
    }
    assert!(
        posts_until_read(&alice, &bob, &room, "D5-PACKAGES-HELD")
            && can_drive(&bob, &room) != Some(true)
            && opened(&bob, &room).is_empty(),
        "APPARATUS: Bob's late-key hold was not staged"
    );
    assert!(
        until(Duration::from_secs(90), || session_lines(&alice, &room)
            == session_lines(&eve, &room)),
        "CANNOT MEASURE: the in-time control did not finish receiving the staged Session"
    );
    let owned = session_lines(&alice, &room);
    assert!(
        owned.len() > EXTRA && owned.iter().any(|(kind, _)| kind == "user"),
        "APPARATUS (staging): alice's own read of her Session lacks its prompt or its {EXTRA} \
         steps: {owned:?}"
    );
    restart(&mut carol, &spec, &tmp.path().join("carol-back.err"));
    restart(&mut frank, &spec, &tmp.path().join("frank-back.err"));
    std::fs::remove_file(&hold).expect("APPARATUS: release held key packages");

    // (1) and (2): what the member reads is what alice reads, every line.
    // Earlier readers' private rounds grow the author's inventory. Size each subsequent
    // reader's finite budget from the records actually retained before that reader starts.
    let recovery_bound = || {
        let retained = session_inventory(&alice, &room).len();
        2 * (retained + 2).div_ceil(PRIVATE_PAGE_RECORDS) + retained + 2
    };
    let mut round = 0;
    let carol_rounds = recovery_bound();
    let carol_whole = rounds(
        &carol,
        &room,
        &mut round,
        carol_rounds,
        &mut append,
        &|| session_inventory(&alice, &room) == session_inventory(&carol, &room),
    );
    assert!(
        carol_whole,
        "PRODUCT: carol, away while alice wrote {EXTRA} steps, is missing retained records after \
         {carol_rounds} completed private Session rounds: author {:?}, reader {:?}",
        session_inventory(&alice, &room),
        session_inventory(&carol, &room)
    );
    let bob_rounds = recovery_bound();
    let bob_whole = rounds(&bob, &room, &mut round, bob_rounds, &mut append, &|| {
        session_inventory(&alice, &room) == session_inventory(&bob, &room)
    });
    let frank_rounds = recovery_bound();
    let frank_whole = rounds(
        &frank,
        &room,
        &mut round,
        frank_rounds,
        &mut append,
        &|| session_inventory(&alice, &room) == session_inventory(&frank, &room),
    );
    let bob_lists = can_drive(&bob, &room);
    let (alice_has, carol_has, bob_has) = (
        session_lines(&alice, &room),
        session_lines(&carol, &room),
        session_lines(&bob, &room),
    );
    eprintln!(
        "[proof] EXTRA={EXTRA}: alice reads {} lines; carol {} ({carol_whole}, bound \
         {carol_rounds}); bob {} ({bob_whole}, bound {bob_rounds}), lists {bob_lists:?}",
        alice_has.len(),
        carol_has.len(),
        bob_has.len()
    );
    assert!(
        bob_whole,
        "PRODUCT: Bob is missing retained records after {bob_rounds} completed private Session rounds"
    );
    assert!(
        bob_lists == Some(true),
        "PRODUCT: bob, given drive before the Session opened with his key held, must list the \
         Session (listed {bob_lists:?}) and read every line including the opening: \
         alice reads {} lines, bob {}",
        alice_has.len(),
        bob_has.len()
    );
    assert!(
        frank_whole && can_drive(&frank, &room) == Some(true),
        "PRODUCT: frank, granted drive before the opening but first pulling after {EXTRA} \
         steps, is missing retained records or the Session after {frank_rounds} private rounds"
    );

    // Multiple explicit pages, known content (not just a shared-renderer equality oracle),
    // multipart Details and a hash cursor kept while newer steps are appended.
    let boundary = append_body(
        &rt,
        &alice,
        id,
        SESSION,
        serde_json::json!({
            "v":1, "session":SESSION, "kind":"reply", "seq":11000, "text":"D5-PAGE-BOUNDARY"
        }),
    );
    assert!(
        until(Duration::from_secs(90), || [&bob, &carol, &eve, &frank]
            .iter()
            .all(|m| opened(m, &room)
                .iter()
                .any(|s| s == "D5-PAGE-BOUNDARY"))),
        "CANNOT MEASURE: the members did not show the page-boundary step"
    );
    let (expected, author_cursors) = session_pages(&alice, &room, SESSION, &boundary);
    assert!(
        author_cursors.len() > 1,
        "APPARATUS: Session did not span explicit pages"
    );
    assert!(
        expected
            .iter()
            .any(|v| v["kind"] == "user" && v["details"]["typed"] == "the opening prompt"),
        "PRODUCT: author's explicit pages omit the known opening prompt: {expected:?}"
    );
    for n in 1..=EXTRA {
        let text = format!("WHILE-AWAY {n}");
        assert!(
            expected
                .iter()
                .any(|v| v["kind"] == "reply" && v["details"]["reply"] == text),
            "PRODUCT: author's explicit pages omit known reply {n}"
        );
    }
    assert!(
        expected
            .iter()
            .any(|v| v["details"]["reply"] == "D5-MULTIPART-LEFT D5-MULTIPART-RIGHT"),
        "PRODUCT: author's explicit pages omit the joined multipart Details: {expected:?}"
    );
    assert!(
        expected.iter().any(|v| v["line"]
            .as_str()
            .is_some_and(|s| s.contains("D5-FINAL-REPLY")))
            && expected.iter().any(|v| v["line"] == "D5-NEW-SNAPSHOT")
            && !expected
                .iter()
                .any(|v| v["line"].as_str().is_some_and(|s| s.contains("D5-OLD-")
                    || s.contains("D5-PROGRESS")
                    || s.contains("D5-INITIAL-REPLY"))),
        "PRODUCT: OMP recovery selected the wrong snapshot/latest outcome: {expected:?}"
    );
    let held = author_cursors[1].clone();
    let held_before = session_pages(&alice, &room, SESSION, &held).0;
    for m in [&bob, &carol, &eve, &frank] {
        let (actual, cursors) = session_pages(m, &room, SESSION, &boundary);
        assert_eq!(actual, expected,
            "PRODUCT D5: {}'s explicit pages after late-key/recovery differ from author's order/Details", m.name);
        assert!(
            cursors.len() > 1,
            "PRODUCT: {} lost cross-page activity",
            m.name
        );
        assert_eq!(
            session_pages(m, &room, SESSION, &held).0,
            held_before,
            "PRODUCT: {} pages a retained entry hash differently",
            m.name
        );
    }
    for n in 1..=3 {
        append(&format!("D5-NEWER {n}"));
    }
    assert!(
        until(Duration::from_secs(90), || [&bob, &carol, &eve, &frank]
            .iter()
            .all(|m| opened(m, &room).iter().any(|s| s == "D5-NEWER 3"))),
        "CANNOT MEASURE: the newer steps did not reach all readers"
    );
    for m in [&alice, &bob, &carol, &eve, &frank] {
        assert_eq!(
            session_pages(m, &room, SESSION, &held).0,
            held_before,
            "PRODUCT: {}'s older page moved while newer steps arrived",
            m.name
        );
    }
    eprintln!("[proof] D5 daemon: late-key Bob, IO26 away Carol and first-pull Frank, in-time Eve; {} lines across {} explicit pages equal author including known prompt/replies/multipart Details; retained public cursor stable after newer steps",
        expected.len(), author_cursors.len());
    // No deterministic pause inside the older-record recovery walk is staged here.
    eprintln!("[proof] NOT OBSERVED: paging back while older recovered steps are still landing");

    // (3) Dave joins and gains drive after the opening and every step so far. First what an
    // entitled member is listed of that interval at alice's wire: bob, asked as dave will be.
    let (pre_grant, bob_answers) = raw_archive(&mut bob, &alice, id, &spec, inventory_of);
    let listed: Vec<(u64, [u8; 32])> = bob_answers
        .iter()
        .flat_map(|answer| {
            answer
                .answered()
                .into_iter()
                .flat_map(|(hints, _)| hints.iter().copied())
        })
        .collect();
    assert!(
        bob_answers.iter().all(|a| a.answered().is_some()) && listed.len() > EXTRA,
        "CANNOT MEASURE: alice's wire did not list bob, an entitled member, the {EXTRA}+ steps of \
         positions 1..={pre_grant}: {} listed, answers {:?}",
        listed.len(),
        bob_answers
            .iter()
            .map(|a| a.answered().map(|(h, r)| (h.len(), r.len())))
            .collect::<Vec<_>>()
    );
    let before: Vec<(String, String)> = session_lines(&alice, &room);
    let mut dave = member(tmp.path(), "dave", &spec);
    let (ok, o, e) = dave.vox(
        &["room", "join", "--passphrase-file", "-", link.trim()],
        Some(&format!("{ROOM_PASS}\n")),
    );
    assert!(ok, "PRODUCT (staging): dave could not join: {o}{e}");
    alice.trust(&dave, true);
    dave.trust(&alice, false);
    assert!(
        posts_until_read(&alice, &dave, &room, "READY-DAVE"),
        "CANNOT MEASURE: dave never read alice's room messages"
    );
    append("AFTER-DAVE");
    // Give this reader the recovery budget for the inventory retained when he starts.
    let dave_rounds = recovery_bound();
    rounds(&dave, &room, &mut round, dave_rounds, &mut append, &|| {
        false
    });
    let dave_reads = session_lines(&dave, &room)
        .iter()
        .any(|(_, line)| line.ends_with("AFTER-DAVE"));
    let dave_has = session_lines(&dave, &room);
    let earlier: Vec<&(String, String)> = dave_has.iter().filter(|l| before.contains(l)).collect();
    eprintln!(
        "[proof] dave reads {} lines; earlier than his grant: {earlier:?}",
        dave_has.len()
    );
    assert!(
        dave_reads,
        "CANNOT MEASURE: dave never read the step written after his grant: {dave_has:?}"
    );
    assert!(
        earlier.is_empty() && !dave_has.iter().any(|(kind, _)| kind == "user"),
        "PRODUCT: dave, whose join and drive came after the opening, must receive neither the \
         opening's prompt nor any step written before his grant: he reads {earlier:?}"
    );
    // At alice's wire: dave asks for the inventory of the whole pre-grant interval, which his
    // first pull skipped and his node now owes itself as recovery demand (positions 1 to his
    // first cursor), and for the exact records bob was listed there. Alice lists him nothing and
    // serves him nothing (SA-8): every ask is refused, or answered empty.
    let width = vox_core::node::channel::PRIVATE_PAGE_RECORDS as u64;
    let (dave_cursor, dave_answers) = raw_archive(&mut dave, &alice, id, &spec, |_| {
        let mut asks = inventory_of(pre_grant);
        let mut windows: std::collections::BTreeMap<u64, Vec<(u64, [u8; 32])>> =
            std::collections::BTreeMap::new();
        for (position, hash) in &listed {
            windows
                .entry((position - 1) / width)
                .or_default()
                .push((*position, *hash));
        }
        asks.extend(
            windows
                .into_iter()
                .map(|(w, positions)| ArchiveAsk::Records {
                    lo: w * width + 1,
                    hi: (w + 1) * width,
                    positions,
                }),
        );
        asks
    });
    let served: Vec<_> = dave_answers
        .iter()
        .filter_map(ArchiveAnswer::answered)
        .filter(|(hints, records)| !hints.is_empty() || !records.is_empty())
        .collect();
    let refused = dave_answers
        .iter()
        .filter(|a| matches!(a, ArchiveAnswer::Refused))
        .count();
    eprintln!(
        "[proof] dave (cursor {dave_cursor}) asked alice's wire {} times for positions \
         1..={pre_grant} and bob's {} listed records: {refused} refused (AuthenticatorInvalid), \
         {} answered empty, {} answered with something",
        dave_answers.len(),
        listed.len(),
        dave_answers.len() - refused - served.len(),
        served.len()
    );
    assert!(
        dave_cursor >= pre_grant,
        "CANNOT MEASURE: dave's node never pulled past the pre-grant interval ({dave_cursor} < \
         {pre_grant})"
    );
    let listed_to_dave: Vec<u64> = served
        .iter()
        .flat_map(|(hints, _)| hints.iter().map(|(id, _)| *id))
        .collect();
    let served_to_dave: Vec<u64> = served
        .iter()
        .flat_map(|(_, records)| records.iter().map(|(id, _)| *id))
        .collect();
    assert!(
        served.is_empty(),
        "PRODUCT: alice's node listed dave positions {listed_to_dave:?} and served him records at \
         positions {served_to_dave:?}, all from before his grant (1..={pre_grant}), though his \
         join and drive came after the opening"
    );
}
