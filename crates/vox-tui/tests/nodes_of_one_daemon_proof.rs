//! ADR-026 §10 host proofs beside `the_daemon_and_its_nodes_proof.rs` (whose helpers this file
//! copies, as `Account`, `Daemon`, `make_room`, `wait_until`, `stop_pid`): the account's one daemon,
//! every participant the shipped `vox` binary.
//!
//! 1. **D-1, starts at once.** `vox daemon --node <n>` for three nodes, started at the same moment
//!    with no daemon running, end with every node held: one is the daemon, the others hand their
//!    node to it.
//! 2. **Proof 1, nodes handed to a running daemon at once all serve, each as itself, at one
//!    address.** A member on another account joins a room on each, and everyone posts at once.
//! 3. **Proof 7, from a member's side.** A kept node comes back after a daemon restart at the
//!    address its member holds, and they read each other again.

#![allow(clippy::unwrap_used)]
#![cfg_attr(not(feature = "optional-proofs"), allow(dead_code, unused_imports))]

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/world.rs"]
mod world;
use world::{attach as unlock_staging, typed};

#[path = "support/relay.rs"]
mod relay;

#[path = "support/port_forward.rs"]
mod port_forward;

#[path = "support/test_knobs.rs"]
mod test_knobs;

#[path = "support/hostile.rs"]
mod hostile;

#[path = "support/ports.rs"]
mod ports;

#[cfg(feature = "optional-proofs")]
#[path = "support/pty_driver.rs"]
mod pty_driver;

#[path = "support/optional_proof.rs"]
mod optional_proof;
optional_proof::not_run!(
    computer_pairing_uses_an_anchor_without_room_membership_and_reconnects,
    computer_preview_and_approval_survive_a_crash,
    two_paired_computers_that_are_idle_exchange_nothing,
    a_trust_change_skips_a_left_room_and_additions_refuse_no_posts,
    an_unfinished_room_refuses_only_its_own_posts_then_finishes,
    an_unfinished_room_releases_no_key_until_its_withdrawal_finishes,
    a_post_racing_a_trust_revision_is_saved_once,
    a_saved_manual_removal_finishes_while_another_room_posts,
    computer_removal_resumes_its_saved_room_choices_after_restart,
    computer_removal_keeps_rooms_without_offering_removed_nodes,
    computer_removal_reconciles_absence_before_a_fresh_join,
    computer_removal_checks_a_locked_nodes_rooms_when_it_opens,
    a_fresh_admission_survives_a_still_pending_computer_eviction,
    computer_removal_evicts_before_old_trust_can_be_called_new,
    computer_removal_offers_only_a_fresh_basis,
    computer_removal_names_a_room_without_a_local_admin,
    computer_management_uses_anchors_added_after_start,
    either_computer_closes_a_half_signed_pairing_at_once,
);

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use vox_core::node::computer::{
    COMPUTER_CHANGE_SHOWN_WITHIN as CHANGE_SHOWN_WITHIN, COMPUTER_PAIR_WITHIN as PAIR_WITHIN,
    COMPUTER_RETURN_SHOWN_WITHIN as RETURN_WITHIN,
};
use vox_core::node::ipc::ACTOR_WITHIN;

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const PASS: &str = "identity passphrase";
const ROOM_PASS: &str = "room passphrase for the daemon proof";
const FX28_ROTATE_AFTER_POST_ARM: &str = "fx28-rotate-after-post-arm";
const FX28_CONTROL_PARTITION_ARM: &str = "fx28-rekey-control-partition-arm";
/// Deliberately larger than both the one-minute return contract and ten-minute pairing command.
/// A receiver that reconstructs a sender deadline from Unix time expires immediately under this
/// skew; duration-budget transport remains governed by each daemon's monotonic clock.
const REMOTE_CLOCK_SKEW_MS: &str = "3600000";

/// One account: a data root and a config directory, short enough for a socket path.
struct Account {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    cfg: PathBuf,
}

impl Drop for Account {
    /// A daemon a client started for this account (no child of this proof) is stopped by the pid
    /// in its lock, however the proof ends.
    fn drop(&mut self) {
        world::reap_daemon(&self.data);
    }
}

impl Account {
    fn new() -> Self {
        let mut tmp = tempfile::Builder::new()
            .prefix("vd")
            // Short, for the socket path: macOS's /private/tmp, else /tmp (Linux).
            .tempdir_in(if cfg!(target_os = "macos") {
                "/private/tmp"
            } else {
                "/tmp"
            })
            .expect("APPARATUS: create isolated account directory");
        // A red's daemon logs and stores stay for its trace (`VOX_PROOF_KEEP_DIRS`).
        if std::env::var_os("VOX_PROOF_KEEP_DIRS").is_some() {
            tmp.disable_cleanup(true);
            println!("[proof] account kept under {}", tmp.path().display());
        }
        let data = tmp.path().join("d");
        let cfg = tmp.path().join("c");
        std::fs::create_dir_all(&cfg).expect("APPARATUS: create isolated config directory");
        std::fs::create_dir_all(tmp.path().join("home"))
            .expect("APPARATUS: create isolated home directory");
        Self {
            _tmp: tmp,
            data,
            cfg,
        }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(VOX);
        c.env_clear()
            // A proof's daemon never takes port 1080 (.cargo/config.toml).
            .env("VOX_PROXY", "127.0.0.1:0");
        for key in ["PATH", "TMPDIR"] {
            if let Some(v) = std::env::var_os(key) {
                c.env(key, v);
            }
        }
        // The operator's FX-28 mutant selector reaches the daemon a client command starts, as
        // `Daemon::start` maps it for a foreground daemon.
        if let Some(mutant) = std::env::var_os("VOX_MUTANT_FX28") {
            c.env("VOX_TEST_FX28_MUTANT", mutant);
        }
        c.args(unlock_staging::persistent_args(&self.data, args, PASS))
            .env("VOX_TEST_KEYCHAIN", unlock_staging::keychain(&self.data))
            .env("HOME", self._tmp.path().join("home"))
            .env("VOX_DATA_DIR", &self.data)
            .env("VOX_CONFIG_DIR", &self.cfg)
            .env("VOX_LISTEN", "127.0.0.1:0")
            .env("VOX_IDENTITY_PASSPHRASE", PASS);
        c
    }

    /// Run `vox args` to its end with `stdin`.
    fn run(&self, args: &[&str], stdin: &str) -> (bool, String, String) {
        self.run_env(args, stdin, &[])
    }

    /// [`Account::run`] with `env` set too, which a daemon the command starts inherits.
    fn run_env(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> (bool, String, String) {
        let mut cmd = self.cmd(args);
        cmd.envs(env.iter().copied());
        // A keyring change's passphrase is typed at a terminal, as a person types it (ADR-028
        // K-13).
        if typed::is_keyring_change(args) || args.starts_with(&["node", "rename"]) {
            let (ok, shown) = typed::keyring(&cmd);
            return (ok, shown.clone(), shown);
        }
        let started = Instant::now();
        let bound = if args.starts_with(&["computer", "pair"]) {
            PAIR_WITHIN
        } else {
            ACTOR_WITHIN
        };
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("APPARATUS: spawn vox {args:?}: {e}"));
        let mut input = child
            .stdin
            .take()
            .expect("APPARATUS: shipped vox command had no staged stdin");
        input
            .write_all(stdin.as_bytes())
            .expect("APPARATUS: write staged input to shipped vox command");
        drop(input);
        while child
            .try_wait()
            .unwrap_or_else(|e| panic!("APPARATUS: inspect shipped vox {args:?}: {e}"))
            .is_none()
        {
            if started.elapsed() >= bound {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap_or_else(|e| {
                    panic!("APPARATUS: collect timed-out shipped vox {args:?}: {e}")
                });
                // Still running is not a wrong answer (ADR-018 §6): the command was alive.
                panic!(
                    "CANNOT MEASURE: shipped `vox {}` was still running after its source-owned \
                     {bound:?} {} contract; stdout: {}; stderr: {}",
                    args.join(" "),
                    if bound == PAIR_WITHIN {
                        "pairing"
                    } else {
                        "actor-liveness"
                    },
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child
            .wait_with_output()
            .expect("APPARATUS: collect shipped vox command output");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Make node `name` with an identity, as a person does: `vox id --node <name>`.
    fn make_node(&self, name: &str) -> String {
        let (ok, out, err) = self.run(&["id", "--node", name], "");
        assert!(ok, "PRODUCT (staging): vox id for {name}: {out}{err}");
        out.trim().to_owned()
    }

    fn lock_pid(&self) -> Option<u32> {
        std::fs::read_to_string(self.data.join(".daemon/lock"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.data.join(".daemon/log")).unwrap_or_default()
    }
}

fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// SIGTERM to `pid`, a process this proof started, then wait for it to go.
fn stop_pid(pid: u32) {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let t0 = Instant::now();
    while alive(pid) && t0.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Every `vox daemon` process serving `data`, by its command line.
fn daemons_of(data: &Path) -> Vec<u32> {
    let out = Command::new("ps")
        .args(["-axo", "pid=,command="])
        .output()
        .expect("APPARATUS: list processes serving the isolated account");
    let data = data.to_string_lossy().into_owned();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(" daemon ") && l.contains(&data))
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect()
}

fn wait_until(within: Duration, mut f: impl FnMut() -> bool) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < within {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    f()
}

/// A foreground `vox daemon` of `node`, its output in a file.
struct Daemon {
    child: Child,
    out: PathBuf,
    started: Instant,
}

impl Drop for Daemon {
    /// By its own handle, never by pattern: a proof that fails leaves no daemon behind.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn start(a: &Account, args: &[&str], env: &[(&str, &str)]) -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let out = a.data.with_extension(format!("daemon-{n}.out"));
        let f = std::fs::File::create(&out).expect("APPARATUS: create isolated daemon transcript");
        let mut c = a.cmd(&[&["daemon"], args].concat());
        for (k, v) in env {
            c.env(k, v);
        }
        if !env.iter().any(|(key, _)| *key == "VOX_TEST_FX28_MUTANT") {
            // The shared pre-main isolation removes every inherited product knob. Keep the
            // operator's selector under the existing proof-run VOX_MUTANT_ prefix, then map it
            // explicitly onto each isolated daemon; the product never reads the run setting.
            if let Ok(mutant) = std::env::var("VOX_MUTANT_FX28") {
                c.env("VOX_TEST_FX28_MUTANT", &mutant);
                eprintln!("[proof] FX-28 mutant {mutant} selected for this scratch daemon");
            }
        }
        let started = Instant::now();
        let child = c
            .stdin(Stdio::null())
            .stdout(
                f.try_clone()
                    .expect("APPARATUS: clone scratch anchor transcript"),
            )
            .stderr(f)
            .spawn()
            .expect("APPARATUS: start shipped vox daemon");
        eprintln!("[test] vox daemon {args:?} pid {}", child.id());
        Self {
            child,
            out,
            started,
        }
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.out).unwrap_or_default()
    }

    fn expect(&self, what: &str, within: Duration, f: impl Fn(&str) -> bool) {
        assert!(
            wait_until(within, || self.said().lines().any(&f)),
            "PRODUCT (staging): the daemon never said {what}:\n{}",
            self.said()
        );
    }

    /// Wait for a causal setup event, not an elapsed-time proxy. An exited producer is an
    /// attributable apparatus fault; an operator-requested watchdog remains available for a
    /// genuinely wedged process.
    fn expect_apparatus_event(&mut self, what: &str, f: impl Fn(&str) -> bool) {
        self.expect_event_until(self.started + ACTOR_WITHIN, what, f);
    }

    fn expect_event_until(&mut self, deadline: Instant, what: &str, f: impl Fn(&str) -> bool) {
        loop {
            if self.said().lines().any(&f) {
                return;
            }
            if let Some(status) = self
                .child
                .try_wait()
                .unwrap_or_else(|e| panic!("APPARATUS: could not inspect daemon: {e}"))
            {
                panic!(
                    "APPARATUS: the daemon exited {status} before it said {what}:\n{}",
                    self.said()
                );
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: the shipped process remained live but did not say {what} before its \
                 source-owned product deadline; it said:\n{}",
                self.said()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stop(mut self) -> String {
        stop_pid(self.child.id());
        let _ = self.child.wait();
        self.said()
    }

    fn crash(mut self) -> String {
        let status = Command::new("kill")
            .args(["-KILL", &self.child.id().to_string()])
            .status()
            .expect("APPARATUS: send SIGKILL to scratch daemon");
        assert!(status.success(), "APPARATUS: SIGKILL scratch daemon");
        self.child
            .wait()
            .expect("APPARATUS: reap SIGKILLed scratch daemon");
        self.said()
    }
}

/// Wait for test apparatus produced by one shipped command. No elapsed time decides the result:
/// either the marker establishes the exact boundary, or an exited command/daemon names the
/// apparatus fault. An operator can opt into the suite watchdog when diagnosing a real wedge.
fn wait_for_command_marker(
    marker: &Path,
    command: &mut Child,
    daemon_pid: u32,
    deadline: Instant,
    what: &str,
) {
    loop {
        if marker.is_file() {
            return;
        }
        if let Ok(fault) = std::fs::read_to_string(marker.with_extension("fault")) {
            panic!("APPARATUS: could not stage {what}: {fault}");
        }
        if let Some(status) = command
            .try_wait()
            .unwrap_or_else(|e| panic!("APPARATUS: could not inspect shipped command: {e}"))
        {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut pipe) = command.stdout.take() {
                let _ = pipe.read_to_string(&mut stdout);
            }
            if let Some(mut pipe) = command.stderr.take() {
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!(
                "APPARATUS: shipped command exited {status} before {what}; stdout {stdout}; stderr {stderr}"
            );
        }
        assert!(
            daemon_alive(daemon_pid),
            "APPARATUS: daemon {daemon_pid} exited before {what}"
        );
        assert!(
            Instant::now() < deadline,
            "APPARATUS: the shipped command and daemon remained live but the test-knob marker \
             never established {what} before the staging deadline"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn read_daemon_marker(marker: &Path, daemon_pid: u32, what: &str) -> String {
    let deadline = Instant::now() + RETURN_WITHIN;
    loop {
        if let Ok(contents) = std::fs::read_to_string(marker) {
            return contents;
        }
        let fault = marker.with_extension("fault");
        if let Ok(contents) = std::fs::read_to_string(&fault) {
            panic!("APPARATUS: daemon could not publish {what}: {contents}");
        }
        assert!(
            daemon_alive(daemon_pid),
            "APPARATUS: daemon {daemon_pid} exited before {what}"
        );
        assert!(
            Instant::now() < deadline,
            "APPARATUS: the daemon remained live but did not publish {what} before the staging deadline"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait for a file boundary created by the daemon-side apparatus. Process death is attributable;
/// elapsed wall time is deliberately not the verdict.
fn wait_for_daemon_marker(marker: &Path, daemon: &mut Daemon, deadline: Instant, what: &str) {
    loop {
        if let Ok(fault) = std::fs::read_to_string(marker.with_extension("fault")) {
            panic!("APPARATUS: {what}: {fault}");
        }
        if marker.is_file() {
            assert!(
                Instant::now() < deadline,
                "APPARATUS: {what} was observed only after its retained staging boundary"
            );
            return;
        }
        if let Some(status) = daemon
            .child
            .try_wait()
            .unwrap_or_else(|e| panic!("APPARATUS: could not inspect daemon: {e}"))
        {
            panic!(
                "APPARATUS: daemon exited {status} before {what}:\n{}",
                daemon.said()
            );
        }
        assert!(
            Instant::now() < deadline,
            "APPARATUS: the shipped daemon remained live but the test-knob marker never \
             established {what} before the staging deadline; it said:\n{}",
            daemon.said()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait until the anchor's latest event-driven view names these exact live identities. An older
/// aggregate count cannot establish this precondition, and a later connection-state line
/// supersedes every earlier one.
fn wait_for_current_anchor_peers(anchor: &mut Daemon, peers: &[&str]) {
    loop {
        let transcript = anchor.said();
        let current = transcript
            .lines()
            .rev()
            .find(|line| line.starts_with("vox node:") && line.contains("peer(s) connected ["));
        if current.is_some_and(|line| peers.iter().all(|peer| line.contains(peer))) {
            return;
        }
        if let Some(status) = anchor
            .child
            .try_wait()
            .unwrap_or_else(|e| panic!("APPARATUS: could not inspect restored anchor: {e}"))
        {
            panic!(
                "APPARATUS: restored anchor exited {status} before its current view named the exact computer identities {peers:?}:\n{transcript}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn anchor_currently_has(anchor: &Daemon, peers: &[&str]) -> bool {
    anchor
        .said()
        .lines()
        .rev()
        .find(|line| line.starts_with("vox node:") && line.contains("peer(s) connected ["))
        .is_some_and(|line| peers.iter().all(|peer| line.contains(peer)))
}

/// A room on `node`, named after it (a node may hold one room of a name), made through the daemon
/// that holds it: its id.
fn make_room(a: &Account, node: &str) -> String {
    let (ok, out, err) = a.run(
        &[
            "room",
            "create",
            "--node",
            node,
            "--passphrase-file",
            "-",
            "--name",
            node,
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "PRODUCT (staging): room create on {node}: {out}{err}; Computer status after refusal: {}",
        computer(a, &["status"])
    );
    let (ok, list, err) = a.run(&["room", "list", "--node", node], "");
    assert!(ok, "PRODUCT (staging): room list on {node}: {err}");
    list.lines()
        .find_map(|l| l.split_whitespace().next().map(str::to_owned))
        .unwrap_or_else(|| panic!("PRODUCT (staging): no room listed on {node}: {list}"))
}

/// The CLI deliberately accepts/displays a short room prefix, while daemon-side causal hooks
/// match the full fingerprint carried by the invite link.
fn full_room_id(link: &str, shown: &str) -> String {
    let full = link
        .trim()
        .strip_prefix("vox://")
        .and_then(|rest| rest.split('?').next())
        .unwrap_or_else(|| panic!("APPARATUS: no full room fingerprint in invite link {link}"));
    assert!(
        full.starts_with(shown),
        "APPARATUS: invite link room {full} does not extend the CLI room prefix {shown}"
    );
    full.to_owned()
}

/// LT-1–6 (#724): the app's saved personal-node choice is apparatus; every grant, join,
/// displayed alias, decision and restart is exercised through the shipped binary. No app runs.
/// Mutant: grant the personal node only Read; the personal-drive assertion must turn PRODUCT red.
/// Revocation mutant: omit the read-only blacklist insertion; the 15-second keyring and Session
/// target assertions must report PRODUCT after the automatic local rule restores drive.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn local_nodes_trust_each_other_without_a_prompt_and_remember_removals() {
    watchdog::arm();
    let a = Account::new();
    let names = ["personal", "agent-one", "agent-two", "agent-three"];
    let fps: Vec<String> = names.iter().map(|name| a.make_node(name)).collect();
    let elsewhere = Account::new();
    // Management exists before any chat node, and cancelling a fresh code grants nothing.
    let empty_identity = computer(&elsewhere, &["status"])["this_computer"].clone();
    let empty_invite = computer(&elsewhere, &["pair"]);
    let cancel = empty_invite["invite_id"]
        .as_str()
        .expect("PRODUCT: Add Computer omitted its cancel identifier");
    assert_eq!(
        computer(&elsewhere, &["cancel", cancel])["state"],
        "individual",
        "PRODUCT: cancelling a node-free invitation left an enrollment"
    );
    let remote = elsewhere.make_node("remote");
    assert_eq!(
        computer(&elsewhere, &["status"])["this_computer"],
        empty_identity,
        "PRODUCT: creating a chat node replaced the computer identity"
    );
    let start = || {
        let mut daemons = Vec::new();
        for name in names {
            let daemon = Daemon::start(&a, &["--node", name], &[]);
            daemon.expect("its node attached", Duration::from_secs(90), |line| {
                line.starts_with("vox daemon: identity")
                    || line.contains(&format!(
                        "node {name} is held by the daemon already running"
                    ))
            });
            daemons.push(daemon);
        }
        daemons
    };
    let mut daemons = start();
    let person = names[0];
    let manual = |args: &[&str]| {
        let (ok, out, err) = a.run(args, "");
        assert!(
            ok,
            "APPARATUS: staging manual keyring choice {args:?}: {out}{err}"
        );
    };
    // Manual alias/capability and an alias collision must survive automation.
    manual(&[
        "trust",
        "add",
        &fps[2],
        "--name",
        "my-teammate",
        "--drive",
        "--node",
        names[1],
    ]);
    manual(&[
        "trust", "add", &remote, "--name", names[1], "--node", person,
    ]);
    manual(&[
        "trust", "add", &fps[3], "--name", names[3], "--node", names[2],
    ]);
    manual(&["trust", "remove", &fps[3], "--node", names[2]]);

    let room = make_room(&a, person);
    let (ok, link, err) = a.run(&["room", "link", &room, "--node", person], "");
    assert!(ok, "APPARATUS: personal node's invite: {err}");
    let link = link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("APPARATUS: the personal node printed a room link");
    let join = |node: &str| {
        let (ok, out, err) = a.run(
            &[
                "room",
                "join",
                link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(ok, "PRODUCT: local node {node} could not join: {out}{err}");
        assert!(
            !out.contains("Your name for") && !err.contains("Your name for"),
            "PRODUCT: a known local node asked for its name: {out}{err}"
        );
    };
    join(names[1]);
    join(names[2]);

    let ring = |node: &str| {
        let (ok, out, err) = a.run(&["trust", "list", "--node", node], "");
        assert!(
            ok,
            "PRODUCT: {node}'s keyring could not be read: {out}{err}"
        );
        assert!(
            !out.contains("Your name for") && !err.contains("passphrase:"),
            "PRODUCT: local trust required a prompt: {out}{err}"
        );
        out
    };
    let absent = |node: &str, fp: &str| {
        let shown = ring(node);
        assert!(
            !shown.contains(fp),
            "PRODUCT: {node} unexpectedly trusts {fp}: {shown}"
        );
    };
    let has = |node: &str, fp: &str, alias: &str, drive: bool| {
        ring(node).lines().any(|line| {
            line.contains(fp) && line.contains(alias) && line.contains("read + drive") == drive
        })
    };
    // Joining rooms without any saved personal node must not enable local trust.
    absent(person, &fps[1]);
    absent(names[1], &fps[0]);
    absent(names[2], &fps[1]);
    absent(names[3], &fps[1]);
    // A detached passphrase-protected node is Locked in the app's vocabulary (ADR-031 CW-1).
    let (ok, out, err) = a.run(&["node", "detach", names[3]], "");
    assert!(ok, "APPARATUS: locking the late local node: {out}{err}");

    // Stage exactly the setting Vox.app persists when the person selects their node.
    std::fs::create_dir_all(a.cfg.join("app")).expect("APPARATUS: app choice directory");
    std::fs::write(a.cfg.join("app/node"), format!("{person}\n"))
        .expect("APPARATUS: saved personal-node choice");
    assert!(
        wait_until(Duration::from_secs(45), || {
            has(names[1], &fps[0], person, true) && has(names[2], &fps[0], person, true)
        }),
        "PRODUCT: personal drive was not granted; {} said: {}; {} said: {}; log: {}",
        names[1],
        ring(names[1]),
        names[2],
        ring(names[2]),
        a.log()
    );
    assert!(
        has(names[1], &fps[2], "my-teammate", true),
        "PRODUCT: local trust overwrote a custom alias or stronger manual grant: {}",
        ring(names[1])
    );
    let collision = format!("{}#{}", names[1], &fps[1][..6]);
    assert!(
        has(person, &fps[1], &collision, false),
        "PRODUCT: the known local name did not get the displayed fingerprint suffix: {}",
        ring(person)
    );
    absent(names[2], &fps[3]);
    let (ok, out, err) = a.run(&["trust", "list", "--node", names[3]], "");
    assert!(
        !ok,
        "PRODUCT: local trust unlocked a node by itself: {out}{err}"
    );
    let (ok, out, err) = a.run(
        &["node", "attach", names[3], "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        ok,
        "PRODUCT: the person could not make their local node Ready: {out}{err}"
    );
    assert!(
        wait_until(Duration::from_secs(30), || has(
            names[3], &fps[1], names[1], false
        )),
        "PRODUCT: a formerly Locked node did not receive its local trust when Ready: {}",
        ring(names[3])
    );
    absent(names[3], &fps[2]);
    absent(names[3], &fps[0]); // It reads another local node, but does not share the personal room yet.
    join(names[3]);
    assert!(
        wait_until(Duration::from_secs(30), || has(
            names[3], &fps[0], person, true
        )),
        "PRODUCT: joining the personal room did not grant personal drive: {}",
        ring(names[3])
    );
    // This node has had no manual keyring operation. Its automatic grants must not open the
    // passphrase window, which is a permission the person sees in status.
    let (ok, out, err) = a.run(&["status", "--json", "--node", names[3]], "");
    assert!(
        ok,
        "PRODUCT: could not inspect the node's keyring window: {out}{err}"
    );
    let status: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("PRODUCT: status was not JSON: {e}: {out}"));
    assert!(
        status
            .get("keyring_open_secs")
            .is_some_and(serde_json::Value::is_null),
        "PRODUCT: automatic local trust opened the keyring passphrase window: {out}"
    );
    for (i, node) in names.iter().enumerate() {
        for (j, other) in names.iter().enumerate() {
            if i == j || matches!((i, j), (2, 3) | (3, 2)) {
                continue;
            }
            let alias: &str = if (i, j) == (1, 2) {
                "my-teammate"
            } else if (i, j) == (0, 1) {
                &collision
            } else {
                other
            };
            let drive = j == 0 || (i, j) == (1, 2);
            assert!(
                wait_until(Duration::from_secs(30), || has(node, &fps[j], alias, drive)),
                "PRODUCT: {node}'s entry for {other} must say {alias} and drive={drive}: {}",
                ring(node)
            );
        }
        let (ok, out, err) = a.run(&["decisions", "--node", node, "--json"], "");
        assert!(
            ok && out.contains("local trust rule"),
            "PRODUCT: {node}'s decision record omitted automatic local trust: {out}{err}"
        );
    }
    // A public keyring entry is useful only if the nodes can read a real room message.
    let text = "local trust lets us work together";
    let (ok, out, err) = a.run(&["room", "post", &room, text, "--node", names[3]], "");
    assert!(
        ok,
        "PRODUCT: automatically trusted node could not post: {out}{err}"
    );
    let mut local_received = (false, String::new(), String::new());
    assert!(
        wait_until(Duration::from_secs(30), || {
            local_received = a.run(&["room", "read", &room, "--node", person], "");
            local_received.0 && local_received.1.contains(text)
        }),
        "PRODUCT: personal node could not read its automatically trusted local member: {:?}; reader status {:?}; writer status {:?}; log: {}",
        local_received,
        a.run(&["status", "--json", "--node", person], ""),
        a.run(&["status", "--json", "--node", names[3]], ""),
        a.log()
    );
    // The worker's real Session is visible and addressable to the personal node before narrowing.
    const REVOKE_SESSION: &str = "79979979-aaaa-4bbb-8ccc-000000001113";
    let transcript = a._tmp.path().join("revocation-transcript.jsonl");
    std::fs::write(&transcript, "").expect("APPARATUS: synthetic Session transcript");
    let payload = serde_json::json!({
        "session_id": REVOKE_SESSION,
        "hook_event_name": "UserPromptSubmit",
        "cwd": a._tmp.path(),
        "transcript_path": transcript,
        "prompt": "local revocation Session",
    });
    let mut hook = a
        .cmd(&[
            "agent", "hook", "--node", names[1], "--room", &room, "--format", "text",
        ])
        .env("CLAUDE_CODE_ENTRYPOINT", "cli")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start Session hook");
    hook.stdin
        .take()
        .expect("APPARATUS: hook stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("APPARATUS: write Session hook");
    let hook_output = hook
        .wait_with_output()
        .expect("APPARATUS: collect Session hook");
    assert!(
        hook_output.status.success(),
        "APPARATUS: Session hook failed: {}",
        String::from_utf8_lossy(&hook_output.stderr)
    );
    let target = format!("{}/{REVOKE_SESSION}", fps[1]);
    let mut attempt = (false, String::new(), String::new());
    assert!(
        wait_until(Duration::from_secs(45), || {
            attempt = a.run(
                &[
                    "room",
                    "post",
                    &room,
                    "--to",
                    &target,
                    "before-revocation",
                    "--node",
                    person,
                ],
                "",
            );
            attempt.0
        }),
        "APPARATUS: personal node could not address the staged Session: {attempt:?}"
    );
    let started = Instant::now();
    manual(&["trust", "read", &fps[0], "--node", names[1]]);
    // Reasserting ordinary trust is not an explicit grant of Drive.
    manual(&[
        "trust", "add", &fps[0], "--name", person, "--node", names[1],
    ]);
    for _ in 0..15 {
        let shown = ring(names[1]);
        eprintln!(
            "[proof] revocation +{:?}: {}",
            started.elapsed(),
            shown.trim()
        );
        std::thread::sleep(Duration::from_secs(1));
    }
    let shown = ring(names[1]);
    eprintln!(
        "[proof] revocation +{:?}: {}",
        started.elapsed(),
        shown.trim()
    );
    assert!(
        shown
            .lines()
            .any(|line| line.contains(&fps[0]) && line.ends_with("read")),
        "PRODUCT: explicit read-only choice was reversed after 15s: {shown}"
    );
    let (ok, out, err) = a.run(
        &[
            "room",
            "post",
            &room,
            "--to",
            &target,
            "after-revocation",
            "--node",
            person,
        ],
        "",
    );
    assert!(
        !ok && format!("{out}{err}").contains("this node cannot read that Session"),
        "PRODUCT: after 15 seconds Session addressing did not refuse for lack of read access: {out}{err}"
    );
    let (ok, out, err) = a.run(
        &[
            "room",
            "session",
            &room,
            REVOKE_SESSION,
            "--say",
            "must not arrive",
            "--node",
            person,
        ],
        "",
    );
    assert!(
        !ok && format!("{out}{err}").contains("this node cannot read that Session"),
        "PRODUCT: after 15 seconds Drive did not refuse for lack of Session read access: {out}{err}"
    );

    manual(&["trust", "remove", &fps[3], "--node", names[1]]);
    absent(names[1], &fps[3]);
    // Stop only this proof's daemon, then reopen the same identities, room and keyrings.
    let pid = a.lock_pid().expect("APPARATUS: the scratch daemon pid");
    stop_pid(pid);
    daemons.clear();
    daemons = start();
    // A saved grant only proves the keyring loaded. Join a new local node and wait for its
    // first personal-drive grant, so removal assertions run after automation has resumed.
    let fresh = "new-after-restart";
    let fresh_fp = a.make_node(fresh);
    let daemon = Daemon::start(&a, &["--node", fresh], &[]);
    daemon.expect("the new node attached", Duration::from_secs(90), |line| {
        line.contains(&format!(
            "node {fresh} is held by the daemon already running"
        ))
    });
    daemons.push(daemon);
    let (ok, link, err) = a.run(&["room", "link", &room, "--node", person], "");
    assert!(ok, "APPARATUS: the restarted room's link: {link}{err}");
    let link = link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("APPARATUS: the restarted room printed no link");
    let (ok, out, err) = a.run(
        &[
            "room",
            "join",
            link,
            "--node",
            fresh,
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(ok, "PRODUCT: the new local node could not join: {out}{err}");
    assert!(
        wait_until(Duration::from_secs(45), || {
            has(fresh, &fps[0], person, true) && has(person, &fresh_fp, fresh, false)
        }),
        "PRODUCT: local trust did not resume for the new node after restart: {}; {}",
        ring(fresh),
        ring(person)
    );
    assert!(
        wait_until(Duration::from_secs(45), || has(
            names[3], &fps[0], person, true
        )),
        "PRODUCT: personal drive was lost after restart: {}",
        ring(names[3])
    );
    assert!(
        has(names[1], &fps[0], person, false),
        "PRODUCT: the explicit read-only choice did not survive restart: {}",
        ring(names[1])
    );
    absent(names[1], &fps[3]);
    absent(names[2], &fps[3]);
    absent(names[3], &fps[2]);
    assert!(
        has(names[1], &fps[2], "my-teammate", true),
        "PRODUCT: restart lost the pre-existing custom alias or drive grant: {}",
        ring(names[1])
    );
    manual(&[
        "trust",
        "add",
        &fps[3],
        "--name",
        "back-by-choice",
        "--node",
        names[1],
    ]);
    assert!(
        has(names[1], &fps[3], "back-by-choice", false),
        "PRODUCT: the person could not restore a removed local peer by hand: {}",
        ring(names[1])
    );
    pair_computers(
        &a,
        &elsewhere,
        &fps,
        &remote,
        fresh,
        &fresh_fp,
        &room,
        &mut daemons,
    );
    close_expired_pairing();
}

/// ADR-057 IO-17, H-14 (#1631): one `vox computer phone` approves a phone on a computer: one
/// computer-level trust relationship (the decider's ruling R23). The phone is a node on a scratch
/// account of its own, standing in for the iPhone's embedded node; the read trust it is to give
/// the computer's nodes from one review (H-15) is typed here as `vox trust add`. Every verdict
/// below reads what a finished command left: the keyring a node shows, the status the daemon gives
/// and the decision it recorded, right after the command that made the change returned. Only the
/// phone's Session listing waits on the network, and a give-up there with both daemons alive is
/// CANNOT MEASURE.
///
/// Not a claim here, and not a gap: a program of the same login reaching the daemon's socket
/// directly can approve a phone, as it can pair a computer. That is inside the stated boundary:
/// ADR-035 says of computer trust "Its protection is the OS-account boundary; it does not protect
/// against a copied data root or a compromised account", and the decider confirmed it for phone
/// approval (rulings R23 and R24, 2026-12-10). The manual says so where it describes both.
///
/// 1. Declining the confirmation approves nothing, and a node of this computer is no phone.
/// 2. Approving: the policy is shown before the person is asked; the agent nodes grant read and
///    drive and the status and decision record say so; the personal node, staged exactly as
///    Vox.app saves its binding (`vox computer personal` and `app/node`), grants nothing.
/// 3. After a restart, agent nodes made later, one with no passphrase and one with one, grant
///    when each is Ready, before its attach returns.
/// 4. From the phone, every agent node's Session is drivable and the personal node's is not; no
///    agent node gives another drive.
/// 5. Vox.app bound to agent-one instead: agent-one withdraws what the approval gave the phone.
/// 6. The person gives the phone drive on agent-two themselves (`vox trust drive`), then binds
///    Vox.app to agent-two: that grant is theirs and stays.
/// 7. The phone-like node's own computer is paired with this one, that node its personal node:
///    this computer's agent nodes give it the drive My Computers provides (ADR-035 CT-4), and the
///    approval's withdrawal takes none of it. That computer then clears its personal node: no
///    node here gives it drive, the approval's grants included (FX-3).
///
/// Mutants, each red PRODUCT on its own assertion: the refusal of a node of this computer as a
/// phone dropped (claim 1); `reconcile_phones` dropped from the Ready attach (claim 3); the
/// personal node's withdrawal in `reconcile_phones_with` dropped (claims 2 and 5); a person's
/// change no longer clearing the entry's approval origin (claim 6); `describe_phones_with`
/// describing no node (claim 2, status); the decision's "phone approval" words changed (claim 2,
/// decision); eligibility dropped, both the pass's skip of a phone that is a node and the actor's
/// refusal of a computer-covered peer (claim 7, cleared); computer policy's takeover dropped,
/// both the managed write's clearing of the origin and the withdrawal's refusal of a covered
/// peer (claim 7, personal); the confirmation ignored (claim 1).
///
/// Not staged: a crash during a grant or a withdrawal. Neither can be stopped with a shipped
/// command and no knob, so this rests on review: the grant and the record of what granted it
/// (`Keyring::phone_origin`: the approval's generation and the read the write found) are one
/// sealed keyring write, and so is a withdrawal or a person's own change with the clearing of
/// that record. A crash leaves the entry before or after that one write, never between.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn a_phone_approved_on_a_computer_drives_its_agent_nodes_now_and_later() {
    use vox_core::node::computer::PHONE_POLICY;
    watchdog::arm();
    let pc = Account::new();
    let phone = Account::new();
    let names = [
        "personal",
        "agent-one",
        "agent-two",
        "agent-three",
        "agent-four",
    ];
    let mut fps: Vec<String> = names[..3].iter().map(|n| pc.make_node(n)).collect();
    let phone_fp = phone.make_node("phone");
    let attach = |a: &Account, node: &str| {
        let (ok, out, err) = a.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT (staging): attach {node}: {out}{err}");
    };
    for name in &names[..3] {
        attach(&pc, name);
    }
    attach(&phone, "phone");
    // What Vox.app saves when the person binds it to their node (AppModel.remember).
    let bind_app = |node: &str| {
        computer(&pc, &["personal", node]);
        std::fs::create_dir_all(pc.cfg.join("app")).expect("APPARATUS: app choice directory");
        std::fs::write(pc.cfg.join("app/node"), format!("{node}\n"))
            .expect("APPARATUS: saved personal-node choice");
    };
    bind_app(names[0]);

    // One room of the phone's, joined by every node of the computer.
    let room = make_room(&phone, "phone");
    let (ok, link, err) = phone.run(&["room", "link", &room, "--node", "phone"], "");
    assert!(ok, "PRODUCT (staging): the phone's room link: {err}");
    let link = link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("PRODUCT (staging): the phone printed no room link")
        .to_owned();
    let join = |node: &str, fp: &str| {
        let (ok, out, err) = pc.run(
            &[
                "room",
                "join",
                &link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(
            ok,
            "PRODUCT (staging): {node} could not join the phone's room: {out}{err}"
        );
        let (ok, out, err) =
            phone.run(&["trust", "add", fp, "--name", node, "--node", "phone"], "");
        assert!(
            ok,
            "PRODUCT (staging): the phone could not trust {node} to read: {out}{err}"
        );
    };
    for (name, fp) in names.iter().zip(&fps) {
        join(name, fp);
    }
    let ring = |node: &str| {
        let (ok, out, err) = pc.run(&["trust", "list", "--node", node], "");
        assert!(
            ok,
            "PRODUCT: {node}'s keyring could not be read: {out}{err}"
        );
        out
    };
    let drives = |node: &str, fp: &str| {
        ring(node)
            .lines()
            .any(|line| line.contains(fp) && line.contains("read + drive"))
    };
    let approve = |fingerprint: &str, answer: &str| {
        pc.run(
            &["computer", "phone", fingerprint, "--name", "my-phone"],
            answer,
        )
    };
    // Each node's state for the phone, as `vox computer status --json` gives it.
    let states = || {
        let status = computer(&pc, &["status"]);
        status["phones"]
            .as_array()
            .and_then(|phones| {
                phones
                    .iter()
                    .find(|p| p["fingerprint"] == phone_fp.as_str())
            })
            .map(|p| {
                p["nodes"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|n| {
                        (
                            n["name"].as_str().unwrap_or_default().to_owned(),
                            n["state"].as_str().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
    };
    let state_of = |node: &str| states().and_then(|s| s.get(node).cloned());

    // 1. Declined, or not a phone: nothing is approved.
    let (ok, out, err) = approve(&phone_fp, "n\n");
    assert!(
        !ok && states().is_none() && !ring(names[1]).contains(&phone_fp),
        "PRODUCT: a declined approval approved the phone: {out}{err}; {}",
        ring(names[1])
    );
    let (ok, out, err) = approve(&fps[1], "y\n");
    assert!(
        !ok && err.contains("is a node of this computer"),
        "PRODUCT: an agent node was approved as a phone: {out}{err}"
    );

    // 2. Approving.
    let (ok, out, err) = approve(&phone_fp, "y\n");
    assert!(ok, "PRODUCT: vox computer phone failed: {out}{err}");
    let told = err.find(PHONE_POLICY);
    let asked = err.find("Approve this phone?");
    assert!(
        told.zip(asked).is_some_and(|(told, asked)| told < asked),
        "PRODUCT: the person was not told what drive gives the phone before approving: {err}"
    );
    let now = states();
    assert!(
        now.as_ref().is_some_and(|s| {
            s.get(names[1]).map(String::as_str) == Some("granted")
                && s.get(names[2]).map(String::as_str) == Some("granted")
                && s.get(names[0]).map(String::as_str) == Some("personal")
        }),
        "PRODUCT: computer status does not say which nodes granted the approved phone: {now:?}"
    );
    for node in &names[1..3] {
        assert!(
            drives(node, &phone_fp),
            "PRODUCT: agent node {node} did not grant the approved phone read and drive: {}",
            ring(node)
        );
    }
    assert!(
        !ring(names[0]).contains(&phone_fp),
        "PRODUCT: the personal node, the one Vox.app is bound to, granted the phone: {}",
        ring(names[0])
    );
    let (ok, out, err) = pc.run(&["decisions", "--node", names[1], "--json"], "");
    assert!(
        ok && out.contains("phone approval"),
        "PRODUCT: agent-one's decision record does not say the phone's trust came from the \
         phone approval: {out}{err}"
    );

    // 3. Later: the daemon restarts, and agent nodes are made afterwards.
    stop_pid(
        pc.lock_pid()
            .expect("APPARATUS: the computer's scratch daemon"),
    );
    for name in &names[..3] {
        attach(&pc, name);
    }
    let (ok, out, err) = pc.run_env(
        &["id", "--node", names[3]],
        "",
        &[("VOX_IDENTITY_PASSPHRASE", "")],
    );
    assert!(ok, "PRODUCT (staging): vox id for {}: {out}{err}", names[3]);
    fps.push(out.trim().to_owned());
    let empty = pc._tmp.path().join("empty-passphrase");
    std::fs::write(&empty, "\n").expect("APPARATUS: empty passphrase file");
    let empty = empty.to_str().expect("APPARATUS: UTF-8 path").to_owned();
    let (ok, out, err) = pc.run(
        &["node", "attach", names[3], "--passphrase-file", &empty],
        "",
    );
    assert!(ok, "PRODUCT (staging): attach {}: {out}{err}", names[3]);
    assert!(
        drives(names[3], &phone_fp) && state_of(names[3]).as_deref() == Some("granted"),
        "PRODUCT: {}, made after the approval with no passphrase, did not grant the phone read \
         and drive when it was Ready: {}; {:?}",
        names[3],
        ring(names[3]),
        states()
    );
    fps.push(pc.make_node(names[4]));
    attach(&pc, names[4]);
    assert!(
        drives(names[4], &phone_fp) && state_of(names[4]).as_deref() == Some("granted"),
        "PRODUCT: {}, made after the approval with a passphrase, did not grant the phone read \
         and drive when it was Ready: {}; {:?}",
        names[4],
        ring(names[4]),
        states()
    );
    join(names[3], &fps[3]);
    join(names[4], &fps[4]);

    // 4. Each node of the computer opens a Session in the room, as its harness's hook does.
    for (n, name) in names.iter().enumerate() {
        let session = format!("14141414-aaaa-4bbb-8ccc-00000000000{n}");
        let transcript = pc._tmp.path().join(format!("{name}.jsonl"));
        std::fs::write(&transcript, "").expect("APPARATUS: Session transcript");
        let payload = serde_json::json!({
            "session_id": session,
            "hook_event_name": "UserPromptSubmit",
            "cwd": pc._tmp.path(),
            "transcript_path": transcript,
            "prompt": "steered from the phone",
        });
        let mut hook = pc
            .cmd(&[
                "agent", "hook", "--node", name, "--room", &room, "--format", "text",
            ])
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("APPARATUS: start Session hook");
        hook.stdin
            .take()
            .expect("APPARATUS: hook stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("APPARATUS: write Session hook");
        let output = hook.wait_with_output().expect("APPARATUS: Session hook");
        assert!(
            output.status.success(),
            "PRODUCT (staging): {name}'s Session hook failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let listed = || {
        let (ok, out, err) = phone.run(
            &["room", "sessions", &room, "--json", "--node", "phone"],
            "",
        );
        assert!(
            ok,
            "PRODUCT: the phone's Session listing failed: {out}{err}"
        );
        out.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .unwrap_or_else(|e| panic!("PRODUCT: malformed Session listing: {line}; {e}"))
            })
            .collect::<Vec<_>>()
    };
    let drivable = |rows: &[serde_json::Value], fp: &str| {
        rows.iter()
            .any(|row| row["node"] == fp && row["can_drive"] == true)
    };
    let mut rows = Vec::new();
    let all = wait_until(RETURN_WITHIN, || {
        rows = listed();
        fps[1..].iter().all(|fp| drivable(&rows, fp))
    });
    if !all {
        let alive_now = |a: &Account| a.lock_pid().is_some_and(alive);
        assert!(
            alive_now(&pc) && alive_now(&phone),
            "PRODUCT: a daemon ended before the phone could drive every agent node: {rows:?}; \
             computer log: {}; phone log: {}",
            pc.log(),
            phone.log()
        );
        panic!(
            "CANNOT MEASURE: both daemons are alive, but the phone's listing did not show every \
             agent node's Session as drivable after {RETURN_WITHIN:?}: {rows:?}"
        );
    }
    assert!(
        !drivable(&rows, &fps[0]),
        "PRODUCT: the phone may drive the personal node's Session: {rows:?}"
    );
    for (i, node) in names.iter().enumerate().skip(1) {
        for (j, other) in fps.iter().enumerate().skip(1) {
            assert!(
                i == j || !drives(node, other),
                "PRODUCT: agent node {node} gave agent node {} drive: {}",
                names[j],
                ring(node)
            );
        }
    }

    // 5. Vox.app bound to agent-one: it may no longer grant the phone anything.
    bind_app(names[1]);
    assert!(
        !ring(names[1]).contains(&phone_fp) && state_of(names[1]).as_deref() == Some("personal"),
        "PRODUCT: agent-one, now the node Vox.app is bound to, kept the phone's grant: {}; {:?}",
        ring(names[1]),
        states()
    );

    // 6. The person's own grant is theirs: binding Vox.app to that node leaves it.
    let (ok, out, err) = pc.run(&["trust", "drive", &phone_fp, "--node", names[2]], "");
    assert!(
        ok,
        "PRODUCT (staging): the person could not give the phone drive: {out}{err}"
    );
    bind_app(names[2]);
    assert!(
        drives(names[2], &phone_fp) && state_of(names[2]).as_deref() == Some("personal"),
        "PRODUCT: binding Vox.app to agent-two withdrew the drive its person gave the phone: {}; \
         {:?}",
        ring(names[2]),
        states()
    );

    // 7. The phone-like node's computer, with that node as its personal node, is paired with
    //    this one.
    computer(&phone, &["personal", "phone"]);
    let invitation = computer(&pc, &["pair"]);
    let code = invitation["invite_link"]
        .as_str()
        .expect("PRODUCT (staging): Add Computer showed no pairing code")
        .to_owned();
    let (ok, out, err) = phone.run(&["computer", "pair", &code, "--json"], "yes\n");
    assert!(
        ok,
        "PRODUCT (staging): the phone-like computer could not approve pairing: {out}{err}"
    );
    let reviewed: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): computer pair --json was not one JSON document: {e}: {out}")
    });
    let operation = reviewed["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT (staging): pairing showed no operation")
        .to_owned();
    computer(&pc, &["approve", &operation]);
    // Both computers confirmed, with this computer's roster showing the phone-like node as its
    // computer's personal node or not.
    let confirmed = |personal: bool| {
        let mut seen = (serde_json::Value::Null, serde_json::Value::Null);
        if !wait_until(RETURN_WITHIN, || {
            seen = (computer(&pc, &["status"]), computer(&phone, &["status"]));
            seen.0["state"] == "confirmed"
                && seen.1["state"] == "confirmed"
                && seen.0["nodes"].as_array().is_some_and(|nodes| {
                    nodes
                        .iter()
                        .any(|n| n["fingerprint"] == phone_fp.as_str() && n["personal"] == personal)
                })
        }) {
            let alive_now = |a: &Account| a.lock_pid().is_some_and(alive);
            assert!(
                alive_now(&pc) && alive_now(&phone),
                "PRODUCT (staging): a daemon ended before the pairing was confirmed: {seen:?}"
            );
            panic!(
                "CANNOT MEASURE: both daemons are alive, but the pairing was not confirmed with \
                 the phone-like node personal={personal} after {RETURN_WITHIN:?}: {seen:?}"
            );
        }
    };
    confirmed(true);
    // Apply the approval once more, now that the phone is a paired computer's node: My
    // Computers gives that computer's personal node drive from this computer's agent nodes
    // (ADR-035 CT-4), and the approval's withdrawal takes none of it.
    computer(&pc, &["personal", names[2]]);
    for node in names.iter().filter(|node| **node != names[2]) {
        assert!(
            drives(node, &phone_fp),
            "PRODUCT: {node} does not give the paired computer's personal node the drive My \
             Computers provides: {}",
            ring(node)
        );
    }
    // That computer clears its personal node: My Computers gives its node read, and the
    // approval gives no drive back (FX-3).
    computer(&phone, &["personal", "--clear"]);
    confirmed(false);
    computer(&pc, &["personal", names[2]]);
    for node in names {
        assert!(
            !drives(node, &phone_fp),
            "PRODUCT: {node} gives the phone drive after its node became a paired computer's \
             node: {}",
            ring(node)
        );
    }
}

/// ADR-057 IO-17, H-16 (#1633), the journey above carried on: **Remove Phone** on one computer
/// of a pair takes back what the approval gave the phone on both, through the shipped `vox`
/// binary in three scratch accounts (computer one with agent-a and agent-b,
/// computer two with agent-c, the phone-like node). The person gave the phone read on agent-a and
/// agent-c themselves before approving it.
///
/// 1. Out of a group: a declined removal changes nothing; Remove Phone takes agent-b's grant back
///    and leaves agent-a the read its person gave; a fresh approval grants again.
/// 2. Paired, both approving, computer two stopped: Remove Phone on computer one takes the grants
///    back there at once; the phone's drive of agent-a's Session is refused in the product's
///    words; the phone's own keyring is unchanged; status shows computer two pending.
/// 3. Computer two returns with the approval it saved before the removal: it applies the removal
///    (agent-c keeps only its person's read) and computer one shows it applied.
/// 4. Computer one restarts with its approval state saved: nothing is granted again. A fresh
///    approval there grants again, and on computer one only.
/// 5. Remove Phone on computer two of a phone it never approved: its status shows the removal
///    with each computer, and so does computer one once it holds it; computer one's fresh
///    approval of the first phone still grants.
/// 6. Computer two is removed from the group and retires it, then restarts: the removal it
///    learned in step 3 still holds, without the group's history.
///
/// Mutants, each red PRODUCT, run once: the removal not kept on an approval it retires (claim 3);
/// no removed row where a phone was never approved (claim 5); the saved removal not read back
/// on load (claim 4); a fresh approval not naming the removals before it (claim 5); removed
/// approvals withdrawn nowhere (claim 1); the confirmation ignored (claim 1); every computer
/// reported applied (claim 2); the read baseline ignored (claim 2).
///
/// Not here: the phone being told which computer removed it, which is to travel on the
/// computer-to-phone channel story H-15 builds. A removal a computer signed on a membership it
/// had already lost is the arrival-order proof below.
/// Not claimed here: the change of the Session keys the phone held, which is the loss-of-drive
/// path every withdrawal takes (ADR-029 SC-2b; `a_session_is_sealed_to_drive_proof`, claim 2).
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn a_removed_phone_loses_its_approval_on_every_paired_computer() {
    watchdog::arm();
    let one = Account::new();
    let two = Account::new();
    let phone = Account::new();
    let fp_a = one.make_node("agent-a");
    let fp_b = one.make_node("agent-b");
    let fp_c = two.make_node("agent-c");
    let phone_fp = phone.make_node("phone");
    let attach = |a: &Account, node: &str| {
        let (ok, out, err) = a.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT (staging): attach {node}: {out}{err}");
    };
    attach(&one, "agent-a");
    attach(&one, "agent-b");
    attach(&two, "agent-c");
    attach(&phone, "phone");
    let room = make_room(&phone, "phone");
    let (ok, link, err) = phone.run(&["room", "link", &room, "--node", "phone"], "");
    assert!(ok, "PRODUCT (staging): the phone's room link: {err}");
    let link = link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("PRODUCT (staging): the phone printed no room link")
        .to_owned();
    for (a, node, fp) in [
        (&one, "agent-a", &fp_a),
        (&one, "agent-b", &fp_b),
        (&two, "agent-c", &fp_c),
    ] {
        let (ok, out, err) = a.run(
            &[
                "room",
                "join",
                &link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(
            ok,
            "PRODUCT (staging): {node} could not join the phone's room: {out}{err}"
        );
        let (ok, out, err) =
            phone.run(&["trust", "add", fp, "--name", node, "--node", "phone"], "");
        assert!(
            ok,
            "PRODUCT (staging): the phone could not trust {node} to read: {out}{err}"
        );
    }
    // The person's own read of the phone, before any approval.
    for (a, node) in [(&one, "agent-a"), (&two, "agent-c")] {
        let (ok, out, err) = a.run(
            &["trust", "add", &phone_fp, "--name", "phone", "--node", node],
            "",
        );
        assert!(
            ok,
            "PRODUCT (staging): {node}'s person could not trust the phone to read: {out}{err}"
        );
    }
    let ring = |a: &Account, node: &str| -> String {
        let mut seen = (false, String::new(), String::new());
        if !wait_until(CHANGE_SHOWN_WITHIN, || {
            seen = a.run(&["trust", "list", "--node", node], "");
            !seen.2.contains("is applying a new computer trust revision")
        }) {
            panic!(
                "CANNOT MEASURE: {node} was still applying computer trust after \
                 {CHANGE_SHOWN_WITHIN:?}: {}",
                seen.2
            );
        }
        assert!(
            seen.0,
            "PRODUCT: {node}'s keyring could not be read: {}{}",
            seen.1, seen.2
        );
        seen.1
    };
    let line = |a: &Account, node: &str| {
        ring(a, node)
            .lines()
            .find(|line| line.contains(&phone_fp))
            .map(str::to_owned)
    };
    let drives =
        |a: &Account, node: &str| line(a, node).is_some_and(|l| l.contains("read + drive"));
    let reads_only = |a: &Account, node: &str| {
        line(a, node).is_some_and(|l| l.contains("read") && !l.contains("read + drive"))
    };
    let approve = |a: &Account| {
        let (ok, out, err) = a.run(
            &["computer", "phone", &phone_fp, "--name", "my-phone"],
            "y\n",
        );
        assert!(ok, "PRODUCT: vox computer phone failed: {out}{err}");
    };
    let remove = |a: &Account, answer: &str| {
        a.run(
            &["computer", "phone", &phone_fp, "--remove", "--json"],
            answer,
        )
    };
    let shown = |status: &serde_json::Value| {
        status["phones"]
            .as_array()
            .and_then(|phones| {
                phones
                    .iter()
                    .find(|p| p["fingerprint"] == phone_fp.as_str())
            })
            .cloned()
    };
    let applied_at = |status: &serde_json::Value, computer: &serde_json::Value| {
        shown(status).and_then(|p| {
            p["computers"].as_array().and_then(|computers| {
                computers
                    .iter()
                    .find(|c| c["fingerprint"] == computer["fingerprint"])
                    .and_then(|c| c["applied"].as_bool())
            })
        })
    };
    let alive_now = |a: &Account| a.lock_pid().is_some_and(alive);

    // 1. Out of a group.
    approve(&one);
    assert!(
        drives(&one, "agent-a") && drives(&one, "agent-b"),
        "PRODUCT (staging): computer one's agent nodes did not grant the approved phone: {}{}",
        ring(&one, "agent-a"),
        ring(&one, "agent-b")
    );
    let (ok, out, err) = remove(&one, "n\n");
    assert!(
        !ok && drives(&one, "agent-b"),
        "PRODUCT: a declined removal removed the phone: {out}{err}; {}",
        ring(&one, "agent-b")
    );
    let (ok, out, err) = remove(&one, "y\n");
    assert!(
        ok,
        "PRODUCT: vox computer phone --remove failed: {out}{err}"
    );
    assert!(
        err.contains(vox_core::node::computer::PHONE_REMOVAL),
        "PRODUCT: the person was not told what removing the phone does: {err}"
    );
    assert!(
        line(&one, "agent-b").is_none() && reads_only(&one, "agent-a"),
        "PRODUCT: out of a group, Remove Phone did not take back exactly what the approval \
         gave: agent-b {}; agent-a {}",
        ring(&one, "agent-b"),
        ring(&one, "agent-a")
    );
    approve(&one);
    assert!(
        drives(&one, "agent-b"),
        "PRODUCT: a fresh approval after the removal did not grant again: {}",
        ring(&one, "agent-b")
    );

    // 2. Paired, both approving, computer two stopped.
    let invitation = computer(&one, &["pair"]);
    let code = invitation["invite_link"]
        .as_str()
        .expect("PRODUCT (staging): Add Computer showed no pairing code")
        .to_owned();
    let (ok, out, err) = two.run(&["computer", "pair", &code, "--json"], "yes\n");
    assert!(
        ok,
        "PRODUCT (staging): computer two could not approve pairing: {out}{err}"
    );
    let reviewed: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): computer pair --json was not one JSON document: {e}: {out}")
    });
    let operation = reviewed["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT (staging): pairing showed no operation")
        .to_owned();
    computer(&one, &["approve", &operation]);
    let mut seen = (serde_json::Value::Null, serde_json::Value::Null);
    if !wait_until(RETURN_WITHIN, || {
        seen = (computer(&one, &["status"]), computer(&two, &["status"]));
        seen.0["state"] == "confirmed" && seen.1["state"] == "confirmed"
    }) {
        assert!(
            alive_now(&one) && alive_now(&two),
            "PRODUCT (staging): a daemon ended before the pairing was confirmed: {seen:?}"
        );
        panic!(
            "CANNOT MEASURE: both daemons are alive, but the pairing was not confirmed after \
             {RETURN_WITHIN:?}: {seen:?}"
        );
    }
    let two_id = seen.1["this_computer"].clone();
    approve(&two);
    assert!(
        drives(&one, "agent-a") && drives(&one, "agent-b") && drives(&two, "agent-c"),
        "PRODUCT (staging): the paired computers' agent nodes did not grant the approved phone: \
         {}{}{}",
        ring(&one, "agent-a"),
        ring(&one, "agent-b"),
        ring(&two, "agent-c")
    );
    // Each agent node opens a Session in the room, as its harness's hook does.
    let session = |n: usize| format!("16161616-aaaa-4bbb-8ccc-00000000000{n}");
    let hook = |a: &Account, node: &str, n: usize, prompt: &str| {
        let transcript = a._tmp.path().join(format!("{node}.jsonl"));
        if !transcript.exists() {
            std::fs::write(&transcript, "").expect("APPARATUS: Session transcript");
        }
        let payload = serde_json::json!({
            "session_id": session(n),
            "hook_event_name": "UserPromptSubmit",
            "cwd": a._tmp.path(),
            "transcript_path": transcript,
            "prompt": prompt,
        });
        let mut hook = a
            .cmd(&[
                "agent", "hook", "--node", node, "--room", &room, "--format", "text",
            ])
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("APPARATUS: start Session hook");
        hook.stdin
            .take()
            .expect("APPARATUS: hook stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("APPARATUS: write Session hook");
        let output = hook.wait_with_output().expect("APPARATUS: Session hook");
        assert!(
            output.status.success(),
            "PRODUCT (staging): {node}'s Session hook failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    hook(&one, "agent-a", 0, "steered from the phone");
    hook(&one, "agent-b", 1, "steered from the phone");
    hook(&two, "agent-c", 2, "steered from the phone");
    let listed = || {
        let (ok, out, err) = phone.run(
            &["room", "sessions", &room, "--json", "--node", "phone"],
            "",
        );
        assert!(
            ok,
            "PRODUCT: the phone's Session listing failed: {out}{err}"
        );
        out.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line)
                    .unwrap_or_else(|e| panic!("PRODUCT: malformed Session listing: {line}; {e}"))
            })
            .collect::<Vec<_>>()
    };
    let drivable = |rows: &[serde_json::Value], fp: &str| {
        rows.iter()
            .any(|row| row["node"] == fp && row["can_drive"] == true)
    };
    let mut rows = Vec::new();
    if !wait_until(RETURN_WITHIN, || {
        rows = listed();
        [&fp_a, &fp_b, &fp_c].iter().all(|fp| drivable(&rows, fp))
    }) {
        assert!(
            alive_now(&one) && alive_now(&two) && alive_now(&phone),
            "PRODUCT (staging): a daemon ended before the phone could drive every agent node: \
             {rows:?}"
        );
        panic!(
            "CANNOT MEASURE: every daemon is alive, but the phone's listing did not show every \
             agent node's Session as drivable after {RETURN_WITHIN:?}: {rows:?}"
        );
    }
    let say = || {
        phone.run(
            &[
                "room",
                "session",
                &room,
                &session(0),
                "--say",
                "from the phone",
                "--node",
                "phone",
            ],
            "",
        )
    };
    let refused = |said: &str| {
        // Said by agent-a (its drive check, or its refusal of the drive stream), by the phone's
        // own listing of it, or by the Session it no longer reads: whichever the phone's node
        // has learned by then.
        said.contains(&vox_agentcomms::drive::no_drive("agent-a"))
            || said.contains("agent-a has not given you drive")
            || said.contains("this node cannot read that Session")
            || said.contains("refused by the peer")
    };
    let (_, out, err) = say();
    assert!(
        !refused(&format!("{out}{err}")),
        "PRODUCT (staging): the phone, approved, was refused drive of agent-a: {out}{err}"
    );
    let keyring = || phone.run(&["trust", "list", "--node", "phone"], "").1;
    let phone_ring = keyring();
    stop_pid(
        two.lock_pid()
            .expect("APPARATUS: computer two's scratch daemon"),
    );
    let (ok, out, err) = remove(&one, "y\n");
    assert!(
        ok,
        "PRODUCT: vox computer phone --remove failed: {out}{err}"
    );
    let removal: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("PRODUCT: the removal's status was not JSON: {e}: {out}"));
    assert!(
        shown(&removal).is_some_and(|p| p["removed"] == true)
            && applied_at(&removal, &two_id) == Some(false),
        "PRODUCT: the removal's status does not show the phone removed and computer two, which \
         is off, pending: {:?}",
        shown(&removal)
    );
    assert!(
        line(&one, "agent-b").is_none() && reads_only(&one, "agent-a"),
        "PRODUCT: Remove Phone did not take back exactly what the approval gave on this \
         computer: agent-b {}; agent-a {}",
        ring(&one, "agent-b"),
        ring(&one, "agent-a")
    );
    // Told the listing changed under it, a person refreshes and tries again; the verdict is the
    // answer that is not that.
    let mut said = (false, String::new(), String::new());
    if !wait_until(CHANGE_SHOWN_WITHIN, || {
        said = say();
        !format!("{}{}", said.1, said.2).contains("the room's Sessions changed")
    }) {
        panic!(
            "CANNOT MEASURE: the phone's listing was still changing after {CHANGE_SHOWN_WITHIN:?}: \
             {}{}",
            said.1, said.2
        );
    }
    let (ok, out, err) = said;
    assert!(
        !ok && refused(&format!("{out}{err}")),
        "PRODUCT: the removed phone's drive of agent-a was not refused: {out}{err}"
    );
    assert_eq!(
        keyring(),
        phone_ring,
        "PRODUCT: removing the phone on a computer changed the phone's own keyring"
    );

    // 3. Computer two returns with the approval it saved before the removal.
    attach(&two, "agent-c");
    let mut status = serde_json::Value::Null;
    if !wait_until(RETURN_WITHIN, || {
        status = computer(&one, &["status"]);
        applied_at(&status, &two_id) == Some(true)
    }) {
        assert!(
            alive_now(&one) && alive_now(&two),
            "PRODUCT (staging): a daemon ended before computer two applied the removal"
        );
        panic!(
            "CANNOT MEASURE: both daemons are alive, but computer one did not show computer two \
             applying the removal after {RETURN_WITHIN:?}: {:?}",
            shown(&status)
        );
    }
    assert!(
        reads_only(&two, "agent-c")
            && shown(&computer(&two, &["status"])).is_some_and(|p| p["removed"] == true),
        "PRODUCT: computer two, back, did not take back what its approval gave the phone: {}; \
         {:?}",
        ring(&two, "agent-c"),
        shown(&computer(&two, &["status"]))
    );

    // 4. Computer one restarts with its approval state saved.
    stop_pid(
        one.lock_pid()
            .expect("APPARATUS: computer one's scratch daemon"),
    );
    attach(&one, "agent-a");
    attach(&one, "agent-b");
    assert!(
        line(&one, "agent-b").is_none() && reads_only(&one, "agent-a"),
        "PRODUCT: after a restart computer one granted the removed phone again: agent-b {}; \
         agent-a {}",
        ring(&one, "agent-b"),
        ring(&one, "agent-a")
    );
    approve(&one);
    assert!(
        drives(&one, "agent-b") && !drives(&two, "agent-c"),
        "PRODUCT: a fresh approval on computer one did not grant there alone: agent-b {}; \
         agent-c {}",
        ring(&one, "agent-b"),
        ring(&two, "agent-c")
    );

    // 5. Remove Phone on computer two of a phone it never approved.
    let other = vox_core::node::link::b32_encode(&[7u8; 32]);
    let other_row = |status: &serde_json::Value| {
        status["phones"].as_array().and_then(|phones| {
            phones
                .iter()
                .find(|p| p["fingerprint"] == other.as_str())
                .cloned()
        })
    };
    let (ok, out, err) = two.run(&["computer", "phone", &other, "--remove", "--json"], "y\n");
    assert!(
        ok,
        "PRODUCT: Remove Phone of a phone computer two never approved failed: {out}{err}"
    );
    let removal: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("PRODUCT: the removal's status was not JSON: {e}: {out}"));
    assert!(
        other_row(&removal).is_some_and(|p| {
            p["removed"] == true && p["computers"].as_array().is_some_and(|c| c.len() == 2)
        }),
        "PRODUCT: Remove Phone on a computer that never approved the phone shows no removal \
         with its computers: {}",
        removal["phones"]
    );
    let mut both = (serde_json::Value::Null, serde_json::Value::Null);
    if !wait_until(RETURN_WITHIN, || {
        both = (computer(&one, &["status"]), computer(&two, &["status"]));
        both.0["frontier"] == both.1["frontier"] && both.0["state"] == "confirmed"
    }) {
        assert!(
            alive_now(&one) && alive_now(&two),
            "PRODUCT (staging): a daemon ended before both computers held computer two's removal"
        );
        panic!(
            "CANNOT MEASURE: both daemons are alive, but they did not hold the same computer \
             history after {RETURN_WITHIN:?}"
        );
    }
    assert!(
        other_row(&both.0).is_some_and(|p| p["removed"] == true),
        "PRODUCT: computer one, holding computer two's removal, shows no removal for that phone: \
         {}",
        both.0["phones"]
    );
    assert!(
        drives(&one, "agent-b"),
        "PRODUCT: a removal of another phone retired computer one's fresh approval of this one: {}",
        ring(&one, "agent-b")
    );

    // 6. Computer two is removed from the group and retires it, then restarts.
    let two_fp = two_id["fingerprint"]
        .as_str()
        .expect("PRODUCT: computer two's status names no fingerprint")
        .to_owned();
    let frontier = both.0["frontier"]
        .as_str()
        .expect("PRODUCT: computer one's status names no frontier")
        .to_owned();
    computer(&one, &["remove", &two_fp, "--confirm", &frontier]);
    let mut state = serde_json::Value::Null;
    if !wait_until(RETURN_WITHIN, || {
        state = computer(&two, &["status"]);
        state["state"] == "removed"
    }) {
        assert!(
            alive_now(&one) && alive_now(&two),
            "PRODUCT (staging): a daemon ended before computer two learned it was removed"
        );
        panic!(
            "CANNOT MEASURE: computer two did not learn it was removed after {RETURN_WITHIN:?}: \
             {}",
            state["state"]
        );
    }
    // As a person does when told the state changed under the review: review and confirm again.
    let mut retired = (false, String::new(), String::new());
    if !wait_until(RETURN_WITHIN, || {
        retired = two.run(&["computer", "retire"], "y\n");
        retired.0 || !retired.2.contains("review local recovery again")
    }) {
        panic!(
            "CANNOT MEASURE: computer two's state was still moving under each review after \
             {RETURN_WITHIN:?}: {}",
            retired.2
        );
    }
    assert!(
        retired.0,
        "PRODUCT (staging): computer two could not retire the group it was removed from: {}{}",
        retired.1, retired.2
    );
    stop_pid(
        two.lock_pid()
            .expect("APPARATUS: computer two's scratch daemon"),
    );
    attach(&two, "agent-c");
    assert!(
        reads_only(&two, "agent-c"),
        "PRODUCT: after leaving its group and restarting, computer two gave the removed phone \
         access its approval gave before: {}",
        ring(&two, "agent-c")
    );
}

/// ADR-057 IO-17, H-16 (#1633): a phone removal a computer signs on a group membership it has
/// already lost does not count, also where it arrives before that computer's removal. Three
/// computers in one group, one node each; computer three approves a phone (a fingerprint no node
/// has, so no phone node is needed: what is asserted is computer three's state). With two and
/// three stopped, computer one removes computer two from the group, then stops. Two and three
/// return; two, which has not learned it was removed, removes the phone, and three holds that
/// removal first: it retires the approval. One returns: once three holds two's removal from the
/// group, the phone's approval on three is in force again.
///
/// Mutant: the saved row keeps a removal its history no longer counts (the clearing in
/// `latch_phone_removals` dropped): red PRODUCT.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn a_phone_removal_on_a_lost_membership_is_undone_where_it_arrived_first() {
    watchdog::arm();
    let one = Account::new();
    let two = Account::new();
    let three = Account::new();
    let attach = |a: &Account, node: &str| {
        let (ok, out, err) = a.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT (staging): attach {node}: {out}{err}");
    };
    for (a, node) in [(&one, "node-1"), (&two, "node-2"), (&three, "node-3")] {
        a.make_node(node);
        attach(a, node);
    }
    let alive_now = |a: &Account| a.lock_pid().is_some_and(alive);
    let confirmed = |accounts: &[&Account], what: &str| {
        let mut seen = Vec::new();
        if !wait_until(RETURN_WITHIN, || {
            seen = accounts.iter().map(|a| computer(a, &["status"])).collect();
            seen.iter().all(|s| s["state"] == "confirmed")
        }) {
            assert!(
                accounts.iter().all(|a| alive_now(a)),
                "PRODUCT (staging): a daemon ended before {what} was confirmed"
            );
            panic!(
                "CANNOT MEASURE: every daemon is alive, but {what} was not confirmed after \
                 {RETURN_WITHIN:?}: {:?}",
                seen.iter().map(|s| s["state"].clone()).collect::<Vec<_>>()
            );
        }
    };
    let join = |b: &Account| {
        let invitation = computer(&one, &["pair"]);
        let code = invitation["invite_link"]
            .as_str()
            .expect("PRODUCT (staging): Add Computer showed no pairing code")
            .to_owned();
        let (ok, out, err) = b.run(&["computer", "pair", &code, "--json"], "yes\n");
        assert!(
            ok,
            "PRODUCT (staging): pairing was not approved: {out}{err}"
        );
        let reviewed: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|e| {
            panic!("PRODUCT (staging): computer pair --json was not one JSON document: {e}: {out}")
        });
        let operation = reviewed["pairing"]["operation_id"]
            .as_str()
            .expect("PRODUCT (staging): pairing showed no operation")
            .to_owned();
        computer(&one, &["approve", &operation]);
    };
    join(&two);
    confirmed(&[&one, &two], "pairing computer two");
    join(&three);
    confirmed(&[&one, &two, &three], "pairing computer three");
    let two_fp = computer(&two, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .expect("PRODUCT: computer two's status names no fingerprint")
        .to_owned();
    let phone = vox_core::node::link::b32_encode(&[9u8; 32]);
    let (ok, out, err) = three.run(&["computer", "phone", &phone, "--name", "my-phone"], "y\n");
    assert!(
        ok,
        "PRODUCT (staging): computer three could not approve the phone: {out}{err}"
    );
    let removed_on_three = || {
        computer(&three, &["status"])["phones"]
            .as_array()
            .and_then(|phones| phones.iter().find(|p| p["fingerprint"] == phone.as_str()))
            .map(|p| p["removed"] == true)
    };
    assert_eq!(
        removed_on_three(),
        Some(false),
        "PRODUCT (staging): computer three does not show the phone approved"
    );

    // Computer one removes computer two while two and three are stopped, then stops.
    for a in [&two, &three] {
        stop_pid(a.lock_pid().expect("APPARATUS: a scratch daemon"));
    }
    let frontier = computer(&one, &["status"])["frontier"]
        .as_str()
        .expect("PRODUCT: computer one's status names no frontier")
        .to_owned();
    computer(&one, &["remove", &two_fp, "--confirm", &frontier]);
    stop_pid(
        one.lock_pid()
            .expect("APPARATUS: computer one's scratch daemon"),
    );

    // Two and three return; two removes the phone on the membership it has lost.
    attach(&two, "node-2");
    attach(&three, "node-3");
    let (ok, out, err) = two.run(&["computer", "phone", &phone, "--remove", "--json"], "y\n");
    assert!(
        ok,
        "PRODUCT (staging): computer two, not yet told it was removed, could not remove the \
         phone: {out}{err}"
    );
    if !wait_until(RETURN_WITHIN, || removed_on_three() == Some(true)) {
        assert!(
            alive_now(&two) && alive_now(&three),
            "PRODUCT (staging): a daemon ended before computer three held two's removal"
        );
        panic!(
            "CANNOT MEASURE (staging): computer three did not hold computer two's removal of the \
             phone before computer one returned, after {RETURN_WITHIN:?}: {:?}",
            removed_on_three()
        );
    }

    // One returns: three learns that two was removed before it signed.
    attach(&one, "node-1");
    let mut status = serde_json::Value::Null;
    if !wait_until(RETURN_WITHIN, || {
        status = computer(&three, &["status"]);
        status["removed"]
            .as_array()
            .is_some_and(|removed| removed.iter().any(|c| c["fingerprint"] == two_fp.as_str()))
    }) {
        assert!(
            alive_now(&one) && alive_now(&three),
            "PRODUCT (staging): a daemon ended before computer three learned two was removed"
        );
        panic!(
            "CANNOT MEASURE: computer three did not learn computer two was removed after \
             {RETURN_WITHIN:?}: {}",
            status["removed"]
        );
    }
    assert_eq!(
        removed_on_three(),
        Some(false),
        "PRODUCT: a phone removal computer two signed after it was removed from the group still \
         retires computer three's approval: {}",
        status["phones"]
    );
}

/// #799 extends the same real account/keyring/room journey: computer mode is explicit, consumes
/// covered individual grants, and survives restart without changing any room membership.
fn computer(a: &Account, args: &[&str]) -> serde_json::Value {
    let args: Vec<_> = [vec!["computer"], args.to_vec(), vec!["--json"]].concat();
    let (ok, out, err) = a.run(&args, "");
    assert!(ok, "PRODUCT: computer {} failed: {err}", args[1]);
    serde_json::from_str(&out).unwrap_or_else(|e| {
        panic!(
            "PRODUCT: computer {} did not show readable status: {e}: {out}",
            args[1]
        )
    })
}

/// FX-42: explicit review remains human-visible while a JSON consumer gets one document.
#[test]
#[ignore = "real binaries with production Argon2id; run in release with test-knobs"]
fn computer_pair_json_reviews_without_approving_the_peer() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    for (account, name) in [(&a, "move-destination-a"), (&b, "move-destination-b")] {
        account.make_node(name);
        let (ok, out, err) = account.run(&["node", "unlock", name, "--passphrase-file", "-"], PASS);
        assert!(ok, "APPARATUS: ready destination node {name}: {out}{err}");
        computer(account, &["personal", name]);
    }
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("APPARATUS: the synthetic computer invitation has no link");
    let (ok, out, err) = b.run(&["computer", "pair", link, "--json"], "yes\n");
    assert!(ok, "PRODUCT: explicit computer approval failed: {out}{err}");
    let reviewed: serde_json::Value = serde_json::from_str(&out).unwrap_or_else(|error| {
        panic!("PRODUCT: successful computer pair --json is not one JSON document: {error}; stdout: {out}; stderr: {err}")
    });
    let peer = invitation["this_computer"]["fingerprint"]
        .as_str()
        .expect("APPARATUS: invitation omitted this computer's fingerprint");
    assert!(
        err.contains(peer),
        "PRODUCT: JSON pairing did not show the authenticated peer for human review on stderr: {err}"
    );
    assert!(
        reviewed["pairing"]["approved_here"] == true
            && reviewed["pairing"]["approved_there"] == false
            && reviewed["computers"].as_array().is_some_and(Vec::is_empty),
        "PRODUCT: one explicit local approval granted peer approval or computer enrollment: {reviewed}"
    );
    for input in ["no\n", ""] {
        let sponsor = Account::new();
        let incoming = Account::new();
        let invitation = computer(&sponsor, &["pair"]);
        let link = invitation["invite_link"]
            .as_str()
            .expect("APPARATUS: negative-control invitation omitted its link");
        let (ok, out, err) = incoming.run(&["computer", "pair", link, "--json"], input);
        assert!(
            !ok,
            "PRODUCT: declining or EOF reported successful pairing: {out}{err}"
        );
        let shown = computer(&incoming, &["status"]);
        assert!(
            shown["pairing"]["approved_here"] == false
                && shown["pairing"]["approved_there"] == false
                && shown["computers"].as_array().is_some_and(Vec::is_empty),
            "PRODUCT: declining or EOF recorded approval or enrollment: {shown}"
        );
    }
    let operation = reviewed["pairing"]["operation_id"]
        .as_str()
        .expect("APPARATUS: authenticated pairing omitted its operation");
    let repeat = computer(&b, &["approve", operation]);
    assert!(
        repeat["pairing"]["approved_here"] == true && repeat["pairing"]["approved_there"] == false,
        "PRODUCT: repeating approval on one computer falsely completed the other side: {repeat}"
    );
    computer(&a, &["approve", operation]);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: first scratch group did not converge for conflict staging"
    );
    let c = Account::new();
    let d = Account::new();
    c.make_node("move-incoming");
    let (ok, out, err) = c.run(
        &["node", "unlock", "move-incoming", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: ready incoming node: {out}{err}");
    computer(&c, &["personal", "move-incoming"]);
    let old_peer = d.make_node("move-old-peer");
    let (ok, out, err) = d.run(
        &["node", "unlock", "move-old-peer", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: ready the old-group peer: {out}{err}");
    computer(&d, &["personal", "move-old-peer"]);
    let old = computer(&c, &["pair"]);
    let old_link = old["invite_link"]
        .as_str()
        .expect("APPARATUS: second group has no invitation");
    let proposal = computer(&d, &["pair", old_link, "--preview"]);
    let old_op = proposal["pairing"]["operation_id"]
        .as_str()
        .expect("APPARATUS: second group has no operation");
    computer(&d, &["approve", old_op]);
    computer(&c, &["approve", old_op]);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            computer(&c, &["status"])["state"] == "confirmed"
                && computer(&d, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: second scratch group did not converge for conflict staging"
    );
    let old_room = make_room(&c, "move-incoming");
    let (ok, out, err) = c.run(&["room", "link", &old_room, "--node", "move-incoming"], "");
    assert!(ok, "APPARATUS: old-group room link unavailable: {out}{err}");
    let old_room_link = out
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("APPARATUS: old-group room link missing")
        .to_owned();
    let (ok, out, err) = d.run(
        &[
            "room",
            "join",
            &old_room_link,
            "--node",
            "move-old-peer",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: stage the old peer's joined room: {out}{err}"
    );
    let (ok, out, err) = c.run(
        &[
            "room",
            "post",
            &old_room,
            "old-group-before",
            "--node",
            "move-incoming",
        ],
        "",
    );
    assert!(
        ok,
        "APPARATUS: stage the old-group communication baseline: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, out, _) = d.run(&["room", "read", &old_room, "--node", "move-old-peer"], "");
            ok && out.contains("old-group-before")
        }),
        "APPARATUS: the old peer could not read the baseline message before retirement"
    );
    let room = make_room(&a, "move-destination-a");
    let (ok, room_link, err) = a.run(&["room", "link", &room, "--node", "move-destination-a"], "");
    assert!(ok, "APPARATUS: destination room link unavailable: {err}");
    let room_link = room_link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("APPARATUS: destination room link missing")
        .to_owned();
    for (account, name) in [(&b, "move-destination-b"), (&c, "move-incoming")] {
        let (ok, out, err) = account.run(
            &[
                "room",
                "join",
                &room_link,
                "--node",
                name,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(ok, "APPARATUS: stage shared room for {name}: {out}{err}");
    }
    let before = computer(&c, &["status"]);
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("APPARATUS: destination invitation missing");
    // Alter only the PAKE secret: a reachable invitation with bad proof is not a trusted conflict.
    use base64::Engine as _;
    let mut wrong = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            link.strip_prefix("vox-computer://")
                .expect("APPARATUS: invitation scheme"),
        )
        .expect("APPARATUS: decode invitation");
    let secret = {
        let mut decoder = vox_core::cbor::Decoder::new(&wrong);
        decoder.array().unwrap();
        decoder.uint().unwrap();
        decoder.bytes().unwrap();
        decoder.bytes().unwrap();
        decoder.bytes().unwrap().to_vec()
    };
    let at = wrong
        .windows(secret.len())
        .position(|window| window == secret)
        .expect("APPARATUS: invitation secret not found");
    wrong[at] ^= 1;
    let wrong = format!(
        "vox-computer://{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wrong)
    );
    let (ok, out, err) = c.run(&["computer", "pair", &wrong, "--preview", "--json"], "");
    assert!(!ok && !format!("{out}{err}").contains("group-conflict"),
        "PRODUCT: a wrong pairing secret was accepted or classified as an authenticated group conflict");
    assert_eq!(
        computer(&c, &["status"])["computers"],
        before["computers"],
        "PRODUCT: wrong-secret review changed the old group"
    );
    let conflict = computer(&c, &["pair", link, "--preview"]);
    assert!(conflict["state"] == "group-conflict"
        && conflict["conflict"]["peer"] == invitation["this_computer"]
        && conflict["pairing"].is_null()
        && conflict["computers"] == before["computers"],
        "PRODUCT: authenticated different groups were not refused without altering current membership: {conflict}");
    let (ok, out, err) = c.run(&["computer", "pair", link], "no\n");
    assert!(
        !ok,
        "PRODUCT: declining replacement reported success: {out}{err}"
    );
    let after = computer(&c, &["status"]);
    assert!(
        after["computers"] == before["computers"],
        "PRODUCT: declining replacement changed old group membership: {after}"
    );
    let old_proposal = conflict["conflict"]["operation_id"]
        .as_str()
        .expect("APPARATUS: conflict did not identify the inviter's proposal")
        .to_owned();
    let identity = before["this_computer"].clone();
    let (ok, out, err) = c.run(&["computer", "pair", link], "yes\n");
    assert!(ok, "PRODUCT: explicit group replacement failed: {out}{err}");
    let retired = computer(&c, &["status"]);
    assert!(
        retired["state"] == "individual" && retired["this_computer"] == identity,
        "PRODUCT: local retirement did not preserve the computer identity: {retired}"
    );
    computer(&a, &["cancel", &old_proposal]);
    let fresh = computer(&a, &["pair"]);
    let fresh_link = fresh["invite_link"]
        .as_str()
        .expect("APPARATUS: fresh invitation missing");
    let fresh_preview = computer(&c, &["pair", fresh_link, "--preview"]);
    let fresh_op = fresh_preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: fresh preview omitted the authenticated operation");
    assert_ne!(
        fresh_op, old_proposal,
        "PRODUCT: replacement reused the rejected proposal"
    );
    computer(&c, &["approve", fresh_op]);
    computer(&a, &["approve", fresh_op]);
    let mut last = (
        serde_json::Value::Null,
        serde_json::Value::Null,
        serde_json::Value::Null,
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            last = (
                computer(&a, &["status"]),
                computer(&b, &["status"]),
                computer(&c, &["status"]),
            );
            last.0["state"] == "confirmed"
                && last.1["state"] == "confirmed"
                && last.2["state"] == "confirmed"
        }),
        "PRODUCT: fresh bilateral enrollment after local retirement did not complete: {}; {}; {}; logs: {}; {}; {}",
        last.0,
        last.1,
        last.2,
        a.log(),
        b.log(),
        c.log()
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, out, _) = c.run(&["trust", "list", "--node", "move-incoming"], "");
            ok && !out.contains(&old_peer)
        }),
        "PRODUCT: the replaced computer retained its old peer's covered grant"
    );
    let (ok, out, err) = c.run(
        &[
            "room",
            "post",
            &old_room,
            "old-group-after-retirement",
            "--node",
            "move-incoming",
        ],
        "",
    );
    assert!(
        ok,
        "PRODUCT: the preserved old room was unusable after local retirement: {out}{err}"
    );
    let leaked = wait_until(RETURN_WITHIN, || {
        let (ok, out, _) = d.run(&["room", "read", &old_room, "--node", "move-old-peer"], "");
        ok && out.contains("old-group-after-retirement")
    });
    assert!(
        !leaked,
        "PRODUCT: the old-group peer read a fresh post after its covered grant was retired"
    );
    for (account, name, message) in [
        (&a, "move-destination-a", "move-after-a"),
        (&b, "move-destination-b", "move-after-b"),
        (&c, "move-incoming", "move-after-c"),
    ] {
        let (ok, out, err) = account.run(&["room", "post", &room, message, "--node", name], "");
        assert!(
            ok,
            "PRODUCT: {name} could not post after replacement: {out}{err}"
        );
    }
    for (account, name, messages) in [
        (&a, "move-destination-a", ["move-after-b", "move-after-c"]),
        (&b, "move-destination-b", ["move-after-a", "move-after-c"]),
        (&c, "move-incoming", ["move-after-a", "move-after-b"]),
    ] {
        let mut shown = String::new();
        assert!(wait_until(RETURN_WITHIN, || {
            let (ok, out, _) = account.run(&["room", "read", &room, "--node", name], "");
            shown = out;
            ok && messages.iter().all(|message| shown.contains(message))
        }), "PRODUCT: {name} could not read fresh posts from both other computers after replacement: {shown}");
    }
}

/// FX-39/40: already-Ready room members become usable through pairing, not a restart.
#[test]
#[ignore = "real binaries with production Argon2id; run in release with test-knobs"]
fn paired_ready_nodes_read_both_ways_and_survive_reselection() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    for (account, node) in [(&a, "pair-ready-a"), (&b, "pair-ready-b")] {
        account.make_node(node);
        let (ok, out, err) = account.run(&["node", "unlock", node, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "APPARATUS: scratch node {node} could not become Ready before pairing: {out}{err}"
        );
        computer(account, &["personal", node]);
    }
    let room = make_room(&a, "pair-ready-a");
    let (ok, out, err) = a.run(&["room", "link", &room, "--node", "pair-ready-a"], "");
    assert!(
        ok,
        "APPARATUS: existing room invitation unavailable: {out}{err}"
    );
    let link = out
        .lines()
        .find(|line| line.starts_with("vox://"))
        .expect("APPARATUS: room link command omitted its invitation")
        .to_owned();
    let (ok, out, err) = b.run(
        &[
            "room",
            "join",
            &link,
            "--node",
            "pair-ready-b",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: two already-Ready nodes could not share a room before pairing: {out}{err}"
    );
    let offer = computer(&a, &["pair"]);
    let preview = computer(
        &b,
        &[
            "pair",
            offer["invite_link"]
                .as_str()
                .expect("APPARATUS: pairing invitation omitted its link"),
            "--preview",
        ],
    );
    let operation = preview["pairing"]["operation_id"]
        .as_str()
        .expect("APPARATUS: authenticated preview omitted its operation");
    computer(&b, &["approve", operation]);
    computer(&b, &["approve", operation]);
    computer(&a, &["approve", operation]);
    let mut last = (serde_json::Value::Null, serde_json::Value::Null);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            last = (computer(&a, &["status"]), computer(&b, &["status"]));
            last.0["state"] == "confirmed" && last.1["state"] == "confirmed"
        }),
        "PRODUCT: pairing did not apply to already-Ready nodes without restart: {}; {}; logs: {}; {}",
        last.0,
        last.1,
        a.log(),
        b.log()
    );
    let post = |account: &Account, node: &str, text: &str| {
        let (ok, out, err) = account.run(&["room", "post", &room, text, "--node", node], "");
        assert!(
            ok,
            "PRODUCT: {node} could not post after pairing: {out}{err}"
        );
    };
    let read = |account: &Account, node: &str, text: &str| {
        let mut last = (false, String::new(), String::new());
        assert!(
            wait_until(RETURN_WITHIN, || {
                last = account.run(&["room", "read", &room, "--node", node], "");
                last.0 && last.1.contains(text)
            }),
            "PRODUCT: {node} could not read the other member's new post {text:?}: stdout {}; stderr {}",
            last.1,
            last.2
        );
    };
    post(&a, "pair-ready-a", "paired-ready-a-to-b");
    post(&b, "pair-ready-b", "paired-ready-b-to-a");
    read(&b, "pair-ready-b", "paired-ready-a-to-b");
    read(&a, "pair-ready-a", "paired-ready-b-to-a");

    // A missing peer cannot make unchanged local selection depend on support discovery.
    let peer_pid = b.lock_pid().expect("APPARATUS: owned peer daemon pid");
    stop_pid(peer_pid);
    assert!(
        !alive(peer_pid),
        "APPARATUS: owned peer daemon did not stop"
    );
    computer(&a, &["personal", "pair-ready-a"]);
    post(
        &a,
        "pair-ready-a",
        "selected-current-node-with-peer-offline",
    );
    read(&a, "pair-ready-a", "paired-ready-b-to-a");
    let (ok, out, err) = b.run(
        &["node", "unlock", "pair-ready-b", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: restore owned peer daemon: {out}{err}");
    read(
        &b,
        "pair-ready-b",
        "selected-current-node-with-peer-offline",
    );
    post(&b, "pair-ready-b", "peer-returned-after-local-reselection");
    read(&a, "pair-ready-a", "peer-returned-after-local-reselection");

    // A node made Ready after enrollment must receive the same policy, not manual grants.
    b.make_node("pair-ready-later");
    let (ok, out, err) = b.run(
        &[
            "node",
            "unlock",
            "pair-ready-later",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: later node could not become Ready: {out}{err}");
    let (ok, out, err) = b.run(
        &[
            "room",
            "join",
            &link,
            "--node",
            "pair-ready-later",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(ok, "PRODUCT: later-Ready node could not join: {out}{err}");
    post(&a, "pair-ready-a", "paired-current-a-to-later");
    post(&b, "pair-ready-later", "paired-later-to-current-a");
    read(&b, "pair-ready-later", "paired-current-a-to-later");
    read(&a, "pair-ready-a", "paired-later-to-current-a");
}

/// FX-40/FX-44: an offline private Session reaches its paired driver without resubmission.
#[test]
#[ignore = "real binaries with production Argon2id; run in release with test-knobs"]
fn private_session_opened_offline_reaches_its_paired_driver() {
    watchdog::arm();
    let driver = Account::new();
    let worker = Account::new();
    for (account, node) in [(&driver, "tail-driver"), (&worker, "tail-worker")] {
        account.make_node(node);
        let (ok, out, err) = account.run(&["node", "unlock", node, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "APPARATUS: stage protected Ready node {node}: {out}{err}"
        );
    }
    computer(&driver, &["personal", "tail-driver"]);
    computer(&worker, &["personal", "--clear"]);
    let invitation = computer(&driver, &["pair"]);
    let preview = computer(
        &worker,
        &[
            "pair",
            invitation["invite_link"].as_str().unwrap(),
            "--preview",
        ],
    );
    let operation = preview["pairing"]["operation_id"].as_str().unwrap();
    computer(&worker, &["approve", operation]);
    computer(&driver, &["approve", operation]);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            computer(&driver, &["status"])["state"] == "confirmed"
                && computer(&worker, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: paired personal driver and non-personal worker did not become current"
    );
    let room = make_room(&worker, "tail-worker");
    let (ok, out, err) = worker.run(&["room", "link", &room, "--node", "tail-worker"], "");
    assert!(
        ok,
        "APPARATUS: obtain fresh two-member room link: {out}{err}"
    );
    let link = out.lines().find(|line| line.starts_with("vox://")).unwrap();
    let (ok, out, err) = driver.run(
        &[
            "room",
            "join",
            link,
            "--node",
            "tail-driver",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(ok, "APPARATUS: driver joins the fresh room: {out}{err}");
    let (ok, out, err) = worker.run(
        &[
            "room",
            "post",
            &room,
            "tail-before-offline",
            "--node",
            "tail-worker",
        ],
        "",
    );
    assert!(
        ok,
        "APPARATUS: stage initial room synchronization: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, out, _) = driver.run(&["room", "read", &room, "--node", "tail-driver"], "");
            ok && out.contains("tail-before-offline")
        }),
        "APPARATUS: driver did not read the initial room post"
    );

    let peer_pid = driver.lock_pid().expect("APPARATUS: owned driver daemon");
    stop_pid(peer_pid);
    assert!(!alive(peer_pid), "APPARATUS: driver daemon did not stop");
    for args in [
        vec!["node", "lock", "tail-worker"],
        vec!["node", "unlock", "tail-worker", "--passphrase-file", "-"],
    ] {
        let (ok, out, err) = worker.run(&args, PASS);
        assert!(
            ok,
            "APPARATUS: restore protected worker room offline: {out}{err}"
        );
    }
    // An empty listing is not absence while its public metadata reports unfinished work.
    // Stage the local projection without supplying the offline peer's support discovery.
    let mut offline_listing = (false, String::new(), String::new());
    assert!(
        wait_until(RETURN_WITHIN, || {
            let current = computer(&worker, &["status"])["state"] == "confirmed";
            let (readable, cached, _) =
                worker.run(&["room", "read", &room, "--node", "tail-worker"], "");
            offline_listing = worker.run(
                &["room", "sessions", &room, "--node", "tail-worker", "--json"], "",
            );
            current && readable && cached.contains("tail-before-offline")
                && offline_listing.0 && offline_listing.1.trim().is_empty()
                && offline_listing.2.trim().is_empty()
        }),
        "APPARATUS: offline worker's local Session projection never became ready for the one original hook: stdout {}; stderr {}; worker log {}",
        offline_listing.1, offline_listing.2, worker.log()
    );

    const SESSION: &str = "79979979-aaaa-4bbb-8ccc-000000001112";
    const PROMPT: &str = "FX40-original-offline-session";
    let transcript = worker._tmp.path().join("tail-transcript.jsonl");
    std::fs::write(&transcript, "").expect("APPARATUS: synthetic Session transcript");
    let payload = serde_json::json!({
        "session_id": SESSION,
        "hook_event_name": "UserPromptSubmit",
        "cwd": worker._tmp.path(),
        "transcript_path": transcript,
        "prompt": PROMPT,
    });
    let mut hook = worker.cmd(&[
        "agent",
        "hook",
        "--node",
        "tail-worker",
        "--room",
        &room,
        "--format",
        "text",
    ]);
    let mut hook = hook
        .env("CLAUDE_CODE_ENTRYPOINT", "cli")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start synthetic hook through shipped vox");
    hook.stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .expect("APPARATUS: write the one original Session prompt");
    let hook_output = hook
        .wait_with_output()
        .expect("APPARATUS: collect synthetic hook");
    let mut local = (false, String::new(), String::new());
    assert!(
        wait_until(RETURN_WITHIN, || {
            local = worker.run(
                &[
                    "room",
                    "session",
                    &room,
                    SESSION,
                    "--node",
                    "tail-worker",
                    "--json",
                ],
                "",
            );
            local.0 && local.1.contains(PROMPT)
        }),
        "PRODUCT: the original offline Session was not readable locally; stdout {}; stderr {}; hook exit {}; hook stdout {}; hook stderr {}; worker log {}; driver log {}",
        local.1,
        local.2,
        hook_output.status,
        String::from_utf8_lossy(&hook_output.stdout),
        String::from_utf8_lossy(&hook_output.stderr),
        worker.log(),
        driver.log()
    );

    let (ok, out, err) = driver.run(
        &["node", "unlock", "tail-driver", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: restore the actual driver peer: {out}{err}");
    let (ok, out, err) = driver.run(
        &[
            "room",
            "post",
            &room,
            "tail-peer-returned",
            "--node",
            "tail-driver",
        ],
        "",
    );
    assert!(
        ok,
        "APPARATUS: returning driver connectivity control: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, out, _) = worker.run(&["room", "read", &room, "--node", "tail-worker"], "");
            ok && out.contains("tail-peer-returned")
        }),
        "APPARATUS: actual peer return was not established by a room round trip"
    );
    let mut shown = (false, String::new(), String::new());
    let delivered = wait_until(RETURN_WITHIN, || {
        shown = driver.run(
            &[
                "room",
                "session",
                &room,
                SESSION,
                "--node",
                "tail-driver",
                "--json",
            ],
            "",
        );
        shown.0 && shown.1.contains(PROMPT)
    });
    assert!(
        delivered,
        "PRODUCT: the paired driver could not read the original private Session after real peer return, without resubmitting it: stdout {}; stderr {}; worker log {}; driver log {}",
        shown.1, shown.2, worker.log(), driver.log()
    );
}

#[allow(clippy::too_many_arguments)]
fn pair_computers(
    a: &Account,
    b: &Account,
    local: &[String],
    remote: &str,
    late: &str,
    late_fp: &str,
    room: &str,
    daemons: &mut Vec<Daemon>,
) {
    computer(a, &["personal", "personal"]);
    let other_agent = b.make_node("remote-agent");
    for node in ["remote", "remote-agent"] {
        let (ok, out, err) = b.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "APPARATUS: attach remote pairing node: {out}{err}");
    }
    std::fs::create_dir_all(b.cfg.join("app")).unwrap();
    std::fs::write(b.cfg.join("app/node"), "remote\n").unwrap();
    computer(b, &["personal", "remote"]);
    let ring = |account: &Account, node: &str| {
        let (ok, out, err) = account.run(&["trust", "list", "--node", node], "");
        // A node applying a new computer trust revision says its keyring is not known yet.
        if err.contains("is applying a new computer trust revision") {
            return String::new();
        }
        assert!(ok, "PRODUCT: {node}'s keyring was unavailable: {out}{err}");
        out
    };
    // A stronger individual grant must be consumed before this protected node comes online
    // under computer policy, even when its remote computer is offline at that moment.
    let (ok, out, err) = a.run(&["trust", "drive", &local[2], "--node", late], "");
    assert!(
        ok,
        "APPARATUS: stage the late node's stronger manual drive: {out}{err}"
    );
    assert!(
        ring(a, late)
            .lines()
            .any(|line| line.contains(&local[2]) && line.contains("read + drive")),
        "APPARATUS: the late node did not retain the stronger manual grant"
    );
    let individual = ring(a, "agent-one");
    let rooms_before = a.run(&["room", "list", "--node", "personal"], "").1;
    let foreign_rooms_before = b.run(&["room", "list", "--node", "remote"], "").1;
    let original_identity = computer(a, &["status"])["this_computer"].clone();
    let remote_identity = computer(b, &["status"])["this_computer"].clone();
    assert_ne!(
        original_identity["fingerprint"].as_str(),
        Some(local[0].as_str()),
        "PRODUCT: management reused a chat identity"
    );
    assert_ne!(
        original_identity["fingerprint"], remote_identity["fingerprint"],
        "PRODUCT: separate data roots shared a computer identity"
    );
    let mut marked = b.cmd(&["computer", "pair", "--json"]);
    let refused = marked
        .env("CODEX_THREAD_ID", "proof-agent")
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "PRODUCT: a marked agent began computer trust"
    );
    assert_eq!(
        computer(b, &["status"])["state"],
        "individual",
        "PRODUCT: refused agent request changed pairing state"
    );
    let offered = computer(a, &["pair"]);
    let link = offered["invite_link"]
        .as_str()
        .expect("PRODUCT: Add Computer did not show a pairing link");
    let (ok, _, err) = a.run(&["computer", "pair", link, "--preview", "--json"], "");
    assert!(
        !ok && err.contains("this installation"),
        "PRODUCT: a computer accepted its own pairing invitation: {err}"
    );
    // Test-side attacker: alter only the PAKE secret, preserving a canonical, reachable link.
    use base64::Engine as _;
    let mut wrong = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(link.strip_prefix("vox-computer://").unwrap())
        .unwrap();
    let secret = {
        let mut d = vox_core::cbor::Decoder::new(&wrong);
        d.array().unwrap();
        d.uint().unwrap();
        d.bytes().unwrap();
        d.bytes().unwrap();
        d.bytes().unwrap().to_vec()
    };
    let at = wrong
        .windows(secret.len())
        .position(|w| w == secret)
        .expect("APPARATUS: pairing secret in canonical link");
    wrong[at] ^= 1;
    let wrong = format!(
        "vox-computer://{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wrong)
    );
    let (ok, _, err) = b.run(&["computer", "pair", &wrong, "--preview", "--json"], "");
    assert!(
        !ok,
        "PRODUCT: incorrect computer pairing code was accepted: {err}"
    );
    assert_eq!(
        computer(b, &["status"])["state"],
        "individual",
        "PRODUCT: incorrect code created an authenticated approval candidate"
    );
    let preview = computer(b, &["pair", link, "--preview"]);
    assert_eq!(preview["pairing"]["peer"], original_identity, "PRODUCT: preview did not show the authenticated computer fingerprint/name/install discriminator");
    let operation = preview["pairing"]["operation_id"].as_str().unwrap();
    assert_eq!(
        ring(a, "agent-one"),
        individual,
        "PRODUCT: preview changed individual trust before approval"
    );
    let first = computer(b, &["approve", operation]);
    assert!(
        first["state"] != "confirmed" && first["computers"].as_array().unwrap().is_empty(),
        "PRODUCT: one operator's approval established computer trust: {first}"
    );
    let (ok, out, err) = a.run(&["node", "detach", late], "");
    assert!(
        ok,
        "APPARATUS: detaching the late protected node: {out}{err}"
    );
    computer(a, &["approve", operation]);
    assert!(
        wait_until(Duration::from_secs(45), || computer(a, &["status"])
            ["state"]
            == "applying"
            && computer(a, &["status"])["pending_nodes"]
                .to_string()
                .contains(late)),
        "PRODUCT: protected node was silently unlocked or reported applied"
    );
    // Observe the complete current roster on an already attached node, then take the remote
    // computer offline. Neither a later remote roster nor a late local binding can repair an
    // attach that falsely reports its policy applied. This is staging, not a timing assertion.
    let current_peers = [
        ("personal", local[0].as_str(), true),
        ("agent-one", local[1].as_str(), false),
        ("agent-two", local[2].as_str(), false),
        ("agent-three", local[3].as_str(), false),
        ("remote", remote, true),
        ("remote-agent", other_agent.as_str(), false),
    ];
    assert!(wait_until(Duration::from_secs(45), || {
        let (ok, shown, _) = a.run(&["trust", "list", "--node", "agent-one"], "");
        ok && current_peers.iter().filter(|(_, fp, _)| *fp != local[1]).all(|(_, fp, drive)| shown.lines().any(|line| line.contains(fp) && line.contains("read + drive") == *drive))
    }), "PRODUCT: the complete current local/remote roster was not visible before offline attach; agent-one: {}", ring(a, "agent-one"));
    let remote_pid = b
        .lock_pid()
        .expect("APPARATUS: remote scratch daemon before offline attach");
    stop_pid(remote_pid);
    assert!(
        !alive(remote_pid),
        "APPARATUS: remote scratch daemon did not stop before offline attach"
    );
    let (ok, out, err) = a.run(&["node", "attach", late, "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "PRODUCT: ordinary attach could not apply pending computer trust: {out}{err}"
    );
    // Read the attached node's actual effective keyring now, without polling for a later repair.
    // A skipped keyring application can neither omit a managed peer nor keep manual drive to a
    // non-personal peer behind a successful attach/receipt.
    let attached = ring(a, late);
    for (name, fp, drive) in current_peers {
        assert!(attached.lines().any(|line| line.contains(fp) && line.contains("read + drive") == drive), "PRODUCT: {late} attached while its paired computer was offline but its effective grant for {name} was not read with drive={drive}: {attached}");
    }
    for node in ["remote", "remote-agent"] {
        let (ok, out, err) = b.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "APPARATUS: restore the paired computer after the offline attach assertion: {out}{err}"
        );
    }
    assert!(
        wait_until(Duration::from_secs(60), || computer(a, &["status"])
            ["state"]
            == "confirmed"
            && computer(b, &["status"])["state"] == "confirmed"),
        "PRODUCT: both approved computers did not confirm applied policy: {}; {}; logs: {}; {}",
        computer(a, &["status"]),
        computer(b, &["status"]),
        a.log(),
        b.log()
    );
    // Both personal nodes grant read only; non-personal nodes grant drive to both personal nodes.
    let nodes = [
        (a, "personal", local[0].as_str(), true),
        (a, "agent-one", local[1].as_str(), false),
        (a, "agent-two", local[2].as_str(), false),
        (a, late, late_fp, false),
        (b, "remote", remote, true),
        (b, "remote-agent", other_agent.as_str(), false),
    ];
    for (account, name, fp, personal) in nodes {
        let shown = ring(account, name);
        for (_, other, peer, peer_personal) in nodes {
            if peer == fp {
                continue;
            }
            let expected_drive = !personal && peer_personal;
            assert!(shown.lines().any(|line| line.contains(peer) && line.contains("read + drive") == expected_drive), "PRODUCT: fixed computer policy {name} → {other} drive={expected_drive} was not applied: {shown}");
        }
    }
    assert!(ring(a, "agent-one").lines().any(|line| line.contains(&local[2]) && line.contains("my-teammate") && !line.contains("read + drive")), "PRODUCT: computer mode failed to consume stronger covered manual drive while preserving its alias");
    let (ok, _, err) = a.run(&["trust", "drive", &local[2], "--node", "agent-one"], "");
    assert!(
        !ok && err.contains("computer"),
        "PRODUCT: individual grant silently overrode computer mode: {err}"
    );
    assert_eq!(
        a.run(&["room", "list", "--node", "personal"], "").1,
        rooms_before,
        "PRODUCT: pairing changed local room membership"
    );
    assert_eq!(
        b.run(&["room", "list", "--node", "remote"], "").1,
        foreign_rooms_before,
        "PRODUCT: pairing joined a foreign room without its passphrase"
    );
    let (ok, link, err) = a.run(&["room", "link", room, "--node", "personal"], "");
    assert!(ok, "APPARATUS: get existing room's invitation: {err}");
    let link = link.lines().find(|l| l.starts_with("vox://")).unwrap();
    let (ok, out, err) = b.run(
        &[
            "room",
            "join",
            link,
            "--node",
            "remote-agent",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "PRODUCT: paired node could not separately join with the room passphrase: {out}{err}"
    );
    let text = "computer trust works after explicit room admission";
    let (ok, out, err) = b.run(&["room", "post", room, text, "--node", "remote-agent"], "");
    assert!(ok, "PRODUCT: paired member could not post: {out}{err}");
    let mut received = (false, String::new(), String::new());
    assert!(
        wait_until(Duration::from_secs(30), || {
            received = a.run(&["room", "read", room, "--node", "agent-one"], "");
            received.0 && received.1.contains(text)
        }),
        "PRODUCT: computer-trusted member's room message did not become readable: {:?}; reader status {:?}; writer status {:?}; logs: {}; {}",
        received,
        a.run(&["status", "--json", "--node", "agent-one"], ""),
        b.run(&["status", "--json", "--node", "remote-agent"], ""),
        a.log(),
        b.log()
    );
    let before = ring(a, "agent-one");
    stop_pid(a.lock_pid().expect("APPARATUS: local scratch daemon"));
    stop_pid(b.lock_pid().expect("APPARATUS: remote scratch daemon"));
    for (account, node, _, _) in nodes {
        let (ok, out, err) = account.run(&["node", "attach", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT: restart could not attach {node}: {out}{err}");
    }
    // agent-three participates in the retained roster too.
    let (ok, out, err) = a.run(
        &["node", "attach", "agent-three", "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        ok,
        "PRODUCT: restart could not attach agent-three: {out}{err}"
    );
    assert_eq!(
        computer(a, &["status"])["this_computer"],
        original_identity,
        "PRODUCT: computer identity changed on restart"
    );
    assert_eq!(
        computer(b, &["status"])["this_computer"],
        remote_identity,
        "PRODUCT: other computer identity changed on restart"
    );
    assert_eq!(
        ring(a, "agent-one"),
        before,
        "PRODUCT: restart changed applied policy or local names"
    );
    assert!(
        wait_until(Duration::from_secs(60), || computer(a, &["status"])
            ["state"]
            == "confirmed"
            && computer(b, &["status"])["state"] == "confirmed"),
        "PRODUCT: paired computer confirmation did not recover after restart"
    );
    let retried = computer(a, &["approve", operation]);
    assert!(retried["state"]=="confirmed" && retried["pairing"].is_null(),
        "PRODUCT: retrying the completed approval reopened a ceremony or lost confirmation: {retried}");
    enroll_third(
        a,
        b,
        local,
        remote,
        late,
        late_fp,
        &other_agent,
        room,
        operation,
        daemons,
    );
    // A policy write failure must stop previously working computer-derived authority, not leave
    // the old receipt looking confirmed. Make only this scratch management directory unwritable.
    a.make_node("storage-failure-node");
    use std::os::unix::fs::PermissionsExt as _;
    let management = a.data.join(".daemon/computer");
    std::fs::set_permissions(&management, std::fs::Permissions::from_mode(0o500)).unwrap();
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "storage-failure-node",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    std::fs::set_permissions(&management, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        !ok,
        "PRODUCT: a managed node attached although its new policy could not be saved: {out}{err}"
    );
    let failed = computer(a, &["status"]);
    assert!(
        failed["state"] == "quarantined"
            && failed["problem"]
                .as_str()
                .is_some_and(|p| p.contains("storage")),
        "PRODUCT: failed policy persistence retained a confirmed success: {failed}"
    );
    let (ok, out, err) = a.run(
        &[
            "room",
            "post",
            room,
            "must not use stale computer grants",
            "--node",
            "agent-one",
        ],
        "",
    );
    assert!(!ok, "PRODUCT: previously attached node still posted under stale computer policy after a failed write: {out}{err}");
}

// This scenario measures a computer being unavailable, not graceful shutdown timing. Keep
// the daemon's log if SIGTERM does not establish staging, then use the existing scratch crash
// helper and verify that no daemon holds this account's lock before continuing.
fn offline_for_enrollment(account: &Account, label: &str) {
    if let Some(pid) = world::daemon_pid(&account.data) {
        stop_pid(pid);
    }
    if world::daemon_pid(&account.data).is_some() {
        eprintln!("APPARATUS: {label} did not release its lock after SIGTERM; staging a scratch host loss. Daemon log: {}",account.log());
        world::kill_daemon(&account.data);
    }
    assert!(
        world::daemon_pid(&account.data).is_none(),
        "APPARATUS: {label} still holds its daemon lock after scratch hard-stop"
    );
}

// A real management client reaches an established group's inviter but never proves the code.
// Decode every pre-PoP field, rather than looking for a test-only disclosure marker.
fn preauth_discloses_no_group_history(sponsor: &Account) {
    use base64::Engine as _;
    use vox_core::cbor::{Decoder, Encoder};
    use vox_core::identity::composite::RootSigner as _;
    use vox_core::nat::multiaddr::Multiaddr;
    use vox_core::node::computer::{Description, PROTOCOL};
    use vox_core::transport::framing::{read_frame, write_frame};
    use vox_core::transport::streams::{open_typed, StreamKind};

    let invitation = computer(sponsor, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("APPARATUS: sponsor invitation");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            link.strip_prefix("vox-computer://")
                .expect("APPARATUS: invitation scheme"),
        )
        .expect("APPARATUS: decode sponsor invitation");
    let mut d = Decoder::new(&bytes);
    assert_eq!(d.array().unwrap(), 8, "APPARATUS: invitation shape");
    assert_eq!(d.uint().unwrap(), PROTOCOL, "APPARATUS: invitation version");
    let target: [u8; 32] = d.bytes().unwrap().try_into().unwrap();
    let invite: [u8; 32] = d.bytes().unwrap().try_into().unwrap();
    let _secret = d.bytes().unwrap();
    let expires = d.uint().unwrap();
    let count = d.array().unwrap();
    let mut address = None;
    for _ in 0..count {
        let endpoint = Multiaddr::parse(d.text().unwrap()).expect("APPARATUS: invitation endpoint");
        address = address.or_else(|| endpoint.socket_addr());
    }
    let _anchors = d.bytes().unwrap();
    let transport = d.bytes().unwrap().to_vec();
    d.finish().unwrap();
    let address = address.expect("APPARATUS: sponsor invitation has no direct endpoint");
    let signer = hostile::stranger(0xA7);
    let description = Description {
        public: signer.public_key().to_bytes().to_vec(),
        name: "preauth-probe".into(),
        installation: [0xA7; 32],
    };
    let rt = hostile::Rt::new();
    rt.block_on(async {
        let (_endpoint, connection) = hostile::connect(&signer, address, target).await;
        let (mut send, mut recv) = open_typed(&connection, StreamKind::Computer)
            .await
            .expect("APPARATUS: open real computer management stream");
        let mut hello = Encoder::new();
        hello
            .array(6)
            .uint(PROTOCOL)
            .uint(u64::from(connection.session().suite_id))
            .uint(3)
            .bytes(&description.encode())
            .bytes(&invite)
            .uint(30_000);
        write_frame(&mut send, &hello.finish())
            .await
            .expect("APPARATUS: send management hello");
        let echo = tokio::time::timeout(Duration::from_secs(15), read_frame(&mut recv, 64 * 1024))
            .await
            .expect("APPARATUS: management hello timed out")
            .expect("APPARATUS: read management hello")
            .expect("APPARATUS: management hello closed");
        let mut d = Decoder::new(&echo);
        assert_eq!(
            d.array().expect("PRODUCT: malformed preauth hello"),
            6,
            "PRODUCT: unexpected preauth hello"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed preauth version"),
            PROTOCOL,
            "PRODUCT: wrong preauth version"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed preauth suite"),
            u64::from(connection.session().suite_id),
            "PRODUCT: wrong preauth suite"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed preauth operation"),
            3,
            "PRODUCT: wrong preauth operation"
        );
        let inviter =
            Description::decode(d.bytes().expect("PRODUCT: malformed inviter description"))
                .expect("PRODUCT: invalid inviter description");
        assert_eq!(
            inviter
                .fingerprint()
                .expect("PRODUCT: invalid inviter fingerprint"),
            target,
            "PRODUCT: preauth hello names another inviter"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed invitation ID"),
            invite,
            "PRODUCT: wrong invitation ID"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed preauth budget"),
            30_000,
            "PRODUCT: wrong preauth budget"
        );
        d.finish()
            .expect("PRODUCT: preauth hello disclosed additional data");
        let frame = tokio::time::timeout(Duration::from_secs(15), read_frame(&mut recv, 64 * 1024))
            .await
            .expect("APPARATUS: invitation challenge timed out")
            .expect("APPARATUS: read invitation challenge")
            .expect("APPARATUS: invitation challenge closed");
        let mut d = Decoder::new(&frame);
        assert_eq!(
            d.array().expect("PRODUCT: malformed preauth response"),
            3,
            "PRODUCT: preauth response was not just an authentication challenge"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed preauth SID").len(),
            16,
            "PRODUCT: invalid preauth SID"
        );
        let challenge = d.bytes().expect("PRODUCT: malformed preauth challenge");
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed preauth share").len(),
            32,
            "PRODUCT: invalid preauth share"
        );
        d.finish()
            .expect("PRODUCT: preauth frame disclosed additional data");
        let mut d = Decoder::new(challenge);
        assert_eq!(
            d.array().expect("PRODUCT: malformed preauth challenge"),
            9,
            "PRODUCT: preauth challenge included group history"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed challenge operation"),
            3,
            "PRODUCT: wrong challenge operation"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed challenge version"),
            PROTOCOL,
            "PRODUCT: wrong challenge version"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed challenge suite"),
            u64::from(connection.session().suite_id),
            "PRODUCT: wrong challenge suite"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed challenge invitation"),
            invite,
            "PRODUCT: wrong challenge invitation"
        );
        assert_eq!(
            d.uint().expect("PRODUCT: malformed challenge expiry"),
            expires,
            "PRODUCT: wrong challenge expiry"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed challenge nonce").len(),
            32,
            "PRODUCT: wrong challenge nonce"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed challenge inviter"),
            inviter.encode(),
            "PRODUCT: wrong challenge inviter"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed challenge redeemer"),
            description.encode(),
            "PRODUCT: wrong challenge redeemer"
        );
        assert_eq!(
            d.bytes().expect("PRODUCT: malformed challenge transport"),
            vox_core::hash::sha256(&transport),
            "PRODUCT: wrong challenge transport binding"
        );
        d.finish()
            .expect("PRODUCT: preauth challenge disclosed group authority");
        let mut invalid = Encoder::new();
        invalid.array(2).bytes(&[0; 32]).bytes(&[]);
        write_frame(&mut send, &invalid.finish())
            .await
            .expect("APPARATUS: send invalid invitation PoP");
        let refusal =
            tokio::time::timeout(Duration::from_secs(15), read_frame(&mut recv, 64 * 1024))
                .await
                .expect("APPARATUS: invalid-PoP response timed out")
                .expect("APPARATUS: read invalid-PoP response")
                .expect("APPARATUS: invalid-PoP response closed");
        let mut d = Decoder::new(&refusal);
        assert_eq!(
            d.array().expect("PRODUCT: malformed invalid-PoP response"),
            2,
            "PRODUCT: invalid PoP received group authority"
        );
        assert_eq!(
            d.uint()
                .expect("PRODUCT: invalid PoP received a non-refusal response"),
            0,
            "PRODUCT: invalid PoP received a non-refusal response"
        );
        let _ = d
            .text()
            .expect("PRODUCT: invalid PoP received a non-refusal response");
        d.finish()
            .expect("PRODUCT: invalid PoP refusal disclosed additional data");
    });
    let id = invitation["invite_id"]
        .as_str()
        .expect("APPARATUS: sponsor invite ID");
    computer(sponsor, &["cancel", id]);
}

// Re-run the actual journey with only C's daemon selecting groups from the inviter. The
// redeemer's independent validation must not be disabled to make the mutant advance.
#[test]
#[ignore = "real binary inviter-only mutant; run in release with test-knobs"]
fn reverse_enrollment_rejects_inviter_only_mutant() {
    test_knobs::require(&["VOX_TEST_COMPUTER_INVITER_ONLY_GROUP"]);
    let output = Command::new(std::env::current_exe().expect("APPARATUS: proof executable"))
        .args([
            "--ignored",
            "--exact",
            "local_nodes_trust_each_other_without_a_prompt_and_remember_removals",
            "--nocapture",
        ])
        .env("VOX_MUTANT_COMPUTER_INVITER_ONLY_GROUP", "1")
        .output()
        .expect("APPARATUS: start reverse enrollment mutant consumer");
    let report = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success()
        && report.contains("[proof] reverse enrollment mutant boundary staged")
        && report.contains("PRODUCT [reverse enrollment original-group authority]: third computer did not join the existing group"),
        "APPARATUS: inviter-only mutant did not reach the original-group membership and effective-permission verdict: {report}");
}

// #800 extends this same trust journey through a non-founding member. The first computer is
// deliberately offline for enrollment; its eventual application must come from signed history.
#[allow(clippy::too_many_arguments)]
fn enroll_third(
    a: &Account,
    b: &Account,
    local: &[String],
    remote: &str,
    late: &str,
    late_fp: &str,
    other_agent: &str,
    room: &str,
    original_group: &str,
    daemons: &mut Vec<Daemon>,
) {
    let c = Account::new();
    let beast = c.make_node("codex-beast");
    let helper = c.make_node("opencode-beast");
    let mutant = std::env::var("VOX_MUTANT_COMPUTER_INVITER_ONLY_GROUP").ok();
    let daemon_env = if mutant.as_deref() == Some("1") {
        test_knobs::require(&["VOX_TEST_COMPUTER_INVITER_ONLY_GROUP"]);
        vec![("VOX_TEST_COMPUTER_INVITER_ONLY_GROUP", "1")]
    } else {
        Vec::new()
    };
    let mut c_daemon = Daemon::start(&c, &["--node", "codex-beast"], &daemon_env);
    c_daemon.expect_apparatus_event("third computer node is Ready", |line| {
        line.contains("codex-beast is Ready")
    });
    for name in ["codex-beast", "opencode-beast"] {
        let (ok, out, err) = c.run(&["node", "attach", name, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "APPARATUS: attach the third installation's nodes: {out}{err}"
        );
    }
    let a_id = computer(a, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_id = computer(b, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let c_id = computer(&c, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    // Retire every owned foreground holder only after the founder's last command. A holder
    // takes over when its daemon stops; dropping it can also stop the daemon if it now owns it.
    // Nothing starts on this account again until the explicit catch-up attach below.
    daemons.clear();
    offline_for_enrollment(a, "founder");
    preauth_discloses_no_group_history(b);
    let ring = |account: &Account, name: &str| {
        let (ok, out, err) = account.run(&["trust", "list", "--node", name], "");
        // A node applying a new computer trust revision says its keyring is not known yet.
        if err.contains("is applying a new computer trust revision") {
            return String::new();
        }
        assert!(
            ok,
            "PRODUCT: group member {name}'s keyring unavailable: {out}{err}"
        );
        out
    };
    let no_early_authority = || {
        let cs = computer(&c, &["status"]);
        let bs = computer(b, &["status"]);
        let c_ring = ring(&c, "codex-beast");
        let b_ring = ring(b, "remote-agent");
        assert!(
            cs["computers"].as_array().is_some_and(Vec::is_empty)
                && bs["computers"].as_array().is_some_and(|v| v.len() == 2)
                && !c_ring.contains(remote)
                && !c_ring.contains(&local[0])
                && !b_ring.contains(&beast)
                && !b_ring.contains(&helper),
            "PRODUCT: reverse enrollment granted membership or effective Read/Drive before both approvals: C {cs}; B {bs}; C keyring {c_ring}; B keyring {b_ring}"
        );
    };
    let has = |shown: &str, fp: &str, drive: bool| {
        shown
            .lines()
            .any(|line| line.contains(fp) && line.contains("read + drive") == drive)
    };
    let assert_three_members = || {
        assert!(wait_until(Duration::from_secs(60), || {
            let bs = computer(b, &["status"]);
            let cs = computer(&c, &["status"]);
            bs["computers"].as_array().is_some_and(|v| v.len() == 3)
                && cs["computers"].as_array().is_some_and(|v| v.len() == 3)
                && has(&ring(b, "remote-agent"), &beast, false)
                && has(&ring(&c, "codex-beast"), remote, true)
                && has(&ring(&c, "codex-beast"), &local[0], true)
        }), "PRODUCT [reverse enrollment original-group authority]: third computer did not join the existing group through its non-founding member while the founder was offline: {}; {}", computer(b, &["status"]), computer(&c, &["status"]));
    };
    let invite = computer(&c, &["pair"]);
    let link = invite["invite_link"]
        .as_str()
        .expect("PRODUCT: individual computer did not offer Add Computer");
    println!("[proof] reverse enrollment mutant boundary staged");
    let (ok, out, err) = b.run(&["computer", "pair", link, "--preview", "--json"], "");
    if !ok {
        // An invalid selection can be rejected before a preview exists. It still fails the
        // same end-to-end membership and effective-permission outcome, not a diagnostic match.
        assert_three_members();
        panic!(
            "PRODUCT: grouped sponsor could not review the original-group enrollment: {out}{err}"
        );
    }
    let preview: serde_json::Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("PRODUCT: invalid reverse enrollment preview: {e}: {out}"));
    let op = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: reverse enrollment omitted its operation")
        .to_owned();
    let proposed_group = preview["pairing"]["proposed_group"].clone();
    assert!(
        preview["pairing"]["approved_here"] == false
            && preview["pairing"]["approved_there"] == false,
        "PRODUCT: reverse enrollment preview contained an unsolicited approval: {preview}"
    );
    no_early_authority();
    let approved = computer(&c, &["approve", &op]);
    assert!(
        approved["pairing"]["operation_id"] == op
            && approved["pairing"]["approved_here"] == true
            && approved["pairing"]["approved_there"] == false,
        "PRODUCT: individual inviter did not record its exact sole approval: {approved}"
    );
    no_early_authority();
    let _ = c_daemon.crash();
    c_daemon = Daemon::start(&c, &["--node", "codex-beast"], &daemon_env);
    c_daemon.expect_apparatus_event("third computer node is Ready after restart", |line| {
        line.contains("codex-beast is Ready")
    });
    let (ok, out, err) = c.run(
        &["node", "attach", "opencode-beast", "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        ok,
        "PRODUCT: third computer could not reattach its node: {out}{err}"
    );
    let resumed = computer(&c, &["status"]);
    assert!(
        resumed["pairing"]["operation_id"] == op
            && resumed["pairing"]["peer"] == preview["this_computer"]
            && resumed["pairing"]["proposed_group"] == proposed_group
            && resumed["pairing"]["approved_here"] == true
            && resumed["pairing"]["approved_there"] == false,
        "PRODUCT: restarting the individual inviter lost or changed its exact operation and approval: before {approved}; after {resumed}"
    );
    no_early_authority();
    computer(b, &["approve", &op]);
    assert_eq!(
        proposed_group, original_group,
        "PRODUCT: reverse enrollment selected a group other than the original group"
    );
    assert_three_members();
    let pending = computer(b, &["status"]);
    assert!(
        pending["state"] != "confirmed"
            && pending["applications"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["computer"]["fingerprint"] == a_id && v["confirmed"] == false),
        "PRODUCT: unreachable founder was reported as having applied the new enrollment: {pending}"
    );
    assert!(
        c.run(&["room", "list", "--node", "codex-beast"], "")
            .1
            .trim()
            == "no rooms",
        "PRODUCT: group enrollment admitted the third computer to a room"
    );
    // Stop the sponsor too. Catch-up must be possible from the new equal member's authenticated
    // retained history, not an online founder/sponsor vote or a second pairing ceremony.
    offline_for_enrollment(b, "sponsor");
    for name in ["personal", "agent-one", "agent-two", "agent-three", late] {
        let (ok, out, err) = a.run(&["node", "attach", name, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "PRODUCT: original member could not resume for group catch-up: {out}{err}"
        );
    }
    assert!(wait_until(Duration::from_secs(60),||has(&ring(a,"agent-one"),&beast,false)&&has(&ring(a,"agent-one"),&helper,false)),"PRODUCT: the third computer's signed enrollment did not propagate to the original member without the sponsor: {}",ring(a,"agent-one"));
    let (ok, shown, err) = a.run(&["computer", "status"], "");
    assert!(
        ok,
        "PRODUCT: computer trust summary was unavailable: {shown}{err}"
    );
    assert!(
        shown.contains("mutual Read directly")
            && shown.lines().any(|line| line.contains("personal can Drive:") && line.contains("codex-beast"))
            && shown.contains("Personal nodes do not automatically Drive other personal nodes")
            && shown.contains("Room membership, consent and Session access are separate"),
        "PRODUCT: the normal computer status did not explain direct personal-to-Beast policy and its limits: {shown}"
    );
    for (account, name, personal) in [
        (a, "personal", true),
        (a, "agent-one", false),
        (&c, "codex-beast", false),
        (&c, "opencode-beast", false),
    ] {
        let own = if name == "personal" {
            local[0].as_str()
        } else if name == "agent-one" {
            local[1].as_str()
        } else if name == "codex-beast" {
            beast.as_str()
        } else {
            helper.as_str()
        };
        let peers = [
            (local[0].as_str(), true),
            (local[1].as_str(), false),
            (late_fp, false),
            (remote, true),
            (other_agent, false),
            (beast.as_str(), false),
            (helper.as_str(), false),
        ];
        let shown = ring(account, name);
        for (fp, peer_personal) in peers {
            if fp != own {
                assert!(has(&shown,fp,!personal&&peer_personal),"PRODUCT: propagated group policy for {name} has wrong read/drive for {fp}: {shown}");
            }
        }
    }
    let (ok, link, err) = a.run(&["room", "link", room, "--node", "personal"], "");
    assert!(
        ok,
        "APPARATUS: existing room invitation after restart: {err}"
    );
    let link = link.lines().find(|s| s.starts_with("vox://")).unwrap();
    let (ok, out, err) = c.run(
        &[
            "room",
            "join",
            link,
            "--node",
            "codex-beast",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(ok,"PRODUCT: third computer could not independently join the room after group enrollment: {out}{err}");
    let text = "third computer communicates while its enrolling sponsor is offline";
    let (ok, out, err) = c.run(&["room", "post", room, text, "--node", "codex-beast"], "");
    assert!(
        ok,
        "PRODUCT: third enrolled computer could not post without sponsor: {out}{err}"
    );
    assert!(
        wait_until(Duration::from_secs(30), || a
            .run(&["room", "read", room, "--node", "agent-one"], "")
            .1
            .contains(text)),
        "PRODUCT: original member could not read the third computer without its sponsor"
    );
    for name in ["remote", "remote-agent"] {
        let (ok, out, err) = b.run(&["node", "attach", name, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT: sponsor restart failed: {out}{err}");
    }
    assert!(
        wait_until(Duration::from_secs(60), || [a, b, &c].into_iter().all(
            |account| {
                let st = computer(account, &["status"]);
                st["state"] == "confirmed"
                    && st["applications"]
                        .as_array()
                        .is_some_and(|v| v.len() == 3 && v.iter().all(|v| v["confirmed"] == true))
            }
        )),
        "PRODUCT: group confirmations did not converge after all three reconnected: {}; {}; {}",
        computer(a, &["status"]),
        computer(b, &["status"]),
        computer(&c, &["status"])
    );
    for account in [a, b, &c] {
        let st = computer(account, &["status"]);
        for id in [&a_id, &b_id, &c_id] {
            assert!(
                st["computers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v["fingerprint"] == *id),
                "PRODUCT: group identity changed during catch-up: {st}"
            );
        }
    }
}

// A signed but incomplete ceremony can be closed after its authenticated deadline, without
// claiming to withdraw the signature from an offline peer. A later old result cannot replace a
// fresh local invitation. The existing release/test-knobs clock step avoids sleeping ten minutes.
fn close_expired_pairing() {
    let a = Account::new();
    let b = Account::new();
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"].as_str().unwrap();
    let preview = computer(&b, &["pair", link, "--preview"]);
    let op = preview["pairing"]["operation_id"].as_str().unwrap();
    computer(&a, &["approve", op]);
    assert!(
        wait_until(Duration::from_secs(15), || computer(&b, &["status"])
            ["pairing"]["approved_there"]
            == true),
        "APPARATUS: joiner has not yet received the signed one-sided approval"
    );
    stop_pid(a.lock_pid().expect("APPARATUS: expiring scratch daemon"));
    let stepped = Daemon::start(&a, &["--no-node"], &[("VOX_TEST_CLOCK_STEP_MS", "700000")]);
    stepped.expect("its control socket", Duration::from_secs(30), |l| {
        l.contains("control socket")
    });
    let closed = computer(&a, &["cancel", op]);
    assert!(
        closed["state"] == "individual"
            && closed["problem"]
                .as_str()
                .is_some_and(|p| p.contains("does not remove trust there")),
        "PRODUCT: closing an expired attempt did not explain its local-only outcome: {closed}"
    );
    let fresh = computer(&a, &["pair"]);
    assert!(
        fresh["invite_id"] != invitation["invite_id"] && fresh["pairing"].is_null(),
        "PRODUCT: an expired one-sided approval stranded this computer: {fresh}"
    );
    computer(&b, &["approve", op]);
    assert!(
        wait_until(Duration::from_secs(15), || computer(&b, &["status"])
            ["problem"]
            .as_str()
            .is_some_and(|p| p.contains("closed locally"))),
        "PRODUCT: late completed intent was not refused after the other computer closed it: {}",
        computer(&b, &["status"])
    );
    let after = computer(&a, &["status"]);
    assert!(
        after["state"] == "waiting"
            && after["invite_id"] == fresh["invite_id"]
            && after["computers"].as_array().unwrap().is_empty(),
        "PRODUCT: late old approval activated or replaced the fresh local pairing: {after}"
    );
    computer(&a, &["cancel", op]);
    assert_eq!(
        computer(&a, &["status"])["invite_id"],
        fresh["invite_id"],
        "PRODUCT: retrying close of the old attempt cancelled the new invitation"
    );
    drop(stepped);
}

/// **The exact pairing preview and local approval survive a daemon crash** (ADR-038 FX-28;
/// #1020). Two real shipped daemons reach an authenticated preview, beta approves the displayed
/// operation, and beta is terminated before the other operator approves. After restart, shipped
/// status must show that same peer, operation and local approval. The mutant which omits the
/// preview and approval-bearing enrollment from the saved snapshot loses this user-visible
/// intent at the crash boundary.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "optional two real vox daemons with production Argon2id; run in release with optional-proofs"]
fn computer_preview_and_approval_survive_a_crash() {
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_FX28_MUTANT"]);
    let a = Account::new();
    let b = Account::new();
    let alpha = a.make_node("alpha");
    let beta = b.make_node("beta");
    let mut da = Daemon::start(&a, &["--node", "alpha"], &[]);
    let mut db = Daemon::start(&b, &["--node", "beta"], &[]);
    da.expect_apparatus_event("node alpha is Ready", |line| {
        line.contains("alpha is Ready")
    });
    db.expect_apparatus_event("node beta is Ready", |line| line.contains("beta is Ready"));
    computer(&a, &["personal", "alpha"]);
    computer(&b, &["personal", "beta"]);
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("PRODUCT: Add Computer did not show a pairing link");
    let preview = computer(&b, &["pair", link, "--preview"]);
    let operation = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: pairing preview names no operation")
        .to_owned();
    let peer = preview["pairing"]["peer"].clone();
    let approved = computer(&b, &["approve", &operation]);
    assert!(
        approved["pairing"]["operation_id"] == operation
            && approved["pairing"]["approved_here"] == true,
        "APPARATUS: shipped approval did not stage the displayed operation before crash: {approved}"
    );
    println!(
        "[proof] FX-28 preview-approval-crash apparatus staged: beta durably recorded the exact authenticated preview and local approval before its daemon crash"
    );
    let _ = db.crash();
    let restarted = Instant::now();
    let mut db = Daemon::start(&b, &["--node", "beta"], &[]);
    db.expect_event_until(
        restarted + RETURN_WITHIN,
        "node beta is Ready after the preview/approval crash",
        |line| line.contains("beta is Ready"),
    );
    let after = computer(&b, &["status"]);
    assert!(
        restarted.elapsed() <= RETURN_WITHIN
            && after["pairing"]["operation_id"] == operation
            && after["pairing"]["peer"] == peer
            && after["pairing"]["approved_here"] == true,
        "PRODUCT [FX28 preview-approval-crash]: after beta crashed with the authenticated preview and its local approval recorded, restarted shipped status did not show the same peer, operation and approval within {RETURN_WITHIN:?}: before {approved}; after {after}; daemon {}",
        db.said()
    );
    // Keep both identities live through the verdict; setup never substitutes an in-process node.
    assert!(
        !alpha.is_empty() && !beta.is_empty() && daemon_alive(da.child.id()),
        "APPARATUS: a staged shipped identity or the other daemon disappeared before the crash verdict"
    );
}

/// CT-11, CT-9 and FX-28: two installations on opposite address families pair through a public
/// anchor. With the remote daemon and anchor gone there is no retained computer connection; two
/// local policy revisions overlap the failed exchange. The remote daemon returns while the anchor
/// remains gone, then only the remote anchor returns. Both revisions still cross within the first
/// revision's causal return contract. The split-family staging makes direct packets impossible
/// without firewall/root.
/// A final outage is held until shipped status names the causal deadline miss; restoration repairs
/// that revision late, and the miss remains visible through a same-state failed preview and daemon
/// restart.
///
/// Independent mutants: omitting the post-reservation supersession check lets a stale operator
/// pairing survive the newer policy revision; requiring a retained peer connection strands the
/// repair; discarding failed transport work means the remote anchor's return never causes
/// registration; clearing a late success hides the missed contract before preview/restart;
/// making a fresh preview inherit an older missed deadline refuses its authenticated code;
/// decoding a tagged owner refusal as enrollment data hides why a cancelled code was refused;
/// bypassing only the final state-locked Ready fence exposes an old projection after a real
/// later operator policy changed the personal-node role. Historical transport lateness does not
/// revoke the receiver's authenticated current policy.
/// Each reaches a PRODUCT deadline/roster assertion, while inability to stage an exact race is
/// APPARATUS.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "optional real binaries with production Argon2id; run in release with optional-proofs"]
fn computer_pairing_uses_an_anchor_without_room_membership_and_reconnects() {
    watchdog::arm();
    test_knobs::require(&[
        "VOX_TEST_HOLD_FIRST_COMPUTER_EXCHANGE_FILE",
        "VOX_TEST_HOLD_COMPUTER_RETRY_READY_FILE",
        "VOX_TEST_HOLD_COMPUTER_OPERATOR_RESERVED_FILE",
        "VOX_TEST_HOLD_COMPUTER_ANSWER_AFTER_MERGE_FILE",
        "VOX_TEST_HOLD_COMPUTER_REGISTRATION_FILE",
        "VOX_TEST_FX28_MUTANT",
    ]);
    let anchor = Account::new();
    let a = Account::new();
    let b = Account::new();
    let registration_arm = anchor.data.join("registration.arm");
    let registration_held = anchor.data.join("registration.held");
    let registration_release = anchor.data.join("registration.release.sock");
    let registration_waiting = anchor.data.join("registration.waiting");
    let registration_fault = anchor.data.join("registration.fault");
    let registration_spec = format!(
        "{}\t{}\t{}\t{}\t{}",
        registration_arm.display(),
        registration_held.display(),
        registration_release.display(),
        registration_waiting.display(),
        registration_fault.display()
    );
    let start_anchor = |listen: &str| {
        let out = anchor.data.with_extension("anchor.out");
        let f = std::fs::File::create(&out).expect("APPARATUS: anchor transcript");
        let started = Instant::now();
        let mut command = anchor.cmd(&["node", "--listen", listen, "--serve", "anyone"]);
        command.env(
            "VOX_TEST_HOLD_COMPUTER_REGISTRATION_FILE",
            &registration_spec,
        );
        #[cfg(feature = "test-knobs")]
        if let Ok(mutant) = std::env::var("VOX_MUTANT_FX28") {
            command.env("VOX_TEST_FX28_MUTANT", mutant);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(
                f.try_clone()
                    .expect("APPARATUS: clone scratch anchor transcript"),
            )
            .stderr(f)
            .spawn()
            .expect("APPARATUS: start scratch anchor");
        let mut process = Daemon {
            child,
            out,
            started,
        };
        process.expect_apparatus_event("its advertised anchor address", |line| {
            line.contains('@') && line.contains("/udp/")
        });
        process
    };
    let mut relay = start_anchor("[::]:0");
    let transcript = relay.said();
    let spec = transcript
        .lines()
        .map(str::trim)
        .find(|line| line.contains('@') && line.contains("/udp/"))
        .expect("APPARATUS: anchor address");
    let (fp, addr) = spec
        .split_once('@')
        .expect("APPARATUS: advertised anchor address had no identity separator");
    let port = addr
        .rsplit('/')
        .next()
        .expect("APPARATUS: advertised anchor address had no UDP port");
    let v4 = format!("{fp}@/ip4/127.0.0.1/udp/{port}");
    let v6 = format!("{fp}@/ip6/::1/udp/{port}");
    let anchor_listen = format!("[::]:{port}");
    let first_flight_arm = a.data.join("hold-first-computer-exchange");
    let first_flight_engaged = a.data.join("held-first-computer-exchange");
    let first_flight_spec = format!(
        "{}\t{}",
        first_flight_arm.display(),
        first_flight_engaged.display()
    );
    let retry_ready_arm = a.data.join("hold-computer-retry-ready");
    let retry_ready_engaged = a.data.join("held-computer-retry-ready");
    let retry_ready_fault = a.data.join("fault-computer-retry-ready");
    let retry_ready_release = a.data.join("release-computer-retry-ready.sock");
    let retry_ready_spec = format!(
        "{}\t{}\t{}\t{}",
        retry_ready_arm.display(),
        retry_ready_engaged.display(),
        retry_ready_release.display(),
        retry_ready_fault.display()
    );
    let operator_reserved_arm = a.data.join("hold-computer-operator-reserved");
    let operator_reserved_engaged = a.data.join("held-computer-operator-reserved");
    let operator_superseded = a.data.join("superseded-computer-operator-reserved");
    let operator_reserved_release = a.data.join("release-computer-operator-reserved.sock");
    let operator_reserved_spec = format!(
        "{}\t{}\t{}\t{}",
        operator_reserved_arm.display(),
        operator_reserved_engaged.display(),
        operator_superseded.display(),
        operator_reserved_release.display()
    );
    let answer_after_merge_arm = b.data.join("hold-computer-answer-after-merge");
    let answer_after_merge_engaged = b.data.join("held-computer-answer-after-merge");
    let answer_after_merge_release = b.data.join("release-computer-answer-after-merge.sock");
    let answer_after_merge_spec = format!(
        "{}\t{}\t{}",
        answer_after_merge_arm.display(),
        answer_after_merge_engaged.display(),
        answer_after_merge_release.display()
    );
    let start = |account: &Account, listen: &str, anchor: &str, env: &[(&str, &str)]| {
        let mut daemon = Daemon::start(
            account,
            &["--no-node", "--listen", listen, "--anchor", anchor],
            env,
        );
        daemon.expect_apparatus_event("its control socket", |line| line.contains("control socket"));
        daemon
    };
    let mut left = start(
        &a,
        "127.0.0.1:0",
        &v4,
        &[
            (
                "VOX_TEST_HOLD_FIRST_COMPUTER_EXCHANGE_FILE",
                &first_flight_spec,
            ),
            ("VOX_TEST_HOLD_COMPUTER_RETRY_READY_FILE", &retry_ready_spec),
            (
                "VOX_TEST_HOLD_COMPUTER_OPERATOR_RESERVED_FILE",
                &operator_reserved_spec,
            ),
        ],
    );
    let mut right = start(
        &b,
        "[::1]:0",
        &v6,
        &[(
            "VOX_TEST_HOLD_COMPUTER_ANSWER_AFTER_MERGE_FILE",
            &answer_after_merge_spec,
        )],
    );
    let a_id = computer_id(&a);
    let b_id = computer_id(&b);
    let owner_key = vox_core::node::link::b32_decode(&a_id, "apparatus computer owner")
        .expect("APPARATUS: decode the inviter's shipped identity");
    std::fs::write(&registration_arm, owner_key)
        .expect("APPARATUS: arm the exact inviter registration hold");
    let publication_started = Instant::now();
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("PRODUCT: node-free computer invitation missing");
    let registration_key = vox_core::node::link::b32_decode(
        invitation["invite_id"]
            .as_str()
            .expect("PRODUCT: invitation omitted its id"),
        "apparatus invitation id",
    )
    .expect("APPARATUS: decode the shipped invitation id");
    let exact_registration = [owner_key.as_slice(), registration_key.as_slice()].concat();
    wait_for_daemon_marker(
        &registration_held,
        &mut relay,
        publication_started + RETURN_WITHIN,
        "the exact inviter publication before anchor insertion",
    );
    assert_eq!(
        std::fs::read(&registration_held).expect("APPARATUS: read held registration"),
        exact_registration,
        "APPARATUS: anchor held a different owner/invitation publication"
    );
    let pairing_started = Instant::now();
    let mut initial_preview = b
        .cmd(&["computer", "pair", link, "--preview", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the exact registration-late preview");
    wait_for_command_marker(
        &registration_waiting,
        &mut initial_preview,
        right.child.id(),
        pairing_started + PAIR_WITHIN,
        "the exact missing-inviter redemption branch",
    );
    assert!(
        std::fs::read(&registration_waiting).ok().as_deref() == Some(exact_registration.as_slice())
            && std::fs::read(&registration_held).ok().as_deref()
                == Some(exact_registration.as_slice())
            && !registration_fault.exists(),
        "APPARATUS: redemption and held publication did not name the same exact owner/invitation"
    );
    println!("[proof] FX-28 registration-handoff apparatus staged: the exact missing-inviter redemption arrived while only its owner's real anchor insertion remained held");
    std::os::unix::net::UnixStream::connect(&registration_release)
        .expect("APPARATUS: release the exact inviter registration");
    let initial_output = initial_preview
        .wait_with_output()
        .expect("APPARATUS: collect the same registration-late preview command");
    assert!(initial_output.status.success(),
        "PRODUCT [FX28 registration-handoff]: the same valid-code pairing command failed instead of waiting for its exact inviter publication: stdout {}; stderr {}",
        String::from_utf8_lossy(&initial_output.stdout), String::from_utf8_lossy(&initial_output.stderr));
    let preview: serde_json::Value =
        serde_json::from_slice(&initial_output.stdout).unwrap_or_else(|error| {
            panic!("PRODUCT: registration-late preview returned unreadable JSON: {error}")
        });
    assert!(preview["this_computer"]["fingerprint"] == b_id
        && preview["pairing"]["peer"]["fingerprint"] == a_id
        && preview["pairing"]["approved_here"] == false
        && preview["pairing"]["approved_there"] == false,
        "PRODUCT: registration-late preview did not authenticate the exact still-unapproved computers: {preview}");
    let op = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: pairing preview omitted its operation identity");
    // Cancellation must stay a known refusal, even after the active registration is removed.
    // The anchor marker is emitted only for this exact already-published owner's revocation;
    // it supplies no fabricated expiry and retains the original admission reservation.
    computer(&a, &["cancel", op]);
    computer(&b, &["cancel", op]);
    let known_revoked = registration_waiting.with_extension("revoked");
    wait_for_daemon_marker(
        &known_revoked,
        &mut relay,
        Instant::now() + RETURN_WITHIN,
        "the exact known registration revocation",
    );
    assert_eq!(
        std::fs::read(&known_revoked).expect("APPARATUS: read known revocation"),
        exact_registration,
        "APPARATUS: revocation marker named another owner/invitation"
    );
    println!("[proof] FX-28 known-revocation apparatus staged: the anchor processed this exact already-published registration's authenticated cancellation");
    // A circuit already closing after cancellation can still be returned by the old process's
    // connection cache. Restart this same scratch redeemer so this claim necessarily asks the
    // still-running anchor about the known registration, rather than racing that teardown.
    stop_pid(right.child.id());
    right
        .child
        .wait()
        .expect("APPARATUS: stop the cancelled-code redeemer");
    right = start(
        &b,
        "[::1]:0",
        &v6,
        &[(
            "VOX_TEST_HOLD_COMPUTER_ANSWER_AFTER_MERGE_FILE",
            &answer_after_merge_spec,
        )],
    );
    assert_eq!(
        computer_id(&b),
        b_id,
        "PRODUCT: restarting the cancelled-code redeemer changed its persistent computer identity"
    );
    let (closed_ok, closed_out, closed_err) =
        b.run(&["computer", "pair", link, "--preview", "--json"], "");
    let closed_shown = format!("{closed_out}{closed_err}");
    assert!(
        !closed_ok && !closed_shown.contains("deadline") && !closed_shown.contains("timed out"),
        "PRODUCT [FX28 cancelled-code]: the cancelled code was accepted or left waiting until a deadline instead of returning a terminal refusal: stdout {closed_out}; stderr {closed_err}"
    );
    let anchor_refusal =
        closed_shown.contains("rendezvous record rejected by store policy: rejected: policy");
    let owner_refusal = closed_shown.contains(
        "computer pairing code expired, cancelled, or unknown; no new trust was established",
    ) || closed_shown
        .contains("computer pairing code expired or was cancelled");
    assert!(
        anchor_refusal || owner_refusal,
        "APPARATUS: the cancelled-code command failed without an attributable terminal anchor or owner refusal; dial, IPC, malformed response, or other errors cannot establish cancellation: stdout {closed_out}; stderr {closed_err}"
    );
    // A new invitation still fits the existing retention budget and must not resurrect the
    // cancelled operation. Establish the computers only from this new operation.
    let invitation = computer(&a, &["pair"]);
    let link = invitation["invite_link"]
        .as_str()
        .expect("PRODUCT: replacement node-free invitation missing");
    let preview = computer(&b, &["pair", link, "--preview"]);
    let op = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: replacement pairing preview omitted its operation identity");
    computer(&a, &["approve", op]);
    computer(&b, &["approve", op]);
    loop {
        if computer(&a, &["status"])["state"] == "confirmed"
            && computer(&b, &["status"])["state"] == "confirmed"
        {
            break;
        }
        assert!(
            daemon_alive(left.child.id())
                && daemon_alive(right.child.id())
                && daemon_alive(relay.child.id()),
            "PRODUCT: a process exited before two computers with only an anchor path confirmed: {}; {}; anchor: {}",
            computer(&a, &["status"]),
            computer(&b, &["status"]),
            relay.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        relay
            .said()
            .lines()
            .any(|l| l.contains("0 room(s) on the board")),
        "APPARATUS: anchor did not report its empty room board: {}",
        relay.said()
    );
    assert!(
        !relay.said().contains("board —"),
        "PRODUCT: pairing fabricated room membership on its anchor: {}",
        relay.said()
    );
    // Give the returning computer one attached node while the anchor path is healthy. Its shipped
    // trust listing is the eventual observation of both revisions from the other computer.
    let bob = b.make_node("after-remote-anchor-b");
    let (ok, out, err) = b.run(
        &[
            "node",
            "attach",
            "after-remote-anchor-b",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "APPARATUS: attach the remote observer: {out}{err}");
    loop {
        if computer(&a, &["status"])["state"] == "confirmed"
            && computer(&b, &["status"])["state"] == "confirmed"
        {
            break;
        }
        assert!(
            daemon_alive(left.child.id())
                && daemon_alive(right.child.id())
                && daemon_alive(relay.child.id()),
            "PRODUCT: a process exited before the remote observer's policy revision settled: {}; {}",
            computer(&a, &["status"]),
            computer(&b, &["status"])
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Stop the remote daemon and the only bridge, then bring only the remote daemon back. There
    // is no retained peer connection and no direct path between address families.
    stop_pid(b.lock_pid().expect("APPARATUS: right scratch daemon"));
    stop_pid(anchor.lock_pid().expect("APPARATUS: scratch anchor daemon"));
    right
        .child
        .wait()
        .expect("APPARATUS: stopped remote daemon did not exit");
    relay
        .child
        .wait()
        .expect("APPARATUS: stopped anchor did not exit");
    // This process also owns the later durable-merge-before-reply phase. Preserve its
    // one-shot hook across the outage restart; the arm is created only when that phase begins.
    right = start(
        &b,
        "[::1]:0",
        &v6,
        &[(
            "VOX_TEST_HOLD_COMPUTER_ANSWER_AFTER_MERGE_FILE",
            &answer_after_merge_spec,
        )],
    );

    let before = application_toward(&a, &b_id);
    let attempts_before = before["exchange_attempts"].as_u64().unwrap_or(0);
    let failures_before = before["exchange_failures"].as_u64().unwrap_or(0);
    let revision_before = computer(&a, &["status"])["revision"].as_u64().unwrap_or(0);
    let first = a.make_node("anchor-return-first");
    let second = a.make_node("anchor-return-second");
    std::fs::write(&first_flight_arm, format!("{b_id}\t{revision_before}\n"))
        .expect("APPARATUS: arm the first causal exchange hold");
    let first_changed = Instant::now();
    let first_deadline = first_changed + RETURN_WITHIN;
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "anchor-return-first",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: attach the first outage node: {out}{err}");
    wait_for_daemon_marker(
        &first_flight_engaged,
        &mut left,
        first_deadline,
        "the first revision's exchange entered its exact held flight",
    );
    let entered = std::fs::read_to_string(&first_flight_engaged)
        .expect("APPARATUS: read exact first flight ownership");
    let entered: Vec<_> = entered.trim().split('\t').collect();
    assert!(
        entered.len() == 3
            && entered[0] == b_id
            && entered[1].parse::<u64>().is_ok_and(|serial| serial > 0)
            && entered[2].parse::<u64>().is_ok_and(|policy| policy > revision_before),
        "APPARATUS: first flight did not name the exact peer, owned serial and later policy: {entered:?}"
    );
    let staged = application_toward(&a, &b_id);
    assert!(
        computer(&a, &["status"])["revision"]
            .as_u64()
            .is_some_and(|revision| revision > revision_before)
            && staged["exchange_attempts"]
                .as_u64()
                .is_some_and(|attempts| attempts > attempts_before)
            && staged["exchange_failures"].as_u64() == Some(failures_before),
        "PRODUCT: after the first shipped policy change, status did not show its held exchange as a new attempt without a fabricated failure: before {before}; after {staged}"
    );
    let first_revision = computer(&a, &["status"])["revision"].as_u64().unwrap_or(0);
    std::fs::write(&retry_ready_arm, b"armed\n")
        .expect("APPARATUS: arm the retry-ready scheduler boundary");
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "anchor-return-second",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(
        ok,
        "PRODUCT: attach the superseding outage node: {out}{err}"
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || computer(&a, &["status"])["revision"]
            .as_u64()
            .is_some_and(|revision| revision > first_revision)),
        "PRODUCT: the second attached node did not create a later policy revision than {first_revision}: {}",
        computer(&a, &["status"])
    );
    loop {
        if retry_ready_fault.is_file() {
            panic!(
                "APPARATUS: retry-ready was not the sole deadline source: {}",
                std::fs::read_to_string(&retry_ready_fault).unwrap_or_default()
            );
        }
        if retry_ready_engaged.is_file() {
            break;
        }
        if let Some(status) = left
            .child
            .try_wait()
            .expect("APPARATUS: inspect left daemon")
        {
            panic!(
                "APPARATUS: left daemon exited {status} before the exact retry-ready boundary: {}",
                left.said()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        std::fs::read_to_string(&retry_ready_engaged)
            .ok()
            .as_deref(),
        Some(b_id.as_str()),
        "APPARATUS: retry-ready held a peer other than the unfinished first cause's target"
    );

    // The replacement owns the same unfinished first cause. Do not wait for an incidental
    // failure count, backoff crossing, or a separate explicit command: an ordinary attempt may
    // legitimately remain in flight for its whole retained return interval. The later outage
    // separately proves the missed ordinary cause and fresh operator command boundaries.
    let expected_roster_before_race = [
        ("anchor-return-first", first.as_str()),
        ("anchor-return-second", second.as_str()),
        ("after-remote-anchor-b", bob.as_str()),
    ];
    let expected_bob_grants_before_race = [(first.as_str(), "read"), (second.as_str(), "read")];

    // No local command, daemon restart or network transition follows: the anchor process alone
    // returns. First establish the apparatus precondition from the restarted anchor's own
    // event-driven connection view: both daemons have registered there. Starting a listener is
    // not evidence that either registration completed. A broken/late anchor never reaches a
    // PRODUCT verdict; the suite watchdog, when an operator enables it, names NO RESULT.
    relay = start_anchor(&anchor_listen);
    wait_for_current_anchor_peers(&mut relay, &[&a_id, &b_id]);
    assert!(
        Instant::now() < first_deadline,
        "APPARATUS: both computer daemons registered at the restored anchor only after the first revision's causal deadline; the recovery precondition was staged too late: {}",
        relay.said()
    );
    // Release the exact owned cause only after both daemons have a real path again. The
    // restored anchor and this apparatus release contribute no new operator policy or deadline.
    std::os::unix::net::UnixStream::connect(&retry_ready_release).unwrap_or_else(|e| {
        panic!(
            "APPARATUS: could not release the scheduler's exact retry-ready boundary at {}: {e}",
            retry_ready_release.display()
        )
    });
    // Failed registration remains durable work. The restored path alone must now carry both
    // superseding policy revisions and their grants under the first cause's retained deadline.
    let recovered_automatically = wait_until(
        first_deadline.saturating_duration_since(Instant::now()),
        || {
            let left_status = computer(&a, &["status"]);
            let status = computer(&b, &["status"]);
            exact_roster(&left_status, &expected_roster_before_race)
                && exact_roster(&status, &expected_roster_before_race)
                && exact_grants(
                    &b,
                    "after-remote-anchor-b",
                    &expected_bob_grants_before_race,
                )
                && left_status["state"] == "confirmed"
                && status["state"] == "confirmed"
        },
    );
    let recovered_after = first_changed.elapsed();
    assert!(
        anchor_currently_has(&relay, &[&a_id, &b_id]),
        "APPARATUS: the restored anchor stopped naming both exact computer identities before automatic recovery reached its PRODUCT verdict:\n{}",
        relay.said()
    );
    assert!(
        recovered_automatically && recovered_after <= RETURN_WITHIN,
        "PRODUCT: after only the remote anchor returned, automatic computer convergence did not show both superseding policy revisions within the first revision's {RETURN_WITHIN:?} causal deadline (observed after {recovered_after:?}); left: {}; right: {}; anchor: {}",
        computer(&a, &["status"]),
        computer(&b, &["status"]),
        relay.said()
    );
    println!(
        "[proof] after {recovered_after:?}, remote-anchor-only recovery carried both revisions through a new peer connection before the first revision's {RETURN_WITHIN:?} deadline"
    );

    // Stage the other operator race independently. The shipped preview owns a reservation but has
    // no task handle yet; attaching a node is a newer policy revision, and the retry must mark that
    // exact handle-less flight superseded before the apparatus releases it. The user-visible
    // command must then refuse its stale preview rather than installing stale work.
    // Create the later race identity only in its own phase: an unattached on-disk node
    // truthfully keeps Computer applying and must not contaminate the earlier exact roster.
    let third = a.make_node("anchor-return-third");
    let race_invitation = computer(&b, &["pair"]);
    let race_link = race_invitation["invite_link"]
        .as_str()
        .expect("PRODUCT: reserve-to-install race invitation named no invite_link")
        .to_owned();
    let race_invite_id = race_invitation["invite_id"]
        .as_str()
        .expect("PRODUCT: reserve-to-install race invitation named no invite_id")
        .to_owned();
    std::fs::write(&operator_reserved_arm, b"armed\n")
        .expect("APPARATUS: arm the operator reserve-to-handle-install boundary");
    let race_preview_started = Instant::now();
    let mut raced_preview = a
        .cmd(&["computer", "pair", &race_link, "--preview", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start shipped reserve-to-install operator preview");
    wait_for_command_marker(
        &operator_reserved_engaged,
        &mut raced_preview,
        left.child.id(),
        race_preview_started + PAIR_WITHIN,
        "the operator held its exact reservation before handle installation",
    );
    assert_eq!(
        std::fs::read_to_string(&operator_reserved_engaged)
            .ok()
            .as_deref(),
        Some(b_id.as_str()),
        "APPARATUS: operator reserve-to-install hold engaged for the wrong peer"
    );
    let race_changed = Instant::now();
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "anchor-return-third",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: attach the reserve-race node: {out}{err}");
    wait_for_daemon_marker(
        &operator_superseded,
        &mut left,
        race_changed + RETURN_WITHIN,
        "the newer policy revision superseded the held operator reservation",
    );
    assert_eq!(
        std::fs::read_to_string(&operator_superseded)
            .ok()
            .as_deref(),
        Some(b_id.as_str()),
        "APPARATUS: a peer other than the held operator target was marked superseded"
    );
    std::os::unix::net::UnixStream::connect(&operator_reserved_release).unwrap_or_else(|e| {
        panic!(
            "APPARATUS: could not release the operator reserve-to-install boundary at {}: {e}",
            operator_reserved_release.display()
        )
    });
    let raced_output = raced_preview
        .wait_with_output()
        .expect("APPARATUS: collect shipped reserve-to-install operator preview");
    let raced_stdout = String::from_utf8_lossy(&raced_output.stdout);
    let raced_stderr = String::from_utf8_lossy(&raced_output.stderr);
    assert!(
        !raced_output.status.success()
            && format!("{raced_stdout}{raced_stderr}").contains("superseded"),
        "PRODUCT: after a newer policy revision causally superseded its held reservation, the shipped operator preview did not refuse the stale operation as superseded: status {}; stdout {raced_stdout}; stderr {raced_stderr}",
        raced_output.status
    );
    computer(&b, &["cancel", &race_invite_id]);
    let expected_roster = [
        ("anchor-return-first", first.as_str()),
        ("anchor-return-second", second.as_str()),
        ("anchor-return-third", third.as_str()),
        ("after-remote-anchor-b", bob.as_str()),
    ];
    let expected_bob_grants = [
        (first.as_str(), "read"),
        (second.as_str(), "read"),
        (third.as_str(), "read"),
    ];
    let race_converged = wait_until(RETURN_WITHIN, || {
        let left_status = computer(&a, &["status"]);
        let right_status = computer(&b, &["status"]);
        exact_roster(&left_status, &expected_roster)
            && exact_roster(&right_status, &expected_roster)
            && exact_grants(&b, "after-remote-anchor-b", &expected_bob_grants)
            && left_status["state"] == "confirmed"
            && right_status["state"] == "confirmed"
    });
    assert!(
        race_converged,
        "PRODUCT: after the newer revision superseded the handle-less operator reservation, the attached node did not converge within {RETURN_WITHIN:?} (observed after {:?}); left: {}; right: {}",
        race_changed.elapsed(),
        computer(&a, &["status"]),
        computer(&b, &["status"])
    );

    // Establish an older computer-managed capability upgrade. Later sender transport lateness
    // must preserve this and the new grants on a receiver which applied authenticated policy.
    computer(&a, &["personal", "anchor-return-first"]);
    let expected_bob_grants_with_drive = [
        (first.as_str(), "read + drive"),
        (second.as_str(), "read"),
        (third.as_str(), "read"),
    ];
    assert!(
        wait_until(RETURN_WITHIN, || {
            exact_grants(
                &b,
                "after-remote-anchor-b",
                &expected_bob_grants_with_drive,
            ) && computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "PRODUCT: the deliberate computer capability change did not converge before the late-marker race: left {}; right {}",
        computer(&a, &["status"]),
        computer(&b, &["status"])
    );

    // The answerer applies authenticated policy before its reply leaves. Observe the actual
    // effective grant while that reply is held, then complete the same cause. A separate reverse
    // exchange can legitimately cover it too; delaying one reply is not evidence of a miss.
    std::fs::write(&answer_after_merge_arm, b"armed")
        .expect("APPARATUS: arm post-merge answer hold");
    let applied_then_late = a.make_node("applied-before-late-marker");
    let revision_before_applied_late = computer(&a, &["status"])["revision"].as_u64().unwrap_or(0);
    let held_reply_started = Instant::now();
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "applied-before-late-marker",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: attach post-merge-held node: {out}{err}");
    let applied_late_revision = computer(&a, &["status"])["revision"]
        .as_u64()
        .filter(|revision| *revision > revision_before_applied_late)
        .unwrap_or_else(|| {
            panic!("PRODUCT: attaching the post-merge-held node moved no policy revision")
        });
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || answer_after_merge_engaged.is_file()),
        "APPARATUS: answerer never reached the exact durable-merge-before-reply boundary; left {}; right {}; anchor {}",
        computer(&a, &["status"]),
        computer(&b, &["status"]),
        relay.said()
    );
    let mut applied_grants = expected_bob_grants_with_drive.to_vec();
    applied_grants.push((applied_then_late.as_str(), "read"));
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            exact_grants(&b, "after-remote-anchor-b", &applied_grants)
        }),
        "PRODUCT: the answerer merged revision {applied_late_revision} but its shipped effective keyring never showed the grant before the held reply: {}",
        computer(&b, &["status"])
    );
    let held_reply_deadline = held_reply_started + RETURN_WITHIN;
    assert!(
        Instant::now() < held_reply_deadline,
        "APPARATUS: the held-reply observation consumed the attach's original return interval before release"
    );
    std::os::unix::net::UnixStream::connect(&answer_after_merge_release)
        .unwrap_or_else(|error| panic!("APPARATUS: release post-merge answer hold: {error}"));
    assert!(
        wait_until(held_reply_deadline.saturating_duration_since(Instant::now()), || {
            exact_grants(&b, "after-remote-anchor-b", &applied_grants)
                && computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "PRODUCT: after the exact post-merge reply was released, authenticated policy revision {applied_late_revision} did not finish its original return contract with current receiver grants: left {}; right {}",
        computer(&a, &["status"]), computer(&b, &["status"])
    );

    // Exercise the late-repair branch itself. The anchor goes away, a real policy revision is
    // made, and shipped status—not a sleep—causally says that revision missed its retained
    // convergence deadline. After the exact anchor identities return, the late exchange repairs
    // the roster but MUST keep the missed contract visible. Independent mutants: let a due
    // backoff retry drop its retained causal owner, or clear the late-success branch in
    // `record_exchange`; the durable missed-revision/repair assertions turn PRODUCT red.
    stop_pid(anchor.lock_pid().expect("APPARATUS: scratch anchor daemon"));
    relay
        .child
        .wait()
        .expect("APPARATUS: stopped anchor did not exit");
    let late = a.make_node("anchor-return-late");
    let before_late_application = application_toward(&a, &b_id);
    let attempts_before_late = before_late_application["exchange_attempts"]
        .as_u64()
        .expect("PRODUCT: pre-late application omitted its exchange-attempt count");
    let revision_before_late = computer(&a, &["status"])["revision"].as_u64().unwrap_or(0);
    let late_admission_started = Instant::now();
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "anchor-return-late",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: attach the late-repair node: {out}{err}");
    // The policy event which owns the return contract was admitted during this shipped command.
    // Its exact instant is inside [late_admission_started, late_admitted_by]; the later endpoint is
    // the conservative bound, so a still-pending application after it plus RETURN_WITHIN is an
    // unambiguous product miss rather than a proof watchdog or a replacement clock.
    let late_admitted_by = Instant::now();
    let late_miss_shown_by = late_admitted_by + RETURN_WITHIN;
    let late_revision = computer(&a, &["status"])["revision"]
        .as_u64()
        .filter(|revision| *revision > revision_before_late)
        .unwrap_or_else(|| {
            panic!("PRODUCT: attaching the late-repair node moved no policy revision")
        });
    let mut due_backoff_staged = false;
    loop {
        let observation_started = Instant::now();
        let status = computer(&a, &["status"]);
        let application = status["applications"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|application| application["computer"]["fingerprint"] == b_id)
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        assert_eq!(
            status["revision"].as_u64(),
            Some(late_revision),
            "APPARATUS: another policy superseded revision {late_revision} before its due-backoff miss could be judged: {status}"
        );
        let stage_observed = application["exchange_attempts"]
            .as_u64()
            .is_some_and(|attempts| attempts >= attempts_before_late.saturating_add(2))
            && application["exchange_failures"]
                .as_u64()
                .is_some_and(|failures| failures > 0);
        if stage_observed && !due_backoff_staged {
            due_backoff_staged = true;
            println!(
                "[proof] FX-28 due-backoff-causal-miss apparatus staged: revision {late_revision}'s early failed attempt was followed by its selected due retry under unchanged policy"
            );
        }
        if application["missed_revision"] == late_revision
            && application["convergence_state"] == "expired"
        {
            assert!(
                due_backoff_staged,
                "APPARATUS: revision {late_revision}'s miss became visible without a shipped early failure followed by its due retry, so the backoff selector's causal path was not exercised: before {before_late_application}; after {application}"
            );
            println!(
                "[proof] revision {late_revision}'s early failure and due-backoff retry remained one causal obligation; shipped status names the retained cause expired (admission command took {:?}, contract {RETURN_WITHIN:?})",
                late_admitted_by.duration_since(late_admission_started)
            );
            break;
        }
        assert!(
            daemon_alive(left.child.id()),
            "APPARATUS: left daemon exited before shipped status named the deliberately staged missed causal deadline: {status}"
        );
        if observation_started >= late_miss_shown_by {
            assert!(
                due_backoff_staged,
                "APPARATUS: the anchor-outage phase reached revision {late_revision}'s return boundary without a shipped early failure followed by its due retry, so the backoff selector's causal path was not exercised: before {before_late_application}; after {application}"
            );
            panic!(
                "PRODUCT [FX28 due-backoff-causal-miss]: a shipped status read begun after the conservative upper end of revision {late_revision}'s original {RETURN_WITHIN:?} return contract still reported its exact remote application as pending instead of expired: {application}; status {status}"
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // This old miss is not this next explicit request's clock. Admit a fresh invocation while
    // its only bridge is still down, park its exact reservation, and restore the path before
    // allowing that same process to authenticate. No command retry or replacement clock is used.
    let fresh_invitation = computer(&b, &["pair"]);
    let fresh_link = fresh_invitation["invite_link"]
        .as_str()
        .expect("PRODUCT: fresh-boundary invitation named no link")
        .to_owned();
    let fresh_invite_id = fresh_invitation["invite_id"]
        .as_str()
        .expect("PRODUCT: fresh-boundary invitation named no id")
        .to_owned();
    let fresh_local = computer(&a, &["status"])["this_computer"].clone();
    let fresh_peer = fresh_invitation["this_computer"].clone();
    for previous in [&operator_reserved_engaged, &operator_superseded] {
        let _ = std::fs::remove_file(previous);
    }
    std::fs::write(&operator_reserved_arm, b"fresh-boundary\n")
        .expect("APPARATUS: arm the fresh command's existing reservation hold");
    let fresh_started = Instant::now();
    let mut fresh_preview = a
        .cmd(&["computer", "pair", &fresh_link, "--preview", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the fresh-boundary shipped preview");
    wait_for_command_marker(
        &operator_reserved_engaged,
        &mut fresh_preview,
        left.child.id(),
        fresh_started + PAIR_WITHIN,
        "the fresh command reserved its exact peer after the old ordinary deadline missed",
    );
    let fresh_admitted_by = Instant::now();
    let old_miss = application_toward(&a, &b_id);
    assert!(
        std::fs::read_to_string(&operator_reserved_engaged).ok().as_deref()
            == Some(b_id.as_str())
            && old_miss["missed_revision"] == late_revision
            && old_miss["convergence_state"] == "expired"
            && fresh_preview.try_wait().expect("APPARATUS: inspect the held fresh preview").is_none(),
        "APPARATUS: the exact fresh command was not live and reserved while its peer's earlier revision {late_revision} already showed the old miss: {old_miss}"
    );
    println!(
        "[proof] FX-28 fresh-preview-boundary apparatus staged: the same fresh command holds its exact peer reservation while shipped status already names old revision {late_revision} expired"
    );
    relay = start_anchor(&anchor_listen);
    wait_for_current_anchor_peers(&mut relay, &[&a_id, &b_id]);
    assert!(
        fresh_started.elapsed() < PAIR_WITHIN,
        "APPARATUS: restoring and verifying the path consumed the fresh invocation's entire pairing interval before its release"
    );
    std::os::unix::net::UnixStream::connect(&operator_reserved_release).unwrap_or_else(|error| {
        panic!("APPARATUS: release the fresh command's exact reservation: {error}")
    });
    let fresh_output = fresh_preview
        .wait_with_output()
        .expect("APPARATUS: collect the same fresh-boundary command");
    let fresh_completed = Instant::now();
    let fresh_stdout = String::from_utf8_lossy(&fresh_output.stdout);
    let fresh_stderr = String::from_utf8_lossy(&fresh_output.stderr);
    assert!(
        anchor_currently_has(&relay, &[&a_id, &b_id]),
        "APPARATUS: verified anchor registrations disappeared before the fresh-boundary verdict"
    );
    assert!(
        fresh_output.status.success(),
        "PRODUCT [FX28 fresh-preview-boundary]: after its exact peer path was restored inside this fresh invocation's original pairing interval, the same shipped preview did not authenticate its code independently of old revision {late_revision}'s already-missed deadline: stdout {fresh_stdout}; stderr {fresh_stderr}"
    );
    assert!(
        fresh_completed <= fresh_admitted_by + PAIR_WITHIN,
        "PRODUCT [FX28 fresh-preview-boundary]: the fresh command succeeded only after even the conservative upper bracket of its original admission-owned pairing interval"
    );
    assert!(
        fresh_completed <= fresh_started + PAIR_WITHIN,
        "APPARATUS: fresh command completion landed inside admission-clock observation ambiguity; no timing verdict is possible"
    );
    let fresh: serde_json::Value = serde_json::from_str(&fresh_stdout).unwrap_or_else(|error| {
        panic!("PRODUCT: fresh preview returned unreadable JSON: {error}: {fresh_stdout}")
    });
    // Both computers already belong to this group, so the authenticated code synchronizes that
    // membership instead of proposing another enrollment (docs/manual/keyring.md): the person
    // sees this computer, the code's computer as a member, and no operation awaiting approval.
    assert!(
        fresh["this_computer"] == fresh_local
            && fresh["pairing"].is_null()
            && fresh["computers"]
                .as_array()
                .is_some_and(|members| members.contains(&fresh_peer)),
        "PRODUCT: the fresh command did not show its authenticated same-group synchronization: {fresh}"
    );
    let retained_miss = application_toward(&a, &b_id);
    assert!(
        retained_miss["missed_revision"] == late_revision
            && matches!(retained_miss["convergence_state"].as_str(), Some("expired" | "repaired-late")),
        "PRODUCT: fresh pairing erased or renewed the old ordinary miss instead of retaining its history (a real ordinary exchange may repair it): before {old_miss}; after {retained_miss}"
    );
    computer(&b, &["cancel", &fresh_invite_id]);
    let mut late_grants = applied_grants.clone();
    late_grants.push((late.as_str(), "read"));
    let late_roster = [
        ("anchor-return-first", first.as_str()),
        ("anchor-return-second", second.as_str()),
        ("anchor-return-third", third.as_str()),
        ("applied-before-late-marker", applied_then_late.as_str()),
        ("anchor-return-late", late.as_str()),
        ("after-remote-anchor-b", bob.as_str()),
    ];
    loop {
        let left_status = computer(&a, &["status"]);
        let right_status = computer(&b, &["status"]);
        let application = application_toward(&a, &b_id);
        let completed_snapshot = ["last_started_exchange", "last_answered_exchange"]
            .iter()
            .any(|field| {
                application[*field]["sent_revision"]
                    .as_u64()
                    .is_some_and(|revision| revision >= late_revision)
            });
        let repaired = completed_snapshot
            && left_status["state"] == "confirmed"
            && right_status["state"] == "confirmed"
            && exact_roster(&left_status, &late_roster)
            && exact_roster(&right_status, &late_roster)
            && roster_current(&right_status, &["after-remote-anchor-b"])
            && exact_grants(&b, "after-remote-anchor-b", &late_grants);
        if repaired {
            assert!(
                application["missed_revision"] == late_revision
                    && application["repaired_late"] == true
                    && application["convergence_state"] == "repaired-late"
                    && application["exchange_failures"] == 0
                    && left_status["problem"].is_null(),
                "PRODUCT: actual late ordinary coverage restored the roster and receiver grants but failed to retain revision {late_revision}'s repaired historical miss or clear its operational failure: status {left_status}; application {application}"
            );
            println!("[proof] late ordinary coverage repaired revision {late_revision}, cleared operational failure, retained its historical miss, and left the receiver current with every authenticated grant");
            break;
        }
        assert!(
            anchor_currently_has(&relay, &[&a_id, &b_id]),
            "APPARATUS: exact restored anchor registrations were lost before the late-repair verdict"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // Real ordinary coverage has just confirmed both installations and every grant through
    // their still-running anchor. The cancelled invitation must now receive the owner's real
    // refusal, rather than interpreting its tagged error as a malformed enrollment payload.
    println!("[proof] FX-28 owner-refusal apparatus staged: both installations just confirmed actual ordinary coverage on the live anchor path before retrying the cancelled invitation");
    let (preview_ok, preview_out, preview_err) =
        a.run(&["computer", "pair", &race_link, "--preview", "--json"], "");
    let preview_shown = format!("{preview_out}{preview_err}");
    assert!(
        !preview_ok
            && preview_shown.contains("computer peer refused the request:")
            && (preview_shown.contains(
                "computer pairing code expired, cancelled, or unknown; no new trust was established",
            ) || preview_shown.contains("computer pairing code expired or was cancelled")),
        "PRODUCT [FX28 owner-refusal]: on the already-confirmed live computer path, the cancelled same-state preview did not return the owner's genuine cancellation refusal: stdout {preview_out}; stderr {preview_err}"
    );
    let after_preview = computer(&a, &["status"]);
    let after_failed_preview = application_toward(&a, &b_id);
    assert!(
        after_preview["problem"].is_null()
            && after_failed_preview["exchange_failures"] == 0
            && after_failed_preview["missed_revision"] == late_revision
            && after_failed_preview["repaired_late"] == true
            && after_failed_preview["convergence_state"] == "repaired-late"
            && exact_grants(&b, "after-remote-anchor-b", &late_grants),
        "PRODUCT: a same-state failed preview changed repaired operational state, erased the historical miss, or revoked receiver trust: {after_preview}; application {after_failed_preview}"
    );
    let before_restart = (
        full_roster(&computer(&a, &["status"])).unwrap_or_else(|| {
            panic!(
                "PRODUCT: before restart the left status did not expose every user-visible roster field: {}",
                computer(&a, &["status"])
            )
        }),
        full_roster(&computer(&b, &["status"])).unwrap_or_else(|| {
            panic!(
                "PRODUCT: before restart the right status did not expose every user-visible roster field: {}",
                computer(&b, &["status"])
            )
        }),
    );

    // Persistence remains part of the same journey: restart both managers and the anchor, then
    // read every field of the exact already-applied roster rather than manufacturing a fresh
    // revision or accepting a name/fingerprint-only projection.
    stop_pid(a.lock_pid().expect("APPARATUS: left scratch daemon"));
    stop_pid(b.lock_pid().expect("APPARATUS: right scratch daemon"));
    stop_pid(anchor.lock_pid().expect("APPARATUS: scratch anchor daemon"));
    left.child
        .wait()
        .expect("APPARATUS: left daemon did not exit");
    right
        .child
        .wait()
        .expect("APPARATUS: right daemon did not exit");
    relay.child.wait().expect("APPARATUS: anchor did not exit");
    relay = start_anchor(&anchor_listen);
    left = start(
        &a,
        "127.0.0.1:0",
        &v4,
        &[
            (
                "VOX_TEST_HOLD_FIRST_COMPUTER_EXCHANGE_FILE",
                &first_flight_spec,
            ),
            ("VOX_TEST_HOLD_COMPUTER_RETRY_READY_FILE", &retry_ready_spec),
            (
                "VOX_TEST_HOLD_COMPUTER_OPERATOR_RESERVED_FILE",
                &operator_reserved_spec,
            ),
        ],
    );
    right = start(&b, "[::1]:0", &v6, &[]);
    wait_for_current_anchor_peers(&mut relay, &[&a_id, &b_id]);
    loop {
        let restarted_application = application_toward(&a, &b_id);
        let completed_after_restart = ["last_started_exchange", "last_answered_exchange"]
            .iter()
            .any(|field| {
                restarted_application[*field]["sent_revision"]
                    .as_u64()
                    .is_some()
            });
        if completed_after_restart
            && full_roster(&computer(&a, &["status"])) == Some(before_restart.0.clone())
            && full_roster(&computer(&b, &["status"])) == Some(before_restart.1.clone())
            && exact_grants(&b, "after-remote-anchor-b", &late_grants)
        {
            break;
        }
        assert!(
            daemon_alive(left.child.id())
                && daemon_alive(right.child.id())
                && daemon_alive(relay.child.id()),
            "PRODUCT: a restarted process exited before the exact recovered user-visible roster fields (name, fingerprint, computer, personal role, binding revision and derived moment) and grants were shown; expected left {:?}; expected right {:?}; left: {}; right: {}; anchor: {}",
            before_restart.0,
            before_restart.1,
            a.log(),
            b.log(),
            relay.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let restarted_late = computer(&a, &["status"]);
    let restarted_remote = computer(&b, &["status"]);
    assert!(
        restarted_late["problem"].is_null()
            && application_toward(&a, &b_id)["exchange_failures"]
                .as_u64()
                == Some(0)
            && application_toward(&a, &b_id)["missed_revision"] == late_revision
            && application_toward(&a, &b_id)["convergence_state"] == "repaired-late"
            && application_toward(&a, &b_id)["repaired_late"] == true
            && roster_current(&restarted_remote, &["after-remote-anchor-b"])
            && exact_grants(&b, "after-remote-anchor-b", &late_grants),
        "PRODUCT: restart lost the exact repaired miss or current receiver grants, or resurrected an operational failure: left {restarted_late}; right {restarted_remote}"
    );

    // A newer operator change is the only replacement cause. Before its exchange, status names
    // the old miss as replaced; after its own timely exchange both computers name convergence.
    // The receiver already keeps the earlier authenticated grants throughout this transition.
    stop_pid(anchor.lock_pid().expect("APPARATUS: scratch anchor daemon"));
    relay
        .child
        .wait()
        .expect("APPARATUS: stopped anchor did not exit before replacement staging");
    let replacement = a.make_node("after-expired-revision");
    let (ok, out, err) = a.run(
        &[
            "node",
            "attach",
            "after-expired-revision",
            "--passphrase-file",
            "-",
        ],
        PASS,
    );
    assert!(ok, "PRODUCT: attach replacement-cause node: {out}{err}");
    let replaced = application_toward(&a, &b_id);
    assert!(
        replaced["missed_revision"] == late_revision
            && replaced["convergence_state"] == "replaced",
        "PRODUCT: a newer policy cause did not structurally replace exact expired revision {late_revision}: {replaced}"
    );
    relay = start_anchor(&anchor_listen);
    wait_for_current_anchor_peers(&mut relay, &[&a_id, &b_id]);
    let final_roster = [
        ("anchor-return-first", first.as_str()),
        ("anchor-return-second", second.as_str()),
        ("anchor-return-third", third.as_str()),
        ("applied-before-late-marker", applied_then_late.as_str()),
        ("anchor-return-late", late.as_str()),
        ("after-expired-revision", replacement.as_str()),
        ("after-remote-anchor-b", bob.as_str()),
    ];
    let final_grants = [
        (first.as_str(), "read + drive"),
        (second.as_str(), "read"),
        (third.as_str(), "read"),
        (applied_then_late.as_str(), "read"),
        (late.as_str(), "read"),
        (replacement.as_str(), "read"),
    ];
    assert!(
        wait_until(RETURN_WITHIN, || {
            let left_status = computer(&a, &["status"]);
            let right_status = computer(&b, &["status"]);
            exact_roster(&left_status, &final_roster)
                && exact_roster(&right_status, &final_roster)
                && exact_grants(&b, "after-remote-anchor-b", &final_grants)
                && application_toward(&a, &b_id)["convergence_state"] == "converged"
                && application_toward(&b, &a_id)["convergence_state"] == "converged"
        }),
        "PRODUCT: the newer cause did not converge after replacing expired revision {late_revision}: left {}; right {}",
        computer(&a, &["status"]),
        computer(&b, &["status"])
    );
    for (account, node) in [(&a, "anchor-return-first"), (&b, "after-remote-anchor-b")] {
        let (ok, out, err) = account.run(&["room", "list", "--node", node], "");
        assert!(
            ok && out.trim() == "no rooms",
            "PRODUCT: computer transport introduced a room: {out}{err}"
        );
    }

    drop((left, right, relay));
}

/// The addresses an room link gives for identity `fp` (its `b=` values after `a=<fp>`).
fn addresses_for(link: &str, fp: &str) -> Vec<String> {
    let Some((_, query)) = link.split_once('?') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut current = "";
    for pair in query.split('&') {
        if let Some(a) = pair.strip_prefix("a=") {
            current = a;
        } else if let Some(b) = pair.strip_prefix("b=") {
            if current == fp {
                out.push(b.to_owned());
            }
        }
    }
    out
}

/// **D-1: `vox daemon`s started at once, naming a node each, end with one daemon holding every
/// node.** Three nodes of one account, each started by its own `vox daemon --node <n>` at the same
/// moment with no daemon running: one takes the lock and becomes the account's daemon; the other
/// two MUST hand their node to it (D-1), not fail because it is not answering yet.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn daemons_started_at_once_hand_their_nodes_to_one() {
    const N: usize = 3;
    watchdog::arm();
    let a = Account::new();
    let names: Vec<String> = (0..N).map(|i| format!("n{i}")).collect();
    for n in &names {
        a.make_node(n);
    }
    let daemons: Vec<Daemon> = std::thread::scope(|s| {
        let hs: Vec<_> = names
            .iter()
            .map(|n| {
                let a = &a;
                s.spawn(move || Daemon::start(a, &["--node", n], &[]))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let held: Vec<bool> = names
        .iter()
        .zip(&daemons)
        .map(|(n, d)| {
            wait_until(Duration::from_secs(90), || {
                d.said().lines().any(|l| {
                    l.starts_with("vox daemon: identity")
                        || l.contains(&format!("node {n} is held by the daemon already running"))
                })
            })
        })
        .collect();
    let said: Vec<String> = daemons.into_iter().map(Daemon::stop).collect();
    eprintln!("[proof] each start held its node: {held:?}");
    assert!(
        held.iter().all(|h| *h),
        "PRODUCT: of {N} `vox daemon --node` started at once, not every one held its node          (D-1: one is the daemon, the others hand their node to it): {held:?}
{}",
        names
            .iter()
            .zip(&said)
            .map(|(n, s)| format!("--- vox daemon --node {n} said:\n{s}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// **Proof 1 (ADR-026 §10, C-3, D-3): nodes attached at once all serve, at one address, each as
/// itself.** Three nodes of one account: `n0`'s `vox daemon` is the account's daemon, and `n1` and
/// `n2` are handed to it **at the same moment**, each by its own `vox daemon --node <n>`. Each node
/// makes a room at once; every invite gives the
/// same address for its node. A member on another account joins all three rooms — each join
/// reaching its node through that one ip:port, which must prove it is that node — and all four
/// post at once: the member reads each node's post and each node reads the member's.
///
/// What is reused from this file: `Account`, `Daemon`, `make_room`, `lock_pid`, `daemons_of`.
///
/// Mutation: the shared endpoint answering an `ASK` with **another** registered node's key
/// (`Answering::host` in `transport/quic.rs`): a join to any node but that one is refused, red.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn nodes_attached_at_once_all_serve_at_one_address_each_as_itself() {
    const N: usize = 3;
    watchdog::arm();
    let a = Account::new();
    let names: Vec<String> = (0..N).map(|i| format!("n{i}")).collect();
    let fps: Vec<String> = names.iter().map(|n| a.make_node(n)).collect();

    // n0's daemon first; then n1 and n2 handed to it at once.
    let first = Daemon::start(&a, &["--node", "n0"], &[]);
    first.expect("its identity", Duration::from_secs(60), |l| {
        l.starts_with("vox daemon: identity")
    });
    let rest: Vec<Daemon> = std::thread::scope(|s| {
        let hs: Vec<_> = names[1..]
            .iter()
            .map(|n| {
                let a = &a;
                s.spawn(move || Daemon::start(a, &["--node", n], &[]))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let daemons: Vec<Daemon> = std::iter::once(first).chain(rest).collect();
    for (n, d) in names.iter().zip(&daemons) {
        d.expect(
            &format!("node {n} held (as the daemon or by it)"),
            Duration::from_secs(90),
            |l| {
                l.starts_with("vox daemon: identity")
                    || l.contains(&format!(
                        "node {n} is held by the daemon already running here"
                    ))
            },
        );
    }
    let pid = a.lock_pid().unwrap_or_else(|| {
        panic!(
            "PRODUCT: no daemon holds the account's lock\nlog:\n{}",
            a.log()
        )
    });
    let held: Vec<bool> = names
        .iter()
        .map(|n| a.run(&["room", "list", "--node", n], "").0)
        .collect();
    let serving = daemons_of(&a.data);
    eprintln!("[proof] lock holder {pid}; daemons serving the account {serving:?}; each node answers {held:?}");
    assert!(
        held.iter().all(|h| *h),
        "PRODUCT: not every node attached at once answers: {held:?}"
    );

    // A room on each node, made at once.
    let rooms: Vec<String> = std::thread::scope(|s| {
        let hs: Vec<_> = names
            .iter()
            .map(|n| {
                let a = &a;
                s.spawn(move || make_room(a, n))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let links: Vec<String> = names
        .iter()
        .zip(&rooms)
        .map(|(n, r)| {
            let (ok, out, err) = a.run(&["room", "link", "--node", n, r], "");
            assert!(ok, "APPARATUS: room link on {n}: {out}{err}");
            out.lines()
                .find(|l| l.starts_with("vox://"))
                .unwrap_or_else(|| panic!("APPARATUS: no room link from {n}: {out}"))
                .trim()
                .to_owned()
        })
        .collect();
    let addrs: Vec<Vec<String>> = links
        .iter()
        .zip(&fps)
        .map(|(l, fp)| addresses_for(l, fp))
        .collect();
    eprintln!("[proof] each node's invite gives it at: {addrs:?}");
    let shared: Vec<&String> = addrs[0]
        .iter()
        .filter(|x| addrs.iter().all(|v| v.contains(x)))
        .collect();
    // Asserted last, so a red here still says whether every node served.
    let one_address = !shared.is_empty();

    // The member, on an account of its own.
    let m = Account::new();
    let m_fp = m.make_node("default");
    let mpass = m.data.with_extension("pass");
    std::fs::write(&mpass, format!("{PASS}\n")).unwrap();
    let md = Daemon::start(&m, &["--passphrase-file", mpass.to_str().unwrap()], &[]);
    md.expect("its identity", Duration::from_secs(60), |l| {
        l.starts_with("vox daemon: identity")
    });
    for (n, fp) in names.iter().zip(&fps) {
        let (ok, out, err) = a.run(&["trust", "add", "--node", n, &m_fp, "--name", "m"], "");
        assert!(ok, "APPARATUS: {n} trusts the member: {out}{err}");
        let (ok, out, err) = m.run(&["trust", "add", fp, "--name", n], "");
        assert!(ok, "APPARATUS: the member trusts {n}: {out}{err}");
    }
    // Every join at once, through the one address.
    let joined: Vec<(bool, String, String)> = std::thread::scope(|s| {
        let hs: Vec<_> = links
            .iter()
            .map(|link| {
                let m = &m;
                s.spawn(move || m.run(&["room", "join", "--passphrase-file", "-", link], ROOM_PASS))
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (n, (ok, out, err)) in names.iter().zip(&joined) {
        assert!(
            *ok,
            "PRODUCT: the member's join of {n}'s room, at the daemon's one address, failed: \
             {out}{err}\nhost log:\n{}\nfirst daemon said:\n{}",
            a.log(),
            daemons[0].said()
        );
    }

    // Everyone posts at once.
    std::thread::scope(|s| {
        for (n, r) in names.iter().zip(&rooms) {
            let (a, m) = (&a, &m);
            s.spawn(move || {
                let _ = a.run(&["room", "post", "--node", n, r, &format!("from-{n}")], "");
            });
            s.spawn(move || {
                let _ = m.run(&["room", "post", r, &format!("to-{n}")], "");
            });
        }
    });
    let mut missing = Vec::new();
    for (n, r) in names.iter().zip(&rooms) {
        let member_read = wait_until(Duration::from_secs(90), || {
            m.run(&["room", "read", r], "")
                .1
                .contains(&format!("from-{n}"))
        });
        let node_read = wait_until(Duration::from_secs(90), || {
            a.run(&["room", "read", "--node", n, r], "")
                .1
                .contains(&format!("to-{n}"))
        });
        eprintln!("[proof] {n}: the member read its post = {member_read}; it read the member's = {node_read}");
        if !member_read {
            missing.push(format!("the member did not read {n}'s post"));
        }
        if !node_read {
            missing.push(format!("{n} did not read the member's post"));
        }
    }
    let said: Vec<String> = daemons.into_iter().map(Daemon::stop).collect();
    md.stop();
    assert!(
        missing.is_empty(),
        "PRODUCT: nodes attached at once on one daemon do not all serve: {missing:?}\n\
         host log:\n{}\ndaemons said:\n{}",
        a.log(),
        said.join("\n---\n")
    );
    assert!(
        one_address,
        "PRODUCT: every node served, but the nodes of one daemon are not at one address (D-3): \
         {addrs:?}"
    );
}

/// **Proof 7, from a member's side (ADR-026 L-4, D-3): a kept node comes back after a daemon
/// restart at the address its members hold, and they reach it there.** A kept node with a room a
/// member on another account joined; the daemon stops and a daemon started in the background
/// attaches the node again. Its invite gives the same address as before the restart, and the
/// member and the node each read what the other posts after it.
///
/// What is reused from this file: `Account`, `Daemon`, `make_room`, `lock_pid`, `stop_pid`, and
/// the keep staging of `a_kept_node_and_its_room_come_back_after_a_restart`.
///
/// Mutation: the daemon binding a new port at each start (`.daemon/port` not read): the address
/// changes, red.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn a_kept_node_is_reached_again_at_its_address_after_a_restart() {
    watchdog::arm();
    let a = Account::new();
    let fp = a.make_node("default");
    let pass = a.data.with_extension("pass");
    std::fs::write(&pass, format!("{PASS}\n")).unwrap();
    let d = Daemon::start(&a, &["--passphrase-file", pass.to_str().unwrap()], &[]);
    d.expect("its identity", Duration::from_secs(60), |l| {
        l.starts_with("vox daemon: identity")
    });
    let room = make_room(&a, "default");
    d.stop();
    std::fs::write(&pass, format!("{PASS}\n{ROOM_PASS}\n")).unwrap();
    let d = Daemon::start(
        &a,
        &["--keep", "--passphrase-file", pass.to_str().unwrap()],
        &[],
    );
    d.expect("the room held open", Duration::from_secs(60), |l| {
        l.starts_with("vox daemon: holding room")
    });
    let invite = |a: &Account| {
        let (ok, out, err) = a.run(&["room", "link", &room], "");
        assert!(ok, "PRODUCT: room link: {out}{err}");
        out.lines()
            .find(|l| l.starts_with("vox://"))
            .unwrap_or_else(|| panic!("PRODUCT: no room link: {out}"))
            .trim()
            .to_owned()
    };
    let link = invite(&a);
    let before = addresses_for(&link, &fp);

    let m = Account::new();
    let m_fp = m.make_node("default");
    let mpass = m.data.with_extension("pass");
    std::fs::write(&mpass, format!("{PASS}\n")).unwrap();
    let md = Daemon::start(&m, &["--passphrase-file", mpass.to_str().unwrap()], &[]);
    md.expect("its identity", Duration::from_secs(60), |l| {
        l.starts_with("vox daemon: identity")
    });
    assert!(
        a.run(&["trust", "add", &m_fp, "--name", "m"], "").0,
        "APPARATUS: trust m"
    );
    assert!(
        m.run(&["trust", "add", &fp, "--name", "a"], "").0,
        "APPARATUS: trust a"
    );
    let (ok, out, err) = m.run(
        &["room", "join", "--passphrase-file", "-", &link],
        ROOM_PASS,
    );
    assert!(ok, "PRODUCT (staging): the member's join: {out}{err}");

    // The restart.
    d.stop();
    let (ok, out, err) = a.run(&["daemon", "--detach"], "");
    assert!(ok, "PRODUCT: vox daemon --detach failed: {out}{err}");
    let pid = a.lock_pid().expect("PRODUCT: no daemon holds the lock");
    let attached = wait_until(Duration::from_secs(60), || {
        a.log().contains("vox daemon: node default is Ready")
    });
    let after = if attached {
        addresses_for(&invite(&a), &fp)
    } else {
        Vec::new()
    };
    eprintln!("[proof] the node's address before the restart {before:?}, after {after:?}");
    let _ = a.run(&["room", "post", &room, "after-the-restart-from-a"], "");
    let _ = m.run(&["room", "post", &room, "after-the-restart-from-m"], "");
    let m_read = wait_until(Duration::from_secs(90), || {
        m.run(&["room", "read", &room], "")
            .1
            .contains("after-the-restart-from-a")
    });
    let a_read = wait_until(Duration::from_secs(90), || {
        a.run(&["room", "read", &room], "")
            .1
            .contains("after-the-restart-from-m")
    });
    let log = a.log();
    stop_pid(pid);
    md.stop();
    assert!(
        attached,
        "PRODUCT: the restart did not attach the kept node\nlog:\n{log}"
    );
    assert!(
        !before.is_empty() && before == after,
        "PRODUCT: the kept node is at another address after the restart (D-3): {before:?} → \
         {after:?}"
    );
    assert!(
        m_read && a_read,
        "PRODUCT: after the restart the member read the node = {m_read}, the node read the \
         member = {a_read}\nlog:\n{log}"
    );
}

/// RG-3 uses the ordinary three-computer trust journey, with only one room's withdrawal held.
#[cfg(feature = "optional-proofs")]
struct RoomTrustJourney {
    a: Account,
    b: Account,
    c: Account,
    _daemons: Vec<Daemon>,
    beta: String,
    beta_computer: String,
    room: String,
    healthy: String,
    link: String,
    hold: PathBuf,
    queued_key: PathBuf,
}

#[cfg(feature = "optional-proofs")]
impl Drop for RoomTrustJourney {
    fn drop(&mut self) {
        if std::env::var_os("VOX_MUTANT_FX28").is_some() {
            for daemon in &self._daemons {
                let lines: std::collections::BTreeSet<_> = daemon
                    .said()
                    .lines()
                    .filter(|line| line.contains("[vox mutant] engaged"))
                    .map(str::to_owned)
                    .collect();
                for line in lines {
                    eprintln!("[daemon {}] {line}", daemon.child.id());
                }
            }
        }
    }
}

#[cfg(feature = "optional-proofs")]
impl RoomTrustJourney {
    fn new(pair_gamma: bool) -> Self {
        Self::with_reconcile_send_hold(pair_gamma, None)
    }

    fn with_reconcile_send_hold(pair_gamma: bool, send_hold: Option<&str>) -> Self {
        let a = Account::new();
        let b = Account::new();
        let c = Account::new();
        let alpha = a.make_node("alpha");
        let beta = b.make_node("beta");
        let gamma = c.make_node("gamma");
        let hold = a.data.join("rg3-withdrawal");
        let queued_key = a.data.join("rg3-queued-key");
        let eviction = a.data.join("rg8-eviction");
        let mut daemon_env = vec![
            ("VOX_TEST_RG3_HOLD_WITHDRAWAL", hold.to_str().unwrap()),
            (
                "VOX_TEST_HOLD_COMPUTER_EVICTION",
                eviction.to_str().unwrap(),
            ),
            (
                "VOX_TEST_HOLD_PAIRWISE_KEY_FILE",
                queued_key.to_str().unwrap(),
            ),
        ];
        if let Some(spec) = send_hold {
            daemon_env.push(("VOX_TEST_HOLD_COMPUTER_RECONCILE_SEND_FILE", spec));
        }
        let daemons = vec![
            Daemon::start(&a, &[], &daemon_env),
            Daemon::start(&b, &[], &[]),
            Daemon::start(&c, &[], &[("VOX_TEST_PAIRWISE_OPENING_RECEIPTS", "1")]),
        ];
        for (account, node) in [(&a, "alpha"), (&b, "beta"), (&c, "gamma")] {
            let (ok, out, err) =
                account.run(&["node", "unlock", node, "--passphrase-file", "-"], PASS);
            assert!(ok, "APPARATUS: unlock {node}: {out}{err}");
            computer(account, &["personal", node]);
        }
        for peer in [&b].into_iter().chain(pair_gamma.then_some(&c)) {
            let offer = computer(&a, &["pair"]);
            let preview = computer(
                peer,
                &["pair", offer["invite_link"].as_str().unwrap(), "--preview"],
            );
            let operation = preview["pairing"]["operation_id"].as_str().unwrap();
            computer(peer, &["approve", operation]);
            computer(&a, &["approve", operation]);
            assert!(
                wait_until(CHANGE_SHOWN_WITHIN, || {
                    computer(&a, &["status"])["state"] == "confirmed"
                        && computer(peer, &["status"])["state"] == "confirmed"
                }),
                "APPARATUS: paired-computer enrollment did not settle: {} / {}",
                computer(&a, &["status"]),
                computer(peer, &["status"])
            );
        }
        if !pair_gamma {
            // The held-room claims need a trusted requester, not a third policy writer that
            // can replace the just-saved revision while its withdrawal is intentionally held.
            for (account, node, peer, name) in [
                (&a, "alpha", &gamma, "gamma"),
                (&c, "gamma", &alpha, "alpha"),
            ] {
                let (ok, out, err) =
                    account.run(&["trust", "add", peer, "--name", name, "--node", node], "");
                assert!(ok, "APPARATUS: trust independent key requester: {out}{err}");
            }
        }
        let room = make_room(&a, "alpha");
        let (ok, out, err) = a.run(&["room", "link", &room, "--node", "alpha"], "");
        assert!(ok, "APPARATUS: room link: {out}{err}");
        let link = out
            .lines()
            .find(|line| line.starts_with("vox://"))
            .unwrap()
            .to_owned();
        let (ok, out, err) = b.run(
            &[
                "room",
                "join",
                &link,
                "--node",
                "beta",
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(ok, "APPARATUS: beta joins before withdrawal: {out}{err}");
        let (ok, out, err) = a.run(
            &[
                "room",
                "create",
                "--node",
                "alpha",
                "--name",
                "healthy",
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(ok, "APPARATUS: second room create: {out}{err}");
        let (ok, out, err) = a.run(&["room", "list", "--node", "alpha"], "");
        assert!(ok, "APPARATUS: list second room: {out}{err}");
        let healthy = out
            .lines()
            .find(|line| line.contains("healthy"))
            .and_then(|line| line.split_whitespace().next())
            .expect("APPARATUS: healthy room missing from room list")
            .to_owned();
        let beta_computer = computer_id(&b);
        // A settled delivery proves beta really has alpha's pre-withdrawal sender key.
        let before = "rg3-before-withdrawal";
        let (ok, out, err) = a.run(&["room", "post", &room, before, "--node", "alpha"], "");
        assert!(ok, "APPARATUS: pre-withdrawal post: {out}{err}");
        assert!(
            wait_until(RETURN_WITHIN, || {
                b.run(&["room", "read", &room, "--node", "beta"], "")
                    .1
                    .contains(before)
            }),
            "APPARATUS: beta never obtained the pre-withdrawal sender key"
        );
        Self {
            a,
            b,
            c,
            _daemons: daemons,
            beta,
            beta_computer,
            room,
            healthy,
            link,
            hold,
            queued_key,
        }
    }

    fn remove_beta(&self) {
        let frontier = computer(&self.a, &["status"])["frontier"]
            .as_str()
            .unwrap()
            .to_owned();
        computer(
            &self.a,
            &[
                "remove",
                &self.beta_computer,
                "--confirm",
                &frontier,
                "--keep-rooms",
            ],
        );
        assert!(
            wait_until(CHANGE_SHOWN_WITHIN, || {
                grant_words(&self.a, "alpha", &self.beta).is_none()
            }),
            "APPARATUS: the removal never reached alpha's saved keyring"
        );
    }

    fn hold_withdrawal(&self) {
        std::fs::write(&self.hold, full_room_id(&self.link, &self.room)).unwrap();
        self.remove_beta();
        let engaged = self.hold.with_extension("engaged");
        read_daemon_marker(
            &engaged,
            self.a.lock_pid().expect("APPARATUS: alpha daemon PID"),
            "RG-3 withdrawal hold",
        );
        self.assert_current();
    }

    fn assert_current(&self) {
        let deadline = Instant::now() + RETURN_WITHIN;
        loop {
            let status = computer(&self.a, &["status"]);
            let local = &status["this_computer"]["fingerprint"];
            let current = status["applications"]
                .as_array()
                .unwrap()
                .iter()
                .any(|application| {
                    application["computer"]["fingerprint"] == *local
                        && application["confirmed"] == true
                });
            if current {
                return;
            }
            if self.hold.with_extension("engaged").is_file() {
                // The actor has sent its application reply, but the computer task can still
                // be consuming it when the independent room reaches this hold. Judge that
                // interval by a real post/read, not by the scheduling order of two tasks.
                self.assert_healthy_posts("rg3-post-before-application-receipt");
                assert!(
                    Instant::now() < deadline,
                    "APPARATUS: other-room posts progressed but the local application receipt did not settle: {status}"
                );
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            // The group-wide state also waits for other computers. Judge this node at its
            // held room boundary, or its reported left-room failure, not remote convergence.
            let left_failed = status["pending_nodes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|pending| {
                    pending.as_str().is_some_and(|words| {
                        words.starts_with("alpha:") && words.contains("has left the room")
                    })
                });
            assert!(
                !self.hold.with_extension("engaged").is_file() && !left_failed,
                "PRODUCT: alpha's saved keyring is not current at its unfinished-room boundary: {status}"
            );
            assert!(
                Instant::now() < deadline,
                "APPARATUS: local application receipt did not settle before staging withdrawal: {status}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn assert_healthy_posts(&self, text: &str) {
        let (ok, out, err) = self.a.run(
            &["room", "post", &self.healthy, text, "--node", "alpha"],
            "",
        );
        assert!(
            ok,
            "PRODUCT: a different room was refused by trust withdrawal: {out}{err}"
        );
        let (ok, shown, err) = self
            .a
            .run(&["room", "read", &self.healthy, "--node", "alpha"], "");
        assert!(
            ok && shown.contains(text),
            "PRODUCT: the accepted other-room post was not readable: {shown}{err}"
        );
    }
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "three real computers; release with test-knobs,optional-proofs"]
fn a_trust_change_skips_a_left_room_and_additions_refuse_no_posts() {
    watchdog::arm();
    let journey = RoomTrustJourney::new(true);
    // Keep the departed room hidden until beta can acknowledge the departure.
    stop_pid(journey._daemons[1].child.id());
    let (ok, out, err) = journey
        .a
        .run(&["room", "leave", &journey.room, "--node", "alpha"], "");
    assert!(
        ok,
        "APPARATUS: alpha leaves the room holding beta: {out}{err}"
    );
    journey.remove_beta();
    journey.assert_current();
    // The removed computer's node is still an admitted member of the retained left room.
    let delta = journey.c.make_node("delta");
    let (ok, out, err) = journey
        .c
        .run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: create a new node on the other paired computer: {out}{err}"
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            grant_words(&journey.a, "alpha", &delta).is_some()
        }),
        "PRODUCT: the saved keyring never adopted the new paired node"
    );
    journey.assert_current();
    journey.assert_healthy_posts("rg3-left-room-does-not-block");
    for index in 0..3 {
        let node = format!("plain-{index}");
        journey.c.make_node(&node);
        let mut attach = journey
            .c
            .cmd(&["node", "unlock", &node, "--passphrase-file", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        attach
            .stdin
            .take()
            .unwrap()
            .write_all(PASS.as_bytes())
            .unwrap();
        journey.assert_healthy_posts(&format!("rg3-grant-only-{index}"));
        let output = attach.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "PRODUCT: paired node attach failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (ok, out, err) = journey
            .a
            .run(&["room", "link", &journey.healthy, "--node", "alpha"], "");
        assert!(
            ok,
            "PRODUCT: grant-only policy left permissions unavailable: {out}{err}"
        );
    }
    eprintln!("RG-3 GREEN: departed room owes nothing; paired-node additions refuse no posts or room link");
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "causally held withdrawal; release with test-knobs,optional-proofs"]
fn an_unfinished_room_refuses_only_its_own_posts_then_finishes() {
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_RG3_HOLD_WITHDRAWAL"]);
    let journey = RoomTrustJourney::new(false);
    let (ok, out, err) = journey.c.run(
        &[
            "room",
            "join",
            &journey.link,
            "--node",
            "gamma",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: surviving reader joins before withdrawal: {out}{err}"
    );
    let gamma = journey.c.make_node("gamma");
    let alpha = journey.a.make_node("alpha");
    let (ok, out, err) = journey.b.run(
        &[
            "trust",
            "add",
            &alpha,
            "--name",
            "alpha-kept-manually",
            "--node",
            "beta",
        ],
        "",
    );
    assert!(
        ok,
        "APPARATUS: preserve beta's chosen trust in the author: {out}{err}"
    );
    for (account, node, peer, name) in [
        (&journey.c, "gamma", journey.beta.as_str(), "beta"),
        (&journey.b, "beta", gamma.as_str(), "gamma"),
    ] {
        let (ok, out, err) =
            account.run(&["trust", "add", peer, "--name", name, "--node", node], "");
        assert!(
            ok,
            "APPARATUS: trust the surviving room exchange: {out}{err}"
        );
    }
    assert!(
        wait_until(RETURN_WITHIN, || {
            journey
                .b
                .run(&["room", "read", &journey.room, "--node", "beta"], "")
                .1
                .contains("rg3-before-withdrawal")
                && journey
                    .c
                    .run(&["room", "read", &journey.room, "--node", "gamma"], "")
                    .1
                    .contains("rg3-before-withdrawal")
        }),
        "APPARATUS: both removed and surviving readers must read the pre-withdrawal marker"
    );
    journey.hold_withdrawal();
    journey.assert_healthy_posts("rg3-other-room-during-withdrawal");
    let text = "rg3-must-not-be-posted-before-withdrawal";
    let (ok, out, err) = journey.a.run(
        &["room", "post", &journey.room, text, "--node", "alpha"],
        "",
    );
    assert!(!ok && format!("{out}{err}").contains("this room's trust withdrawal is incomplete"),
        "PRODUCT: unfinished room did not refuse its own post with its withdrawal reason: ok={ok}; {out}{err}");
    let (ok, out, err) = journey
        .b
        .run(&["room", "read", &journey.room, "--node", "beta"], "");
    assert!(
        ok && !out.contains(text),
        "PRODUCT: withdrawn node read a post made during unfinished withdrawal: {out}{err}"
    );
    std::fs::remove_file(&journey.hold).unwrap();
    let after = "rg3-after-room-withdrawal";
    let mut last = (false, String::new(), String::new());
    let mut released = false;
    let mut exchanges = 0;
    for index in 0..100 {
        last = journey.a.run(
            &["room", "post", &journey.room, after, "--node", "alpha"],
            "",
        );
        if last.0 {
            released = true;
            break;
        }
        journey.assert_healthy_posts(&format!("rg3-release-progress-{index}"));
        exchanges += 1;
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        released,
        "PRODUCT: the released room still refused its post after another room accepted and read {exchanges} posts: {}{}",
        last.1,
        last.2
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            journey
                .c
                .run(&["room", "read", &journey.room, "--node", "gamma"], "")
                .1
                .contains(after)
        }),
        "APPARATUS: the surviving reader never read the acknowledged post after withdrawal"
    );
    for index in 0..10 {
        let probe = format!("rg3-beta-after-withdrawal-{index}");
        let (ok, out, err) = journey.b.run(
            &["room", "post", &journey.room, &probe, "--node", "beta"],
            "",
        );
        assert!(
            ok,
            "APPARATUS: removed reader's room probe was refused: {out}{err}"
        );
        assert!(
            wait_until(RETURN_WITHIN, || {
                journey
                    .c
                    .run(&["room", "read", &journey.room, "--node", "gamma"], "")
                    .1
                    .contains(&probe)
            }),
            "APPARATUS: surviving reader did not acknowledge the removed reader's probe"
        );
        let (ok, shown, err) = journey
            .b
            .run(&["room", "read", &journey.room, "--node", "beta"], "");
        assert!(
            ok && !shown.contains(after),
            "PRODUCT: removed computer read a post encrypted after withdrawal: {shown}{err}"
        );
    }
    eprintln!("RG-3 GREEN: only the unfinished room refused posts; withdrawal resumed without restart or policy event");
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "causally held withdrawal; release with test-knobs,optional-proofs"]
fn an_unfinished_room_releases_no_key_until_its_withdrawal_finishes() {
    watchdog::arm();
    test_knobs::require(&[
        "VOX_TEST_RG3_HOLD_WITHDRAWAL",
        "VOX_TEST_PAIRWISE_OPENING_RECEIPTS",
    ]);
    let journey = RoomTrustJourney::new(false);
    // Gamma was trusted before the marker but has never joined or received a sender key.
    let queued = std::env::var("VOX_PROOF_RG3_QUEUED_KEY").as_deref() == Ok("1");
    if queued {
        test_knobs::require(&["VOX_TEST_HOLD_PAIRWISE_KEY_FILE"]);
        std::fs::write(&journey.queued_key, journey.c.make_node("gamma")).unwrap();
    } else {
        journey.hold_withdrawal();
    }
    journey.assert_healthy_posts("rg3-key-request-does-not-block-other-room");
    let (ok, out, err) = journey.c.run(
        &[
            "room",
            "join",
            &journey.link,
            "--node",
            "gamma",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: trusted member could not join the held room to request its key: {out}{err}"
    );
    if queued {
        read_daemon_marker(
            &journey.queued_key.with_extension("engaged"),
            journey.a.lock_pid().expect("APPARATUS: alpha daemon PID"),
            "a key queued before the trust withdrawal",
        );
        journey.hold_withdrawal();
        std::fs::remove_file(&journey.queued_key).unwrap();
    }
    // Ten completed room exchanges prove the member keeps asking, rather than treating one
    // empty immediate read as a key refusal. Each author acknowledgement is a product read.
    for index in 0..10 {
        let probe = format!("rg3-gamma-key-request-{index}");
        let (ok, out, err) = journey.c.run(
            &["room", "post", &journey.room, &probe, "--node", "gamma"],
            "",
        );
        assert!(
            ok,
            "APPARATUS: key-requesting member could not post its probe: {out}{err}"
        );
        let exchange_deadline = Instant::now() + RETURN_WITHIN;
        loop {
            let (ok, shown, err) = journey
                .a
                .run(&["room", "read", &journey.room, "--node", "alpha"], "");
            assert!(
                ok,
                "APPARATUS: author could not acknowledge the member's probe: {shown}{err}"
            );
            if shown.contains(&probe) {
                break;
            }
            assert!(
                Instant::now() < exchange_deadline,
                "APPARATUS: the author never acknowledged the requesting member's probe"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let (ok, shown, err) = journey
            .c
            .run(&["room", "read", &journey.room, "--node", "gamma"], "");
        assert!(ok && !shown.contains("rg3-before-withdrawal"),
            "PRODUCT: unfinished room released its sender key before withdrawal finished: {shown}{err}");
    }
    std::fs::remove_file(&journey.hold).unwrap();
    let recovery_started = Instant::now();
    let mut received = false;
    let mut last = (false, String::new(), String::new());
    let mut last_post = (false, String::new(), String::new());
    let mut accepted_posts = 0;
    let after = "rg3-after-withdrawal-key-marker";
    for index in 0..100 {
        if queued {
            // Count the same completed exchanges in queued mode; no security downgrade
            // is accepted merely because the existing 30-second fallback eventually delivers.
            std::thread::sleep(Duration::from_millis(500));
        }
        // Keep alpha's head fixed once its first post is accepted: this proves key delivery,
        // not the separate moving-head history-fetch claim. Count completed room exchanges.
        if accepted_posts == 0 {
            last_post = journey.a.run(
                &["room", "post", &journey.room, after, "--node", "alpha"],
                "",
            );
            accepted_posts += usize::from(last_post.0);
        }
        let probe = format!("rg3-after-withdrawal-key-request-{index}");
        let (ok, out, err) = journey.c.run(
            &["room", "post", &journey.room, &probe, "--node", "gamma"],
            "",
        );
        assert!(ok, "APPARATUS: key request probe was refused: {out}{err}");
        let exchange_deadline = Instant::now() + RETURN_WITHIN;
        loop {
            let (ok, shown, err) = journey
                .a
                .run(&["room", "read", &journey.room, "--node", "alpha"], "");
            assert!(
                ok,
                "APPARATUS: key request acknowledgement refused: {shown}{err}"
            );
            if shown.contains(&probe) {
                break;
            }
            assert!(
                Instant::now() < exchange_deadline,
                "APPARATUS: the author never acknowledged the post-withdrawal probe"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        last = journey
            .c
            .run(&["room", "read", &journey.room, "--node", "gamma"], "");
        if last.0 && last.1.contains("rg3-before-withdrawal") && last.1.contains(after) {
            received = true;
            if queued {
                eprintln!(
                    "[RG-3 queued recovery] both markers shown after {} completed requests in {:?}",
                    index + 1,
                    recovery_started.elapsed()
                );
                for line in journey._daemons[0].said().lines().filter(|line| {
                    line.contains("room authorization changed")
                        || line.contains("one-time prekey")
                        || line.contains("signed prekey")
                }) {
                    eprintln!("[RG-3 queued sender] {line}");
                }
            }
            break;
        }
    }
    if !received {
        for (index, daemon) in journey._daemons.iter().enumerate() {
            eprintln!("[RG-3 key failure] daemon {index}: {}", daemon.said());
        }
    }
    assert!(received,
        "PRODUCT: 100 room requests after release did not finish the withdrawal and deliver the owed key: accepted_posts={accepted_posts}; last_post={last_post:?}; reader={}{}",
        last.1, last.2);
    if queued {
        let alpha = journey.a.make_node("alpha");
        let room = full_room_id(&journey.link, &journey.room);
        let peer = format!("peer={alpha}");
        let room = format!("room={room}");
        let received = journey._daemons[2].said();
        let openings: Vec<_> = received
            .lines()
            .filter(|line| {
                line.contains("PAIRWISE WIRE RECEIPT")
                    && line.contains(&peer)
                    && line.contains(&room)
            })
            .collect();
        let sender = journey._daemons[0].said();
        eprintln!("[RG-3 queued wire] openings={openings:?}; sender={sender}");
    }
    eprintln!(
        "RG-3 GREEN: member received no key while withdrawal was held, then received its owed key"
    );
}

/// The existing publication hold parks only beta's actor. Alpha changes the computer policy
/// while that exact original post is held; the terminal result and beta's read judge the race.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "causally held post publication; release with test-knobs,optional-proofs"]
fn a_post_racing_a_trust_revision_is_saved_once() {
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION"]);
    let a = Account::new();
    let b = Account::new();
    a.make_node("alpha");
    a.make_node("gamma");
    b.make_node("beta");
    let arm = b.data.join("rg3-post-arm");
    let engaged = b.data.join("rg3-post-held");
    let release = b.data.join("rg3-post-release.sock");
    let spec = format!(
        "beta\t{}\t{}\t{}",
        arm.display(),
        engaged.display(),
        release.display()
    );
    let _da = Daemon::start(&a, &["--node", "alpha"], &[]);
    let db = Daemon::start(
        &b,
        &["--node", "beta"],
        &[("VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION", &spec)],
    );
    let (ok, out, err) = a.run(&["node", "unlock", "gamma", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: attach gamma: {out}{err}");
    computer(&a, &["personal", "alpha"]);
    computer(&b, &["personal", "beta"]);
    let offer = computer(&a, &["pair"]);
    let preview = computer(
        &b,
        &["pair", offer["invite_link"].as_str().unwrap(), "--preview"],
    );
    let operation = preview["pairing"]["operation_id"].as_str().unwrap();
    computer(&b, &["approve", operation]);
    computer(&a, &["approve", operation]);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: pairing did not settle before the post race"
    );
    let room = make_room(&b, "beta");
    let before = computer(&b, &["status"])["revision"].as_u64().unwrap();
    std::fs::write(&arm, b"hold the original post\n").unwrap();
    const TEXT: &str = "rg3-post-kept-across-a-trust-revision";
    let mut post = b
        .cmd(&["room", "post", &room, TEXT, "--node", "beta"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the original shipped post");
    wait_for_command_marker(
        &engaged,
        &mut post,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "the original post before publication admission",
    );
    computer(&a, &["personal", "gamma"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            computer(&b, &["status"])["revision"]
                .as_u64()
                .is_some_and(|revision| revision > before)
        }) && engaged.is_file(),
        "APPARATUS: durable trust revision did not change while the exact post was held"
    );
    std::os::unix::net::UnixStream::connect(&release)
        .expect("APPARATUS: release the original post");
    let posted = post
        .wait_with_output()
        .expect("APPARATUS: collect the original shipped post");
    assert!(
        posted.status.success(),
        "PRODUCT: the original post racing a trust revision was refused: stdout {}; stderr {}",
        String::from_utf8_lossy(&posted.stdout),
        String::from_utf8_lossy(&posted.stderr)
    );
    let (ok, shown, err) = b.run(&["room", "read", &room, "--node", "beta", "--json"], "");
    let copies = shown
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|row| row["text"] == TEXT)
        .count();
    assert!(
        ok && copies == 1,
        "PRODUCT: the acknowledged original post was not saved exactly once: copies={copies}; {shown}{err}"
    );
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "counted manual-removal progress; release with test-knobs,optional-proofs"]
fn a_saved_manual_removal_finishes_while_another_room_posts() {
    watchdog::arm();
    let journey = RoomTrustJourney::new(false);
    let gamma = journey.c.make_node("gamma");
    let (ok, out, err) = journey.c.run(
        &[
            "room",
            "join",
            &journey.link,
            "--node",
            "gamma",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: independent manually trusted reader joins: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            journey
                .c
                .run(&["room", "read", &journey.room, "--node", "gamma"], "")
                .1
                .contains("rg3-before-withdrawal")
        }),
        "APPARATUS: the independent reader never received its consent before removal"
    );
    let mut command = typed::spawn(
        &journey
            .a
            .cmd(&["trust", "remove", &gamma, "--node", "alpha"]),
        PASS,
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            grant_words(&journey.a, "alpha", &gamma).is_none()
        }),
        "APPARATUS: the terminal removal never reached the saved-keyring premise"
    );
    let mut completed = false;
    let mut posts = 0;
    for index in 0..100 {
        if command
            .try_wait()
            .expect("APPARATUS: inspect terminal removal")
            .is_some()
        {
            completed = true;
            break;
        }
        journey.assert_healthy_posts(&format!("rg3-removal-progress-{index}"));
        posts += 1;
        std::thread::sleep(Duration::from_millis(25));
    }
    completed |= command
        .try_wait()
        .expect("APPARATUS: inspect terminal removal")
        .is_some();
    if !completed {
        // End only this proof's daemon, so its terminal client is collected even on the
        // counted failure. Neither the cleanup nor its elapsed time decides the verdict.
        stop_pid(journey._daemons[0].child.id());
    }
    let output = command
        .wait_with_output()
        .expect("APPARATUS: collect terminal removal");
    let shown = String::from_utf8_lossy(&output.stdout);
    assert!(
        completed && output.status.success() && shown.contains("TYPED-EXIT 0"),
        "PRODUCT: a saved manual removal did not finish while another room accepted and read {posts} posts: {shown}; {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// RG-8: the saved removal precedes room work; a restart owes the same evictions.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "two paired computers and a causal withdrawal hold; release with test-knobs,optional-proofs"]
fn computer_removal_resumes_its_saved_room_choices_after_restart() {
    let mut journey = RoomTrustJourney::new(false);
    let outside = make_room(&journey.c, "gamma");
    let outside_link = removal_link(&journey.c, "gamma", &outside);
    removal_join(&journey.a, "alpha", &outside_link);
    removal_join(&journey.b, "beta", &outside_link);
    std::fs::write(&journey.hold, full_room_id(&journey.link, &journey.room)).unwrap();
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ok, out, err) = journey.a.run(
        &[
            "computer",
            "remove",
            &journey.beta_computer,
            "--confirm",
            &frontier,
        ],
        "",
    );
    assert!(ok, "PRODUCT: computer removal failed: {out}{err}");
    read_daemon_marker(
        &journey.hold.with_extension("engaged"),
        journey.a.lock_pid().unwrap(),
        "saved removal before room eviction",
    );
    let (ok, members, err) = journey
        .a
        .run(&["room", "roster", &journey.room, "--node", "alpha"], "");
    assert!(
        ok && members.contains(&journey.beta),
        "APPARATUS: crash boundary did not retain beta's membership: {members}{err}"
    );
    let pid = journey.a.lock_pid().unwrap();
    let status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "APPARATUS: crash scratch daemon");
    assert!(
        wait_until(ACTOR_WITHIN, || daemons_of(&journey.a.data).is_empty()),
        "APPARATUS: crashed daemon still holds scratch profile"
    );
    std::fs::remove_file(&journey.hold).unwrap();
    let eviction = journey.a.data.join("rg8-eviction");
    std::fs::write(
        &eviction,
        format!("{}\tafter", full_room_id(&journey.link, &journey.room)),
    )
    .unwrap();
    journey._daemons.push(Daemon::start(
        &journey.a,
        &[],
        &[(
            "VOX_TEST_HOLD_COMPUTER_EVICTION",
            eviction.to_str().unwrap(),
        )],
    ));
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "alpha", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: restart alpha: {out}{err}");
    removal_wait_room_open(&journey.a, "alpha", &journey.room);
    let settled = wait_until(RETURN_WITHIN, || {
        let (ok, members, _) = journey
            .a
            .run(&["room", "roster", &journey.room, "--node", "alpha"], "");
        ok && !members.contains(&journey.beta)
    });
    let (ok, members, err) = journey
        .a
        .run(&["room", "roster", &journey.room, "--node", "alpha"], "");
    assert!(ok, "APPARATUS: restart eviction cannot be judged because its roster was refused: {members}{err}");
    let (offers_ok, offers, offers_err) =
        journey.a.run(&["trust", "offers", "--node", "alpha"], "");
    let evicted = settled && !members.contains(&journey.beta);
    let hidden = offers_ok && !offers.contains(&journey.beta);
    assert!(
        evicted && hidden,
        "PRODUCT: computer removal after restart: evicted={evicted}, old offers suppressed={hidden}; \
         saved computer removal left beta in its administered room after restart when evicted=false: \
         {members}{err}; removed computer's node offered after restart when suppressed=false: \
         {offers}{offers_err}; status={}",
        computer(&journey.a, &["status"])
    );
    read_daemon_marker(
        &eviction.with_extension("engaged"),
        journey.a.lock_pid().unwrap(),
        "eviction committed before its local completion mark",
    );
    let pid = journey.a.lock_pid().unwrap();
    assert!(
        Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .status()
            .unwrap()
            .success(),
        "APPARATUS: crash after committed eviction"
    );
    assert!(
        wait_until(ACTOR_WITHIN, || daemons_of(&journey.a.data).is_empty()),
        "APPARATUS: second crashed daemon still holds scratch profile"
    );
    std::fs::remove_file(&eviction).unwrap();
    journey._daemons.push(Daemon::start(&journey.a, &[], &[]));
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "alpha", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: restart after eviction: {out}{err}");
    removal_wait_room_open(&journey.a, "alpha", &journey.room);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(&journey.a, &["status"]);
            status["removals"].as_array().is_some_and(|rows| {
                rows.iter().all(|removal| {
                    removal["pending"].as_array().is_some_and(|pending| {
                        pending.iter().all(|row| {
                            row["room"]
                                != serde_json::to_value(
                                    vox_core::node::link::b32_decode(
                                        &full_room_id(&journey.link, &journey.room),
                                        "room",
                                    )
                                    .unwrap(),
                                )
                                .unwrap()
                        })
                    })
                })
            })
        }),
        "PRODUCT: committed eviction was not reconciled after restart: {}",
        computer(&journey.a, &["status"])
    );
    let (ok, status, err) = journey.a.run(&["computer", "status"], "");
    assert!(
        ok && status.contains(&full_room_id(&outside_link, &outside))
            && status.contains(&journey.beta)
            && status.contains("no local node may evict")
            && status.contains("vox room remove-member"),
        "PRODUCT: status did not name the unauthorised room, node and command: {status}{err}"
    );
}

/// RG-8: the interactive question is asked once, and keeping rooms never restores offers.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "two paired computers; release with test-knobs,optional-proofs"]
fn computer_removal_keeps_rooms_without_offering_removed_nodes() {
    let mut journey = RoomTrustJourney::new(false);
    let (ok, out, question) = journey.a.run(
        &["computer", "remove", &journey.beta_computer, "--keep-rooms"],
        "y\n",
    );
    assert!(
        ok && question.matches("[y/N]").count() == 1
            && question.contains(&journey.beta)
            && question.contains("keep membership"),
        "PRODUCT: removal did not ask once with the reviewed node and room choice: {out}{question}"
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || grant_words(
            &journey.a,
            "alpha",
            &journey.beta
        )
        .is_none()),
        "PRODUCT: removal kept the computer's trust grant"
    );
    stop_pid(journey.a.lock_pid().unwrap());
    journey._daemons.push(Daemon::start(&journey.a, &[], &[]));
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "alpha", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: restart after keeping room memberships: {out}{err}"
    );
    removal_wait_room_open(&journey.a, "alpha", &journey.room);
    let (ok, members, err) = journey
        .a
        .run(&["room", "roster", &journey.room, "--node", "alpha"], "");
    assert!(
        ok && members.contains(&journey.beta),
        "PRODUCT: --keep-rooms evicted beta: {members}{err}"
    );
    let (ok, offers, err) = journey.a.run(&["trust", "offers", "--node", "alpha"], "");
    assert!(
        ok && !offers.contains(&journey.beta),
        "PRODUCT: removed computer's node offered despite --keep-rooms: {offers}{err}"
    );
}

#[cfg(feature = "optional-proofs")]
fn removal_join(account: &Account, node: &str, link: &str) {
    let mut last = String::new();
    let mut fault = None;
    let joined = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = account.run(
            &[
                "room",
                "join",
                link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        last = format!("{out}{err}");
        if ok {
            return true;
        }
        if !last.contains("Session cleanup is still pending; no deletion started for this request")
        {
            fault = Some(last.clone());
            return true;
        }
        false
    });
    assert!(joined && fault.is_none(),
        "APPARATUS: {node} did not finish the removal-room admission after the product's cleanup-not-ready reply: {last}");
}

#[cfg(feature = "optional-proofs")]
fn removal_link(account: &Account, node: &str, room: &str) -> String {
    let (ok, out, err) = account.run(&["room", "link", room, "--node", node], "");
    assert!(ok, "APPARATUS: removal room link: {out}{err}");
    out.lines()
        .find(|line| line.starts_with("vox://"))
        .unwrap()
        .to_owned()
}

/// A roster absence completes the old removal, not a future fresh admission.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "paired computers with a staged departure; release with test-knobs,optional-proofs"]
fn computer_removal_reconciles_absence_before_a_fresh_join() {
    let journey = RoomTrustJourney::new(false);
    let link = removal_link(&journey.a, "alpha", &journey.healthy);
    removal_join(&journey.b, "beta", &link);
    let eviction = journey.a.data.join("rg8-eviction");
    std::fs::write(
        &eviction,
        format!("{}\tbefore", full_room_id(&link, &journey.healthy)),
    )
    .unwrap();
    std::fs::write(&journey.hold, full_room_id(&journey.link, &journey.room)).unwrap();
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    computer(
        &journey.a,
        &["remove", &journey.beta_computer, "--confirm", &frontier],
    );
    read_daemon_marker(
        &journey.hold.with_extension("engaged"),
        journey.a.lock_pid().unwrap(),
        "saved removal before its second-room eviction",
    );
    let (ok, out, err) = journey
        .b
        .run(&["room", "leave", &journey.healthy, "--node", "beta"], "");
    assert!(ok, "APPARATUS: beta leaves before eviction: {out}{err}");
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, roster, _) = journey
                .a
                .run(&["room", "roster", &journey.healthy, "--node", "alpha"], "");
            ok && !roster.contains(&journey.beta)
        }),
        "APPARATUS: alpha did not read beta's departure from an available roster"
    );
    std::fs::remove_file(&eviction).unwrap();
    let status = computer(&journey.a, &["status"]);
    assert!(
        status["removals"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty()),
        "PRODUCT: the computer removal has no durable room result: {status}"
    );
    read_daemon_marker(
        &eviction.with_extension("observed"),
        journey.a.lock_pid().unwrap(),
        "the existing room continuation observed beta's absence",
    );
    // This room's own withdrawal and absence observation precede the posting premise.
    journey.assert_healthy_posts("removal-observes-absence");
    removal_join(&journey.b, "beta", &link);
    // Give the old removal twenty actual room turns, not a timed quiet window.
    for index in 0..20 {
        journey.assert_healthy_posts(&format!("fresh-admission-after-removal-{index}"));
    }
    let (ok, members, err) = journey
        .a
        .run(&["room", "roster", &journey.healthy, "--node", "alpha"], "");
    assert!(
        ok && members.contains(&journey.beta),
        "PRODUCT: the old computer removal evicted a fresh admission: {members}{err}"
    );
    std::fs::remove_file(&journey.hold).unwrap();
}

/// A locked local node is named until its own rooms can be checked, then evicts by its normal path.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "paired computers and a locked local admin; release with test-knobs,optional-proofs"]
fn computer_removal_checks_a_locked_nodes_rooms_when_it_opens() {
    let journey = RoomTrustJourney::new(false);
    let delta = journey.a.make_node("delta");
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: unlock delta: {out}{err}");
    let room = make_room(&journey.a, "delta");
    let link = removal_link(&journey.a, "delta", &room);
    removal_join(&journey.b, "beta", &link);
    let (ok, out, err) = journey.a.run(&["node", "lock", "delta"], "");
    assert!(ok, "APPARATUS: lock local room admin: {out}{err}");
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    computer(
        &journey.a,
        &["remove", &journey.beta_computer, "--confirm", &frontier],
    );
    let (ok, status, err) = journey.a.run(&["computer", "status"], "");
    assert!(
        ok && status.contains(&delta) && status.contains("have not been checked yet"),
        "PRODUCT: status hid the locked node's unchecked rooms: {status}{err}"
    );
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: reopen local admin: {out}{err}");
    removal_wait_room_open(&journey.a, "delta", &room);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, members, _) = journey
                .a
                .run(&["room", "roster", &room, "--node", "delta"], "");
            ok && !members.contains(&journey.beta)
        }),
        "PRODUCT: removed computer's node remained in the reopened locked admin's room: {}",
        journey
            .a
            .run(&["room", "roster", &room, "--node", "delta"], "")
            .1
    );
}

/// An open room must not confuse pre-removal trust with a deliberate later grant.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "three computers and a held policy send; release with test-knobs,optional-proofs"]
fn computer_removal_evicts_before_old_trust_can_be_called_new() {
    let controls = tempfile::Builder::new()
        .prefix("p1")
        .tempdir_in(if cfg!(target_os = "macos") {
            "/private/tmp"
        } else {
            "/tmp"
        })
        .unwrap();
    let arm = controls.path().join("arm");
    let engaged = controls.path().join("engaged");
    let release = controls.path().join("release");
    let fault = controls.path().join("fault");
    let spec = format!(
        "{}\t{}\t{}\t{}",
        arm.display(),
        engaged.display(),
        release.display(),
        fault.display()
    );
    let mut journey = RoomTrustJourney::with_reconcile_send_hold(false, Some(&spec));
    let delta = journey.a.make_node("delta");
    let gamma = journey.c.make_node("gamma");
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: ready local room administrator: {out}{err}");
    for (account, node, peer) in [
        (&journey.a, "delta", gamma.as_str()),
        (&journey.c, "gamma", delta.as_str()),
        (&journey.b, "beta", gamma.as_str()),
        (&journey.c, "gamma", journey.beta.as_str()),
    ] {
        let (ok, out, err) = account.run(
            &["trust", "add", peer, "--name", &peer[..12], "--node", node],
            "",
        );
        assert!(
            ok,
            "APPARATUS: trust independent room participant: {out}{err}"
        );
    }
    let room = make_room(&journey.c, "gamma");
    let link = removal_link(&journey.c, "gamma", &room);
    removal_join(&journey.a, "delta", &link);
    removal_join(&journey.b, "beta", &link);
    let grant_admin = |member: &str| {
        let mut answer = String::new();
        assert!(
            wait_until(RETURN_WITHIN, || {
                let (ok, out, err) = journey.c.run(
                    &["room", "admin", "add", &room, member, "--node", "gamma"],
                    "",
                );
                answer = format!("{out}{err}");
                assert!(
                    ok || answer.contains(
                        "this room's permissions are still being read from local storage"
                    ) || answer.contains("a previous change to this room is still being applied"),
                    "APPARATUS: creator's admin change: {answer}"
                );
                ok
            }),
            "APPARATUS: creator's admin change never settled: {answer}"
        );
    };
    grant_admin(&delta);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, admins, _) = journey
                .a
                .run(&["room", "admin", "list", &room, "--node", "delta"], "");
            let (roster_ok, roster, _) = journey
                .a
                .run(&["room", "roster", &room, "--node", "delta"], "");
            ok && admins.contains(&delta)
                && roster_ok
                && roster.contains(&journey.beta)
                && grant_words(&journey.a, "delta", &journey.beta).is_some()
                && computer(&journey.a, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: open room, old group trust and local admin did not settle"
    );
    // Keep the removed computer offline so its exchanged management facts cannot
    // supersede the exact revision selected by the existing policy-send hold.
    journey._daemons[1]
        .child
        .kill()
        .expect("APPARATUS: stop beta's scratch daemon");
    journey._daemons[1]
        .child
        .wait()
        .expect("APPARATUS: reap beta's scratch daemon");
    let before = computer(&journey.a, &["status"]);
    // The removal's fold takes the next exchanged journal revision, which an earlier individual
    // trust has already moved past the shown policy revision; exchanges name that journal.
    let journal = before["applications"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|application| {
            ["last_started_exchange", "last_answered_exchange"]
                .into_iter()
                .filter_map(move |exchange| application[exchange]["sent_revision"].as_u64())
        })
        .chain(before["revision"].as_u64())
        .max()
        .unwrap();
    let revision = journal + 1;
    let exact = format!("{delta}\t{revision}");
    std::fs::write(&arm, &exact).unwrap();
    let removed = computer(
        &journey.a,
        &[
            "remove",
            &journey.beta_computer,
            "--confirm",
            before["frontier"].as_str().unwrap(),
        ],
    );
    println!("[old-trust apparatus] armed {exact}; before:\n{before}\nafter removal:\n{removed}");
    assert_eq!(
        removed["revision"].as_u64(),
        Some(revision),
        "APPARATUS: the removal saved a policy revision other than the armed one"
    );
    assert!(
        wait_until(RETURN_WITHIN, || engaged.exists()),
        "APPARATUS: exact policy send did not engage; arm={:?}; fault={:?}; status={}; daemon:\n{}",
        std::fs::read_to_string(&arm),
        std::fs::read_to_string(&fault),
        computer(&journey.a, &["status"]),
        journey._daemons[0].said()
    );
    let marker = read_daemon_marker(
        &engaged,
        journey.a.lock_pid().unwrap(),
        "delta's current removal policy held before actor send",
    );
    assert_eq!(
        marker.trim(),
        exact,
        "APPARATUS: wrong policy send was held"
    );
    assert!(
        !fault.exists(),
        "APPARATUS: policy-send hold fault: {}",
        std::fs::read_to_string(&fault).unwrap_or_default()
    );
    println!("[old-trust witness] held policy send: {marker}");
    // The remote creator's new admin grant drives a real governance turn on delta.
    grant_admin(&journey.beta);
    let mut admins = String::new();
    assert!(wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey.a.run(
            &["room", "admin", "list", &room, "--node", "delta"], "");
        admins = format!("{out}{err}");
        ok && admins.contains(&journey.beta)
    }), "APPARATUS: delta did not observe the creator's governance turn while its policy send was held: {admins}");
    println!("[old-trust witness] governance applied while policy send held:\n{admins}");
    // The daemon's eviction apparatus names the room whose saved row the pass left waiting for
    // the applied policy (`deferred`); a row the pass finished leaves `computer status`.
    // (`observed` is shared with alpha's own row, so a later write can replace delta's room.)
    let deferred = journey.a.data.join("rg8-eviction.deferred");
    let full_room = full_room_id(&link, &room);
    let room_value =
        serde_json::to_value(vox_core::node::link::b32_decode(&full_room, "room").unwrap())
            .unwrap();
    let pending_here = |status: &serde_json::Value| {
        status["removals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|removal| {
                removal["pending"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["room"] == room_value)
            })
    };
    let deferred_here =
        || std::fs::read_to_string(&deferred).is_ok_and(|named| named.trim() == full_room);
    // Only the stale-removal-window mutants let delta's turn past the policy gate in this
    // window; then the pass must decide delta's row before the policy is released.
    if std::env::var("VOX_MUTANT_FX28").is_ok_and(|m| m.starts_with("stale-removal-window")) {
        assert!(
            wait_until(RETURN_WITHIN, || deferred_here()
                || !pending_here(&computer(&journey.a, &["status"]))),
            "APPARATUS: the mutant's governance turn never brought delta's row to the eviction pass while policy was held; daemon:\n{}",
            journey._daemons[0].said()
        );
    }
    println!(
        "[old-trust witness] while policy held, delta's row in {full_room}: still shown pending={}, waiting for applied policy={}",
        pending_here(&computer(&journey.a, &["status"])),
        deferred_here()
    );
    // `vox trust list` fails closed while policy is unapplied, so it cannot show the actor's
    // old keyring; the roster and pending row are what a person can read in this window.
    let held = computer(&journey.a, &["status"]);
    let (_, held_roster, held_err) = journey
        .a
        .run(&["room", "roster", &room, "--node", "delta"], "");
    println!("[old-trust witness] roster while policy held:\n{held_roster}{held_err}\nstatus before releasing policy:\n{held}");
    drop(
        std::os::unix::net::UnixStream::connect(&release)
            .expect("APPARATUS: release the held policy send"),
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            grant_words(&journey.a, "delta", &journey.beta).is_none()
                && computer(&journey.a, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: released removal policy did not finish: {}",
        computer(&journey.a, &["status"])
    );
    removal_wait_room_open(&journey.a, "delta", &room);
    let mut roster = String::new();
    let mut readable = false;
    let evicted = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey
            .a
            .run(&["room", "roster", &room, "--node", "delta"], "");
        roster = format!("{out}{err}");
        readable = ok;
        ok && !roster.contains(&journey.beta)
    });
    assert!(
        readable,
        "APPARATUS: released room roster unreadable: {roster}"
    );
    let (ok, words, err) = journey.a.run(&["computer", "status"], "");
    assert!(
        ok,
        "APPARATUS: final removal status unavailable: {words}{err}"
    );
    println!("[old-trust witness] final status:\n{words}{err}\nroster:\n{roster}");
    assert!(evicted,
        "PRODUCT: old pre-removal trust cancelled the saved eviction of {}; readable delta roster:\n{roster}\ncomputer status:\n{words}{err}",
        journey.beta);
    let status = computer(&journey.a, &["status"]);
    assert!(
        !pending_here(&status),
        "PRODUCT: evicted member still shown pending: {status}"
    );
}

/// A fresh remote admission must not be evicted by an older removal when this room reopens.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "three computers, a closed delegated-admin room and real TUI; release with test-knobs,optional-proofs"]
fn a_fresh_admission_survives_a_still_pending_computer_eviction() {
    let journey = RoomTrustJourney::new(false);
    let delta = journey.a.make_node("delta");
    let gamma = journey.c.make_node("gamma");
    let (ok, out, err) = journey
        .a
        .run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: ready the local room admin: {out}{err}");
    for (account, node, peer) in [
        (&journey.a, "delta", gamma.as_str()),
        (&journey.c, "gamma", delta.as_str()),
        (&journey.b, "beta", gamma.as_str()),
        (&journey.c, "gamma", journey.beta.as_str()),
    ] {
        let (ok, out, err) = account.run(
            &["trust", "add", peer, "--name", &peer[..12], "--node", node],
            "",
        );
        assert!(
            ok,
            "APPARATUS: trust room participant {peer} on {node}: {out}{err}"
        );
    }
    let room = make_room(&journey.c, "gamma");
    let link = removal_link(&journey.c, "gamma", &room);
    removal_join(&journey.a, "delta", &link);
    removal_join(&journey.b, "beta", &link);
    let mut admin_answer = String::new();
    let granted = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey.c.run(
            &["room", "admin", "add", &room, &delta, "--node", "gamma"],
            "",
        );
        admin_answer = format!("{out}{err}");
        if ok {
            return true;
        }
        assert!(
            admin_answer
                .contains("this room's permissions are still being read from local storage")
                || admin_answer.contains("a previous change to this room is still being applied"),
            "APPARATUS: delegate local removal authority: {admin_answer}"
        );
        false
    });
    assert!(
        granted,
        "APPARATUS: local admin grant never became ready: {admin_answer}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, admins, _) = journey
                .a
                .run(&["room", "admin", "list", &room, "--node", "delta"], "");
            let (roster_ok, roster, _) = journey
                .a
                .run(&["room", "roster", &room, "--node", "delta"], "");
            ok && admins.contains(&delta) && roster_ok && roster.contains(&journey.beta)
        }),
        "APPARATUS: delta never observed its admin grant and beta's old membership"
    );
    let tui = |open: bool| {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pty/tui_close_room.py");
        let out = pty_driver::run(
            script,
            &[
                VOX,
                journey.a.data.to_str().unwrap(),
                journey.a.cfg.to_str().unwrap(),
                PASS.trim_end(),
                ROOM_PASS.trim_end(),
                "pending-eviction",
                "",
                "delta",
                if open { "open" } else { "close" },
            ],
        );
        println!("[pending admission witness] TUI:\n{}", out.stdout);
        assert!(
            out.code == Some(0) && out.has_verdict("pending-eviction"),
            "APPARATUS: TUI {} did not establish the room state: {}",
            if open { "open" } else { "close" },
            out.stdout
        );
    };
    let status_at = |phase: &str| {
        for (owner, account) in [("remover", &journey.a), ("removed", &journey.b)] {
            let (ok, words, err) = account.run(&["computer", "status"], "");
            assert!(
                ok,
                "APPARATUS: {phase} {owner} status unavailable: {words}{err}"
            );
            println!(
                "[pending admission witness] {phase} {owner}:\n{words}{err}\nJSON: {}",
                computer(account, &["status"])
            );
        }
    };
    tui(false);
    let (ok, closed, closed_err) = journey.a.run(&["room", "list", "--node", "delta"], "");
    assert!(
        ok && closed.contains("[closed]"),
        "APPARATUS: delta's room was not closed before removal: {closed}{closed_err}"
    );
    println!("[pending admission witness] closed before removal:\n{closed}{closed_err}");
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    computer(
        &journey.a,
        &["remove", &journey.beta_computer, "--confirm", &frontier],
    );
    assert!(
        wait_until(RETURN_WITHIN, || grant_words(
            &journey.a,
            "delta",
            &journey.beta
        )
        .is_none()),
        "APPARATUS: closed-room admin did not apply the saved trust removal"
    );
    let full_room = full_room_id(&link, &room);
    let room_value =
        serde_json::to_value(vox_core::node::link::b32_decode(&full_room, "room").unwrap())
            .unwrap();
    let saved = computer(&journey.a, &["status"]);
    let old_event = saved["removals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|removal| removal["computer"] == journey.beta_computer)
        .and_then(|removal| removal["event"].as_str())
        .unwrap()
        .to_owned();
    let pending_here = || {
        let status = computer(&journey.a, &["status"]);
        status["removals"].as_array().is_some_and(|rows| {
            rows.iter().any(|row| {
                row["event"] == old_event
                    && row["pending"].as_array().is_some_and(|pending| {
                        pending.iter().any(|held| held["room"] == room_value)
                    })
            })
        })
    };
    assert!(
        pending_here(),
        "APPARATUS: the old eviction was not pending for the closed room: {saved}"
    );
    status_at("after-removal-room-closed");
    assert!(
        wait_until(RETURN_WITHIN, || computer(&journey.b, &["status"])["state"]
            == "removed"),
        "APPARATUS: beta's computer did not learn the removal before fresh admission"
    );
    let mut leave_answer = String::new();
    let left = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey
            .b
            .run(&["room", "leave", &room, "--node", "beta"], "");
        leave_answer = format!("{out}{err}");
        if ok {
            return true;
        }
        assert!(
            leave_answer.contains("computer trust changed while this command was being applied"),
            "APPARATUS: beta cannot leave before fresh admission: {leave_answer}"
        );
        false
    });
    assert!(
        left,
        "APPARATUS: beta's leave never settled: {leave_answer}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, roster, _) = journey
                .c
                .run(&["room", "roster", &room, "--node", "gamma"], "");
            ok && !roster.contains(&journey.beta)
        }),
        "APPARATUS: creator did not observe beta's departure"
    );
    assert!(
        pending_here(),
        "APPARATUS: old eviction completed before the fresh admission"
    );
    status_at("after-remote-departure-still-pending");
    removal_join(&journey.b, "beta", &link);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, roster, _) = journey
                .c
                .run(&["room", "roster", &room, "--node", "gamma"], "");
            ok && roster.contains(&journey.beta)
        }),
        "APPARATUS: creator did not show beta's fresh admission"
    );
    assert!(
        pending_here(),
        "APPARATUS: old eviction was no longer pending at fresh admission"
    );
    status_at("fresh-admission-still-pending");
    for (account, node, peer) in [
        (&journey.a, "delta", journey.beta.as_str()),
        (&journey.b, "beta", delta.as_str()),
    ] {
        let (ok, trust, trust_err) = account.run(
            &["trust", "add", peer, "--name", &peer[..12], "--node", node],
            "",
        );
        assert!(
            ok,
            "APPARATUS: deliberate new trust on {node} before reopening: {trust}{trust_err}"
        );
    }
    assert!(
        wait_until(RETURN_WITHIN, || grant_words(
            &journey.a,
            "delta",
            &journey.beta
        )
        .is_some()),
        "APPARATUS: deliberate new trust was not saved before reopening"
    );
    let (ok, ring, ring_err) = journey.a.run(&["trust", "list", "--node", "delta"], "");
    assert!(
        ok && ring.contains(&journey.beta),
        "APPARATUS: new trust not readable: {ring}{ring_err}"
    );
    println!(
        "[pending admission witness] fresh member trusted while room closed:\n{ring}{ring_err}"
    );
    assert!(
        pending_here(),
        "APPARATUS: old eviction was not pending immediately before reopen"
    );
    status_at("freshly-trusted-before-reopen");
    tui(true);
    removal_wait_room_open(&journey.a, "delta", &room);
    status_at("room-reopened");
    assert!(
        wait_until(RETURN_WITHIN, || !pending_here()),
        "APPARATUS: old eviction did not report a result after reopening: {}",
        computer(&journey.a, &["status"])
    );
    let (ok, roster, roster_err) = journey
        .a
        .run(&["room", "roster", &room, "--node", "delta"], "");
    assert!(
        ok,
        "APPARATUS: reopened roster unreadable: {roster}{roster_err}"
    );
    let message = "freshly-admitted-beta-after-old-pending-eviction";
    let (posted, post, post_err) = journey
        .b
        .run(&["room", "post", &room, message, "--node", "beta"], "");
    let mut readback = String::new();
    let read = if posted && roster.contains(&journey.beta) {
        wait_until(RETURN_WITHIN, || {
            let (ok, out, err) = journey
                .a
                .run(&["room", "read", &room, "--node", "delta"], "");
            readback = format!("{out}{err}");
            ok && readback.contains(message)
        })
    } else {
        let (_, out, err) = journey
            .a
            .run(&["room", "read", &room, "--node", "delta"], "");
        readback = format!("{out}{err}");
        false
    };
    status_at("old-eviction-result");
    println!("[pending admission witness] node {} roster:\n{roster}{roster_err}\nposted={posted}:\n{post}{post_err}\nread:\n{readback}", journey.beta);
    assert!(roster.contains(&journey.beta),
        "PRODUCT: old pending eviction removed freshly admitted trusted node {}; roster:\n{roster}{roster_err}\nposted={posted}:\n{post}{post_err}\nread:\n{readback}",
        journey.beta);
    assert!(
        posted,
        "PRODUCT: the freshly admitted member could not post: {post}{post_err}"
    );
    // Delta's room was closed and reopened in the TUI on its running daemon, and its peers had
    // been refused "room not served" meanwhile: the reopened room says what it serves again on
    // the same connections (ADR-054), so a post made after it is read without a restart.
    assert!(
        read,
        "PRODUCT: after its room reopened on the running daemon, delta read nothing of beta's post; delta's read:\n{readback}"
    );
}

/// #1020: manual trust is local to the person even while Computer policy is active, and removing
/// a computer retires its group authority without detaching that computer's nodes from their own
/// local keyrings. This deliberately has no room or Session premise: the verdict is exactly what
/// the shipped computer/trust commands show before and after restart.
///
/// While alpha applies the removal's trust revision, who it trusts is not known; it becomes known
/// by itself once applied, so a `vox trust add` asked meanwhile waits for it and succeeds, never
/// refused (ADR-056 D-6). Seen red under load: "who this node trusts is not known yet". Staged by
/// holding alpha's application of that revision off its actor until the command is in flight.
/// Mutant: the node answers the keyring at once (`keyring_when_known` returns `keyring()`).
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn active_and_removed_computers_keep_local_manual_trust() {
    test_knobs::require(&["VOX_TEST_HOLD_COMPUTER_POLICY"]);
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    let outsider = Account::new();
    let _ = a.make_node("alpha");
    let _ = b.make_node("beta");
    let before_removal = outsider.make_node("before-removal");
    let after_removal = outsider.make_node("after-removal");
    let hold_arm = a.data.join("hold-alpha-policy-arm");
    let hold_engaged = a.data.join("hold-alpha-policy-engaged");
    let hold_release = a.data.join("hold-alpha-policy-release.sock");
    let hold_spec = format!(
        "alpha\t{}\t{}\t{}",
        hold_arm.display(),
        hold_engaged.display(),
        hold_release.display()
    );
    for (account, node) in [(&a, "alpha"), (&b, "beta")] {
        let hold = [("VOX_TEST_HOLD_COMPUTER_POLICY", hold_spec.as_str())];
        let (ok, out, err) = account.run_env(
            &["node", "unlock", node, "--passphrase-file", "-"],
            PASS,
            if node == "alpha" { &hold } else { &[] },
        );
        assert!(ok, "APPARATUS: ready scratch node {node}: {out}{err}");
        computer(account, &["personal", node]);
    }

    let offered = computer(&a, &["pair"]);
    let link = offered["invite_link"]
        .as_str()
        .expect("PRODUCT: Add Computer did not show a pairing link");
    let preview = computer(&b, &["pair", link, "--preview"]);
    let operation = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: pairing preview named no operation");
    let approvals_started = Instant::now();
    computer(&b, &["approve", operation]);
    computer(&a, &["approve", operation]);
    loop {
        let status_a = computer(&a, &["status"]);
        let status_b = computer(&b, &["status"]);
        if status_a["state"] == "confirmed" && status_b["state"] == "confirmed" {
            break;
        }
        assert!(
            approvals_started.elapsed() < CHANGE_SHOWN_WITHIN,
            "PRODUCT: approved computers did not apply and confirm within the Computer change contract: alpha {status_a}; beta {status_b}; alpha daemon:\n{}\nbeta daemon:\n{}",
            a.log(),
            b.log()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let a_frontier = computer(&a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_frontier = computer(&b, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    for (account, node) in [(&a, "alpha"), (&b, "beta")] {
        let (ok, out, err) = account.run(
            &[
                "trust",
                "add",
                &before_removal,
                "--name",
                "chosen-before-removal",
                "--node",
                node,
            ],
            "",
        );
        assert!(
            ok,
            "PRODUCT: active computer refused unrelated manual trust on {node}: {out}{err}"
        );
        let (ok, shown, err) = account.run(&["trust", "list", "--node", node], "");
        assert!(
            ok && shown.contains(&before_removal) && shown.contains("chosen-before-removal"),
            "PRODUCT: active computer did not show its manual trust on {node}: {shown}{err}"
        );
    }
    assert_eq!(
        computer(&a, &["status"])["frontier"],
        a_frontier,
        "PRODUCT: alpha's local manual trust changed the Computer policy frontier"
    );
    assert_eq!(
        computer(&b, &["status"])["frontier"],
        b_frontier,
        "PRODUCT: beta's local manual trust changed the Computer policy frontier"
    );

    let a_id = computer(&a, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_id = computer(&b, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let frontier = computer(&a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    // The knob's one arm word for a held application, whichever node it holds.
    std::fs::write(&hold_arm, b"hold delta's next policy application\n")
        .expect("APPARATUS: arm alpha's Computer policy hold");
    computer(&a, &["remove", &b_id, "--confirm", &frontier]);
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            computer(&a, &["status"])["removed"]
                .as_array()
                .is_some_and(|removed| removed.iter().any(|entry| entry["fingerprint"] == b_id))
                && computer(&b, &["status"])["state"] == "removed"
        }),
        "PRODUCT: removal did not reach both running computers"
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || hold_engaged.is_file()),
        "APPARATUS: alpha's application of the removal's trust revision did not reach its hold"
    );

    let trust_after = |node: &str| {
        [
            "trust",
            "add",
            &after_removal,
            "--name",
            "chosen-after-removal",
            "--drive",
            "--node",
            node,
        ]
        .map(str::to_owned)
    };
    // Alpha's trust add is asked while alpha applies the revision, and is released once it has
    // been in flight a moment: refused meanwhile is the defect.
    let alpha_cmd = a.cmd(&trust_after("alpha").each_ref().map(String::as_str));
    let alpha_add = std::thread::spawn(move || typed::keyring(&alpha_cmd));
    let asked = Instant::now();
    while !alpha_add.is_finished() && asked.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let answered_while_held = alpha_add.is_finished();
    std::os::unix::net::UnixStream::connect(&hold_release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release alpha's held Computer policy at {}: {error}",
            hold_release.display()
        )
    });
    let (ok, shown) = alpha_add
        .join()
        .expect("APPARATUS: alpha's trust add thread");
    println!(
        "[proof] alpha's trust add asked while its revision was held answered after {:?}",
        asked.elapsed()
    );
    assert!(
        ok,
        "PRODUCT: active/removed computer refused later manual trust on alpha{}: {shown}\ndaemon:\n{}",
        if answered_while_held {
            " while it applied the removal's trust revision, which it does by itself"
        } else {
            ""
        },
        a.log()
    );
    let (ok, out, err) = b.run(&trust_after("beta").each_ref().map(String::as_str), "");
    assert!(
        ok,
        "PRODUCT: active/removed computer refused later manual trust on beta: {out}{err}\ndaemon:\n{}",
        b.log()
    );
    offline_for_enrollment(&a, "active computer manual-trust restart");
    offline_for_enrollment(&b, "removed computer manual-trust restart");
    for (account, node) in [(&a, "alpha"), (&b, "beta")] {
        let (ok, out, err) = account.run(&["node", "unlock", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT: restart detached {node}: {out}{err}");
        let (ok, shown, err) = account.run(&["trust", "list", "--node", node], "");
        assert!(
            ok && shown.lines().any(|line| {
                line.contains(&after_removal)
                    && line.contains("chosen-after-removal")
                    && line.contains("read + drive")
            }),
            "PRODUCT: restart lost later manual trust on {node}: {shown}{err}"
        );
    }
    assert_eq!(
        computer(&a, &["status"])["this_computer"]["fingerprint"],
        a_id,
        "PRODUCT: active computer identity changed across restart"
    );
    assert_eq!(
        computer(&b, &["status"])["state"],
        "removed",
        "PRODUCT: removed computer's restart restored membership"
    );
}

/// #801/#802: use the existing account/CLI journey's staging without replaying #799/#800's
/// pairing, anchor, expired-invitation or storage-failure assertions. These three computers
/// exercise only the changed roster, selection, removal and explicit binding outcomes, and a
/// node whose folder is deleted, or deleted and made again under its name, losing its trust.
#[test]
#[ignore = "real binaries with production Argon2id; run in release"]
fn enrolled_computers_follow_node_changes_and_retire_removed_authority() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    let c = Account::new();
    let ready = |account: &Account, name: &str| {
        let (ok, out, err) = account.run(&["node", "unlock", name, "--passphrase-file", "-"], PASS);
        assert!(ok, "PRODUCT: ready {name}: {out}{err}");
    };
    let create = |account: &Account, name: &str| {
        let id = account.make_node(name);
        let (ok, out, err) = account.run(&["node", "unlock", name, "--passphrase-file", "-"], PASS);
        assert!(
            ok,
            "APPARATUS: create/ready scratch node {name}: {out}{err}"
        );
        id
    };
    let old = create(&a, "old-personal");
    let new = create(&a, "new-personal");
    let remote = create(&b, "remote-personal");
    let worker = create(&b, "worker");
    let moving = create(&b, "moving");
    create(&c, "observer");
    // The listing a person reads, or `None` while the node says its keyring is not known yet
    // because it applies a new computer trust revision (ledger 58, P2). A missing row counts
    // only in a listing: a removal is seen in `listed`, never in a keyring not known.
    let listed = |account: &Account, name: &str| {
        let (ok, out, err) = account.run(&["trust", "list", "--node", name], "");
        if err.contains("is applying a new computer trust revision") {
            return None;
        }
        assert!(
            ok,
            "PRODUCT: {name}'s effective keyring unavailable: {out}{err}"
        );
        Some(out)
    };
    // For rows that must be present: a keyring not known has none, so a wait reads again.
    let ring = |account: &Account, name: &str| listed(account, name).unwrap_or_default();
    let has = |shown: &str, fp: &str, drive: bool| {
        shown
            .lines()
            .any(|line| line.contains(fp) && line.contains("read + drive") == drive)
    };
    // This earlier individual exception must not survive removal of its computer.
    for (account, name) in [(&a, "old-personal"), (&c, "observer")] {
        let (ok, out, err) = account.run(
            &[
                "trust",
                "add",
                &remote,
                "--name",
                "my-remote",
                "--drive",
                "--node",
                name,
            ],
            "",
        );
        assert!(ok, "APPARATUS: earlier individual drive: {out}{err}");
    }
    computer(&a, &["personal", "old-personal"]);
    computer(&b, &["personal", "remote-personal"]);
    let enroll = |sponsor: &Account, incoming: &Account, verdict: &str| {
        let staging = |account: &Account, args: &[&str]| {
            let args: Vec<_> = [vec!["computer"], args.to_vec(), vec!["--json"]].concat();
            let (ok, out, err) = account.run(&args, "");
            assert!(ok, "{verdict}: enrollment command {args:?}: {out}{err}");
            serde_json::from_str::<serde_json::Value>(&out)
                .unwrap_or_else(|e| panic!("{verdict}: enrollment status: {e}: {out}"))
        };
        // Pairing preview refuses `review again` when this computer's policy moved meanwhile.
        // A person makes a fresh invitation and reviews again: up to three reviews, on exactly
        // that refusal; the refused invitation is cancelled first, as `vox computer status` says.
        let mut preview = None;
        for attempt in 1..=3 {
            let offer = staging(sponsor, &["pair"]);
            let (ok, out, err) = incoming.run(
                &[
                    "computer",
                    "pair",
                    offer["invite_link"].as_str().unwrap(),
                    "--preview",
                    "--json",
                ],
                "",
            );
            if ok {
                preview = Some(
                    serde_json::from_str::<serde_json::Value>(&out)
                        .unwrap_or_else(|e| panic!("{verdict}: enrollment preview: {e}: {out}")),
                );
                break;
            }
            assert!(
                err.trim()
                    == "vox computer: computer peer refused the request: node: this computer's policy changed while pairing; review again",
                "{verdict}: enrollment preview: {out}{err}"
            );
            eprintln!("[proof] pairing review {attempt}/3 asked for a fresh review: {err}");
            staging(sponsor, &["cancel", offer["invite_id"].as_str().unwrap()]);
        }
        let preview = preview.unwrap_or_else(|| {
            panic!("APPARATUS: three fresh pairing reviews were each asked to review again")
        });
        let op = preview["pairing"]["operation_id"].as_str().unwrap();
        staging(incoming, &["approve", op]);
        staging(sponsor, &["approve", op]);
        assert!(
            wait_until(Duration::from_secs(60), || {
                [sponsor, incoming].into_iter().all(|account| {
                    let status = staging(account, &["status"]);
                    status["pairing"].is_null()
                        && status["computers"].as_array().is_some_and(|v| v.len() >= 2)
                })
            }),
            "{verdict}: enrollment did not complete before the next operation"
        );
    };
    enroll(&a, &b, "APPARATUS");
    enroll(&b, &c, "APPARATUS");
    assert!(
        wait_until(Duration::from_secs(60), || has(
            &ring(&b, "worker"),
            &old,
            true
        ) && has(
            &ring(&b, "worker"),
            &new,
            false
        ) && has(
            &ring(&c, "observer"),
            &worker,
            false
        )),
        "APPARATUS: three-computer fixed-policy staging never completed"
    );
    let a_id = computer(&a, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let b_id = computer(&b, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let c_id = computer(&c, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();

    let room = make_room(&b, "worker");
    let link = b.run(&["room", "link", &room, "--node", "worker"], "").1;
    let link = link
        .lines()
        .find(|l| l.starts_with("vox://"))
        .expect("APPARATUS: room link");
    for (account, node) in [
        (&a, "old-personal"),
        (&a, "new-personal"),
        (&b, "remote-personal"),
        (&c, "observer"),
    ] {
        let (ok, out, err) = account.run(
            &[
                "room",
                "join",
                link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(
            ok,
            "APPARATUS: shared room for changed drive outcome: {out}{err}"
        );
    }
    // The real harness hook opens a real Session. Driving a file needs no terminal stand-in:
    // success means the peer actually receives the exact bytes; refusal must leave no file.
    let hook = |account: &Account, node: &str, session: &str| {
        let payload = format!(
            r#"{{"session_id":"{session}","hook_event_name":"UserPromptSubmit","cwd":"{}","prompt":"computer policy update"}}"#,
            account._tmp.path().display()
        );
        let (ok, out, err) = account.run(
            &["agent", "hook", "--node", node, "--room", &room],
            &payload,
        );
        assert!(ok, "APPARATUS: Session hook for {node}: {out}{err}");
    };
    hook(&b, "worker", "computer-policy-worker");
    hook(&a, "old-personal", "computer-policy-local");
    let files = |account: &Account, node: &str, name: &str| -> bool {
        let root = account.data.join("nodes").join(node).join("files");
        std::fs::read_dir(root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|entry| {
                std::fs::read(entry.path().join(name)).ok().as_deref()
                    == Some(b"computer-policy-payload")
            })
    };
    let drive = |from: &Account,
                 node: &str,
                 to: &Account,
                 target: &str,
                 session: &str,
                 name: &str,
                 allowed: bool| {
        let file = from._tmp.path().join(name);
        std::fs::write(&file, b"computer-policy-payload").unwrap();
        let send = || {
            from.run(
                &[
                    "room",
                    "session",
                    &room,
                    session,
                    "--file",
                    file.to_str().unwrap(),
                    "--node",
                    node,
                ],
                "",
            )
        };
        if allowed {
            // Either end refuses a drive while it applies a policy revision: its keyring reads
            // empty then (ledger 58, P2). A refusal is waited through; one that lasts is red.
            let mut said = String::new();
            assert!(
                wait_until(Duration::from_secs(30), || {
                    let (ok, out, err) = send();
                    said = format!("{out}{err}");
                    ok && out.contains("pulling")
                }),
                "PRODUCT: {node}'s current automatic drive did not deliver its file: {said}"
            );
            assert!(
                wait_until(Duration::from_secs(30), || files(to, target, name)),
                "PRODUCT: accepted drive file from {node} did not arrive byte-for-byte"
            );
        } else {
            let (ok, out, err) = send();
            assert!(!ok, "PRODUCT: {node} retained revoked drive: {out}{err}");
            assert!(
                !files(to, target, name),
                "PRODUCT: refused drive from {node} still delivered a file"
            );
        }
    };
    assert!(
        wait_until(Duration::from_secs(30), || a
            .run(
                &[
                    "room",
                    "sessions",
                    &room,
                    "--node",
                    "old-personal",
                    "--json"
                ],
                ""
            )
            .1
            .contains("computer-policy-worker")),
        "APPARATUS: initial driver did not discover the target Session"
    );
    drive(
        &a,
        "old-personal",
        &b,
        "worker",
        "computer-policy-worker",
        "before-selection",
        true,
    );

    offline_for_enrollment(&c, "selection observer");
    computer(&a, &["personal", "new-personal"]);
    assert!(
        wait_until(Duration::from_secs(30), || has(
            &ring(&b, "worker"),
            &new,
            true
        ) && has(
            &ring(&b, "worker"),
            &old,
            false
        )),
        "PRODUCT: personal selection did not move drive from old to new"
    );
    let pending = computer(&a, &["status"]);
    assert!(
        pending["applications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["computer"]["fingerprint"] == c_id && v["confirmed"] == false),
        "PRODUCT: offline computer falsely acknowledged the selection: {pending}"
    );
    drive(
        &a,
        "old-personal",
        &b,
        "worker",
        "computer-policy-worker",
        "old-after-selection",
        false,
    );
    assert!(
        wait_until(Duration::from_secs(30), || a
            .run(
                &[
                    "room",
                    "sessions",
                    &room,
                    "--node",
                    "new-personal",
                    "--json"
                ],
                ""
            )
            .1
            .contains("computer-policy-worker")),
        "PRODUCT: new personal node could not discover its newly authorized Session"
    );
    drive(
        &a,
        "new-personal",
        &b,
        "worker",
        "computer-policy-worker",
        "new-after-selection",
        true,
    );
    offline_for_enrollment(&a, "saved selection");
    ready(&a, "new-personal");
    ready(&a, "old-personal");
    assert_eq!(
        computer(&a, &["status"])["selected_node"],
        new,
        "PRODUCT: daemon restart forgot the saved personal identity"
    );
    ready(&c, "observer");
    assert!(
        wait_until(Duration::from_secs(30), || has(
            &ring(&c, "observer"),
            &new,
            true
        ) && has(
            &ring(&c, "observer"),
            &old,
            false
        )),
        "PRODUCT: reconnect restored stale personal drive"
    );
    computer(&a, &["personal", "--clear"]);
    assert!(
        wait_until(Duration::from_secs(30), || has(
            &ring(&b, "worker"),
            &new,
            false
        )),
        "PRODUCT: headless selection retained personal drive"
    );
    computer(&a, &["personal", "new-personal"]);
    assert!(
        wait_until(Duration::from_secs(30), || has(
            &ring(&b, "worker"),
            &new,
            true
        )),
        "PRODUCT: headless computer could not select a personal node without re-pairing"
    );

    let added = create(&a, "added");
    assert!(
        wait_until(Duration::from_secs(30), || has(
            &ring(&b, "worker"),
            &added,
            false
        ) && has(
            &ring(&c, "observer"),
            &added,
            false
        )),
        "PRODUCT: new node did not acquire the group read policy"
    );
    // Each person's alias stays theirs. Choose it through the real terminal before changing
    // the presented node name; this also supplies the required keyring passphrase premise.
    // While a node applies a policy revision its keyring is not known, and a keyring change says
    // so; before the grant lands it finds nothing to rename. Both are waited through, any other
    // answer is a stop.
    for (account, node) in [(&b, "worker"), (&a, "old-personal"), (&a, "new-personal")] {
        let mut said = String::new();
        assert!(
            wait_until(Duration::from_secs(30), || {
                let (ok, out, err) = account.run(
                    &["trust", "rename", &added, "my-stable-alias", "--node", node],
                    "",
                );
                said = format!("{out}{err}");
                assert!(
                    ok || said.contains("no trusted identity matches")
                        || said.contains("is applying a new computer trust revision"),
                    "APPARATUS: chosen local alias: {said}"
                );
                ok
            }),
            "APPARATUS: chosen local alias: {said}"
        );
    }
    let (ok, out, err) = a.run(&["node", "rename", "added", "renamed"], "");
    assert!(ok, "PRODUCT: managed-node rename: {out}{err}");
    ready(&a, "renamed");
    assert!(
        wait_until(Duration::from_secs(30), || {
            let status = computer(&c, &["status"]);
            status["computers"].as_array().is_some_and(|v| v.len() == 3)
                && status["nodes"].as_array().unwrap().iter().any(|n| {
                    n["fingerprint"] == added && n["computer"] == a_id && n["name"] == "renamed"
                })
        }),
        "PRODUCT: authenticated rename did not preserve its fingerprint, manager and membership"
    );
    // A rename reaches the other computers as the node gone, then back (ledger 58, P1), and a
    // keyring read during an application is empty (P2): wait for the row, never read it once.
    assert!(
        wait_until(Duration::from_secs(30), || ring(&b, "worker")
            .lines()
            .any(|l| l.contains(&added) && l.contains("my-stable-alias"))),
        "PRODUCT: the renamed node never came back under the person's alias: {}",
        ring(&b, "worker")
    );
    // A populated listing: the other computer's own known rows are there, so a missing row is
    // an answer and not a keyring that is not known during a policy application.
    let without =
        |shown: &str, known: &str, gone: &str| shown.contains(known) && !shown.contains(gone);
    // What A's daemon said about retiring its nodes, and any engaged mutant (last lines).
    let trail = || {
        let log = a.log();
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("retired node") || l.contains("[vox mutant]"))
            .collect();
        lines[lines.len().saturating_sub(4)..].join("\n")
    };
    let (ok, out, err) = a.run(&["node", "lock", "renamed"], "");
    assert!(
        ok,
        "APPARATUS: stop owned node before deleting its scratch directory: {out}{err}"
    );
    std::fs::remove_dir_all(a.data.join("nodes/renamed")).unwrap();
    // The person looks at this computer afterwards; that is one of the moments it checks.
    computer(&a, &["status"]);
    assert!(
        wait_until(Duration::from_secs(30), || without(
            &ring(&b, "worker"),
            &new,
            &added
        ) && without(
            &ring(&c, "observer"),
            &worker,
            &added
        )),
        "PRODUCT: other computers still trust the deleted node {added}: B={} C={}\nA's daemon:\n{}",
        ring(&b, "worker"),
        ring(&c, "observer"),
        trail()
    );
    eprintln!(
        "[proof] deleted node {added} left B and C; A's daemon:\n{}",
        trail()
    );
    let replacement = create(&a, "renamed");
    assert_ne!(
        replacement, added,
        "APPARATUS: replacement needs a fresh identity"
    );
    let mut shown = String::new();
    assert!(
        wait_until(Duration::from_secs(30), || {
            shown = ring(&b, "worker");
            has(&shown, &replacement, false)
        }),
        "PRODUCT: replacement identity was not published"
    );
    assert!(
        !shown
            .lines()
            .any(|l| l.contains(&replacement) && l.contains("my-stable-alias")),
        "PRODUCT: a replacement fingerprint silently inherited the old identity's alias"
    );
    // Deleted and made again under the same name while this computer was off: its folder is
    // present again when the daemon starts, so only the new node's Ready can retire the old one.
    let (ok, out, err) = a.run(&["node", "lock", "renamed"], "");
    assert!(
        ok,
        "APPARATUS: lock the replacement before deleting it: {out}{err}"
    );
    offline_for_enrollment(&a, "same-name replacement");
    std::fs::remove_dir_all(a.data.join("nodes/renamed")).unwrap();
    let again = create(&a, "renamed");
    ready(&a, "new-personal");
    ready(&a, "old-personal");
    assert!(
        wait_until(Duration::from_secs(30), || without(
            &ring(&b, "worker"),
            &again,
            &replacement
        )),
        "PRODUCT: a node made again under the same name left the old fingerprint {replacement} trusted beside it: {}\nA's daemon:\n{}",
        ring(&b, "worker"),
        trail()
    );
    eprintln!(
        "[proof] same-name node {again} replaced {replacement} on B; A's daemon:\n{}",
        trail()
    );

    let binding = |account: &Account, action: &str, node: &str, destination: &str| {
        let status = computer(account, &["status"]);
        computer(
            account,
            &[
                "binding",
                action,
                node,
                "--destination",
                destination,
                "--confirm",
                status["frontier"].as_str().unwrap(),
            ],
        )
    };
    let copy_node = |from: &Account, to: &Account, name: &str| {
        let (ok, out, err) = from.run(&["node", "lock", name], "");
        assert!(ok, "APPARATUS: close owned transfer vault: {out}{err}");
        let copied = Command::new("cp")
            .arg("-R")
            .arg(from.data.join("nodes").join(name))
            .arg(to.data.join("nodes").join(name))
            .status()
            .unwrap();
        assert!(
            copied.success(),
            "APPARATUS: copy only the owned scratch node vault"
        );
    };
    copy_node(&b, &a, "moving");
    let (ok, out, err) = a.run(
        &["node", "unlock", "moving", "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        !ok,
        "PRODUCT: copied vault silently changed managers: {out}{err}"
    );
    binding(&b, "release", &moving, &a_id);
    assert!(
        wait_until(Duration::from_secs(30), || computer(&a, &["status"])
            ["binding_actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["node"] == moving && v["action"] == "transfer")),
        "PRODUCT: signed release did not reach its chosen destination"
    );
    binding(&a, "transfer", &moving, "");
    ready(&a, "moving");
    assert!(
        wait_until(Duration::from_secs(30), || computer(&c, &["status"])
            ["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["fingerprint"] == moving && n["computer"] == a_id)),
        "PRODUCT: approved node+destination binding did not transfer management"
    );

    // A previously stronger individual grant is already consumed by policy; changing A's
    // personal node makes old-personal a drive target for B's personal node.
    hook(&a, "old-personal", "computer-policy-local");
    assert!(
        wait_until(Duration::from_secs(30), || b
            .run(
                &[
                    "room",
                    "sessions",
                    &room,
                    "--node",
                    "remote-personal",
                    "--json"
                ],
                ""
            )
            .1
            .contains("computer-policy-local")),
        "APPARATUS: remote personal Session discovery before removal"
    );
    // The transfer and A's restart moved rosters; a node's keyring is not known while it applies
    // them (ledger 58, P2), and either end refuses a drive then. Drive once both keyrings show
    // the other end: B's personal node reads old-personal, and old-personal lets it drive.
    assert!(
        wait_until(Duration::from_secs(30), || {
            let shown = ring(&b, "remote-personal");
            has(&shown, &old, false)
                && shown.contains(&moving)
                && has(&ring(&a, "old-personal"), &remote, true)
        }),
        "PRODUCT: the drive's two ends never showed each other: remote-personal={} old-personal={}",
        ring(&b, "remote-personal"),
        ring(&a, "old-personal")
    );
    drive(
        &b,
        "remote-personal",
        &a,
        "old-personal",
        "computer-policy-local",
        "before-removal",
        true,
    );
    offline_for_enrollment(&c, "removal observer");
    let status = computer(&a, &["status"]);
    computer(
        &a,
        &[
            "remove",
            &b_id,
            "--confirm",
            status["frontier"].as_str().unwrap(),
            "--keep-rooms",
        ],
    );
    assert!(
        wait_until(Duration::from_secs(30), || {
            listed(&a, "old-personal").is_some_and(|shown| !shown.contains(&remote))
                && listed(&a, "new-personal").is_some_and(|shown| !shown.contains(&worker))
        }),
        "PRODUCT: removal preserved pre-pairing individual or group trust"
    );
    let pending = computer(&a, &["status"]);
    assert!(
        pending["removed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["fingerprint"] == b_id)
            && pending["applications"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["computer"]["fingerprint"] == c_id && v["confirmed"] == false),
        "PRODUCT: removal/remaining offline application was not shown truthfully: {pending}"
    );
    drive(
        &b,
        "remote-personal",
        &a,
        "old-personal",
        "computer-policy-local",
        "after-removal",
        false,
    );
    ready(&c, "observer");
    assert!(
        wait_until(Duration::from_secs(30), || {
            listed(&c, "observer")
                .is_some_and(|shown| !shown.contains(&remote) && !shown.contains(&worker))
        }),
        "PRODUCT: reconnect kept the removed computer's old grants"
    );
    offline_for_enrollment(&b, "removed computer");
    ready(&b, "remote-personal");
    assert!(
        wait_until(Duration::from_secs(30), || computer(&b, &["status"])
            ["state"]
            == "removed"),
        "PRODUCT: removed computer's restart/old view restored membership"
    );
    for (account, node, peer, name) in [
        (&a, "old-personal", remote.as_str(), "my-remote"),
        (&b, "remote-personal", old.as_str(), "old-personal"),
    ] {
        let (ok, out, err) = account.run(
            &[
                "trust", "add", peer, "--name", name, "--drive", "--node", node,
            ],
            "",
        );
        assert!(
            ok,
            "PRODUCT: later explicit individual trust was refused: {out}{err}"
        );
    }
    offline_for_enrollment(&a, "later individual trust");
    ready(&a, "old-personal");
    ready(&a, "new-personal");
    assert!(
        has(&ring(&a, "old-personal"), &remote, true),
        "PRODUCT: replay/restart purged a deliberate post-removal individual grant"
    );

    // Lost-manager recovery uses the retained former binding and removal frontier, and the
    // destination still needs the node's real unlocked key. Copying alone remains insufficient.
    copy_node(&b, &c, "worker");
    binding(&c, "recover", &worker, "");
    ready(&c, "worker");
    assert!(
        wait_until(Duration::from_secs(30), || computer(&a, &["status"])
            ["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["fingerprint"] == worker && n["computer"] == c_id)),
        "PRODUCT: explicit recovery did not publish its successor management binding"
    );
    // A removed computer cannot be enrolled again in the same group: pairing refuses it on
    // purpose (`group_offer`, "this computer's group authority is removed or suspended"). The way
    // back, both former members leaving and retiring the old group and pairing into a new one, is
    // described in docs/manual/keyring.md, "My computers", and is not run here.
    eprintln!("[proof] #801/#802 changed roster, deleted and same-name nodes, personal drive, removal, transfer and recovery outcomes passed");
}

/// FX-61b: an expired grant must become visible after its selected governance turn loses policy.
#[cfg(feature = "optional-proofs")]
fn superseded_governance_resumes() {
    test_knobs::require(&[
        "VOX_TEST_EXPIRING_ADMIN",
        "VOX_TEST_HOLD_FX61_GOVERNANCE",
        "VOX_TEST_HOLD_PERIODIC_SETTLEMENT_FILE",
    ]);
    let source = Account::new();
    let member = Account::new();
    let control = Account::new();
    source.make_node("alpha");
    let beta = member.make_node("beta");
    member.make_node("delta");
    control.make_node("control");
    let source_listen = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let member_listen = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let control_listen = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let arm = member.data.join("fx61-arm");
    let engaged = member.data.join("fx61-engaged");
    let release = member.data.join("fx61-release");
    let spec = format!(
        "beta\t{}\t{}\t{}",
        arm.display(),
        engaged.display(),
        release.display()
    );
    let mut da = Daemon::start(
        &source,
        &["--node", "alpha"],
        &[
            ("VOX_TEST_EXPIRING_ADMIN", "1"),
            ("VOX_LISTEN", &source_listen),
        ],
    );
    // Otherwise the unrelated one-second settlement can create its own native owner and
    // wake governance, masking the lost policy-owner wake. The marker names only this room;
    // the timer and settlement of every other room remain live.
    let periodic_hold = engaged.to_string_lossy().into_owned();
    let mut db = Daemon::start(
        &member,
        &["--node", "beta"],
        &[
            ("VOX_TEST_HOLD_FX61_GOVERNANCE", &spec),
            ("VOX_TEST_HOLD_PERIODIC_SETTLEMENT_FILE", &periodic_hold),
            ("VOX_LISTEN", &member_listen),
        ],
    );
    let mut dc = Daemon::start(
        &control,
        &["--node", "control"],
        &[("VOX_LISTEN", &control_listen)],
    );
    da.expect_apparatus_event("alpha Ready", |line| line.contains("alpha is Ready"));
    db.expect_apparatus_event("beta Ready", |line| line.contains("beta is Ready"));
    dc.expect_apparatus_event("control Ready", |line| line.contains("control is Ready"));
    let (ok, out, err) = member.run(&["node", "unlock", "delta", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: ready delta for Computer policy application: {out}{err}"
    );
    computer(&member, &["personal", "beta"]);
    computer(&control, &["personal", "control"]);
    let invite = computer(&member, &["pair"]);
    let preview = computer(
        &control,
        &[
            "pair",
            invite["invite_link"]
                .as_str()
                .expect("APPARATUS: invite link"),
            "--preview",
        ],
    );
    let op = preview["pairing"]["operation_id"]
        .as_str()
        .expect("APPARATUS: pairing operation");
    computer(&control, &["approve", op]);
    computer(&member, &["approve", op]);
    let mut member_status = serde_json::Value::Null;
    let mut control_status = serde_json::Value::Null;
    assert!(
        wait_until(RETURN_WITHIN, || {
            member_status = computer(&member, &["status"]);
            control_status = computer(&control, &["status"]);
            member_status["state"] == "confirmed" && control_status["state"] == "confirmed"
        }),
        "APPARATUS: Computer pairing did not settle: member {member_status}; control {control_status}; beta {}; control {}",
        db.said(), dc.said()
    );
    let room = make_room(&source, "alpha");
    let (ok, link, err) = source.run(&["room", "link", &room, "--node", "alpha"], "");
    assert!(ok, "APPARATUS: obtain room link: {err}");
    let (ok, out, err) = member.run(
        &[
            "room",
            "join",
            link.trim(),
            "--node",
            "beta",
            "--passphrase-file",
            "-",
        ],
        ROOM_PASS,
    );
    assert!(ok, "APPARATUS: join room: {out}{err}");
    let admins = || member.run(&["room", "admin", "list", &room, "--node", "beta"], "");
    assert!(
        wait_until(RETURN_WITHIN, || admins().0),
        "APPARATUS: initial admin list unavailable"
    );
    let (ok, baseline, err) = admins();
    assert!(
        ok && !baseline.contains(&beta),
        "APPARATUS: beta was already an admin before the staged grant: {baseline}{err}"
    );
    let grant_at = Instant::now();
    let grant_deadline = grant_at + Duration::from_secs(10);
    let (ok, out, err) = loop {
        let result = source.run(
            &["room", "admin", "add", &room, &beta, "--node", "alpha"],
            "",
        );
        if !result.0
            && result.2.starts_with(
                "vox: cannot add the admin: a previous change to this room is still being applied; this request made no change",
            )
            && Instant::now() < grant_deadline
        {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        break result;
    };
    assert!(
        ok,
        "APPARATUS: issue expiring signed admin grant: {out}{err}"
    );
    assert!(
        wait_until(
            grant_deadline.saturating_duration_since(Instant::now()),
            || {
                let (ok, out, _) = admins();
                ok && out.contains(&beta)
            }
        ),
        "APPARATUS: beta never saw its actual unexpired admin grant"
    );
    assert!(
        Command::new("kill")
            .args(["-TERM", &da.child.id().to_string()])
            .status()
            .is_ok_and(|status| status.success()),
        "APPARATUS: stop the source before the grant expires"
    );
    assert!(
        wait_until(Duration::from_secs(10), || da
            .child
            .try_wait()
            .ok()
            .flatten()
            .is_some()),
        "APPARATUS: source did not stop cleanly"
    );
    let mut last_status = String::new();
    assert!(
        wait_until(Duration::from_secs(10), || {
            let (ok, out, _) = member.run(&["status", "--json", "--node", "beta"], "");
            last_status = out.clone();
            if !ok {
                return false;
            }
            let Ok(status) = serde_json::from_str::<serde_json::Value>(&out) else {
                return false;
            };
            status["governance_pending"] == false
                && status["rooms"].as_array().is_some_and(|rooms| {
                    rooms.iter().all(|room| {
                        room["received_key_generations"] == 0
                            && room["key_packages_pending"] == false
                            && room["members"].as_array().is_some_and(|members| {
                                members
                                    .iter()
                                    .all(|m| m["me"] == true || m["connected"] == false)
                            })
                    })
                })
        }),
        "APPARATUS: source/effect/native work did not drain: beta's last `vox status --json`: \
         {last_status}"
    );
    assert!(
        grant_at.elapsed() < Duration::from_secs(17),
        "APPARATUS: setup consumed the expiring grant"
    );
    std::fs::write(&arm, b"arm").expect("APPARATUS: arm deadline-selected governance");
    wait_for_daemon_marker(
        &engaged,
        &mut db,
        Instant::now() + Duration::from_secs(30),
        "the sole deadline-triggered ordinary governance selection",
    );
    assert_eq!(
        std::fs::read_to_string(arm.with_extension("selected"))
            .expect("APPARATUS: selected authority"),
        "current",
        "APPARATUS: selected governance did not initially hold current authority"
    );
    let (ok, held, err) = admins();
    assert!(
        (ok && held.contains(&beta)) || err.contains("room governance is refreshing"),
        "APPARATUS: expired grant was already folded before the held turn: {held}{err}"
    );
    let old = computer(&member, &["status"])["revision"]
        .as_u64()
        .expect("APPARATUS: policy revision");
    computer(&member, &["personal", "delta"]);
    assert!(
        wait_until(RETURN_WITHIN, || computer(&member, &["status"])["revision"]
            .as_u64()
            .is_some_and(|revision| revision > old)),
        "APPARATUS: durable policy did not supersede the selected authority"
    );
    std::os::unix::net::UnixStream::connect(&release)
        .expect("APPARATUS: release selected governance");
    let released = arm.with_extension("released");
    wait_for_daemon_marker(
        &released,
        &mut db,
        Instant::now() + RETURN_WITHIN,
        "the stale selection's release",
    );
    assert_eq!(
        std::fs::read_to_string(&released).expect("APPARATUS: release result"),
        "superseded",
        "APPARATUS: selection was not actually superseded"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(&member, &["status"]);
            status["state"] == "confirmed"
                && status["revision"]
                    .as_u64()
                    .is_some_and(|revision| revision > old)
        }),
        "APPARATUS: replacement policy was not accepted"
    );
    let mut shown = String::new();
    let observed = wait_until(Duration::from_secs(15), || {
        let (ok, out, err) = admins();
        shown = format!("{out}{err}");
        ok && !out.contains(&beta)
    });
    assert!(observed, "PRODUCT: after the accepted policy superseded the only selected governance turn, `vox room admin list` did not show the expired admin role removed: {shown}");
}

/// **A computer on an older Vox exchanges nothing with this one until it updates** (design-4
/// R10, ruling-2 #6). This restages the old-peer phases of
/// `two_paired_computers_that_are_idle_exchange_nothing`, deleted with the legacy long-lived
/// session they were staged through (R10 refuses it): the writer claim (a member's own writes
/// are not held up by a computer that cannot take its key) and the stale-authority claim (a key
/// owed to a computer is chosen under the authority in force when it is delivered, not the one in
/// force when it became owed).
///
/// Four computers with one node each: alice, bob, carol and dave. Alice makes a room; bob, carol
/// and dave join; alice and each of them trust each other; each reads alice's "READY". Then bob
/// and dave run as an older Vox: their daemons restart with the apparatus knob
/// `VOX_TEST_FWD_OLDER_PEER`, which makes this build speak history version 2, as v0.4.30 does
/// (no binary of v0.4.30 is run: the knob stages the one difference R10 acts on).
/// - **PRODUCT, alice's side:** her post "MIXED 1" is accepted and carol reads it; alice does not
///   read bob's "OLD 1".
/// - **PRODUCT, bob's side:** his post "OLD 1" is accepted and his own node shows it; for 30 s
///   after carol has read "MIXED 1" he does not read it (a mixed room exchanges nothing).
/// - Alice stops trusting dave while he is still on the older version and posts
///   "AFTER-UNTRUST"; carol reads it.
/// - Bob and dave update: their daemons restart without the knob.
/// - **PRODUCT:** bob reads "MIXED 1" and "AFTER-UNTRUST" and alice reads "OLD 1": what was owed
///   while the room was mixed stayed owed and went once both spoke version 3.
/// - **PRODUCT, dave:** while his computer runs the older Vox nothing is exchanged with it (he
///   reads no "MIXED 1" in the mixed window above). Once he has updated and holds alice's feed
///   through "AFTER-UNTRUST" (his `vox status --json` gives her `verified_through` at least her own
///   feed position just after that post, and says a post of hers is held and not shown, or he shows
///   it), he does not show "AFTER-UNTRUST": nothing she writes after withdrawing his trust is
///   readable by him. What he shows of her earlier posts is printed, not asserted: "MIXED 1" is
///   sealed under the generation he was given while trusted, before "READY", and ADR-055 FO-5 lets
///   him read "earlier posts it can open with a key it kept".
///
/// - **PRODUCT, what each person is told** (R10, R11): while the room is mixed, alice's
///   `vox status` says on bob's sync row, and bob's says on alice's, that the other computer runs
///   another Vox version and that this computer exchanges no history or keys with it until both
///   run the same version (alice's node refused bob's older preamble; bob's refused hers). Once
///   bob has updated and they have exchanged, alice's row of bob no longer says it. What alice's
///   `vox room roster` says of bob is printed beside it.
///
/// Mutation (red): `VOX_MUTANT_FWD=preamble-any` (`history_stream.rs` `Preamble::decode` takes a
/// preamble of another version; forwarded to every daemon as `VOX_TEST_FWD_MUTANT`) → "bob, on an
/// older Vox, read alice's MIXED 1", quoting the daemons' "preamble-any mutant engaged" lines.
#[test]
#[ignore = "four real vox daemons, two speaking an older Vox's history version; run in release"]
fn a_computer_on_an_older_vox_exchanges_nothing_until_it_updates() {
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_FWD_OLDER_PEER", "VOX_TEST_FWD_MUTANT"]);
    let mutant = std::env::var("VOX_MUTANT_FWD").ok();
    let start = |acct: &Account, node: &str, older: bool| -> Daemon {
        let mut env: Vec<(&str, &str)> = Vec::new();
        if older {
            env.push(("VOX_TEST_FWD_OLDER_PEER", "1"));
        }
        if let Some(m) = mutant.as_deref() {
            env.push(("VOX_TEST_FWD_MUTANT", m));
        }
        let mut d = Daemon::start(acct, &["--node", node], &env);
        d.expect_apparatus_event(&format!("node {node} is Ready"), |l| {
            l.contains(&format!("{node} is Ready"))
        });
        d
    };
    let names = ["alice", "bob", "carol", "dave"];
    let accts: Vec<Account> = names.iter().map(|_| Account::new()).collect();
    let fps: Vec<String> = names
        .iter()
        .zip(&accts)
        .map(|(n, a)| a.make_node(n))
        .collect();
    let mut daemons: Vec<Option<Daemon>> = names
        .iter()
        .zip(&accts)
        .map(|(n, a)| Some(start(a, n, false)))
        .collect();
    let alice = &accts[0];
    let run = |i: usize, args: &[&str], stdin: &str| -> (bool, String, String) {
        let mut full = args.to_vec();
        full.extend(["--node", names[i]]);
        accts[i].run(&full, stdin)
    };
    let reads = |i: usize, room: &str, text: &str| -> bool {
        run(i, &["room", "read", room], "").1.contains(text)
    };
    let other_version = "history protocol/security";
    let engaged = |daemons: &[Option<Daemon>]| -> Vec<String> {
        daemons
            .iter()
            .flatten()
            .flat_map(|d| {
                d.said()
                    .lines()
                    .filter(|l| l.contains("mutant engaged"))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let post = |i: usize, room: &str, text: &str| {
        let (ok, out, err) = run(i, &["room", "post", room, text], "");
        assert!(
            ok,
            "PRODUCT: {}'s `vox room post {text}` was refused: {out}{err}",
            names[i]
        );
    };
    let room = make_room(alice, "alice");
    // `i`'s `vox status` line for the room's sync with `of` ("  room <id> peer <id>: …").
    let sync_row = |i: usize, of: usize| -> Option<String> {
        let (_, out, _) = run(i, &["status"], "");
        out.lines()
            .find(|line| {
                let mut words = line.split_whitespace();
                words.next() == Some("room")
                    && words
                        .next()
                        .is_some_and(|r| r.starts_with(room.as_str()) || room.starts_with(r))
                    && words.next() == Some("peer")
                    && words
                        .next()
                        .is_some_and(|p| fps[of].starts_with(p.trim_end_matches(':')))
            })
            .map(str::to_owned)
    };
    let (ok, link, err) = run(0, &["room", "link", &room], "");
    assert!(ok, "APPARATUS: alice's room link: {err}");
    for (i, name) in names.iter().enumerate().skip(1) {
        let (ok, out, err) = run(
            i,
            &["room", "join", "--passphrase-file", "-", link.trim()],
            ROOM_PASS,
        );
        assert!(
            ok,
            "PRODUCT (staging): {name}'s `vox room join` failed: {out}{err}"
        );
    }
    for (i, (name, fp)) in names.iter().zip(&fps).enumerate().skip(1) {
        let (ok, out, err) = run(0, &["trust", "add", fp, "--name", name], "");
        assert!(
            ok,
            "PRODUCT (staging): alice's `vox trust add {name}` failed: {out}{err}"
        );
        let (ok, out, err) = run(i, &["trust", "add", &fps[0], "--name", "alice"], "");
        assert!(
            ok,
            "PRODUCT (staging): {name}'s `vox trust add alice` failed: {out}{err}"
        );
    }
    post(0, &room, "READY");
    for (i, name) in names.iter().enumerate().skip(1) {
        assert!(
            wait_until(RETURN_WITHIN, || reads(i, &room, "READY")),
            "PRODUCT (staging): {name} never read alice's READY with every computer on this version"
        );
    }
    let (ok, _, _) = run(1, &["room", "post", &room, "BOB-READY"], "");
    assert!(ok, "PRODUCT (staging): bob's first post was refused");
    assert!(
        wait_until(RETURN_WITHIN, || reads(0, &room, "BOB-READY")),
        "PRODUCT (staging): alice never read bob's BOB-READY with every computer on this version"
    );

    // ---- bob and dave run an older Vox ------------------------------------------------------
    for i in [1, 3] {
        let _ = daemons[i].take().map(Daemon::stop);
        daemons[i] = Some(start(&accts[i], names[i], true));
    }
    post(0, &room, "MIXED 1");
    post(1, &room, "OLD 1");
    assert!(
        reads(1, &room, "OLD 1"),
        "PRODUCT: bob, on an older Vox, does not show his own post"
    );
    assert!(
        wait_until(RETURN_WITHIN, || reads(2, &room, "MIXED 1")),
        "PRODUCT: carol, on this version, never read alice's MIXED 1 while bob and dave ran an \
         older Vox: an older computer in the room held up this one"
    );
    let window = Instant::now() + Duration::from_secs(30);
    while Instant::now() < window {
        for (i, text) in [(1, "MIXED 1"), (3, "MIXED 1"), (0, "OLD 1"), (2, "OLD 1")] {
            assert!(
                !reads(i, &room, text),
                "PRODUCT: {}, {}, read {text} while the room was mixed (R10: a mixed room \
                 exchanges nothing){}; daemons said {:?}",
                names[i],
                if i % 2 == 1 {
                    "on an older Vox"
                } else {
                    "on this version"
                },
                if i == 1 {
                    "; bob, on an older Vox, read alice's MIXED 1"
                } else {
                    ""
                },
                engaged(&daemons)
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let (_, members, said) = run(0, &["room", "roster", &room], "");
    println!("[proof] mixed: alice's `vox room roster` says {members:?} / {said:?}");
    println!(
        "[proof] mixed: nothing reached bob or dave in 30 s after carol read MIXED 1, and alice \
         and carol did not read OLD 1"
    );
    for (i, of) in [(0, 1), (1, 0)] {
        let mut shown = None;
        let told = wait_until(RETURN_WITHIN, || {
            shown = sync_row(i, of);
            shown.as_deref().is_some_and(|row| {
                row.contains(other_version)
                    && row.contains("this computer requires")
                    && row.contains("no history or keys are exchanged")
                    && row.contains("update to releases supporting the same history protocol")
                    && !row.contains("both run the same version")
            })
        });
        println!(
            "[proof] mixed: {}'s `vox status` says of {}: {shown:?}",
            names[i], names[of]
        );
        assert!(
            told,
            "PRODUCT: {}'s `vox status` never said, on {}'s sync row, that {} has incompatible \
             history protocol/security requirements and no history or keys are exchanged; \
             the row: {shown:?}",
            names[i], names[of], names[of]
        );
    }

    // ---- stale authority: alice withdraws dave's trust while he is on the older version ------
    let (ok, out, err) = run(0, &["trust", "remove", &fps[3]], "");
    assert!(
        ok,
        "PRODUCT (staging): alice's `vox trust remove dave` failed: {out}{err}"
    );
    post(0, &room, "AFTER-UNTRUST");
    // This room's row of `i`'s `vox status --json`.
    let room_status = |i: usize| -> Option<serde_json::Value> {
        let (_, out, _) = run(i, &["status", "--json"], "");
        let status: serde_json::Value = serde_json::from_str(&out).ok()?;
        status["rooms"]
            .as_array()?
            .iter()
            .find(|r| {
                r["id"]
                    .as_str()
                    .is_some_and(|id| id.starts_with(room.as_str()) || room.starts_with(id))
            })
            .cloned()
    };
    // Alice's own feed position with AFTER-UNTRUST in it: dave holds that post once his record
    // of her feed reaches it.
    let after_untrust_at = room_status(0)
        .and_then(|r| r["own_feed_through"].as_u64())
        .expect("APPARATUS: alice's `vox status --json` names no own_feed_through for the room");
    assert!(
        wait_until(RETURN_WITHIN, || reads(2, &room, "AFTER-UNTRUST")),
        "PRODUCT: carol never read alice's AFTER-UNTRUST"
    );

    // ---- bob and dave update ------------------------------------------------------------------
    for i in [1, 3] {
        let _ = daemons[i].take().map(Daemon::stop);
        daemons[i] = Some(start(&accts[i], names[i], false));
    }
    let bob_read = wait_until(RETURN_WITHIN, || {
        reads(1, &room, "MIXED 1") && reads(1, &room, "AFTER-UNTRUST")
    });
    let alice_read = wait_until(RETURN_WITHIN, || reads(0, &room, "OLD 1"));
    // Dave holds alice's feed through AFTER-UNTRUST, and either says a post of hers is held and
    // not shown or shows AFTER-UNTRUST: his "unread" below is not a race with its arrival.
    let mut dave_of_alice = None;
    let dave_holds = wait_until(RETURN_WITHIN, || {
        dave_of_alice = room_status(3).and_then(|r| {
            r["members"]
                .as_array()?
                .iter()
                .find(|m| {
                    m["id"]
                        .as_str()
                        .is_some_and(|id| fps[0].starts_with(id) || id.starts_with(fps[0].as_str()))
                })
                .cloned()
        });
        dave_of_alice.as_ref().is_some_and(|m| {
            m["verified_through"]
                .as_u64()
                .is_some_and(|through| through >= after_untrust_at)
                && (!m["not_shown"].is_null() || reads(3, &room, "AFTER-UNTRUST"))
        })
    });
    let dave_shows = run(3, &["room", "read", &room], "").1;
    println!(
        "[proof] updated: bob read MIXED 1 and AFTER-UNTRUST: {bob_read}; alice read OLD 1: \
         {alice_read}; dave holds alice's feed through AFTER-UNTRUST (position \
         {after_untrust_at}): {dave_holds}; his status of her: {dave_of_alice:?}"
    );
    println!(
        "[proof] updated: dave shows {dave_shows:?} (her earlier posts he may read with the key he \
         kept, FO-5: MIXED 1 shown: {})",
        dave_shows.contains("MIXED 1")
    );
    assert!(
        bob_read,
        "PRODUCT: bob, updated, never read alice's MIXED 1 and AFTER-UNTRUST in {RETURN_WITHIN:?}: \
         what was owed to him while he ran an older Vox did not stay owed: {:?}",
        run(1, &["room", "read", &room], "").1
    );
    assert!(
        alice_read,
        "PRODUCT: alice never read bob's OLD 1 in {RETURN_WITHIN:?} after he updated"
    );
    assert!(
        dave_holds,
        "CANNOT MEASURE: dave, updated, never held alice's feed through AFTER-UNTRUST (her \
         position {after_untrust_at}) with a post of hers said held and not shown, in \
         {RETURN_WITHIN:?}; his status of her: {dave_of_alice:?}"
    );
    assert!(
        !dave_shows.contains("AFTER-UNTRUST"),
        "PRODUCT: dave, whose trust alice withdrew while he ran an older Vox, read her \
         AFTER-UNTRUST, written after the withdrawal, once he updated (a key minted after the \
         withdrawal reached him): {dave_shows:?}"
    );
    let after = sync_row(0, 1);
    println!("[proof] updated: alice's `vox status` says of bob: {after:?}");
    assert!(
        !after
            .as_deref()
            .is_some_and(|row| row.contains(other_version)),
        "PRODUCT: alice's `vox status` still says bob runs another Vox version after he updated \
         and they exchanged posts: {after:?}"
    );
}

/// **Two paired computers follow each other's changes** (ADR-038 FX-28; #1020): alpha and beta,
/// two data roots with a daemon each, pair as computers
/// (`vox computer pair`, `pair --preview`, `approve` on both) and both report `confirmed`.
///
/// A change made on either shows on both: gamma is made and attached on alpha's computer, and
/// within [`CHANGE_SHOWN_WITHIN`] of the attach alpha's `vox computer status` names gamma with
/// every binding derived at the policy revision the change made and every node there trusting
/// every node of both computers (`vox trust list`); within [`CHANGE_SHOWN_WITHIN`] of the
/// same proof-process monotonic clock, begun before the attach command, beta's status names gamma under alpha's
/// computer with every binding there derived at beta's new revision, and every node there trusts
/// every node of both computers. Then
/// delta is attached on beta's computer and the same holds the other way. Both confirm each
/// other again each time.
///
/// A restart derives nothing: beta's daemon is stopped and started again on the same port with
/// nothing changed and its Unix clock one hour ahead. Every binding there shows the same policy
/// revision and the same derived moment as before; later cross-daemon changes still converge, so
/// neither daemon reconstructs a deadline from the other's wall clock.
///
/// A change made while the computers' only userspace path is closed arrives when that path is
/// opened and its exact apparatus path proves a round trip, with both daemon PIDs alive
/// throughout. Within [`RETURN_WITHIN`] of that causal restoration boundary, after every final
/// status and trust observation finishes, beta shows gamma personal, every binding current and
/// every expected keyring grant, and both computers confirmed. The exported broader
/// [`RETURN_WITHIN`] contract still names a peer that must reconnect.
///
/// A test-only causal hold parks delta's exact admitted remote pause at its final publication
/// boundary while durable Computer policy moves; releasing it must make the shipped command
/// refuse, never publish with stale drive. Finally, another causal release keeps delta's exact
/// policy message queued while eta attaches.
/// Within [`CHANGE_SHOWN_WITHIN`], after all final observations finish, beta has applied eta
/// on its healthy node while `vox node list` still shows held delta Ready and delta's shipped trust
/// view has not adopted the new grant. The stale projection remains non-authoritative behind the
/// Computer policy fence; keeping the actor lets a later policy event recover it without unlock.
///
/// Every elapsed verdict begins before the shipped command or path-restoration action which owns
/// it. Observing a completed exchange is evidence about progress, never permission to restart the
/// stopwatch; a quick final apply therefore cannot conceal an exchange which was already late.
///
/// Independent mutants: discard the remote merge before publishing its change: the remote
/// roster/keyring claim turns PRODUCT red; suppress the authenticated reachability wake:
/// the causal-miss live heal misses [`RETURN_WITHIN`] and turns PRODUCT red; (5) give
/// reconciliation bypass the current-policy fence: held delta can use its stale projection and
/// turns PRODUCT red; (6) serialize siblings behind held delta:
/// beta's binding/keyring claim misses that same bound and turns PRODUCT red; (7) remove the
/// reconciliation ownership checks: an old delayed result detaches either replacement delta or
/// the same attachment applying a newer revision and turns PRODUCT red; (8) bypass the current-authority publication fence: the causally held shipped
/// remote pause publishes after its actor revision becomes stale and turns PRODUCT red. The stuck-node phase begins after
/// shipped status names the exact causal miss, so resetting either exchange or apply clocks turns its return bound red.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "optional five minutes of two real vox daemons paired as computers; run in release with optional-proofs"]
fn two_paired_computers_that_are_idle_exchange_nothing() {
    watchdog::arm();
    let step = std::env::var("VOX_PROOF_STEP").ok();
    if std::env::var_os("VOX_MUTANT_FX28").is_none()
        && step
            .as_deref()
            .is_none_or(|step| step == "superseded-governance")
    {
        superseded_governance_resumes();
    }
    if step.as_deref() == Some("superseded-governance") {
        return;
    }
    test_knobs::require(&[
        "VOX_TEST_ADVERTISE",
        "VOX_TEST_CLOCK_STEP_MS",
        "VOX_TEST_HOLD_COMPUTER_POLICY",
        "VOX_TEST_HOLD_COMPUTER_POLICY_REPLY",
        "VOX_TEST_HOLD_COMPUTER_STATE_COMMIT",
        "VOX_TEST_HOLD_ROOM_PAUSE_PUBLICATION",
        "VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION",
        "VOX_TEST_HOLD_ROOM_CREATE_PUBLICATION",
        "VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD",
        "VOX_TEST_FX28_ROTATE_AFTER_POST",
        "VOX_TEST_MARK_COMPUTER_STATUS_FILE",
        "VOX_TEST_FX28_MUTANT",
        "VOX_TEST_PARTITION_COMPUTER_PEER_FILE",
        "VOX_TEST_FX28_STOPPED_READER_ARM_FILE",
        "VOX_TEST_FX28_STOPPED_READER_ANSWERED_FILE",
    ]);
    let a = Account::new();
    let b = Account::new();
    let alpha = a.make_node("alpha");
    let beta = b.make_node("beta");
    // Split loopback address families make this userspace forward the only direct path. Its
    // open/close switch changes reachability without stopping either shipped daemon.
    let listen_a = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let forward = port_forward::PortForward::start(
        listen_a
            .parse()
            .unwrap_or_else(|e| panic!("APPARATUS: constructed listen address is invalid: {e}")),
        true,
    );
    let advertised = forward.public.to_string();
    // Beta keeps one endpoint for the whole proof, restart included. A reach that moved would be
    // a change of its own, and the restart claim is that nothing is derived with none.
    let listen_b = format!("[::1]:{}", free_v6_udp_port());
    let hold_arm = b.data.join("hold-delta-computer-policy-arm");
    let hold_engaged = b.data.join("hold-delta-computer-policy-engaged");
    let hold_release = b.data.join("hold-delta-computer-policy-release.sock");
    let hold_spec = format!(
        "delta\t{}\t{}\t{}",
        hold_arm.display(),
        hold_engaged.display(),
        hold_release.display()
    );
    let reply_marker = b.data.join("hold-delta-computer-policy-reply");
    let reply_hold = Duration::from_secs(15);
    let reply_spec = format!(
        "delta\t{}\t{}",
        reply_hold.as_millis(),
        reply_marker.display()
    );
    let state_commit_arm = b.data.join("hold-computer-state-commit-arm");
    let state_commit_engaged = b.data.join("hold-computer-state-commit-engaged");
    let state_commit_release = b.data.join("hold-computer-state-commit-release.sock");
    let state_commit_spec = format!(
        "{}\t{}\t{}",
        state_commit_arm.display(),
        state_commit_engaged.display(),
        state_commit_release.display()
    );
    let stale_pause_arm = b.data.join("hold-delta-stale-pause-arm");
    let stale_pause_engaged = b.data.join("hold-delta-stale-pause-engaged");
    let stale_pause_release = b.data.join("hold-delta-stale-pause-release.sock");
    let stale_pause_spec = format!(
        "delta\t{}\t{}\t{}",
        stale_pause_arm.display(),
        stale_pause_engaged.display(),
        stale_pause_release.display()
    );
    let stale_post_arm = b.data.join("hold-delta-stale-post-arm");
    let stale_post_engaged = b.data.join("hold-delta-stale-post-engaged");
    let stale_post_release = b.data.join("hold-delta-stale-post-release.sock");
    let stale_post_spec = format!(
        "delta\t{}\t{}\t{}",
        stale_post_arm.display(),
        stale_post_engaged.display(),
        stale_post_release.display()
    );
    let stale_create_arm = b.data.join("hold-delta-stale-create-arm");
    let stale_create_engaged = b.data.join("hold-delta-stale-create-engaged");
    let stale_create_release = b.data.join("hold-delta-stale-create-release.sock");
    let stale_create_spec = format!(
        "delta\t{}\t{}\t{}",
        stale_create_arm.display(),
        stale_create_engaged.display(),
        stale_create_release.display()
    );
    let stale_join_arm = b.data.join("hold-delta-stale-join-arm");
    let stale_join_engaged = b.data.join("hold-delta-stale-join-engaged");
    let stale_join_release = b.data.join("hold-delta-stale-join-release.sock");
    let stale_join_spec = format!(
        "delta\t{}\t{}\t{}",
        stale_join_arm.display(),
        stale_join_engaged.display(),
        stale_join_release.display()
    );
    let control_partition_arm = a.data.join(FX28_CONTROL_PARTITION_ARM);
    let control_partition_spec = format!(
        "{}\t{}",
        control_partition_arm.display(),
        control_partition_arm.with_extension("marker").display()
    );
    let status_arm = a.data.join("mark-computer-status");
    let status_accepted = a.data.join("accepted-computer-status");
    let status_returned = a.data.join("returned-computer-status");
    let status_spec = format!(
        "{}\t{}\t{}",
        status_arm.display(),
        status_accepted.display(),
        status_returned.display()
    );
    let stopped_reader_arm = a.data.join("fx28-stopped-reader-arm");
    let stopped_reader_generation = b.data.join("fx28-stopped-reader-generation");
    let stopped_reader_release = b.data.join("fx28-stopped-reader-release");
    let stopped_reader_answered = b.data.join("fx28-stopped-reader-all-answers");
    let stopped_reader_arm_spec = format!(
        "{}\t{}\t{}\t{}",
        stopped_reader_arm.display(),
        stopped_reader_generation.display(),
        stopped_reader_release.display(),
        stopped_reader_answered.display()
    );
    let stopped_reader_answered_spec = format!(
        "{}\t{}\t{}",
        stopped_reader_generation.display(),
        stopped_reader_release.display(),
        stopped_reader_answered.display()
    );
    let rotate_after_post_arm = b.data.join(FX28_ROTATE_AFTER_POST_ARM);
    let rotate_after_post_spec = rotate_after_post_arm.to_string_lossy().into_owned();
    let mut da = Daemon::start(
        &a,
        &["--node", "alpha"],
        &[
            ("VOX_LISTEN", &listen_a),
            ("VOX_TEST_ADVERTISE", &advertised),
            (
                "VOX_TEST_PARTITION_COMPUTER_PEER_FILE",
                &control_partition_spec,
            ),
            ("VOX_TEST_MARK_COMPUTER_STATUS_FILE", &status_spec),
            (
                "VOX_TEST_FX28_STOPPED_READER_ARM_FILE",
                &stopped_reader_arm_spec,
            ),
        ],
    );
    let mut db = Daemon::start(
        &b,
        &["--node", "beta"],
        &[
            ("VOX_LISTEN", &listen_b),
            ("VOX_TEST_HOLD_COMPUTER_POLICY", &hold_spec),
            ("VOX_TEST_HOLD_COMPUTER_POLICY_REPLY", &reply_spec),
            ("VOX_TEST_HOLD_COMPUTER_STATE_COMMIT", &state_commit_spec),
            ("VOX_TEST_HOLD_ROOM_PAUSE_PUBLICATION", &stale_pause_spec),
            ("VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION", &stale_post_spec),
            ("VOX_TEST_HOLD_ROOM_CREATE_PUBLICATION", &stale_create_spec),
            ("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD", &stale_join_spec),
            ("VOX_TEST_FX28_ROTATE_AFTER_POST", &rotate_after_post_spec),
            (
                "VOX_TEST_FX28_STOPPED_READER_ANSWERED_FILE",
                &stopped_reader_answered_spec,
            ),
        ],
    );
    // Each node is Ready before it is chosen as its computer's personal node.
    da.expect_apparatus_event("node alpha is Ready", |l| l.contains("alpha is Ready"));
    db.expect_apparatus_event("node beta is Ready", |l| l.contains("beta is Ready"));
    // A status accepted by the shipped daemon must return before a later independent shipped
    // command can overtake it. The marker brackets the synchronous status read, so restoring the
    // recursive state-lock mutant becomes an immediate PRODUCT red after `node list` completes,
    // not an arbitrary wait followed by an unattributed deadman.
    std::fs::write(&status_arm, b"armed\n")
        .expect("APPARATUS: arm the computer-status progress boundary");
    let status_started = Instant::now();
    let mut status_command = a
        .cmd(&["computer", "status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start shipped computer status progress probe");
    wait_for_command_marker(
        &status_accepted,
        &mut status_command,
        da.child.id(),
        status_started + ACTOR_WITHIN,
        "the daemon accepted the computer status read",
    );
    let (listed_ok, listed, listed_err) = a.run(&["node", "list"], "");
    assert!(
        listed_ok,
        "PRODUCT: a later shipped `vox node list` did not return after the daemon accepted `vox computer status`: {listed}{listed_err}"
    );
    if !status_returned.is_file() {
        let _ = status_command.kill();
        let _ = status_command.wait();
        panic!(
            "PRODUCT: the daemon accepted `vox computer status`, a later independent shipped `vox node list` returned, but status never left its synchronous read"
        );
    }
    let status_output = status_command
        .wait_with_output()
        .expect("APPARATUS: collect completed computer status progress probe");
    assert!(
        status_output.status.success()
            && serde_json::from_slice::<serde_json::Value>(&status_output.stdout).is_ok(),
        "PRODUCT: the causally completed `vox computer status --json` was not successful readable JSON: stdout {}; stderr {}",
        String::from_utf8_lossy(&status_output.stdout),
        String::from_utf8_lossy(&status_output.stderr)
    );
    assert!(
        b.run(&["computer", "status", "--json"], "").0,
        "APPARATUS: beta's daemon did not answer its staging computer status:\n{}",
        db.said()
    );
    computer(&a, &["personal", "alpha"]);
    computer(&b, &["personal", "beta"]);
    let offered = computer(&a, &["pair"]);
    let link = offered["invite_link"]
        .as_str()
        .expect("PRODUCT: Add Computer did not show a pairing link")
        .to_owned();
    let preview = computer(&b, &["pair", &link, "--preview"]);
    let operation = preview["pairing"]["operation_id"]
        .as_str()
        .expect("PRODUCT: the pairing preview names no operation")
        .to_owned();
    let approval_started = Instant::now();
    computer(&b, &["approve", &operation]);
    computer(&a, &["approve", &operation]);
    loop {
        let status_a = computer(&a, &["status"]);
        let status_b = computer(&b, &["status"]);
        if status_a["state"] == "confirmed" && status_b["state"] == "confirmed" {
            break;
        }
        assert!(
            approval_started.elapsed() < RETURN_WITHIN,
            "PRODUCT: {RETURN_WITHIN:?} after the first shipped approval was asked, the two \
             computers were not both confirmed: alpha {}; beta {}\n{}\n{}",
            status_a,
            status_b,
            da.said(),
            db.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // ---- restart under skew before proving changes in both directions --------------------
    let db = a_restart_derives_nothing(
        (&a, &da),
        RestartComputerSide {
            account: &b,
            daemon: db,
            nodes: &[("beta", beta.as_str())],
            listen: &listen_b,
            hold_spec: &hold_spec,
            reply_spec: &reply_spec,
            state_commit_spec: &state_commit_spec,
            stale_pause_spec: &stale_pause_spec,
            stale_post_spec: &stale_post_spec,
            stale_create_spec: &stale_create_spec,
            stale_join_spec: &stale_join_spec,
            stopped_reader_answered: &stopped_reader_answered_spec,
        },
    );

    // ---- a change on either daemon shows on both despite the clock skew (#1020) -----------
    let gamma = a.make_node("gamma");
    let nodes_a = [("alpha", alpha.as_str()), ("gamma", gamma.as_str())];
    for stale in [
        &stopped_reader_generation,
        &stopped_reader_release,
        &stopped_reader_answered,
    ] {
        if stale.exists() {
            std::fs::remove_file(stale)
                .expect("APPARATUS: clear an earlier stopped-reader generation marker");
        }
    }
    std::fs::write(
        &stopped_reader_arm,
        b"open real management streams and stop reading\n",
    )
    .expect("APPARATUS: arm the real stopped-reader peer");
    change_shows_on_both(
        (&a, &da, &nodes_a),
        (&b, &db, &[("beta", beta.as_str())]),
        "gamma",
        Some(&stopped_reader_answered),
    );
    assert!(
        stopped_reader_answered.is_file(),
        "APPARATUS: the answering shipped daemon did not observe one unread error response in every bounded management slot"
    );
    let delta = b.make_node("delta");
    let nodes_b = [("beta", beta.as_str()), ("delta", delta.as_str())];
    change_shows_on_both((&b, &db, &nodes_b), (&a, &da, &nodes_a), "delta", None);

    if let Ok(step) = std::env::var("VOX_PROOF_STEP") {
        assert!(
            step == "constructor-re-admission"
                || step == "direct-publication"
                || step == "join-ordering"
                || step == "stale-authority",
            "APPARATUS: unsupported FX-28 journey step"
        );
        if step == "constructor-re-admission" {
            constructor_re_admission(
                &a,
                &b,
                &db,
                &stale_create_arm,
                &stale_create_engaged,
                &stale_create_release,
                (&hold_arm, &hold_engaged, &hold_release),
                &beta,
                &delta,
            );
            return;
        }
    }

    // ---- a durable Computer write cannot wedge status or fabricate storage failure -------
    if !matches!(
        std::env::var("VOX_PROOF_STEP").as_deref(),
        Ok("direct-publication" | "join-ordering")
    ) {
        computer_write_expiry_keeps_status_live(
            (&a, &da, &nodes_a),
            (&b, &db, &nodes_b),
            &state_commit_arm,
            &state_commit_engaged,
            &state_commit_release,
        );
    }

    // ---- an admitted join serializes with policy replacement ----------------------------
    let db = held_join_serializes_with_policy(
        (&a, &da),
        RestartComputerSide {
            account: &b,
            daemon: db,
            nodes: &nodes_b,
            listen: &listen_b,
            hold_spec: &hold_spec,
            reply_spec: &reply_spec,
            state_commit_spec: &state_commit_spec,
            stale_pause_spec: &stale_pause_spec,
            stale_post_spec: &stale_post_spec,
            stale_create_spec: &stale_create_spec,
            stale_join_spec: &stale_join_spec,
            stopped_reader_answered: &stopped_reader_answered_spec,
        },
        &stale_join_arm,
        &stale_join_engaged,
        &stale_join_release,
    );
    if matches!(
        std::env::var("VOX_PROOF_STEP").as_deref(),
        Ok("direct-publication" | "join-ordering")
    ) {
        return;
    }

    // ---- a stale actor cannot publish a remote drive mutation -----------------------------
    let epsilon = stale_remote_pause_is_refused(
        (&a, &da),
        (&b, &db),
        &stale_pause_arm,
        &stale_pause_engaged,
        &stale_pause_release,
        &stale_post_arm,
        &stale_post_engaged,
        &stale_post_release,
        &stale_create_arm,
        &stale_create_engaged,
        &stale_create_release,
        (&hold_arm, &hold_engaged, &hold_release),
        (&beta, &delta),
    );
    if std::env::var("VOX_PROOF_STEP").as_deref() == Ok("stale-authority") {
        return;
    }
    let nodes_a = [
        ("alpha", alpha.as_str()),
        ("gamma", gamma.as_str()),
        ("epsilon", epsilon.as_str()),
    ];

    // ---- stale reconciliation cannot detach a replacement generation or revision ----------
    replacement_generation_survives((&a, &da), (&b, &db), (&reply_marker, reply_hold, &delta));

    // ---- both live daemons converge when their userspace path is restored -----------------
    change_reaches_a_live_computer((&a, &da, &nodes_a), (&b, &db, &nodes_b), &forward);

    // ---- a late accepted actor completes without another user action -----------------------
    delayed_node_completes_without_another_policy_action(
        (&a, &da, &nodes_a),
        (&b, &db, &nodes_b),
        &hold_arm,
        &hold_engaged,
        &hold_release,
        &forward,
    );
    skewed_prejoin_is_refused((&a, &da), (&b, db), &epsilon, &listen_b, &hold_spec);
}

/// What `vox computer status --json` says of this computer's own nodes: the policy revision,
/// and per node name the revision its binding was derived at and when (ADR-038 FX-28).
#[allow(clippy::type_complexity)]
fn bindings_shown(
    status: &serde_json::Value,
) -> (
    u64,
    std::collections::BTreeMap<String, (Option<u64>, Option<u64>)>,
) {
    let me = status["this_computer"]["fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let revision = status["revision"].as_u64().unwrap_or_else(|| {
        panic!("PRODUCT: `vox computer status --json` names no policy revision: {status}")
    });
    let nodes = status["nodes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|n| n["computer"] == me)
        .map(|n| {
            (
                n["name"].as_str().unwrap_or_default().to_owned(),
                (
                    n["binding_revision"].as_u64(),
                    n["binding_derived_ms"].as_u64(),
                ),
            )
        })
        .collect();
    (revision, nodes)
}

/// Whether `status` (one computer's) lists every node in `names` as its own with a binding
/// derived at its current policy revision.
fn roster_current(status: &serde_json::Value, names: &[&str]) -> bool {
    let (revision, nodes) = bindings_shown(status);
    names.iter().all(|name| {
        nodes
            .get(*name)
            .is_some_and(|(at, _)| *at == Some(revision))
    })
}

/// Whether shipped `vox computer status --json` shows exactly these authenticated node
/// identities: no stale extra name, substituted fingerprint, or missing member can satisfy it.
fn exact_roster(status: &serde_json::Value, expected: &[(&str, &str)]) -> bool {
    let Some(nodes) = status["nodes"].as_array() else {
        return false;
    };
    let shown: std::collections::BTreeMap<_, _> = nodes
        .iter()
        .filter_map(|node| Some((node["name"].as_str()?, node["fingerprint"].as_str()?)))
        .collect();
    let expected: std::collections::BTreeMap<_, _> = expected.iter().copied().collect();
    nodes.len() == shown.len() && shown == expected
}

/// Every user-visible field of one `computer status --json` roster entry. A restart comparison
/// uses the exact pre-restart values, including ownership, personal role and both binding-current
/// fields; neither a default nor a missing/wrong-typed field can compare equal.
#[derive(Clone, Debug, PartialEq, Eq)]
struct VisibleRosterNode {
    computer: String,
    fingerprint: String,
    personal: bool,
    binding_revision: Option<u64>,
    binding_derived_ms: Option<u64>,
}

fn nullable_u64(value: &serde_json::Value, field: &str) -> Option<Option<u64>> {
    match value.get(field)? {
        serde_json::Value::Null => Some(None),
        value => value.as_u64().map(Some),
    }
}

fn full_roster(
    status: &serde_json::Value,
) -> Option<std::collections::BTreeMap<String, VisibleRosterNode>> {
    let nodes = status.get("nodes")?.as_array()?;
    let shown: std::collections::BTreeMap<_, _> = nodes
        .iter()
        .map(|node| {
            Some((
                node.get("name")?.as_str()?.to_owned(),
                VisibleRosterNode {
                    computer: node.get("computer")?.as_str()?.to_owned(),
                    fingerprint: node.get("fingerprint")?.as_str()?.to_owned(),
                    personal: node.get("personal")?.as_bool()?,
                    binding_revision: nullable_u64(node, "binding_revision")?,
                    binding_derived_ms: nullable_u64(node, "binding_derived_ms")?,
                },
            ))
        })
        .collect::<Option<_>>()?;
    (shown.len() == nodes.len()).then_some(shown)
}

/// Whether one shipped `vox trust list` shows exactly these fingerprint/capability grants.
fn exact_grants(acct: &Account, node: &str, expected: &[(&str, &str)]) -> bool {
    let (ok, out, _) = acct.run(&["trust", "list", "--node", node], "");
    if !ok {
        return false;
    }
    let shown: std::collections::BTreeMap<_, _> = out
        .lines()
        .filter_map(|line| {
            let (fingerprint, rest) = line.split_once("  ")?;
            let fingerprint = fingerprint.trim();
            // The empty-keyring help line is indented and contains repeated spaces.  It is
            // explanation, not a zero-length identity entry.
            if fingerprint.is_empty() {
                return None;
            }
            Some((fingerprint, rest.rsplit("  ").next()?.trim()))
        })
        .collect();
    let expected: std::collections::BTreeMap<_, _> = expected.iter().copied().collect();
    shown == expected
}

/// The shipped journey a person checks a node's trust with, `vox trust list --node <node>`:
/// every node in `mine` (name, fingerprint) on `acct` names every other node in `all`, or the
/// first that does not, with what its keyring showed.
fn keyrings_complete(
    acct: &Account,
    mine: &[(&str, &str)],
    all: &[(&str, &str)],
) -> Result<(), String> {
    for (node, fp) in mine {
        let (ok, out, err) = acct.run(&["trust", "list", "--node", node], "");
        if !ok {
            return Err(format!("{node}'s keyring could not be read: {out}{err}"));
        }
        for (peer, peer_fp) in all {
            if peer_fp == fp {
                continue;
            }
            if !out.lines().any(|line| line.contains(peer_fp)) {
                return Err(format!(
                    "{node}'s keyring does not name {peer} ({peer_fp}); it shows:\n{out}"
                ));
            }
        }
    }
    Ok(())
}

/// What `node`'s keyring on `acct` grants `fp`, in the words of `vox trust list` ("read" or
/// "read + drive"); `None` when it does not name `fp`.
fn grant_words(acct: &Account, node: &str, fp: &str) -> Option<String> {
    let (ok, out, _) = acct.run(&["trust", "list", "--node", node], "");
    if !ok {
        return None;
    }
    out.lines()
        .find(|line| line.contains(fp))
        .and_then(|line| line.rsplit("  ").next())
        .map(str::trim)
        .map(str::to_owned)
}

/// `acct`'s `vox computer status` record for the computer `other_id`.
fn application_toward(acct: &Account, other_id: &str) -> serde_json::Value {
    computer(acct, &["status"])["applications"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["computer"]["fingerprint"] == other_id)
        .cloned()
        .unwrap_or(serde_json::Value::Null)
}

/// The management fingerprint `acct`'s computer presents.
fn computer_id(acct: &Account) -> String {
    computer(acct, &["status"])["this_computer"]["fingerprint"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Park the responder's exact durable Computer-state write, prove a shipped status read still
/// returns while that filesystem work is parked, then release only after the originating
/// change's exported return boundary. The refused pre-rename commit leaves the responder's prior
/// policy intact; it must never be reported as a permanent storage quarantine. A later ordinary
/// shipped policy change then proves the pair can converge without a daemon restart.
fn computer_write_expiry_keeps_status_live(
    (a, da, nodes_a): (&Account, &Daemon, &[(&str, &str)]),
    (b, db, nodes_b): (&Account, &Daemon, &[(&str, &str)]),
    arm: &Path,
    engaged: &Path,
    release: &Path,
) {
    let finished = engaged.with_extension("finished");
    for stale in [engaged, release, &finished] {
        let _ = std::fs::remove_file(stale);
    }
    let a_id = computer_id(a);
    let before_b = computer(b, &["status"]);
    std::fs::write(arm, b"hold the next remote Computer state commit\n")
        .expect("APPARATUS: arm the durable Computer-state commit hold");
    computer(a, &["personal", "gamma"]);
    let marker = read_daemon_marker(
        engaged,
        db.child.id(),
        "the responder's exact durable Computer-state commit hold",
    );
    assert!(
        marker.contains("computer state commit held"),
        "APPARATUS: durable-write marker did not name its boundary: {marker}"
    );
    let remaining_ns = marker
        .trim()
        .strip_prefix("computer state commit held\tremaining_ns=")
        .and_then(|remaining| remaining.parse::<u64>().ok())
        .unwrap_or_else(|| {
            panic!("APPARATUS: durable-write marker did not name its exact remaining deadline: {marker}")
        });
    // The source captured its owned deadline before publishing the marker. Reading that marker and
    // then retaining its full remaining duration is a conservative upper end: publication/read
    // latency can only make this proof release later, never before the actual deadline.
    let write_deadline_upper = Instant::now() + Duration::from_nanos(remaining_ns);

    println!(
        "[proof] FX-28 status-during-write apparatus staged: the exact durable Computer write is parked before filesystem work while status must read the last committed revision"
    );
    // This shipped command is the product observation. The deliberately faulty build holds the
    // Computer state lock across this exact parked write. Use the product's existing actor-liveness
    // contract, then release the apparatus before reporting the red so no proof process is leaked.
    let status_started = Instant::now();
    let status_deadline = status_started + ACTOR_WITHIN;
    let mut status = b
        .cmd(&["computer", "status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start shipped status during held Computer write");
    loop {
        let observation_started = Instant::now();
        if status
            .try_wait()
            .expect("APPARATUS: inspect shipped status during held Computer write")
            .is_some()
        {
            if Instant::now() > status_deadline {
                let _ = std::os::unix::net::UnixStream::connect(release);
                let output = status
                    .wait_with_output()
                    .expect("APPARATUS: collect boundary-crossing shipped status");
                panic!(
                    "APPARATUS: shipped status completion was first observed across its actor-liveness boundary, so this polling sample cannot attribute a PRODUCT timing verdict; stdout {}; stderr {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            break;
        }
        if observation_started >= status_deadline {
            let _ = std::os::unix::net::UnixStream::connect(release);
            let _ = status.kill();
            let output = status
                .wait_with_output()
                .expect("APPARATUS: collect wedged shipped status");
            panic!(
                "PRODUCT [FX28 status-during-write]: shipped `vox computer status` remained blocked for its source-owned {ACTOR_WITHIN:?} actor-liveness contract while the exact durable Computer write was parked; stdout {}; stderr {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = status
        .wait_with_output()
        .expect("APPARATUS: collect shipped status during held Computer write");
    assert!(
        output.status.success(),
        "PRODUCT [FX28 status-during-write]: shipped `vox computer status` failed while the exact durable Computer write was parked: stdout {}; stderr {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let during: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "PRODUCT [FX28 status-during-write]: shipped `vox computer status` returned unreadable JSON while the exact durable Computer write was parked: {error}; stdout {}; stderr {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(
        during["revision"], before_b["revision"],
        "PRODUCT [FX28 status-during-write]: shipped status exposed an uncommitted Computer revision while its durable write was parked: before {before_b}; during {during}"
    );
    println!(
        "[proof] FX-28 status-during-write: shipped `vox computer status` returned readable state while the exact durable Computer write remained parked"
    );

    // The clock belongs to the change made above. Waiting to that exported boundary stages a
    // causal refusal; it is not the verdict and does not give a wedged command permission to pass.
    std::thread::sleep(write_deadline_upper.saturating_duration_since(Instant::now()));
    println!(
        "[proof] FX-28 deadline-as-storage-failure apparatus staged: the exact Computer replacement remained parked through its original causal boundary before pre-rename release"
    );
    std::os::unix::net::UnixStream::connect(release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release the held Computer-state commit at {}: {error}",
            release.display()
        )
    });
    let commit_outcome = read_daemon_marker(
        &finished,
        db.child.id(),
        "the exact released Computer-state commit outcome",
    );
    assert!(
        commit_outcome.contains("computer state commit refused:")
            && commit_outcome.contains("causal convergence deadline"),
        "APPARATUS: the released Computer-state write did not report the staged pre-rename causal refusal: {commit_outcome}"
    );
    let after = computer(b, &["status"]);
    assert!(
        after["state"] != "quarantined"
            && !after["problem"]
                .as_str()
                .is_some_and(|problem| problem.contains("storage")),
        "PRODUCT [FX28 deadline-as-storage-failure]: the pre-rename causal refusal left the prior Computer policy intact, but shipped status reported permanent storage quarantine: {after}"
    );
    println!(
        "[proof] FX-28 deadline classification: after the expired pre-rename write was released, shipped status did not report storage quarantine (an independent reverse exchange may carry the same signed policy)"
    );

    // A newer real operator action supersedes the missed cause. Recovery must not require a
    // restart merely because the previous write's causal clock elapsed before its rename.
    let recovering = Instant::now();
    computer(a, &["personal", "alpha"]);
    let names_a: Vec<&str> = nodes_a.iter().map(|(name, _)| *name).collect();
    let names_b: Vec<&str> = nodes_b.iter().map(|(name, _)| *name).collect();
    let all: Vec<(&str, &str)> = nodes_a.iter().chain(nodes_b).copied().collect();
    loop {
        let status_a = computer(a, &["status"]);
        let status_b = computer(b, &["status"]);
        let current = status_a["state"] == "confirmed"
            && status_b["state"] == "confirmed"
            && roster_current(&status_a, &names_a)
            && roster_current(&status_b, &names_b)
            && keyrings_complete(a, nodes_a, &all).is_ok()
            && keyrings_complete(b, nodes_b, &all).is_ok();
        if current {
            break;
        }
        assert!(
            recovering.elapsed() < RETURN_WITHIN,
            "PRODUCT: a newer shipped Computer policy did not recover the causally refused prior write within {RETURN_WITHIN:?}: alpha {status_a}; beta {status_b}; peer {a_id}\n{}\n{}",
            da.said(),
            db.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    println!(
        "[proof] a newer shipped policy change converged both computers after the causally refused write, without restarting either daemon"
    );
}

/// **A change made on one computer shows on both** (ADR-038 FX-28; #1020). `new_node`, already
/// made on the changer's account and listed in its nodes, is attached there. Within
/// [`CHANGE_SHOWN_WITHIN`] of the attach being asked, the changer's `vox computer status` lists
/// every node of its own with a binding derived at the policy revision the change made, and
/// every node there trusts every node of both computers. Within the same
/// [`CHANGE_SHOWN_WITHIN`] clock, begun before the attach command, the other's status lists the new node under the changer's
/// computer with every binding of its own derived at its new revision, and every node there
/// trusts every node of both computers. Then both computers confirm each other again.
fn change_shows_on_both(
    (changer, changer_daemon, here): (&Account, &Daemon, &[(&str, &str)]),
    (other, other_daemon, there): (&Account, &Daemon, &[(&str, &str)]),
    new_node: &str,
    stopped_reader_answered: Option<&Path>,
) {
    let changer_id = computer_id(changer);
    let other_id = computer_id(other);
    let all: Vec<(&str, &str)> = here.iter().chain(there).copied().collect();
    let names_here: Vec<&str> = here.iter().map(|(n, _)| *n).collect();
    let names_there: Vec<&str> = there.iter().map(|(n, _)| *n).collect();
    let mut stopped_reader_staged = stopped_reader_answered.is_none();
    // The clock starts with the command a person types, not when it returns.
    let attached = Instant::now();
    let (ok, out, err) = changer.run(
        &["node", "attach", new_node, "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        ok,
        "APPARATUS: attach {new_node} on {}'s computer: {out}{err}\nactor log:\n{}\ndaemon transcript:\n{}",
        names_here[0],
        changer.log(),
        changer_daemon.said(),
    );
    // On the daemon where the change was made. The clock is read after each status/trust look,
    // and a success seen past the bound is as red as none.
    let shown_here = loop {
        let status = computer(changer, &["status"]);
        let keyrings = keyrings_complete(changer, here, &all);
        let shown = roster_current(&status, &names_here) && keyrings.is_ok();
        let elapsed = attached.elapsed();
        if !stopped_reader_staged && stopped_reader_answered.is_some_and(std::path::Path::is_file) {
            println!(
                "[proof] FX-28 stopped-reader apparatus staged: every bounded management slot reached an unread reply"
            );
            stopped_reader_staged = true;
        }
        if shown && elapsed <= CHANGE_SHOWN_WITHIN {
            break status;
        }
        assert!(
            elapsed < CHANGE_SHOWN_WITHIN || stopped_reader_staged,
            "APPARATUS: the answering shipped daemon did not reach an unread reply in every bounded management slot before the change verdict"
        );
        assert!(
            !shown && elapsed < CHANGE_SHOWN_WITHIN,
            "PRODUCT: {CHANGE_SHOWN_WITHIN:?} after `vox node attach {new_node}` was asked of {}'s \
             computer, `vox computer status` there did not show the change applied in time \
             (ADR-038 FX-28, #1020; shown {shown} when looked at after {elapsed:?}): it should \
             list {names_here:?} with bindings derived at its policy revision, and every node \
             there should trust every node of both computers; status: revision {} nodes {}; \
             keyrings: {}\nits daemon said: {}",
            names_here[0],
            status["revision"],
            status["nodes"],
            keyrings.err().unwrap_or_else(|| "complete".into()),
            changer_daemon.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let revision_here = shown_here["revision"].as_u64().unwrap_or(0);
    println!(
        "[proof] {:?} after `vox node attach {new_node}` was asked, {}'s computer lists {names_here:?} with every binding derived at policy revision {revision_here} and every keyring complete",
        attached.elapsed(),
        names_here[0]
    );
    // Either a started exchange or a reply to the peer's exchange can carry this daemon's
    // revision. An inbound reply can supersede the outbound flight, so requiring only a started
    // exchange would reject an applied change. The other daemon must still show the result within
    // the same clock begun before attach; observing an exchange cannot reset that clock.
    loop {
        let toward = application_toward(changer, &other_id);
        let carried = ["last_started_exchange", "last_answered_exchange"]
            .iter()
            .any(|kind| {
                toward[*kind]["sent_revision"]
                    .as_u64()
                    .is_some_and(|revision| revision >= revision_here)
            });
        let status = computer(other, &["status"]);
        let names_it = status["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|n| n["name"] == new_node && n["computer"] == changer_id.as_str());
        let keyrings = keyrings_complete(other, there, &all);
        let shown =
            carried && names_it && roster_current(&status, &names_there) && keyrings.is_ok();
        let elapsed = attached.elapsed();
        if !stopped_reader_staged && stopped_reader_answered.is_some_and(std::path::Path::is_file) {
            println!(
                "[proof] FX-28 stopped-reader apparatus staged: every bounded management slot reached an unread reply"
            );
            stopped_reader_staged = true;
        }
        if shown && elapsed <= CHANGE_SHOWN_WITHIN {
            println!(
                "[proof] {new_node} shown applied on {}'s computer {elapsed:?} after the attach was asked; shipped status names revision {revision_here} carried (bound {CHANGE_SHOWN_WITHIN:?})",
                names_there[0]
            );
            break;
        }
        assert!(
            elapsed < CHANGE_SHOWN_WITHIN || stopped_reader_staged,
            "APPARATUS: the answering shipped daemon did not reach an unread reply in every bounded management slot before the change verdict"
        );
        assert!(
            !shown && elapsed < CHANGE_SHOWN_WITHIN,
            "{}: {CHANGE_SHOWN_WITHIN:?} after `vox node attach {new_node}` was asked, {}'s \
             daemon had not both carried revision {revision_here} to {} and applied it there \
             (ADR-038 FX-28, #1020; shown {shown} after {elapsed:?}): carried {carried}; remote \
             names node {names_it}; remote bindings current {}; keyrings {}; exchange {}; remote \
             nodes {}\nchanger daemon: {}\nremote daemon: {}",
            if new_node == "gamma" {
                "PRODUCT [FX28 stopped-reader-write]"
            } else {
                "PRODUCT"
            },
            names_here[0],
            names_there[0],
            roster_current(&status, &names_there),
            keyrings.err().unwrap_or_else(|| "complete".into()),
            toward,
            status["nodes"],
            changer_daemon.said(),
            other_daemon.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    // Both confirm each other again: the other's receipt for the new state comes back.
    loop {
        let here_state = computer(changer, &["status"])["state"].clone();
        let there_state = computer(other, &["status"])["state"].clone();
        if !stopped_reader_staged && stopped_reader_answered.is_some_and(std::path::Path::is_file) {
            println!(
                "[proof] FX-28 stopped-reader apparatus staged: every bounded management slot reached an unread reply"
            );
            stopped_reader_staged = true;
        }
        if here_state == "confirmed" && there_state == "confirmed" {
            break;
        }
        assert!(
            attached.elapsed() < RETURN_WITHIN || stopped_reader_staged,
            "APPARATUS: the answering shipped daemon did not reach an unread reply in every bounded management slot before the confirmation verdict"
        );
        assert!(
            attached.elapsed() < RETURN_WITHIN,
            "PRODUCT: {RETURN_WITHIN:?} after `vox node attach {new_node}` was asked on {}'s \
             computer, the pair was still not confirmed: {}'s {here_state}, {}'s {there_state}\n{}\n{}",
            names_here[0],
            names_here[0],
            names_there[0],
            changer_daemon.said(),
            other_daemon.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    if !stopped_reader_staged && stopped_reader_answered.is_some_and(std::path::Path::is_file) {
        println!(
            "[proof] FX-28 stopped-reader apparatus staged: every bounded management slot reached an unread reply"
        );
        stopped_reader_staged = true;
    }
    assert!(
        stopped_reader_staged,
        "APPARATUS: the answering shipped daemon did not observe one unread error response in every bounded management slot"
    );
}

/// A UDP port nothing holds right now, for a daemon to listen on for the whole proof.
fn free_v6_udp_port() -> u16 {
    std::net::UdpSocket::bind("[::1]:0")
        .and_then(|socket| socket.local_addr())
        .map(|addr| addr.port())
        .unwrap_or_else(|e| panic!("APPARATUS: no free UDP port on [::1]: {e}"))
}

/// **A restart derives nothing across unsynchronized host clocks** (ADR-038 FX-28; #1020): with
/// nothing changed, beta's daemon is stopped and started again on the same port with its Unix
/// clock one hour ahead, its attached nodes come back Ready, and its `vox computer status` shows
/// every binding at the same policy revision and the same derived
/// moment as before the restart: the record survived, and nothing was derived again. Both
/// computers confirm each other again (staging). Returns beta's new daemon.
struct RestartComputerSide<'a> {
    account: &'a Account,
    daemon: Daemon,
    nodes: &'a [(&'a str, &'a str)],
    listen: &'a str,
    hold_spec: &'a str,
    reply_spec: &'a str,
    state_commit_spec: &'a str,
    stale_pause_spec: &'a str,
    stale_post_spec: &'a str,
    stale_create_spec: &'a str,
    stale_join_spec: &'a str,
    stopped_reader_answered: &'a str,
}

/// Ask a real running node's board, as test-side apparatus, whether it still exposes both of one
/// member's join records. The verdict is always made from shipped command output or this remote
/// board; no local store or actor value is inspected.
fn remote_board_serves_member(
    rt: &hostile::Rt,
    address: std::net::SocketAddr,
    board: vox_core::hash::Digest32,
    room: vox_core::hash::Digest32,
    member: vox_core::hash::Digest32,
) -> (bool, bool) {
    use vox_core::nat::service::{RecordKinds, RendezvousClient};

    let reader = hostile::stranger(0xC7);
    rt.block_on(async {
        let (_endpoint, connection) = hostile::connect(&reader, address, board).await;
        let mut client = RendezvousClient::open(&connection)
            .await
            .expect("APPARATUS: open the real responder's board stream");
        let records = client
            .get(&room, 0, RecordKinds::ALL)
            .await
            .expect("APPARATUS: read the real responder's board");
        client.finish();
        (
            records.members.iter().any(|r| r.author_id == member),
            records.bundles.iter().any(|r| r.author_id == member),
        )
    })
}
/// FX-64: a direct responder no longer has anchor authority after the sole shared room is left.
/// The former host's real identity is used by a test-side peer to introduce an unrelated origin.
#[test]
#[ignore = "real daemons and production Argon2id; run in release with test-knobs"]
fn a_former_direct_responder_cannot_introduce_a_stranger() {
    use vox_core::node::circuitstream::CircuitFrame;
    use vox_core::transport::framing::{read_frame_within, write_frame};
    use vox_core::transport::streams::{open_typed, StreamKind};

    watchdog::arm();
    test_knobs::require(&["VOX_TEST_ADVERTISE"]);
    let host = Account::new();
    let guest = Account::new();
    host.make_node("host");
    let guest_id = guest.make_node("guest");
    let host_listen = format!("[::1]:{}", free_v6_udp_port());
    let guest_listen = format!("[::1]:{}", free_v6_udp_port());
    let mut host_daemon = Daemon::start(
        &host,
        &["--node", "host"],
        &[
            ("VOX_LISTEN", &host_listen),
            ("VOX_TEST_ADVERTISE", &host_listen),
        ],
    );
    host_daemon.expect_apparatus_event("host Ready", |line| line.contains("host is Ready"));
    let mut guest_daemon = Daemon::start(
        &guest,
        &["--node", "guest"],
        &[("VOX_LISTEN", &guest_listen)],
    );
    guest_daemon.expect_apparatus_event("guest Ready", |line| line.contains("guest is Ready"));
    let room = make_room(&host, "host");
    let (ok, link, err) = host.run(&["room", "link", &room, "--node", "host"], "");
    assert!(ok, "PRODUCT (staging): direct room link: {link}{err}");
    let (ok, out, err) = guest.run(
        &[
            "room",
            "join",
            "--node",
            "guest",
            "--passphrase-file",
            "-",
            link.trim(),
        ],
        ROOM_PASS,
    );
    assert!(ok, "PRODUCT (staging): direct join: {out}{err}");
    let (ok, out, err) = guest.run(&["room", "leave", "--node", "guest", &room], "");
    assert!(
        ok,
        "PRODUCT (staging): leave the sole shared room: {out}{err}"
    );
    let (ok, list, err) = guest.run(&["room", "list", "--node", "guest"], "");
    assert!(
        ok && !list.contains(&room),
        "PRODUCT (staging): guest still holds the room: {list}{err}"
    );
    host_daemon.stop();
    let signer = hostile::member_signer(&host.data);
    let guest_id = vox_core::node::link::b32_decode(&guest_id, "guest fingerprint")
        .expect("APPARATUS: guest fingerprint");
    let rt = hostile::Rt::new();
    let answer = rt.block_on(async {
        let (_endpoint, conn) = hostile::connect(
            &signer,
            guest_listen
                .parse()
                .expect("APPARATUS: guest listen address"),
            guest_id,
        )
        .await;
        let (mut send, mut recv) = open_typed(&conn, StreamKind::Circuit)
            .await
            .expect("APPARATUS: open circuit stream");
        write_frame(
            &mut send,
            &CircuitFrame::Incoming {
                peer: [0x71; 32],
                origin: [[0; 16]; 3],
            }
            .to_bytes(),
        )
        .await
        .expect("APPARATUS: send circuit introduction");
        read_frame_within(&mut recv, 256, Duration::from_secs(10)).await
    });
    let refused = match &answer {
        Ok(Some(frame)) => matches!(
            CircuitFrame::from_bytes(frame),
            Ok(CircuitFrame::Refused {
                reason: vox_core::node::circuitstream::CircuitRefusal::NotAuthorized
            })
        ),
        Err(vox_core::error::Error::PeerRefused(
            vox_core::wire::WireError::AuthenticatorInvalid,
        )) => true,
        _ => false,
    };
    assert!(refused, "PRODUCT: the former direct responder did not receive a coded refusal when introducing a stranger: {answer:?}");
    println!("[proof] the former direct responder's stranger introduction was refused");
}

/// FX-64: the responder is a scoped anchor for a different room already held by the joiner.
#[test]
#[ignore = "real daemons and production Argon2id; run in release with test-knobs"]
fn a_direct_responder_that_is_another_rooms_anchor_receives_publication() {
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_ADVERTISE", "VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD"]);
    let host = Account::new();
    let guest = Account::new();
    let host_id = host.make_node("host");
    let guest_id = guest.make_node("guest");
    let host_port = free_v6_udp_port();
    let host_listen = format!("[::1]:{host_port}");
    let guest_listen = format!("[::1]:{}", free_v6_udp_port());
    let arm = guest.data.join("overlap-arm");
    let engaged = guest.data.join("overlap-engaged");
    let release = guest.data.join("overlap-release.sock");
    let hold = format!(
        "guest\t{}\t{}\t{}",
        arm.display(),
        engaged.display(),
        release.display()
    );
    let mut hd = Daemon::start(
        &host,
        &["--node", "host"],
        &[
            ("VOX_LISTEN", &host_listen),
            ("VOX_TEST_ADVERTISE", &host_listen),
        ],
    );
    hd.expect_apparatus_event("host Ready", |line| line.contains("host is Ready"));
    let mut gd = Daemon::start(
        &guest,
        &["--node", "guest"],
        &[
            ("VOX_LISTEN", &guest_listen),
            ("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD", &hold),
        ],
    );
    gd.expect_apparatus_event("guest Ready", |line| line.contains("guest is Ready"));
    let scope = make_room(&guest, "guest");
    let spec = format!("{host_id}@/ip6/::1/udp/{host_port}");
    let (ok, out, err) = guest.run(
        &["room", "anchors", "--node", "guest", &scope, "add", &spec],
        "",
    );
    assert!(
        ok,
        "PRODUCT (staging): install the other room's signed anchor: {out}{err}"
    );
    let (ok, anchors, err) = guest.run(&["anchor", "list", "--json"], "");
    assert!(
        ok && anchors.contains(&host_id) && anchors.contains(&scope),
        "PRODUCT (staging): the other room did not expose its signed anchor: {anchors}{err}"
    );
    let room = make_room(&host, "host");
    let (ok, link, err) = host.run(&["room", "link", &room, "--node", "host"], "");
    assert!(ok, "PRODUCT (staging): direct room link: {link}{err}");
    assert!(
        link.contains(&format!("m={host_id}")),
        "PRODUCT (staging): the joining link does not name the responder as a direct member: {link}"
    );
    let room_id = vox_core::node::link::b32_decode(
        link.trim()
            .strip_prefix("vox://")
            .and_then(|s| s.get(..52))
            .expect("APPARATUS: full room in link"),
        "room",
    )
    .expect("APPARATUS: valid room id");
    let host_id = vox_core::node::link::b32_decode(&host_id, "host").expect("APPARATUS: host id");
    let guest_id =
        vox_core::node::link::b32_decode(&guest_id, "guest").expect("APPARATUS: guest id");
    std::fs::write(&arm, b"hold after direct publication\n").expect("APPARATUS: arm join hold");
    let mut join = guest
        .cmd(&[
            "room",
            "join",
            "--node",
            "guest",
            "--passphrase-file",
            "-",
            link.trim(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start direct join");
    join.stdin
        .take()
        .expect("APPARATUS: join stdin")
        .write_all(ROOM_PASS.as_bytes())
        .expect("APPARATUS: send room passphrase");
    wait_for_command_marker(
        &engaged,
        &mut join,
        gd.child.id(),
        Instant::now() + RETURN_WITHIN,
        "direct join's publication hold",
    );
    let rt = hostile::Rt::new();
    let deadline = Instant::now() + RETURN_WITHIN;
    loop {
        let exposed = remote_board_serves_member(
            &rt,
            host_listen.parse().expect("APPARATUS: host address"),
            host_id,
            room_id,
            guest_id,
        );
        if exposed == (true, true) {
            break;
        }
        assert!(Instant::now() < deadline,
            "PRODUCT: the direct responder which is another room's anchor did not serve the joiner's member and bundle records: {exposed:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::os::unix::net::UnixStream::connect(&release).expect("APPARATUS: release held join");
    let joined = join
        .wait_with_output()
        .expect("APPARATUS: collect joined command");
    assert!(
        joined.status.success(),
        "PRODUCT (staging): held join failed: {joined:?}"
    );
    println!("[proof] the direct responder that is another room's anchor serves the join records");
}

fn remote_board_serves_prejoin(
    rt: &hostile::Rt,
    address: std::net::SocketAddr,
    board: vox_core::hash::Digest32,
    room: vox_core::hash::Digest32,
    member: vox_core::hash::Digest32,
) -> bool {
    use vox_core::nat::service::{RecordKinds, RendezvousClient};
    let reader = hostile::stranger(0xC7);
    rt.block_on(async {
        let (_endpoint, connection) = hostile::connect(&reader, address, board).await;
        let mut client = RendezvousClient::open(&connection)
            .await
            .expect("APPARATUS: open the responder's board");
        let records = client
            .get(&room, 0, RecordKinds::ALL)
            .await
            .expect("APPARATUS: read the responder's board");
        client.finish();
        records
            .prejoins
            .iter()
            .any(|record| record.asserted_id() == member)
    })
}

/// A held, already-published join owns the physical reader until its outcome is durable.
/// A policy replacement on the other computer must wait for that reader, then converge.
#[allow(clippy::too_many_arguments)]
fn held_join_serializes_with_policy(
    (a, da): (&Account, &Daemon),
    side: RestartComputerSide<'_>,
    join_arm: &Path,
    join_engaged: &Path,
    join_release: &Path,
) -> Daemon {
    let RestartComputerSide {
        account: b,
        daemon: db,
        nodes: nodes_b,
        listen: listen_b,
        hold_spec,
        reply_spec,
        state_commit_spec,
        stale_pause_spec,
        stale_post_spec,
        stale_create_spec,
        stale_join_spec,
        stopped_reader_answered,
    } = side;
    let c = Account::new();
    let host = c.make_node("host");
    let listen_c = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let board_forward = port_forward::PortForward::start(
        listen_c
            .parse()
            .expect("APPARATUS: constructed hidden board address"),
        true,
    );
    let board_address = board_forward.public;
    let advertised_c = board_address.to_string();
    let board_id = vox_core::node::link::b32_decode(&host, "host fingerprint")
        .expect("APPARATUS: host printed its full fingerprint");
    let member_id = vox_core::node::link::b32_decode(
        nodes_b
            .iter()
            .find_map(|(name, id)| (*name == "delta").then_some(*id))
            .expect("APPARATUS: delta is among beta's attached nodes"),
        "delta fingerprint",
    )
    .expect("APPARATUS: delta printed its full fingerprint");
    let mut dc = Daemon::start(
        &c,
        &["--node", "host"],
        &[
            ("VOX_LISTEN", &listen_c),
            ("VOX_TEST_ADVERTISE", &advertised_c),
            ("VOX_TEST_CLOCK_STEP_MS", REMOTE_CLOCK_SKEW_MS),
        ],
    );
    dc.expect_apparatus_event("node host is Ready", |line| line.contains("host is Ready"));
    let room = make_room(&c, "host");
    let (linked, link, link_error) = c.run(&["room", "link", &room, "--node", "host"], "");
    assert!(
        linked,
        "APPARATUS: host did not mint the direct room link: {link}{link_error}"
    );
    let link = link.trim().to_owned();
    let full_room = link
        .strip_prefix("vox://")
        .and_then(|rest| rest.get(..52))
        .unwrap_or_else(|| panic!("APPARATUS: host printed no full room id in {link:?}"));
    let room_id = vox_core::node::link::b32_decode(full_room, "room fingerprint")
        .expect("APPARATUS: host printed a full room id");

    std::fs::write(join_arm, b"hold delta after its board records land\n")
        .expect("APPARATUS: arm the stale join publication hold");
    let mut join = b
        .cmd(&[
            "room",
            "join",
            "--node",
            "delta",
            "--passphrase-file",
            "-",
            &link,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the shipped held room join");
    join.stdin
        .take()
        .expect("APPARATUS: held room join stdin")
        .write_all(ROOM_PASS.as_bytes())
        .expect("APPARATUS: give the held room join its passphrase");
    wait_for_command_marker(
        join_engaged,
        &mut join,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "delta's completed join after its real board publication was queued",
    );
    let rt = hostile::Rt::new();
    let accepted_by = Instant::now() + RETURN_WITHIN;
    let direct_publication = std::env::var("VOX_PROOF_STEP").as_deref() == Ok("direct-publication");
    loop {
        let exposed = remote_board_serves_member(&rt, board_address, board_id, room_id, member_id);
        if exposed == (true, true) {
            break;
        }
        assert!(
            Instant::now() < accepted_by,
            "{}: the responder's real board never accepted both delta join records; member {}, bundle {}",
            if direct_publication { "PRODUCT" } else { "PRODUCT (staging)" },
            exposed.0,
            exposed.1
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    if direct_publication {
        println!(
            "[proof] the directly reached member's board serves delta's member and bundle records"
        );
        std::os::unix::net::UnixStream::connect(join_release)
            .expect("APPARATUS: release delta's held join");
        let joined = join
            .wait_with_output()
            .expect("APPARATUS: collect delta's released join");
        assert!(
            joined.status.success(),
            "PRODUCT: delta's direct join failed after publication: stdout {}; stderr {}",
            String::from_utf8_lossy(&joined.stdout),
            String::from_utf8_lossy(&joined.stderr)
        );
        return db;
    }

    let before = computer(b, &["status"])["revision"].as_u64().unwrap_or(0);
    computer(a, &["personal", "gamma"]);
    let changed_revision = computer(a, &["status"])["revision"]
        .as_u64()
        .expect("PRODUCT: alpha status names no policy revision");
    let beta_id = computer_id(b);
    let writer_marker = join_engaged.with_extension("writer");
    assert!(
        wait_until(RETURN_WITHIN, || writer_marker.is_file()),
        "APPARATUS: beta did not reach the publication writer fence for the policy change\n{}\n{}",
        da.said(),
        db.said()
    );
    println!("[proof] FX-28 join-writer-fence apparatus staged: the held join's policy replacement reached the publication writer");
    let observation_end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < observation_end {
        let status = computer(b, &["status"]);
        assert!(
            status["revision"].as_u64() == Some(before),
            "PRODUCT [FX28 join-writer-fence]: beta replaced policy while delta's published join was held: before {before}, status {status}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::os::unix::net::UnixStream::connect(join_release)
        .expect("APPARATUS: release delta's held join");
    let joined = join
        .wait_with_output()
        .expect("APPARATUS: collect delta's released join");
    assert!(
        joined.status.success(),
        "PRODUCT [FX28 join-writer-fence]: delta's published join failed after release: stdout {}; stderr {}",
        String::from_utf8_lossy(&joined.stdout),
        String::from_utf8_lossy(&joined.stderr)
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(b, &["status"]);
            let gamma_personal = status["nodes"].as_array().into_iter().flatten()
                .any(|node| node["name"] == "gamma" && node["personal"] == true);
            let exchange = application_toward(a, &beta_id);
            let carried = ["last_started_exchange", "last_answered_exchange"].iter().any(|kind|
                exchange[*kind]["sent_revision"].as_u64().is_some_and(|revision| revision >= changed_revision));
            status["revision"].as_u64().is_some_and(|revision| revision > before)
                && gamma_personal && carried && roster_current(&status, &["beta", "delta"])
        }),
        "PRODUCT [FX28 join-writer-fence]: beta did not converge after the published join completed: {}",
        computer(b, &["status"])
    );
    computer(a, &["personal", "alpha"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let a_status = computer(a, &["status"]);
            let b_status = computer(b, &["status"]);
            let alpha_personal = b_status["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|node| node["name"] == "alpha" && node["personal"] == true);
            alpha_personal
                && roster_current(&a_status, &["alpha", "gamma"])
                && roster_current(&b_status, &["beta", "delta"])
        }),
        "APPARATUS: both Computers did not settle after the held join phase"
    );
    // The answering member removes its prejoin on admission. Use a separate real board so
    // the original prejoin remains observable through the later pre-lease refusal.
    let anchor = Account::new();
    let anchor_out = anchor.data.with_extension("anchor.out");
    let anchor_file = std::fs::File::create(&anchor_out).expect("APPARATUS: anchor transcript");
    let started = Instant::now();
    let anchor_child = anchor
        .cmd(&["node", "--listen", "127.0.0.1:0", "--serve", "anyone"])
        .env("VOX_TEST_CLOCK_STEP_MS", REMOTE_CLOCK_SKEW_MS)
        .stdin(Stdio::null())
        .stdout(
            anchor_file
                .try_clone()
                .expect("APPARATUS: clone anchor transcript"),
        )
        .stderr(anchor_file)
        .spawn()
        .expect("APPARATUS: start rollback board");
    let mut anchor_daemon = Daemon {
        child: anchor_child,
        out: anchor_out,
        started,
    };
    anchor_daemon.expect_apparatus_event("rollback board address", |line| {
        line.contains('@') && line.contains("/udp/")
    });
    let transcript = anchor_daemon.said();
    let anchor_spec = transcript
        .lines()
        .map(str::trim)
        .find(|line| line.contains('@') && line.contains("/udp/"))
        .expect("APPARATUS: rollback board printed no address");
    let (anchor_fp, address) = anchor_spec
        .split_once('@')
        .expect("APPARATUS: rollback board identity");
    let anchor_port = address
        .rsplit('/')
        .next()
        .expect("APPARATUS: rollback board port");
    let anchor_inside: std::net::SocketAddr = format!("127.0.0.1:{anchor_port}")
        .parse()
        .expect("APPARATUS: rollback board socket address");
    let rollback_forward = port_forward::PortForward::start(anchor_inside, true);
    let anchor_address = rollback_forward.public;
    let anchor_id = vox_core::node::link::b32_decode(anchor_fp, "anchor fingerprint")
        .expect("APPARATUS: rollback board fingerprint");
    let rollback_host = Account::new();
    rollback_host.make_node("rollback-host");
    let rollback_listen = format!("127.0.0.1:{}", port_forward::free_v4_udp_port());
    let responder_forward = port_forward::PortForward::start(
        rollback_listen
            .parse()
            .expect("APPARATUS: rollback responder address"),
        true,
    );
    let responder_advertised = responder_forward.public.to_string();
    let mut rollback_daemon = Daemon::start(
        &rollback_host,
        &["--node", "rollback-host", "--anchor", anchor_spec],
        &[
            ("VOX_LISTEN", &rollback_listen),
            ("VOX_TEST_ADVERTISE", &responder_advertised),
            ("VOX_TEST_CLOCK_STEP_MS", REMOTE_CLOCK_SKEW_MS),
        ],
    );
    rollback_daemon.expect_apparatus_event("rollback host Ready", |line| {
        line.contains("rollback-host is Ready")
    });
    let rollback_name = make_room(&rollback_host, "rollback-host");
    let (added, output, error) = rollback_host.run(
        &[
            "room",
            "anchors",
            &rollback_name,
            "--node",
            "rollback-host",
            "add",
            anchor_spec,
        ],
        "",
    );
    assert!(
        added,
        "APPARATUS: add the real rollback board to the room: {output}{error}"
    );
    let (linked, link, err) = rollback_host.run(
        &["room", "link", &rollback_name, "--node", "rollback-host"],
        "",
    );
    assert!(linked, "APPARATUS: link rollback room: {link}{err}");
    // A valid invite may name only the anchor and its pinned responder. Removing the direct
    // member route exercises the real anchor path instead of racing the preferred direct route.
    let mut anchor_link = vox_core::node::link::InviteLink::parse(link.trim())
        .expect("APPARATUS: parse the shipped rollback invite");
    anchor_link.anchors.retain(|route| route.id == anchor_id);
    anchor_link.members.clear();
    assert!(
        !anchor_link.anchors.is_empty(),
        "APPARATUS: shipped invite did not name the rollback board"
    );
    anchor_link.anchors = vec![vox_core::node::link::parse_anchor_spec(&format!(
        "{anchor_fp}@/ip6/::1/udp/{}",
        anchor_address.port()
    ))
    .expect("APPARATUS: route the real rollback board through its forward")];
    let link = anchor_link.to_url();
    let full_room = link
        .strip_prefix("vox://")
        .and_then(|rest| rest.get(..52))
        .expect("APPARATUS: rollback link has no full room fingerprint");
    let rollback_room = vox_core::node::link::b32_decode(full_room, "room fingerprint")
        .expect("APPARATUS: rollback link has an invalid room fingerprint");
    std::fs::write(join_arm, b"hold join before publication lease\n")
        .expect("APPARATUS: arm the pre-lease join hold");
    let mut joining = b
        .cmd(&[
            "room",
            "join",
            "--node",
            "delta",
            "--passphrase-file",
            "-",
            &link,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the pre-lease join");
    joining
        .stdin
        .take()
        .expect("APPARATUS: pre-lease join stdin")
        .write_all(ROOM_PASS.as_bytes())
        .expect("APPARATUS: supply the pre-lease join passphrase");
    wait_for_command_marker(
        join_engaged,
        &mut joining,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "the exact join before publication lease acquisition",
    );
    assert_eq!(
        std::fs::read_to_string(join_engaged).expect("APPARATUS: read pre-lease join marker"),
        full_room,
        "APPARATUS: pre-lease marker named a different join"
    );
    assert!(
        remote_board_serves_prejoin(&rt, anchor_address, anchor_id, rollback_room, member_id),
        "APPARATUS: the separate real board did not retain delta's prejoin at the pre-lease boundary"
    );
    let before = computer(b, &["status"])["revision"].as_u64().unwrap_or(0);
    computer(a, &["personal", "gamma"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(b, &["status"]);
            status["revision"]
                .as_u64()
                .is_some_and(|revision| revision > before)
                && status["nodes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|node| node["name"] == "gamma" && node["personal"] == true)
        }),
        "APPARATUS: beta policy did not move while the exact pre-lease join was held"
    );
    println!("[proof] FX-28 stale-join-authority apparatus staged: the exact pre-lease join has a real board prejoin and beta's policy moved");
    rollback_forward.close();
    std::os::unix::net::UnixStream::connect(join_release)
        .expect("APPARATUS: release the pre-lease join");
    let refused = joining
        .wait_with_output()
        .expect("APPARATUS: collect the pre-lease join");
    // The room accepted delta before beta's computer policy moved, so the join is kept, not
    // undone (ADR-049 N2: an accepted join is a durable obligation the node resumes and refuses
    // to purge; `retain_accepted_join_native`, `actor.rs`; `metadata_save.rs` "accepted join
    // remains pending"). Nothing was published under the stale authority, and the person is told
    // to retry; the retry, under the current policy, completes the join.
    let refused_said = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        !refused.status.success()
            && refused_said
                .contains("the room accepted this node, but local completion is pending")
            && refused_said.contains("retry the same join"),
        "PRODUCT [FX28 stale-join-authority]: a join the room accepted before computer trust \
         changed was not kept as pending with the retry named: stdout {}; stderr {refused_said}",
        String::from_utf8_lossy(&refused.stdout)
    );
    rollback_forward.open_and_verify();
    let (retried, out, err) = b.run(
        &[
            "room",
            "join",
            "--node",
            "delta",
            "--passphrase-file",
            "-",
            &link,
        ],
        ROOM_PASS,
    );
    let (listed, rooms, list_error) = b.run(&["room", "list", "--node", "delta"], "");
    assert!(
        retried && listed && rooms.contains(&full_room[..12]),
        "PRODUCT [FX28 stale-join-authority]: the retried join of the kept admission, under the \
         current computer policy, did not complete: join {retried}: {out}{err}; delta lists \
         {rooms}{list_error}"
    );
    println!(
        "[proof] FX-28 stale-join-authority: the accepted join was kept as pending ({}), and the \
         retry under the current policy completed it",
        refused_said.trim()
    );
    let _before_restart = db.stop();
    let rotate_after_post_spec = b
        .data
        .join(FX28_ROTATE_AFTER_POST_ARM)
        .to_string_lossy()
        .into_owned();
    let restarted = Instant::now();
    let mut db = Daemon::start(
        b,
        &["--node", "beta"],
        &[
            ("VOX_LISTEN", listen_b),
            ("VOX_TEST_CLOCK_STEP_MS", REMOTE_CLOCK_SKEW_MS),
            ("VOX_TEST_HOLD_COMPUTER_POLICY", hold_spec),
            ("VOX_TEST_HOLD_COMPUTER_POLICY_REPLY", reply_spec),
            ("VOX_TEST_HOLD_COMPUTER_STATE_COMMIT", state_commit_spec),
            ("VOX_TEST_HOLD_ROOM_PAUSE_PUBLICATION", stale_pause_spec),
            ("VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION", stale_post_spec),
            ("VOX_TEST_HOLD_ROOM_CREATE_PUBLICATION", stale_create_spec),
            ("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD", stale_join_spec),
            ("VOX_TEST_FX28_ROTATE_AFTER_POST", &rotate_after_post_spec),
            (
                "VOX_TEST_FX28_STOPPED_READER_ANSWERED_FILE",
                stopped_reader_answered,
            ),
        ],
    );
    for (name, _) in nodes_b {
        let ready = format!("{name} is Ready");
        db.expect_event_until(
            restarted + RETURN_WITHIN,
            &format!("node {name} is Ready after rollback restart"),
            |line| line.contains(&ready),
        );
    }
    let (listed, rooms, list_error) = b.run(&["room", "list", "--node", "delta"], "");
    assert!(
        listed && rooms.contains(&full_room[..12]),
        "PRODUCT [FX28 stale-join-authority]: delta no longer lists the room it joined after \
         beta restarted: {rooms}{list_error}"
    );
    computer(a, &["personal", "alpha"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let a_status = computer(a, &["status"]);
            let status = computer(b, &["status"]);
            status["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|node| node["name"] == "alpha" && node["personal"] == true)
                && roster_current(&a_status, &["alpha", "gamma"])
                && roster_current(&status, &["beta", "delta"])
                && [&a_status, &status].iter().all(|snapshot| {
                    snapshot["state"] == "confirmed"
                        && snapshot["applications"]
                            .as_array()
                            .is_some_and(|applications| {
                                applications.iter().all(|application| {
                                    application["confirmed"] == true
                                        && application["exchange_in_flight"] == false
                                })
                            })
                })
        }),
        "APPARATUS: Computers did not settle after the pre-lease join"
    );
    db
}

fn a_restart_derives_nothing(
    (a, da): (&Account, &Daemon),
    side: RestartComputerSide<'_>,
) -> Daemon {
    let RestartComputerSide {
        account: b,
        daemon: db,
        nodes: nodes_b,
        listen: listen_b,
        hold_spec,
        reply_spec,
        state_commit_spec,
        stale_pause_spec,
        stale_post_spec,
        stale_create_spec,
        stale_join_spec,
        stopped_reader_answered,
    } = side;
    let names_b: Vec<&str> = nodes_b.iter().map(|(n, _)| *n).collect();
    let before = bindings_shown(&computer(b, &["status"]));
    assert!(
        roster_current(&computer(b, &["status"]), &names_b),
        "APPARATUS: before the restart beta's bindings are not all current: {before:?}"
    );
    let _stopped_said = db.stop();
    let rotate_after_post_spec = b
        .data
        .join(FX28_ROTATE_AFTER_POST_ARM)
        .to_string_lossy()
        .into_owned();
    let restarted = Instant::now();
    let mut db = Daemon::start(
        b,
        &["--node", "beta"],
        &[
            ("VOX_LISTEN", listen_b),
            ("VOX_TEST_CLOCK_STEP_MS", REMOTE_CLOCK_SKEW_MS),
            ("VOX_TEST_HOLD_COMPUTER_POLICY", hold_spec),
            ("VOX_TEST_HOLD_COMPUTER_POLICY_REPLY", reply_spec),
            ("VOX_TEST_HOLD_COMPUTER_STATE_COMMIT", state_commit_spec),
            ("VOX_TEST_HOLD_ROOM_PAUSE_PUBLICATION", stale_pause_spec),
            ("VOX_TEST_HOLD_TEXT_APPEND_PUBLICATION", stale_post_spec),
            ("VOX_TEST_HOLD_ROOM_CREATE_PUBLICATION", stale_create_spec),
            ("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD", stale_join_spec),
            ("VOX_TEST_FX28_ROTATE_AFTER_POST", &rotate_after_post_spec),
            (
                "VOX_TEST_FX28_STOPPED_READER_ANSWERED_FILE",
                stopped_reader_answered,
            ),
        ],
    );
    for name in &names_b {
        let ready = format!("{name} is Ready");
        db.expect_event_until(
            restarted + RETURN_WITHIN,
            &format!("node {name} is Ready after restart"),
            |line| line.contains(&ready),
        );
    }
    let after = bindings_shown(&computer(b, &["status"]));
    assert!(
        restarted.elapsed() <= RETURN_WITHIN,
        "PRODUCT: {RETURN_WITHIN:?} after beta's daemon restart was triggered, its Ready nodes \
         and shipped computer status had still not exposed the unchanged durable bindings: \
         before {before:?}; after {after:?}; daemon {}",
        db.said()
    );
    assert!(
        after == before,
        "PRODUCT: a restart of beta's daemon with nothing changed derived a binding again, or lost \
         the record of when it was derived (ADR-038 FX-28, #1020): before the restart policy \
         revision {}, bindings (revision, derived at ms) {:?}; after it, with both nodes Ready, \
         revision {}, {:?}\nbeta's daemon said: {}",
        before.0,
        before.1,
        after.0,
        after.1,
        db.said()
    );
    println!(
        "[proof] {:?} after beta's daemon was restarted with nothing changed, its attached nodes are Ready and every binding stands at policy revision {} with the same derived moment as before: {:?}",
        restarted.elapsed(),
        after.0,
        after.1
    );
    loop {
        let alpha = computer(a, &["status"])["state"].clone();
        let beta = computer(b, &["status"])["state"].clone();
        if alpha == "confirmed" && beta == "confirmed" {
            break;
        }
        assert!(
            restarted.elapsed() < RETURN_WITHIN,
            "PRODUCT: {RETURN_WITHIN:?} after beta's daemon restart was triggered, the \
             computers were still not confirmed: alpha {alpha}, beta {beta}\n{}\n{}",
            da.said(),
            db.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    db
}

/// A reconciliation result belongs to one attachment generation and one exact policy revision.
/// First, an old delta actor applies a change but its reply is held while a person detaches and
/// re-attaches delta. Then, on that replacement attachment, R1's reply is held while R2 starts and
/// applies. Detach retires the old pending result; neither old result may change its successor.
fn replacement_generation_survives(
    (a, da): (&Account, &Daemon),
    (b, db): (&Account, &Daemon),
    (reply_marker, reply_hold, delta): (&Path, Duration, &str),
) {
    let zeta = a.make_node("zeta");
    let reply_armed_at = Instant::now();
    std::fs::write(reply_marker, b"hold the old generation's reply")
        .unwrap_or_else(|e| panic!("APPARATUS: could not stage delayed old-generation reply: {e}"));
    let changed = Instant::now();
    let (ok, out, err) = a.run(&["node", "attach", "zeta", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: attach zeta to stage replacement race: {out}{err}"
    );
    while reply_marker.is_file() {
        assert!(
            changed.elapsed() < CHANGE_SHOWN_WITHIN,
            "PRODUCT: {CHANGE_SHOWN_WITHIN:?} after `vox node attach zeta` was asked, delta's \
             actor had not accepted the policy event whose reply the proof was to hold\n{}\n{}",
            da.said(),
            db.said()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let return_deadline = changed + RETURN_WITHIN;
    // The reply delay starts only after this event computes its result, hence no earlier than
    // its arm. Its existing fixture interval is staging only: obtain the actual public miss
    // and pending row before the earliest possible reply release, or this race is not staged.
    let reply_cannot_have_returned_before = reply_armed_at + reply_hold;
    let (held_revision, old_miss) = loop {
        let status = computer(b, &["status"]);
        let revision = status["revision"]
            .as_u64()
            .expect("APPARATUS: held delta status omitted its policy revision");
        let pending = status["pending_nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .any(|words| {
                words.starts_with("delta:")
                    && words.contains("missed its local application boundary")
            });
        let miss = status["application_misses"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|miss| miss["node"] == delta && miss["revision"].as_u64() == Some(revision))
            .cloned();
        let applied = roster_current(&status, &["beta", "delta"])
            && grant_words(b, "delta", &zeta).as_deref() == Some("read");
        assert!(
            Instant::now() < reply_cannot_have_returned_before.min(return_deadline),
            "APPARATUS: the exact public pending miss was not observed before the old reply could return; no detach-ownership verdict is possible: {status}"
        );
        if pending && applied {
            if let Some(miss) = miss {
                break (revision, miss);
            }
        }
        assert!(
            daemon_alive(da.child.id()) && daemon_alive(db.child.id()),
            "APPARATUS: a daemon exited while staging delta's exact pending result before detach"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    println!("[proof] FX-28 detach-reconciliation apparatus staged: delta's exact applied target {held_revision} has public pending status and historical miss {old_miss} before its held old-generation reply can return");
    let (ok, out, err) = b.run(&["node", "detach", "delta"], "");
    assert!(ok, "APPARATUS: detach old delta generation: {out}{err}");
    assert!(
        Instant::now() < reply_cannot_have_returned_before,
        "APPARATUS: detach did not complete before the old reply could return; the pending-result retirement race was not staged"
    );
    let (ok, out, err) = b.run(&["node", "attach", "delta", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: attach replacement delta generation: {out}{err}"
    );
    assert!(
        wait_until(return_deadline.saturating_duration_since(Instant::now()), || {
            let status = computer(b, &["status"]);
            let grant = grant_words(b, "delta", &zeta);
            let observed_at = Instant::now();
            let complete = status["revision"].as_u64() == Some(held_revision)
                && !status["pending_nodes"].as_array().into_iter().flatten()
                    .filter_map(serde_json::Value::as_str).any(|words| words.starts_with("delta:"))
                && status["application_misses"].as_array().is_some_and(|misses| misses.contains(&old_miss))
                && status["state"] == "confirmed"
                && roster_current(&status, &["beta", "delta"])
                && grant.as_deref() == Some("read");
            complete && observed_at <= return_deadline
        }),
        "PRODUCT [FX28 detach-reconciliation]: reattaching the same-policy delta did not clear the departing attachment's pending result and confirm its actual grant while preserving the historical miss within the original return boundary: {}",
        computer(b, &["status"])
    );
    let status = computer(b, &["status"]);
    let (listed_ok, listed, listed_err) = b.run(&["node", "list"], "");
    let delta_ready = listed_ok
        && listed
            .lines()
            .any(|line| line.split_whitespace().next() == Some("delta") && line.contains("Ready"));
    let delta_reads_zeta = grant_words(b, "delta", &zeta).as_deref() == Some("read");
    let alive = daemon_alive(da.child.id()) && daemon_alive(db.child.id());
    assert!(
        delta_ready
            && roster_current(&status, &["beta", "delta"])
            && delta_reads_zeta
            && alive,
        "PRODUCT: after the old generation's reconciliation deadline, replacement delta did not remain Ready with current computer trust (ADR-038 FX-28, #1020): Ready {delta_ready}, current {}, zeta grant {:?}, daemons alive {alive}; node list error {listed_err}; nodes {}; applications {}\n{}\n{}",
        roster_current(&status, &["beta", "delta"]),
        grant_words(b, "delta", &zeta),
        status["nodes"],
        status["applications"],
        da.said(),
        db.said()
    );

    // Same attachment, two policy revisions: attachment generation alone cannot own this result.
    std::fs::write(reply_marker, b"hold revision R1's reply")
        .unwrap_or_else(|e| panic!("APPARATUS: stage delayed R1 reply: {e}"));
    let theta = a.make_node("theta");
    let r1_started = Instant::now();
    let (ok, out, err) = a.run(&["node", "attach", "theta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: attach theta to stage R1: {out}{err}");
    while reply_marker.is_file() {
        assert!(
            r1_started.elapsed() < CHANGE_SHOWN_WITHIN,
            "PRODUCT: delta did not accept R1 before its causal apply deadline\n{}\n{}",
            da.said(),
            db.said()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let r1_reply_held = Instant::now();
    let iota = a.make_node("iota");
    let (ok, out, err) = a.run(&["node", "attach", "iota", "--passphrase-file", "-"], PASS);
    assert!(
        ok,
        "APPARATUS: attach iota to begin superseding R2: {out}{err}"
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || {
            let status = computer(b, &["status"]);
            roster_current(&status, &["beta", "delta"])
                && grant_words(b, "delta", &iota).as_deref() == Some("read")
        }),
        "PRODUCT: R2 did not apply to delta while R1's reconciliation result was held\n{}\n{}",
        da.said(),
        db.said()
    );
    std::thread::sleep(
        CHANGE_SHOWN_WITHIN
            .saturating_add(Duration::from_secs(1))
            .saturating_sub(r1_reply_held.elapsed()),
    );
    let status = computer(b, &["status"]);
    let (listed_ok, listed, listed_err) = b.run(&["node", "list"], "");
    let delta_ready = listed_ok
        && listed
            .lines()
            .any(|line| line.split_whitespace().next() == Some("delta") && line.contains("Ready"));
    assert!(
        delta_ready
            && roster_current(&status, &["beta", "delta"])
            && grant_words(b, "delta", &theta).as_deref() == Some("read")
            && grant_words(b, "delta", &iota).as_deref() == Some("read"),
        "PRODUCT: after superseding R2 began and applied on the same attachment, R1's older waiter detached or displaced delta (ADR-038 FX-28, #1020): Ready {delta_ready}, current {}, theta grant {:?}, iota grant {:?}; node list error {listed_err}; nodes {}; applications {}\n{}\n{}",
        roster_current(&status, &["beta", "delta"]),
        grant_words(b, "delta", &theta),
        grant_words(b, "delta", &iota),
        status["nodes"],
        status["applications"],
        da.said(),
        db.said()
    );
}

/// **A change made across a failed live path arrives on its authenticated restoration** (ADR-038
/// FX-28; #1020). The userspace forward is the pair's only path. It closes while both daemons
/// stay alive; gamma becomes alpha's personal node and shipped status names that exact policy
/// revision's causal exchange expired. Opening that same path lets the one retained authenticated
/// wake stream land. The forward adds one second each way so restoration remains observable while
/// the five-second product clock still starts before restoration is triggered. Only after beta's final
/// status and trust observations, and both computers' final confirmation observations, is the
/// elapsed time sampled.
fn change_reaches_a_live_computer(
    (a, da, nodes_a): (&Account, &Daemon, &[(&str, &str)]),
    (b, db, nodes_b): (&Account, &Daemon, &[(&str, &str)]),
    forward: &port_forward::PortForward,
) {
    let a_id = computer_id(a);
    let b_id = computer_id(b);
    let fp = |nodes: &[(&str, &str)], name: &str| -> String {
        nodes
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, fp)| (*fp).to_owned())
            .unwrap_or_else(|| panic!("APPARATUS: no node {name} staged"))
    };
    let (alpha, gamma) = (fp(nodes_a, "alpha"), fp(nodes_a, "gamma"));
    let names_b: Vec<&str> = nodes_b.iter().map(|(n, _)| *n).collect();
    forward.close();
    assert!(
        daemon_alive(da.child.id()) && daemon_alive(db.child.id()),
        "APPARATUS: closing the userspace path stopped a daemon: alpha pid {}, beta pid {}",
        da.child.id(),
        db.child.id()
    );
    // The change, on alpha's computer: gamma becomes its personal node.
    let changed = Instant::now();
    computer(a, &["personal", "gamma"]);
    let shown = loop {
        let observation_started = changed.elapsed();
        let status = computer(a, &["status"]);
        let personal = status["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|n| n["name"] == "gamma" && n["personal"] == true);
        let alpha_drives_gamma = grant_words(a, "alpha", &gamma).as_deref() == Some("read + drive");
        let gamma_reads_alpha = grant_words(a, "gamma", &alpha).as_deref() == Some("read");
        let shown = personal
            && roster_current(&status, &["alpha", "gamma"])
            && alpha_drives_gamma
            && gamma_reads_alpha;
        // The verdict's clock is sampled only after every status/trust observation above.
        let elapsed = changed.elapsed();
        if shown && elapsed <= CHANGE_SHOWN_WITHIN {
            break status;
        }
        assert!(
            !shown || elapsed <= CHANGE_SHOWN_WITHIN,
            "APPARATUS: alpha's policy was shown at {elapsed:?}, but the first complete \
             observation straddled the {CHANGE_SHOWN_WITHIN:?} boundary; the shipped views \
             do not establish whether it became current before or after that boundary"
        );
        assert!(
            observation_started < CHANGE_SHOWN_WITHIN,
            "PRODUCT: after {CHANGE_SHOWN_WITHIN:?}, alpha's shipped status and keyrings still \
             did not show gamma's applied personal policy: gamma personal {personal}, bindings \
             current {}, alpha grants gamma {:?}, gamma grants alpha {:?}; status revision {} \
             nodes {}\nits daemon said: {}",
            roster_current(&status, &["alpha", "gamma"]),
            grant_words(a, "alpha", &gamma),
            grant_words(a, "gamma", &alpha),
            status["revision"],
            status["nodes"],
            da.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let revision = shown["revision"].as_u64().unwrap_or(0);
    println!(
        "[proof] {:?} after `vox computer personal gamma` with the live path closed, alpha's computer shows it applied at policy revision {revision}",
        changed.elapsed()
    );
    // The exchange alpha's daemon starts for it cannot complete: wait for the shipped status to
    // say that exact policy revision missed its causal convergence boundary. A retry count is not
    // the claim—exponential backoff and scheduling cost can reach the boundary with different
    // counts, while the durable missed revision is the product consequence recovery must heal.
    let missed_visible_by = changed + RETURN_WITHIN + CHANGE_SHOWN_WITHIN;
    loop {
        let application = application_toward(a, &b_id);
        if application["missed_revision"].as_u64() == Some(revision)
            && application["convergence_state"] == "expired"
        {
            break;
        }
        assert!(
            Instant::now() < missed_visible_by,
            "PRODUCT: after policy revision {revision}'s {RETURN_WITHIN:?} remote convergence \
             deadline and the existing {CHANGE_SHOWN_WITHIN:?} local observation contract, \
             shipped status had not exposed its missed causal exchange toward beta: \
             {application}\nits daemon said: {}",
            da.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let missed = application_toward(a, &b_id);
    println!(
        "[proof] alpha's status names policy revision {revision} expired toward beta after {} cumulative journey attempts ({} currently failed); recovery is measured from path restoration, not that incidental count",
        missed["exchange_attempts"],
        missed["exchange_failures"]
    );
    assert!(
        forward.dropped() > 0,
        "APPARATUS: the closed userspace path dropped no datagram, so unreachability was not staged"
    );
    assert!(
        daemon_alive(da.child.id()) && daemon_alive(db.child.id()),
        "APPARATUS: a daemon stopped during the live path outage: alpha pid {}, beta pid {}",
        da.child.id(),
        db.child.id()
    );

    // Opening a boolean switch is not yet a restored-path precondition. The apparatus first sends
    // a private probe through both legs of this exact forward (never to Vox); only its round trip
    // establishes that the userspace path is carrying traffic. A broken/late emulator is
    // APPARATUS. The forward returns a monotonic instant sampled after that causal probe succeeds;
    // the clock is not sampled again until every
    // final product observation below has returned.
    forward.set_delay(Duration::from_secs(1));
    // The person's causal action is opening the path. The product clock begins before the
    // apparatus verifies that action, so even a slow verification cannot make a late heal green.
    let restored = Instant::now();
    let _verified = forward.open_and_verify();
    let applied_at = loop {
        let status = computer(b, &["status"]);
        let gamma_personal = status["nodes"].as_array().into_iter().flatten().any(|n| {
            n["name"] == "gamma" && n["computer"] == a_id.as_str() && n["personal"] == true
        });
        let delta_drives_gamma = grant_words(b, "delta", &gamma).as_deref() == Some("read + drive");
        let delta_reads_alpha = grant_words(b, "delta", &alpha).as_deref() == Some("read");
        let beta_reads_gamma = grant_words(b, "beta", &gamma).as_deref() == Some("read");
        let alive = daemon_alive(da.child.id()) && daemon_alive(db.child.id());
        let shown = gamma_personal
            && roster_current(&status, &names_b)
            && delta_drives_gamma
            && delta_reads_alpha
            && beta_reads_gamma
            && computer(a, &["status"])["state"] == "confirmed"
            && computer(b, &["status"])["state"] == "confirmed"
            && alive;
        // This is deliberately after the final status and trust commands: a late observation is
        // red even if the product became current before the command that exposed it returned.
        let elapsed = restored.elapsed();
        if shown && elapsed <= RETURN_WITHIN {
            break elapsed;
        }
        assert!(
            !shown && elapsed < RETURN_WITHIN,
            "PRODUCT: {RETURN_WITHIN:?} after the live authenticated path was \
             restored, the change made while it was unreachable was not applied there in time \
             (ADR-038 FX-28, #1020; shown {shown} \
             when looked at after {elapsed:?}): gamma personal under alpha's \
             computer {gamma_personal}, bindings current {}, delta grants gamma {:?} (read + drive \
             expected), delta grants alpha {:?} (read expected), beta grants gamma {:?} (read \
             expected); status: revision {} nodes {}; applications {}\nbeta's daemon said: {}\n\
             alpha's daemon said: {}; daemons alive {alive}",
            roster_current(&status, &names_b),
            grant_words(b, "delta", &gamma),
            grant_words(b, "delta", &alpha),
            grant_words(b, "beta", &gamma),
            status["revision"],
            status["nodes"],
            status["applications"],
            db.said(),
            da.said()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    forward.set_delay(Duration::ZERO);
    println!(
        "[proof] {applied_at:?} after the live authenticated path was restored, the change made meanwhile is applied on every node of beta's computer and both computers confirm (return bound {RETURN_WITHIN:?})"
    );
    assert!(
        daemon_alive(da.child.id()) && daemon_alive(db.child.id()),
        "PRODUCT: a daemon stopped across userspace path restoration: alpha pid {}, beta pid {}",
        da.child.id(),
        db.child.id()
    );
}

/// Hold one real remote drive mutation at its final publication boundary, move durable Computer
/// policy through another shipped action, then read the saved pause state through a real Session.
/// The marker proves causal staging; neither an unknown command reply nor elapsed silence is a
/// PRODUCT verdict.
#[allow(clippy::too_many_arguments)]
fn stale_remote_pause_is_refused(
    (a, da): (&Account, &Daemon),
    (b, db): (&Account, &Daemon),
    hold_arm: &Path,
    hold_engaged: &Path,
    hold_release: &Path,
    post_arm: &Path,
    post_engaged: &Path,
    post_release: &Path,
    create_arm: &Path,
    create_engaged: &Path,
    create_release: &Path,
    policy_hold: (&Path, &Path, &Path),
    (beta, delta): (&str, &str),
) -> String {
    let room = make_room(b, "delta");
    let (ok, link, err) = b.run(&["room", "link", &room, "--node", "delta"], "");
    assert!(ok, "APPARATUS: link delta's stale-publication room: {err}");
    let (ok, out, err) = b.run(
        &[
            "room",
            "join",
            "--node",
            "beta",
            "--passphrase-file",
            "-",
            link.trim(),
        ],
        ROOM_PASS,
    );
    assert!(
        ok,
        "APPARATUS: join beta to delta's stale-publication room: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            ["beta", "delta"].iter().all(|node| {
                let (ok, roster, _) = b.run(&["room", "roster", &room, "--node", node], "");
                ok && roster.contains(beta) && roster.contains(delta)
            })
        }),
        "APPARATUS: beta and delta did not both expose the staged room roster"
    );

    // A real harness hook opens the Session whose shipped read below observes the room's durable
    // pause state. Prove the exact owner and Session are present before staging the stale write;
    // otherwise a later missing-session error could be mistaken for an unpaused room.
    const PAUSE_SESSION: &str = "fx28-stale-pause-session";
    let payload = format!(
        r#"{{"session_id":"{PAUSE_SESSION}","hook_event_name":"UserPromptSubmit","cwd":"{}","prompt":"observe the saved room pause state"}}"#,
        b._tmp.path().display()
    );
    let (ok, out, err) = b.run(
        &["agent", "hook", "--node", "delta", "--room", &room],
        &payload,
    );
    assert!(
        ok,
        "APPARATUS: delta's shipped Session hook for stale-pause observation failed: {out}{err}"
    );
    let mut session_listing = (false, String::new(), String::new());
    assert!(
        wait_until(RETURN_WITHIN, || {
            session_listing = b.run(
                &["room", "sessions", &room, "--node", "delta", "--json"],
                "",
            );
            session_listing.0 && session_listing.1
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .any(|session| {
                    session["id"] == PAUSE_SESSION
                        && session["node"] == delta
                        && session["open"] == true
                })
        }),
        "APPARATUS: delta's exact shipped Session was not registered in the stale-pause room; hook stdout {out}; stderr {err}; listing {:?}; beta daemon:\n{}",
        session_listing, db.said()
    );

    std::fs::write(hold_arm, b"hold delta's admitted remote pause\n")
        .expect("APPARATUS: arm the stale remote-pause publication hold");
    let mut pause = b
        .cmd(&["room", "pause", &room, "delta", "--node", "beta", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the shipped remote room-pause command");
    wait_for_command_marker(
        hold_engaged,
        &mut pause,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "delta's admitted remote pause at its final publication boundary",
    );

    // A real user action moves durable Computer policy while that exact room mutation is held.
    // Epsilon is attached on alpha's healthy actor; beta applies the new revision while delta's
    // old projection remains parked at the publication fence.
    let before = computer(b, &["status"])["revision"].as_u64().unwrap_or(0);
    let epsilon = a.make_node("epsilon");
    let (ok, out, err) = a.run(
        &["node", "attach", "epsilon", "--passphrase-file", "-"],
        PASS,
    );
    assert!(
        ok,
        "APPARATUS: attach epsilon for stale-publication staging: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(b, &["status"]);
            status["revision"].as_u64().is_some_and(|r| r > before)
                && grant_words(b, "beta", &epsilon).is_some()
        }),
        "APPARATUS: durable policy did not move and apply on beta while delta's exact publication was held; before {before}, alpha status {}, beta status {}, beta grant to epsilon {:?}\n{}\n{}",
        computer(a, &["status"]),
        computer(b, &["status"]),
        grant_words(b, "beta", &epsilon),
        da.said(),
        db.said()
    );
    assert!(
        hold_engaged.is_file(),
        "APPARATUS: delta's exact remote pause was not still held after durable policy moved"
    );
    println!(
        "[proof] FX-28 stale-tick-authority apparatus staged: durable Computer policy moved while delta's exact admitted remote pause remained held at its final publication boundary"
    );
    std::os::unix::net::UnixStream::connect(hold_release).unwrap_or_else(|e| {
        panic!(
            "APPARATUS: release delta's held remote pause at {}: {e}",
            hold_release.display()
        )
    });
    let paused = pause
        .wait_with_output()
        .expect("APPARATUS: collect the causally released room-pause command");
    let pause_stdout = String::from_utf8_lossy(&paused.stdout);
    println!(
        "[proof] after durable policy moved, the released stale-authority `vox room pause` command was diagnostic only (exit {}): stdout {}; stderr {}",
        paused.status,
        pause_stdout.trim(),
        String::from_utf8_lossy(&paused.stderr).trim()
    );
    let pause_read_deadline = Instant::now() + RETURN_WITHIN;
    assert!(
        wait_until(
            pause_read_deadline.saturating_duration_since(Instant::now()),
            || {
                roster_current(&computer(a, &["status"]), &["alpha", "gamma", "epsilon"])
                    && roster_current(&computer(b, &["status"]), &["beta", "delta"])
            }
        ),
        "APPARATUS: nodes did not settle after the stale-publication refusal"
    );
    let observe_session = || loop {
        assert!(
            Instant::now() < pause_read_deadline,
            "APPARATUS: exact Session listing did not settle within the retained pause-read/convergence boundary"
        );
        let (ok, listed, err) = b.run(
            &["room", "sessions", &room, "--node", "delta", "--json"],
            "",
        );
        const LISTING_CHANGED: &str =
            "the room's Sessions changed while listing; run the command again";
        let refusal = err.trim().strip_prefix("vox: ").unwrap_or(err.trim());
        if !ok && refusal == LISTING_CHANGED {
            // Discard any partial listing and select again only because Vox explicitly says
            // its selection changed. This spends the same retained observation boundary.
            continue;
        }
        assert!(
            ok,
            "APPARATUS: reobserve delta's exact registered Session before reading saved pause: stdout {listed}; stderr {err}"
        );
        let sessions: Vec<serde_json::Value> = listed
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str(line).unwrap_or_else(|error| {
                    panic!("APPARATUS: shipped Session listing was not JSON: {error}: {line}")
                })
            })
            .filter(|session: &serde_json::Value| session["id"] == PAUSE_SESSION)
            .collect();
        assert!(
            sessions.len() == 1 && sessions[0]["node"] == delta && sessions[0]["open"] == true,
            "APPARATUS: saved-pause read lost its exact open Session or owner: stdout {listed}; stderr {err}"
        );
        break sessions[0]["opened_millis"].as_u64().unwrap_or_else(|| {
            panic!("APPARATUS: exact Session listing omitted its opening: {listed}")
        });
    };
    let expected_opening = observe_session();
    let session_shown = loop {
        assert!(
            Instant::now() < pause_read_deadline,
            "APPARATUS: exact Session selection did not settle within the retained pause-read/convergence boundary"
        );
        assert_eq!(
            observe_session(),
            expected_opening,
            "APPARATUS: the staged Session reopened while selecting the saved pause read"
        );
        let (ok, session_out, session_err) = b.run(
            &[
                "room",
                "session",
                &room,
                PAUSE_SESSION,
                "--node",
                "delta",
                "--json",
            ],
            "",
        );
        // A changing published selection asks a person to select again. Only that exact
        // refusal can reobserve/reselect; no other failure gets an automatic retry or new clock.
        const SELECTION_CHANGED: &str = "the room's Sessions changed while selecting; try again";
        let refusal = session_err
            .trim()
            .strip_prefix("vox: ")
            .unwrap_or(session_err.trim());
        if !ok && session_out.trim().is_empty() && refusal == SELECTION_CHANGED {
            continue;
        }
        assert!(
            ok,
            "APPARATUS: delta's exact registered Session could not read the stale-pause room after reconciliation: stdout {session_out}; stderr {session_err}"
        );
        assert!(
            !session_out.trim().is_empty()
                && session_out.lines().filter(|line| !line.trim().is_empty()).all(|line| {
                    serde_json::from_str::<serde_json::Value>(line)
                        .is_ok_and(|row| row["line"].is_string() && row["kind"].is_string())
                }),
            "APPARATUS: exact Session activity was unavailable, so saved pause is unknown: stdout {session_out}; stderr {session_err}"
        );
        assert_eq!(
            observe_session(),
            expected_opening,
            "APPARATUS: saved pause was read across a replacement Session opening"
        );
        assert!(
            Instant::now() < pause_read_deadline,
            "APPARATUS: saved pause read completed after its retained read/convergence boundary"
        );
        break format!("{session_out}{session_err}");
    };
    assert!(
        !session_shown.contains("Pause status unknown:"),
        "APPARATUS: shipped `vox room session` could not establish the saved pause state after reconciliation: {session_shown}"
    );
    assert!(
        !session_shown.contains("Paused by "),
        "PRODUCT [FX28 stale-tick-authority]: after durable Computer policy moved while its exact admitted remote pause was held, shipped `vox room session` says the stale mutation was durably saved: {session_shown}"
    );
    println!(
        "[proof] shipped `vox room session` read the reconciled room's saved state and did not report the stale remote pause"
    );

    // The same final-use rule covers an ordinary local post. Hold it after its room lock and all
    // awaits, move durable policy through a shipped personal-node change, then release it. Since
    // `465f2345e` a post racing a trust revision is kept, not refused: while delta's moved policy
    // is held it must not publish, and once delta has applied that policy the same post is
    // published under it and reads once on beta. The command is the terminal product observation.
    std::fs::write(post_arm, b"hold delta's exact text append\n")
        .expect("APPARATUS: arm the stale text-append publication hold");
    let mut post = b
        .cmd(&[
            "room",
            "post",
            &room,
            "STALE-AUTHORITY-TEXT",
            "--node",
            "delta",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the shipped stale-authority text post");
    wait_for_command_marker(
        post_engaged,
        &mut post,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "delta's ordinary text append at its final publication boundary",
    );
    let (policy_arm, policy_engaged, policy_release) = policy_hold;
    std::fs::write(policy_arm, b"hold delta's next policy application\n")
        .expect("APPARATUS: arm delta's Computer policy hold");
    let before = computer(b, &["status"])["revision"].as_u64().unwrap_or(0);
    computer(a, &["personal", "gamma"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            computer(b, &["status"])["revision"]
                .as_u64()
                .is_some_and(|revision| revision > before)
                && grant_words(b, "beta", &epsilon).is_some()
        }),
        "APPARATUS: durable policy did not move on beta while delta's text append was held"
    );
    assert!(
        post_engaged.is_file(),
        "APPARATUS: delta's exact text append was not held through durable policy movement"
    );
    println!(
        "[proof] FX-28 stale-trust-projection apparatus staged: durable Computer policy moved while delta retained an unreconciled keyring projection"
    );
    let (_, stale_trust, trust_error) = b.run(&["trust", "list", "--node", "delta"], "");
    assert!(
        !stale_trust.contains(&epsilon) && !trust_error.contains(&epsilon),
        "PRODUCT [FX28 stale-trust-projection]: after durable Computer policy moved but before delta reconciled it, shipped `vox trust list --node delta` exposed the old trusted rows: stdout {stale_trust}; stderr {trust_error}"
    );
    // Ledger 58, P2: the fence is not an empty keyring. What the person reads says that trust is
    // being applied and to look again, never that nobody is trusted.
    assert!(
        trust_error.contains(
            "this node is applying a new computer trust revision, so who it trusts is not known yet"
        ) && trust_error.contains("run the command again")
            && !stale_trust.contains("no trusted identities")
            && !stale_trust.contains("nobody can read what you write"),
        "PRODUCT [trust being applied]: while delta applies a new computer trust revision, shipped `vox trust list --node delta` did not say that trust is being applied, or said nobody is trusted: stdout {stale_trust}; stderr {trust_error}"
    );
    println!(
        "[proof] while delta applies a new computer trust revision, `vox trust list` says so: {}",
        trust_error.trim()
    );
    std::os::unix::net::UnixStream::connect(post_release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release delta's held text append at {}: {error}",
            post_release.display()
        )
    });
    let policy_deadline = Instant::now() + RETURN_WITHIN;
    while !policy_engaged.is_file() {
        assert!(
            daemon_alive(db.child.id()) && Instant::now() < policy_deadline,
            "APPARATUS: delta's moved Computer policy application did not reach its hold"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    println!(
        "[proof] FX-28 stale-post-authority apparatus staged: durable Computer policy moved while delta's exact ordinary text append was held at its final publication boundary; the append is released and delta's moved policy is held"
    );
    let observation_end = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            policy_engaged.is_file() && daemon_alive(db.child.id()),
            "APPARATUS: delta's Computer policy hold disappeared during the held-post observation"
        );
        if let Some(status) = post
            .try_wait()
            .expect("APPARATUS: inspect the held-policy text post")
        {
            let output = post
                .wait_with_output()
                .expect("APPARATUS: collect the held-policy text post");
            assert!(
                !status.success(),
                "PRODUCT [FX28 stale-post-authority]: shipped `vox room post` published and acknowledged its text while delta's moved Computer policy was still held: stdout {}; stderr {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            panic!(
                "PRODUCT [FX28 stale-post-re-admission]: a post racing a trust revision must be kept and published under the new policy, but shipped `vox room post` was refused: stdout {}; stderr {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let (_, read, read_error) = b.run(&["room", "read", &room, "--node", "beta"], "");
        assert!(
            !read.contains("STALE-AUTHORITY-TEXT"),
            "PRODUCT [FX28 stale-post-authority]: beta's shipped room read exposed delta's held text while delta's moved Computer policy was still held: {read}{read_error}"
        );
        if Instant::now() >= observation_end {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::os::unix::net::UnixStream::connect(policy_release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release delta's held Computer policy at {}: {error}",
            policy_release.display()
        )
    });
    let cleanup_deadline = Instant::now() + RETURN_WITHIN;
    while policy_engaged.is_file() {
        assert!(
            Instant::now() < cleanup_deadline && daemon_alive(db.child.id()),
            "APPARATUS: delta's Computer policy hold did not clear after release"
        );
        std::thread::yield_now();
    }
    let release_deadline = Instant::now() + RETURN_WITHIN;
    while post
        .try_wait()
        .expect("APPARATUS: inspect the kept text post")
        .is_none()
    {
        if Instant::now() >= release_deadline {
            let status = b.run(&["status", "--json", "--node", "delta"], "");
            let _ = post.kill();
            let output = post
                .wait_with_output()
                .expect("APPARATUS: collect the stalled text post");
            panic!("PRODUCT [FX28 stale-post-re-admission]: the kept post was still running after delta applied its moved Computer policy; delta status {status:?}; stdout {}; stderr {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let posted = post
        .wait_with_output()
        .expect("APPARATUS: collect the kept text-post command");
    assert!(
        posted.status.success(),
        "PRODUCT [FX28 stale-post-re-admission]: after delta applied its moved Computer policy, the kept `vox room post` was not published: stdout {}; stderr {}",
        String::from_utf8_lossy(&posted.stdout),
        String::from_utf8_lossy(&posted.stderr)
    );
    let mut last = (false, String::new(), String::new());
    assert!(
        wait_until(RETURN_WITHIN, || {
            last = b.run(&["room", "read", &room, "--node", "beta"], "");
            last.0 && last.1.matches("STALE-AUTHORITY-TEXT").count() == 1
        }),
        "PRODUCT [FX28 stale-post-re-admission]: beta did not read delta's kept post exactly once after it was published under the moved policy: stdout {}; stderr {}",
        last.1,
        last.2
    );
    println!(
        "[proof] a post held while delta's Computer policy moved was kept, not published while that policy was held, and published under it once applied; beta reads it once"
    );
    computer(a, &["personal", "alpha"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            let status = computer(b, &["status"]);
            status["nodes"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|node| node["name"] == "alpha" && node["personal"] == true)
                && roster_current(&computer(a, &["status"]), &["alpha", "gamma", "epsilon"])
                && roster_current(&status, &["beta", "delta"])
        }),
        "APPARATUS: nodes did not settle after the kept text post"
    );

    constructor_re_admission(
        a,
        b,
        db,
        create_arm,
        create_engaged,
        create_release,
        policy_hold,
        beta,
        delta,
    );
    computer(a, &["personal", "alpha"]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            roster_current(&computer(a, &["status"]), &["alpha", "gamma", "epsilon"])
                && roster_current(&computer(b, &["status"]), &["beta", "delta"])
        }),
        "APPARATUS: nodes did not settle after the re-admitted room create"
    );

    epsilon
}

#[allow(clippy::too_many_arguments)]
fn constructor_re_admission(
    a: &Account,
    b: &Account,
    db: &Daemon,
    create_arm: &Path,
    create_engaged: &Path,
    create_release: &Path,
    (policy_arm, policy_engaged, policy_release): (&Path, &Path, &Path),
    beta: &str,
    delta: &str,
) {
    // Hold the exact sealed create at its first store commit, then move durable policy. The
    // original command must resume under current authority without making a different room.
    std::fs::write(create_arm, b"hold delta's sealed room create\n")
        .expect("APPARATUS: arm the stale room-create publication hold");
    let mut create = b
        .cmd(&[
            "room",
            "create",
            "--node",
            "delta",
            "--passphrase-file",
            "-",
            "--name",
            "stale-create",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start the shipped stale-authority room create");
    create
        .stdin
        .take()
        .expect("APPARATUS: room create stdin")
        .write_all(ROOM_PASS.as_bytes())
        .expect("APPARATUS: give the room create its passphrase");
    wait_for_command_marker(
        create_engaged,
        &mut create,
        db.child.id(),
        Instant::now() + RETURN_WITHIN,
        "delta's sealed room create at its first durable commit",
    );
    let held_room = std::fs::read_to_string(create_engaged)
        .expect("APPARATUS: read the held sealed room ID")
        .trim()
        .to_owned();
    assert!(
        held_room.len() == 52,
        "APPARATUS: held room marker did not contain a full room ID: {held_room:?}"
    );
    std::fs::write(policy_arm, b"hold delta's next policy application\n")
        .expect("APPARATUS: arm delta's Computer policy hold");
    let before = computer(b, &["status"])["revision"].as_u64().unwrap_or(0);
    computer(a, &["personal", "gamma"]);
    assert!(
        wait_until(RETURN_WITHIN, || computer(b, &["status"])["revision"]
            .as_u64()
            .is_some_and(|revision| revision > before)),
        "APPARATUS: durable policy did not move on beta while delta's sealed room create was held"
    );
    assert!(
        create_engaged.is_file(),
        "APPARATUS: delta's exact sealed room create was not held through policy movement"
    );
    let moved_revision = computer(b, &["status"])["revision"].as_u64().unwrap();
    std::os::unix::net::UnixStream::connect(create_release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release delta's held room create at {}: {error}",
            create_release.display()
        )
    });
    let policy_deadline = Instant::now() + RETURN_WITHIN;
    while !policy_engaged.is_file() {
        assert!(
            daemon_alive(db.child.id()) && Instant::now() < policy_deadline,
            "APPARATUS: delta's moved Computer policy application did not reach its hold"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    println!(
        "[proof] FX-28 constructor-re-admission apparatus staged: delta's moved Computer policy is held after releasing the sealed create"
    );
    let mut create = Some(create);
    let mut early = None;
    let observation_end = Instant::now() + Duration::from_secs(2);
    loop {
        let (listed, rooms, list_error) = b.run(&["room", "list", "--node", "delta"], "");
        assert!(
            policy_engaged.is_file() && daemon_alive(db.child.id()),
            "APPARATUS: delta's Computer policy hold disappeared during the room-list observation"
        );
        assert!(
            listed,
            "APPARATUS: list delta's rooms while Computer policy is held: {rooms}{list_error}"
        );
        assert!(
            !rooms.lines().any(|line| {
                let mut fields = line.split_whitespace();
                let id = fields.next().unwrap_or("");
                let name = fields.next().unwrap_or("");
                name == "stale-create" || (id.len() == 12 && held_room.starts_with(id))
            }),
            "PRODUCT [FX28 constructor-stale-publication]: held room appeared while moved Computer policy was held: held {held_room}; stdout {rooms}; stderr {list_error}"
        );
        if create
            .as_mut()
            .unwrap()
            .try_wait()
            .expect("APPARATUS: inspect held-policy create")
            .is_some()
        {
            let output = create
                .take()
                .unwrap()
                .wait_with_output()
                .expect("APPARATUS: collect held-policy create");
            assert!(
                !output.status.success(),
                "PRODUCT [FX28 constructor-stale-publication]: original create succeeded while moved Computer policy was held: stdout {}; stderr {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            early = Some(output);
            break;
        }
        if Instant::now() >= observation_end {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::os::unix::net::UnixStream::connect(policy_release).unwrap_or_else(|error| {
        panic!(
            "APPARATUS: release delta's held Computer policy at {}: {error}",
            policy_release.display()
        )
    });
    let cleanup_deadline = Instant::now() + RETURN_WITHIN;
    while policy_engaged.is_file() {
        assert!(
            Instant::now() < cleanup_deadline && daemon_alive(db.child.id()),
            "APPARATUS: delta's Computer policy hold did not clear after release"
        );
        std::thread::yield_now();
    }
    let created = if let Some(output) = early {
        output
    } else {
        let mut create = create.take().unwrap();
        let release_deadline = Instant::now() + RETURN_WITHIN;
        while create
            .try_wait()
            .expect("APPARATUS: inspect released create")
            .is_none()
        {
            if Instant::now() >= release_deadline {
                let status = b.run(&["status", "--json", "--node", "delta"], "");
                let _ = create.kill();
                let output = create
                    .wait_with_output()
                    .expect("APPARATUS: collect stalled create");
                panic!("PRODUCT [FX28 constructor-re-admission]: original create still running after release; delta status {status:?}; stdout {}; stderr {}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        create
            .wait_with_output()
            .expect("APPARATUS: collect the causally released room-create command")
    };
    assert!(
        created.status.success(),
        "PRODUCT [FX28 constructor-re-admission]: the original sealed room create did not succeed after Computer policy moved: stdout {}; stderr {}",
        String::from_utf8_lossy(&created.stdout),
        String::from_utf8_lossy(&created.stderr)
    );
    let mut current_status = serde_json::Value::Null;
    assert!(
        wait_until(RETURN_WITHIN, || {
            current_status = computer(b, &["status"]);
            current_status["revision"].as_u64().is_some_and(|revision| revision >= moved_revision)
                && roster_current(&current_status, &["beta", "delta"])
        }),
        "PRODUCT [FX28 constructor-re-admission]: beta and delta did not reach the moved Computer policy after the create: {current_status}"
    );
    let (listed, rooms, list_error) = b.run(&["room", "list", "--node", "delta"], "");
    let matching: Vec<_> = rooms
        .lines()
        .filter(|line| line.split_whitespace().nth(1) == Some("stale-create"))
        .collect();
    let held_count = rooms
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .next()
                .is_some_and(|id| id.len() == 12 && held_room.starts_with(id))
        })
        .count();
    assert!(
        listed && matching.len() == 1 && held_count == 1
            && matching[0].split_whitespace().next().is_some_and(|id| id.len() == 12 && held_room.starts_with(id)),
        "PRODUCT [FX28 constructor-re-admission]: the held room was not listed exactly once with its original ID: held {held_room}; stdout {rooms}; stderr {list_error}"
    );
    let room = matching[0].split_whitespace().next().unwrap();
    let (linked, link, link_error) = b.run(&["room", "link", room, "--node", "delta"], "");
    let invite = link.lines().find(|line| line.starts_with("vox://"));
    assert!(
        linked && invite.is_some_and(|url| url.strip_prefix("vox://").and_then(|rest| rest.split('?').next()) == Some(held_room.as_str())),
        "PRODUCT [FX28 constructor-re-admission]: the created room did not provide a link to the held ID: stdout {link}; stderr {link_error}"
    );
    let (joined, out, err) = b.run(
        &[
            "room",
            "join",
            "--node",
            "beta",
            "--passphrase-file",
            "-",
            invite.unwrap(),
        ],
        ROOM_PASS,
    );
    assert!(
        joined,
        "PRODUCT [FX28 constructor-re-admission]: beta could not join the created room through its link: {out}{err}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            ["beta", "delta"].iter().all(|node| {
                let (ok, roster, _) = b.run(&["room", "roster", room, "--node", node], "");
                ok && roster.contains(beta) && roster.contains(delta)
            })
        }),
        "PRODUCT [FX28 constructor-re-admission]: the created room did not expose both members after beta joined"
    );
    for (node, text) in [
        ("delta", "re-admitted-create-from-delta"),
        ("beta", "re-admitted-create-from-beta"),
    ] {
        let (ok, out, err) = b.run(&["room", "post", room, text, "--node", node], "");
        assert!(
            ok,
            "PRODUCT [FX28 constructor-re-admission]: {node} could not post in the created room: {out}{err}"
        );
    }
    for (node, text) in [
        ("beta", "re-admitted-create-from-delta"),
        ("delta", "re-admitted-create-from-beta"),
    ] {
        let mut last = (false, String::new(), String::new());
        assert!(
            wait_until(RETURN_WITHIN, || {
                last = b.run(&["room", "read", room, "--node", node], "");
                last.0 && last.1.contains(text)
            }),
            "PRODUCT [FX28 constructor-re-admission]: {node} could not read the other member's post: stdout {}; stderr {}",
            last.1,
            last.2
        );
    }
}

fn skewed_prejoin_is_refused(
    (a, _da): (&Account, &Daemon),
    (b, db): (&Account, Daemon),
    epsilon: &str,
    listen_b: &str,
    hold_spec: &str,
) {
    let status = computer(b, &["status"]);
    let delta_ready = b.run(&["node", "list"], "").1.lines().any(|line| {
        line.split_whitespace().next() == Some("delta") && line.starts_with("delta Ready")
    });
    assert!(
        roster_current(&status, &["beta", "delta"]) && delta_ready,
        "PRODUCT: after the explicit later-event recovery, delta regressed before the final rekey-authority claim: ready {delta_ready}, status {status}"
    );
    // The remote-clock phase deliberately runs beta one hour ahead: larger than the rendezvous
    // board's documented five-minute future-date tolerance, so an absolute remote timestamp can
    // never masquerade as a causal Computer deadline. Exercise the resulting real join refusal
    // once. The board must reject delta's future-dated pre-join and the shipped command must name
    // that publication cause; it must not proceed without the authorization record and invent the
    // downstream `authenticator invalid` refusal which exposed this missing handoff.
    let room_id = make_room(a, "epsilon");
    let room = room_id.as_str();
    let (ok, link, err) = a.run(&["room", "link", room, "--node", "epsilon"], "");
    assert!(ok, "APPARATUS: link epsilon's rekey room: {err}");
    let (ok, out, err) = b.run(
        &[
            "room",
            "join",
            "--node",
            "delta",
            "--passphrase-file",
            "-",
            link.trim(),
        ],
        ROOM_PASS,
    );
    assert!(
        !ok
            && err.contains("timestamp is outside the board's accepted clock window")
            && err.contains("took no pre-join record")
            && !err.contains("authenticator invalid"),
        "PRODUCT [FX28 prejoin-refusal-cause]: a board which rejected delta's future-dated pre-join did not stop the join at that exact cause, or the shipped command blamed authentication instead: stdout {out}; stderr {err}"
    );
    println!(
        "[proof] the skewed daemon's shipped join stopped at its rejected pre-join publication and named the board's clock window, without inventing an authenticator failure"
    );

    // That deliberate remote-clock condition has now proved its claim and cannot stage an
    // unrelated room join by design. Restart the same scratch daemon on the same address without
    // the test-only clock step; current-version durable Computer state and both attached nodes
    // must survive. This is a causal phase boundary, not a retry of the refused join under the
    // same condition.
    let _skewed_daemon = db.stop();
    let restarted = Instant::now();
    let restart_deadline = restarted + RETURN_WITHIN;
    let mut db = Daemon::start(
        b,
        &["--node", "beta"],
        &[
            ("VOX_LISTEN", listen_b),
            ("VOX_TEST_HOLD_COMPUTER_POLICY", hold_spec),
        ],
    );
    for name in ["beta", "delta"] {
        let ready = format!("{name} is Ready");
        db.expect_event_until(restart_deadline, &ready, |line| line.contains(&ready));
    }
    loop {
        let status = computer(b, &["status"]);
        let epsilon_grant = grant_words(b, "delta", epsilon);
        let shown = roster_current(&status, &["beta", "delta"])
            && status["state"] == "confirmed"
            && epsilon_grant.is_some();
        let observed_at = Instant::now();
        if shown {
            assert!(
                observed_at <= restart_deadline,
                "PRODUCT: beta's same durable Computer first returned current, confirmed and trusted only after the retained {RETURN_WITHIN:?} restart boundary: status {status}; delta's epsilon grant {epsilon_grant:?}"
            );
            break;
        }
        assert!(
            observed_at < restart_deadline,
            "PRODUCT: after ending the deliberate clock-skew phase, beta's same durable Computer did not return confirmed with beta/delta current and epsilon trusted inside the retained {RETURN_WITHIN:?} restart boundary: status {status}; delta's epsilon grant {epsilon_grant:?}\n{}",
            db.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One node whose actor queue is held remains attached but must not claim the new trust projection;
/// its healthy sibling applies the same revision inside the bound. The elapsed time is sampled
/// after both computer statuses and both nodes' shipped trust views and `vox node list`.
fn delayed_node_completes_without_another_policy_action(
    (a, da, nodes_a): (&Account, &Daemon, &[(&str, &str)]),
    (b, db, nodes_b): (&Account, &Daemon, &[(&str, &str)]),
    hold_arm: &Path,
    hold_engaged: &Path,
    hold_release: &Path,
    forward: &port_forward::PortForward,
) {
    let eta = a.make_node("eta");
    let delta = nodes_b
        .iter()
        .find_map(|(name, fingerprint)| (*name == "delta").then_some(*fingerprint))
        .expect("APPARATUS: delayed application has no delta node identity");
    let b_id = computer_id(b);
    let before_status_b = computer(b, &["status"]);
    let prior_miss = before_status_b["application_misses"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|record| record["node"] == delta)
        .cloned();
    let before_revision = computer(a, &["status"])["revision"].as_u64().unwrap_or(0);
    std::fs::write(hold_arm, b"hold delta's next policy message")
        .unwrap_or_else(|e| panic!("APPARATUS: could not stage the held delta marker: {e}"));
    forward.close();
    let changed = Instant::now();
    let (ok, out, err) = a.run(&["node", "attach", "eta", "--passphrase-file", "-"], PASS);
    assert!(ok, "APPARATUS: attach eta on alpha's computer: {out}{err}");
    let changed_revision = computer(a, &["status"])["revision"].as_u64().unwrap_or(0);
    let missed_visible_by = changed + RETURN_WITHIN + CHANGE_SHOWN_WITHIN;
    loop {
        let application = application_toward(a, &b_id);
        if application["missed_revision"].as_u64() == Some(changed_revision)
            && application["convergence_state"] == "expired"
        {
            break;
        }
        assert!(
            Instant::now() < missed_visible_by,
            "PRODUCT: after policy revision {changed_revision}'s {RETURN_WITHIN:?} remote \
             convergence deadline and the existing {CHANGE_SHOWN_WITHIN:?} local observation \
             contract, shipped status had not exposed its missed causal exchange: \
             {application}\n{}",
            da.said()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    forward.set_delay(Duration::from_secs(1));
    let restored = Instant::now();
    let return_deadline = restored + RETURN_WITHIN;
    // Start the retained product clock before the restoration action. The userspace round trip
    // only proves the apparatus precondition; it never resets or shortens that clock.
    let _verified = forward.open_and_verify();
    // Conservative lower bracket for exchange completion: the last instant sampled before a
    // shipped status observation which still did not name the carrying exchange.
    let mut last_not_carried_at = restored;
    let mut carried_bracket = None;

    let (held_deadline, held_policy_revision) = loop {
        let observation_started = Instant::now();
        let status_a = computer(a, &["status"]);
        let record = application_toward(a, &b_id)["last_started_exchange"].clone();
        let carried = changed_revision > before_revision
            && record["sent_revision"]
                .as_u64()
                .is_some_and(|revision| revision >= changed_revision);
        let carrying_observed_at = Instant::now();
        if carried && carrying_observed_at >= return_deadline {
            panic!(
                "PRODUCT: {RETURN_WITHIN:?} after path restoration began, shipped status first \
                 named an exchange carrying eta only after the retained remote-return boundary: {}\nalpha daemon:\n{}\nbeta daemon:\n{}",
                application_toward(a, &b_id),
                da.said(),
                db.said()
            );
        }
        if carried && carried_bracket.is_none() {
            carried_bracket = Some((last_not_carried_at, carrying_observed_at));
        }
        let status_b = computer(b, &["status"]);
        let beta_grant = grant_words(b, "beta", &eta);
        let (listed_ok, listed, listed_err) = b.run(&["node", "list"], "");
        assert!(
            listed_ok,
            "PRODUCT: `vox node list` did not answer while delta's policy work was held: {listed_err}"
        );
        let delta_line = listed
            .lines()
            .find(|line| line.split_whitespace().next() == Some("delta"))
            .unwrap_or("");
        let delta_ready = delta_line.starts_with("delta Ready");
        let delta_grant = grant_words(b, "delta", &eta);
        let mut local_names: Vec<&str> = nodes_a.iter().map(|(name, _)| *name).collect();
        local_names.push("eta");
        let local_current = roster_current(&status_a, &local_names);
        let beta_current = roster_current(&status_b, &["beta"]);
        let alive = daemon_alive(da.child.id()) && daemon_alive(db.child.id());
        let shown = local_current
            && beta_current
            && beta_grant.is_some()
            && delta_ready
            && delta_grant.is_none()
            && alive;
        // All final status/trust/list observations are complete before this sample.
        let elapsed = restored.elapsed();
        if carried {
            let (completion_after, completion_before) = carried_bracket.unwrap();
            let green_deadline = (completion_after + CHANGE_SHOWN_WITHIN).min(return_deadline);
            let red_deadline = (completion_before + CHANGE_SHOWN_WITHIN).min(return_deadline);
            let held = hold_engaged.is_file();
            if shown && held {
                if Instant::now() <= green_deadline {
                    println!(
                        "[proof] {elapsed:?} after path restoration began, shipped status names eta carried; within the conservatively bracketed local {CHANGE_SHOWN_WITHIN:?} interval beta applied it on its healthy node, and held delta remains Ready without eta's new grant"
                    );
                    break (
                        green_deadline,
                        status_b["revision"]
                            .as_u64()
                            .expect("PRODUCT: held actor status has no policy revision"),
                    );
                }
                panic!(
                    "APPARATUS: the held-node state was first observed inside the polling ambiguity \
                     band between the carrying exchange's lower and upper completion bounds; no \
                     PRODUCT timing verdict is possible"
                );
            }
            if Instant::now() >= red_deadline {
                if !held {
                    panic!(
                        "APPARATUS: delta's exact computer-policy actor hold was not staged before the retained local application boundary"
                    );
                }
                panic!(
                    "PRODUCT: inside the retained return boundary, {CHANGE_SHOWN_WITHIN:?} after the \
                     conservative upper bracket for the completed exchange, beta's healthy node \
                     had not applied eta or held delta did not remain attached and fail closed \
                     (ADR-038 FX-28, #1020; shown {shown}; exchange was observed within {elapsed:?} \
                     of the restoration action): alpha bindings current {local_current}; beta \
                     binding current {beta_current}; beta's grant for eta {beta_grant:?}; delta \
                     line {delta_line:?}; delta's grant for eta {delta_grant:?}; daemons alive \
                     {alive}; alpha status nodes {}; beta status nodes {}\nalpha daemon:\n{}\nbeta daemon:\n{}",
                    status_a["nodes"],
                    status_b["nodes"],
                    da.said(),
                    db.said()
                );
            }
        } else {
            last_not_carried_at = observation_started;
            assert!(
                Instant::now() < return_deadline,
                "PRODUCT: {RETURN_WITHIN:?} after path restoration began, alpha \
                 completed no exchange carrying eta to beta: {}\nalpha daemon:\n{}\nbeta daemon:\n{}",
                application_toward(a, &b_id),
                da.said(),
                db.said()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Wait for the shipped status to acknowledge this local observation miss. The apparatus
    // deliberately withholds the event; its release must not create a replacement policy action.
    // Keep the original path-restoration return boundary throughout this claim.
    let late_record = loop {
        assert!(
            hold_engaged.is_file() && daemon_alive(db.child.id()),
            "APPARATUS: delta's exact actor hold or its daemon disappeared before the local miss observation"
        );
        let status = computer(b, &["status"]);
        assert_eq!(
            status["revision"].as_u64(), Some(held_policy_revision),
            "APPARATUS: another policy superseded the exact held application before its miss could be judged: {status}"
        );
        let record = status["application_misses"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|record| {
                record["node"] == delta
                    && record["revision"].as_u64() == Some(held_policy_revision)
                    && prior_miss.as_ref() != Some(*record)
            })
            .cloned();
        if let Some(record) = record {
            assert!(
                hold_engaged.is_file(),
                "APPARATUS: delta's exact actor hold disappeared while reading its application miss"
            );
            assert!(
                status["pending_nodes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .any(|pending| pending.starts_with("delta:") && pending.contains("missed its local application boundary")),
                "PRODUCT [FX28 late-application]: delta's held late application was not reported as pending: {status}"
            );
            assert!(
                Instant::now() <= return_deadline,
                "PRODUCT [FX28 late-application]: delta's local application miss first became visible after the retained {RETURN_WITHIN:?} return boundary: {status}"
            );
            assert!(
                roster_current(&status, &["beta"])
                    && grant_words(b, "beta", &eta).is_some(),
                "PRODUCT [FX28 late-application]: holding delta prevented its healthy beta sibling from remaining current with eta's grant: {status}"
            );
            assert!(
                !roster_current(&status, &["delta"])
                    && grant_words(b, "delta", &eta).is_none(),
                "PRODUCT [FX28 late-application]: while its exact accepted event remained held, delta claimed the unapplied grant or current authority: {status}"
            );
            break record;
        }
        assert!(
            Instant::now() < return_deadline,
            "PRODUCT [FX28 late-application]: while its exact accepted event remained held, shipped status did not expose delta's local application miss by the retained {RETURN_WITHIN:?} return boundary: {status}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    println!(
        "[proof] FX-28 late-application apparatus staged: delta remains attached and fail-closed while shipped status records its local observation miss {late_record}; releasing the accepted event causes no policy action"
    );
    std::os::unix::net::UnixStream::connect(hold_release).unwrap_or_else(|e| {
        panic!(
            "APPARATUS: could not release delta's held computer-policy actor at {}: {e}",
            hold_release.display()
        )
    });
    // This watchdog diagnoses only the apparatus release acknowledgement. Product recovery below
    // keeps the original return deadline, never a fresh five-second application clock.
    let cleanup_deadline = held_deadline.max(Instant::now()) + CHANGE_SHOWN_WITHIN;
    while hold_engaged.is_file() {
        assert!(
            Instant::now() < cleanup_deadline,
            "APPARATUS: delta's exact computer-policy actor hold did not clear after its release"
        );
        std::thread::yield_now();
    }
    forward.set_delay(Duration::ZERO);
    loop {
        let status = computer(b, &["status"]);
        let ready = b.run(&["node", "list"], "").1.lines().any(|line| {
            line.split_whitespace().next() == Some("delta") && line.starts_with("delta Ready")
        });
        let grant = grant_words(b, "delta", &eta);
        assert_eq!(
            status["revision"], late_record["revision"],
            "APPARATUS: another policy superseded the exact delayed application before its same-revision recovery could be judged: miss {late_record}, status {status}"
        );
        let current = roster_current(&status, &["beta", "delta"]);
        let pending = status["pending_nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .any(|pending| pending.starts_with("delta:"));
        let observed_at = Instant::now();
        // The status snapshot precedes the separate node/grant reads. A new grant can become
        // visible between them while this earlier snapshot still reports accepted work running.
        // Wait for the complete observed state; a partial observation is not a wedge verdict.
        if ready && current && grant.is_some() && !pending {
            assert!(
                observed_at <= return_deadline,
                "PRODUCT [FX28 late-application]: delta first became Ready/current with eta's grant only after the retained {RETURN_WITHIN:?} return boundary: {status}"
            );
            assert!(
                status["application_misses"]
                    .as_array()
                    .is_some_and(|records| records.contains(&late_record)),
                "PRODUCT [FX28 late-application]: completing the accepted late application erased its recorded miss: before {late_record}, after {status}"
            );
            break;
        }
        assert!(
            observed_at < return_deadline,
            "PRODUCT [FX28 late-application]: after releasing its accepted local application, delta did not become Ready/current with eta's grant inside the retained {RETURN_WITHIN:?} return boundary; no policy toggle, detach, unlock or restart was performed: ready {ready}, grant {grant:?}, status {status}\n{}",
            db.said()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    println!(
        "[proof] delta's accepted late application completed automatically: the same actor is Ready/current with eta's grant, pending cleared, and its historical miss retained; no policy toggle, detach, unlock or restart"
    );
}

fn daemon_alive(pid: u32) -> bool {
    let out = Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "pid="])
        .output()
        .unwrap_or_else(|e| panic!("APPARATUS: could not inspect daemon pid {pid}: {e}"));
    out.status.success() && !out.stdout.is_empty()
}

fn rg8_ready(account: &Account, node: &str, listen: &str) -> Daemon {
    account.make_node(node);
    let mut daemon = Daemon::start(account, &["--node", node, "--listen", listen], &[]);
    daemon.expect_apparatus_event("its Ready node", |line| {
        line.contains(&format!("node {node} is Ready"))
    });
    daemon
}

fn rg8_pair(a: &Account, b: &Account) {
    let offer = computer(a, &["pair"]);
    let preview = computer(
        b,
        &[
            "pair",
            offer["invite_link"]
                .as_str()
                .expect("APPARATUS: pairing link"),
            "--preview",
        ],
    );
    let operation = preview["pairing"]["operation_id"]
        .as_str()
        .expect("APPARATUS: authenticated operation");
    computer(b, &["approve", operation]);
    computer(a, &["approve", operation]);
    assert!(
        wait_until(RETURN_WITHIN, || {
            computer(a, &["status"])["state"] == "confirmed"
                && computer(b, &["status"])["state"] == "confirmed"
        }),
        "APPARATUS: initial direct pairing did not confirm: {}; {}",
        computer(a, &["status"]),
        computer(b, &["status"])
    );
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "real paired computers and a relay-only restart; run in release with test-knobs"]
fn computer_management_uses_anchors_added_after_start() {
    watchdog::arm();
    let anchor_account = Account::new();
    let anchor = relay::Anchor::start(&anchor_account.data);
    let a = Account::new();
    let b = Account::new();
    let port = port_forward::free_v4_udp_port();
    let direct = format!("127.0.0.1:{port}");
    let relayed = format!("[::1]:{port}");
    let _left = rg8_ready(&a, "alpha", "127.0.0.1:0");
    let right = rg8_ready(&b, "beta", &direct);
    for (account, spec, node) in [
        (&a, anchor.v4_spec.as_str(), "alpha"),
        (&b, anchor.v4_spec.as_str(), "beta"),
    ] {
        let (ok, out, err) = account.run(&["anchor", "add", spec], "");
        assert!(ok, "APPARATUS: add anchor after daemon start: {out}{err}");
        computer(account, &["personal", node]);
    }
    rg8_pair(&a, &b);
    right.stop();
    let mut right = Daemon::start(
        &b,
        &[
            "--node",
            "beta",
            "--listen",
            &relayed,
            "--anchor",
            &anchor.v6_spec,
        ],
        &[],
    );
    right.expect_apparatus_event("beta Ready on its IPv6-only socket", |line| {
        line.contains("node beta is Ready")
    });
    let late = a.make_node("alpha-later");
    let (ok, out, err) = a.run(
        &["node", "unlock", "alpha-later", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: attach the newly created node: {out}{err}");
    let mut last = String::new();
    assert!(
        wait_until(RETURN_WITHIN, || {
            last = b.run(&["trust", "list", "--node", "beta"], "").1;
            last.contains(&late)
                && computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "PRODUCT [RG8 current anchors]: beta, reachable only through the anchor added after alpha's daemon started, did not learn alpha-later within {RETURN_WITHIN:?}: ring {last}; A {}; B {}; logs {}; {}",
        computer(&a, &["status"]), computer(&b, &["status"]), a.log(), b.log()
    );
    println!("[proof] runtime-added machine anchor carried alpha-later to the relay-only computer; both confirmed");

    // A direct route must work with no configured anchor on either computer.
    let anchor_id = anchor
        .v4_spec
        .split('@')
        .next()
        .expect("APPARATUS: anchor id");
    for account in [&a, &b] {
        let (ok, out, err) = account.run(&["anchor", "remove", anchor_id], "");
        assert!(ok, "APPARATUS: remove the machine anchor: {out}{err}");
    }
    right.stop();
    let mut right = Daemon::start(&b, &["--node", "beta", "--listen", &direct], &[]);
    right.expect_apparatus_event("beta Ready directly with no anchor", |line| {
        line.contains("node beta is Ready")
    });
    let direct_late = a.make_node("alpha-direct");
    let (ok, out, err) = a.run(
        &["node", "unlock", "alpha-direct", "--passphrase-file", "-"],
        PASS,
    );
    assert!(ok, "APPARATUS: attach direct control node: {out}{err}");
    assert!(
        wait_until(RETURN_WITHIN, || {
            b.run(&["trust", "list", "--node", "beta"], "")
                .1
                .contains(&direct_late)
                && computer(&a, &["status"])["state"] == "confirmed"
                && computer(&b, &["status"])["state"] == "confirmed"
        }),
        "PRODUCT: direct computer management depended on a removed anchor"
    );
    println!("[proof] direct control learned alpha-direct with no configured anchor");
}

#[test]
#[ignore = "real computer pairing with an address-free link; run in release"]
fn a_pairing_link_without_a_route_is_refused_at_once() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    let offered = computer(&a, &["pair"]);
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(
            offered["invite_link"]
                .as_str()
                .unwrap()
                .strip_prefix("vox-computer://")
                .unwrap(),
        )
        .expect("APPARATUS: decode real invitation");
    let mut d = vox_core::cbor::Decoder::new(&bytes);
    assert_eq!(d.array().unwrap(), 8, "APPARATUS: invitation shape");
    let version = d.uint().unwrap();
    let target = d.bytes().unwrap().to_vec();
    let invite = d.bytes().unwrap().to_vec();
    let secret = d.bytes().unwrap().to_vec();
    let expires = d.uint().unwrap();
    for _ in 0..d.array().unwrap() {
        d.text().unwrap();
    }
    d.bytes().unwrap();
    let transport = d.bytes().unwrap().to_vec();
    d.finish().unwrap();
    let mut e = vox_core::cbor::Encoder::new();
    e.array(8)
        .uint(version)
        .bytes(&target)
        .bytes(&invite)
        .bytes(&secret)
        .uint(expires)
        .array(0)
        .bytes(&vox_core::nat::bootstrap::BootstrapSet::new().to_bytes())
        .bytes(&transport);
    let link = format!(
        "vox-computer://{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(e.finish())
    );
    let started = Instant::now();
    let mut command = b
        .cmd(&["computer", "pair", &link, "--preview", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: start address-free pairing");
    while command
        .try_wait()
        .expect("APPARATUS: inspect address-free pairing")
        .is_none()
    {
        if started.elapsed() >= Duration::from_secs(2) {
            command.kill().expect("APPARATUS: stop owned slow pairing");
            let out = command
                .wait_with_output()
                .expect("APPARATUS: collect slow pairing");
            panic!(
                "PRODUCT: pairing with no address or anchor did not refuse at once (2 s): {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = command
        .wait_with_output()
        .expect("APPARATUS: collect address-free pairing");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("pairing link has no address") && err.contains("vox computer pair"),
        "PRODUCT: address-free pairing did not say why it cannot reach the computer and how to get a usable pairing code: {err}"
    );
    assert!(
        computer(&b, &["status"])["pairing"].is_null(),
        "PRODUCT: unreachable link created a pairing"
    );
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "real uncompleted signed computer proposals; run in release"]
fn either_computer_closes_a_half_signed_pairing_at_once() {
    watchdog::arm();
    for inviter_closes in [false, true] {
        let a = Account::new();
        let b = Account::new();
        let _left = rg8_ready(&a, "alpha", "127.0.0.1:0");
        let _right = rg8_ready(&b, "beta", "127.0.0.1:0");
        let alpha = a.make_node("alpha");
        let beta = b.make_node("beta");
        computer(&a, &["personal", "alpha"]);
        computer(&b, &["personal", "beta"]);
        let offer = computer(&a, &["pair"]);
        let preview = computer(
            &b,
            &["pair", offer["invite_link"].as_str().unwrap(), "--preview"],
        );
        let operation = preview["pairing"]["operation_id"].as_str().unwrap();
        let holder = if inviter_closes { &a } else { &b };
        let other = if inviter_closes { &b } else { &a };
        let (holder_node, other_id) = if inviter_closes {
            ("alpha", &beta)
        } else {
            ("beta", &alpha)
        };
        let approved = computer(holder, &["approve", operation]);
        assert!(
            approved["pairing"]["approved_here"] == true
                && approved["pairing"]["approved_there"] == false,
            "APPARATUS: did not stage exactly one signed approval: {approved}"
        );
        assert!(
            wait_until(RETURN_WITHIN, || {
                let seen = computer(other, &["status"]);
                seen["pairing"]["approved_here"] == false
                    && seen["pairing"]["approved_there"] == true
            }),
            "APPARATUS: the other computer did not retain the holder's signature before close: {}",
            computer(other, &["status"])
        );
        let started = Instant::now();
        let (ok, out, err) = holder.run(&["computer", "cancel", operation], "");
        assert!(
            ok && started.elapsed() < Duration::from_secs(2),
            "PRODUCT: holder could not close its half-signed pairing at once, inviter={inviter_closes}: {out}{err}"
        );
        let expiry = approved["pairing"]["expires_ms"].as_u64().unwrap();
        assert!(
            out.contains(&format!("can still complete its side until Unix ms {expiry}"))
                && out.contains("would then count this computer in its group")
                && out.contains("This computer will refuse it")
                && out.contains(&format!("vox computer cancel {operation}")),
            "PRODUCT: signed close omitted the late-completion risk, expiry, local refusal or other-side cancel command: {out}{err}"
        );
        let completed = computer(other, &["approve", operation]);
        assert!(
            completed["pairing"].is_null()
                && completed["computers"].as_array().is_some_and(|peers| peers.len() == 2)
                && matches!(completed["state"].as_str(), Some("applying" | "confirmed" | "expired")),
            "PRODUCT: the other computer did not complete its enrollment after the local close: {completed}"
        );
        assert!(
            wait_until(RETURN_WITHIN + Duration::from_secs(5), || {
                matches!(
                    computer(other, &["status"])["state"].as_str(),
                    Some("confirmed" | "expired")
                )
            }),
            "PRODUCT: late completion never reported convergence or its causal miss: {}",
            computer(other, &["status"])
        );
        let closed = computer(holder, &["status"]);
        assert!(
            closed["state"] == "individual"
                && closed["computers"].as_array().is_some_and(|peers| peers.is_empty())
                && closed["pairing"].is_null(),
            "PRODUCT: late approval reactivated the locally closed pairing, inviter={inviter_closes}: {closed}"
        );
        let (ok, trusted, err) = holder.run(&["trust", "list", "--node", holder_node], "");
        assert!(
            ok && !trusted.contains(other_id),
            "PRODUCT: closer gained trust after the other side's late approval: {trusted}{err}"
        );
        eprintln!("PRODUCT GREEN: inviter_closes={inviter_closes}; other side completed, closer stayed individual with no pairing or new trust");
        let next = computer(holder, &["pair"]);
        assert!(
            next["invite_link"].is_string(),
            "PRODUCT: closed proposal prevents a new invitation: {next}"
        );
    }
}

#[test]
#[ignore = "real computer status across pairing states; run in release"]
fn computer_status_opens_with_where_it_stands_and_the_next_command() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    let check = |account: &Account, state: &str, next: &str| {
        let (ok, out, err) = account.run(&["computer", "status"], "");
        let mut lines = out.lines();
        assert!(
            ok && lines.next().is_some_and(|line| line.starts_with(state))
                && lines.next().is_some_and(|line| line.starts_with(next)),
            "PRODUCT: computer status did not open with its position and next command: {out}{err}"
        );
    };
    check(
        &a,
        "This computer is not in a group.",
        "Next: vox computer pair",
    );
    let offer = computer(&a, &["pair"]);
    check(
        &a,
        "This computer is waiting for pairing.",
        "Next: vox computer cancel ",
    );
    let preview = computer(
        &b,
        &["pair", offer["invite_link"].as_str().unwrap(), "--preview"],
    );
    let operation = preview["pairing"]["operation_id"].as_str().unwrap();
    check(
        &b,
        "This computer needs your pairing approval.",
        "Next: vox computer approve ",
    );
    computer(&b, &["approve", operation]);
    check(
        &b,
        "This computer approved pairing; the other approval has not arrived.",
        "Next: vox computer cancel ",
    );
    computer(&a, &["approve", operation]);
    assert!(
        wait_until(RETURN_WITHIN, || computer(&a, &["status"])["state"]
            == "confirmed"
            && computer(&b, &["status"])["state"] == "confirmed"),
        "APPARATUS: status group did not confirm"
    );
    check(
        &a,
        "This computer is in a group with ",
        "Next: vox computer pair",
    );
}

#[test]
#[ignore = "real paired nodes and room pause refusals; run in release"]
fn a_refused_room_pause_names_the_node_and_command_that_can_pause() {
    watchdog::arm();
    let a = Account::new();
    let b = Account::new();
    let _left = rg8_ready(&a, "alpha", "127.0.0.1:0");
    let _right = rg8_ready(&b, "owner", "127.0.0.1:0");
    let agent = a.make_node("agent");
    let beta = b.make_node("beta");
    for (account, node) in [(&a, "agent"), (&b, "beta")] {
        let (ok, out, err) = account.run(&["node", "unlock", node, "--passphrase-file", "-"], PASS);
        assert!(ok, "APPARATUS: attach pause node: {out}{err}");
    }
    computer(&a, &["personal", "alpha"]);
    computer(&b, &["personal", "owner"]);
    rg8_pair(&a, &b);
    let alpha = computer(&a, &["status"])["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["name"] == "alpha")
        .unwrap()["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let room = make_room(&a, "alpha");
    let (ok, link, err) = a.run(&["room", "link", &room, "--node", "alpha"], "");
    assert!(ok, "APPARATUS: pause room link: {link}{err}");
    let link = link
        .lines()
        .find(|line| line.starts_with("vox://"))
        .unwrap();
    let full_room = &link["vox://".len()..][..52];
    for (account, node) in [(&a, "agent"), (&b, "beta")] {
        let (ok, out, err) = account.run(
            &[
                "room",
                "join",
                link,
                "--node",
                node,
                "--passphrase-file",
                "-",
            ],
            ROOM_PASS,
        );
        assert!(ok, "APPARATUS: pause member join: {out}{err}");
    }
    // A join returns when the joiner got in, not when the room's other nodes took its entries:
    // until then beta answers no member's stream. Wait for what `vox room roster` shows on beta
    // and on alpha: all three members, and no key of theirs still waiting.
    assert!(
        wait_until(RETURN_WITHIN, || {
            [(&b, "beta"), (&a, "alpha")]
                .into_iter()
                .all(|(account, node)| {
                    let (ok, members, said) =
                        account.run(&["room", "roster", full_room, "--node", node], "");
                    ok && [&alpha, &agent, &beta]
                        .into_iter()
                        .all(|member| members.lines().any(|line| line == member.as_str()))
                        && !said.contains("is owed your key")
                })
        }),
        "APPARATUS: the two joins did not settle on beta and alpha: {:?}; {:?}",
        b.run(&["room", "roster", full_room, "--node", "beta"], ""),
        a.run(&["room", "roster", full_room, "--node", "alpha"], "")
    );
    let command = format!("vox room pause {full_room} {beta} --node alpha");
    let (ok, out, err) = a.run(&["room", "pause", full_room, &beta, "--node", "agent"], "");
    let said = format!("{out}{err}");
    assert!(
        !ok && said.contains("alpha") && said.contains(&command),
        "PRODUCT: refused pause from {agent} did not name permitted alpha ({alpha}) and its command {command:?}: {said}"
    );
    let (ok, out, err) = a.run(
        &[
            "room", "pause", full_room, &beta, "--node", "alpha", "--json",
        ],
        "",
    );
    assert!(
        ok && out.contains("\"paused\":true"),
        "PRODUCT: the refusal's command did not pause beta: {out}{err}"
    );
    let command = format!("vox room resume {full_room} {beta} --node alpha");
    let (ok, out, err) = a.run(&["room", "resume", full_room, &beta, "--node", "agent"], "");
    let said = format!("{out}{err}");
    assert!(
        !ok && said.contains(&command)
            && !said.contains(&format!("vox room pause {full_room} {beta} --node alpha")),
        "PRODUCT: refused resume did not name the resume command, or advised pausing instead: {said}"
    );
    let (ok, out, err) = a.run(
        &[
            "room", "resume", full_room, &beta, "--node", "alpha", "--json",
        ],
        "",
    );
    assert!(
        ok && out.contains("\"paused\":false"),
        "PRODUCT: the refusal's resume command did not resume beta: {out}{err}"
    );
    computer(&b, &["personal", "beta"]);
    // A node's room gate opens at a new policy revision only once that node's binding is
    // derived at it; "confirmed" alone says the computers exchanged it, not that each node
    // applied it. Wait for what `vox computer status` shows: alpha's computer names beta
    // personal, and every node of both computers is bound at its computer's revision.
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (left, right) = (computer(&a, &["status"]), computer(&b, &["status"]));
            left["state"] == "confirmed"
                && right["state"] == "confirmed"
                && left["nodes"].as_array().is_some_and(|nodes| {
                    nodes
                        .iter()
                        .any(|node| node["name"] == "beta" && node["personal"] == true)
                })
                && roster_current(&left, &["alpha", "agent"])
                && roster_current(&right, &["owner", "beta"])
        }),
        "APPARATUS: new personal role did not settle"
    );
    let (ok, out, err) = a.run(&["room", "pause", full_room, &beta, "--node", "agent"], "");
    let said = format!("{out}{err}");
    assert!(
        !ok && said.contains("no node of this computer can pause")
            && said.contains(&format!("vox room pause {full_room} {beta} --node beta")),
        "PRODUCT: no-driver pause refusal did not name beta's own command on its computer: {said}"
    );
}

/// CJ-11: an old basis stays suppressed while a deliberate fresh admission can be trusted.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "two paired computers and a fresh room admission; release with test-knobs,optional-proofs"]
fn computer_removal_offers_only_a_fresh_basis() {
    let journey = RoomTrustJourney::new(false);
    let link = removal_link(&journey.a, "alpha", &journey.healthy);
    removal_join(&journey.b, "beta", &link);
    assert!(
        wait_until(RETURN_WITHIN, || journey
            .a
            .run(&["room", "roster", &journey.healthy, "--node", "alpha"], "")
            .1
            .contains(&journey.beta)),
        "APPARATUS: beta's old membership was not visible before removal"
    );
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    computer(
        &journey.a,
        &[
            "remove",
            &journey.beta_computer,
            "--confirm",
            &frontier,
            "--keep-rooms",
        ],
    );
    assert!(
        wait_until(CHANGE_SHOWN_WITHIN, || grant_words(
            &journey.a,
            "alpha",
            &journey.beta
        )
        .is_none()),
        "APPARATUS: removal did not reach the saved keyring"
    );
    let (ok, old, err) = journey.a.run(&["trust", "offers", "--node", "alpha"], "");
    assert!(
        ok && !old.contains(&journey.beta),
        "PRODUCT: the kept room offered the removed computer's old basis again: {old}{err}"
    );
    let mut leave_answer = String::new();
    let mut leave_fault = false;
    let left = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey
            .b
            .run(&["room", "leave", &journey.healthy, "--node", "beta"], "");
        leave_answer = format!("{out}{err}");
        if ok {
            return true;
        }
        if !leave_answer.contains("computer trust changed while this command was being applied") {
            leave_fault = true;
            return true;
        }
        false
    });
    assert!(
        left && !leave_fault,
        "APPARATUS: beta leaves before its fresh admission: {leave_answer}"
    );
    assert!(
        wait_until(RETURN_WITHIN, || {
            let (ok, roster, _) = journey
                .a
                .run(&["room", "roster", &journey.healthy, "--node", "alpha"], "");
            ok && !roster.contains(&journey.beta)
        }),
        "APPARATUS: alpha never read the departure from an available roster"
    );
    removal_join(&journey.b, "beta", &link);
    let mut shown = String::new();
    let offered = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = journey.a.run(&["trust", "offers", "--node", "alpha"], "");
        shown = format!("{out}{err}");
        ok && shown.contains(&journey.beta)
    });
    assert!(
        offered,
        "PRODUCT: a fresh admission was not offered for trust: {shown}"
    );
    let rooms = shown
        .lines()
        .find(|line| line.starts_with("  in "))
        .unwrap_or("");
    assert!(rooms.contains("healthy") && !rooms.contains("\"alpha\""),
        "PRODUCT: the offer did not separate the fresh healthy basis from the old kept alpha basis: {shown}");
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "paired computers and a room administered elsewhere; release with test-knobs,optional-proofs"]
fn computer_removal_names_a_room_without_a_local_admin() {
    let journey = RoomTrustJourney::new(false);
    let room = make_room(&journey.c, "gamma");
    let link = removal_link(&journey.c, "gamma", &room);
    removal_join(&journey.a, "alpha", &link);
    removal_join(&journey.b, "beta", &link);
    assert!(
        wait_until(RETURN_WITHIN, || journey
            .a
            .run(&["room", "roster", &room, "--node", "alpha"], "")
            .1
            .contains(&journey.beta)),
        "APPARATUS: the unauthorised room did not show beta before removal"
    );
    let frontier = computer(&journey.a, &["status"])["frontier"]
        .as_str()
        .unwrap()
        .to_owned();
    computer(
        &journey.a,
        &["remove", &journey.beta_computer, "--confirm", &frontier],
    );
    let (ok, shown, err) = journey.a.run(&["computer", "status"], "");
    assert!(
        ok && shown.contains(&full_room_id(&link, &room))
            && shown.contains(&journey.beta)
            && shown.contains("no local node may evict")
            && shown.contains("vox room remove-member"),
        "PRODUCT: the unadministered room, removed node and command were not named: {shown}{err}"
    );
}

#[cfg(feature = "optional-proofs")]
fn removal_wait_room_open(account: &Account, node: &str, room: &str) {
    let mut last = String::new();
    let opened = wait_until(RETURN_WITHIN, || {
        let (ok, out, err) = account.run(&["room", "roster", room, "--node", node], "");
        last = format!("{out}{err}");
        ok
    });
    assert!(opened, "APPARATUS: {node}'s restarted room {room} did not expose a readable roster; product reported: {last}");
}
