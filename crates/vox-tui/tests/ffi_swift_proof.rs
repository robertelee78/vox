//! PRD-001 R30/R31, ADR-014 M-2–M-6 — **a Swift app uses Vox through VoxFFI**, proved with the
//! shipped artifact driven the way an app drives it.
//!
//! `scripts/build-xcframework.sh` builds `VoxFFI.xcframework` and its Swift bindings; two Swift
//! programs (`crates/vox-ffi/swift-harness/{client,node}/main.swift`) are compiled with `swiftc`
//! against the macOS slice, so what runs is the static library an app links and the Swift an app
//! calls — nothing in between. Every other participant is the shipped `vox` binary, driven by the
//! real `vox` verbs.
//!
//! **The macOS app's client** (`VoxClient`, ADR-014 M-2): the Swift program hosts no node. It
//! reaches the account's real `vox daemon`, attaches a node made by `vox node create` with that
//! node's passphrase, and acts as it. What must hold:
//!
//! 1. It joins a room a peer (a second `vox daemon`, its own data root) created, and its post shows
//!    in the peer's `vox room read`; read back at once, its own room holds the post: a post is
//!    answered once the node has it.
//! 2. A message the peer posts reaches the Swift program **through its listener**. The program
//!    subscribes before it joins, as Vox.app does; the join opens the room, which ends that
//!    observation, and the program subscribes again, as Vox.app does.
//! 3. A service the peer shares (`vox service add`) is listed by `services` at the address the
//!    app's own `vox service list` prints, with the commands (each with the canonical address)
//!    and needs `vox service list --json` gives (ADR-028 S-3, #444); `forward` to that address
//!    carries bytes to the peer's
//!    service and back; `stopForward` ends it; `status` is the report `vox status --json` gives
//!    for the same node (ADR-014 #436).
//! 4. A file the app shares to the peer (`share`, with a note) is served: the peer's node pulls
//!    it by itself into its files directory, byte for byte, and `shares` lists it as the app's own
//!    `vox share list` does. A file the peer shares to the app (`vox share --to`) is pulled by the
//!    app's node by itself, and `pulled` gives where, byte for byte (ADR-028 F-1–F-4, #436).
//! 5. `lanUp` brings the app's node onto the room's family LAN through the root helper, here a
//!    stand-in answering the helper's protocol (apparatus, no root: `support/lan_standin.rs`):
//!    the helper is asked for the node's LAN addresses, the answer names the interface it handed
//!    over, the LAN says the port it was told to allow, and `lanDown` takes it down (ADR-013,
//!    ADR-014 M-10, #439). The real helper and `utun` are `scripts/family-lan-proof.sh`.
//! 6. When the client closes, the daemon detaches the node it attached (`vox node list` says
//!    `detached`): the app's hold ends with it (M-6).
//!
//! 6. **One-step sharing** (ADR-028 S-4, #444): with a stand-in listening on every interface,
//!    `listening` lists it (its port, `every_interface`) and says under the list that another
//!    user's listeners may be missing; `servicePreview` says, before anything is shared, that it
//!    listens on every interface; `serviceAdd` with the preview's tag and endpoint shares it, and
//!    the peer reaches it by its own `vox service list` and `vox forward`.
//!
//! 7. **What a message carries for showing, and a room's name**: a message the peer posts with
//!    a link carries the card the peer's node fetched (ADR-028 F-10), and `read` gives its title,
//!    description and image; the image the peer's file share announced (F-9) comes with its
//!    dimensions, a JPEG thumbnail and a BlurHash. Once the peer has pulled the app's file share
//!    whole, `pulledBy` names it, by the app's name for it, against that share's announcement
//!    (F-7). `renameRoom` on the peer's room is refused
//!    with the node's own sentence; on a room the app created and the peer joined, it renames
//!    the room for both, and the peer's own `vox room list` shows the new name (R-1). The card
//!    is fetched from a local server, so this test needs `--features vox-tui/test-knobs`
//!    (`VOX_TEST_CARD_ALLOW`) and refuses as CANNOT MEASURE without it. A successful rename
//!    returns the exact authenticated entry it appended, and the peer's shipped room order must
//!    contain that same entry.
//!
//! 8. **A Session, as the app reads it** (ADR-029 SC-1, CL-1, CL-2, #554): a session of the app's
//!    own node, staged through its real hook with Claude Code's own hook JSON (a prompt, a Bash
//!    call and its result, a second call that asks permission and is left waiting), is listed by
//!    `sessions` with one request waiting on the app (`pending` 1); `sessionRead` gives its
//!    entries line for line as `vox room session --json` prints them on the app's own data root,
//!    the request open with its reference; and the listener heard the room's Sessions change
//!    (news of a Session's entries rides that one callback since 7bc390c74).
//!
//! 9. **A file addressed to someone else** (ADR-028 F-3, D5): the peer shares a file addressed to
//!    itself alone. Its card says whom it is for (`to`, the peer) and that its sharer is in the
//!    keyring; the app's node does not pull it by itself; `get` pulls it when asked, verified,
//!    byte for byte, into the node's files directory, and no pull of it is left pending.
//! 10. **What a retention change starts from** (D14): `retentionSecs` gives the room's own value,
//!     7 days once the app sets it so, never a default.
//!
//! Mutant for (3): `services` drops the address (`SharedService.address` empty): red PRODUCT.
//! Mutant for (3): the FFI's commands carry the readable address: red PRODUCT.
//! Mutant for (6): `servicePreview` says no warning: red PRODUCT.
//! Mutants for (7), one per claim, each red PRODUCT: `RoomMessage.card` always nil;
//! `RoomMessage.image` always nil; `renameRoom` answers without asking the node or discards the
//! appended entry; `pulledBy` always empty.
//! 8b. **Drive over another node's Session, as the app keeps it** (#662): the peer opens a
//!    Session through its hook and gives the app's node drive, typed at a terminal; the app holds
//!    drive with the entry. The peer takes drive back: within 30 s the listener hears the room's
//!    Sessions change, and `sessions` says the app may no longer drive. The peer gives drive again
//!    and writes a second entry: within 30 s the listener hears the change again, `sessions` says
//!    it may drive, and `sessionRead` gives both entries. An app reads a room's Sessions again only
//!    when its listener says so, so an unheard change leaves it showing a stale capability. The
//!    room's unread, what waits on the app (needs you), and the messages and notices its listener
//!    was given are the same after as before: the change shows nowhere else.
//!
//! Mutant for (8): `sessionRead` gives each entry's kind for its line: red PRODUCT.
//! Mutant for (8b): no Session news when another node's key moves away from this one: the revoke
//! is not heard, red PRODUCT.
//! Mutant for (9): the node answers `get` without pulling: red PRODUCT.
//! Mutant for (10): `retentionSecs` gives 30 days whatever the room keeps: red PRODUCT.
//!
//! **The iOS app's embedded node** (`VoxNode`, ADR-026 S-4's exception): the Swift program runs
//! the node in its own process, against a real `vox daemon`. What must hold:
//!
//! 1. The embedded node joins a room the daemon created, and its post shows in the
//!    daemon's `vox room read`.
//! 2. A message the daemon posts reaches the Swift program **through its event
//!    listener**.
//! 3. An app stream from Swift to a `vox app listen` on the daemon carries a mebibyte
//!    there and back, SHA-256 equal, and a datagram flow carries 100 datagrams there and
//!    back.
//! 4. **An ask, an answer and a reply** (ADR-057 H-1): a session of the daemon's node asks with
//!    `vox room post --type ask`, tagged; the embedded node answers it, asks a question of its
//!    own, and replies to its own answer. The daemon's `vox room read --json` reads each as a
//!    daemon client's post reads: its type, its reply target, its thread (the ask, where the
//!    conversation starts) and the ask's tags, a hop spent for each reply. A reply to a message
//!    the embedded node cannot read is refused in the words `vox room post` gives for it.
//! 5. **Files** (ADR-057 H-28, IO-20; ADR-028 F-1–F-4), random bytes each. (a) The embedded node
//!    shares a file addressed to the daemon, with a note: `share` answers with its name, SHA-256
//!    and announcement, `shares` lists it, the daemon's `vox room read --json` reads one `file`
//!    message by the app carrying the note, the addressee, the name and the SHA-256, and the
//!    daemon's `vox room get` pulls the same bytes. (b) The daemon shares a file addressed to
//!    itself; the embedded node's `get` pulls it when asked into its own files directory, the
//!    same bytes, `pullStates` said it was being pulled (and of what size) while it came and
//!    says nothing of it once it landed, and `pulled` lists it. (c) One byte of a file the daemon
//!    shared changes after it was announced: the embedded node's `get` is refused for not
//!    matching the announcement, and nothing of it is kept. (d) The embedded node shares a file
//!    to the room and the app closes: the daemon's `vox room get` says the sharer could not be
//!    reached and may be offline, and nothing is written. The app opens again on the
//!    same data directory: once the daemon reads its post, `vox room get` pulls the same bytes.
//!    (e) The app stops trusting the daemon: the daemon's `vox room get` of that share is
//!    refused, and nothing is written.
//!
//! Mutant for (4): the embedded node's post drops its reply target (`env.re = None` before it
//! is sent): red PRODUCT, the daemon reads the answer replying to nothing.
//! Mutant for (5c): the pull skips its SHA-256 check (`receive` in `vox-core`'s `pulls.rs`): red
//! PRODUCT, the changed file is kept.
//! Mutant for (5a): the embedded node stops serving its share as soon as it is posted: red
//! PRODUCT, the daemon's `vox room get` is refused in the product's words.
//! Mutant for (5a): the share posts no offer, its announcement going out as a plain `say`
//! (`announce` in `vox-core`'s `shares.rs`) while `share` still answers with its entry: red
//! PRODUCT, the daemon's `vox room get` says no offer in the room matches.

#![cfg(target_os = "macos")]

#[path = "support/test_knobs.rs"]
mod test_knobs;
#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/lan_standin.rs"]
mod lan_standin;

// The port forwards the iOS journey moves its node between, and what they are built on.
#[path = "support/port_forward.rs"]
mod port_forward;
#[path = "support/relay.rs"]
mod relay;
#[path = "support/world.rs"]
mod world;
// `world.rs` includes `typed.rs`; a second include is a duplicate module.
use world::typed;

use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const TIMEOUT: Duration = Duration::from_secs(120);

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A child, killed by its PID however the test ends, and what it said on stderr when [`watch`]
/// read it.
struct Proc(Arc<Mutex<Child>>, Arc<Mutex<Vec<String>>>);

impl Proc {
    fn new(child: Child) -> Self {
        Self(Arc::new(Mutex::new(child)), Arc::default())
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let mut child = self.0.lock().unwrap();
        let _ = child.kill();
        let _ = child.wait();
    }
}

struct Daemon {
    data: PathBuf,
    cfg: PathBuf,
    /// The identity passphrase its verbs are given.
    identity: &'static str,
}

impl Daemon {
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(VOX);
        c.args(args)
            .env("VOX_DATA_DIR", &self.data)
            .env("VOX_CONFIG_DIR", &self.cfg)
            .env("VOX_IDENTITY_PASSPHRASE", self.identity)
            .env_remove("VOX_ROOM")
            .env_remove("VOX_ANCHORS");
        c
    }

    fn run(&self, args: &[&str], stdin: &str) -> String {
        // A keyring change's passphrase is typed at a terminal, as a person types it (ADR-028
        // K-13).
        if typed::is_keyring_change(args) {
            let (ok, shown) = typed::keyring(&self.command(args));
            assert!(
                ok,
                "PRODUCT (staging): `vox {}` failed: {shown}",
                args.join(" ")
            );
            return shown;
        }
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "PRODUCT (staging): `vox {}` failed: {}{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// The two Swift programs, built once for every test in this binary.
struct Harnesses {
    /// `swift-harness/client`: the macOS app's `VoxClient`.
    client: PathBuf,
    /// `swift-harness/node`: the iOS app's `VoxNode`.
    node: PathBuf,
}

/// Build the xcframework and both harnesses, exactly as a person would, once.
fn harnesses() -> &'static Harnesses {
    static BUILT: OnceLock<(tempfile::TempDir, Harnesses)> = OnceLock::new();
    &BUILT
        .get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let built = build_harnesses(dir.path());
            (dir, built)
        })
        .1
}

fn build_harnesses(out: &Path) -> Harnesses {
    // The macOS slice is all a macOS app links, and all this proof runs.
    build_xcframework(out, "macos");
    let lib = out.join("VoxFFI.xcframework/macos-arm64");
    let swiftc = |program: &str| {
        let harness = out.join(format!("{program}-harness"));
        let swiftc = Command::new("swiftc")
            .arg("-O")
            .arg("-o")
            .arg(&harness)
            .arg(root().join(format!("crates/vox-ffi/swift-harness/{program}/main.swift")))
            .arg(out.join("swift/vox_ffi.swift"))
            .arg("-I")
            .arg(lib.join("Headers"))
            .arg("-L")
            .arg(&lib)
            .args([
                "-lvox_ffi",
                "-framework",
                "Security",
                "-framework",
                "SystemConfiguration",
            ])
            .output()
            .expect("APPARATUS: could not start swiftc");
        assert!(
            swiftc.status.success(),
            "PRODUCT (staging): swiftc refused the {program} harness against the generated \
             bindings: {}",
            String::from_utf8_lossy(&swiftc.stderr)
        );
        harness
    };
    Harnesses {
        client: swiftc("client"),
        node: swiftc("node"),
    }
}

/// `scripts/build-xcframework.sh` into `out`, with the slices `XCFRAMEWORK_SLICES` names.
fn build_xcframework(out: &Path, slices: &str) {
    // The script runs rustup and cargo: they get the operator's toolchain homes. Under the
    // proof's temporary HOME the rustup proxy found no toolchain, downloaded a bare one, and the
    // script refused for want of the iOS targets the operator's toolchain has.
    let built = watchdog::temp_home::real_toolchain(
        Command::new(root().join("scripts/build-xcframework.sh"))
            .env("OUT", out)
            .env("XCFRAMEWORK_SLICES", slices),
    )
    .output()
    .expect("APPARATUS: could not start build-xcframework.sh");
    if !built.status.success() {
        // A red names its reason and its side. This is the proof building the library it runs
        // against, before any product step: a build that fails is the apparatus's (APPARATUS),
        // and a Rust target this machine lacks is a precondition unmet. It was called PRODUCT
        // (staging), which a build cut short by the machine's compiler cache ("can't find crate
        // for `zeroize_derive`", 2026-10-08) is not.
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&built.stdout),
            String::from_utf8_lossy(&built.stderr)
        );
        let errors: Vec<&str> = said
            .lines()
            .filter(|l| l.starts_with("error"))
            .take(5)
            .collect();
        let side = if said.contains("is not installed; run: rustup target add") {
            "CANNOT MEASURE (precondition unmet): this machine lacks a Rust target the \
             xcframework needs"
        } else {
            "APPARATUS: the proof's own build of the xcframework failed"
        };
        panic!(
            "{side}: build-xcframework.sh exited {}; its errors:\n{}\nall it said:\n{said}",
            built.status,
            errors.join("\n")
        );
    }
}

/// What [`watch`] sends last once the program has ended: how (its exit status), and the last of
/// what it said on stderr.
const ENDED: &str = "\0ended: ";
/// What [`watch`] sends last when the program's output could not be read.
const UNREADABLE: &str = "\0unreadable: ";

/// Read a child's stdout on a thread, as lines, and its stderr if that is piped (kept, and shown
/// in this test's output as it comes). Once its stdout ends and the child has exited, the last
/// line is [`ENDED`]; if its output cannot be read, it is [`UNREADABLE`].
fn watch(mut child: Child) -> (Proc, mpsc::Receiver<String>) {
    let out = child
        .stdout
        .take()
        .expect("APPARATUS: the program's stdout is not piped");
    let err = child.stderr.take();
    let proc = Proc::new(child);
    let err = err.map(|err| {
        let said = Arc::clone(&proc.1);
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                eprintln!("{line}");
                said.lock().unwrap().push(line);
            }
        })
    });
    let (child, said) = (Arc::clone(&proc.0), Arc::clone(&proc.1));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(format!("{UNREADABLE}{e}"));
                    return;
                }
            }
        }
        let status = loop {
            match child.lock().unwrap().try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    let _ = tx.send(format!("{UNREADABLE}waiting for it to end: {e}"));
                    return;
                }
            }
        };
        let tail = match err {
            Some(err) => {
                let _ = err.join();
                let said = said.lock().unwrap();
                format!("{:?}", &said[said.len().saturating_sub(20)..])
            }
            None => "not kept (inherited, above in this test's output, or discarded)".to_owned(),
        };
        let _ = tx.send(format!("{ENDED}{status}; the last of its stderr: {tail}"));
    });
    (proc, rx)
}

/// The verdict on a [`watch`] line that says the program is gone, waiting for `what`: it ended
/// without saying it (PRODUCT), or its output could not be read (APPARATUS).
fn gone(line: &str, what: &str, seen: &Arc<Mutex<Vec<String>>>) {
    if let Some(how) = line.strip_prefix(ENDED) {
        panic!(
            "PRODUCT: the program ended without saying {what:?}: {how}; it said: {:?}",
            seen.lock().unwrap()
        );
    }
    if let Some(why) = line.strip_prefix(UNREADABLE) {
        panic!(
            "APPARATUS: the program's output could not be read ({why}) before it said {what:?}; \
             it said: {:?}",
            seen.lock().unwrap()
        );
    }
}

/// Wait for a line starting with `prefix`, keeping every line seen. An `ERROR` line, or the
/// program ending without saying it, is the product's; its output unreadable is the apparatus's;
/// a line that never comes while it runs is CANNOT MEASURE, never a product verdict on elapsed
/// time (ADR-018 §6).
fn expect(rx: &mpsc::Receiver<String>, seen: &Arc<Mutex<Vec<String>>>, prefix: &str) -> String {
    if let Some(l) = seen.lock().unwrap().iter().find(|l| l.starts_with(prefix)) {
        return l.clone();
    }
    let until = Instant::now() + TIMEOUT;
    while Instant::now() < until {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                gone(&line, prefix, seen);
                seen.lock().unwrap().push(line.clone());
                if line.starts_with("ERROR") {
                    panic!("PRODUCT: a VoxFFI call failed in the Swift program: {line}");
                }
                if line.starts_with(prefix) {
                    return line;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                "APPARATUS: the reader of the program's output stopped before it said \
                 {prefix:?}; it said: {:?}",
                seen.lock().unwrap()
            ),
        }
    }
    panic!(
        "CANNOT MEASURE: the program, still running, gave no {prefix:?} within the proof's \
         {TIMEOUT:?} (each line follows a VoxFFI call answering); it said: {:?}",
        seen.lock().unwrap()
    );
}

impl Daemon {
    /// Start a real `vox daemon` on this data root with `stdin` piped in, and wait until its
    /// control socket is up. Its stdout is kept read for as long as it runs.
    fn start(&self, stdin: &str) -> (Proc, mpsc::Receiver<String>) {
        self.start_on("127.0.0.1:0", &[], stdin)
    }

    /// [`Daemon::start`] listening on `listen`, with `env` set for the daemon alone.
    fn start_on(
        &self,
        listen: &str,
        env: &[(&str, &str)],
        stdin: &str,
    ) -> (Proc, mpsc::Receiver<String>) {
        let mut daemon = self
            .command(&["daemon", "--listen", listen])
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("APPARATUS: could not start vox daemon");
        daemon
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let (daemon, out) = watch(daemon);
        let seen = Arc::new(Mutex::new(Vec::new()));
        expect(&out, &seen, "vox daemon: control socket");
        (daemon, out)
    }

    /// A room this daemon's node creates, and its link.
    fn room(&self) -> (String, String) {
        self.run(
            &[
                "room",
                "create",
                "--passphrase-file",
                "-",
                "--name",
                "calls",
            ],
            "room passphrase\n",
        );
        let room = self
            .run(&["room", "list"], "")
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        let link = self.run(&["room", "link", &room], "").trim().to_owned();
        (room, link)
    }

    /// Its node's identity, made by `vox id` as a person setting up a profile would.
    fn id(&self) -> String {
        let fp = self.run(&["id"], "").trim().to_owned();
        assert_eq!(
            fp.len(),
            vox_core::node::link::B32_DIGEST_LEN,
            "PRODUCT: `vox id` must print the whole fingerprint: {fp:?}"
        );
        fp
    }

    /// Wait until this daemon's `vox room read` shows `text`, and return what it showed.
    fn read_until(&self, room: &str, text: &str) -> String {
        let until = Instant::now() + TIMEOUT;
        let mut read = String::new();
        while Instant::now() < until {
            read = self.run(&["room", "read", room], "");
            if read.contains(text) {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        read
    }
    /// Wait until this daemon's `vox room read --json` holds a row for each of `bodies`, and
    /// return its rows. What decides is the daemon's own read: a row it shows is measured. One
    /// it has not shown when this stops waiting is not measured either way (ADR-018 §6), and the
    /// give-up says what the daemon last read.
    fn rows_until(&self, room: &str, bodies: &[&str]) -> Vec<serde_json::Value> {
        let until = Instant::now() + TIMEOUT;
        loop {
            let rows: Vec<serde_json::Value> = self
                .run(&["room", "read", room, "--json"], "")
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            if bodies
                .iter()
                .all(|b| rows.iter().any(|r| r["envelope"]["body"] == *b))
            {
                return rows;
            }
            assert!(
                Instant::now() < until,
                "CANNOT MEASURE: the daemon's `vox room read` had not shown {bodies:?} when this \
                 proof stopped waiting ({TIMEOUT:?}); what it last read: {rows:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// The row whose message says `body`.
fn row(rows: &[serde_json::Value], body: &str) -> serde_json::Value {
    rows.iter()
        .find(|r| r["envelope"]["body"] == body)
        .cloned()
        .unwrap_or_default()
}

/// How a [`watch`]ed program that said `said` then ended, from [`watch`]'s last line: its exit
/// status and the last of its stderr. Its output unreadable is APPARATUS ([`gone`]); one still
/// running when this stops waiting is CANNOT MEASURE (ADR-018 §6).
fn ended(rx: &mpsc::Receiver<String>, seen: &Arc<Mutex<Vec<String>>>, said: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                if let Some(how) = line.strip_prefix(ENDED) {
                    return how.to_owned();
                }
                gone(&line, "its end", seen);
                seen.lock().unwrap().push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => assert!(
                Instant::now() < until,
                "CANNOT MEASURE: the program said {said:?} and was still running when this proof \
                 stopped waiting ({TIMEOUT:?}); it said: {:?}",
                seen.lock().unwrap()
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                "APPARATUS: the reader of the program's output stopped before it ended; it said: \
                 {:?}",
                seen.lock().unwrap()
            ),
        }
    }
}

/// The node harness said `said`, its `unmeasured` line: it stopped waiting with its node alive,
/// and is to stop its node and exit 3. Only that end is CANNOT MEASURE; any other is the
/// program's own, PRODUCT, quoted with its status and the last of its stderr.
fn unmeasured(rx: &mpsc::Receiver<String>, seen: &Arc<Mutex<Vec<String>>>, said: &str) -> ! {
    let how = ended(rx, seen, said);
    if how.starts_with("exit status: 3;") {
        panic!("CANNOT MEASURE: {said}");
    }
    panic!("PRODUCT: the Swift program said {said:?}, then ended {how}");
}

/// A `vox app listen` on the daemon whose output is fed straight back into it: an echo.
/// `limit` bytes are echoed, then its input ends.
fn echo_listener(d: &Daemon, room: &str, label: &str, limit: Option<usize>) -> Proc {
    let mut child = d
        .command(&["app", "listen", room, label])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut from = child.stdout.take().unwrap();
    let mut into: ChildStdin = child.stdin.take().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        let mut echoed = 0;
        while limit.is_none_or(|l| echoed < l) {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if into.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    let _ = into.flush();
                    echoed += n;
                }
            }
        }
    });
    Proc::new(child)
}

/// A local web server answering `/page` with a page naming a title, a description and an image,
/// and `/img.png` with [`CARD_IMAGE`].
fn card_server() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("APPARATUS: bind the link card's local server");
    let at = listener
        .local_addr()
        .expect("APPARATUS: the server's address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let path = String::from_utf8_lossy(&head)
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let (ty, body): (&str, Vec<u8>) = if path == "/img.png" {
                ("image/png", CARD_IMAGE.to_vec())
            } else {
                (
                    "text/html; charset=utf-8",
                    b"<html><head><title>Fallback</title>\
                      <meta property=\"og:title\" content=\"The quarterly report\">\
                      <meta property=\"og:description\" content=\"Numbers &amp; notes for Q3\">\
                      <meta property=\"og:image\" content=\"/img.png\"></head></html>"
                        .to_vec(),
                )
            };
            let _ = s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ty}\r\nContent-Length: {}\r\nConnection: \
                     close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = s.write_all(&body);
        }
    });
    at
}

/// The image the card's page names: 1 KB, well under what a card carries.
const CARD_IMAGE: &[u8; 1024] = &[0x5a; 1024];

#[test]
#[ignore = "builds the xcframework, compiles Swift, runs a real daemon; CI runs it in release on macOS"]
fn a_swift_app_embeds_the_node_and_talks_to_a_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    // Built before optional emergency cleanup is armed: the build is a release compile of the
    // workspace plus the bindings and can take minutes on a runner. An operator's elapsed
    // timebox is for the proof run, not cargo (#257: the old default killed aws-lc-sys mid-build).
    let harness = &harnesses().node;
    watchdog::arm();

    // The daemon's identity, then the profile handed to a real `vox daemon`.
    let d = Daemon {
        data: tmp.path().join("daemon/data"),
        cfg: tmp.path().join("daemon/cfg"),
        identity: "daemon identity",
    };
    let daemon_fp = d.id();
    let (_daemon, _daemon_out) = d.start("daemon identity\n");
    let (room, link) = d.room();

    // The app.
    let mut app = Command::new(harness)
        .args([
            tmp.path().join("app").to_str().unwrap(),
            &link,
            "room passphrase",
            &daemon_fp,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to_app = app.stdin.take().unwrap();
    let (_app, from_app) = watch(app);
    let seen = Arc::new(Mutex::new(Vec::new()));

    let app_fp = expect(&from_app, &seen, "FP ")[3..].to_owned();
    let joined = expect(&from_app, &seen, "JOINED ");
    expect(&from_app, &seen, "POSTED");
    // The daemon decides to trust the app, as a person would with `vox trust add`.
    d.run(&["trust", "add", &app_fp, "--name", "swift"], "");

    // (1) The app's post, as the daemon's own `vox room read` shows it.
    let read = d.read_until(&room, "hello from swift");

    // The daemon's listeners, then the daemon's message, then go.
    let _echo = echo_listener(&d, &room, "echo/v1", Some(1 << 20));
    let _dgram = echo_listener(&d, &room, "dgram/v1", None);
    std::thread::sleep(Duration::from_secs(1));
    d.run(&["room", "post", &room, "hello from daemon"], "");
    writeln!(to_app).unwrap();

    // (3) The app stream and the datagram flow.
    let stream = expect(&from_app, &seen, "STREAM ");
    let dgrams = expect(&from_app, &seen, "DGRAMS ");
    // (2) The daemon's message, through the event listener.
    let got = expect(&from_app, &seen, "GOT hello from daemon");

    // (4) A session of the daemon's node asks, tagged, as an agent does.
    d.run(
        &[
            "agent",
            "hook",
            "--node",
            "default",
            "--room",
            &room,
            "--session",
            "asker",
            "--format",
            "text",
        ],
        "",
    );
    let posted = d.run(
        &[
            "room",
            "post",
            &room,
            "--type",
            "ask",
            "--session",
            "asker",
            "--task",
            "#1618",
            "--json",
            "ask from daemon",
        ],
        "",
    );
    let ask: serde_json::Value = serde_json::from_str(&posted).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): `vox room post --json` said {posted:?}: {e}")
    });
    let ask = ask["entry_hash"].as_str().unwrap_or_default().to_owned();
    writeln!(to_app, "{ask}").unwrap();
    // The node answers once the ask has arrived; one that had not arrived when the harness
    // stopped waiting is not measured (ADR-018 §6).
    let answering = expect(&from_app, &seen, "ANSWER ");
    assert!(
        answering == "ANSWER posted",
        "CANNOT MEASURE: the embedded node was not shown the daemon's ask, so it did not answer: \
         {answering}"
    );
    expect(&from_app, &seen, "ASKED");
    let rows = d.rows_until(&room, &["answer from swift", "ask from swift"]);
    let tags = serde_json::json!(["task:#1618"]);
    let asked = row(&rows, "ask from daemon");
    assert_eq!(
        asked["envelope"]["tags"], tags,
        "PRODUCT (staging): the daemon's own ask is not tagged as posted: {asked}"
    );
    let answer = row(&rows, "answer from swift");
    let theirs = row(&rows, "ask from swift");
    assert_eq!(
        answer["author"], app_fp,
        "PRODUCT: the answer is not the app's: {answer}"
    );
    // What a daemon client's reply to the ask carries: the ask's thread is the ask itself (a
    // General message), its tags are the ask's, and one of the ask's hops is spent, as the
    // daemon reads the ask's own budget.
    let hops = |r: &serde_json::Value| r["envelope"]["hops"].as_u64();
    let ask_hops = hops(&asked).unwrap_or_else(|| {
        panic!("PRODUCT (staging): the daemon read its own ask with no hop budget: {asked}")
    });
    assert_eq!(
        answer["envelope"]["type"], "answer",
        "PRODUCT: the daemon read the app's answer as another type: {answer}"
    );
    assert_eq!(
        answer["envelope"]["re"], ask,
        "PRODUCT: the daemon read the app's answer replying to {}, not to the ask {ask}: {answer}",
        answer["envelope"]["re"]
    );
    assert_eq!(
        answer["envelope"]["thread"], ask,
        "PRODUCT: the daemon read the app's answer outside the ask's thread: {answer}"
    );
    assert_eq!(
        answer["envelope"]["tags"], tags,
        "PRODUCT: the app's answer does not carry the ask's tags: {answer}"
    );
    assert_eq!(
        hops(&answer),
        ask_hops.checked_sub(1),
        "PRODUCT: the app's answer did not spend one of the ask's {ask_hops} hops: {answer}"
    );
    assert!(
        theirs["author"] == app_fp
            && theirs["envelope"]["type"] == "ask"
            && theirs["envelope"]["re"].is_null()
            && theirs["envelope"]["thread"].is_null(),
        "PRODUCT: the daemon did not read the app's own ask as a new ask: {theirs}"
    );
    // A reply to the answer stays in the ask's thread, with the ask's tags, and spends one of
    // the answer's hops, read from the same `vox room read`.
    let answered = answer["entry_hash"].as_str().unwrap_or_default();
    writeln!(to_app, "{answered}").unwrap();
    expect(&from_app, &seen, "REPLIED");
    let rows = d.rows_until(&room, &["reply from swift"]);
    let reply = row(&rows, "reply from swift");
    let answer_hops = hops(&row(&rows, "answer from swift"));
    assert!(
        reply["envelope"]["type"] == "say"
            && reply["envelope"]["re"] == answered
            && reply["envelope"]["thread"] == ask
            && reply["envelope"]["tags"] == tags
            && answer_hops.is_some()
            && hops(&reply) == answer_hops.and_then(|h| h.checked_sub(1)),
        "PRODUCT: the daemon did not read the app's reply to its answer as a `say` replying to \
         {answered}, in the ask's thread {ask}, tagged {tags}, with one hop fewer than the \
         answer's {answer_hops:?}: {reply}"
    );
    // A message neither node holds: `vox room post` refuses a reply to it, and so must the app,
    // in the same words.
    let unreadable = vox_core::node::link::b32_encode(&[7u8; 32]);
    let refused = d
        .command(&["room", "post", &room, "--re", &unreadable, "never posted"])
        .stdin(Stdio::null())
        .output()
        .expect("APPARATUS: could not run vox room post");
    let words = format!(
        "cannot reply to {unreadable}: this node cannot read that message; nothing was posted"
    );
    let cli = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && cli.contains(&words),
        "PRODUCT (staging): `vox room post --re` to an unreadable message did not refuse with \
         {words:?}: {cli}"
    );
    writeln!(to_app, "{unreadable}").unwrap();
    let app_refused = expect(&from_app, &seen, "REFUSED ");
    assert!(
        app_refused.contains(&words),
        "PRODUCT: the app's reply to a message it cannot read was not refused in the words \
         `vox room post` gives ({words:?}): {app_refused}"
    );

    // (5) Files (ADR-057 H-28; ADR-028 F-1–F-4), random bytes each.
    let random = |n: usize| {
        let mut bytes = vec![0u8; n];
        vox_core::identity::rng::fill_random(&mut bytes).expect("APPARATUS: random bytes");
        bytes
    };
    let sha = |bytes: &[u8]| {
        use sha2::Digest as _;
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    // `vox room get` on the daemon, as a person types it, into `out`: whether it succeeded,
    // and what it said.
    let room_get = |selector: &str, out: &Path| {
        let got = d
            .command(&[
                "room",
                "get",
                &room,
                selector,
                "--out",
                out.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("APPARATUS: could not run vox room get");
        (
            got.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&got.stdout),
                String::from_utf8_lossy(&got.stderr)
            ),
        )
    };
    let entry_of = |rows: &[serde_json::Value], body: &str| {
        row(rows, body)["entry_hash"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let mib = 1 << 20;

    // (5a) The app shares a file addressed to the daemon; the daemon's `vox room get` pulls it.
    let phone_bytes = random(4 * mib);
    let phone_file = tmp.path().join("from-phone.bin");
    std::fs::write(&phone_file, &phone_bytes).unwrap();
    writeln!(to_app, "{}", phone_file.display()).unwrap();
    let shared_file = expect(&from_app, &seen, "SHARED_FILE ");
    let listed_files = expect(&from_app, &seen, "LISTED_FILES ");
    // The node answers once it serves the share and has its announcement (ADR-028 F-2): an
    // answer without the announcement's id is a share that posted nothing.
    assert!(
        shared_file.starts_with(&format!(
            "SHARED_FILE from-phone.bin {} ",
            sha(&phone_bytes)
        )) && shared_file.split_whitespace().count() == 4,
        "PRODUCT: `share` must answer with the name, the SHA-256 and the announcement's id: \
         {shared_file}"
    );
    let rows = d.rows_until(&room, &["from the phone"]);
    let announced = row(&rows, "from the phone");
    let daemon_got = tmp.path().join("daemon-got.bin");
    let (pulled, said) = room_get(&sha(&phone_bytes)[..16], &daemon_got);
    assert!(
        pulled && std::fs::read(&daemon_got).ok().as_deref().map(sha) == Some(sha(&phone_bytes)),
        "PRODUCT: the daemon's `vox room get` must pull the app's file, the same bytes, while \
         the app runs; it said: {said}"
    );
    assert!(
        announced["author"] == app_fp
            && announced["envelope"]["type"] == "file"
            && announced["envelope"]["to"] == serde_json::json!([daemon_fp])
            && announced["envelope"]["data"]["name"] == "from-phone.bin"
            && announced["envelope"]["data"]["sha256"] == sha(&phone_bytes)
            && shared_file
                == format!(
                    "SHARED_FILE from-phone.bin {} {}",
                    sha(&phone_bytes),
                    entry_of(&rows, "from the phone")
                )
            && listed_files == "LISTED_FILES 1 from-phone.bin",
        "PRODUCT: the app's share must be one message, addressed to the daemon, carrying the \
         note, the name and the SHA-256, as `share` and `shares` said it: {shared_file}; \
         {listed_files}; the daemon read {announced}"
    );

    // (5b) The daemon shares a file addressed to itself, so the app's node leaves it be; the app
    // pulls it when asked, reading how it goes meanwhile.
    let daemon_bytes = random(8 * mib);
    let daemon_file = tmp.path().join("from-daemon.bin");
    std::fs::write(&daemon_file, &daemon_bytes).unwrap();
    d.run(
        &[
            "share",
            &room,
            daemon_file.to_str().unwrap(),
            "--to",
            &daemon_fp,
            "-m",
            "from the daemon",
        ],
        "",
    );
    let rows = d.rows_until(&room, &["from the daemon"]);
    writeln!(to_app, "{}", entry_of(&rows, "from the daemon")).unwrap();
    let offer_shown = expect(&from_app, &seen, "OFFER ");
    if offer_shown != "OFFER shown" {
        unmeasured(&from_app, &seen, &offer_shown);
    }
    let progress = expect(&from_app, &seen, "PROGRESS ");
    let fetched = expect(&from_app, &seen, "FETCHED ")[8..].to_owned();
    let states_left = expect(&from_app, &seen, "STATES ");
    let pulled_listed = expect(&from_app, &seen, "PULLED_LISTED ");
    let app_dir = tmp.path().join("app");
    let same = std::fs::read(&fetched).ok().as_deref().map(sha) == Some(sha(&daemon_bytes));
    // Its node's files directory for the room, the room as the app names it (`JOINED <room>`).
    let files_dir = Path::new("files").join(&joined[7..]);
    let in_files = Path::new(&fetched)
        .parent()
        .is_some_and(|p| p.starts_with(&app_dir) && p.ends_with(&files_dir));
    assert!(
        same && in_files && states_left == "STATES 0" && pulled_listed == "PULLED_LISTED true",
        "PRODUCT: `get` must pull the daemon's file, verified, the same bytes (same: {same}), \
         into the node's files directory (there: {in_files}), leave no pull of it pending, and \
         `pulled` must list it: FETCHED {fetched}; {states_left}; {pulled_listed}"
    );
    let counts: Vec<u64> = progress
        .split_whitespace()
        .skip(1)
        .filter_map(|n| n.parse().ok())
        .collect();
    let [reads, said_pulling, bytes, of] = counts[..] else {
        panic!("APPARATUS: the harness said {progress:?}");
    };
    assert!(
        reads > 0,
        "CANNOT MEASURE: the pull ended before one `pullStates` read was answered while it ran: \
         {progress}"
    );
    assert!(
        said_pulling > 0 && of == daemon_bytes.len() as u64 && bytes <= of,
        "PRODUCT: `pullStates`, read {reads} times while `get` pulled the daemon's file, must say \
         it is being pulled, of its {} bytes: {progress}",
        daemon_bytes.len()
    );

    // (5c) The daemon shares a file and one byte of it changes after it was announced: what is
    // served is not what was announced, and the app's pull must refuse it.
    let changed_bytes = random(mib);
    let changed_file = tmp.path().join("changed.bin");
    std::fs::write(&changed_file, &changed_bytes).unwrap();
    d.run(
        &[
            "share",
            &room,
            changed_file.to_str().unwrap(),
            "--to",
            &daemon_fp,
            "-m",
            "changed after sharing",
        ],
        "",
    );
    let mut corrupted = changed_bytes.clone();
    corrupted[mib / 2] ^= 0xff;
    std::fs::write(&changed_file, &corrupted).unwrap();
    let rows = d.rows_until(&room, &["changed after sharing"]);
    writeln!(to_app, "{}", entry_of(&rows, "changed after sharing")).unwrap();
    let changed_shown = expect(&from_app, &seen, "CHANGED ");
    if changed_shown != "CHANGED shown" {
        unmeasured(&from_app, &seen, &changed_shown);
    }
    let corrupt = expect(&from_app, &seen, "CORRUPT_");
    let corrupt_kept = expect(&from_app, &seen, "CORRUPT_KEPT ");
    let landed_changed = std::fs::read_dir(Path::new(&fetched).parent().unwrap())
        .unwrap()
        .filter_map(Result::ok)
        .any(|f| f.file_name().to_string_lossy().contains("changed"));
    assert!(
        corrupt.starts_with("CORRUPT_REFUSED ")
            && corrupt.contains("the transfer does not match what was announced")
            && corrupt_kept == "CORRUPT_KEPT false"
            && !landed_changed,
        "PRODUCT: a pull whose bytes are not the announced SHA-256 must be refused, and nothing \
         of it kept where the app looks: {corrupt}; {corrupt_kept}; in the files directory: \
         {landed_changed}"
    );

    // (5d) The app shares a file to the room, then closes: a member's pull is told the sharer
    // cannot be reached. Opened again, the app serves it, and the pull completes.
    let later_bytes = random(2 * mib);
    let later_file = tmp.path().join("later.bin");
    std::fs::write(&later_file, &later_bytes).unwrap();
    writeln!(to_app, "{}", later_file.display()).unwrap();
    expect(&from_app, &seen, "SHARED_LATER ");
    d.rows_until(&room, &["while the app is open"]);
    writeln!(to_app).unwrap();
    expect(&from_app, &seen, "DONE");
    // It stops its node and exits.
    let closed = ended(&from_app, &seen, "DONE");
    let later = &sha(&later_bytes)[..16];
    let (pulled_closed, said_closed) = room_get(later, &tmp.path().join("later-closed.bin"));
    assert!(
        closed.starts_with("exit status: 0;")
            && !pulled_closed
            && !tmp.path().join("later-closed.bin").exists()
            && said_closed.contains("cannot reach the offer: the peer could not be reached")
            && said_closed.contains("it may be offline"),
        "PRODUCT: while the app is closed ({closed}), the daemon's `vox room get` of its share \
         must say the sharer could not be reached and may be offline, and write nothing; it said: \
         {said_closed}"
    );
    let mut again = Command::new(harness)
        .args([
            app_dir.to_str().unwrap(),
            &link,
            "room passphrase",
            &daemon_fp,
            &joined[7..],
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut to_again = again.stdin.take().unwrap();
    let (_again, from_again) = watch(again);
    let seen_again = Arc::new(Mutex::new(Vec::new()));
    let reopened = expect(&from_again, &seen_again, "REOPENED");
    if reopened != "REOPENED" {
        unmeasured(&from_again, &seen_again, &reopened);
    }
    // The daemon has the app's post from after it opened again: they are connected.
    d.rows_until(&room, &["back from swift"]);
    let later_back = tmp.path().join("later-back.bin");
    let (pulled_back, said_back) = room_get(later, &later_back);
    assert!(
        pulled_back
            && std::fs::read(&later_back).ok().as_deref().map(sha) == Some(sha(&later_bytes)),
        "PRODUCT: opened again, the app must serve its share, and the daemon's `vox room get` \
         pull the same bytes; it said: {said_back}"
    );

    // (5e) The app stops trusting the daemon: the daemon is no longer one the share is served
    // to, and its pull is refused.
    writeln!(to_again).unwrap();
    expect(&from_again, &seen_again, "UNTRUSTED");
    let refused_at = tmp.path().join("later-refused.bin");
    let (pulled_refused, said_refused) = room_get(later, &refused_at);
    // Reached, and refused by the sharer: not "could not be reached" as in (5d).
    assert!(
        !pulled_refused
            && !refused_at.exists()
            && said_refused.contains("the offer of later.bin is gone: swift no longer serves it"),
        "PRODUCT: a member the app no longer trusts must be refused its share, and nothing \
         written; the daemon's `vox room get` said: {said_refused}"
    );
    eprintln!(
        "{shared_file}\n{listed_files}\n`vox room get` of it: {said}\n{progress}\nFETCHED \
         {fetched}\n{corrupt}\nwhile closed: {said_closed}\nopened again: {said_back}\nno longer \
         trusted: {said_refused}"
    );
    writeln!(to_again).unwrap();
    expect(&from_again, &seen_again, "DONE");

    eprintln!(
        "{joined}\ndaemon's read shows the app's post: {}\n{stream}\n{dgrams}\n{got}\nall the \
         harness said: {:?}",
        read.contains("hello from swift"),
        seen.lock().unwrap()
    );
    assert!(
        read.contains("hello from swift"),
        "the daemon must read the app's post: {read}"
    );
    let parts: Vec<&str> = stream.split_whitespace().collect();
    assert_eq!(parts[1], "1048576", "a mebibyte must come back: {stream}");
    assert_eq!(
        parts[2], parts[4],
        "and be byte-for-byte what was sent: {stream}"
    );
    assert_eq!(dgrams, "DGRAMS 100", "all 100 datagrams must come back");
    assert_eq!(got, "GOT hello from daemon");
}

#[test]
#[ignore = "builds the xcframework, compiles Swift, runs two real daemons; run on macOS by hand, with `--features vox-tui/test-knobs`"]
fn a_swift_app_acts_as_a_node_through_the_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    // Built before the watchdog is armed, as above.
    let harness = &harnesses().client;
    test_knobs::require(&["VOX_TEST_CARD_ALLOW"]);
    // Before any daemon starts: the peer's node fetches the card from this server alone.
    let card_at = card_server();
    std::env::set_var("VOX_TEST_CARD_ALLOW", card_at.to_string());
    watchdog::arm();

    // The peer: another data root, its own `vox daemon`, its node made by `vox id`.
    let peer = Daemon {
        data: tmp.path().join("peer/data"),
        cfg: tmp.path().join("peer/cfg"),
        identity: "peer identity",
    };
    let peer_fp = peer.id();
    let (_peer_daemon, _peer_out) = peer.start("peer identity\n");
    let (room, link) = peer.room();

    // The app's data root: its daemon runs first, with no node, then the node is made by
    // `vox node create`, so nothing but the app attaches it.
    let mine = Daemon {
        data: tmp.path().join("app/data"),
        cfg: tmp.path().join("app/cfg"),
        identity: "alice identity",
    };
    let (_daemon, _daemon_out) = mine.start("");
    mine.run(&["node", "create", "alice"], "");

    let mut app = Command::new(harness)
        .args([
            mine.data.to_str().unwrap(),
            "alice",
            "alice identity",
            &link,
            "room passphrase",
            &peer_fp,
        ])
        .env("VOX_DATA_DIR", &mine.data)
        .env("VOX_CONFIG_DIR", &mine.cfg)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("APPARATUS: could not start the Swift program");
    let mut to_app = app.stdin.take().unwrap();
    let (_app, from_app) = watch(app);
    let seen = Arc::new(Mutex::new(Vec::new()));

    let app_fp = expect(&from_app, &seen, "FP ")[3..].to_owned();
    let listed = mine.run(&["node", "list"], "");
    let joined = expect(&from_app, &seen, "JOINED ");
    // The joined room opened on the app's node: the listener is told observation ended, so that
    // the app subscribes again and follows the room (as Vox.app does); otherwise (2) never comes.
    expect(&from_app, &seen, "ENDED ");
    let posted = expect(&from_app, &seen, "POSTED ");
    // The peer decides to trust the app's node, as a person would with `vox trust add`.
    peer.run(&["trust", "add", &app_fp, "--name", "swift"], "");

    // (1) The app's post, as the peer's own `vox room read` shows it.
    let read = peer.read_until(&room, "hello from swift");
    // (2) The peer's message, through the listener.
    peer.run(&["room", "post", &room, "hello from the peer"], "");
    writeln!(to_app).unwrap();
    let got = expect(&from_app, &seen, "GOT hello from the peer");

    // (3) The peer shares an echo service; the app lists it, forwards to it, and reports.
    let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_at = echo.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for conn in echo.incoming() {
            let Ok(mut conn) = conn else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 || conn.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    peer.run(&["service", "add", &room, "echo", &echo_at], "");
    writeln!(to_app).unwrap();
    let shared = expect(&from_app, &seen, "SHARED ");
    let commands = expect(&from_app, &seen, "COMMANDS ")[9..].to_owned();
    let needs = expect(&from_app, &seen, "NEEDS ")[6..].to_owned();
    let address = shared
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    // What the app's own data root's `vox service list` prints for the same node and room.
    let cli_list = mine.run(&["service", "list", &joined[7..]], "");
    let cli_address = cli_list
        .lines()
        .find(|l| l.contains(" by ") && !l.contains(" by you "))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_default()
        .to_owned();
    assert!(
        !cli_address.is_empty(),
        "APPARATUS: `vox service list` on the app's data root listed no share of the peer's to \
         compare with: {cli_list}"
    );
    assert_eq!(
        address, cli_address,
        "PRODUCT: `services` must list the peer's share at the address `vox service list` \
         prints; it said {shared:?}"
    );
    // Its commands and needs, word for word as `vox service list --json` gives them (ADR-028
    // S-3): every command carrying the canonical address.
    let cli_json: serde_json::Value =
        serde_json::from_str(&mine.run(&["service", "list", "--json", &joined[7..]], ""))
            .unwrap_or_default();
    let cli_share = cli_json["shared"]
        .as_array()
        .and_then(|rows| rows.iter().find(|r| r["by"] != "you"))
        .cloned()
        .unwrap_or_default();
    let cli_commands = cli_share["commands"]
        .as_array()
        .map(|cs| {
            cs.iter()
                .map(|c| {
                    format!(
                        "{}={}",
                        c["what"].as_str().unwrap_or(""),
                        c["command"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default();
    let cli_needs = cli_share["needs"]
        .as_array()
        .map(|ns| {
            ns.iter()
                .map(|n| {
                    let holds = if n["holds"].as_bool() == Some(true) {
                        "yes"
                    } else {
                        "no"
                    };
                    format!("{}={holds}", n["need"].as_str().unwrap_or(""))
                })
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default();
    let canonical = cli_share["address"].as_str().unwrap_or_default().to_owned();
    eprintln!("the app's commands: {commands}\nits needs: {needs}");
    assert!(
        !cli_commands.is_empty() && !canonical.is_empty(),
        "APPARATUS: `vox service list --json` gave no share of the peer's to compare with: \
         {cli_json}"
    );
    assert!(
        commands == cli_commands && commands.contains(&canonical),
        "PRODUCT: the app's commands for the share must be `vox service list --json`'s, each with \
         the canonical address {canonical}: the app said {commands:?}, the CLI {cli_commands:?}"
    );
    assert_eq!(
        needs, cli_needs,
        "PRODUCT: the app's needs for the share must be `vox service list --json`'s"
    );
    writeln!(to_app).unwrap();
    let bound = expect(&from_app, &seen, "BOUND ")[6..].to_owned();
    let mut through = String::new();
    if let Ok(mut s) = std::net::TcpStream::connect(&bound) {
        let _ = s.set_read_timeout(Some(TIMEOUT));
        let _ = s.write_all(b"through vox\n");
        let mut buf = [0u8; 64];
        while !through.ends_with('\n') {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => through.push_str(&String::from_utf8_lossy(&buf[..n])),
            }
        }
    }
    writeln!(to_app, "{bound}").unwrap();
    expect(&from_app, &seen, "STOPPED");
    let refused_after = std::net::TcpStream::connect(&bound).is_err();
    let status = expect(&from_app, &seen, "STATUS ")[7..].to_owned();
    let status: serde_json::Value = serde_json::from_str(&status).unwrap_or_default();
    let cli_status: serde_json::Value =
        serde_json::from_str(&mine.run(&["status", "--json"], "")).unwrap_or_default();

    // (4) Files both ways.
    let to_peer = tmp.path().join("from-swift.bin");
    let to_peer_bytes: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(&to_peer, &to_peer_bytes).unwrap();
    writeln!(to_app, "{}", to_peer.display()).unwrap();
    let shared_file = expect(&from_app, &seen, "SHARED_FILE ");
    let listed_files = expect(&from_app, &seen, "LISTED_FILES ");
    let cli_shares = mine.run(&["share", "list", &joined[7..]], "");
    let room_dir = |d: &Daemon| -> Option<PathBuf> {
        let nodes = std::fs::read_dir(d.data.join("nodes")).ok()?;
        nodes
            .filter_map(Result::ok)
            .map(|n| n.path().join("files").join(&joined[7..]))
            .find(|p| p.exists())
    };
    let until = Instant::now() + TIMEOUT;
    let mut at_peer: Option<Vec<u8>> = None;
    while Instant::now() < until && at_peer.is_none() {
        at_peer = room_dir(&peer).and_then(|d| std::fs::read(d.join("from-swift.bin")).ok());
        std::thread::sleep(Duration::from_millis(250));
    }
    // An image, so its announcement carries a preview (7).
    let from_peer = tmp.path().join("from-peer.png");
    image::RgbImage::from_fn(48, 32, |x, y| {
        image::Rgb([(x * 5) as u8, (y * 7) as u8, 90])
    })
    .save(&from_peer)
    .expect("APPARATUS: write the peer's image");
    let from_peer_bytes = std::fs::read(&from_peer).unwrap();
    peer.run(
        &[
            "share",
            &room,
            from_peer.to_str().unwrap(),
            "--to",
            &app_fp,
            "-m",
            "from the peer",
        ],
        "",
    );
    writeln!(to_app).unwrap();
    let pulled = expect(&from_app, &seen, "PULLED ")[7..].to_owned();
    let at_app = std::fs::read(&pulled).ok();

    // (9) A file the peer shares addressed to itself alone (D5).
    let for_peer = tmp.path().join("for-peer.bin");
    let for_peer_bytes: Vec<u8> = (0..150_000u32).map(|i| (i * 13 % 241) as u8).collect();
    std::fs::write(&for_peer, &for_peer_bytes).unwrap();
    peer.run(
        &["share", &room, for_peer.to_str().unwrap(), "--to", &peer_fp],
        "",
    );
    writeln!(to_app, "for-peer.bin").unwrap();
    let offer_line = expect(&from_app, &seen, "OFFER ");
    // Not "GOT ": every message the listener hears is said as "GOT <text>".
    let got_path = expect(&from_app, &seen, "FETCHED ")[8..].to_owned();
    let got_bytes = std::fs::read(&got_path).ok();
    let states_left = expect(&from_app, &seen, "STATES ");
    eprintln!(
        "{offer_line}\nFETCHED {got_path} ({} bytes, same: {})\n{states_left}",
        got_bytes.as_ref().map_or(0, Vec::len),
        got_bytes.as_deref() == Some(&for_peer_bytes[..])
    );
    assert_eq!(
        offer_line,
        format!("OFFER TO {peer_fp} TRUSTED true BY_ITSELF false"),
        "PRODUCT: a share addressed to another member must say whom it is for and whether its \
         sharer is trusted, and must not be pulled by this node by itself"
    );
    assert!(
        got_bytes.as_deref() == Some(&for_peer_bytes[..])
            && got_path.contains("/files/")
            && states_left == "STATES 0",
        "PRODUCT: `get` must pull a file addressed to someone else when asked, verified, byte for \
         byte, into the node's files directory, and leave no pull of it pending: FETCHED {got_path}, \
         {states_left}"
    );

    // (5) The family LAN, through a stand-in helper.
    let helper = tmp.path().join("helper.sock");
    let os = lan_standin::Os::default();
    os.serve(&helper);
    writeln!(to_app, "{}", helper.display()).unwrap();
    let lan_up = expect(&from_app, &seen, "LAN_UP ");
    let lan_said = expect(&from_app, &seen, "LAN_SAID ");
    expect(&from_app, &seen, "LAN_DOWN");
    let asked = os.asked.lock().unwrap().clone();

    // (6) One-step sharing (ADR-028 S-4, #444): a stand-in listens on every interface here; the
    // app lists it, previews it (the warning said first), shares it, and the peer reaches it.
    let stand_in = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let stand_in_port = stand_in.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in stand_in.incoming() {
            let Ok(mut conn) = conn else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = conn.read(&mut buf) {
                    if n == 0 || conn.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    writeln!(to_app, "{stand_in_port}").unwrap();
    let listening = expect(&from_app, &seen, "LISTENING ");
    let missing = expect(&from_app, &seen, "MISSING ");
    let preview = expect(&from_app, &seen, "PREVIEW ");
    let offered = expect(&from_app, &seen, "OFFERED ");
    let tag = offered[8..].trim().to_owned();
    // The peer finds it by its own `vox service list`, and forwards to it as a person would.
    let until = Instant::now() + TIMEOUT;
    let mut peer_list = String::new();
    let mut peer_address = String::new();
    while Instant::now() < until {
        peer_list = peer.run(&["service", "list", &room], "");
        if let Some(a) = peer_list
            .lines()
            .find(|l| l.contains(" by swift") && l.trim_start().starts_with(&format!("{tag}.")))
            .and_then(|l| l.split_whitespace().next())
        {
            peer_address = a.to_owned();
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let mut reached = String::new();
    if !peer_address.is_empty() {
        let fwd = peer
            .command(&["forward", &peer_address, "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("APPARATUS: could not start the peer's vox forward");
        let (_fwd, fwd_out) = watch(fwd);
        // Its end or an unreadable output is said by `expect` (`gone`), not read as no address.
        let forwarding = expect(
            &fwd_out,
            &Arc::new(Mutex::new(Vec::new())),
            "vox: forwarding ",
        );
        let at = forwarding
            .strip_prefix("vox: forwarding ")
            .and_then(|r| r.split_whitespace().next())
            .unwrap_or_default()
            .to_owned();
        if let Ok(mut s) = std::net::TcpStream::connect(&at) {
            let _ = s.set_read_timeout(Some(TIMEOUT));
            let _ = s.write_all(b"shared in one step\n");
            let mut buf = [0u8; 64];
            while !reached.ends_with('\n') {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => reached.push_str(&String::from_utf8_lossy(&buf[..n])),
                }
            }
        }
    }
    eprintln!(
        "{listening}\n{missing}\n{preview}\n{offered}\nthe peer's `vox service list`: \
         {peer_list}the peer reached {peer_address:?}: {reached:?}"
    );
    assert!(
        listening.contains(&format!(":{stand_in_port}")) && listening.ends_with("EVERY true"),
        "PRODUCT: `listening` must list the stand-in on port {stand_in_port}, on every interface: \
         {listening}"
    );
    assert!(
        missing.contains("another user's services"),
        "PRODUCT: `listening` must say that another user's listeners may be missing: {missing}"
    );
    assert!(
        preview.contains("listens on every interface of this machine"),
        "PRODUCT: `servicePreview` must say, before it is shared, that the stand-in listens on \
         every interface: {preview}"
    );
    assert_eq!(
        reached, "shared in one step\n",
        "PRODUCT: the peer must reach the service the app shared in one step, by its own `vox \
         service list` and `vox forward`: it found {peer_address:?} in {peer_list}"
    );

    // (7) A link card and an image preview, as `read` gives them; then a room's one name.
    peer.run(
        &[
            "room",
            "post",
            &room,
            &format!("the numbers: http://{card_at}/page"),
        ],
        "",
    );
    writeln!(to_app).unwrap();
    let card = expect(&from_app, &seen, "CARD ");
    let image = expect(&from_app, &seen, "IMAGE ");
    let pulled_by = expect(&from_app, &seen, "PULLED_BY ");
    let refused = expect(&from_app, &seen, "REFUSED ");
    let created = expect(&from_app, &seen, "CREATED ");
    let (made, made_link) = {
        let mut w = created[8..].split_whitespace();
        (
            w.next().unwrap_or_default().to_owned(),
            w.next().unwrap_or_default().to_owned(),
        )
    };
    peer.run(
        &["room", "join", &made_link, "--passphrase-file", "-"],
        "mine passphrase\n",
    );
    writeln!(to_app).unwrap();
    let renamed = expect(&from_app, &seen, "RENAMED ");
    let rename_entry = renamed.strip_prefix("RENAMED ").unwrap_or_else(|| {
        panic!("PRODUCT: `renameRoom` did not return its exact appended entry: {renamed}")
    });
    vox_core::node::link::b32_decode(rename_entry, "renameRoom entry").unwrap_or_else(|error| {
        panic!(
            "PRODUCT: `renameRoom` returned a malformed appended entry ({error}): \
             {rename_entry}"
        )
    });
    // (10) What a retention change starts from (D14).
    let retention_secs = expect(&from_app, &seen, "RETENTION_SECS ");
    assert_eq!(
        retention_secs,
        format!("RETENTION_SECS {}", 7 * 86_400),
        "PRODUCT: `retentionSecs` must give the room's own retention"
    );
    // `vox room list` shows a room by its short id, then its name.
    let shows_renamed = |l: &str, id: &str| {
        let mut w = l.split_whitespace();
        w.next().is_some_and(|s| id.starts_with(s)) && w.next() == Some("renamed")
    };
    let until = Instant::now() + TIMEOUT;
    let mut peer_rooms = String::new();
    let mut peer_hashes = String::new();
    while Instant::now() < until {
        peer_rooms = peer.run(&["room", "list"], "");
        peer_hashes = peer.run(&["room", "read", &made, "--hashes"], "");
        if peer_rooms.lines().any(|l| shows_renamed(l, &made))
            && peer_hashes
                .lines()
                .any(|line| line.split_whitespace().next() == Some(rename_entry))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    eprintln!(
        "{card}\n{image}\n{pulled_by}\n{refused}\n{created}\n{renamed}\nthe peer's `vox room \
         list`: {peer_rooms}\nthe peer's exact room order: {peer_hashes}"
    );
    assert_eq!(
        card,
        format!(
            "CARD The quarterly report | Numbers & notes for Q3 | {}",
            CARD_IMAGE.len()
        ),
        "PRODUCT: `read` must give the link card the peer's node fetched: its title, description \
         and image"
    );
    assert!(
        image.starts_with("IMAGE 48x32 JPEG true BLURHASH ") && image.len() > 31,
        "PRODUCT: `read` must give the image the peer's share announced: 48x32, a JPEG thumbnail \
         and a BlurHash: {image}"
    );
    assert_eq!(
        pulled_by, "PULLED_BY peer SAME true",
        "PRODUCT: `pulledBy` must say the peer pulled the app's file share whole, by the name the \
         app trusts it under, against the share's own announcement"
    );
    assert!(
        refused.contains("this identity is not its admin"),
        "PRODUCT: `renameRoom` on a room this node may not rename must throw the node's refusal: \
         {refused}"
    );
    assert!(
        peer_rooms.lines().any(|l| shows_renamed(l, &made)),
        "PRODUCT: a room the app renamed must show its new name in the peer's own `vox room \
         list`: {peer_rooms}"
    );
    assert!(
        peer_hashes
            .lines()
            .any(|line| line.split_whitespace().next() == Some(rename_entry)),
        "PRODUCT: the app reported rename entry {rename_entry}, but the peer's shipped room order \
         did not contain that exact authenticated action: {peer_hashes}"
    );

    // (8) A Session of the app's own node, through its hook as Claude Code runs it. The hook is
    // given Claude Code's environment for a session a person is at, and none of this process's.
    let session = "f1e2d3c4-0000-4aaa-8bbb-5e55fe550554";
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("APPARATUS: make the session's working directory");
    let transcript = work.join(format!("{session}.jsonl"));
    std::fs::write(&transcript, "").expect("APPARATUS: make the session's transcript");
    let hook = |event: &str, extra: serde_json::Value| -> Child {
        let mut payload = serde_json::json!({
            "session_id": session,
            "transcript_path": transcript.display().to_string(),
            "cwd": work.display().to_string(),
            "permission_mode": "default",
            "hook_event_name": event,
        });
        if let (Some(m), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
            m.extend(e.clone());
        }
        let mut c = mine.command(&["agent", "hook", "--node", "alice", "--room", &joined[7..]]);
        for v in [
            "CLAUDE_CODE_MESSAGING_SOCKET",
            "CLAUDE_CODE_MESSAGING_TOKEN",
            "CLAUDE_CODE_SESSION_ID",
            "CLAUDE_CODE_ENTRYPOINT",
            "CODEX_THREAD_ID",
            "VOX_SESSION",
            "VOX_HARNESS",
            "VOX_OPENCODE_WAKE_SOCKET",
            "VOX_OPENCODE_WAKE_TOKEN",
        ] {
            c.env_remove(v);
        }
        let mut child = c
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .current_dir(&work)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("APPARATUS: could not start `vox agent hook`");
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.to_string().as_bytes());
        child
    };
    let finished = |event: &str, extra: serde_json::Value| {
        let mut child = hook(event, extra);
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            match child.try_wait() {
                Ok(Some(st)) => {
                    assert!(
                        st.success(),
                        "PRODUCT (staging): the {event} hook exited {st}"
                    );
                    return;
                }
                Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
                _ => {
                    let _ = child.kill();
                    panic!("PRODUCT (staging): the {event} hook did not finish within 30 s");
                }
            }
        }
    };
    finished(
        "UserPromptSubmit",
        serde_json::json!({ "prompt": "List the files, then make e1." }),
    );
    let ls = serde_json::json!({ "command": "ls", "description": "List the files" });
    finished(
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L" }),
    );
    finished(
        "PostToolUse",
        serde_json::json!({
            "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L",
            "tool_response": { "stdout": "a.txt\nb.txt\n", "stderr": "", "interrupted": false },
        }),
    );
    let touch = serde_json::json!({ "command": "touch e1", "description": "Make e1" });
    finished(
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": touch, "tool_use_id": "toolu_T" }),
    );
    // Asks permission, and waits for an answer it is never given: the request stays open.
    let asking = Proc::new(hook(
        "PermissionRequest",
        serde_json::json!({ "tool_name": "Bash", "tool_input": touch, "permission_suggestions": [] }),
    ));
    writeln!(to_app, "{session}").unwrap();
    let session_row = expect(&from_app, &seen, "SESSION ");
    let note = expect(&from_app, &seen, "NOTE ");
    let heard = expect(&from_app, &seen, "HEARD ");
    let said = seen.lock().unwrap().clone();
    let from = said
        .iter()
        .rposition(|l| l.starts_with("SESSION "))
        .unwrap_or(0);
    let app_lines: Vec<String> = said[from..]
        .iter()
        .filter_map(|l| l.strip_prefix("ENTRY ").map(str::to_owned))
        .collect();
    let requests: Vec<&String> = said[from..]
        .iter()
        .filter(|l| l.starts_with("REQUEST "))
        .collect();
    let cli_lines: Vec<String> = mine
        .run(&["room", "session", &joined[7..], session, "--json"], "")
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| v["line"].as_str().unwrap_or_default().to_owned())
        .collect();
    eprintln!(
        "{session_row}\nthe app's lines: {app_lines:?}\n`vox room session --json`: {cli_lines:?}\n\
         {requests:?}\n{note}\n{heard}"
    );
    assert!(
        session_row.ends_with("PENDING 1 DRIVE true"),
        "PRODUCT: `sessions` must list the app's own Session with the one request that waits on \
         it: {session_row}"
    );
    assert!(
        cli_lines.len() >= 3 && app_lines == cli_lines,
        "PRODUCT: `sessionRead` must give the Session's entries line for line as `vox room \
         session` prints them (ADR-029 CL-1); the app read {app_lines:?}, the CLI printed \
         {cli_lines:?}"
    );
    assert!(
        requests.len() == 1 && requests[0].ends_with(" OPEN true") && requests[0].len() > 18,
        "PRODUCT: `sessionRead` must give the waiting request with its reference, open: \
         {requests:?}"
    );
    // The session ends as Claude Code ends one, so it no longer holds the node (ADR-026): the
    // request is let go of first, as Claude Code's own exit would.
    drop(asking);
    finished(
        "SessionEnd",
        serde_json::json!({ "reason": "prompt_input_exit" }),
    );
    assert!(
        heard[6..].trim().parse::<u64>().is_ok_and(|n| n >= 1),
        "PRODUCT: the listener must hear the room's Sessions change once the Session has entries \
         (entry news rides `onSessions` since 7bc390c74): {heard}"
    );

    // (8b) Drive over a Session of the peer's, as the app keeps it: given, taken back, given
    // again (#662). The peer's Session, through its own hook; the peer's operator gives the app's
    // node drive, takes it back, and gives it again, typed at a terminal.
    let peer_node = peer
        .run(&["node", "list"], "")
        .split_whitespace()
        .next()
        .expect("APPARATUS (staging): the peer's `vox node list` names no node")
        .to_owned();
    let peer_session = "d7d7d7d7-0000-4aaa-8bbb-5e55fe55d7d7";
    let peer_work = tmp.path().join("peer-work");
    std::fs::create_dir_all(&peer_work).expect("APPARATUS: the peer session's directory");
    let peer_prompt = |prompt: &str| {
        let payload = serde_json::json!({
            "session_id": peer_session,
            "transcript_path": peer_work.join("t.jsonl").display().to_string(),
            "cwd": peer_work.display().to_string(),
            "permission_mode": "default",
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
        });
        let mut c = peer.command(&["agent", "hook", "--node", &peer_node, "--room", &room]);
        for v in [
            "CLAUDE_CODE_SESSION_ID",
            "CODEX_THREAD_ID",
            "VOX_SESSION",
            "VOX_HARNESS",
        ] {
            c.env_remove(v);
        }
        let out = c
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .current_dir(&peer_work)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(payload.to_string().as_bytes())?;
                child.wait_with_output()
            })
            .expect("APPARATUS: could not run the peer's hook");
        assert!(
            out.status.success(),
            "PRODUCT (staging): the peer's hook failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    peer.run(&["trust", "drive", &app_fp], "");
    peer_prompt("first, with drive given");
    writeln!(to_app, "{peer_session}").unwrap();
    let held = expect(&from_app, &seen, "PEER ");
    peer.run(&["trust", "read", &app_fp], "");
    writeln!(to_app).unwrap();
    let revoked = expect(&from_app, &seen, "REVOKED ");
    peer.run(&["trust", "drive", &app_fp], "");
    peer_prompt("second, with drive given again");
    writeln!(to_app).unwrap();
    let regranted = expect(&from_app, &seen, "REGRANTED ");
    let counts_before = expect(&from_app, &seen, "COUNTS BEFORE ");
    let counts_after = expect(&from_app, &seen, "COUNTS AFTER ");
    let new_notices = expect(&from_app, &seen, "NEW NOTICES ");
    eprintln!(
        "(8b) {held}\n{revoked}\n{regranted}\n{counts_before}\n{counts_after}\n{new_notices}"
    );
    assert!(
        held.starts_with("PEER DRIVE true ENTRIES ") && !held.ends_with(" 0"),
        "APPARATUS (staging): the peer gave the app's node drive and wrote an entry, yet the app \
         never held drive on its Session with the entry in 90 s: {held}"
    );
    assert_eq!(
        revoked, "REVOKED HEARD true DRIVE false",
        "PRODUCT: when the peer took drive back, the app's listener must hear the room's Sessions \
         change (an app keeps them and reads them again only then), and `sessions` must say it \
         may no longer drive: {revoked}"
    );
    assert!(
        regranted.starts_with("REGRANTED HEARD true DRIVE true ENTRIES ")
            && regranted[40..].trim().parse::<u32>().is_ok_and(|n| n >= 2),
        "PRODUCT: when the peer gave drive again and wrote a second entry, the app's listener must \
         hear the room's Sessions change, `sessions` must say it may drive, and `sessionRead` must \
         give both entries: {regranted}"
    );

    assert_eq!(
        counts_before["COUNTS BEFORE ".len()..],
        counts_after["COUNTS AFTER ".len()..],
        "PRODUCT: the drive being taken back and given again changed nothing but what the app may \
         see of the Session: the room's unread, what waits on the app (needs you) and the messages \
         and notices its listener was given must be as they were"
    );

    // (9) The app closes; the daemon lets the node go.
    writeln!(to_app).unwrap();
    expect(&from_app, &seen, "CLOSED");
    let until = Instant::now() + TIMEOUT;
    let mut after = String::new();
    while Instant::now() < until {
        after = mine.run(&["node", "list"], "");
        if after
            .lines()
            .any(|l| l.starts_with("alice") && l.contains("Locked"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    eprintln!(
        "{joined}\nwhile attached, `vox node list` said: {listed}{posted}\npeer's read shows the \
         app's post: {}\n{got}\n{shared}\n`vox service list` said: {cli_list}BOUND {bound}, \
         echoed {through:?}, refused once stopped: {refused_after}\nstatus identity {} (vox \
         status: {})\n{shared_file}; {listed_files}; the peer has it: {}; PULLED {pulled}, matches: {}\n\
         helper asked {asked:?}; {lan_up}; {lan_said}\nafter close, `vox node list` said: {after}all \
         the Swift program said: {:?}",
        read.contains("hello from swift"),
        status["identity"],
        cli_status["identity"],
        at_peer.as_deref() == Some(&to_peer_bytes[..]),
        at_app.as_deref() == Some(&from_peer_bytes[..]),
        seen.lock().unwrap()
    );
    assert!(
        listed
            .lines()
            .any(|l| l.starts_with("alice") && l.contains("Ready") && !l.contains("Locked")),
        "PRODUCT: the app's attach must show in `vox node list` as attached; it said: {listed}"
    );
    assert_eq!(
        posted, "POSTED 1",
        "PRODUCT: a post answered must be in the room read back at once, exactly once"
    );
    assert!(
        read.contains("hello from swift"),
        "PRODUCT: the peer must read the app's post: {read}"
    );
    assert_eq!(got, "GOT hello from the peer");
    assert!(
        at_peer.as_deref() == Some(&to_peer_bytes[..]),
        "PRODUCT: a file the app shares to the peer must reach the peer's files directory byte \
         for byte; {shared_file}; the peer has {:?} bytes",
        at_peer.as_ref().map(Vec::len)
    );
    assert!(
        listed_files.starts_with("LISTED_FILES 1 from-swift.bin")
            && cli_shares.contains("from-swift.bin"),
        "PRODUCT: `shares` must list the app's share as `vox share list` does: {listed_files} \
         against {cli_shares}"
    );
    assert!(
        at_app.as_deref() == Some(&from_peer_bytes[..]),
        "PRODUCT: a file the peer shares to the app must be pulled by the app's node, and `pulled` \
         must say where, byte for byte: it said {pulled:?}, holding {:?} bytes",
        at_app.as_ref().map(Vec::len)
    );
    assert_eq!(
        through, "through vox\n",
        "PRODUCT: a forward to {address} must carry bytes to the peer's service and back"
    );
    assert!(
        refused_after,
        "PRODUCT: once stopped, the forward at {bound} must accept nothing"
    );
    assert!(
        status["identity"].is_string() && status["identity"] == cli_status["identity"],
        "PRODUCT: `status` must be the node's report, as `vox status --json` gives it: identity \
         {} against {}",
        status["identity"],
        cli_status["identity"]
    );
    assert!(
        asked.len() == 1
            && asked[0].starts_with("up 100.")
            && asked[0]
                .split_whitespace()
                .nth(2)
                .is_some_and(|v6| v6.starts_with("fd")),
        "PRODUCT: `lanUp` must ask the helper once for the node's LAN addresses (100.64.0.0/10, \
         fd00::/8); it asked {asked:?}"
    );
    assert!(
        lan_up.starts_with("LAN_UP vox lan up on utun-standin"),
        "PRODUCT: `lanUp` must answer once the LAN is up on the interface the helper handed over; \
         it said {lan_up:?}"
    );
    assert!(
        lan_said.contains("reachable over the LAN: ports 5000"),
        "PRODUCT: the LAN must carry the port `lanUp` was told to allow, as `vox lan up --allow` \
         says it; it said {lan_said:?}"
    );
    assert!(
        after
            .lines()
            .any(|l| l.starts_with("alice") && l.contains("Locked")),
        "PRODUCT: once the app closed, its node must be detached; `vox node list` said: {after}"
    );
}

/// `swift-harness/ios-node`, the iOS app's embedded node, linked against the xcframework's
/// simulator slice, its bindings and the shipped `VoxNetworkObserver.swift` for an iOS 27
/// simulator (ADR-057 IO-15), built once.
fn ios_node_harness() -> &'static Path {
    static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    &BUILT
        .get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            build_xcframework(dir.path(), "simulator");
            let slice = dir.path().join("VoxFFI.xcframework/ios-arm64-simulator");
            let harness = dir.path().join("ios-node-harness");
            let sdk = Command::new("xcrun")
                .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
                .output()
                .expect("APPARATUS: could not run xcrun");
            assert!(
                sdk.status.success(),
                "CANNOT MEASURE (precondition unmet): Xcode has no iOS simulator SDK: {}",
                String::from_utf8_lossy(&sdk.stderr)
            );
            let swiftc = Command::new("xcrun")
                .args(["--sdk", "iphonesimulator", "swiftc", "-O"])
                .args(["-target", "arm64-apple-ios27.0-simulator", "-sdk"])
                .arg(String::from_utf8_lossy(&sdk.stdout).trim())
                .arg("-o")
                .arg(&harness)
                .arg(root().join("crates/vox-ffi/swift-harness/ios-node/main.swift"))
                .arg(dir.path().join("swift/vox_ffi.swift"))
                .arg(dir.path().join("swift/VoxNetworkObserver.swift"))
                .arg("-I")
                .arg(slice.join("Headers"))
                .arg("-L")
                .arg(&slice)
                .args(["-lvox_ffi", "-framework", "Security"])
                .args(["-framework", "SystemConfiguration"])
                .args(["-framework", "Network", "-framework", "UIKit"])
                .output()
                .expect("APPARATUS: could not start swiftc");
            assert!(
                swiftc.status.success(),
                "PRODUCT (staging): swiftc refused the ios-node harness against the generated \
                 bindings and VoxNetworkObserver.swift: {}",
                String::from_utf8_lossy(&swiftc.stderr)
            );
            (dir, harness)
        })
        .1
}

/// **The iOS app's embedded node carries on when its network moves** (ADR-057 IO-4, H-2;
/// ADR-012 N-51): `swift-harness/ios-node` runs `VoxNode` in an iOS 27 simulator against a real
/// `vox daemon`, with the shipped `VoxNetworkObserver` started as an app starts it. They share a
/// room and a message each way; then, twice, the path the phone's node holds to the daemon dies
/// and another is there. What must hold, with the same identity, trust and room, nothing
/// restarted or rejoined:
///
/// 1. **Observing**: `NWPathMonitor`'s first update, through the observer, reaches the node,
///    which tells the app's listener of the change before anything moves.
/// 2. **A move**, reported through the observer's path handler: the daemon posts, and nothing is
///    sent from the phone. The daemon cannot dial the phone, so its message reaches the phone
///    only once the phone's node has dialled the daemon again. It must arrive, and before it the
///    node must have told the app the change, and that the connection on the dead path did not
///    answer a probe after the network changed and was closed and dialled again: the recovery
///    was the move's, not the dead connection's eventual end by silence. Then a new post from
///    the app shows in the daemon's `vox room read`.
/// 3. **A return to the foreground**, after the app's process was suspended (stopped) while its
///    path moved back and then resumed: the observer hears
///    `UIApplication.willEnterForegroundNotification`, and the same must hold.
/// 4. The node never says that network changes are not detected on iOS.
///
/// Nothing here is judged on elapsed time: a message that never comes is CANNOT MEASURE after
/// `TIMEOUT`, naming what was last seen.
///
/// **The staging.** A simulator shares the Mac's network stack, and nothing here may change the
/// Mac's interfaces or ask its router for anything. So the paths are two port forwards the proof
/// owns (`support/port_forward.rs`), on `fe80::1`, the link-local address macOS gives the
/// loopback interface: not a loopback address, so the node treats a connection over it as one a
/// network change can strand, as it does a phone's (a loopback connection is never probed, N-51),
/// and no gateway is ever asked for a mapping. The phone listens there too; the daemon listens on
/// `127.0.0.1` and advertises only the two forwards (`VOX_TEST_ADVERTISE`), so neither can reach
/// the other but through them, as a phone behind carrier NAT reaches a peer only by dialling it.
/// A move is one forward dropping everything, as an old Wi-Fi path does, and the other carrying.
/// The simulator's path never changes, so the move is reported by a new observer, whose
/// `NWPathMonitor` sends its first update through the handler a real change runs; the foreground
/// notification is posted as UIKit posts it. **What this does not prove:** a real Wi-Fi to
/// cellular move and the update `NWPathMonitor` sends for it, a suspension iOS imposes (it may
/// reclaim sockets; `SIGSTOP` does not), DNS64/NAT64, and a mapping refused on a real network:
/// the physical-iPhone run (ADR-057 SP-3, H-22) observes those.
///
/// Mutants: `path_changed` saying nothing (`crates/vox-core/src/nat/netwatch.rs`): red PRODUCT,
/// the daemon's message after the move arrives without the node having reported the move or
/// redialled for it. iOS's `NetWatch::open` refusing as before: red PRODUCT, the node says network
/// changes are not detected on ios.
#[test]
#[ignore = "builds the simulator slice, runs an iOS simulator and a real daemon; run on macOS by hand, with `--features vox-tui/test-knobs`"]
fn the_ios_node_carries_on_after_its_network_moves() {
    use port_forward::PortForward;

    /// What the node tells the app of a change of path it was told.
    const REPORTED: &str = "the system reported a change of network path";
    /// What it tells the app of a connection that the change stranded.
    const REDIALLED: &str = "did not answer a probe after the network changed; closed, and \
                             dialled again";

    /// Where the paths are: `lo0`'s link-local address (interface 1 on macOS).
    const PATH: &str = "[fe80::1%1]:0";
    test_knobs::require(&["VOX_TEST_ADVERTISE"]);
    assert!(
        std::net::UdpSocket::bind(PATH).is_ok(),
        "CANNOT MEASURE (precondition unmet): this Mac's loopback interface has no fe80::1 to \
         stage the phone's paths on"
    );
    let harness = ios_node_harness();
    let sim = Simulator::new();
    watchdog::arm();
    let tmp = tempfile::tempdir().unwrap();

    let d = Daemon {
        data: tmp.path().join("daemon/data"),
        cfg: tmp.path().join("daemon/cfg"),
        identity: "daemon identity",
    };
    let daemon_fp = d.id();
    let host = std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        port_forward::free_v4_udp_port(),
    ));
    let wifi = PortForward::start_on(PATH, host, true);
    let cellular = PortForward::start_on(PATH, host, false);
    let advertise = format!(
        "[fe80::1]:{},[fe80::1]:{}",
        wifi.public.port(),
        cellular.public.port()
    );
    let (_daemon, _daemon_out) = d.start_on(
        &host.to_string(),
        &[("VOX_TEST_ADVERTISE", &advertise)],
        "daemon identity\n",
    );
    let (room, link) = d.room();

    let app_dir = tmp.path().join("app");
    let (app, mut to_app, from_app) = sim.spawn(
        harness,
        &[
            app_dir.to_str().unwrap(),
            PATH,
            &link,
            "room passphrase",
            &daemon_fp,
        ],
    );
    // Every line the program says, in order: a claim is about what came before what.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let err_said = || app.1.lock().unwrap().clone();
    let undetected = |said: &[String]| {
        said.iter()
            .find(|l| l.contains("network changes are not detected"))
            .cloned()
    };

    let pid = expect(&from_app, &seen, "PID ")[4..].to_owned();
    let app_fp = expect(&from_app, &seen, "FP ")[3..].to_owned();
    expect(&from_app, &seen, "JOINED ");
    expect(&from_app, &seen, "OBSERVING");
    d.run(&["trust", "add", &app_fp, "--name", "ios"], "");
    writeln!(to_app, "post before the move, from the phone").unwrap();
    expect(&from_app, &seen, "POSTED before the move");
    let read = d.read_until(&room, "before the move, from the phone");
    assert!(
        read.contains("before the move, from the phone"),
        "CANNOT MEASURE: the daemon's `vox room read` did not show the app's first post within \
         the proof's {TIMEOUT:?}; it last showed: {read}"
    );
    d.run(
        &["room", "post", &room, "before the move, from the daemon"],
        "",
    );
    expect(&from_app, &seen, "GOT before the move, from the daemon");
    assert!(
        wifi.to_host() > 0 && cellular.to_host() == 0,
        "APPARATUS: the phone's node did not reach the daemon through the first path alone \
         ({} bytes through it, {} through the second)",
        wifi.to_host(),
        cellular.to_host()
    );
    // (4) said at the node's start, if at all.
    let stderr = err_said();
    if let Some(line) = undetected(&stderr) {
        panic!("PRODUCT: the iOS node said {line:?}; all it said on stderr: {stderr:?}");
    }

    let index_of = |line: &str| seen.lock().unwrap().iter().position(|l| l == line);
    let exchange = |leg: &str, said: &str, to_app: &mut ChildStdin| {
        let (theirs, ours) = (
            format!("after the {leg}, from the daemon"),
            format!("after the {leg}, from the phone"),
        );
        let from = index_of(said).unwrap_or_default();
        let reported = Instant::now();
        // The daemon first, and nothing from the phone: the daemon cannot dial the phone, so
        // its message arrives only once the phone's node has dialled the daemon again.
        d.run(&["room", "post", &room, &theirs], "");
        let got = format!("GOT {theirs}");
        let until = Instant::now() + TIMEOUT;
        while index_of(&got).is_none() {
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                panic!(
                    "CANNOT MEASURE: the daemon's {theirs:?} reached the app nowhere within the \
                     proof's {TIMEOUT:?} after the {leg}; the program said, since: {:?}",
                    &seen.lock().unwrap()[from..]
                );
            };
            match from_app.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(line) => {
                    gone(&line, &got, &seen);
                    assert!(
                        !line.starts_with("ERROR"),
                        "PRODUCT: a VoxFFI call failed in the Swift program after the {leg}: \
                         {line}"
                    );
                    seen.lock().unwrap().push(line);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                    "APPARATUS: the reader of the program's output stopped after the {leg}; it \
                     said: {:?}",
                    seen.lock().unwrap()
                ),
            }
        }
        let arrived = reported.elapsed();
        let before: Vec<String> = {
            let seen = seen.lock().unwrap();
            let at = seen.iter().position(|l| *l == got).unwrap_or(seen.len());
            seen[from..at].to_vec()
        };
        let told = |what: &str| {
            before
                .iter()
                .any(|l| l.starts_with("NOTICE ") && l.contains(what))
        };
        assert!(
            told(REPORTED) && told(REDIALLED),
            "PRODUCT: after the {leg} the daemon's new message reached the app, but before it \
             the node {} the change and {} the connection on the dead path after it, so the \
             path was recovered some other way (a dead connection's end by silence), not \
             because the change was heard; the program said, from the {leg} to the message: \
             {before:?}",
            if told(REPORTED) {
                "told the app of"
            } else {
                "never told the app of"
            },
            if told(REDIALLED) {
                "redialled"
            } else {
                "never redialled"
            },
        );
        writeln!(to_app, "post {ours}").unwrap();
        expect(&from_app, &seen, &format!("POSTED {ours}"));
        let read = d.read_until(&room, &ours);
        assert!(
            read.contains(&ours),
            "CANNOT MEASURE: after the {leg} the daemon's `vox room read` did not show the app's \
             new post within the proof's {TIMEOUT:?}; it last showed: {read}"
        );
        eprintln!(
            "after the {leg}: the daemon's new message reached the app {arrived:?} after the \
             report, preceded by the node's {REPORTED:?} and {REDIALLED:?}"
        );
    };

    // (2) A move: the Wi-Fi path dies, cellular carries, and the observer reports it.
    cellular.open_and_verify();
    wifi.close();
    writeln!(to_app, "moved").unwrap();
    expect(&from_app, &seen, "MOVED");
    exchange("move", "MOVED", &mut to_app);
    assert!(
        cellular.to_host() > 0,
        "APPARATUS: the exchange after the move did not cross the second path"
    );

    // (3) Suspended while the path moves back, resumed, and back in the foreground.
    let signal = |sig: &str| {
        let sent = Command::new("kill")
            .args([sig, &pid])
            .status()
            .expect("APPARATUS: could not run kill");
        assert!(sent.success(), "APPARATUS: kill {sig} {pid} failed");
    };
    signal("-STOP");
    wifi.open_and_verify();
    cellular.close();
    std::thread::sleep(Duration::from_secs(3));
    signal("-CONT");
    let carried = wifi.to_host();
    writeln!(to_app, "foreground").unwrap();
    expect(&from_app, &seen, "FOREGROUND");
    exchange("return to the foreground", "FOREGROUND", &mut to_app);
    assert!(
        wifi.to_host() > carried,
        "APPARATUS: the exchange after the return did not cross the first path"
    );

    writeln!(to_app, "quit").unwrap();
    expect(&from_app, &seen, "DONE");
    // Its end, once it has said all it will on stderr.
    let ended = loop {
        match from_app.recv_timeout(TIMEOUT) {
            Ok(line) if line.starts_with(ENDED) => break line,
            Ok(line) if line.starts_with(UNREADABLE) => {
                panic!("APPARATUS: the program's output could not be read after DONE: {line:?}")
            }
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                "CANNOT MEASURE: the program, still running, did not end within the proof's \
                 {TIMEOUT:?} of saying DONE"
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("APPARATUS: the reader of the program's output stopped after DONE")
            }
        }
    };
    let stderr = err_said();
    drop(app);
    let said = seen.lock().unwrap().clone();
    eprintln!("the app said: {said:?}\non stderr: {stderr:?}\n{ended:?}");
    // (1) The observer's first update reached the node before the move was reported.
    let (observing, moved) = (index_of("OBSERVING"), index_of("MOVED"));
    assert!(
        observing.zip(moved).is_some_and(|(o, m)| said[o..m]
            .iter()
            .any(|l| l.starts_with("NOTICE ") && l.contains(REPORTED))),
        "PRODUCT: NWPathMonitor's first update, through VoxNetworkObserver, never reached the \
         node before the move: the node told the app no {REPORTED:?} between OBSERVING and MOVED"
    );
    if let Some(line) = undetected(&stderr) {
        panic!("PRODUCT: the iOS node said {line:?}");
    }
}

/// The keychain entitlements an app built for the simulator carries in its `__entitlements`
/// section; without them the simulator refuses the Keychain (`errSecMissingEntitlement`).
const PHONE_ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>application-identifier</key><string>VOXPROOF.org.vox.phone-proof</string>
<key>keychain-access-groups</key><array><string>VOXPROOF.org.vox.phone-proof</string></array>
</dict></plist>
"#;

/// The phone program (`swift-harness/phone`), built for the iOS simulator against the
/// simulator slice, the generated bindings and the shipped `VoxNodeProfile.swift`.
fn phone_program(out: &Path) -> PathBuf {
    build_xcframework(out, "simulator");
    let slice = out.join("VoxFFI.xcframework/ios-arm64-simulator");
    let entitlements = out.join("phone.entitlements");
    std::fs::write(&entitlements, PHONE_ENTITLEMENTS)
        .expect("APPARATUS: could not write the entitlements");
    let sdk = Command::new("xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .expect("APPARATUS: could not start xcrun");
    assert!(
        sdk.status.success(),
        "CANNOT MEASURE (precondition unmet): Xcode has no iOS simulator SDK"
    );
    let sdk = String::from_utf8_lossy(&sdk.stdout).trim().to_owned();
    let program = out.join("phone");
    let swiftc = Command::new("xcrun")
        .args(["--sdk", "iphonesimulator", "swiftc", "-O"])
        .args([
            "-target",
            "arm64-apple-ios27.0-simulator",
            "-sdk",
            &sdk,
            "-o",
        ])
        .arg(&program)
        .arg(root().join("crates/vox-ffi/swift-harness/phone/main.swift"))
        .arg(out.join("swift/vox_ffi.swift"))
        .arg(out.join("swift/VoxNodeProfile.swift"))
        .arg("-I")
        .arg(slice.join("Headers"))
        .arg("-L")
        .arg(&slice)
        .args(["-lvox_ffi", "-framework", "Security"])
        .args(["-framework", "SystemConfiguration"])
        .args(["-Xlinker", "-sectcreate", "-Xlinker", "__TEXT"])
        .args(["-Xlinker", "__entitlements", "-Xlinker"])
        .arg(&entitlements)
        .output()
        .expect("APPARATUS: could not start swiftc");
    assert!(
        swiftc.status.success(),
        "PRODUCT (staging): swiftc refused the phone program against the generated bindings and \
         VoxNodeProfile.swift: {}",
        String::from_utf8_lossy(&swiftc.stderr)
    );
    program
}

/// A simulated iPhone of the proof's own, on the newest iOS runtime Xcode has: made, booted, and
/// shut down and deleted however the test ends. No other simulator is touched.
struct Simulator {
    udid: String,
    runtime: String,
}

fn simctl(args: &[&str]) -> std::process::Output {
    Command::new("xcrun")
        .arg("simctl")
        .args(args)
        .output()
        .expect("APPARATUS: could not start xcrun simctl")
}

impl Simulator {
    fn new() -> Self {
        let name = format!("vox-phone-proof-{}", std::process::id());
        let made = simctl(&["create", &name, "iPhone 17 Pro"]);
        assert!(
            made.status.success(),
            "CANNOT MEASURE (precondition unmet): Xcode made no iPhone 17 Pro simulator: {}",
            String::from_utf8_lossy(&made.stderr)
        );
        let udid = String::from_utf8_lossy(&made.stdout).trim().to_owned();
        let listed: serde_json::Value =
            serde_json::from_slice(&simctl(&["list", "devices", "-j"]).stdout)
                .expect("APPARATUS: `simctl list devices -j` printed no JSON");
        let runtime = listed["devices"]
            .as_object()
            .and_then(|by_runtime| {
                by_runtime.iter().find(|(_, devices)| {
                    devices
                        .as_array()
                        .is_some_and(|d| d.iter().any(|d| d["udid"] == udid.as_str()))
                })
            })
            .map(|(runtime, _)| runtime.clone())
            .unwrap_or_default();
        let sim = Self { udid, runtime };
        let major: u32 = sim
            .runtime
            .rsplit("iOS-")
            .next()
            .and_then(|v| v.split('-').next())
            .and_then(|m| m.parse().ok())
            .unwrap_or(0);
        assert!(
            major >= 27,
            "CANNOT MEASURE (precondition unmet): the simulator's runtime is {:?}; the phone's \
             floor is iOS 27 (ADR-057 IO-15)",
            sim.runtime
        );
        let booted = simctl(&["boot", &sim.udid]);
        assert!(
            booted.status.success(),
            "APPARATUS: the simulator did not boot: {}",
            String::from_utf8_lossy(&booted.stderr)
        );
        assert!(
            simctl(&["bootstatus", &sim.udid, "-b"]).status.success(),
            "APPARATUS: the simulator never finished booting"
        );
        sim
    }

    /// Run `program` inside the simulator: its stdin, and its stdout as lines ([`watch`]).
    fn spawn(&self, program: &Path, args: &[&str]) -> (Proc, ChildStdin, mpsc::Receiver<String>) {
        let mut child = Command::new("xcrun")
            .args(["simctl", "spawn", &self.udid])
            .arg(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("APPARATUS: could not start simctl spawn");
        let stdin = child.stdin.take().unwrap();
        let (proc, out) = watch(child);
        (proc, stdin, out)
    }
}

impl Drop for Simulator {
    fn drop(&mut self) {
        let _ = simctl(&["shutdown", &self.udid]);
        // A red run once left its device behind, shut down: a refused delete is said and retried.
        for _ in 0..10 {
            let deleted = simctl(&["delete", &self.udid]);
            if deleted.status.success() {
                return;
            }
            eprintln!(
                "APPARATUS: deleting the simulator {} failed: {}",
                self.udid,
                String::from_utf8_lossy(&deleted.stderr)
            );
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

impl Daemon {
    /// Whether this daemon's `vox status --json` shows member `fp` connected in a room, and that
    /// member's row as it printed it.
    fn member(&self, fp: &str) -> (bool, String) {
        let status: serde_json::Value = serde_json::from_str(&self.run(&["status", "--json"], ""))
            .expect("PRODUCT: `vox status --json` must print JSON");
        let row = status["rooms"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["members"].as_array())
            .flatten()
            .find(|m| m["id"].as_str() == Some(fp))
            .cloned();
        (
            row.as_ref().is_some_and(|m| m["connected"] == true),
            row.map_or_else(|| "not listed".to_owned(), |m| m.to_string()),
        )
    }

    /// [`Self::member`]'s row once it says `connected` is `want`. A daemon that has not said so
    /// within [`TIMEOUT`] gives NO RESULT, not a verdict: silence is not a product outcome
    /// (ADR-018 §6).
    fn until_connected(&self, fp: &str, want: bool, step: &str) -> String {
        let until = Instant::now() + TIMEOUT;
        loop {
            let (connected, row) = self.member(fp);
            if connected == want {
                return row;
            }
            assert!(
                Instant::now() < until,
                "NO RESULT ({step}): the daemon's `vox status --json` did not show the phone's \
                 node connected={want} within {}s; it showed: {row}",
                TIMEOUT.as_secs()
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

/// Whether the Mac's screen is locked. The simulator takes the Complete protection class from
/// the Mac's keybag, so while the Mac is locked no file of that class can be made in a simulated
/// device either, and the phone's node cannot open its store (seen 2026-12-09 00:26, the Mac's
/// keybag locked: `EPERM` on a nested write, the store "could not be read or written").
fn mac_locked() -> bool {
    let ioreg = Command::new("ioreg")
        .args(["-n", "Root", "-d1"])
        .output()
        .expect("APPARATUS: could not start ioreg");
    String::from_utf8_lossy(&ioreg.stdout).contains("\"CGSSessionScreenIsLocked\"=Yes")
}

/// The phone program's line starting with `prefix`, keeping every line seen. A failed VoxFFI
/// call (`ERROR`) is PRODUCT, unless the Mac is locked (CANNOT MEASURE, [`mac_locked`]); a
/// program that ends without it is PRODUCT and its output unreadable APPARATUS ([`gone`]); a
/// program that says nothing within [`TIMEOUT`] gives NO RESULT, since each step either answers
/// or keeps waiting on the node's progress.
fn phone_said(rx: &mpsc::Receiver<String>, seen: &Arc<Mutex<Vec<String>>>, prefix: &str) -> String {
    if let Some(l) = seen.lock().unwrap().iter().find(|l| l.starts_with(prefix)) {
        return l.clone();
    }
    loop {
        match rx.recv_timeout(TIMEOUT) {
            Ok(line) => {
                gone(&line, prefix, seen);
                seen.lock().unwrap().push(line.clone());
                assert!(
                    !(line.starts_with("ERROR") && mac_locked()),
                    "CANNOT MEASURE (precondition unmet): the simulator takes Complete protection \
                     from the Mac's keybag and the Mac is locked; the phone said: {line}"
                );
                assert!(
                    !line.starts_with("ERROR"),
                    "PRODUCT: a VoxFFI call failed in the phone program: {line}"
                );
                if line.starts_with(prefix) {
                    return line;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                "NO RESULT: the phone program said nothing for {}s while the proof waited for \
                 {prefix:?}; it said: {:?}",
                TIMEOUT.as_secs(),
                seen.lock().unwrap()
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                "APPARATUS: the reader of the phone program's output stopped before it said \
                 {prefix:?}; it said: {:?}",
                seen.lock().unwrap()
            ),
        }
    }
}

/// Whether UDP `port` on the loopback is bound by someone: binding it here is refused.
fn port_bound(port: u16) -> bool {
    match std::net::UdpSocket::bind(("127.0.0.1", port)) {
        Ok(_) => false,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => true,
        Err(e) => panic!("APPARATUS: binding 127.0.0.1:{port} to look at it failed: {e}"),
    }
}

/// Every file under `dir`, with its length and when it was last written.
fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, (u64, std::time::SystemTime)> {
    let mut found = std::collections::BTreeMap::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for entry in std::fs::read_dir(&d).expect("APPARATUS: could not list the profile") {
            let path = entry.expect("APPARATUS: could not list the profile").path();
            let meta = std::fs::metadata(&path).expect("APPARATUS: could not stat the profile");
            if meta.is_dir() {
                dirs.push(path);
            } else {
                found.insert(path, (meta.len(), meta.modified().unwrap()));
            }
        }
    }
    found
}

/// ADR-057 IO-13 and H-4 — **the iOS app's node stops on lock, opens again on unlock, survives a
/// kill while it stops, keeps its identity out of backups, and makes no keyring change on device
/// unlock alone**, on an iOS 27 simulator.
///
/// The phone program (`crates/vox-ffi/swift-harness/phone/main.swift`) is built for the
/// simulator against the simulator slice of VoxFFI.xcframework and the shipped
/// `VoxNodeProfile.swift`, with the Keychain entitlements an app has, and runs in a simulator this
/// test makes and deletes. It starts its node as the app is to: `VoxNodeProfile.start`, which
/// prepares the profile directory and reads the identity passphrase remembered in the Keychain.
/// The other member is a real `vox daemon`, driven by the shipped `vox`. What must hold:
///
/// 1. The profile directory is excluded from backup (ADR-028 K-8), and it and every file the node
///    made in it are of the Complete protection class; the remembered identity passphrase's
///    Keychain item is `WhenUnlockedThisDeviceOnly` (`aku`).
/// 2. **Device unlock is not keyring authorization** (ADR-028 K-12, K-13): after the remembered
///    start, `trust` with no passphrase entered is refused in the node's words; with the identity
///    passphrase entered, it is made.
/// 3. **Lock** (`VoxNode.stop`): once `stop` returned, the node's UDP port is let go; the daemon's
///    `vox status --json` stops showing it connected; a message the daemon posts meanwhile
///    reaches no listener before the unlock, and no file of the profile changes while locked.
/// 4. **Unlock** (`VoxNodeProfile.start` again, no room passphrase given): once the node has
///    finished reopening, the joined room is open (ADR-010 AR-25), the room closed on purpose is
///    not (AR-26) and opens with its passphrase, the daemon shows the node connected again, and
///    the message posted meanwhile is read.
/// 5. **Suspended, then killed, while stopping**: from the moment the program says it is
///    stopping, the proof lets it run a few milliseconds at a time (SIGCONT, SIGSTOP) until,
///    suspended, the daemon no longer shows it connected (the stop's first step closes every
///    connection), and kills it there (SIGKILL) — established only if, suspended, it still held
///    its port (let go only as `stop` returns) and it never said `stop` returned; otherwise
///    CANNOT MEASURE (NOT ESTABLISHED).
///    Then no file of the profile holds a message or a passphrase in the clear, and the next
///    launch opens the store, opens the room with no passphrase and reads the message from it.
///
/// **Precondition:** the Mac is unlocked. The simulator takes Complete protection from the Mac's
/// keybag, so with the Mac locked a simulated node cannot make its store (correctly: a locked
/// device must not either); that is CANNOT MEASURE, never a verdict. Silence from the daemon or
/// the phone program is NO RESULT (ADR-018 §6); no step's verdict comes from a clock.
///
/// Mutants, each red PRODUCT on its own assertion: `VoxNode::stop` returns without stopping the
/// node — (3)'s "stop returned but the port is still bound"; `VoxNodeProfile.prepare` skips
/// `isExcludedFromBackup` — (1)'s exclusion; `VoxNode` keeps the remembered credential it was
/// started with and lets it stand for a keyring change given none — (2)'s refusal.
///
/// Not measured here: that no copy of a passphrase or key is left in the phone process's memory
/// after the stop. The stop is the core's `Shutdown`, whose `lock_all` a daemon's detach also
/// runs; `a_detach_leaves_no_secret_in_memory_proof` scans that, in a daemon. Backup exclusion
/// and Complete protection on a device, and a restore making a new node, are H-22's.
#[test]
#[ignore = "builds the simulator xcframework, compiles Swift for the iOS simulator, makes and boots a simulator of its own, runs a real daemon; run on macOS by hand"]
fn a_phone_node_stops_on_lock_and_opens_again_on_unlock() {
    assert!(
        !mac_locked(),
        "CANNOT MEASURE (precondition unmet): the simulator takes Complete protection from the \
         Mac's keybag and the Mac is locked"
    );
    let tmp = tempfile::tempdir().unwrap();
    // Built before optional emergency cleanup is armed, as the other proofs here are.
    let program = phone_program(&tmp.path().join("build"));
    let sim = Simulator::new();
    watchdog::arm();
    eprintln!("the phone: an iPhone 17 Pro simulator on {}", sim.runtime);

    let d = Daemon {
        data: tmp.path().join("daemon/data"),
        cfg: tmp.path().join("daemon/cfg"),
        identity: "daemon identity",
    };
    let daemon_fp = d.id();
    let (_daemon, _daemon_out) = d.start("daemon identity\n");
    let (room, link) = d.room();
    let data = tmp.path().join("phone");
    let data_arg = data.to_str().unwrap();

    let (phone, mut to_phone, from_phone) =
        sim.spawn(&program, &[data_arg, &link, "room passphrase", &daemon_fp]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let pid = phone_said(&from_phone, &seen, "PID ")[4..].to_owned();
    let fp = phone_said(&from_phone, &seen, "FP ")[3..].to_owned();
    let port: u16 = std::fs::read_to_string(data.join("nodes/default/port"))
        .ok()
        .and_then(|p| p.trim().parse().ok())
        .expect("PRODUCT (staging): the started node wrote no port to its profile");

    // (1) What the platform says of the profile and the Keychain item.
    let keychain = phone_said(&from_phone, &seen, "KEYCHAIN ");
    let attrs: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("ATTRS "))
        .cloned()
        .collect();
    eprintln!("{}\n{keychain}", attrs.join("\n"));
    let dir = attrs.iter().find(|l| l.starts_with("ATTRS / "));
    assert!(
        dir.is_some_and(|l| l.contains(" excluded=true ")),
        "PRODUCT: the phone's profile directory must be excluded from backup (ADR-028 K-8); the \
         platform said {dir:?}"
    );
    assert!(
        attrs.len() > 1,
        "PRODUCT (staging): the node made no file in its profile to read the protection of: \
         {attrs:?}"
    );
    let unprotected: Vec<&String> = attrs
        .iter()
        .filter(|l| !l.ends_with(" protection=NSURLFileProtectionComplete"))
        .collect();
    assert!(
        unprotected.is_empty(),
        "PRODUCT: the profile and every file the node made in it must be readable only while \
         the device is unlocked (Complete); these are not: {unprotected:?}"
    );
    assert_eq!(
        keychain, "KEYCHAIN accessible=aku",
        "PRODUCT: the remembered identity passphrase must be WhenUnlockedThisDeviceOnly"
    );

    let joined = phone_said(&from_phone, &seen, "JOINED ")[7..].to_owned();
    // (2) A keyring change after a start by device unlock alone, then with the passphrase typed.
    let unentered = phone_said(&from_phone, &seen, "UNENTERED ");
    writeln!(to_phone, "phone identity").unwrap();
    let entered = phone_said(&from_phone, &seen, "ENTERED ");
    eprintln!("{unentered}\n{entered}");
    assert!(
        unentered.starts_with("UNENTERED refused ")
            && unentered.contains("changing who you trust needs your identity passphrase"),
        "PRODUCT: after a start by device unlock alone, a keyring change with no passphrase \
         entered must be refused in the node's words (ADR-028 K-12, K-13); it said {unentered:?}"
    );
    assert_eq!(
        entered, "ENTERED accepted",
        "PRODUCT: with the identity passphrase entered, the keyring change must be made"
    );
    let closed = phone_said(&from_phone, &seen, "CLOSED ")[7..].to_owned();
    // The daemon decides to trust the phone, as a person would with `vox trust add`, so what it
    // posts is for the phone to read; a first message shows the phone reading live.
    d.run(&["trust", "add", &fp, "--name", "phone"], "");
    d.run(&["room", "post", &room, "before lock"], "");
    phone_said(&from_phone, &seen, "GOT before lock");
    d.until_connected(&fp, true, "before the lock");

    // (3) Lock.
    writeln!(to_phone).unwrap();
    phone_said(&from_phone, &seen, "LOCKED");
    let locked = files(&data);
    assert!(
        !port_bound(port),
        "PRODUCT: `stop` returned but the node's listener port 127.0.0.1:{port} is still bound: \
         the node is still running"
    );
    let row = d.until_connected(&fp, false, "after the lock");
    eprintln!("locked: port {port} let go; the daemon shows the phone: {row}");
    d.run(&["room", "post", &room, "posted while locked"], "");
    let daemon_read = d.read_until(&room, "posted while locked");
    assert!(
        daemon_read.contains("posted while locked"),
        "PRODUCT (staging): the daemon's own read never showed its post: {daemon_read}"
    );
    let changed: Vec<PathBuf> = files(&data)
        .into_iter()
        .filter(|(path, now)| locked.get(path) != Some(now))
        .map(|(path, _)| path)
        .collect();
    assert!(
        changed.is_empty(),
        "PRODUCT: nothing may sync while the phone is locked; these profile files changed: \
         {changed:?}"
    );

    // (4) Unlock.
    writeln!(to_phone).unwrap();
    let rooms = phone_said(&from_phone, &seen, "ROOMS ");
    // The phone says READ only once its room's page holds the message posted while it was locked:
    // that line is the phone reading it; a phone that never does gives NO RESULT.
    let read = phone_said(&from_phone, &seen, "READ ");
    let opened = phone_said(&from_phone, &seen, "OPENED ");
    let got_while_locked = {
        let seen = seen.lock().unwrap();
        let unlocking = seen.iter().position(|l| l == "UNLOCKING").unwrap();
        seen[..unlocking]
            .iter()
            .any(|l| l == "GOT posted while locked")
    };
    let row = d.until_connected(&fp, true, "after the unlock");
    eprintln!("{rooms}\n{read}\n{opened}\nback: {row}");
    assert!(
        !got_while_locked,
        "PRODUCT: a message posted while the phone was locked reached it before the unlock"
    );
    assert_eq!(
        rooms,
        format!("ROOMS {joined} open=true {closed} open=false"),
        "PRODUCT: after unlock the remembered room must be open with no passphrase given \
         (ADR-010 AR-25) and the room closed on purpose must not (AR-26)"
    );

    // (5) Suspended, then killed, while it stops. The process is let run a few milliseconds at a
    // time (SIGCONT, SIGSTOP) until, suspended, the daemon no longer shows it connected: the stop
    // has begun (its first step closes every connection, saying the node is leaving; the port is
    // let go only as `stop` returns). Then it is killed where it stands.
    let signal = |sig: &str| {
        let sent = Command::new("kill")
            .args([sig, &pid])
            .status()
            .expect("APPARATUS: could not start kill");
        assert!(
            sent.success(),
            "APPARATUS: kill {sig} {pid} failed: the phone process is gone"
        );
    };
    writeln!(to_phone).unwrap();
    phone_said(&from_phone, &seen, "STOPPING");
    let mut steps = 0;
    loop {
        signal("-STOP");
        if !d.member(&fp).0 {
            break;
        }
        signal("-CONT");
        steps += 1;
    }
    let still_bound = port_bound(port);
    signal("-KILL");
    let _ = phone.0.lock().unwrap().wait();
    let after_kill: Vec<String> = from_phone.iter().collect();
    let gone = !Command::new("kill")
        .args(["-0", &pid])
        .status()
        .is_ok_and(|s| s.success());
    eprintln!(
        "suspended {pid} after {steps} steps with the daemon showing it gone and its port still \
         bound: {still_bound}; then killed; it said after: {after_kill:?}; gone: {gone}"
    );
    assert!(gone, "APPARATUS: the phone process {pid} outlived SIGKILL");
    // Its end after the kill is expected; an output that could not be read cannot say whether
    // `stop` returned.
    if let Some(line) = after_kill.iter().find(|l| l.starts_with(UNREADABLE)) {
        panic!("APPARATUS: the phone program's output could not be read after the kill: {line:?}");
    }
    // Mid-stop only if, suspended, it had left the daemon but still held its port (let go only as
    // `stop` returns), and never said `stop` returned.
    assert!(
        still_bound && !after_kill.iter().any(|l| l == "STOPPED"),
        "CANNOT MEASURE (NOT ESTABLISHED): the kill was not shown to land during the stop: port \
         still bound when suspended: {still_bound}; it said after: {after_kill:?}"
    );
    let mut clear = Vec::new();
    for path in files(&data).keys() {
        let bytes = std::fs::read(path).expect("APPARATUS: could not read a profile file");
        for needle in [
            "before lock",
            "posted while locked",
            "phone identity",
            "room passphrase",
        ] {
            if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                clear.push(format!("{needle:?} in {}", path.display()));
            }
        }
    }
    assert!(
        clear.is_empty(),
        "PRODUCT: the profile must hold no message or passphrase in the clear: {clear:?}"
    );

    let (_relaunched, _to_relaunched, from_relaunched) =
        sim.spawn(&program, &[data_arg, "relaunch", &joined]);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let rooms = phone_said(&from_relaunched, &seen, "ROOMS ");
    let read = phone_said(&from_relaunched, &seen, "READ ");
    phone_said(&from_relaunched, &seen, "DONE");
    eprintln!("relaunched: {rooms}\n{read}");
    assert_eq!(
        rooms,
        format!("ROOMS {joined} open=true"),
        "PRODUCT: the launch after a kill mid-stop must open the store and the remembered room"
    );
    assert!(
        read.split('|').any(|t| t.ends_with("posted while locked")),
        "PRODUCT: the launch after a kill mid-stop must read the room: {read}"
    );
}

/// Claude Code's own hook JSON for `event` of the Session `session`, working in `work`.
fn hook_event(
    session: &str,
    event: &str,
    work: &Path,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "session_id": session,
        "transcript_path": work.join(format!("{session}.jsonl")).display().to_string(),
        "cwd": work.display().to_string(),
        "permission_mode": "default",
        "hook_event_name": event,
    });
    if let (Some(m), Some(e)) = (payload.as_object_mut(), extra.as_object()) {
        m.extend(e.clone());
    }
    payload
}

/// One `vox agent hook` of the daemon's node for the Session `session` in `room`, given Claude
/// Code's own hook JSON for `event`, as Claude Code runs it at a person's terminal. None of this
/// process's harness, terminal or Vox session reaches it. What it prints is kept for the caller.
fn hook_of(
    d: &Daemon,
    room: &str,
    work: &Path,
    session: &str,
    event: &str,
    extra: serde_json::Value,
) -> Child {
    let payload = hook_event(session, event, work, extra);
    let mut c = d.command(&["agent", "hook", "--node", "default", "--room", room]);
    for (k, _) in std::env::vars_os() {
        let name = k.to_string_lossy();
        if [
            "TMUX",
            "CLAUDE",
            "CODEX",
            "OPENCODE",
            "OMP_",
            "PI_",
            "VOX_SESSION",
            "VOX_NODE",
            "VOX_HARNESS",
        ]
        .iter()
        .any(|p| name.starts_with(p))
        {
            c.env_remove(&k);
        }
    }
    let mut child = c
        .env("CLAUDE_CODE_ENTRYPOINT", "cli")
        .current_dir(work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("APPARATUS: could not start `vox agent hook`");
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes());
    child
}

/// [`hook_of`], waited for: a hook that fails or does not finish within 30 s is staging not
/// achieved by the product's own hook.
fn hook_done(
    d: &Daemon,
    room: &str,
    work: &Path,
    session: &str,
    event: &str,
    extra: serde_json::Value,
) {
    let child = Proc::new(hook_of(d, room, work, session, event, extra));
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        let status = child.0.lock().unwrap().try_wait();
        match status {
            Ok(Some(st)) => {
                assert!(
                    st.success(),
                    "PRODUCT (staging): the {event} hook exited {st}"
                );
                return;
            }
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => panic!(
                "CANNOT MEASURE: the {event} hook, still running, had not finished within 30 s"
            ),
            Err(e) => panic!("APPARATUS: the {event} hook's status could not be read: {e}"),
        }
    }
}

/// What the `sessions` harness said after `TRUSTED`, read through `DONE`.
struct Shown {
    /// `SESSION` rows, as listed.
    listed: Vec<serde_json::Value>,
    /// `PAGE` headers, newest page first.
    pages: Vec<serde_json::Value>,
    /// `ENTRY` rows, oldest first across every page.
    entries: Vec<serde_json::Value>,
    /// The `READ` line.
    read: String,
}

/// Read the `sessions` harness through `LISTED`. Each time it says it has not yet been shown what
/// it waits for (`SHORT`, `SHORT-LIST`), the daemon posts a round message, which the app reads
/// before it looks again (`ROUND`): up to `rounds` turns its node took part in, then `FINAL`, and
/// what it holds is the verdict's. Never a span of time: a marker the app never read
/// (`UNSYNCED`), or its silence at the bound while it runs, is CANNOT MEASURE (ADR-018 §6).
fn shown(
    from: &mpsc::Receiver<String>,
    seen: &Arc<Mutex<Vec<String>>>,
    to: &mut std::process::ChildStdin,
    (d, room, name): (&Daemon, &str, &str),
    rounds: usize,
) -> Shown {
    let mut round = 0;
    while !seen
        .lock()
        .unwrap()
        .iter()
        .any(|l| l.starts_with("LISTED "))
    {
        match from.recv_timeout(TIMEOUT) {
            Ok(line) => {
                gone(&line, "LISTED", seen);
                if line.starts_with("ERROR") {
                    panic!("PRODUCT: a VoxFFI call failed in the Swift program: {line}");
                }
                if let Some(marker) = line.strip_prefix("UNSYNCED ") {
                    panic!(
                        "CANNOT MEASURE: the {name} app never read {marker:?}, the daemon's \
                         message it was to read before looking again"
                    );
                }
                if line.starts_with("SHORT") {
                    if round < rounds {
                        round += 1;
                        let marker = format!("round {name} {round}");
                        d.run(&["room", "post", room, &marker], "");
                        writeln!(to, "ROUND {marker}").expect("APPARATUS: the program's stdin");
                    } else {
                        writeln!(to, "FINAL").expect("APPARATUS: the program's stdin");
                    }
                }
                seen.lock().unwrap().push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => panic!(
                "CANNOT MEASURE: the program, still running, said nothing for {TIMEOUT:?} before \
                 LISTED; it said: {:?}",
                seen.lock().unwrap()
            ),
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!(
                "APPARATUS: the reader of the program's output stopped before LISTED; it said: {:?}",
                seen.lock().unwrap()
            ),
        }
    }
    let said = seen.lock().unwrap().clone();
    let parse = |line: &str| -> serde_json::Value {
        serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("APPARATUS: the harness said {line:?}: {e}"))
    };
    let mut pages: Vec<(serde_json::Value, Vec<serde_json::Value>)> = Vec::new();
    let mut listed = Vec::new();
    for line in &said {
        if let Some(row) = line.strip_prefix("SESSION ") {
            listed.push(parse(row));
        } else if let Some(page) = line.strip_prefix("PAGE ") {
            pages.push((parse(page), Vec::new()));
        } else if let Some(entry) = line.strip_prefix("ENTRY ") {
            pages
                .last_mut()
                .expect("APPARATUS: an ENTRY before any PAGE")
                .1
                .push(parse(entry));
        }
    }
    Shown {
        listed,
        pages: pages.iter().map(|(page, _)| page.clone()).collect(),
        // Pages come newest first, each oldest first within itself.
        entries: pages
            .into_iter()
            .rev()
            .flat_map(|(_, entries)| entries)
            .collect(),
        read: said
            .iter()
            .find(|l| l.starts_with("READ "))
            .cloned()
            .unwrap_or_default(),
    }
}

// ---- ADR-057 H-18: the embedded node drives a Session ------------------------------------------

/// Tell the `sessions` harness to drive (`DRIVE <json>`) and read what the drive answered: the
/// answer (`DROVE <json>`), or the call's error (`DROVE ERROR`). A message the harness never read
/// before driving (`after`) is CANNOT MEASURE.
fn drove(
    to: &mut std::process::ChildStdin,
    from: &mpsc::Receiver<String>,
    seen: &Arc<Mutex<Vec<String>>>,
    drive: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    seen.lock().unwrap().retain(|l| !l.starts_with("DROVE "));
    writeln!(to, "DRIVE {drive}").expect("APPARATUS: the program's stdin");
    let line = expect(from, seen, "DROVE ");
    if let Some(after) = line.strip_prefix("DROVE UNSYNCED ") {
        panic!("CANNOT MEASURE: the embedded node never read {after:?} to drive after it");
    }
    match line.strip_prefix("DROVE ERROR ") {
        Some(error) => Err(error.to_owned()),
        None => Ok(serde_json::from_str(&line["DROVE ".len()..])
            .unwrap_or_else(|e| panic!("APPARATUS: the harness said {line:?}: {e}"))),
    }
}

/// [`drove`] for an answer to a waiting request, tried again for as long as the session's node
/// says to, as a person would: it refuses an answer until it has read the request's transcript to
/// its end ("retry when observation catches up"). Still refused so at the bound is CANNOT MEASURE.
fn answer_drove(
    to: &mut std::process::ChildStdin,
    from: &mpsc::Receiver<String>,
    seen: &Arc<Mutex<Vec<String>>>,
    drive: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let until = Instant::now() + TIMEOUT;
    loop {
        let answer = drove(to, from, seen, drive);
        let catching_up = answer.as_ref().is_ok_and(|a| {
            a["ok"] == false
                && a["said"]
                    .as_str()
                    .is_some_and(|s| s.contains("retry when observation catches up"))
        });
        if !catching_up {
            return answer;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: the session's node was still reading the request's transcript after \
             {TIMEOUT:?}: {answer:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// What a waiting `PermissionRequest` hook gave Claude Code once it ended: its decision. A hook
/// still waiting at the bound is CANNOT MEASURE.
fn decision(hook: Proc) -> serde_json::Value {
    use std::io::Read as _;
    let until = Instant::now() + TIMEOUT;
    while hook
        .0
        .lock()
        .unwrap()
        .try_wait()
        .expect("APPARATUS: the hook's status")
        .is_none()
    {
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: the permission hook, still waiting, gave no answer within {TIMEOUT:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut out = String::new();
    hook.0
        .lock()
        .unwrap()
        .stdout
        .take()
        .expect("APPARATUS: the hook's stdout is piped")
        .read_to_string(&mut out)
        .expect("APPARATUS: the hook's stdout");
    serde_json::from_str::<serde_json::Value>(&out).unwrap_or_default()["hookSpecificOutput"]
        ["decision"]
        .clone()
}

/// A scratch tmux server, its own socket under the run's directory, never the operator's: its
/// panes run `/bin/sh` with the daemon's node's environment, as a person's terminal would. The
/// staging of `a_driver_reaches_exactly_the_session_it_names_or_is_told_why`.
struct Tmux {
    bin: String,
    socket: PathBuf,
    env: Vec<(String, String)>,
}

impl Tmux {
    fn new(root: &Path, d: &Daemon) -> Self {
        let bin = [
            "/opt/homebrew/bin/tmux",
            "/usr/local/bin/tmux",
            "/usr/bin/tmux",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap_or_else(|| panic!("APPARATUS (precondition unmet): no tmux on this machine"))
        .to_owned();
        let dir = Path::new(&bin)
            .parent()
            .map(|d| d.display().to_string())
            .unwrap_or_default();
        let env = vec![
            ("PATH".into(), format!("{dir}:/usr/bin:/bin")),
            ("HOME".into(), root.join("home").display().to_string()),
            ("VOX_PROXY".into(), "127.0.0.1:0".into()),
            ("VOX_DATA_DIR".into(), d.data.display().to_string()),
            ("VOX_CONFIG_DIR".into(), d.cfg.display().to_string()),
            ("VOX_IDENTITY_PASSPHRASE".into(), d.identity.into()),
            ("VOX_NODE".into(), "default".into()),
            ("VOX_LISTEN".into(), "127.0.0.1:0".into()),
            ("CLAUDE_CODE_ENTRYPOINT".into(), "cli".into()),
            ("LANG".into(), "en_US.UTF-8".into()),
            ("TERM".into(), "xterm-256color".into()),
        ];
        let t = Self {
            bin,
            socket: root.join("t.sock"),
            env,
        };
        t.run(&["new-session", "-d", "-x", "120", "-y", "30", "/bin/sh"]);
        t
    }

    fn run(&self, args: &[&str]) -> String {
        let out = Command::new(&self.bin)
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .arg("-S")
            .arg(&self.socket)
            .args(["-f", "/dev/null"])
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("APPARATUS: tmux {args:?}: {e}"));
        assert!(
            out.status.success(),
            "APPARATUS: tmux {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn type_line(&self, pane: &str, line: &str) {
        self.run(&["send-keys", "-t", pane, "-l", line]);
        self.run(&["send-keys", "-t", pane, "Enter"]);
    }
}

impl Drop for Tmux {
    fn drop(&mut self) {
        let _ = Command::new(&self.bin)
            .arg("-S")
            .arg(&self.socket)
            .arg("kill-server")
            .output();
    }
}

/// A stand-in for Claude Code in a tmux pane (`support/claude_pane_standin.py`, the desktop
/// drive proofs' apparatus): it records each key its pane is given, one JSON line each, and runs
/// the session's hook as its own child, as Claude Code does.
struct StandIn {
    log: PathBuf,
    control: PathBuf,
    dir: PathBuf,
    hooks: std::cell::Cell<u32>,
    fences: std::cell::Cell<u32>,
}

impl StandIn {
    fn start(dir: PathBuf, t: &Tmux, pane: &str, room: &str) -> Self {
        std::fs::create_dir_all(&dir).expect("APPARATUS: the stand-in's directory");
        let s = Self {
            log: dir.join("log"),
            control: dir.join("control"),
            dir,
            hooks: std::cell::Cell::new(0),
            fences: std::cell::Cell::new(0),
        };
        let hook = serde_json::json!([VOX, "agent", "hook", "--node", "default", "--room", room]);
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/claude_pane_standin.py"
        );
        t.type_line(
            pane,
            &format!(
                "python3 {script} --log {} --control {} --hook '{hook}'",
                s.log.display(),
                s.control.display()
            ),
        );
        s.until(|said| said.contains("\"started\""), "start");
        s
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn until(&self, done: impl Fn(&str) -> bool, what: &str) {
        let until = Instant::now() + TIMEOUT;
        while !done(&self.said()) {
            assert!(
                Instant::now() < until,
                "APPARATUS: the stand-in did not {what} within {TIMEOUT:?}: {}",
                self.said()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Its own process id, as it recorded it.
    fn pid(&self) -> i32 {
        self.said()
            .lines()
            .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()?["started"].as_i64())
            .and_then(|p| i32::try_from(p).ok())
            .expect("APPARATUS: the stand-in recorded no process id")
    }

    /// Run the session's hook for `event`, as the stand-in's child, and wait for it to finish.
    fn hook(&self, event: &serde_json::Value) {
        let n = self.hooks.get() + 1;
        self.hooks.set(n);
        let file = self.dir.join(format!("event-{n}.json"));
        std::fs::write(&file, event.to_string()).expect("APPARATUS: a hook event");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.control)
            .expect("APPARATUS: the stand-in's control");
        writeln!(f, "hook {}", file.display()).expect("APPARATUS: the stand-in's control");
        let needle = format!("\"hook\": \"event-{n}.json\"");
        self.until(|said| said.contains(&needle), "finish its hook");
    }

    /// What its pane was given since the last call: a line typed after it into the pane, as
    /// apparatus, comes in after everything sent before it, since the pane is read in order.
    fn given(&self, t: &Tmux, pane: &str) -> Vec<serde_json::Value> {
        let n = self.fences.get() + 1;
        self.fences.set(n);
        let fence = |n: u32| serde_json::json!({ "typed": format!("fence {n}") });
        t.type_line(pane, &format!("fence {n}"));
        let keys = || -> Vec<serde_json::Value> {
            self.said()
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v.get("typed").is_some() || v.get("key").is_some())
                .collect()
        };
        self.until(
            |_| keys().contains(&fence(n)),
            "read the fence typed into its pane",
        );
        let keys = keys();
        let from = keys
            .iter()
            .position(|k| *k == fence(n - 1))
            .map_or(0, |at| at + 1);
        let to = keys.iter().position(|k| *k == fence(n)).unwrap_or(from);
        keys[from..to].to_vec()
    }
}

/// **ADR-057 H-17, IO-19 — the embedded node lists the Sessions it may drive and pages a
/// transcript**, through the shipped artifact as an app calls it. The daemon's node opens a
/// Session through its real hook with Claude Code's own hook JSON (a prompt, a Bash call with its
/// output, more replies than one page holds, then a call that asks permission and is left
/// waiting). The daemon's node trusts two embedded nodes with drive and a third with read only,
/// before the Session opens.
///
/// 1. The embedded node with drive (the driver), which holds the Session's key before the rest of
///    it is written (it reads the Session's first entries: `HELD`), lists the Session as the
///    daemon's `vox room sessions --json` lists it, open and drivable, with the one request that
///    waits on a person (`pending` 1, as many as `vox room session --json` shows waiting).
/// 2. It pages the transcript (`sessionRead`, then `sessionReadOlder` while there is an older
///    page): every page bounded, more than one page, none catching up or hidden, the oldest saying
///    no older entries remain. The pages together hold the whole turn as it was staged, known
///    apart from any rendering (the prompt, then every reply in order); and, checked apart, they
///    give the Session line for line and in order, kind for kind, its waiting request as
///    `vox room session --json` gives them.
/// 3. Each entry's Details carry what `vox room session --details` shows under its line, the Bash
///    call's output among them.
/// 4. The embedded node with read only, synced past the Session (it reads the daemon's message
///    posted after it), lists no Session and reads no entry of it.
/// 5. An embedded node with drive whose key comes late (the late app: suspended, as a phone
///    suspends an app, before the daemon's person gives it drive, and resumed once the whole
///    Session is written) pages every staged line and the same set of lines as the CLI. Their
///    order after a late key is owned by #1670 (backfilled steps listed after newer ones), not
///    asserted here.
///
/// Waiting is in turns, never in time: an app not yet shown what it waits for says so, and the
/// daemon posts a round message the app reads before it looks again, up to as many rounds as
/// recovering every line takes at most; then what it holds is judged. A hook still running at
/// its bound, a message an app never reads, or silence at the bound is CANNOT MEASURE.
///
/// **ADR-057 H-18, IO-19 — then the driver drives** (`VoxNode::drive`), each drive's answer read
/// as the app is given it:
///
/// 6. it approves the request left waiting: the real `vox agent hook`, waiting on a
///    `PermissionRequest`, gives Claude Code `allow`, and the drive says it was delivered;
/// 7. it rejects another, with a reason: the hook gives `deny` with that reason;
/// 8. it answers a question: the hook gives the answers as the question's input;
/// 9. to a second Session, of a stand-in Claude Code in a pane of a scratch tmux server (the
///    apparatus of the desktop drive proofs, `support/claude_pane_standin.py`), it types a prompt,
///    and the pane is given that line alone;
/// 10. a prompt that begins with "/" is typed as it is, not refused;
/// 11. it interrupts: the pane is given Esc alone;
/// 12. the read-only app's drive is refused, by its own node or by the session's node, and the
///     pane is given nothing;
/// 13. once that Session has ended, the driver's drive is refused the same way, and the pane is
///     given nothing.
///
/// What a pane was given is read once a line typed into it after the drive, as apparatus, has
/// arrived (its input is read in order), so no verdict rests on elapsed time. This is how ADR-057
/// Amendment 2 (a) item 5 has H-18 proved: approve, reject and answer through the real
/// `vox agent hook`; a typed prompt and an interrupt through the desktop proofs' stand-in. NOT
/// OBSERVED here: a live Claude Code or OMP consuming the approval and going on, which needs a
/// signed-in model and is an optional proof (ADR-018 §10 item 2). The tool results this proof
/// writes into the Session's transcript after each answer are apparatus that let the session's
/// node settle the request; they are not a harness continuing.
///
/// Mutants, each run once: (1) `sessionsOpenPage` leaves out a Session that waits on a person
/// (`node_sessions.rs`); (2) the embedded transcript says no page is older than the newest
/// (`node_sessions.rs`); (2b) the Session renderer leaves out the turn's prompt (the `"user"`
/// arm of `session_view::lines` skipped, so the CLI omits it too); (3) the embedded transcript
/// drops every entry's Details (`node_sessions.rs`); (4) the daemon's node releases the drive key
/// to every trusted node (`drive_holders` in `vox-core/src/node/actor.rs`); (5) a skipped interval
/// is kept only after a removal (`let gap = self.gap && restored;` in `pending_upgrade/page.rs`);
/// in `node_drive.rs`: (6) an approval sent as a rejection; (7) a rejection sent without its
/// reason; (8) an answer sent without its answers; (9) a prompt sent as an interrupt; (10) a
/// prompt that begins with "/" refused; (11) an interrupt sent as Ctrl-C. (12) and (13) are each
/// enforced by the driving node and by the session's node, so each mutant drops every check of
/// its case (a refusal moved from one layer to the other is still a refusal): (12) `drive_target`
/// (`client.rs`) drives a Session it cannot list, and the session's node (`host.rs` `drive`) no
/// longer requires drive of the driver, in its check before saving and in its check after;
/// (13) `drive_target` drives a Session that is not open, and the session's node keeps an ended
/// session's registration (`host.rs` `session_end_scoped` skips `wake::end_checked`). Each is red
/// PRODUCT on its own assertion.
#[test]
#[ignore = "builds the xcframework, compiles Swift, runs a real daemon; CI runs it in release on macOS"]
fn the_embedded_node_lists_the_sessions_it_may_drive_and_pages_a_transcript() {
    use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};
    // More replies than one embedded transcript page holds (128 origins).
    const REPLIES: usize = 140;
    // The turn's prompt, as the hook is given it.
    const PROMPT: &str = "List the files, then make e1.";
    let tmp = tempfile::tempdir().unwrap();
    let harness = &harnesses().node;
    watchdog::arm();

    let d = Daemon {
        data: tmp.path().join("daemon/data"),
        cfg: tmp.path().join("daemon/cfg"),
        identity: "daemon identity",
    };
    let daemon_fp = d.id();
    let (_daemon, _daemon_out) = d.start("daemon identity\n");
    let (room, link) = d.room();

    // Three embedded nodes, each its own app.
    let app = |name: &str| {
        let mut child = Command::new(harness)
            .args([
                tmp.path().join(name).to_str().unwrap(),
                &link,
                "room passphrase",
                &daemon_fp,
                "sessions",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("APPARATUS: could not start the Swift program");
        let to = child
            .stdin
            .take()
            .expect("APPARATUS: the program's stdin is not piped");
        let (proc, from) = watch(child);
        (proc, to, from, Arc::new(Mutex::new(Vec::new())))
    };
    let (_driver, mut to_driver, from_driver, driver_seen) = app("driver");
    let (late_app, mut to_late, from_late, late_seen) = app("late");
    let (_reader, mut to_reader, from_reader, reader_seen) = app("reader");
    let driver_fp = expect(&from_driver, &driver_seen, "FP ")[3..].to_owned();
    let late_fp = expect(&from_late, &late_seen, "FP ")[3..].to_owned();
    let reader_fp = expect(&from_reader, &reader_seen, "FP ")[3..].to_owned();
    let joined = expect(&from_driver, &driver_seen, "JOINED ")[7..].to_owned();
    for (from, seen) in [
        (&from_driver, &driver_seen),
        (&from_late, &late_seen),
        (&from_reader, &reader_seen),
    ] {
        expect(from, seen, "TRUSTED");
    }
    // The late app is suspended before it is given drive, so no key can reach it until it resumes.
    let late_pid = late_app.0.lock().unwrap().id().to_string();
    let signal = |sig: &str| {
        let sent = Command::new("kill")
            .args([sig, late_pid.as_str()])
            .status()
            .expect("APPARATUS: could not run kill");
        assert!(
            sent.success(),
            "APPARATUS: kill {sig} {late_pid} failed: {sent}"
        );
    };
    signal("-STOP");
    // The daemon's person gives two apps drive and the third read only, as typed at a terminal.
    d.run(
        &["trust", "add", &driver_fp, "--name", "driver", "--drive"],
        "",
    );
    d.run(&["trust", "add", &late_fp, "--name", "late", "--drive"], "");
    d.run(&["trust", "add", &reader_fp, "--name", "reader"], "");
    // The running apps' posts reach the daemon's room: each is a member the daemon's node has
    // synced with before its Session is staged.
    let until = Instant::now() + TIMEOUT;
    let posted_by = |fp: &str| {
        d.run(&["room", "read", &room, "--json"], "")
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|r| r["author"] == fp)
    };
    while !(posted_by(&driver_fp) && posted_by(&reader_fp)) {
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: the daemon's `vox room read` had not shown both running apps' posts \
             within {TIMEOUT:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    // The daemon's Session, through its hook, and its replies as the harnesses' activity format
    // writes them through the daemon's control socket (apparatus, as the sealed-to-drive proof
    // stages them).
    let session = "a17e5e55-0000-4aaa-8bbb-5e55fe55a17e";
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).expect("APPARATUS: the session's working directory");
    std::fs::write(work.join(format!("{session}.jsonl")), "").expect("APPARATUS: its transcript");
    hook_done(
        &d,
        &room,
        &work,
        session,
        "UserPromptSubmit",
        serde_json::json!({ "prompt": PROMPT }),
    );
    let ls = serde_json::json!({ "command": "ls", "description": "List the files" });
    hook_done(
        &d,
        &room,
        &work,
        session,
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L" }),
    );
    hook_done(
        &d,
        &room,
        &work,
        session,
        "PostToolUse",
        serde_json::json!({
            "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L",
            "tool_response": { "stdout": "a.txt\nb.txt\n", "stderr": "", "interrupted": false },
        }),
    );
    // The driver holds the Session's key before the rest is written: it reads these entries.
    writeln!(to_driver, "HOLD {session}").unwrap();
    let held = expect(&from_driver, &driver_seen, "HELD ");
    assert!(
        held != "HELD 0",
        "CANNOT MEASURE (staging not achieved): the driver never read the Session's first \
         entries, so it did not hold the key before the rest was written: {held}"
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: a runtime");
    let channel_id =
        vox_core::node::link::b32_decode(&joined, "room").expect("APPARATUS: the room id");
    let paths = vox_core::node::paths::Paths::resolve("default", Some(&d.data), Some(&d.cfg))
        .expect("APPARATUS: the daemon's paths");
    let mut socket = rt
        .block_on(IpcClient::open_at(&NodeSocket::one_shot(
            paths.account().socket(),
            vox_core::node::paths::NodeName::parse("default").unwrap(),
        )))
        .unwrap_or_else(|e| {
            panic!("PRODUCT (staging): the daemon's node did not answer its socket: {e}")
        });
    for n in 1..=REPLIES {
        let body = serde_json::json!({
            "v": 1, "session": session, "kind": "reply", "seq": 1000 + n, "text": format!("reply {n} of {REPLIES}"),
        });
        match rt.block_on(socket.request(&Request::AppendSession {
            channel_id,
            session_id: session.to_owned(),
            body: body.to_string(),
        })) {
            Ok(Frame::Appended { .. }) => {}
            other => {
                panic!("PRODUCT (staging): the daemon's node refused a Session entry: {other:?}")
            }
        }
    }
    drop(socket);
    let touch = serde_json::json!({ "command": "touch e1", "description": "Make e1" });
    hook_done(
        &d,
        &room,
        &work,
        session,
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": touch, "tool_use_id": "toolu_T" }),
    );
    // Asks permission, and waits for an answer it is never given: the request stays open.
    let asking = Proc::new(hook_of(
        &d,
        &room,
        &work,
        session,
        "PermissionRequest",
        serde_json::json!({ "tool_name": "Bash", "tool_input": touch, "permission_suggestions": [] }),
    ));

    // What the daemon's own CLI shows: the Session's whole transcript, once its request waits.
    let until = Instant::now() + TIMEOUT;
    let (cli, cli_said) = loop {
        let out = d
            .command(&["room", "session", &room, session, "--json", "--details"])
            .stdin(Stdio::null())
            .output()
            .expect("APPARATUS: could not run vox room session");
        let lines: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        if lines.iter().any(|l| l["waiting"] == true) {
            break (lines, String::from_utf8_lossy(&out.stderr).into_owned());
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: the daemon's `vox room session` had not shown the request waiting \
             within {TIMEOUT:?}: {lines:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    assert!(
        cli.len() > 128 && !cli_said.contains("not shown"),
        "APPARATUS (staging): the daemon's own read must hold the whole Session on one page, and more \
         entries than one embedded page holds: {} lines; it said {cli_said:?}",
        cli.len()
    );
    let listing: Vec<serde_json::Value> = d
        .run(&["room", "sessions", &room, "--json"], "")
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let row = listing
        .iter()
        .find(|r| r["id"] == session)
        .cloned()
        .unwrap_or_else(|| panic!("PRODUCT (staging): the daemon's `vox room sessions` does not list its own Session: {listing:?}"));
    let waiting = cli.iter().filter(|l| l["waiting"] == true).count();

    // The apps are told: the drive apps expect the Session and its whole transcript; the read-only
    // app expects none. The daemon's message after the staging is their sync control. The late
    // app resumes now.
    let marker = "after-the-session-staging";
    d.run(&["room", "post", &room, marker], "");
    signal("-CONT");
    writeln!(to_driver, "1 {} {session} {marker}", cli.len()).unwrap();
    writeln!(to_late, "1 {} {session} {marker}", cli.len()).unwrap();
    writeln!(to_reader, "0 0 {session} {marker}").unwrap();
    // Each app may take as many turns as recovering every line takes at most: one inventory turn
    // per page of positions, twice, and one record turn per line (as H-27's proof counts them).
    let rounds = {
        use vox_core::node::channel::PRIVATE_PAGE_RECORDS;
        2 * (cli.len() + 2).div_ceil(PRIVATE_PAGE_RECORDS) + cli.len() + 2
    };
    let driver = shown(
        &from_driver,
        &driver_seen,
        &mut to_driver,
        (&d, &room, "driver"),
        rounds,
    );
    let late = shown(
        &from_late,
        &late_seen,
        &mut to_late,
        (&d, &room, "late"),
        rounds,
    );
    let reader = shown(
        &from_reader,
        &reader_seen,
        &mut to_reader,
        (&d, &room, "reader"),
        rounds,
    );
    eprintln!(
        "daemon lists {row}; {waiting} waiting; CLI {} lines\nthe drive app listed {:?}, pages {:?}, {}\n\
         the late app read {}, pages {:?}; the read-only app listed {:?}, {}",
        cli.len(),
        driver.listed,
        driver.pages,
        driver.read,
        late.read,
        late.pages,
        reader.listed,
        reader.read
    );

    // (1) The list.
    let listed = driver.listed.first().cloned().unwrap_or_default();
    assert!(
        driver.listed.len() == 1
            && listed["node"] == daemon_fp
            && listed["id"] == row["id"]
            && listed["name"] == row["name"]
            && listed["open"] == true
            && row["open"] == true
            && listed["opened_millis"] == row["opened_millis"]
            && listed["can_drive"] == true
            && listed["pending"] == waiting,
        "PRODUCT: the embedded node, trusted with drive, must list the daemon's open Session as the \
         daemon's `vox room sessions --json` lists it ({row}) with the {waiting} request(s) waiting \
         on a person; it listed {:?}",
        driver.listed
    );

    // (2) The transcript, a page at a time, line for line and in order.
    let bounded = |pages: &[serde_json::Value]| {
        pages.len() >= 2
            && pages
                .iter()
                .all(|p| p["entries"].as_u64().is_some_and(|n| n <= 128))
            && pages.last().is_some_and(|p| p["older"] == 0)
            && pages
                .iter()
                .all(|p| p["catching_up"] == false && p["note"].is_null())
    };
    assert!(
        bounded(&driver.pages),
        "PRODUCT: the transcript must come a bounded page at a time, more than one page for this \
         Session, the oldest saying nothing older remains, none catching up or hidden: {:?}",
        driver.pages
    );
    // The whole turn as it was staged, known apart from any rendering: the prompt, then every
    // reply in order, each in an entry of its own.
    let staged: Vec<String> = std::iter::once(PROMPT.to_owned())
        .chain((1..=REPLIES).map(|n| format!("reply {n} of {REPLIES}")))
        .collect();
    let lines_of = |entries: &[serde_json::Value]| -> Vec<String> {
        entries
            .iter()
            .map(|e| e["line"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let mut at = 0;
    let mut out_of_turn = Vec::new();
    let driver_lines = lines_of(&driver.entries);
    for text in &staged {
        match driver_lines[at..]
            .iter()
            .position(|l| l.contains(text.as_str()))
        {
            Some(found) => at += found + 1,
            None => out_of_turn.push(text.clone()),
        }
    }
    assert!(
        out_of_turn.is_empty(),
        "PRODUCT: the embedded node's pages together must hold the whole turn as it was staged, \
         the prompt then every reply in order; missing or out of order: {out_of_turn:?}"
    );
    let pick = |entries: &[serde_json::Value], key: &str| -> Vec<serde_json::Value> {
        entries.iter().map(|e| e[key].clone()).collect()
    };
    assert!(
        pick(&driver.entries, "line") == pick(&cli, "line")
            && pick(&driver.entries, "kind") == pick(&cli, "kind")
            && pick(&driver.entries, "waiting") == pick(&cli, "waiting"),
        "PRODUCT: the embedded node's pages together must give the Session line for line and in \
         order as the daemon's `vox room session --json` does; the app read {:?}, the CLI printed {:?}",
        pick(&driver.entries, "line"),
        pick(&cli, "line")
    );
    // (3) Details: every line of every value the CLI gives under a line is in that entry's Details.
    let details_missing: Vec<String> = cli
        .iter()
        .zip(&driver.entries)
        .flat_map(|(c, e)| {
            let shown = e["details"].as_str().unwrap_or_default().to_owned();
            c["details"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .filter_map(|v| v.as_str())
                .flat_map(str::lines)
                .map(str::trim)
                .filter(|v| !v.is_empty() && !shown.contains(v))
                .map(|v| format!("{} lacks {v:?}", c["line"]))
                .collect::<Vec<_>>()
        })
        .collect();
    let with_details = driver
        .entries
        .iter()
        .filter(|e| e["details"].as_str().is_some_and(|d| d.contains("a.txt")))
        .count();
    assert!(
        details_missing.is_empty() && with_details >= 1,
        "PRODUCT: each entry's Details must carry what the daemon's `vox room session --details` \
         shows under its line, the Bash call's output among them: {details_missing:?}"
    );

    // (5) The late app: the same set of lines (their order after a late key is #1670's).
    let set = |entries: &[serde_json::Value]| {
        let mut lines: Vec<String> = entries
            .iter()
            .map(|e| format!("{} {} {}", e["kind"], e["line"], e["waiting"]))
            .collect();
        lines.sort();
        lines
    };
    let late_lines = lines_of(&late.entries);
    let late_lacks: Vec<&String> = staged
        .iter()
        .filter(|text| !late_lines.iter().any(|l| l.contains(text.as_str())))
        .collect();
    assert!(
        bounded(&late.pages) && late_lacks.is_empty() && set(&late.entries) == set(&cli),
        "PRODUCT: an embedded node with drive whose key came late must page every staged line and \
         the same set of lines as the daemon's `vox room session --json`, a bounded page at a time, \
         none catching up or hidden: pages {:?}; of the staged turn it lacks {late_lacks:?}; of the \
         CLI's lines it lacks {:?}",
        late.pages,
        set(&cli)
            .into_iter()
            .filter(|l| !set(&late.entries).contains(l))
            .collect::<Vec<_>>()
    );

    // (4) Read only: nothing of the Session.
    assert!(
        reader.listed.is_empty()
            && (reader.read == "READ 0" || reader.read.starts_with("READ ERROR ")),
        "PRODUCT: an embedded node the daemon's node trusts with read only, synced past the \
         Session, must list no Session and read no entry of it: listed {:?}, {}",
        reader.listed,
        reader.read
    );

    // ---- ADR-057 H-18: the driver drives ----
    // (6) Approve: the request waiting since the staging, by the ref the daemon's CLI names it.
    let waiting_ref = cli
        .iter()
        .find(|l| l["waiting"] == true)
        .and_then(|l| l["ref"].as_str())
        .unwrap_or_default()
        .to_owned();
    let approved = answer_drove(
        &mut to_driver,
        &from_driver,
        &driver_seen,
        &serde_json::json!({ "session": session, "act": "approve", "ref": waiting_ref }),
    );
    eprintln!("approve {waiting_ref}: {approved:?}");
    assert!(
        approved.as_ref().is_ok_and(|a| a["ok"] == true),
        "PRODUCT: the embedded node's approval must be delivered and say so: it said {approved:?}"
    );
    let given = decision(asking);
    eprintln!("approve {waiting_ref}: {approved:?}; the hook gave {given}");
    assert!(
        approved.as_ref().is_ok_and(|a| a["ok"] == true) && given["behavior"] == "allow",
        "PRODUCT: the embedded node's approval must reach Claude Code through its waiting hook \
         and say it did: it said {approved:?}; the hook gave {given}"
    );
    // The harness takes each answer as Claude Code does: its transcript records the call's
    // result (apparatus, as the desktop drive proofs write it).
    let took = |id: &str, content: &str, is_error: bool| {
        let line = serde_json::json!({ "type": "user", "sessionId": session,
            "message": { "role": "user", "content": [ { "type": "tool_result",
            "tool_use_id": id, "content": content, "is_error": is_error } ] } });
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(work.join(format!("{session}.jsonl")))
            .expect("APPARATUS: the session's transcript");
        writeln!(f, "{line}").expect("APPARATUS: the session's transcript");
    };
    took(&waiting_ref, "", false);
    // A request the Session waits on: the call starts, the hook asks, and the daemon's own CLI
    // shows it waiting.
    let request = |id: &str, tool: &str, input: &serde_json::Value| -> Proc {
        hook_done(
            &d,
            &room,
            &work,
            session,
            "PreToolUse",
            serde_json::json!({ "tool_name": tool, "tool_input": input, "tool_use_id": id }),
        );
        let hook = Proc::new(hook_of(
            &d,
            &room,
            &work,
            session,
            "PermissionRequest",
            serde_json::json!({ "tool_name": tool, "tool_input": input, "permission_suggestions": [] }),
        ));
        let until = Instant::now() + TIMEOUT;
        loop {
            let out = d
                .command(&["room", "session", &room, session, "--json"])
                .stdin(Stdio::null())
                .output()
                .expect("APPARATUS: could not run vox room session");
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            if out.status.success() {
                if String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                    .any(|l| l["ref"] == id && l["waiting"] == true)
                {
                    break;
                }
            } else {
                // The one refusal the CLI asks to be read again: the Session changed under it.
                assert!(
                    said.contains("refresh the page"),
                    "PRODUCT (staging): `vox room session` failed ({}): {said}",
                    out.status
                );
            }
            assert!(
                Instant::now() < until,
                "CANNOT MEASURE: the daemon's `vox room session` had not shown {id} waiting \
                 within {TIMEOUT:?}; it last said {said:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
        hook
    };
    // (7) Reject, with the reason the model is given.
    let hook = request(
        "toolu_R",
        "Bash",
        &serde_json::json!({ "command": "touch e2" }),
    );
    let rejected = answer_drove(
        &mut to_driver,
        &from_driver,
        &driver_seen,
        &serde_json::json!({ "session": session, "act": "reject", "ref": "toolu_R", "why": "not now" }),
    );
    eprintln!("reject toolu_R: {rejected:?}");
    assert!(
        rejected.as_ref().is_ok_and(|a| a["ok"] == true),
        "PRODUCT: the embedded node's rejection must be delivered and say so: it said {rejected:?}"
    );
    let given = decision(hook);
    eprintln!("reject toolu_R: {rejected:?}; the hook gave {given}");
    assert!(
        rejected.as_ref().is_ok_and(|a| a["ok"] == true)
            && given["behavior"] == "deny"
            && given["message"]
                .as_str()
                .is_some_and(|m| m.contains("not now")),
        "PRODUCT: the embedded node's rejection must reach Claude Code with its reason and say it \
         did: it said {rejected:?}; the hook gave {given}"
    );
    took(
        "toolu_R",
        given["message"].as_str().unwrap_or_default(),
        true,
    );
    // (8) Answer a question.
    let question = serde_json::json!({ "questions": [ { "question": "Which colour?",
        "header": "Colour", "multiSelect": false, "options": [
        { "label": "Red", "description": "red" }, { "label": "Blue", "description": "blue" } ] } ] });
    let hook = request("toolu_Q", "AskUserQuestion", &question);
    let answered = answer_drove(
        &mut to_driver,
        &from_driver,
        &driver_seen,
        &serde_json::json!({ "session": session, "act": "answer", "ref": "toolu_Q",
            "answers": { "Which colour?": "Blue" } }),
    );
    eprintln!("answer toolu_Q: {answered:?}");
    assert!(
        answered.as_ref().is_ok_and(|a| a["ok"] == true),
        "PRODUCT: the embedded node's answer must be delivered and say so: it said {answered:?}"
    );
    let given = decision(hook);
    eprintln!("answer toolu_Q: {answered:?}; the hook gave {given}");
    assert!(
        answered.as_ref().is_ok_and(|a| a["ok"] == true)
            && given["behavior"] == "allow"
            && given["updatedInput"]["answers"]["Which colour?"] == "Blue",
        "PRODUCT: the embedded node's answer must reach Claude Code as the question's answers and \
         say it did: it said {answered:?}; the hook gave {given}"
    );
    took(
        "toolu_Q",
        "User has answered your questions: \"Which colour?\"=\"Blue\".",
        false,
    );

    // A second Session, of a stand-in Claude Code in a pane of a scratch tmux server: what is
    // typed into that pane, and the keys pressed there, are what the session is given.
    let t = Tmux::new(tmp.path(), &d);
    let pane = t.run(&["new-window", "-P", "-F", "#{pane_id}", "/bin/sh"]);
    let standin = StandIn::start(tmp.path().join("standin"), &t, &pane, &room);
    // The daemon knows the stand-in as a harness by its executable, read from the kernel.
    let exe = libproc::proc_pid::pidpath(standin.pid())
        .expect("APPARATUS: the kernel did not give the stand-in's executable");
    std::fs::write(d.cfg.join("harnesses"), format!("{exe}\n"))
        .expect("APPARATUS: the daemon's harnesses file");
    let typed_into = "b0b0b0b0-0000-4aaa-8bbb-5e55fe55b0b0";
    standin.hook(&hook_event(
        typed_into,
        "UserPromptSubmit",
        &work,
        serde_json::json!({ "prompt": "hello", "prompt_id": "p" }),
    ));
    let opened = "after-the-second-session-opened";
    d.run(&["room", "post", &room, opened], "");
    // (9) A prompt; (10) one that begins with "/", typed as it is; (11) an interrupt.
    for (what, act, want) in [
        (
            "a prompt",
            serde_json::json!({ "act": "text", "text": "from the phone" }),
            serde_json::json!({ "typed": "from the phone" }),
        ),
        (
            "a prompt that begins with \"/\"",
            serde_json::json!({ "act": "text", "text": "/status" }),
            serde_json::json!({ "typed": "/status" }),
        ),
        (
            "an interrupt",
            serde_json::json!({ "act": "interrupt" }),
            serde_json::json!({ "key": "Escape" }),
        ),
    ] {
        let mut act = act;
        act["session"] = typed_into.into();
        act["after"] = opened.into();
        let answer = drove(&mut to_driver, &from_driver, &driver_seen, &act);
        let given = standin.given(&t, &pane);
        eprintln!("{what}: {answer:?}; the session was given {given:?}");
        assert!(
            answer.as_ref().is_ok_and(|a| a["ok"] == true) && given == [want.clone()],
            "PRODUCT: {what} from the embedded node must reach the session as {want} alone and \
             say it did: it said {answer:?}; the session was given {given:?}"
        );
    }
    // A refusal, by the driving node or by the session's node: either answers that nothing was
    // sent, and the pane is the witness that nothing reached the session.
    let refused_by_either = |r: &Result<serde_json::Value, String>| {
        r.is_err() || r.as_ref().is_ok_and(|a| a["ok"] == false)
    };
    // (12) A node the session's node does not trust with drive is refused, and nothing is sent.
    let refused = drove(
        &mut to_reader,
        &from_reader,
        &reader_seen,
        &serde_json::json!({ "session": typed_into, "act": "text", "text": "from the reader",
            "after": opened }),
    );
    let given = standin.given(&t, &pane);
    eprintln!("the read-only app: {refused:?}; the session was given {given:?}");
    assert!(
        refused_by_either(&refused) && given.is_empty(),
        "PRODUCT: an embedded node trusted with read only must be refused, and nothing reach the \
         session: it said {refused:?}; the session was given {given:?}"
    );
    // (13) A Session no longer open is refused, and nothing is sent.
    standin.hook(&hook_event(
        typed_into,
        "SessionEnd",
        &work,
        serde_json::json!({ "reason": "exit" }),
    ));
    let ended = "after-the-second-session-ended";
    d.run(&["room", "post", &room, ended], "");
    let refused = drove(
        &mut to_driver,
        &from_driver,
        &driver_seen,
        &serde_json::json!({ "session": typed_into, "act": "text", "text": "after the end",
            "after": ended }),
    );
    let given = standin.given(&t, &pane);
    eprintln!("the ended Session: {refused:?}; the session was given {given:?}");
    assert!(
        refused_by_either(&refused) && given.is_empty(),
        "PRODUCT: a Session no longer open must be refused, and nothing reach it: it said \
         {refused:?}; the session was given {given:?}"
    );
}
