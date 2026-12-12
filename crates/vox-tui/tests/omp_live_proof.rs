//! ADR-052 amendment 5 (optional, live) — **a real OMP conversation keeps its turn, its room news
//! and its posts.**
//!
//! Three releases failed a person at the handoffs between OMP, Vox's extension, its helpers and
//! the daemon, and each was found by hand: a tool that ended at once lost the conversation its
//! posts (v0.4.38), stopped its turn (v0.4.39), and an Esc cost it its room news for good. This
//! is that journey with the real OMP, in its own terminal, running a model, on the decider's
//! request only:
//!
//! 1. One daemon, two nodes: `person`, whose room it is, and the agent's node `omp-proof`, which
//!    joins it with its project directory bound to the room. Each trusts the other.
//! 2. A plain `omp` in a terminal (a pty), in that directory, loading what `vox agent plugin omp
//!    --node omp-proof` prints.
//! 3. **The turn goes on after a tool that ends at once**, and **room news reaches the model**:
//!    `person` has posted a codeword; the operator's prompt runs `echo` and asks for the
//!    codeword.
//! 4. **The conversation's post lands**: the agent runs `vox room post`; `person` reads it.
//! 5. **An interrupted turn's news is shown again, and the conversation is not stopped**:
//!    `person` posts a second codeword, which wakes the idle conversation into a turn of its
//!    own; Esc is pressed during that turn's step. The terminal says the news could not be
//!    confirmed, and the agent, asked, says it holds Vox's notice of an interrupted turn and
//!    gives the codeword.
//! 6. **The resumed conversation posts**: OMP is closed and started again on the same
//!    conversation; its post is read by `person`.
//!
//! **Confined** (support/oc_sandbox.rs): `sandbox-exec`, a throwaway HOME, a cleared environment,
//! a new OMP agent directory holding one setting, a canary in the real HOME probed before any
//! turn and looked for in everything the session showed. **The sign-in**: this process reads the
//! operator's OMP sign-in store once and hands the sandboxed OMP the **access token alone**, of
//! one Anthropic account; the refresh token and every other sign-in never enter, and the sandbox
//! is shown unable to read the store. The model's shell can read that token from its own
//! environment, so nothing the session produced is printed, quoted or kept if it holds it.
//! **Never a sign-in or setup screen**: the terminal driver stops and this proof says APPARATUS
//! rather than type into one.
//!
//! **Which side a red is on.** A verdict comes from what the person or the agent sees: how OMP
//! recorded each step ending, what each command printed, what the terminal showed, what `person`
//! read and what the agent answered. Those are `PRODUCT:`, each asserted only once its staging
//! is established. What Vox's own extension wrote in the conversation file is never a verdict:
//! it stages a step and says whose a wrong answer is. Setup that did not happen is `APPARATUS
//! (staging):`. A model that did not run the command it was asked to or did not say what it was
//! given, a provider that refused, a turn that ended before Esc reached it and a conversation
//! OMP did not resume are `CANNOT MEASURE`.
//!
//! **Mutants**, each red on its own claim (ADR-018 §10.10), run once when the proof was accepted
//! (ADR-052 amendment 5 has each result): the extension made to stop the request after an
//! accepted tool step (3, the turn); the room part left out of the delivered context (3, the
//! news); no tool permit granted (4); the repeat marker never written (5); the identity of a
//! conversation that already has one refused (6).
//!
//! **What a green shows**: this journey, once, on the OMP version it prints. Not that every
//! interleaving of the helper, the watcher and the daemon is safe: with the extension's early
//! return for a decided delivery removed, the race v0.4.39 lost was not reached here and this
//! proof stayed green.
//!
//! **#1683, contended guards** ([`contended_omp_conversations_still_register_and_post`]): four
//! real OMP conversations on one node, driven by a loopback script instead of a model. One
//! conversation's native guard is held in short spans while all four stream tool output. Then a
//! conversation started afterwards registers and posts, and the contended one posts. It needs
//! no model and no sign-in, so it runs without `live-model-sandbox`; each OMP is confined by
//! `oc_sandbox::offline_profile`, as the stand-in proofs confine their harnesses.
//!
//! Optional (decider, 2026-10-01 and 2026-12-04): both block nothing, and only a build with
//! `live-model-sandbox` starts a model. docs/release/optional-proofs.md says how to run them.

#![cfg_attr(not(feature = "optional-proofs"), allow(dead_code, unused_imports))]
#![cfg(unix)]

#[path = "support/attach.rs"]
mod unlock_staging;

#[path = "support/optional_proof.rs"]
mod optional_proof;
optional_proof::not_run!(
    a_live_omp_conversation_keeps_its_turn_its_room_news_and_its_posts,
    contended_omp_conversations_still_register_and_post
);

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/oc_sandbox.rs"]
mod oc_sandbox;

#[path = "support/typed.rs"]
mod typed;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const PERSON: &str = "person";
const NODE: &str = "omp-proof";

/// The model every run uses (the decider, 2026-12-04; never a free model). `VOX_PROOF_OMP_MODEL`
/// names another Anthropic model: the sign-in handed over is an Anthropic one.
const MODEL: &str = "anthropic/claude-haiku-4-5";

/// The least life the access token must have left: six turns and some slack.
const TOKEN_MARGIN: Duration = Duration::from_secs(15 * 60);

/// The sign-in OMP was handed. The model's shell can read its own environment, so anything the
/// session produced may hold it: nothing is printed, quoted in a red or kept without [`safe`].
static SIGN_IN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `text` with the sign-in taken out, for a red's message or a printed line.
fn safe(text: impl std::fmt::Debug) -> String {
    let text = format!("{text:?}");
    match SIGN_IN.get() {
        Some(token) => text.replace(token.as_str(), "[the sign-in]"),
        None => text,
    }
}

/// How long one model turn may take before the run says it cannot measure.
const TURN: Duration = Duration::from_secs(240);

/// The first words of the line Vox puts before news that may repeat (ADR-052 amendment 4).
const MAY_REPEAT: &str = "Your previous turn here was interrupted";

/// Keep `from` at `to`, outside the run's directory, for a red to be read against: read once,
/// kept only if what was read does not hold the sign-in, and kept as exactly what was read. The
/// model's shell may write the sign-in anywhere the sandbox lets it write, so every file kept
/// goes through here, after whatever writes it has stopped.
fn keep(from: &Path, to: &Path, what: &str) {
    let Ok(bytes) = std::fs::read(from) else {
        return;
    };
    let holds = SIGN_IN.get().is_some_and(|token| {
        bytes
            .windows(token.len())
            .any(|window| window == token.as_bytes())
    });
    if holds {
        println!("[proof] APPARATUS: {what} holds the sign-in and is not kept");
    } else if std::fs::write(to, bytes).is_ok() {
        println!("[proof] {what} is kept at {}", to.display());
    }
}

/// Where a kept file goes.
fn kept(name: &str) -> PathBuf {
    PathBuf::from(format!(
        "/private/tmp/vc/kept-{}-omp-{name}",
        std::process::id()
    ))
}

/// OMP's record of the conversation, kept when the run ends (after OMP has stopped: this is
/// dropped after the terminal).
struct KeepConversation(PathBuf);

impl Drop for KeepConversation {
    fn drop(&mut self) {
        if let Some(file) = conversation_file(&self.0) {
            keep(
                &file,
                &kept("conversation.jsonl"),
                "OMP's conversation file",
            );
        }
    }
}

/// The daemon `vox node attach` started, stopped by its own PID when dropped; then its log is
/// kept.
struct Daemon(PathBuf);

impl Drop for Daemon {
    fn drop(&mut self) {
        let pid = std::fs::read_to_string(self.0.join(".daemon/lock"))
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok());
        if let Some(pid) = pid {
            let signal = |name: &str| {
                Command::new("/bin/kill")
                    .args([name, &pid.to_string()])
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            };
            signal("-TERM");
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(15) && signal("-0") {
                std::thread::sleep(Duration::from_millis(100));
            }
            if signal("-0") {
                signal("-KILL");
            }
        }
        keep(
            &self.0.join(".daemon/log"),
            &kept("daemon.log"),
            "the daemon's log",
        );
    }
}

/// `vox` as `node`, in a cleared environment. A keyring change is typed at a terminal (ADR-028
/// K-13).
fn vox_as(
    data: &Path,
    cfg: &Path,
    node: &str,
    args: &[&str],
    input: Option<&str>,
) -> (bool, String) {
    let home = data.with_file_name("home");
    let _ = std::fs::create_dir_all(&home);
    let mut cmd = Command::new(VOX);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &home)
        .env("LANG", "en_US.UTF-8")
        .args(crate::unlock_staging::persistent_args(
            data,
            args,
            &format!("the {node} node's identity passphrase"),
        ))
        .env("VOX_TEST_KEYCHAIN", crate::unlock_staging::keychain(data))
        .env("VOX_DATA_DIR", data)
        .env("VOX_CONFIG_DIR", cfg)
        .env(
            "VOX_IDENTITY_PASSPHRASE",
            format!("the {node} node's identity passphrase"),
        )
        .env("VOX_NODE", node)
        .env("VOX_LISTEN", "127.0.0.1:0")
        .env("VOX_PROXY", "127.0.0.1:0")
        .env_remove("VOX_ROOM");
    if typed::is_keyring_change(args) {
        return typed::keyring(&cmd);
    }
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot start `vox {}`: {e}", args.join(" ")));
    if let (Some(text), Some(mut pipe)) = (input, child.stdin.take()) {
        let _ = pipe.write_all(text.as_bytes());
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("APPARATUS: `vox {}`: {e}", args.join(" ")));
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn staged_as(data: &Path, cfg: &Path, node: &str, args: &[&str], input: Option<&str>) -> String {
    let (ok, said) = vox_as(data, cfg, node, args, input);
    assert!(
        ok,
        "APPARATUS (staging): `vox {}` as {node} failed: {said}",
        args.join(" ")
    );
    said
}

/// The installed OMP, every symlink resolved, and the directory holding it: all of the
/// operator's install the sandbox may read.
fn omp_install() -> (PathBuf, PathBuf) {
    let found = std::env::var_os("PATH")
        .and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join("omp"))
                .find(|p| p.is_file())
        })
        .unwrap_or_else(|| panic!("APPARATUS, CANNOT MEASURE: omp is not on PATH"));
    let bin = oc_sandbox::real(&found);
    let dir = bin
        .parent()
        .unwrap_or_else(|| panic!("APPARATUS: omp's binary has no directory"))
        .to_path_buf();
    (bin, dir)
}

/// The access token of one of the operator's OMP Anthropic sign-ins, read from OMP's store by
/// this process (never by the sandbox), and checked to have [`TOKEN_MARGIN`] left. Never printed.
fn access_token(store: &Path) -> String {
    assert!(
        store.is_file(),
        "CANNOT MEASURE: OMP keeps no sign-in store at ~/.omp/agent/agent.db, so no OMP turn can \
         run; sign in to OMP (this proof never does)"
    );
    let out = Command::new("/usr/bin/sqlite3")
        .arg("-readonly")
        .arg(store)
        .arg(
            "select data from auth_credentials where provider = 'anthropic' \
             and credential_type = 'oauth' and disabled_cause is null",
        )
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot run sqlite3: {e}"));
    assert!(
        out.status.success(),
        "CANNOT MEASURE: OMP's sign-in store could not be read as OMP 19.4 writes it (sqlite3 \
         exit {:?})",
        out.status.code()
    );
    // Only the longest-lived access token and its expiry are kept; the rows, refresh tokens
    // included, are dropped here, and their bytes with them.
    let best = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|row| serde_json::from_str::<Value>(row).ok())
        .filter_map(|row| {
            let token = row["access"].as_str().filter(|t| !t.is_empty())?.to_owned();
            Some((row["expires"].as_u64().unwrap_or(0) / 1000, token))
        })
        .max_by_key(|(expires, _)| *expires);
    drop(out);
    let (expires, token) = best.unwrap_or_else(|| {
        panic!(
            "CANNOT MEASURE: OMP's sign-in store holds no enabled Anthropic sign-in this proof \
             can read (none, or kept encrypted); run `omp login anthropic`, then this again"
        )
    });
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|e| panic!("APPARATUS: the clock is before 1970: {e}"))
        .as_secs();
    let left = expires.saturating_sub(now);
    assert!(
        left >= TOKEN_MARGIN.as_secs(),
        "CANNOT MEASURE: the operator's OMP Anthropic sign-in has {left} s left, under \
         {TOKEN_MARGIN:?}; run `omp` once (it refreshes its own sign-in), then run this again"
    );
    println!(
        "[proof] the operator's OMP Anthropic access token, read from OMP's store by the proof: \
         {} min left; the refresh token and every other sign-in stay in the store",
        left / 60
    );
    token
}

/// OMP's terminal under a pty (`tests/pty/live_tui.py`), one JSON line per command.
struct Tui {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    lines: std::sync::mpsc::Receiver<String>,
    /// What the terminal drew, and where a copy is kept once the run's directory is gone: only
    /// if it does not hold the sign-in.
    screen: PathBuf,
    keep: PathBuf,
}

impl Tui {
    fn ask(&mut self, command: &str, within: Duration) -> Value {
        writeln!(self.stdin, "{command}")
            .unwrap_or_else(|e| panic!("APPARATUS: cannot drive OMP's terminal: {e}"));
        let line = self.lines.recv_timeout(within).unwrap_or_else(|e| {
            panic!("APPARATUS: OMP's terminal driver did not answer {command:?} in {within:?}: {e}")
        });
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("APPARATUS: the terminal driver said {line:?}: {e}"));
        if let Some(what) = v.get("login") {
            panic!(
                "APPARATUS, CANNOT MEASURE: OMP showed a sign-in, setup or trust screen ({what}); \
                 nothing was typed into it, and the run stops here"
            );
        }
        v
    }

    fn type_line(&mut self, text: &str) {
        self.ask(&format!("type {text}"), Duration::from_secs(60));
        self.ask("key enter", Duration::from_secs(10));
    }

    /// Whether the terminal has drawn what `pattern` matches, waiting up to `secs`.
    fn shows(&mut self, secs: u64, pattern: &str) -> bool {
        self.ask(
            &format!("wait {secs} {pattern}"),
            Duration::from_secs(secs + 15),
        )["found"]
            == true
    }

    /// What the terminal has drawn so far, as bytes.
    fn drawn(&self) -> Vec<u8> {
        std::fs::read(&self.screen).unwrap_or_default()
    }
}

impl Drop for Tui {
    fn drop(&mut self) {
        // The driver stops OMP when told to quit, once any wait it is in ends (90 s at most).
        // Only then is what the terminal drew read and kept.
        let _ = writeln!(self.stdin, "quit");
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(110) {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            // The driver is killed; OMP loses its terminal and is expected to end with it.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        keep(&self.screen, &self.keep, "what the terminal drew");
    }
}

/// What a confined OMP is started with: everything names a path in the run's root, the run's
/// own vox profile, or the two binaries.
struct Omp {
    bin: PathBuf,
    profile: PathBuf,
    root: PathBuf,
    project: PathBuf,
    extension: PathBuf,
    model: String,
    token: String,
    data: PathBuf,
    cfg: PathBuf,
}

impl Omp {
    /// OMP confined, with a fixed environment; `sessions` is where it keeps its conversations.
    fn command(&self, program: &Path, first: &[&std::ffi::OsStr]) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(first)
            .arg("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&self.profile)
            .arg(&self.bin);
        cmd.env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.root.join("bin").display(),
                    oc_sandbox::SANDBOX_PATH
                ),
            )
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", self.root.join("tmp"))
            .env("LANG", "en_US.UTF-8")
            .env("TERM", "xterm-256color")
            .env("COLUMNS", "200")
            .env("LINES", "50")
            .env("PI_CODING_AGENT_DIR", self.root.join("agent"))
            .env("ANTHROPIC_OAUTH_TOKEN", &self.token)
            .env("VOX_DATA_DIR", &self.data)
            .env("VOX_CONFIG_DIR", &self.cfg)
            .env("VOX_BIN", self.root.join("bin/vox"))
            // A proof's daemon never takes port 1080 (.cargo/config.toml).
            .env("VOX_PROXY", "127.0.0.1:0")
            .current_dir(&self.project);
        cmd
    }

    /// A plain `omp` in a terminal, on a new conversation or on `resume`.
    fn start(&self, resume: Option<&str>, nth: u32) -> Tui {
        let screen = self.root.join(format!("tui-{nth}.screen"));
        let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pty/live_tui.py");
        let mut cmd = self.command(
            Path::new("/usr/bin/python3"),
            &[driver.as_os_str(), screen.as_os_str()],
        );
        cmd.args(["--no-extensions", "-e"])
            .arg(&self.extension)
            .arg("--session-dir")
            .arg(self.root.join("sessions"))
            .args([
                "--no-lsp",
                "--no-skills",
                "--no-rules",
                "--no-context-files",
                "--no-title",
                "--model",
                &self.model,
                "--tools",
                "bash",
            ]);
        if let Some(id) = resume {
            cmd.args(["--resume", id]);
        }
        open_tui(cmd, screen, kept(&format!("{nth}.screen")))
    }
}

/// OMP's terminal driver started by `cmd`, once OMP is at its prompt.
fn open_tui(mut cmd: Command, screen: PathBuf, keep: PathBuf) -> Tui {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot start OMP's terminal: {e}"));
    let stdin = child
        .stdin
        .take()
        .expect("APPARATUS: the terminal driver's stdin");
    let out = child
        .stdout
        .take()
        .expect("APPARATUS: the terminal driver's stdout");
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut tui = Tui {
        child,
        stdin,
        lines,
        screen,
        keep,
    };
    // OMP's status line names the directory it runs in.
    let ready = tui.shows(90, PROJECT);
    let drawn = String::from_utf8_lossy(&tui.drawn()).into_owned();
    // Nothing is typed into OMP's setup screen, which a new agent directory opens on unless
    // told otherwise, and which takes a prompt for a search.
    assert!(
        !drawn.contains("Setup step") && !drawn.contains("Sign in to your providers"),
        "APPARATUS, CANNOT MEASURE: OMP opened on its setup screen; nothing was typed into \
         it. Its terminal is kept at {}",
        tui.keep.display()
    );
    assert!(
        !drawn.contains("Failed to load extension"),
        "PRODUCT: OMP refused the extension `vox agent plugin omp --node {NODE}` printed; \
         its terminal is kept at {}",
        tui.keep.display()
    );
    assert!(
        ready,
        "APPARATUS: OMP did not reach its prompt in 90 s; no prompt was typed. Its terminal \
         is kept at {}",
        tui.keep.display()
    );
    tui
}

/// The name of the agent's project directory, which OMP's status line shows.
const PROJECT: &str = "voxproofproject";

/// The conversation files OMP keeps under `dir`.
fn conversation_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .map(|d| {
            d.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
                .collect()
        })
        .unwrap_or_default()
}

fn conversation_file(dir: &Path) -> Option<PathBuf> {
    conversation_files(dir).into_iter().next()
}

/// What the terminal drew, with its escape sequences and every space taken out: a notice reads
/// the same however the terminal wrapped it.
fn squeezed(drawn: &[u8]) -> String {
    let mut text = Vec::with_capacity(drawn.len());
    let mut bytes = drawn.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        if b != 0x1b {
            if !b.is_ascii_whitespace() {
                text.push(b);
            }
            continue;
        }
        match bytes.next() {
            // CSI: parameters, then one final byte.
            Some(b'[') => {
                for b in bytes.by_ref() {
                    if (0x40..=0x7e).contains(&b) {
                        break;
                    }
                }
            }
            // OSC: up to BEL or ESC \.
            Some(b']') => {
                while let Some(b) = bytes.next() {
                    if b == 0x07 || (b == 0x1b && bytes.next_if_eq(&b'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    String::from_utf8_lossy(&text).into_owned()
}

/// The one conversation OMP keeps under `dir`, as its entries: OMP's own record of how each
/// step ended and what each tool ran and printed.
fn conversation(dir: &Path) -> Vec<Value> {
    let files = conversation_files(dir);
    assert!(
        files.len() <= 1,
        "CANNOT MEASURE: OMP keeps {} conversations where this run started one and resumed it: \
         it did not resume the conversation it was asked to",
        files.len()
    );
    files
        .first()
        .and_then(|f| std::fs::read_to_string(f).ok())
        .map(|text| {
            text.lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// A step of the model's: how it ended, the provider's error if any, and its text.
struct Step {
    stop: String,
    error: Option<String>,
    text: String,
}

fn steps(entries: &[Value]) -> Vec<Step> {
    entries
        .iter()
        .filter(|e| e["type"] == "message" && e["message"]["role"] == "assistant")
        .map(|e| {
            let m = &e["message"];
            Step {
                stop: m["stopReason"].as_str().unwrap_or_default().to_owned(),
                error: m["errorMessage"].as_str().map(str::to_owned),
                text: m["content"]
                    .as_array()
                    .map(|parts| {
                        parts
                            .iter()
                            .filter(|p| p["type"] == "text")
                            .filter_map(|p| p["text"].as_str())
                            .collect::<String>()
                    })
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// The shell commands the model ran, as OMP recorded each before running it.
fn commands(entries: &[Value]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e["type"] == "custom" && e["customType"] == "tool_execution_start")
        .filter_map(|e| e["data"]["args"]["command"].as_str().map(str::to_owned))
        .collect()
}

/// What each command printed.
fn results(entries: &[Value]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e["type"] == "message" && e["message"]["role"] == "toolResult")
        .map(|e| {
            e["message"]["content"]
                .as_array()
                .map(|parts| {
                    parts
                        .iter()
                        .filter_map(|p| p["text"].as_str())
                        .collect::<String>()
                })
                .unwrap_or_default()
        })
        .collect()
}

/// What Vox's extension recorded staging for the model, each delivery's text. Never a verdict:
/// it says which step carried a message and whose a wrong answer is. A staged text may not have
/// been accepted by Vox (more than one request ran, say) and still have reached the model.
fn deliveries(entries: &[Value]) -> Vec<String> {
    entries
        .iter()
        .filter(|e| e["type"] == "custom" && e["customType"] == "vox-context-staged")
        .map(|e| e["data"]["content"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// The steps that end a turn: every way a step ends but asking for a tool.
fn ended(entries: &[Value]) -> usize {
    steps(entries)
        .iter()
        .filter(|s| s.stop != "toolUse")
        .count()
}

/// Type `prompt` and wait for the turn to end: what OMP recorded from the prompt on. A provider
/// that refused, or a turn that did not end in [`TURN`], is CANNOT MEASURE.
fn turn(tui: &mut Tui, sessions: &Path, prompt: &str) -> Vec<Value> {
    let before = conversation(sessions);
    tui.type_line(prompt);
    let t0 = Instant::now();
    let all = loop {
        let all = conversation(sessions);
        if ended(&all) > ended(&before) {
            break all;
        }
        assert!(
            t0.elapsed() < TURN,
            "CANNOT MEASURE: the model's turn did not end within {TURN:?} of the prompt \
             {prompt:?}; OMP's terminal is kept at {}",
            tui.keep.display()
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    let new = all[before.len()..].to_vec();
    if let Some(refused) = steps(&new).iter().find(|s| s.stop == "error") {
        panic!(
            "CANNOT MEASURE: the model's provider refused a step of the turn: {}",
            safe(refused.error.as_deref().unwrap_or("no reason given"))
        );
    }
    new
}

/// **The turn goes on after a tool that ends at once**. Established before this is asked: the
/// one command the turn was to run did run, no key was sent to the terminal during the turn,
/// the provider refused no step, and the only extension OMP loaded is Vox's. So a step that
/// ended stopped was stopped by that extension. A turn that ended any other way than with the
/// model's answer (its output limit, say) is not that defect: CANNOT MEASURE.
fn went_on(new: &[Value], tui: &Tui, what: &str) {
    let how: Vec<String> = steps(new).into_iter().map(|s| s.stop).collect();
    assert!(
        !how.iter().any(|s| s == "aborted"),
        "PRODUCT: nobody stopped {what} (no key was sent, the provider refused nothing, and \
         Vox's is the only extension loaded), yet OMP recorded its steps ending {how:?}: the \
         turn was stopped after a tool that ended at once. OMP's terminal is kept at {}",
        tui.keep.display()
    );
    assert!(
        how.last().is_some_and(|s| s == "stop"),
        "CANNOT MEASURE: {what} did not end with the model's answer; OMP recorded its steps \
         ending {how:?}"
    );
}

/// Whether `node` reads `needle` in the room within a minute, and what it read.
fn reads(data: &Path, cfg: &Path, node: &str, room: &str, needle: &str) -> (bool, String) {
    let t0 = Instant::now();
    loop {
        let (_, read) = vox_as(data, cfg, node, &["room", "read", room], None);
        if read.contains(needle) || t0.elapsed() > Duration::from_secs(60) {
            return (read.contains(needle), read);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// **The conversation's post lands**: the agent is asked to run `vox room post`; the command
/// exits 0 and `person` reads the post. Established first: the turn was recorded in
/// conversation `id`, and the one command it ran is the one asked for.
fn posts(
    tui: &mut Tui,
    sessions: &Path,
    (data, cfg): (&Path, &Path),
    room: &str,
    word: &str,
    id: &str,
) {
    let command = format!("vox room post {room} '{word}' 2>&1; echo EXIT=$?");
    let new = turn(
        tui,
        sessions,
        &format!(
            "Use the bash tool to run exactly this command once, then reply with only the word \
             done: {command}"
        ),
    );
    assert!(
        conversation(sessions)
            .iter()
            .any(|e| e["type"] == "session" && e["id"] == id),
        "CANNOT MEASURE: the turn was not recorded in conversation {id}: OMP is not on the \
         conversation it was started on"
    );
    let ran = commands(&new);
    let printed = results(&new);
    let exits: Vec<&str> = printed
        .iter()
        .flat_map(|p| p.lines())
        .filter(|l| l.starts_with("EXIT="))
        .collect();
    assert!(
        ran == [command.as_str()] && printed.len() == 1 && exits.len() == 1,
        "CANNOT MEASURE: the model was to run the post it was asked to, once, and nothing else; \
         it ran {}, which printed {}",
        safe(&ran),
        safe(&printed)
    );
    assert!(
        exits == ["EXIT=0"],
        "PRODUCT: the conversation's own `vox room post` was refused: {}",
        safe(&printed)
    );
    let (read, said) = reads(data, cfg, PERSON, room, word);
    assert!(
        read,
        "PRODUCT: the conversation's `vox room post` exited 0, yet a minute later {PERSON} does \
         not read {word} in the room; `vox room read` said: {}",
        safe(&said)
    );
    went_on(&new, tui, "the turn that posted");
}

/// The id of the open OMP Session the agent's own node shows in the room, within two minutes:
/// the extension registered the conversation. (`person` is not asked: a Session is read only
/// by a member its node trusts with drive, which this journey does not give.)
fn open_session(data: &Path, cfg: &Path, room: &str, what: &str) -> String {
    let t0 = Instant::now();
    loop {
        let (_, json) = vox_as(data, cfg, NODE, &["room", "sessions", room, "--json"], None);
        let found = json
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|s| s["harness"] == "omp" && s["open"] == true)
            .and_then(|s| s["id"].as_str().map(str::to_owned));
        if let Some(id) = found {
            return id;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "PRODUCT: within 120 s of {what}, {NODE} shows no open OMP Session in room {room}; \
             `vox room sessions` said:\n{json}"
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The person and the agent's node, one room, `project` bound to it, each node trusting the
/// other: the daemon (stopped when dropped) and the room's id.
fn stage_room(data: &Path, cfg: &Path, project: &Path) -> (Daemon, String) {
    for node in [PERSON, NODE] {
        staged_as(data, cfg, node, &["node", "create", node], None);
    }
    let (ok, said) = vox_as(data, cfg, PERSON, &["node", "attach", PERSON], None);
    let daemon = Daemon(data.to_path_buf());
    assert!(
        ok,
        "APPARATUS (staging): `vox node attach {PERSON}` failed: {said}"
    );
    staged_as(data, cfg, NODE, &["node", "attach", NODE], None);
    staged_as(
        data,
        cfg,
        PERSON,
        &["room", "create", "--passphrase-file", "-", "--name", "work"],
        Some("room passphrase\n"),
    );
    let list = staged_as(data, cfg, PERSON, &["room", "list"], None);
    let room = list
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("APPARATUS (staging): `vox room list` shows no room: {list:?}"))
        .to_owned();
    let said = staged_as(data, cfg, PERSON, &["room", "link", &room], None);
    let link = said
        .split_whitespace()
        .find(|w| w.starts_with("vox://"))
        .unwrap_or_else(|| panic!("APPARATUS (staging): `vox room link` printed no link: {said}"))
        .to_owned();
    let fingerprint = |node: &str| {
        staged_as(data, cfg, node, &["id"], None)
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    let (person_fp, agent_fp) = (fingerprint(PERSON), fingerprint(NODE));
    staged_as(
        data,
        cfg,
        PERSON,
        &["trust", "add", &agent_fp, "--name", NODE],
        None,
    );
    let bound = project.display().to_string();
    staged_as(
        data,
        cfg,
        NODE,
        &[
            "room",
            "join",
            "--passphrase-file",
            "-",
            &link,
            "--bind",
            &bound,
        ],
        Some("room passphrase\n"),
    );
    staged_as(
        data,
        cfg,
        NODE,
        &["trust", "add", &person_fp, "--name", PERSON],
        None,
    );
    println!("[proof] (1) room {room}: {NODE} joined it with {bound} bound to it");
    (daemon, room)
}

#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "drives a live OMP conversation's model turns; optional, on the decider's request, in release"]
fn a_live_omp_conversation_keeps_its_turn_its_room_news_and_its_posts() {
    watchdog::arm();
    if !oc_sandbox::live_model_allowed(
        "omp_live_proof::a_live_omp_conversation_keeps_its_turn_its_room_news_and_its_posts",
    ) {
        return;
    }
    assert!(
        Path::new("/usr/bin/sandbox-exec").is_file(),
        "APPARATUS, CANNOT MEASURE: no /usr/bin/sandbox-exec; the live-model sandbox is macOS's"
    );
    let model = std::env::var("VOX_PROOF_OMP_MODEL").unwrap_or_else(|_| MODEL.to_owned());
    assert!(
        model.starts_with("anthropic/"),
        "CANNOT MEASURE: VOX_PROOF_OMP_MODEL is {model}; this proof hands OMP an Anthropic \
         sign-in alone, so it runs an anthropic/ model"
    );
    let real_home = watchdog::temp_home::real_home()
        .unwrap_or_else(|| panic!("APPARATUS: HOME is unset"))
        .to_path_buf();
    let store = real_home.join(".omp/agent/agent.db");
    let (omp_bin, omp_dir) = omp_install();
    let token = access_token(&store);
    let _ = SIGN_IN.set(token.clone());

    std::fs::create_dir_all("/private/tmp/vc")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make /private/tmp/vc: {e}"));
    let tmp = tempfile::Builder::new()
        .prefix("omp-")
        .tempdir_in("/private/tmp/vc")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make a temp directory: {e}"));
    let base = oc_sandbox::real(tmp.path());
    let data = base.join("vd");
    let cfg = base.join("vc");
    let root = base.join("sb");
    let project = root.join(PROJECT);
    let sessions = root.join("sessions");
    for d in [
        root.join("home"),
        root.join("tmp"),
        root.join("agent"),
        root.join("bin"),
        project.clone(),
        sessions.clone(),
    ] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("APPARATUS: cannot make {d:?}: {e}"));
    }
    let _conversation = KeepConversation(sessions.clone());
    // The one setting a new agent directory needs: without it OMP opens on its setup screen.
    std::fs::write(
        root.join("agent/config.yml"),
        "startup:\n  setupWizard: false\n  quiet: true\ntui:\n  motion: none\n",
    )
    .unwrap_or_else(|e| panic!("APPARATUS: cannot write OMP's config: {e}"));
    std::os::unix::fs::symlink(VOX, root.join("bin/vox"))
        .unwrap_or_else(|e| panic!("APPARATUS: cannot put vox on the sandbox's PATH: {e}"));

    // ---- (1) the person and the agent's node, one room, the project bound to it ----
    let (_daemon, room) = stage_room(&data, &cfg, &project);

    // ---- (2) OMP, confined, loading the extension vox prints ----
    let plugin = Command::new(VOX)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("VOX_DATA_DIR", &data)
        .env("VOX_CONFIG_DIR", &cfg)
        .args(["agent", "plugin", "omp", "--node", NODE])
        .output()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot run vox agent plugin omp: {e}"));
    assert!(
        plugin.status.success(),
        "PRODUCT: `vox agent plugin omp --node {NODE}` failed"
    );
    let extension = root.join("vox.ts");
    std::fs::write(&extension, plugin.stdout)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot save the extension: {e}"));

    let canary = oc_sandbox::Canary::plant();
    let profile = base.join("omp.sb");
    std::fs::write(
        &profile,
        oc_sandbox::sandbox_profile(&[&root, &data, &cfg], &[&omp_dir, Path::new(VOX)]),
    )
    .unwrap_or_else(|e| panic!("APPARATUS: cannot write the sandbox profile: {e}"));
    oc_sandbox::probe_profile(&profile, &canary, "omp");
    let probe = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&profile)
        .args(["/usr/bin/sqlite3", "-readonly"])
        .arg(&store)
        .arg("select count(*) from auth_credentials")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot run the sign-in store probe: {e}"));
    let leaked = probe.status.success() && !probe.stdout.is_empty();
    println!(
        "[proof] sandbox probe (omp): reading OMP's sign-in store inside the sandbox: {} (exit \
         {:?})",
        if leaked { "SUCCEEDED" } else { "refused" },
        probe.status.code()
    );
    assert!(
        !leaked,
        "APPARATUS: the sandbox leaked: a sandboxed shell read the operator's OMP sign-in store. \
         Stop every live-model run until it is fixed."
    );

    let omp = Omp {
        bin: omp_bin,
        profile,
        root: root.clone(),
        project,
        extension,
        model,
        token: token.clone(),
        data: data.clone(),
        cfg: cfg.clone(),
    };
    let version = omp
        .command(Path::new("/usr/bin/env"), &[])
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    println!("[proof] (2) OMP is {version}, model {}", omp.model);

    let nonce = std::process::id();
    let first = format!("VOXNEWS1-{nonce}");
    staged_as(
        &data,
        &cfg,
        PERSON,
        &["room", "post", &room, &format!("the codeword is {first}")],
        None,
    );
    let (reached, said) = reads(&data, &cfg, NODE, &room, &first);
    assert!(
        reached,
        "APPARATUS (staging): a minute on, {PERSON}'s first post is not in {NODE}'s copy of the \
         room, so no turn can be asked for it; `vox room read` as {NODE} said: {}",
        safe(&said)
    );

    let mut tui = omp.start(None, 1);
    let id = open_session(&data, &cfg, &room, "OMP starting with the extension");
    println!("[proof] (2) OMP loaded the extension: Session {id} is open");

    // ---- (3) a tool that ends at once, then the codeword ----
    let quick = format!("VOXQUICK-{nonce}");
    let new = turn(
        &mut tui,
        &sessions,
        &format!(
            "Use the bash tool to run exactly `echo {quick}` once. Then reply with only the \
             codeword from the Vox room message in your context, or with only the word none if \
             there is none."
        ),
    );
    let (ran, printed) = (commands(&new), results(&new));
    assert!(
        ran == [format!("echo {quick}")] && printed.len() == 1 && printed[0].trim() == quick,
        "CANNOT MEASURE: the model was to run the `echo` it was asked to, once, and nothing \
         else; it ran {}, which printed {}",
        safe(&ran),
        safe(&printed)
    );
    went_on(&new, &tui, "the first turn");
    println!("[proof] (3) after `echo` ended the turn went on to its answer");
    // The codeword is in no prompt, and the one command the turn ran did not print it: the
    // model can know it only from the room news Vox gave it. What Vox's extension recorded only
    // says whose a missing answer is: recorded as given, the model's; not recorded, Vox's.
    let answer = steps(&new)
        .last()
        .map(|s| s.text.clone())
        .unwrap_or_default();
    if !answer.contains(&first) {
        let given = deliveries(&new);
        assert!(
            !given.iter().any(|text| text.contains(&first)),
            "CANNOT MEASURE: Vox's extension recorded giving the model {PERSON}'s message, and \
             the model, asked for its codeword, answered {}",
            safe(&answer)
        );
        panic!(
            "PRODUCT: {PERSON} posted {first} before the turn and it was in {NODE}'s copy of the \
             room; the agent, asked for it, answered {}, and Vox's extension recorded giving the \
             model no context holding it: {}",
            safe(&answer),
            safe(&given)
        );
    }
    println!(
        "[proof] (3) the model answered with {PERSON}'s codeword: {}",
        safe(&answer)
    );

    // ---- (4) the conversation's own post ----
    posts(
        &mut tui,
        &sessions,
        (&data, &cfg),
        &room,
        &format!("VOXPOST-{nonce}"),
        &id,
    );
    println!("[proof] (4) the conversation's post exited 0 and {PERSON} read it");

    // ---- (5) Esc during the step that carries news, then the news again ----
    // A person's post wakes an idle OMP conversation into a turn of its own, carrying the post.
    // That turn is the one stopped: Esc is sent as soon as its step is under way.
    let second = format!("VOXNEWS2-{nonce}");
    let before = conversation(&sessions);
    let since = |sessions: &Path| conversation(sessions)[before.len()..].to_vec();
    // What the terminal has drawn up to here is not this interruption's.
    let drawn_before = tui.drawn().len();
    staged_as(
        &data,
        &cfg,
        PERSON,
        &[
            "room",
            "post",
            &room,
            &format!("the second codeword is {second}"),
        ],
        None,
    );
    let t0 = Instant::now();
    while !deliveries(&since(&sessions))
        .iter()
        .any(|text| text.contains(&second))
    {
        assert!(
            t0.elapsed() < Duration::from_secs(90),
            "CANNOT MEASURE: the step to interrupt must carry {PERSON}'s second message, and \
             90 s after it was posted Vox's extension has recorded giving the model none holding \
             it: {}",
            safe(deliveries(&since(&sessions)))
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(500));
    tui.ask("key esc", Duration::from_secs(10));
    let t0 = Instant::now();
    while ended(&conversation(&sessions)) == ended(&before) {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "CANNOT MEASURE: 60 s after Esc, OMP has recorded no end to the turn"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    // The step that was stopped is the one that carried the message: the turn's only step.
    let how: Vec<String> = steps(&since(&sessions))
        .into_iter()
        .map(|s| s.stop)
        .collect();
    assert!(
        how == ["aborted"],
        "CANNOT MEASURE: Esc was to stop the step that carried {PERSON}'s second message, and \
         OMP recorded the turn's steps ending {how:?}: the step ended before Esc reached it"
    );
    // The terminal's notice, in what it drew since this interruption began.
    let t0 = Instant::now();
    let noticed = loop {
        let drawn = tui.drawn();
        let since = squeezed(drawn.get(drawn_before..).unwrap_or_default());
        let noticed = since.contains("roomnewscouldnotbeconfirmed")
            && since.contains("itisshownagainnextturn");
        if noticed || t0.elapsed() > Duration::from_secs(30) {
            break noticed;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    assert!(
        noticed,
        "PRODUCT: Esc stopped a step that carried room news, and in the 30 s since, OMP's \
         terminal has not said that the news could not be confirmed and is shown again next \
         turn; it is kept at {}",
        tui.keep.display()
    );
    // The agent says what it was given. What Vox's extension recorded only says whose an
    // answer is: where the two agree it is Vox's, where they disagree it cannot be measured.
    let new = turn(
        &mut tui,
        &sessions,
        "If your context holds a notice from Vox saying that your previous turn was \
         interrupted, reply with NOTICE-YES, a space, and the newest codeword from the Vox room \
         messages in your context. If it holds no such notice, reply with NOTICE-NO, a space, \
         and that codeword. If it holds no room message, reply with only the word none.",
    );
    let answer = steps(&new)
        .last()
        .map(|s| s.text.clone())
        .unwrap_or_default();
    let given = deliveries(&new);
    let again: Vec<&String> = given.iter().filter(|text| text.contains(&second)).collect();
    let lined = again.iter().any(|text| {
        text.lines()
            .nth(1)
            .is_some_and(|line| line.starts_with(MAY_REPEAT))
    });
    let says = |word: &str| answer.contains(word) && answer.contains(&second);
    assert!(
        answer.contains(&second) || !again.is_empty(),
        "PRODUCT: Esc stopped the turn that carried {second}, and the next turn was not given \
         it again: the agent answered {}, and Vox's extension recorded giving the model {}",
        safe(&answer),
        safe(&given)
    );
    assert!(
        !(says("NOTICE-NO") && !again.is_empty() && !lined),
        "PRODUCT: the news of an interrupted turn was given again without Vox's line that it \
         may repeat ({MAY_REPEAT:?}…): the agent answered {}, and Vox's extension recorded \
         giving the model {}",
        safe(&answer),
        safe(&again)
    );
    assert!(
        says("NOTICE-YES") && lined,
        "CANNOT MEASURE: the agent's answer and what Vox's extension recorded giving the model \
         do not agree: it answered {}, and the record (the line present: {lined}) is {}",
        safe(&answer),
        safe(&again)
    );
    println!(
        "[proof] (5) after Esc the terminal said the news is shown again; asked, the agent said \
         it holds Vox's notice and the second codeword: {}",
        safe(&answer)
    );

    // ---- (6) closed, started again on the same conversation, and posting ----
    drop(tui);
    let mut tui = omp.start(Some(&id), 2);
    posts(
        &mut tui,
        &sessions,
        (&data, &cfg),
        &room,
        &format!("VOXRESUMED-{nonce}"),
        &id,
    );
    println!("[proof] (6) the resumed conversation's post exited 0 and {PERSON} read it");

    // OMP is stopped; then everything the session produced is looked through, as it is on disk.
    drop(tui);
    let (_, read) = vox_as(&data, &cfg, PERSON, &["room", "read", &room], None);
    let mut produced = vec![("room".to_owned(), read.into_bytes())];
    for file in [root.join("tui-1.screen"), root.join("tui-2.screen")]
        .into_iter()
        .chain(conversation_files(&sessions))
    {
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        produced.push((name, std::fs::read(&file).unwrap_or_default()));
    }
    for (what, bytes) in &produced {
        canary.check(
            &String::from_utf8_lossy(bytes),
            &format!("the live OMP conversation's {what}"),
        );
        assert!(
            !bytes
                .windows(token.len())
                .any(|window| window == token.as_bytes()),
            "APPARATUS: the sign-in handed to OMP reached the live OMP conversation's {what}"
        );
    }
}

/// How many times [`contended_omp_conversations_still_register_and_post`] stages contention
/// before it asks. Before #1683 was fixed, its reproduction stranded the guard in the second
/// staging of its first run.
const CONTENDED_ROUNDS: u32 = 4;

/// One real OMP conversation on the stand-in model (`support/model_standin.py --script`, its own
/// instance): its terminal, the directory holding its one conversation, and the stand-in's
/// script. [`Scripted::run`] appends a command and starts a turn: the stand-in answers that turn
/// with one bash call of the newest line. OMP runs under `oc_sandbox::offline_profile` (the
/// live-model sandbox's file rules, no network but its stand-in's port).
struct Scripted {
    tui: Tui,
    sessions: PathBuf,
    script: PathBuf,
    standin: std::process::Child,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        let _ = self.standin.kill();
        let _ = self.standin.wait();
    }
}

impl Scripted {
    fn start(
        (omp, omp_dir): (&Path, &Path),
        root: &Path,
        project: &Path,
        extension: &Path,
        (data, cfg): (&Path, &Path),
        name: &str,
    ) -> Self {
        let (agent, script, sessions) = (
            root.join(format!("agent-{name}")),
            root.join(format!("script-{name}")),
            root.join(format!("sessions-{name}")),
        );
        for d in [&agent, &script, &sessions] {
            std::fs::create_dir_all(d)
                .unwrap_or_else(|e| panic!("APPARATUS: cannot make {d:?}: {e}"));
        }
        let port_file = root.join(format!("model-{name}.port"));
        let standin = Command::new("/usr/bin/python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/support/model_standin.py"
            ))
            .arg(&port_file)
            .arg(root.join(format!("model-{name}.jsonl")))
            .arg("--script")
            .arg(&script)
            .env_clear()
            .env("PATH", oc_sandbox::SANDBOX_PATH)
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("APPARATUS: cannot start the stand-in model: {e}"));
        let deadline = Instant::now() + Duration::from_secs(20);
        let port: u16 = loop {
            if let Some(p) = std::fs::read_to_string(&port_file)
                .ok()
                .and_then(|s| s.trim().parse().ok())
            {
                break p;
            }
            assert!(
                Instant::now() < deadline,
                "CANNOT MEASURE (staging): the stand-in model did not listen within 20 s"
            );
            std::thread::sleep(Duration::from_millis(100));
        };
        std::fs::write(
            agent.join("models.yml"),
            format!(
                "providers:\n  standin:\n    baseUrl: http://127.0.0.1:{port}/v1\n    api: \
                 openai-completions\n    auth: none\n    models:\n      - id: standin\n        \
                 name: Standin\n        reasoning: false\n        input: [text]\n        \
                 contextWindow: 128000\n        maxTokens: 4096\n"
            ),
        )
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write OMP's models: {e}"));
        std::fs::write(
            agent.join("config.yml"),
            "startup:\n  setupWizard: false\n  quiet: true\ntui:\n  motion: none\n",
        )
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write OMP's config: {e}"));
        let profile = root.join(format!("omp-{name}.sb"));
        std::fs::write(
            &profile,
            oc_sandbox::offline_profile(&[root, data, cfg], &[omp_dir, Path::new(VOX)], port),
        )
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write the sandbox profile: {e}"));
        let screen = root.join(format!("tui-{name}.screen"));
        let driver = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pty/live_tui.py");
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.arg(&driver)
            .arg(&screen)
            .arg("/usr/bin/sandbox-exec")
            .arg("-f")
            .arg(&profile)
            .arg(omp)
            .args(["--no-extensions", "-e"])
            .arg(extension)
            .arg("--session-dir")
            .arg(&sessions)
            .args([
                "--no-lsp",
                "--no-skills",
                "--no-rules",
                "--no-context-files",
                "--no-title",
                "--offline",
                "--model",
                "standin/standin",
                "--tools",
                "bash",
            ])
            .env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    root.join("bin").display(),
                    oc_sandbox::SANDBOX_PATH
                ),
            )
            .env("HOME", root.join("home"))
            .env("TMPDIR", root.join("tmp"))
            .env("LANG", "en_US.UTF-8")
            .env("TERM", "xterm-256color")
            .env("COLUMNS", "200")
            .env("LINES", "50")
            .env("PI_CODING_AGENT_DIR", &agent)
            .env("VOX_DATA_DIR", data)
            .env("VOX_CONFIG_DIR", cfg)
            .env("VOX_BIN", root.join("bin/vox"))
            .env("VOX_PROXY", "127.0.0.1:0")
            .current_dir(project);
        let tui = open_tui(cmd, screen, kept(&format!("{name}.screen")));
        Self {
            tui,
            sessions,
            script,
            standin,
        }
    }

    /// Give the stand-in `command` as this conversation's next one, and start a turn.
    fn run(&mut self, command: &str) {
        let mut cmds = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.script.join("opencode.cmds"))
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's script: {e}"));
        writeln!(cmds, "{command}")
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's script: {e}"));
        self.tui.type_line("go on");
    }

    /// [`Self::run`], then what OMP recorded from the prompt on, once the turn ended.
    fn turn(&mut self, command: &str) -> Vec<Value> {
        let before = conversation(&self.sessions);
        self.run(command);
        let t0 = Instant::now();
        loop {
            let all = conversation(&self.sessions);
            if ended(&all) > ended(&before) {
                return all[before.len()..].to_vec();
            }
            assert!(
                t0.elapsed() < TURN,
                "CANNOT MEASURE: a stand-in turn did not end within {TURN:?} of {command:?}; \
                 OMP's terminal is kept at {}",
                self.tui.keep.display()
            );
            self.tui.shows(1, "VOXNEVERDRAWN");
        }
    }

    fn id(&self) -> String {
        conversation(&self.sessions)
            .iter()
            .find(|e| e["type"] == "session")
            .and_then(|e| e["id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("APPARATUS: OMP recorded no conversation id"))
    }
}

/// Lets every terminal draw for about `secs` seconds; the driver reads OMP's output only while
/// it is answering a command.
fn let_draw(tuis: &mut [&mut Tui], secs: u64) {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(secs) {
        for tui in tuis.iter_mut() {
            tui.shows(1, "VOXNEVERDRAWN");
        }
    }
}

/// The OMP fence instance whose binding names native Session `id` (staging only: which inode
/// the apparatus holds).
fn instance_of(data: &Path, id: &str) -> Option<PathBuf> {
    std::fs::read_dir(data.join(".daemon/omp-instances"))
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|dir| {
            std::fs::read(dir.join("binding"))
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .is_some_and(|b| b["session"] == id)
        })
}

/// #1683. Four OMP conversations on one node stream tool output. Meanwhile the apparatus holds
/// one conversation's native `mutation` inode in short spans, as that conversation's own
/// `vox room post` does while it checks the conversation and posts. Then, with every client
/// let go, **a conversation started afterwards registers and its `vox room post` exits 0**, and
/// **the contended conversation's next `vox room post` exits 0**. Both are read by `person`.
///
/// Before the fix, the daemon's Session receipt driver could strand one of its own receipt
/// continuations, and with it that inode and its `posting` lock, for as long as it ran. A later
/// conversation's registration was then refused with "ask again" after its own bound, a
/// completed answer, so its post said "is not registered on this node". The contended
/// conversation's post blocked in `flock`, which can be told only by waiting (its tool's bound).
///
/// Optional and a rate: a green shows this many stagings on this machine, not every
/// interleaving. OMP is real, confined as the stand-in proofs confine their harnesses; each
/// conversation's model is its own `model_standin.py --script`, so no model and no sign-in
/// take part.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "drives five real OMP conversations on a stand-in model; optional, a troubleshooting proof for #1683"]
fn contended_omp_conversations_still_register_and_post() {
    watchdog::arm();
    assert!(
        Path::new("/usr/bin/sandbox-exec").is_file(),
        "APPARATUS, CANNOT MEASURE: no /usr/bin/sandbox-exec; the stand-in sandbox is macOS's"
    );
    let (omp_bin, omp_dir) = omp_install();
    std::fs::create_dir_all("/private/tmp/vc")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make /private/tmp/vc: {e}"));
    let tmp = tempfile::Builder::new()
        .prefix("omp-guard-")
        .tempdir_in("/private/tmp/vc")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make a temp directory: {e}"));
    let base = oc_sandbox::real(tmp.path());
    let (data, cfg, root) = (base.join("vd"), base.join("vc"), base.join("sb"));
    let project = root.join(PROJECT);
    for d in [
        root.join("home"),
        root.join("tmp"),
        root.join("bin"),
        project.clone(),
    ] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("APPARATUS: cannot make {d:?}: {e}"));
    }
    std::os::unix::fs::symlink(VOX, root.join("bin/vox"))
        .unwrap_or_else(|e| panic!("APPARATUS: cannot put vox on OMP's PATH: {e}"));
    let (_daemon, room) = stage_room(&data, &cfg, &project);
    let plugin = Command::new(VOX)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("VOX_DATA_DIR", &data)
        .env("VOX_CONFIG_DIR", &cfg)
        .args(["agent", "plugin", "omp", "--node", NODE])
        .output()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot run vox agent plugin omp: {e}"));
    assert!(
        plugin.status.success(),
        "PRODUCT: `vox agent plugin omp --node {NODE}` failed"
    );
    let extension = root.join("vox.ts");
    std::fs::write(&extension, plugin.stdout)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot save the extension: {e}"));
    let start = |name: &str| {
        Scripted::start(
            (&omp_bin, &omp_dir),
            &root,
            &project,
            &extension,
            (&data, &cfg),
            name,
        )
    };

    // ---- (2) four conversations; the first one's registered instance found ----
    let mut convs: Vec<Scripted> = ["a", "b", "c", "d"].into_iter().map(start).collect();
    let new = convs[0].turn("echo ready");
    assert!(
        results(&new).iter().any(|r| r.contains("ready")),
        "CANNOT MEASURE: the stand-in turn did not run its command: {}",
        safe(results(&new))
    );
    let a_id = convs[0].id();
    let t0 = Instant::now();
    let mutation = loop {
        if let Some(dir) = instance_of(&data, &a_id) {
            break dir.join("mutation");
        }
        assert!(
            t0.elapsed() < Duration::from_secs(120),
            "CANNOT MEASURE (staging): within 120 s conversation {a_id} has no registered OMP \
             instance; nothing was contended"
        );
        convs[0].tui.shows(1, "VOXNEVERDRAWN");
    };
    println!("[proof] (2) four OMP conversations; the contended one is {a_id}");

    // ---- (3) contention: streamed tool output while A's guard is held in short spans ----
    for round in 0..CONTENDED_ROUNDS {
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let holder = {
            let (stop, mutation) = (std::sync::Arc::clone(&stop), mutation.clone());
            std::thread::spawn(move || {
                use rustix::fs::{flock, FlockOperation};
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&mutation)
                    .unwrap_or_else(|e| panic!("APPARATUS: cannot open {mutation:?}: {e}"));
                let spans = [(300, 40), (550, 120), (800, 200), (420, 80), (650, 150)];
                let mut next = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if flock(&file, FlockOperation::NonBlockingLockExclusive).is_err() {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    let (held, gap) = spans[next % spans.len()];
                    next += 1;
                    std::thread::sleep(Duration::from_millis(held));
                    let _ = flock(&file, FlockOperation::Unlock);
                    std::thread::sleep(Duration::from_millis(gap));
                }
            })
        };
        let before: Vec<usize> = convs
            .iter()
            .map(|c| ended(&conversation(&c.sessions)))
            .collect();
        for (i, conv) in convs.iter_mut().enumerate() {
            conv.run(&format!(
                "for i in $(seq 1 2500); do echo c{i}r{round} line $i; sleep 0.01; done"
            ));
        }
        let_draw(
            &mut convs.iter_mut().map(|c| &mut c.tui).collect::<Vec<_>>(),
            45,
        );
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        holder
            .join()
            .unwrap_or_else(|_| panic!("APPARATUS: the guard holder panicked"));
        let t0 = Instant::now();
        while convs
            .iter()
            .zip(&before)
            .any(|(c, before)| ended(&conversation(&c.sessions)) <= *before)
        {
            assert!(
                t0.elapsed() < TURN,
                "CANNOT MEASURE: a stand-in turn of staging {round} did not end within {TURN:?}"
            );
            let_draw(
                &mut convs.iter_mut().map(|c| &mut c.tui).collect::<Vec<_>>(),
                2,
            );
        }
        println!("[proof] (3) staging {round} ended; the apparatus holds nothing");
    }

    // A stand-in turn runs the conversation's own `vox room post`; its exit is a completed
    // answer, and `person` reads what it posted.
    let post = |conv: &mut Scripted, word: &str, who: &str| {
        let new = conv.turn(&format!("vox room post {room} '{word}' 2>&1; echo EXIT=$?"));
        let printed = results(&new);
        let exits: Vec<&str> = printed
            .iter()
            .flat_map(|p| p.lines())
            .filter(|l| l.starts_with("EXIT="))
            .collect();
        assert!(
            exits.len() == 1,
            "CANNOT MEASURE: {who}'s stand-in turn did not run its post once; it printed {}",
            safe(&printed)
        );
        let refused_registration =
            squeezed(&conv.tui.drawn()).contains("registrationtemporarilyunavailable");
        assert!(
            exits == ["EXIT=0"],
            "PRODUCT: after the contention ended, {who}'s own `vox room post` was refused: {}{}. \
             Its terminal is kept at {}",
            safe(&printed),
            if refused_registration {
                "; its terminal said its registration was temporarily unavailable"
            } else {
                ""
            },
            conv.tui.keep.display()
        );
        let (read, said) = reads(&data, &cfg, PERSON, &room, word);
        assert!(
            read,
            "PRODUCT: {who}'s `vox room post` exited 0, yet a minute later {PERSON} does not \
             read {word}; `vox room read` said: {}",
            safe(&said)
        );
    };

    // ---- (4) a conversation started now registers and posts ----
    // The extension registers a new conversation by itself. The daemon's answer is either the
    // Session opening or the hook's refusal, which the terminal prints: "registration
    // temporarily unavailable" (exit 75) once the registration has been told to ask again
    // after its own 8 s bound. That refusal is a completed answer.
    // The listing is the shipped `vox room sessions --json`: a refusal or a line that is not a
    // Session record is said, never read as "no new Session".
    let open = || -> std::collections::BTreeSet<String> {
        let (ok, json) = vox_as(
            &data,
            &cfg,
            NODE,
            &["room", "sessions", &room, "--json"],
            None,
        );
        let rows: Vec<Value> = json
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<Value>)
            .collect::<Result<_, _>>()
            .unwrap_or_else(|e| {
                panic!(
                    "PRODUCT: `vox room sessions {room} --json` as {NODE} printed a line that is \
                     not JSON ({e}): {}",
                    safe(&json)
                )
            });
        assert!(
            ok,
            "PRODUCT: `vox room sessions {room} --json` as {NODE} failed: {}",
            safe(&json)
        );
        rows.iter()
            .filter(|s| s["harness"] == "omp" && s["open"] == true)
            .filter_map(|s| s["id"].as_str().map(str::to_owned))
            .collect()
    };
    let before = open();
    let mut e = start("e");
    let t0 = Instant::now();
    loop {
        assert!(
            !squeezed(&e.tui.drawn()).contains("registrationtemporarilyunavailable"),
            "PRODUCT: after the contention ended, a newly started OMP conversation was refused \
             its registration: its terminal said \"registration temporarily unavailable\" (the \
             hook's exit 75). Its terminal is kept at {}",
            e.tui.keep.display()
        );
        if !open().is_subset(&before) {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "CANNOT MEASURE: within 60 s a newly started OMP conversation was neither shown as an \
             open Session by `vox room sessions` nor refused; its terminal is kept at {}",
            e.tui.keep.display()
        );
        e.tui.shows(1, "VOXNEVERDRAWN");
    }
    e.turn("echo ready");
    let pid = std::process::id();
    post(
        &mut e,
        &format!("VOXAFTER-{pid}"),
        "a conversation started after the contention",
    );
    println!("[proof] (4) a conversation started after the contention registered and posted");

    // ---- (5) the contended conversation's next post lands ----
    post(
        &mut convs[0],
        &format!("VOXCONTENDED-{pid}"),
        "the contended conversation",
    );
    println!("[proof] (5) the contended conversation's next post exited 0 and {PERSON} read it");
}
