//! ADR-029 SC-1, DR-1–DR-7 (#541, #542, #544) — **a Codex session and an OpenCode session reach
//! their Sessions, and a member with drive steers each, reaching exactly that session or told why
//! not.**
//!
//! One journey per harness, each driven the way a person drives it: the agent's node registers
//! the session through its hook as the harness runs it; the person, a member with drive, reads the
//! Session with `vox room session` and drives it with the same verb.
//!
//! The harnesses are stand-ins, as apparatus:
//!
//! - **Codex**: an app-server on `<CODEX_HOME>/app-server-control/app-server-control.sock`
//!   speaking Codex 0.160.1's JSON-RPC over a WebSocket, its frames shaped as recorded from a real
//!   sandboxed session (2026-10-06): a thread is subscribed with `thread/resume`, refused with "no
//!   rollout found" until its first turn starts, and only a subscriber hears its items and
//!   requests; a closed thread loses its subscribers.
//! - **OpenCode**: the shipped plugin (`vox agent plugin opencode`) hosted under node
//!   (`support/opencode_plugin_host.mjs`) with no OpenCode and no model: its `event` hook is fed
//!   OpenCode's bus events, and its in-process client records the calls the plugin makes.
//!
//! **Codex** (`a_codex_session_is_mirrored_and_driven`):
//!
//! 1. One daemon, three nodes: `person` (whose room it is), `codex-a` (the agent's node, which
//!    trusts `person` with drive) and `watcher` (a member `codex-a` trusts to read only).
//! 2. Two Codex sessions of `codex-a` register through its hook, S1 then S2, so S2 is the newer.
//! 3. S1's first turn: a command that asks approval, then the reply and the turn's end. `person`
//!    reads the approval waiting in Session S1 and approves it with `vox room session --approve`;
//!    the app-server is answered `accept` on that request's id, and the Session reads "approved
//!    here" once Codex says the request was settled.
//! 4. S1 closes and is resumed under its id (`codex resume`): its second turn's reply reaches the
//!    Session.
//! 5. `person --say` to S1 reaches S1's thread alone as `turn/start`; `--slash /clear` is refused
//!    (it would start a new thread, DR-7); `watcher --say` is refused (no drive, DR-2): a member
//!    without drive sees none of the node's Sessions (ADR-031 SA-1, SA-2; e4f23581b), so it is
//!    told no Session of the room has that name, and nothing of S1, not even its name, is shown.
//! 6. The app-server goes away: `--say` to S1 is refused and says why (DR-5, DR-6).
//!
//! Oversized answers (#1721) are refused before the waiting request is consumed: ASCII,
//! multibyte and JSON-escaped text, and Codex's exact encoded boundary. A fitting answer then
//! reaches the same native request. A permissions reply copied from Codex's own request is
//! also bounded before handoff. OpenCode exercises oversized rejection reasons and recovery.
//! Both native harnesses keep 64 small approvals waiting together; the 64th and the first
//! still reach their own native requests when approved from the Session.
//! While a busy OpenCode holds all 32 of Vox's controls unanswered (#1742), an approval handed
//! to the session waits for a free control and then reaches OpenCode; it is not lost.
//!
//! Between 4 and 5, Codex renames S1's thread (`thread/name/updated`): Session S1 reads the new
//! name with no message posted (ADR-029 MD-1). The OpenCode session is titled before Vox follows
//! it, and its Session reads that title with no `session.updated` after the follow; then it is
//! renamed (`session.updated` with its title), and its Session reads the new one.
//!
//! **OpenCode** (`an_opencode_session_is_mirrored_and_driven`): one session of `oc-a` through the
//! hosted plugin: its prompt, a tool call, the reply and the turn's end, all in its Session
//! (OpenCode 2.x asks no questions: its forms reach only the client, so none reaches the
//! plugin); `--interrupt` reaches it as OpenCode's interrupt of that session. Then the same
//! plugin hosted as `opencode run` loads it (OpenCode's own argv as measured, `… run …`) runs
//! a turn in the room and opens no Session (ADR-029 SE-1).
//!
//! **Which side a red is on.** What `vox room session` printed, what the stand-in app-server
//! received, and the calls the hosted plugin made are `PRODUCT:`. Setup the product refused (`vox
//! node create`, the room, trust) is `APPARATUS (staging):` with what it said; a fixture this proof
//! could not make, or `node` missing, is `APPARATUS:` / `CANNOT MEASURE`.
//!
//! **Mutations that must turn it red**, one per claim: a closed thread not subscribed again (#541,
//! "miss events after a resume") → no second reply; the plugin's `session.inbox.delivered` not
//! forwarded (#542, "drop a prompt event") → no typed-prompt line; drive input handed to the node's newest
//! session instead of the named one (#544) → `turn/start` on S2's thread; a Session not renamed
//! until its next message (the rename record dropped) → neither reads its new name; the plugin
//! not reading the session's title when a follow begins → the OpenCode Session never reads the
//! title it had before; the plugin not telling the hook of `opencode run` → the run's Session is
//! listed.

#![cfg(unix)]

#[path = "support/attach.rs"]
mod unlock_staging;

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/typed.rs"]
mod typed;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

/// A short root for the run's directories: a Unix socket's path must fit the platform's bound
/// (104 bytes on macOS), which the system's temporary directory does not leave room for.
#[cfg(target_os = "macos")]
const SHORT_ROOT: &str = "/private/tmp/vc";
#[cfg(not(target_os = "macos"))]
const SHORT_ROOT: &str = "/tmp/vc";

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const PERSON: &str = "person";
const WATCHER: &str = "watcher";
const CODEX: &str = "codex-a";
const OPENCODE: &str = "oc-a";
/// Codex's thread ids, which are its session ids.
const S1: &str = "01a113e7-0028-7e11-b029-4f938182ea15";
const S2: &str = "01a113e7-6929-78f2-b2ab-cf24c3d40c85";
/// OpenCode's session id.
const OC: &str = "ses_vox_drive_proof_0001";

/// The daemon `vox node attach` started for the run's data root, stopped by its own PID (the
/// one in `.daemon/lock`) when dropped.
struct Daemon(PathBuf);

impl Drop for Daemon {
    fn drop(&mut self) {
        let pid = std::fs::read_to_string(self.0.join(".daemon/lock"))
            .ok()
            .and_then(|t| t.trim().parse::<u32>().ok());
        if let Some(pid) = pid {
            let _ = Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .status();
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(15)
                && Command::new("/bin/kill")
                    .args(["-0", &pid.to_string()])
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// A child killed by its PID when dropped.
struct Killed(Child);

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    cfg: PathBuf,
    room: String,
}

impl World {
    fn command(&self, node: &str, args: &[&str]) -> Command {
        let mut c = Command::new(VOX);
        c.env_clear()
            // A proof's daemon never takes port 1080 (.cargo/config.toml).
            .env("VOX_PROXY", "127.0.0.1:0")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.join("home"))
            .env("VOX_DATA_DIR", &self.data)
            .env("VOX_CONFIG_DIR", &self.cfg)
            .env("VOX_IDENTITY_PASSPHRASE", format!("pass of {node}"))
            .env("VOX_NODE", node)
            .env("VOX_LISTEN", "127.0.0.1:0")
            .args(crate::unlock_staging::persistent_args(
                &self.data,
                args,
                &format!("pass of {node}"),
            ))
            .env(
                "VOX_TEST_KEYCHAIN",
                crate::unlock_staging::keychain(&self.data),
            );
        c
    }

    fn vox(&self, node: &str, args: &[&str], input: Option<&str>) -> (bool, String, String) {
        // A keyring change's passphrase is typed at a terminal, as a person types it (ADR-028
        // K-13).
        if typed::is_keyring_change(args) {
            let (ok, shown) = typed::keyring(&self.command(node, args));
            return (ok, shown.clone(), shown);
        }
        let mut child = self
            .command(node, args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("APPARATUS: cannot start `vox {}`: {e}", args.join(" ")));
        if let Some(text) = input {
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(text.as_bytes());
            }
        }
        let out = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("APPARATUS: `vox {}`: {e}", args.join(" ")));
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn staged(&self, node: &str, args: &[&str], input: Option<&str>) -> String {
        let (ok, out, err) = self.vox(node, args, input);
        assert!(
            ok,
            "APPARATUS (staging): `vox {}` as {node} failed: {out}{err}",
            args.join(" ")
        );
        out
    }

    /// `node`'s whole fingerprint.
    fn fp(&self, node: &str) -> String {
        self.staged(node, &["id"], None).trim().to_owned()
    }

    /// Read `session`'s Session as `PERSON` until it shows `want`, within `within`.
    fn read_until(&self, session: &str, want: &str, within: Duration) -> String {
        let deadline = Instant::now() + within;
        loop {
            let (ok, plain, err) =
                self.vox(PERSON, &["room", "session", &self.room, session], None);
            if ok && plain.contains(want) {
                return plain;
            }
            assert!(
                !plain.contains("observation stopped"),
                "PRODUCT: while waiting to read {want:?} in Session {session}, observation \
                 stopped; `vox room session` said:\n{plain}{err}"
            );
            assert!(
                Instant::now() < deadline,
                "CANNOT MEASURE: within {within:?}, {PERSON} (with drive) did not read {want:?} \
                 in Session {session}; `vox room session` last said:\n{plain}{err}"
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    /// Observe every staged request still answerable together, not just a growing history.
    fn read_waiting(&self, session: &str, requests: &[String], within: Duration) -> String {
        let deadline = Instant::now() + within;
        let waiting_commands: Vec<String> = requests
            .iter()
            .map(|request| format!("--approve {request} "))
            .collect();
        loop {
            let (ok, plain, err) =
                self.vox(PERSON, &["room", "session", &self.room, session], None);
            assert!(
                !plain.contains("observation stopped")
                    && !plain.contains("not answerable from Vox"),
                "PRODUCT: 64 small requests must coexist without stopping observation or \
                 losing their answerability; `vox room session` said:\n{plain}{err}"
            );
            if ok
                && waiting_commands.iter().all(|command| {
                    plain.lines().any(|line| {
                        line.trim_start().starts_with("waiting: ")
                            && line.contains(command.as_str())
                    })
                })
            {
                return plain;
            }
            assert!(
                Instant::now() < deadline,
                "CANNOT MEASURE: did not observe all 64 staged requests waiting together in \
                 Session {session} within {within:?}; last public Session output:\n{plain}{err}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn occurrence(&self, session: &str, reference: &str) -> String {
        let (ok, out, err) = self.vox(
            PERSON,
            &["room", "session", &self.room, session, "--json"],
            None,
        );
        assert!(
            ok,
            "PRODUCT: reading a displayed request failed: {out}{err}"
        );
        out.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|row| {
                matches!(row["kind"].as_str(), Some("approval" | "question"))
                    && row["ref"] == reference
            })
            .last()
            .and_then(|row| row["occurrence"].as_str().map(str::to_owned))
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| {
                panic!("PRODUCT: the displayed request {reference} has no occurrence: {out}")
            })
    }

    /// `node` drives `session` with `args` (`--say …` and the like): (delivered, what it said).
    fn drive(&self, node: &str, session: &str, args: &[&str]) -> (bool, String) {
        let mut argv = vec!["room", "session", self.room.as_str(), session];
        argv.extend_from_slice(args);
        let (ok, out, err) = self.vox(node, &argv, None);
        (ok, format!("{out}{err}"))
    }
}

/// One daemon and the nodes named, all in one room `PERSON` made, each agent node trusting
/// `PERSON` with drive and `WATCHER` to read, and trusted back by them.
fn world(agents: &[&str]) -> (World, Daemon) {
    std::fs::create_dir_all(SHORT_ROOT)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make {SHORT_ROOT}: {e}"));
    let tmp = tempfile::Builder::new()
        .prefix("cd-")
        .tempdir_in(SHORT_ROOT)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make a temp directory: {e}"));
    let root = tmp.path().to_path_buf();
    for d in ["home", "work", "cx", "oc"] {
        std::fs::create_dir_all(root.join(d))
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make {d}: {e}"));
    }
    let mut w = World {
        data: root.join("vd"),
        cfg: root.join("vc"),
        root,
        _tmp: tmp,
        room: String::new(),
    };
    let mut nodes = vec![PERSON, WATCHER];
    nodes.extend_from_slice(agents);
    for node in &nodes {
        w.staged(node, &["node", "create", node], None);
    }
    let (ok, out, err) = w.vox(PERSON, &["node", "attach", PERSON], None);
    let daemon = Daemon(w.data.clone());
    assert!(
        ok,
        "APPARATUS (staging): `vox node attach {PERSON}` failed: {out}{err}"
    );
    for node in &nodes[1..] {
        w.staged(node, &["node", "attach", node], None);
    }
    w.staged(
        PERSON,
        &["room", "create", "--passphrase-file", "-", "--name", "work"],
        Some("room passphrase\n"),
    );
    let list = w.staged(PERSON, &["room", "list"], None);
    w.room = list
        .split_whitespace()
        .next()
        .unwrap_or_else(|| panic!("APPARATUS (staging): `vox room list` shows no room: {list:?}"))
        .to_owned();
    let link = w
        .staged(PERSON, &["room", "link", &w.room], None)
        .trim()
        .to_owned();
    let person = w.fp(PERSON);
    let watcher = w.fp(WATCHER);
    for node in &nodes[1..] {
        let fp = w.fp(node);
        w.staged(PERSON, &["trust", "add", &fp, "--name", node], None);
        w.staged(
            node,
            &["room", "join", "--passphrase-file", "-", &link],
            Some("room passphrase\n"),
        );
    }
    for agent in agents {
        let fp = w.fp(agent);
        // The watcher's own name for the agent's node, not the node's name for itself: what the
        // watcher is told names it so (#544).
        w.staged(
            WATCHER,
            &["trust", "add", &fp, "--name", &format!("seen-{agent}")],
            None,
        );
        w.staged(
            agent,
            &["trust", "add", &person, "--name", PERSON, "--drive"],
            None,
        );
        w.staged(agent, &["trust", "add", &watcher, "--name", WATCHER], None);
    }
    println!(
        "[proof] (1) room {}: {agents:?} trust {PERSON} with drive, {WATCHER} to read",
        w.room
    );
    (w, daemon)
}

// ---- the Codex app-server stand-in ------------------------------------------------------------

/// What the stand-in holds: its clients, who is subscribed to what, and what it was sent.
#[derive(Default)]
struct AppState {
    clients: Vec<(u64, tokio::sync::mpsc::UnboundedSender<Value>)>,
    subscribed: BTreeSet<(u64, String)>,
    /// Threads whose rollout exists: their first turn has started.
    rollout: BTreeSet<String>,
    /// Every request and answer a client sent, in order.
    received: Vec<Value>,
    next_client: u64,
}

/// A Codex app-server, as apparatus.
struct AppServer {
    rt: tokio::runtime::Runtime,
    state: Arc<Mutex<AppState>>,
    path: PathBuf,
}

impl AppServer {
    fn start(codex_home: &Path) -> Self {
        let dir = codex_home.join("app-server-control");
        std::fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make {dir:?}: {e}"));
        let path = dir.join("app-server-control.sock");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("APPARATUS: no runtime for the app-server: {e}"));
        let state: Arc<Mutex<AppState>> = Arc::default();
        let listener = {
            let _g = rt.enter();
            tokio::net::UnixListener::bind(&path)
                .unwrap_or_else(|e| panic!("APPARATUS: cannot listen on {path:?}: {e}"))
        };
        let st = Arc::clone(&state);
        rt.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let (mut tx_ws, mut rx_ws) = ws.split();
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
                    let me = {
                        let mut s = st.lock().unwrap();
                        s.next_client += 1;
                        let me = s.next_client;
                        s.clients.push((me, tx.clone()));
                        me
                    };
                    loop {
                        tokio::select! {
                            out = rx.recv() => {
                                let Some(v) = out else { break };
                                if tx_ws.send(Message::text(v.to_string())).await.is_err() {
                                    break;
                                }
                            }
                            got = rx_ws.next() => {
                                let Some(Ok(Message::Text(t))) = got else {
                                    if matches!(got, Some(Ok(_))) { continue }
                                    break;
                                };
                                let Ok(v) = serde_json::from_str::<Value>(t.as_str()) else {
                                    continue;
                                };
                                if let Some(reply) = answer(&st, me, &v) {
                                    let _ = tx.send(reply);
                                }
                            }
                        }
                    }
                    let mut s = st.lock().unwrap();
                    s.clients.retain(|(c, _)| *c != me);
                    s.subscribed.retain(|(c, _)| *c != me);
                });
            }
        });
        Self { rt, state, path }
    }

    /// A notification every client hears, subscribed or not.
    fn tell_all(&self, method: &str, params: Value) {
        let v = json!({"jsonrpc": "2.0", "method": method, "params": params});
        for (_, c) in &self.state.lock().unwrap().clients {
            let _ = c.send(v.clone());
        }
    }

    /// A notification, or a request with `id`, that only `thread`'s subscribers hear. How many
    /// heard it.
    fn tell_subscribers(
        &self,
        thread: &str,
        method: &str,
        params: Value,
        id: Option<u64>,
    ) -> usize {
        let mut v = json!({"jsonrpc": "2.0", "method": method, "params": params});
        if let Some(id) = id {
            v["id"] = json!(id);
        }
        let s = self.state.lock().unwrap();
        let mut n = 0;
        for (c, tx) in &s.clients {
            if s.subscribed.contains(&(*c, thread.to_owned())) {
                let _ = tx.send(v.clone());
                n += 1;
            }
        }
        n
    }

    fn subscribers(&self, thread: &str) -> usize {
        self.state
            .lock()
            .unwrap()
            .subscribed
            .iter()
            .filter(|(_, t)| t == thread)
            .count()
    }

    /// A thread's first turn begins: its rollout exists, and every client hears it go active.
    fn activate(&self, thread: &str) {
        self.state.lock().unwrap().rollout.insert(thread.to_owned());
        self.tell_all(
            "thread/status/changed",
            json!({"threadId": thread, "status": {"type": "active", "activeFlags": []}}),
        );
    }

    /// Wait until `thread` has a subscriber, within `within`.
    fn wait_subscribed(&self, thread: &str, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if self.subscribers(thread) > 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    }

    /// The first thing a client sent that `pred` takes, within `within`.
    fn received(&self, within: Duration, pred: impl Fn(&Value) -> bool) -> Option<Value> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(v) = self.state.lock().unwrap().received.iter().find(|v| pred(v)) {
                return Some(v.clone());
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The thread closes (its TUI quit and Codex unloaded it): its subscriptions end.
    fn close(&self, thread: &str) {
        {
            let mut s = self.state.lock().unwrap();
            s.subscribed.retain(|(_, t)| t != thread);
        }
        self.tell_all("thread/closed", json!({"threadId": thread}));
    }

    fn stop(self) {
        let path = self.path.clone();
        self.rt.shutdown_background();
        let _ = std::fs::remove_file(path);
    }
}

/// The stand-in's answer to what a client sent, recorded first.
fn answer(st: &Arc<Mutex<AppState>>, me: u64, v: &Value) -> Option<Value> {
    let mut s = st.lock().unwrap();
    s.received.push(v.clone());
    let id = v.get("id")?.clone();
    let method = v.get("method").and_then(Value::as_str)?;
    let result = match method {
        "initialize" => json!({"userAgent": "codex-standin/0.160.1", "platformOs": "macos"}),
        "thread/resume" => {
            let thread = v.pointer("/params/threadId").and_then(Value::as_str)?;
            if !s.rollout.contains(thread) {
                return Some(json!({"id": id, "error": {
                    "code": -32600, "message": format!("no rollout found for thread id {thread}")
                }}));
            }
            s.subscribed.insert((me, thread.to_owned()));
            json!({"thread": {"id": thread}})
        }
        _ => json!({}),
    };
    Some(json!({"id": id, "result": result}))
}

// ---- Codex ------------------------------------------------------------------------------------

/// Codex running its hook for a prompt in `thread`, as Codex 0.160.1 sends it: synchronous, with
/// the thread's rollout as its transcript and its turn.
fn codex_prompt(w: &World, thread: &str, prompt: &str) {
    let input = json!({
        "session_id": thread,
        "transcript_path": w.root.join(format!("cx/sessions/rollout-2026-10-06-{thread}.jsonl")).display().to_string(),
        "cwd": w.root.join("work").display().to_string(),
        "hook_event_name": "UserPromptSubmit",
        "model": "gpt-5.5-codex",
        "permission_mode": "default",
        "turn_id": format!("turn-{thread}"),
        "prompt": prompt,
    });
    let mut child = w
        .command(
            CODEX,
            &["agent", "hook", "--node", CODEX, "--room", &w.room],
        )
        .env("CODEX_HOME", w.root.join("cx"))
        .current_dir(w.root.join("work"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot start `vox agent hook`: {e}"));
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(input.to_string().as_bytes())
            .unwrap_or_else(|e| panic!("APPARATUS: cannot give the hook its input: {e}"));
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("APPARATUS: the hook: {e}"));
    assert!(
        out.status.success(),
        "PRODUCT: Codex's UserPromptSubmit hook exited {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn item(kind: &str, id: &str, extra: Value) -> Value {
    let mut v = json!({"type": kind, "id": id});
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            m.insert(k.clone(), x.clone());
        }
    }
    v
}

#[test]
#[ignore = "real binary; run in release"]
fn a_codex_session_is_mirrored_and_driven() {
    watchdog::arm();
    let (w, _daemon) = world(&[CODEX]);
    let app = AppServer::start(&w.root.join("cx"));
    let within = Duration::from_secs(60);

    // ---- (2) two sessions register, S1 then S2; every client hears each thread start ----
    for (thread, prompt) in [(S1, "Make e1."), (S2, "Nothing yet.")] {
        app.tell_all(
            "thread/started",
            json!({"thread": {"id": thread, "sessionId": thread}}),
        );
        codex_prompt(&w, thread, prompt);
    }
    // The first turn of each starts: its rollout exists, and Vox subscribes.
    for thread in [S1, S2] {
        app.activate(thread);
        assert!(
            app.wait_subscribed(thread, within),
            "PRODUCT: within {within:?} of thread {thread} going active, Vox never subscribed to \
             it on Codex's app-server (no successful thread/resume)"
        );
    }
    println!("[proof] (2) Vox subscribed to S1 and S2 on the app-server");

    // ---- (3) S1's turn: a command asks approval; person approves it from the Session ----
    let turn = "turn-s1-1";
    let exec = "exec-54df30bc-e896-4ded-9f43-7fd5e54d4edf";
    let cmd = "/bin/zsh -lc 'printf %s vox > e1'";
    app.tell_subscribers(
        S1,
        "turn/started",
        json!({"threadId": S1, "turn": {"id": turn}}),
        None,
    );
    app.tell_subscribers(
        S1,
        "item/started",
        json!({"threadId": S1, "turnId": turn, "item": item("commandExecution", exec,
            json!({"command": cmd, "status": "inProgress", "aggregatedOutput": null, "exitCode": null}))}),
        None,
    );
    app.tell_subscribers(
        S1,
        "item/commandExecution/requestApproval",
        json!({"threadId": S1, "turnId": turn, "itemId": exec, "command": cmd,
               "reason": "May I create e1 outside the read-only sandbox?",
               "availableDecisions": ["accept", "cancel"]}),
        Some(7),
    );
    let waiting = w.read_until(S1, "approve or reject?", within);
    println!("[proof] (3) Session S1 while the approval waits:\n{waiting}");
    let (ok, said) = w.drive(PERSON, S1, &["--approve", exec, &w.occurrence(S1, exec)]);
    println!("[proof] (3) person --approve: {said}");
    assert!(
        ok,
        "PRODUCT: {PERSON}, with drive, approving the request waiting in S1 must be handed to \
         the session; `vox room session --approve` said: {said}"
    );
    let accepted = app
        .received(within, |v| {
            v.get("id") == Some(&json!(7)) && v.get("method").is_none()
        })
        .unwrap_or_else(|| {
            panic!("CANNOT MEASURE: no native frame for approval id 7 reached the app-server within {within:?}")
        });
    println!("[proof] (3) the app-server received: {accepted}");
    assert_eq!(
        accepted.pointer("/result/decision"),
        Some(&json!("accept")),
        "PRODUCT: the approval must reach Codex as `accept` on that request's id (7); the \
         app-server received {accepted}"
    );
    // Codex settles the request, runs the command, replies and ends the turn.
    app.tell_subscribers(
        S1,
        "serverRequest/resolved",
        json!({"threadId": S1, "requestId": 7}),
        None,
    );
    app.tell_subscribers(
        S1,
        "item/completed",
        json!({"threadId": S1, "turnId": turn, "item": item("commandExecution", exec,
            json!({"command": cmd, "status": "completed", "aggregatedOutput": "", "exitCode": 0}))}),
        None,
    );
    app.tell_subscribers(
        S1,
        "item/completed",
        json!({"threadId": S1, "turnId": turn, "item": item("agentMessage", "msg-1",
            json!({"text": "first reply: e1 is made", "phase": "final_answer"}))}),
        None,
    );
    app.tell_subscribers(
        S1,
        "turn/completed",
        json!({"threadId": S1, "turn": {"id": turn}}),
        None,
    );
    let turn1 = w.read_until(S1, "reply: first reply: e1 is made", within);
    println!("[proof] (3) Session S1 after the turn:\n{turn1}");
    assert!(
        turn1.contains("approved here") && turn1.contains("— turn ended —"),
        "PRODUCT: Session S1 must show the approval as approved here (Codex settled it with \
         Vox's answer) and the turn's end; it showed:\n{turn1}"
    );

    // #1721: refuse before consuming; the same question can still receive a fitting answer.
    let question = "question-1721";
    app.tell_subscribers(
        S1,
        "item/tool/requestUserInput",
        json!({"threadId": S1, "turnId": turn, "itemId": question,
            "questions": [{"id": "q", "header": "Plan", "question": "What next for 1721?",
                "options": [], "isOther": true}]}),
        Some(1721),
    );
    w.read_until(S1, "What next for 1721?", within);
    let question_occurrence = w.occurrence(S1, question);
    let overhead = json!({"jsonrpc": "2.0", "id": 1721,
        "result": {"answers": {"q": {"answers": [""]}}}})
    .to_string()
    .len();
    let fitting = "x".repeat((64 << 10) - overhead);
    for (case, text) in [
        ("70 KiB ASCII", "x".repeat(70 << 10)),
        ("JSON escaping", "\"".repeat(33 << 10)),
        ("multibyte UTF-8", "界".repeat(23 << 10)),
        ("encoded limit plus one", format!("{fitting}x")),
    ] {
        let pair = format!("q={text}");
        let (ok, said) = w.drive(
            PERSON,
            S1,
            &["--answer", question, &w.occurrence(S1, question), &pair],
        );
        println!("[proof] #1721 {case}: {said}");
        assert!(
            !ok && said.contains("too large for Codex") && said.contains("still waiting"),
            "PRODUCT: {case} must be refused before taking the waiting Codex question; vox said: {said}"
        );
    }
    let pair = format!("q={fitting}");
    let (ok, said) = w.drive(
        PERSON,
        S1,
        &["--answer", question, &w.occurrence(S1, question), &pair],
    );
    assert!(ok, "PRODUCT: the same question must still accept an answer at the encoded 64 KiB limit; vox said: {said}");
    let received = app
        .received(within, |v| v["id"] == 1721)
        .unwrap_or_else(|| {
            panic!("CANNOT MEASURE: no native frame for the fitting answer to Codex question 1721 reached the app-server within {within:?}")
        });
    assert_eq!(
        received.pointer("/result/answers/q/answers/0"),
        Some(&json!(fitting)),
        "PRODUCT: the full fitting answer must be the first answer reaching the original \
         Codex question; the app-server received {received}"
    );
    app.tell_subscribers(
        S1,
        "serverRequest/resolved",
        json!({"threadId": S1, "requestId": 1721}),
        None,
    );
    // FP-8: Codex may reuse an item's visible reference for a different question.
    app.tell_subscribers(
        S1,
        "item/tool/requestUserInput",
        json!({"threadId": S1, "turnId": turn, "itemId": question,
            "questions": [{"id": "fresh", "header": "New question",
                "question": "FP8 reused question?", "options": [], "isOther": true}]}),
        Some(1723),
    );
    w.read_until(S1, "FP8 reused question?", within);
    let fresh_occurrence = w.occurrence(S1, question);
    // These additional decisions use the owner's own client so the transport's per-peer
    // stream-rate budget remains available to the existing oversized-answer journey.
    let (ok, said) = w.drive(
        CODEX,
        S1,
        &[
            "--answer",
            question,
            &question_occurrence,
            "fresh=old answer",
        ],
    );
    assert!(
        !ok && said.contains("stale"),
        "PRODUCT FP-8: an old Answer must not consume Codex's reused reference: {said}"
    );
    let (ok, said) = w.drive(
        CODEX,
        S1,
        &["--answer", question, &fresh_occurrence, "fresh=new answer"],
    );
    assert!(
        ok,
        "PRODUCT FP-8: the fresh exact Codex occurrence must still be answerable: {said}"
    );
    let fresh = app
        .received(within, |v| v["id"] == 1723)
        .expect("CANNOT MEASURE: the native reply to reused Codex question 1723 did not arrive");
    assert_eq!(fresh.pointer("/result/answers/fresh/answers/0"), Some(&json!("new answer")),
        "PRODUCT FP-8: only the fresh displayed question's decision must reach the reused native reference: {fresh}");
    app.tell_subscribers(
        S1,
        "serverRequest/resolved",
        json!({"threadId": S1, "requestId": 1723}),
        None,
    );
    println!("[proof] FP-8 Codex: a stale Answer to a reused reference refused; the fresh occurrence reached native request 1723");

    // A short approval can copy a large permissions object from Codex's own request.
    app.tell_subscribers(
        S1,
        "item/permissions/requestApproval",
        json!({"threadId": S1, "turnId": turn, "itemId": "permissions-1721",
            "permissions": {"description": "p".repeat(70 << 10)}}),
        Some(1722),
    );
    w.read_until(S1, "permissions-1721", within);
    let (ok, said) = w.drive(
        PERSON,
        S1,
        &[
            "--approve",
            "permissions-1721",
            &w.occurrence(S1, "permissions-1721"),
        ],
    );
    assert!(!ok && said.contains("too large for Codex"), "PRODUCT: a large encoded permissions reply must be refused before taking its waiter; vox said: {said}");
    let (ok, said) = w.drive(
        PERSON,
        S1,
        &[
            "--reject",
            "permissions-1721",
            &w.occurrence(S1, "permissions-1721"),
        ],
    );
    assert!(ok, "PRODUCT: the same permissions request must still accept a fitting rejection; vox said: {said}");
    let rejected = app
        .received(within, |v| v["id"] == 1722)
        .unwrap_or_else(|| {
            panic!("CANNOT MEASURE: no native frame for the fitting rejection of Codex permissions request 1722 reached the app-server within {within:?}")
        });
    assert_eq!(
        rejected.pointer("/result/permissions"),
        Some(&json!({})),
        "PRODUCT: the fitting rejection must be the first answer reaching the original \
         Codex permissions request; the app-server received {rejected}"
    );
    app.tell_subscribers(
        S1,
        "serverRequest/resolved",
        json!({"threadId": S1, "requestId": 1722}),
        None,
    );
    println!("[proof] #1721 all oversized Codex answers refused; exact-limit answer and permissions rejection reached their original requests");

    // All 64 small native requests must remain waiting at once, including the last admitted.
    let capacity_requests: Vec<String> =
        (1..=64).map(|n| format!("capacity-codex-{n:02}")).collect();
    for (i, request) in capacity_requests.iter().enumerate() {
        let heard = app.tell_subscribers(
            S1,
            "item/commandExecution/requestApproval",
            json!({"threadId": S1, "turnId": turn, "itemId": request,
                "command": "printf capacity", "reason": format!("Capacity approval {}", i + 1),
                "availableDecisions": ["accept", "cancel"]}),
            Some(172100 + i as u64),
        );
        assert!(
            heard > 0,
            "APPARATUS: no app-server subscriber could receive staged capacity request {request}"
        );
    }
    let waiting = w.read_waiting(S1, &capacity_requests, within);
    println!("[proof] #1721 Codex has all 64 approvals waiting together:\n{waiting}");
    for i in [63, 0] {
        let request = &capacity_requests[i];
        let rpc = 172100 + i as u64;
        let (ok, said) = w.drive(
            PERSON,
            S1,
            &["--approve", request, &w.occurrence(S1, request)],
        );
        assert!(
            ok,
            "PRODUCT: Codex capacity request {} must still be answerable with all 64 staged; \
             `vox room session --approve` said: {said}",
            i + 1
        );
        let received = app.received(within, |v| v["id"] == rpc).unwrap_or_else(|| {
            panic!(
                "CANNOT MEASURE: no native frame for Codex capacity request {} \
                        (id {rpc}) reached the app-server within {within:?}",
                i + 1
            )
        });
        assert_eq!(
            received.pointer("/result/decision"),
            Some(&json!("accept")),
            "PRODUCT: Codex capacity request {} must receive accept on its own id {rpc}; \
             the app-server received {received}",
            i + 1
        );
    }
    // Native resolution retires the two answered requests and the rest answered at the terminal.
    for i in 0..capacity_requests.len() {
        app.tell_subscribers(
            S1,
            "serverRequest/resolved",
            json!({"threadId": S1, "requestId": 172100 + i as u64}),
            None,
        );
    }

    // ---- (4) S1 closes and is resumed under its id: its next turn reaches the Session ----
    app.close(S1);
    std::thread::sleep(Duration::from_millis(500));
    app.tell_all(
        "thread/started",
        json!({"thread": {"id": S1, "sessionId": S1}}),
    );
    app.tell_all(
        "thread/status/changed",
        json!({"threadId": S1, "status": {"type": "active", "activeFlags": []}}),
    );
    let resumed = app.wait_subscribed(S1, within);
    let heard = app.tell_subscribers(
        S1,
        "item/completed",
        json!({"threadId": S1, "turnId": "turn-s1-2", "item": item("agentMessage", "msg-2",
            json!({"text": "second reply, after the resume", "phase": "final_answer"}))}),
        None,
    );
    app.tell_subscribers(
        S1,
        "turn/completed",
        json!({"threadId": S1, "turn": {"id": "turn-s1-2"}}),
        None,
    );
    assert!(
        resumed && heard > 0,
        "PRODUCT: after S1 was closed and resumed under its id, Vox never subscribed to it again \
         within {within:?}, so its second turn reached no one (#541: events after a resume)"
    );
    let turn2 = w.read_until(S1, "reply: second reply, after the resume", within);
    println!("[proof] (4) Session S1 after the resume:\n{turn2}");

    // ---- (4b) S1 is renamed in Codex: its Session takes the name with no message posted ----
    app.tell_all(
        "thread/name/updated",
        json!({"threadId": S1, "threadName": "codex renamed"}),
    );
    let named = w.read_until(S1, "· codex renamed ·", within);
    println!(
        "[proof] (4b) Session S1 after Codex renamed its thread: {}",
        named.lines().next().unwrap_or_default()
    );

    // ---- (5) person types into S1: S1's thread alone gets the turn; /clear and watcher refused --
    let (ok, said) = w.drive(PERSON, S1, &["--say", "carry on with e2"]);
    println!("[proof] (5) person --say to S1: {said}");
    assert!(
        ok,
        "PRODUCT: {PERSON}'s typed text to idle S1 must be delivered; it said: {said}"
    );
    let started = app.received(within, |v| v["method"] == "turn/start");
    println!("[proof] (5) the app-server received: {started:?}");
    let started = started.unwrap_or_else(|| {
        panic!("CANNOT MEASURE: no turn/start reached the app-server for {PERSON}'s typed text within {within:?}")
    });
    assert_eq!(
        started.pointer("/params/threadId"),
        Some(&json!(S1)),
        "PRODUCT: typed text for S1 must start a turn on S1's thread alone, never another \
         session's (DR-5); turn/start named {:?}",
        started.pointer("/params/threadId")
    );
    assert_eq!(
        started.pointer("/params/input/0/text"),
        Some(&json!("carry on with e2")),
        "PRODUCT: the turn must carry the typed text; it carried {started}"
    );
    w.read_until(S1, "typed in Vox by", within);
    let (ok, said) = w.drive(PERSON, S1, &["--slash", "/clear"]);
    println!("[proof] (5) person --slash /clear: {said}");
    assert!(
        !ok && said.contains("new Codex thread"),
        "PRODUCT: /clear must be refused, saying it would start a new Codex thread (DR-7); it \
         said: {said}"
    );
    let (ok, said) = w.drive(WATCHER, S1, &["--say", "may I?"]);
    println!("[proof] (5) watcher --say: {said}");
    assert!(
        !ok && said.contains(&format!("no Session in this room is named {S1}"))
            && !said.contains("codex renamed"),
        "PRODUCT: {WATCHER}, trusted to read only, must be refused (DR-2) and, seeing none of \
         {CODEX}'s Sessions (ADR-031 SA-1), be told no Session of the room has that name, \
         without S1's name; it said: {said}"
    );
    let stray = app.received(Duration::from_secs(2), |v| {
        v["method"] == "turn/start" && v.pointer("/params/input/0/text") == Some(&json!("may I?"))
    });
    assert!(
        stray.is_none(),
        "PRODUCT: {WATCHER}'s refused text reached the app-server: {stray:?}"
    );

    // ---- (6) Codex's app-server goes away: driving S1 is refused, and says why ----
    app.stop();
    std::thread::sleep(Duration::from_millis(500));
    let (ok, said) = w.drive(PERSON, S1, &["--say", "are you there?"]);
    println!("[proof] (6) person --say with the app-server gone: {said}");
    assert!(
        !ok && said.contains("app-server"),
        "PRODUCT: with Codex's app-server gone, typing into S1 must be refused and say that \
         the app-server cannot be reached (DR-5, DR-6); it said: {said}"
    );
}

// ---- OpenCode ---------------------------------------------------------------------------------

/// The plugin as OpenCode runs it (`support/opencode_plugin_host.mjs`), one JSON line per command.
struct Host {
    child: Killed,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Host {
    fn ask(&mut self, command: &str, within: Duration) -> Value {
        let stdin = self
            .child
            .0
            .stdin
            .as_mut()
            .expect("APPARATUS: the host's stdin");
        writeln!(stdin, "{command}").expect("APPARATUS: write to the host");
        let line = self.lines.recv_timeout(within).unwrap_or_else(|e| {
            panic!("APPARATUS: the plugin host did not answer {command:?} within {within:?}: {e}")
        });
        let v: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("APPARATUS: the plugin host said {line:?}: {e}"));
        assert_ne!(
            v["kind"], "apparatus",
            "APPARATUS: the plugin host could not do {command:?}: {v}"
        );
        v
    }

    fn event(&mut self, ev: Value) {
        self.ask(&format!("event {ev}"), Duration::from_secs(10));
    }
}

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
    })
}

#[test]
#[ignore = "real binary and the shipped plugin under node; run in release"]
fn an_opencode_session_is_mirrored_and_driven() {
    watchdog::arm();
    let Some(node) = which("node") else {
        panic!(
            "CANNOT MEASURE: `node` is not installed, so the shipped OpenCode plugin cannot be \
             hosted; install Node.js"
        );
    };
    let (w, _daemon) = world(&[OPENCODE]);
    let within = Duration::from_secs(60);
    let plugin = w.staged(
        OPENCODE,
        &["agent", "plugin", "opencode", "--node", OPENCODE],
        None,
    );
    let plugin_path = w.root.join("oc/vox.mjs");
    std::fs::write(&plugin_path, plugin).expect("APPARATUS: install the plugin");
    let host_js =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/opencode_plugin_host.mjs");
    let tmpdir = w.root.join("oc");
    let mut child = Command::new(&node)
        .arg(&host_js)
        .arg(&plugin_path)
        .arg(OC)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", w.root.join("home"))
        .env("TMPDIR", &tmpdir)
        .env("VOX_BIN", VOX)
        .env("VOX_DATA_DIR", &w.data)
        .env("VOX_CONFIG_DIR", &w.cfg)
        .env("VOX_PROXY", "127.0.0.1:0")
        .env("VOX_IDENTITY_PASSPHRASE", format!("pass of {OPENCODE}"))
        // The session's room, as the room map gives it (ADR-029 RB-2).
        .env("VOX_ROOM", &w.room)
        .current_dir(w.root.join("work"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("APPARATUS: start node");
    let out = child.stdout.take().expect("APPARATUS: the host's stdout");
    let (tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut host = Host {
        child: Killed(child),
        lines,
    };

    // The session already has a title when Vox starts following it: OpenCode's own, or a /rename
    // before the follow. It sends no session.updated for it afterwards.
    host.ask("title oc titled before", within);

    // ---- (2) the operator's prompt: the plugin's drain registers the session ----
    host.ask("turn Paint e1 the colour I pick.", within);
    // Its events, as OpenCode 2.x's bus gives them to the plugin's `event.subscribe` stream. Vox
    // follows the session once it registered; the first events may land before it does, so the
    // prompt is given again as OpenCode updates it.
    let user = json!({"type": "session.inbox.delivered", "data": {"sessionID": OC, "inboxID": "msg_u1",
        "item": {"type": "user", "payload": {"text": "Paint e1 the colour I pick."}, "delivery": "queue"}}});
    let deadline = Instant::now() + within;
    loop {
        host.event(user.clone());
        let (_, plain, err) = w.vox(PERSON, &["room", "session", &w.room, OC], None);
        if plain.contains("typed at the terminal: Paint e1") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "CANNOT MEASURE: within {within:?}, the OpenCode session's prompt did not reach its \
             Session; `vox room session` last said:\n{plain}--stderr--\n{err}--end--"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let titled = w.read_until(OC, "· oc titled before ·", within);
    println!(
        "[proof] (2) Session {OC}, titled before Vox followed it: {}",
        titled.lines().next().unwrap_or_default()
    );

    // ---- (3) a tool call, the reply, the turn's end ----
    // OpenCode 2.x asks no questions: its forms reach only the client, and a reply is a
    // client action, so a question reaches neither this plugin nor its Session.
    host.event(json!({"type": "session.step.started", "data": {"sessionID": OC, "assistantMessageID": "msg_a1", "agent": "build", "model": "stub/kimi-k3", "started": 0}}));
    host.event(json!({"type": "session.tool.input.started", "data": {"sessionID": OC, "assistantMessageID": "msg_a1", "id": "call_1", "name": "bash"}}));
    host.event(json!({"type": "session.tool.called", "data": {"sessionID": OC, "assistantMessageID": "msg_a1", "id": "call_1", "input": {"command": "ls e1"}, "executed": true}}));
    host.event(json!({"type": "session.tool.success", "data": {"sessionID": OC, "assistantMessageID": "msg_a1", "id": "call_1", "content": [{"type": "text", "text": "e1\n"}], "executed": true}}));
    host.event(json!({"type": "session.text.ended", "data": {"sessionID": OC, "assistantMessageID": "msg_a1", "ordinal": 0, "text": "e1 is blue now."}}));
    host.event(json!({"type": "session.idle", "data": {"sessionID": OC}}));
    // Renamed in OpenCode: its Session takes the title with no message posted (ADR-029 MD-1).
    host.event(
        json!({"type": "session.renamed", "data": {"sessionID": OC, "title": "oc renamed"}}),
    );
    let done = w.read_until(OC, "— turn ended —", within);
    let named = w.read_until(OC, "· oc renamed ·", within);
    println!(
        "[proof] (3) Session {OC} after OpenCode renamed it: {}",
        named.lines().next().unwrap_or_default()
    );
    println!("[proof] (3) Session {OC} after the turn:\n{done}");
    let lines: Vec<&str> = done.lines().collect();
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let (called, replied, ended) = (
        at("bash: ls e1 → e1"),
        at("reply: e1 is blue now."),
        at("— turn ended —"),
    );
    assert!(
        called.is_some() && replied.is_some() && ended.is_some(),
        "PRODUCT: Session {OC} must show the tool call, the reply and the turn's end; it \
         showed:\n{done}"
    );
    assert!(
        called < replied && replied < ended,
        "PRODUCT: Session {OC} must keep the turn's order; it showed:\n{done}"
    );

    // ---- (4) person interrupts it: OpenCode's abort of that session alone ----
    let (ok, said) = w.drive(PERSON, OC, &["--interrupt"]);
    println!("[proof] (4) person --interrupt: {said}");
    assert!(
        ok,
        "PRODUCT: {PERSON}'s interrupt must be delivered; it said: {said}"
    );
    let calls = host.ask("calls 30 1", within)["calls"].clone();
    assert!(
        calls
            .as_array()
            .into_iter()
            .flatten()
            .any(|c| c["method"] == "session.interrupt" && c["input"]["sessionID"] == json!(OC)),
        "PRODUCT: an interrupt must reach OpenCode as the interrupt of session {OC}; the plugin \
         made {calls}"
    );

    // #1721: OpenCode has the same consumption order for rejection reasons.
    let permission = "permission-1721";
    host.event(json!({"type": "permission.asked", "data": {
        "sessionID": OC, "id": permission, "action": "bash", "resources": ["1721-output"]}}));
    w.read_until(OC, permission, within);
    for (case, reason) in [
        ("70 KiB ASCII", "x".repeat(70 << 10)),
        ("JSON escaping", "\"".repeat(33 << 10)),
        ("multibyte UTF-8", "界".repeat(23 << 10)),
    ] {
        let (ok, said) = w.drive(
            PERSON,
            OC,
            &[
                "--reject",
                permission,
                &w.occurrence(OC, permission),
                &reason,
            ],
        );
        println!("[proof] #1721 OpenCode {case}: {said}");
        assert!(
            !ok && said.contains("too large for OpenCode") && said.contains("still waiting"),
            "PRODUCT: {case} must be refused before taking the waiting OpenCode permission; vox said: {said}"
        );
    }
    let (ok, said) = w.drive(
        PERSON,
        OC,
        &[
            "--reject",
            permission,
            &w.occurrence(OC, permission),
            "not yet",
        ],
    );
    assert!(ok, "PRODUCT: the same OpenCode permission must still accept a fitting rejection; vox said: {said}");
    let calls = host.ask("calls 30 2", within)["calls"].clone();
    let replies: Vec<_> = calls
        .as_array()
        .expect("APPARATUS: host calls array")
        .iter()
        .filter(|c| c["method"] == "permission.reply" && c["input"]["requestID"] == permission)
        .collect();
    let first_reply = calls
        .as_array()
        .expect("APPARATUS: host calls array")
        .get(1)
        .unwrap_or_else(|| {
            panic!("CANNOT MEASURE: no native call after the interrupt was observed for the \
                    fitting OpenCode rejection before the host's call wait ended; plugin calls: {calls}")
        });
    assert!(
        first_reply["method"] == "permission.reply"
            && first_reply["input"]["requestID"] == permission
            && first_reply["input"]["sessionID"] == OC
            && replies.len() == 1
            && replies[0]["input"]["decision"] == "reject"
            && replies[0]["input"]["message"] == "not yet",
        "PRODUCT: only the fitting rejection must reach the original OpenCode permission; plugin calls: {calls}"
    );
    host.event(json!({"type": "permission.replied", "data": {
        "sessionID": OC, "requestID": permission, "reply": "reject"}}));

    let capacity_requests: Vec<String> = (1..=64)
        .map(|n| format!("capacity-opencode-{n:02}"))
        .collect();
    for request in &capacity_requests {
        host.event(json!({"type": "permission.asked", "data": {
            "sessionID": OC, "id": request, "action": "bash", "resources": ["capacity"]}}));
    }
    let waiting = w.read_waiting(OC, &capacity_requests, within);
    println!("[proof] #1721 OpenCode has all 64 permissions waiting together:\n{waiting}");
    // The host already recorded the interrupt and the fitting rejection above.
    for (answered, i) in [63, 0].into_iter().enumerate() {
        let request = &capacity_requests[i];
        let (ok, said) = w.drive(
            PERSON,
            OC,
            &["--approve", request, &w.occurrence(OC, request)],
        );
        assert!(
            ok,
            "PRODUCT: OpenCode capacity request {} must still be answerable with all 64 staged; \
             `vox room session --approve` said: {said}",
            i + 1
        );
        let calls = host.ask(&format!("calls 30 {}", 3 + answered), within)["calls"].clone();
        let replies: Vec<_> = calls
            .as_array()
            .expect("APPARATUS: host calls array")
            .iter()
            .filter(|c| {
                c["method"] == "permission.reply" && c["input"]["requestID"] == request.as_str()
            })
            .collect();
        let first_reply = calls
            .as_array()
            .expect("APPARATUS: host calls array")
            .get(2 + answered)
            .unwrap_or_else(|| {
                panic!(
                    "CANNOT MEASURE: no next native call for OpenCode capacity request {} \
                        was observed before the host's call wait ended; plugin calls: {calls}",
                    i + 1
                )
            });
        assert!(
            first_reply["method"] == "permission.reply"
                && first_reply["input"]["requestID"] == request.as_str()
                && replies.len() == 1
                && replies[0]["input"]["sessionID"] == OC
                && replies[0]["input"]["decision"] == "once",
            "PRODUCT: OpenCode capacity request {} must receive exactly one approval on its \
             own native request and session; plugin calls: {calls}",
            i + 1
        );
    }
    for request in &capacity_requests {
        host.event(json!({"type": "permission.replied", "data": {
            "sessionID": OC, "requestID": request, "reply": "once"}}));
    }

    // #1742: OpenCode holds every control unanswered, and 33 typed controls fill the plugin's 32
    // control slots, so the one left over is refused. They are typed at the session's own node,
    // as its operator can: a remote driver's app streams to one peer are bounded below 32. An
    // approval handed over then must wait for a free slot and reach OpenCode, not be lost.
    host.ask("hold", within);
    let queued = "queue-1742";
    host.event(json!({"type": "permission.asked", "data": {
        "sessionID": OC, "id": queued, "action": "bash", "resources": ["1742-output"]}}));
    w.read_until(OC, queued, within);
    // 33 typed controls, each `vox`'s outcome told on the returned channel as it finishes.
    let fill = |round: &str| {
        let (tx, typed) = std::sync::mpsc::channel();
        // Spawn in order, wait concurrently. On macOS overlapping spawns can inherit a
        // sibling's pipe writer, hiding the refusal until a held client times out (#1789).
        for i in 1..=33 {
            let text = format!("{round} control {i}");
            let child = w
                .command(OPENCODE, &["room", "session", &w.room, OC, "--say", &text])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let said = child.and_then(Child::wait_with_output).map(|o| {
                    let text = format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    (o.status.success(), text)
                });
                let _ = tx.send(said);
            });
        }
        typed
    };
    let said_typed = |typed: &std::sync::mpsc::Receiver<std::io::Result<(bool, String)>>,
                      what: &str| match typed.recv_timeout(within) {
        Ok(Ok(said)) => said,
        Ok(Err(e)) => panic!("APPARATUS: a typed control's `vox` could not run: {e}"),
        Err(e) => panic!(
            "CANNOT MEASURE: no typed control's `vox` finished {what} within {within:?}: {e}"
        ),
    };
    let typed = fill("queued");
    let (ok, said) = said_typed(&typed, "while OpenCode held its controls");
    println!("[proof] #1742 the 33rd typed control: {}", said.trim());
    assert!(
        !ok && said.contains("32 unanswered controls"),
        "APPARATUS (staging): the first typed control to finish while OpenCode held every \
         control must be the 33rd, refused for the 32 unanswered; it said: {said}"
    );
    let (ok, said) = w.drive(
        PERSON,
        OC,
        &["--approve", queued, &w.occurrence(OC, queued)],
    );
    println!(
        "[proof] #1742 person --approve {queued} with every control held: {}",
        said.trim()
    );
    assert!(
        ok && said.contains("handed to the session"),
        "PRODUCT: approving {queued} while OpenCode's controls are full must be handed to the \
         session; `vox room session --approve` said: {said}"
    );
    // The mirror looks for answers four times a second; let it look while every slot is held.
    std::thread::sleep(Duration::from_secs(1));
    host.ask("release", within);
    let deadline = Instant::now() + within;
    let reply = loop {
        let calls = host.ask("calls 0 0", within)["calls"].clone();
        if let Some(reply) = calls
            .as_array()
            .expect("APPARATUS: host calls array")
            .iter()
            .find(|c| c["method"] == "permission.reply" && c["input"]["requestID"] == queued)
        {
            break reply.clone();
        }
        let (_, plain, err) = w.vox(PERSON, &["room", "session", &w.room, OC], None);
        assert!(
            !plain.contains("observation stopped"),
            "PRODUCT: the approval of {queued}, handed to the session while OpenCode held 32 \
             controls, must wait for a free control and reach OpenCode; instead observation \
             stopped and it never did; `vox room session` said:\n{plain}{err}"
        );
        assert!(
            Instant::now() < deadline,
            "CANNOT MEASURE: within {within:?} of the release, the approval of {queued} did not \
             reach OpenCode and observation did not stop; `vox room session` said:\n{plain}{err}"
        );
        std::thread::sleep(Duration::from_millis(300));
    };
    println!("[proof] #1742 the approval reached OpenCode after the held controls: {reply}");
    assert!(
        reply["input"]["sessionID"] == OC && reply["input"]["decision"] == "once",
        "PRODUCT: {queued} must receive the approval on its own session; OpenCode got {reply}"
    );
    for _ in 0..32 {
        let (ok, said) = said_typed(&typed, "after OpenCode answered its held controls");
        assert!(
            ok && said.contains("typed"),
            "PRODUCT: each of the 32 held typed controls must be typed once OpenCode answers; \
             one said: {said}"
        );
    }
    host.event(json!({"type": "permission.replied", "data": {
        "sessionID": OC, "requestID": queued, "reply": "once"}}));

    // An answer waiting for a free control is not sent once its request has retired. The turn
    // ends while every control is held, so the approved request expires. After the release, a
    // later approval of a request that sorts after it is the boundary: answers leave one per
    // turn in request order, so once OpenCode has that one, the expired one was already taken.
    host.ask("hold", within);
    let expiring = "queue-1742-expiring";
    host.event(json!({"type": "permission.asked", "data": {
        "sessionID": OC, "id": expiring, "action": "bash", "resources": ["1742-expiring"]}}));
    w.read_until(OC, expiring, within);
    let typed = fill("expiring");
    let (ok, said) = said_typed(&typed, "while OpenCode held its controls again");
    assert!(
        !ok && said.contains("32 unanswered controls"),
        "APPARATUS (staging): the first typed control to finish while OpenCode held every \
         control again must be the 33rd, refused for the 32 unanswered; it said: {said}"
    );
    let (ok, said) = w.drive(
        PERSON,
        OC,
        &["--approve", expiring, &w.occurrence(OC, expiring)],
    );
    assert!(
        ok && said.contains("handed to the session"),
        "PRODUCT: approving {expiring} while OpenCode's controls are full must be handed to the \
         session; `vox room session --approve` said: {said}"
    );
    std::thread::sleep(Duration::from_secs(1));
    host.event(json!({"type": "session.step.started", "data": {"sessionID": OC, "assistantMessageID": "msg_a1742", "agent": "build", "model": "stub/kimi-k3", "started": 0}}));
    host.event(json!({"type": "session.text.ended", "data": {"sessionID": OC, "assistantMessageID": "msg_a1742", "ordinal": 0, "text": "moving on without 1742."}}));
    host.event(json!({"type": "session.idle", "data": {"sessionID": OC}}));
    let shown = w.read_until(OC, "1742-expiring — expired", within);
    println!(
        "[proof] #1742 the turn ended with {expiring} still held back: {}",
        shown
            .lines()
            .find(|l| l.contains("1742-expiring"))
            .unwrap_or_default()
    );
    host.ask("release", within);
    for _ in 0..32 {
        let (ok, said) = said_typed(&typed, "after OpenCode answered its held controls again");
        assert!(
            ok && said.contains("typed"),
            "PRODUCT: each of the 32 held typed controls must be typed once OpenCode answers; \
             one said: {said}"
        );
    }
    let marker = "zz-marker-1742";
    host.event(json!({"type": "permission.asked", "data": {
        "sessionID": OC, "id": marker, "action": "bash", "resources": ["1742-marker"]}}));
    w.read_until(OC, marker, within);
    let (ok, said) = w.drive(
        PERSON,
        OC,
        &["--approve", marker, &w.occurrence(OC, marker)],
    );
    assert!(
        ok && said.contains("handed to the session"),
        "PRODUCT: approving {marker} must be handed to the session; it said: {said}"
    );
    let deadline = Instant::now() + within;
    let calls = loop {
        let calls = host.ask("calls 0 0", within)["calls"].clone();
        let replied = |id: &str| {
            calls
                .as_array()
                .expect("APPARATUS: host calls array")
                .iter()
                .any(|c| c["method"] == "permission.reply" && c["input"]["requestID"] == id)
        };
        if replied(marker) {
            assert!(
                !replied(expiring),
                "PRODUCT: {expiring} expired at the turn's end while its approval waited for a \
                 free control, so OpenCode must never be sent that approval; plugin calls: {calls}"
            );
            break calls;
        }
        assert!(
            Instant::now() < deadline,
            "CANNOT MEASURE: within {within:?}, the approval of {marker} did not reach \
             OpenCode; plugin calls: {calls}"
        );
        std::thread::sleep(Duration::from_millis(300));
    };
    println!(
        "[proof] #1742 OpenCode got {} calls; the expired request was not answered, the later one was",
        calls.as_array().map_or(0, Vec::len)
    );
    host.event(json!({"type": "permission.replied", "data": {
        "sessionID": OC, "requestID": marker, "reply": "once"}}));

    // ---- (5) `opencode run`: headless, so no Session (ADR-029 SE-1) ----
    // The same shipped plugin, hosted as `opencode run` loads it: OpenCode 1.18.35's own argv
    // there, as measured (2026-10-10), is ["bun", "/$bunfs/root/src/index.js", "run", "--model",
    // …, "hello"]; the TUI's worker, where the hosted session above stands, has no "run".
    let run_id = "ses_headless0000000000000001";
    let mut run_child = Command::new(&node)
        .arg(&host_js)
        .arg(&plugin_path)
        .arg(run_id)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", w.root.join("home"))
        .env("TMPDIR", &tmpdir)
        .env("VOX_BIN", VOX)
        .env("VOX_DATA_DIR", &w.data)
        .env("VOX_CONFIG_DIR", &w.cfg)
        .env("VOX_PROXY", "127.0.0.1:0")
        .env("VOX_IDENTITY_PASSPHRASE", format!("pass of {OPENCODE}"))
        .env("VOX_ROOM", &w.room)
        .env(
            "STANDIN_ARGV",
            json!([
                "bun",
                "/$bunfs/root/src/index.js",
                "run",
                "--model",
                "standin/stub-model",
                "hello"
            ])
            .to_string(),
        )
        .current_dir(w.root.join("work"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("APPARATUS: start node");
    let run_out = run_child
        .stdout
        .take()
        .expect("APPARATUS: the host's stdout");
    let (tx, run_lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        for line in std::io::BufReader::new(run_out)
            .lines()
            .map_while(Result::ok)
        {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let mut run_host = Host {
        child: Killed(run_child),
        lines: run_lines,
    };
    // Something new in the room, so the run's turn shows its hook reached the room (a quiet room
    // injects nothing).
    let (ok, _, err) = w.vox(
        PERSON,
        &["room", "post", &w.room, "FOR-THE-RUN hello"],
        None,
    );
    assert!(ok, "APPARATUS (staging): {PERSON}'s post failed: {err}");
    let deadline = Instant::now() + within;
    let told = loop {
        let told = run_host.ask("turn hello", within)["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if told.contains("FOR-THE-RUN") || Instant::now() >= deadline {
            break told;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    assert!(
        told.contains("FOR-THE-RUN"),
        "CANNOT MEASURE: the `opencode run` session's hook did not give the model the new room \
         post within {within:?}; its last turn was given {told:?}"
    );
    let (_, listed, _) = w.vox(OPENCODE, &["room", "sessions", &w.room, "--json"], None);
    println!("[proof] (5) after an `opencode run` turn, the room's Sessions: {listed}");
    assert!(
        listed.contains(OC) && !listed.contains(run_id),
        "PRODUCT: a headless OpenCode run (`opencode run`) must open no Session (ADR-029 SE-1), \
         while the TUI's session keeps its own; the room lists:\n{listed}"
    );
}
