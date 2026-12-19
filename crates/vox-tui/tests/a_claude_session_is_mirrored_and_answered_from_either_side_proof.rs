//! ADR-029 SC-1, DR-3, DR-4 (#540, #545) — **a Claude Code session's activity reaches its Session,
//! whole, and an approval there is retired by what the harness did, not by what Vox sent.**
//!
//! The harness is a stand-in, as apparatus: it speaks Claude Code 2.1.292's own hook JSON to the
//! shipped `vox agent hook` (the input shapes read from the binary and confirmed by a sandboxed
//! live spike, 2026-10-06), and writes the session's transcript as Claude Code does. For a
//! permission request it keeps Claude Code's rule: the first of the terminal and the hook to
//! answer wins, and the transcript records which.
//!
//! The reader is a person's node with drive, reading with `vox room session` as a person would.
//!
//! 1. One data root, one daemon, two nodes: `person`, whose room it is, and the agent node
//!    `claude-a`, which joins it. `claude-a` trusts `person` with drive; `person` trusts it back.
//! 2. One turn of session S, through the hook as Claude Code runs it: the prompt, a Bash call
//!    whose output is 100 KiB (more than one entry holds), a second Bash call that asks
//!    permission, answered at the terminal (the stand-in writes the call's result to the
//!    transcript), and the turn's end with its reply.
//! 3. `person` reads Session S: the prompt "typed at the terminal"; the first call with its
//!    output whole in one Details view; the second call "answered in the terminal: approved";
//!    the reply; "— turn ended —". The permission hook, which waited for an answer from the
//!    Session, exits printing nothing once the terminal answered: it gave Claude Code no decision.
//! 4. A second turn of 90 small Bash calls, each followed at once by `person` reading the
//!    Session's newest page, as a watcher does when a step lands (#1763): every read is answered,
//!    none refused because a fold moved the Session's activity while it was read,
//!    and the last call is read. Any refusal is PRODUCT, quoted, except the exact torn-page
//!    refusal given only after the client's whole patience (`SESSION_PAGE_PATIENCE`) of moving
//!    activity, which is CANNOT MEASURE, as is the last call not read within 60 s.
//! 5. A relay on this run's own control socket interrupts exactly two newest-page replies after
//!    their multipart prefixes were consumed, then forwards normally. The same shipped command
//!    must still print the marked last call. Missing fault staging is APPARATUS; a completed
//!    connection-error refusal after both interruptions is PRODUCT. Restoring the old cut-error
//!    path turns this case red without relying on a fold racing the read.
//!
//! **Which side a red is on.** What `vox room session` printed, or what the hook printed or did
//! not do, is `PRODUCT:`. Setup that the product refused (`vox node create`, the room, trust) is
//! `APPARATUS (staging):` with what it said; a fixture this proof could not make is `APPARATUS:`.
//!
//! **Mutations that must turn it red:** the turn's end not mirrored (`Stop` gives no `turn-end`)
//! → no "— turn ended —" line (#540); a request retired by its waiting hook's release rather than
//! by the transcript → no "answered in the terminal" (#545); the newest page asked again only
//! once when torn (the one policy, `newest_session_page_patience`, never holding) → a read in (4)
//! refused (#1763). That last is a rate, not certain: the refusal needs two folds to land inside
//! one read. Run once each before this proof was settled, the change stayed green over 30 such
//! reads and went red at the third of 90; a green run of it says only that the race was missed.
//!
//! **ADR-056 Proof 1 — an agent keeps working, and is seen working, while its room's history
//! expires** (`an_agent_keeps_working_and_is_seen_working_while_its_rooms_history_expires`, a
//! `test-knobs` build). The room keeps Session steps 15 s. The Session's tool calls each return
//! about 200 KB (stored in parts) for longer than that, so the oldest expire and are removed while
//! it runs. A marked step is then posted and the Session keeps running with small steps: its
//! node's `vox room session` must show the marked step while it runs, every hook must finish
//! within 15 s, and once the turn ends (the admin then keeping steps an hour, so the last stay to
//! be read) the listing and the page are complete, the marked step among them, and not marked as
//! catching up. Apparatus: `VOX_TEST_ACTIVITY_PASS_FILE` holds any pass of the activity index
//! before its first step, so a removal that is not taken exactly leaves the index behind for the
//! rest of the run. Mutant `VOX_MUTANT_D56_MULTIPART_REBUILDS` (a multipart removal rebuilds the
//! index, as v0.4.42 did): red on the marked step never shown while the Session ran.

#![cfg(unix)]

#[path = "support/attach.rs"]
mod unlock_staging;

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/ports.rs"]
mod ports;
#[cfg(feature = "test-knobs")]
#[path = "support/test_knobs.rs"]
mod test_knobs;
#[path = "support/typed.rs"]
mod typed;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A short root for the run's directories: a Unix socket's path must fit the platform's bound
/// (104 bytes on macOS), which the system's temporary directory does not leave room for.
#[cfg(target_os = "macos")]
const SHORT_ROOT: &str = "/private/tmp/vc";
#[cfg(not(target_os = "macos"))]
const SHORT_ROOT: &str = "/tmp/vc";

const VOX: &str = env!("CARGO_BIN_EXE_vox");
const PERSON: &str = "person";
const AGENT: &str = "claude-a";
/// Claude Code's own id for the session.
const SESSION: &str = "5e55a0d1-4c0e-4f00-9a1b-0c0ffee54000";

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

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    cfg: PathBuf,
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
            // Test-only (`test-knobs`): while this file exists the daemon opens no key-package.
            .env(
                "VOX_TEST_HOLD_PACKAGES_FILE",
                self.root.join("hold-packages"),
            )
            .args(crate::unlock_staging::persistent_args(
                &self.data,
                args,
                &format!("pass of {node}"),
            ))
            .env(
                "VOX_TEST_KEYCHAIN",
                crate::unlock_staging::keychain(&self.data),
            )
            // Test-only (`test-knobs`): what the activity index's pass is told (ADR-056).
            .env(
                "VOX_TEST_ACTIVITY_PASS_FILE",
                self.root.join("activity-pass"),
            )
            // A mutant asked of this run reaches the daemon `vox node attach` starts.
            .envs(std::env::vars().filter(|(k, _)| k.starts_with("VOX_MUTANT_D56_")));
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

    /// Claude Code running its hook for `event`: `vox agent hook --node claude-a --room ROOM`,
    /// with the event's JSON on stdin and Claude Code's environment for an interactive session.
    fn hook(&self, room: &str, event: &serde_json::Value) -> Child {
        self.hook_as(AGENT, room, event)
    }

    /// [`Self::hook`] for a harness wired to `node`.
    fn hook_as(&self, node: &str, room: &str, event: &serde_json::Value) -> Child {
        let mut child = self
            .command(node, &["agent", "hook", "--node", node, "--room", room])
            .env("CLAUDE_CODE_ENTRYPOINT", "cli")
            .current_dir(self.root.join("work"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("APPARATUS: cannot start `vox agent hook`: {e}"));
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(event.to_string().as_bytes())
                .unwrap_or_else(|e| panic!("APPARATUS: cannot give the hook its event: {e}"));
        }
        child
    }

    /// A hook that must finish as a hook does: within 15 s, exit 0. What it printed.
    fn hook_done(&self, room: &str, event: &serde_json::Value) -> String {
        let child = self.hook(room, event);
        let name = event["hook_event_name"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let out = wait_within(child, Duration::from_secs(15))
            .unwrap_or_else(|| panic!("PRODUCT: the {name} hook did not finish within 15 s"));
        assert!(
            out.status.success(),
            "PRODUCT: the {name} hook exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// `child`'s output once it exits within `limit`, or `None` (it is killed, by its PID).
fn wait_within(mut child: Child, limit: Duration) -> Option<std::process::Output> {
    let t0 = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if t0.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// The transcript Claude Code keeps for the session, as the stand-in writes it: one JSON line
/// per message.
struct Transcript(PathBuf);

impl Transcript {
    /// A tool call's result, as Claude Code records it in a user message.
    fn tool_result(&self, id: &str, content: &str, is_error: bool) {
        let line = serde_json::json!({
            "type": "user",
            "sessionId": SESSION,
            "message": { "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": id, "content": content, "is_error": is_error }
            ] },
        });
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.0)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot write the transcript: {e}"));
        writeln!(f, "{line}").unwrap_or_else(|e| panic!("APPARATUS: the transcript: {e}"));
    }
}

/// The fields every Claude Code hook input carries, for session S.
fn base(event: &str, work: &Path, transcript: &Path) -> serde_json::Value {
    base_for(SESSION, event, work, transcript)
}

/// The fields every Claude Code hook input carries, for `session`.
fn base_for(session: &str, event: &str, work: &Path, transcript: &Path) -> serde_json::Value {
    serde_json::json!({
        "session_id": session,
        "transcript_path": transcript.display().to_string(),
        "cwd": work.display().to_string(),
        "permission_mode": "default",
        "hook_event_name": event,
    })
}

fn with(mut v: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    if let (Some(m), Some(e)) = (v.as_object_mut(), extra.as_object()) {
        for (k, x) in e {
            m.insert(k.clone(), x.clone());
        }
    }
    v
}

impl World {
    /// The world every arm starts from: one data root, one daemon, `person` and the agent node
    /// `claude-a` in one room, `claude-a` trusting `person` with drive and `person` trusting it.
    /// The world, its daemon's guard, and the room's id.
    fn setup() -> (World, Daemon, String) {
        std::fs::create_dir_all(SHORT_ROOT)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make {SHORT_ROOT}: {e}"));
        let tmp = tempfile::Builder::new()
            .prefix("cs-")
            .tempdir_in(SHORT_ROOT)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make a temp directory: {e}"));
        let root = tmp.path().to_path_buf();
        for d in ["home", "work"] {
            std::fs::create_dir_all(root.join(d))
                .unwrap_or_else(|e| panic!("APPARATUS: cannot make {d}: {e}"));
        }
        let w = World {
            data: root.join("vd"),
            cfg: root.join("vc"),
            root,
            _tmp: tmp,
        };

        // ---- (1) two nodes in one daemon, one room, trust with drive ----
        for node in [PERSON, AGENT] {
            w.staged(node, &["node", "create", node], None);
        }
        let (ok, out, err) = w.vox(PERSON, &["node", "attach", PERSON], None);
        let daemon = Daemon(w.data.clone());
        assert!(
            ok,
            "APPARATUS (staging): `vox node attach {PERSON}` failed: {out}{err}"
        );
        w.staged(AGENT, &["node", "attach", AGENT], None);
        let person_fp = w.staged(PERSON, &["id"], None).trim().to_owned();
        let agent_fp = w.staged(AGENT, &["id"], None).trim().to_owned();
        w.staged(
            PERSON,
            &["room", "create", "--passphrase-file", "-", "--name", "work"],
            Some("room passphrase\n"),
        );
        let list = w.staged(PERSON, &["room", "list"], None);
        let room = list
            .split_whitespace()
            .next()
            .unwrap_or_else(|| {
                panic!("APPARATUS (staging): `vox room list` shows no room: {list:?}")
            })
            .to_owned();
        let link = w
            .staged(PERSON, &["room", "link", &room], None)
            .trim()
            .to_owned();
        w.staged(PERSON, &["trust", "add", &agent_fp, "--name", AGENT], None);
        w.staged(
            AGENT,
            &["room", "join", "--passphrase-file", "-", &link],
            Some("room passphrase\n"),
        );
        w.staged(
            AGENT,
            &["trust", "add", &person_fp, "--name", PERSON, "--drive"],
            None,
        );
        println!("[proof] (1) room {room}: {AGENT} trusts {PERSON} with drive");
        (w, daemon, room)
    }
}

#[test]
#[ignore = "real binary; run in release"]
fn a_claude_sessions_activity_reaches_its_session_and_the_terminal_answer_is_said() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();
    let work = w.root.join("work");
    let transcript = Transcript(work.join(format!("{SESSION}.jsonl")));
    std::fs::write(&transcript.0, "")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make the transcript: {e}"));

    // ---- (2) one turn of session S, through the hook ----
    let prompt = "List big.txt, then make e1.";
    w.hook_done(
        &room,
        &with(
            base("UserPromptSubmit", &work, &transcript.0),
            serde_json::json!({ "prompt": prompt, "prompt_id": "p-1" }),
        ),
    );
    // A tool call whose output no one entry holds.
    let big: String = (1..=4000)
        .map(|i| format!("line-{i:05} the quick brown fox jumps over the lazy dog\n"))
        .collect();
    assert!(
        big.len() > 3 * 64 * 1024,
        "APPARATUS: the output must be more than three entries hold"
    );
    let cat = serde_json::json!({ "command": "cat big.txt", "description": "Show big.txt" });
    w.hook_done(
        &room,
        &with(
            base("PreToolUse", &work, &transcript.0),
            serde_json::json!({ "tool_name": "Bash", "tool_input": cat, "tool_use_id": "toolu_A" }),
        ),
    );
    transcript.tool_result("toolu_A", &big, false);
    w.hook_done(
        &room,
        &with(
            base("PostToolUse", &work, &transcript.0),
            serde_json::json!({
                "tool_name": "Bash", "tool_input": cat, "tool_use_id": "toolu_A",
                "tool_response": { "stdout": big, "stderr": "", "interrupted": false },
                "duration_ms": 12,
            }),
        ),
    );
    // A call that asks permission: the hook waits for the Session while the terminal answers.
    let touch = serde_json::json!({ "command": "touch e1", "description": "Make e1" });
    w.hook_done(
        &room,
        &with(
            base("PreToolUse", &work, &transcript.0),
            serde_json::json!({ "tool_name": "Bash", "tool_input": touch, "tool_use_id": "toolu_B" }),
        ),
    );
    let asking = w.hook(
        &room,
        &with(
            base("PermissionRequest", &work, &transcript.0),
            serde_json::json!({
                "tool_name": "Bash", "tool_input": touch, "prompt_id": "p-1",
                "permission_suggestions": [],
            }),
        ),
    );
    // The person at the terminal says yes after a moment: Claude Code runs the call and records
    // its result. The hook is still waiting; its answer, if it gave one now, would be ignored.
    std::thread::sleep(Duration::from_secs(2));
    transcript.tool_result("toolu_B", "", false);
    w.hook_done(
        &room,
        &with(
            base("PostToolUse", &work, &transcript.0),
            serde_json::json!({
                "tool_name": "Bash", "tool_input": touch, "tool_use_id": "toolu_B",
                "tool_response": { "stdout": "", "stderr": "", "interrupted": false },
                "duration_ms": 3,
            }),
        ),
    );
    let asked = wait_within(asking, Duration::from_secs(15)).unwrap_or_else(|| {
        panic!(
            "PRODUCT: the PermissionRequest hook was still waiting 15 s after the terminal \
             answered: Vox did not see the harness settle the request"
        )
    });
    let said = String::from_utf8_lossy(&asked.stdout).into_owned();
    println!(
        "[proof] (2) the permission hook exited {:?}, printing {said:?}",
        asked.status.code()
    );
    assert!(
        asked.status.success() && said.trim().is_empty(),
        "PRODUCT: once the terminal answered, the permission hook must give Claude Code no \
         decision of its own; it printed {said:?} and exited {:?}",
        asked.status.code()
    );
    let reply = "Done: big.txt is listed and e1 is made.";
    w.hook_done(
        &room,
        &with(
            base("Stop", &work, &transcript.0),
            serde_json::json!({ "stop_hook_active": false, "last_assistant_message": reply }),
        ),
    );

    // ---- (3) the person reads Session S ----
    let want_end = "— turn ended —";
    let deadline = Instant::now() + Duration::from_secs(120);
    let (plain, json) = loop {
        let (ok, plain, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
        let (_, json, _) = w.vox(
            PERSON,
            &["room", "session", &room, SESSION, "--json", "--details"],
            None,
        );
        if ok && plain.contains(want_end) {
            break (plain, json);
        }
        assert!(
            Instant::now() < deadline,
            "PRODUCT: within 120 s, {PERSON} (with drive) never read Session {SESSION} to its \
             turn's end; `vox room session` said:\n{plain}{err}"
        );
        std::thread::sleep(Duration::from_millis(500));
    };
    println!("[proof] (3) `vox room session` as {PERSON}:\n{plain}");
    let lines: Vec<&str> = plain.lines().collect();
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let typed = at(&format!("typed at the terminal: {prompt}"));
    let listed = at("Bash: cat big.txt → line-00001");
    let approved = at("Bash: touch e1 — answered in the terminal: approved");
    let replied = at(&format!("reply: {reply}"));
    let ended = at(want_end);
    assert!(
        typed.is_some() && listed.is_some() && replied.is_some() && ended.is_some(),
        "PRODUCT: the Session must show the prompt, the first call with its result, the reply and \
         the turn's end; it showed:\n{plain}"
    );
    assert!(
        approved.is_some(),
        "PRODUCT: the approval answered at the terminal must read \"answered in the terminal: \
         approved\"; the Session showed:\n{plain}"
    );
    assert!(
        typed < listed && listed < approved && approved < replied && replied < ended,
        "PRODUCT: the Session must keep the turn's order; it showed:\n{plain}"
    );
    // The first call's output, whole, in one Details view.
    let whole = json
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| {
            v["line"]
                .as_str()
                .is_some_and(|l| l.starts_with("Bash: cat big.txt"))
        })
        .and_then(|v| v["details"]["output"].as_str().map(str::to_owned))
        .unwrap_or_default();
    println!(
        "[proof] (3) Details of `cat big.txt`: {} bytes of output, {} sent",
        whole.len(),
        big.len()
    );
    assert!(
        whole == big,
        "PRODUCT: the output of `cat big.txt` ({} bytes, more than one entry holds) must arrive \
         whole in one Details view; it showed {} bytes",
        big.len(),
        whole.len()
    );

    // ---- (4) the newest page, read at once after each step of a second turn (#1763) ----
    w.hook_done(
        &room,
        &with(
            base("UserPromptSubmit", &work, &transcript.0),
            serde_json::json!({ "prompt": "Follow along.", "prompt_id": "p-2" }),
        ),
    );
    for n in 1..=90 {
        let id = format!("toolu_F{n:02}");
        let echo = serde_json::json!({ "command": format!("echo follow-{n:02}"), "description": "Follow" });
        w.hook_done(
            &room,
            &with(
                base("PreToolUse", &work, &transcript.0),
                serde_json::json!({ "tool_name": "Bash", "tool_input": echo, "tool_use_id": id }),
            ),
        );
        let out = format!("follow-{n:02}\n");
        transcript.tool_result(&id, &out, false);
        w.hook_done(
            &room,
            &with(
                base("PostToolUse", &work, &transcript.0),
                serde_json::json!({
                    "tool_name": "Bash", "tool_input": echo, "tool_use_id": id,
                    "tool_response": { "stdout": out, "stderr": "", "interrupted": false },
                    "duration_ms": 1,
                }),
            ),
        );
        // Whether this page shows the step yet is not the claim (its fold may still run); that
        // the read is answered is.
        let began = Instant::now();
        let (ok, plain, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
        refused(
            &format!("read right after step {n} landed"),
            began,
            ok,
            &plain,
            &err,
        );
    }
    // Nothing is appended now: the last call is read, or a refusal is judged; noncompletion
    // within 60 s is not a wrong answer.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let began = Instant::now();
        let (ok, plain, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
        if ok && plain.contains("echo follow-90") {
            println!("[proof] (4) 90 reads right after 90 steps all answered; the last step read");
            break;
        }
        refused(
            "read after the second turn's last call",
            began,
            ok,
            &plain,
            &err,
        );
        if Instant::now() >= deadline {
            panic!(
                "CANNOT MEASURE: within 60 s, {PERSON}'s answered reads never showed the second \
                 turn's last call; the last said:\n{plain}"
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    newest_page_after_two_cuts(&w, &room);
}

/// Interrupt two complete multipart prefixes, not greetings, probes or attachment handshakes.
/// The real daemon stays running; only this run's single CLI reader crosses the relay.
fn newest_page_after_two_cuts(w: &World, room: &str) {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use vox_core::cbor::Decoder;
    use vox_core::node::drive::SessionFilter;
    use vox_core::node::ipc::Request;

    fn packet(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
        let mut length = [0; 4];
        stream.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length > vox_core::node::ipc::MAX_FRAME {
            return Err(std::io::Error::other("relay frame exceeds the IPC bound"));
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body)?;
        Ok(body)
    }
    fn forward(stream: &mut UnixStream, body: &[u8]) -> std::io::Result<()> {
        stream.write_all(&(body.len() as u32).to_be_bytes())?;
        stream.write_all(body)
    }
    fn envelope(body: &[u8], fields: usize, tag: u64) -> bool {
        let mut d = Decoder::new(body);
        matches!((d.array(), d.uint()), (Ok(n), Ok(t)) if n == fields && t == tag)
    }

    struct Relay {
        stop: Arc<AtomicBool>,
        streams: Arc<Mutex<Vec<UnixStream>>>,
        worker: Option<std::thread::JoinHandle<()>>,
        socket: PathBuf,
        upstream: PathBuf,
    }
    impl Drop for Relay {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            for stream in self
                .streams
                .lock()
                .expect("APPARATUS: relay streams")
                .iter()
            {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            if let Some(worker) = self.worker.take() {
                worker.join().expect("APPARATUS: relay worker");
            }
            std::fs::remove_file(&self.socket).expect("APPARATUS: remove scratch relay socket");
            std::fs::rename(&self.upstream, &self.socket)
                .expect("APPARATUS: restore scratch daemon socket");
        }
    }
    let socket = w.data.join(".daemon/vox.sock");
    let upstream = socket.with_extension("upstream");
    std::fs::rename(&socket, &upstream).expect("APPARATUS: move scratch daemon socket");
    let listener = UnixListener::bind(&socket).expect("APPARATUS: bind Session relay");
    listener
        .set_nonblocking(true)
        .expect("APPARATUS: relay accept mode");
    let stop = Arc::new(AtomicBool::new(false));
    let streams = Arc::new(Mutex::new(Vec::new()));
    let cuts = Arc::new(AtomicUsize::new(0));
    let (stopped, sockets, interrupted, target) = (
        Arc::clone(&stop),
        Arc::clone(&streams),
        Arc::clone(&cuts),
        upstream.clone(),
    );
    let worker = std::thread::spawn(move || {
        let mut workers = Vec::new();
        while !stopped.load(Ordering::SeqCst) {
            let (mut down, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(e) => panic!("APPARATUS: relay accept: {e}"),
            };
            // Darwin inherits the listener's nonblocking mode on accepted sockets.
            down.set_nonblocking(false)
                .expect("APPARATUS: relay connection blocking mode");
            let mut up = UnixStream::connect(&target).expect("APPARATUS: relay upstream");
            let mut down_read = down.try_clone().expect("APPARATUS: relay reader");
            let mut up_write = up.try_clone().expect("APPARATUS: relay writer");
            {
                let mut all = sockets.lock().expect("APPARATUS: relay streams");
                all.push(down.try_clone().expect("APPARATUS: relay cleanup stream"));
                all.push(up.try_clone().expect("APPARATUS: relay cleanup stream"));
                if stopped.load(Ordering::SeqCst) {
                    let _ = down.shutdown(std::net::Shutdown::Both);
                    let _ = up.shutdown(std::net::Shutdown::Both);
                    break;
                }
            }
            let armed = Arc::new(AtomicBool::new(false));
            let prefix = Arc::new(AtomicBool::new(false));
            let (reading, received, count) = (
                Arc::clone(&armed),
                Arc::clone(&prefix),
                Arc::clone(&interrupted),
            );
            workers.push(std::thread::spawn(move || {
                while let Ok(body) = packet(&mut down_read) {
                    let newest = matches!(Request::from_bytes(&body),
                        Ok(Request::SessionPage { which: SessionFilter::Session(id), before: None, .. }
                            | Request::SessionPageWithGap { which: SessionFilter::Session(id), before: None, .. })
                        if id == SESSION);
                    if newest && count.load(Ordering::SeqCst) < 2 {
                        reading.store(true, Ordering::SeqCst);
                    }
                    // ReplyNext is sent only after the reader consumed the forwarded prefix.
                    if received.load(Ordering::SeqCst) && envelope(&body, 2, 5491) {
                        count.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                    if forward(&mut up_write, &body).is_err() { break; }
                }
                let _ = down_read.shutdown(std::net::Shutdown::Both);
                let _ = up_write.shutdown(std::net::Shutdown::Both);
            }));
            workers.push(std::thread::spawn(move || {
                while let Ok(body) = packet(&mut up) {
                    // The relay owns this socket: its greeting must name the actual peer PID,
                    // not the upstream daemon, or the CLI correctly refuses the apparatus.
                    let body = match vox_core::node::daemonipc::DaemonFrame::from_bytes(&body) {
                        Ok(vox_core::node::daemonipc::DaemonFrame::Hello {
                            protocol,
                            version,
                            attached,
                            ..
                        }) => vox_core::node::daemonipc::DaemonFrame::Hello {
                            protocol,
                            version,
                            pid: std::process::id(),
                            attached,
                        }
                        .to_bytes(),
                        _ => body,
                    };
                    if armed.load(Ordering::SeqCst) && envelope(&body, 4, 5490) {
                        // Publish before writing: the reader may immediately acknowledge it.
                        prefix.store(true, Ordering::SeqCst);
                    }
                    if forward(&mut down, &body).is_err() {
                        break;
                    }
                }
                let _ = up.shutdown(std::net::Shutdown::Both);
                let _ = down.shutdown(std::net::Shutdown::Both);
            }));
        }
        for worker in workers {
            worker.join().expect("APPARATUS: relay forwarding worker");
        }
    });
    let relay = Relay {
        stop,
        streams,
        worker: Some(worker),
        socket,
        upstream,
    };
    let (ok, shown, said) = w.vox(PERSON, &["room", "session", room, SESSION], None);
    let interrupted = cuts.load(Ordering::SeqCst);
    drop(relay);
    assert!(
        ok || interrupted == 0,
        "PRODUCT: reading the Session failed after {interrupted} interrupted live replies; command said: {shown}{said}"
    );
    assert_eq!(interrupted, 2, "APPARATUS: the relay did not interrupt exactly two consumed Session prefixes; command said: {shown}{said}");
    assert!(ok && shown.contains("echo follow-90"),
        "PRODUCT: reading the Session after two interrupted live replies must show its last call, not a connection failure; command said: {shown}{said}");
    println!("[proof] (5) after two interrupted live Session replies, the CLI read the last call");
}

/// A `vox room session` read that was not answered, judged (#1763): the exact refusal of a page
/// torn by moving activity, only after the client's whole patience, cannot measure; any other
/// refusal, or that one sooner, is the product's, quoted.
fn refused(what: &str, began: Instant, ok: bool, plain: &str, err: &str) {
    if ok {
        return;
    }
    let moving = format!(
        "vox: {}",
        vox_core::error::Error::StreamRefused(vox_core::node::ipc::SESSION_ACTIVITY_CHANGED)
    );
    let waited = began.elapsed();
    if err.lines().any(|line| line.trim() == moving)
        && waited >= vox_core::node::ipc::SESSION_PAGE_PATIENCE
    {
        panic!(
            "CANNOT MEASURE: `vox room session`, {what}, was refused as torn only after {waited:?} \
             of moving activity, past the client's patience:\n{plain}{err}"
        );
    }
    panic!(
        "PRODUCT: `vox room session`, {what}, must be answered, not refused; it said:\n{plain}{err}"
    );
}

// ---- driving through tmux (ADR-029 DR-1, DR-5; #544's Claude Code adapter) ---------------------

/// A scratch tmux server for this run: its own socket under the run root, never the operator's.
/// Its panes run `/bin/sh` with the agent node's environment, as a person's terminal would, and
/// a stand-in for Claude Code is started in a pane by typing its command, so the shell stays when
/// it exits.
struct Tmux {
    bin: String,
    socket: PathBuf,
    env: Vec<(String, String)>,
}

impl Tmux {
    fn new(w: &World, room: &str, name: &str) -> Self {
        let bin = [
            "/opt/homebrew/bin/tmux",
            "/usr/local/bin/tmux",
            "/usr/bin/tmux",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .unwrap_or_else(|| panic!("APPARATUS, CANNOT MEASURE: no tmux on this machine"))
        .to_owned();
        let tmux_dir = Path::new(&bin)
            .parent()
            .map(|d| d.display().to_string())
            .unwrap_or_default();
        let env = vec![
            ("PATH".into(), format!("{tmux_dir}:/usr/bin:/bin")),
            ("HOME".into(), w.root.join("home").display().to_string()),
            ("VOX_PROXY".into(), "127.0.0.1:0".into()),
            ("VOX_DATA_DIR".into(), w.data.display().to_string()),
            ("VOX_CONFIG_DIR".into(), w.cfg.display().to_string()),
            ("VOX_IDENTITY_PASSPHRASE".into(), format!("pass of {AGENT}")),
            ("VOX_NODE".into(), AGENT.into()),
            ("VOX_LISTEN".into(), "127.0.0.1:0".into()),
            ("VOX_ROOM_ID".into(), room.into()),
            ("CLAUDE_CODE_ENTRYPOINT".into(), "cli".into()),
            ("LANG".into(), "en_US.UTF-8".into()),
            ("TERM".into(), "xterm-256color".into()),
        ];
        let t = Self {
            bin,
            socket: w.root.join(format!("{name}.sock")),
            env,
        };
        let out = t
            .cmd(&["new-session", "-d", "-x", "120", "-y", "30", "/bin/sh"])
            .output()
            .unwrap_or_else(|e| panic!("APPARATUS: cannot start tmux: {e}"));
        assert!(
            out.status.success(),
            "APPARATUS: the scratch tmux server did not start: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        t
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(&self.bin);
        c.env_clear()
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .arg("-S")
            .arg(&self.socket)
            .arg("-f")
            .arg("/dev/null")
            .args(args);
        c
    }

    fn run(&self, args: &[&str]) -> String {
        let out = self
            .cmd(args)
            .output()
            .unwrap_or_else(|e| panic!("APPARATUS: tmux {args:?}: {e}"));
        assert!(
            out.status.success(),
            "APPARATUS: tmux {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// A new window running a shell; its pane id.
    fn pane(&self) -> String {
        self.run(&["new-window", "-P", "-F", "#{pane_id}", "/bin/sh"])
    }

    fn type_line(&self, pane: &str, line: &str) {
        self.run(&["send-keys", "-t", pane, "-l", line]);
        self.run(&["send-keys", "-t", pane, "Enter"]);
    }

    fn screen(&self, pane: &str) -> String {
        self.run(&["capture-pane", "-p", "-t", pane])
    }
}

impl Drop for Tmux {
    fn drop(&mut self) {
        let _ = self.cmd(&["kill-server"]).output();
    }
}

/// One stand-in Claude Code, started in `pane` (through `wrapper`, a shell script, when given):
/// what it was given, and how to make it run its session's hook.
struct StandIn {
    log: PathBuf,
    control: PathBuf,
    dir: PathBuf,
    hooks: std::cell::Cell<u32>,
}

impl StandIn {
    fn start(w: &World, t: &Tmux, pane: &str, room: &str, name: &str, wrapper: bool) -> Self {
        let dir = w.root.join(name);
        std::fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make {dir:?}: {e}"));
        let s = Self {
            log: dir.join("log"),
            control: dir.join("control"),
            dir,
            hooks: std::cell::Cell::new(0),
        };
        let hook = serde_json::json!([VOX, "agent", "hook", "--node", AGENT, "--room", room]);
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/claude_pane_standin.py"
        );
        let run = format!(
            "python3 {script} --log {} --control {} --hook '{hook}'",
            s.log.display(),
            s.control.display()
        );
        let line = if wrapper {
            // A wrapper that is not exec'd: Claude Code started through a script, an `npx`, a
            // version shim. The stand-in is then the pane's grandchild.
            let w = s.dir.join("wrapper.sh");
            std::fs::write(&w, format!("#!/bin/sh\n{run}\nexit $?\n"))
                .unwrap_or_else(|e| panic!("APPARATUS: cannot write the wrapper: {e}"));
            format!("/bin/sh {}", w.display())
        } else {
            run
        };
        t.type_line(pane, &line);
        let t0 = Instant::now();
        while !s.said().contains("\"started\"") {
            assert!(
                t0.elapsed() < Duration::from_secs(15),
                "APPARATUS: the stand-in did not start in pane {pane}: {}",
                t.screen(pane)
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        s.log_tmux(name);
        s
    }

    /// Print the tmux variables the stand-in, and so every hook it runs, holds.
    fn log_tmux(&self, name: &str) {
        let started = self
            .said()
            .lines()
            .find_map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).ok()?;
                v.get("started")?;
                Some(v)
            })
            .unwrap_or_default();
        println!(
            "[proof] stand-in {name}: its hooks hold TMUX={:?} TMUX_PANE={:?}",
            started["TMUX"].as_str().unwrap_or_default(),
            started["TMUX_PANE"].as_str().unwrap_or_default()
        );
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Run the session's hook for `event`, as the stand-in's child, and wait for it to finish.
    fn hook(&self, event: &serde_json::Value) {
        self.hook_as("hook", event);
    }

    /// Run the session's hook for `event` through another process between the stand-in and the
    /// hook (a tool or script the session runs), so the hook's parent is not the harness.
    fn hook_via_another(&self, event: &serde_json::Value) {
        self.hook_as("hookvia", event);
    }

    /// The stand-in's own process id, as it recorded it.
    fn pid(&self) -> u32 {
        self.said()
            .lines()
            .find_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()?["started"].as_u64())
            .and_then(|p| u32::try_from(p).ok())
            .unwrap_or_else(|| panic!("APPARATUS: the stand-in recorded no process id"))
    }

    /// A stand-in started by this proof itself, outside every pane, with `env` (as a process
    /// that inherited a pane's `$TMUX` and `$TMUX_PANE` would have them).
    fn start_outside(w: &World, room: &str, name: &str, env: &[(String, String)]) -> (Self, Child) {
        let dir = w.root.join(name);
        std::fs::create_dir_all(&dir)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot make {dir:?}: {e}"));
        let s = Self {
            log: dir.join("log"),
            control: dir.join("control"),
            dir,
            hooks: std::cell::Cell::new(0),
        };
        let hook = serde_json::json!([VOX, "agent", "hook", "--node", AGENT, "--room", room]);
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/claude_pane_standin.py"
        );
        let child = Command::new("python3")
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .args([script, "--log"])
            .arg(&s.log)
            .arg("--control")
            .arg(&s.control)
            .args(["--hook", &hook.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("APPARATUS: cannot start the stand-in: {e}"));
        let t0 = Instant::now();
        while !s.said().contains("\"started\"") {
            assert!(
                t0.elapsed() < Duration::from_secs(15),
                "APPARATUS: the stand-in did not start outside the panes"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        s.log_tmux(name);
        (s, child)
    }

    fn hook_as(&self, how: &str, event: &serde_json::Value) {
        let n = self.hooks.get() + 1;
        self.hooks.set(n);
        let file = self.dir.join(format!("event-{n}.json"));
        std::fs::write(&file, event.to_string())
            .unwrap_or_else(|e| panic!("APPARATUS: cannot write a hook event: {e}"));
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.control)
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        writeln!(f, "{how} {}", file.display())
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        let needle = format!("\"hook\": \"event-{n}.json\"");
        let t0 = Instant::now();
        while !self.said().contains(&needle) {
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "APPARATUS: the stand-in's hook {n} did not finish within 20 s"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Write one line to the stand-in's control: `ask` puts up a permission prompt, `unask` takes
    /// it down.
    fn control(&self, line: &str) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.control)
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        writeln!(f, "{line}").unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        std::thread::sleep(Duration::from_millis(300));
    }

    fn exit(&self) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.control)
            .unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        writeln!(f, "exit").unwrap_or_else(|e| panic!("APPARATUS: the stand-in's control: {e}"));
        let t0 = Instant::now();
        while !self.said().contains("\"exited\"") {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "APPARATUS: the stand-in did not exit"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    /// Whether the stand-in was given `entry` (one JSON line it recorded) within `wait`.
    fn got(&self, entry: &serde_json::Value, wait: Duration) -> bool {
        let line = entry.to_string().replace(':', ": ").replace(',', ", ");
        let t0 = Instant::now();
        loop {
            if self.said().lines().any(|l| l == line) {
                return true;
            }
            if t0.elapsed() >= wait {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn occurrence(w: &World, room: &str, session: &str, reference: &str) -> String {
    let (ok, out, err) = w.vox(AGENT, &["room", "session", room, session, "--json"], None);
    assert!(
        ok,
        "PRODUCT: reading the displayed request occurrence failed: {out}{err}"
    );
    out.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|row| {
            matches!(row["kind"].as_str(), Some("approval" | "question")) && row["ref"] == reference
        })
        .last()
        .and_then(|row| row["occurrence"].as_str().map(str::to_owned))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!("PRODUCT: the displayed request {reference} has no occurrence: {out}")
        })
}

/// `vox room session ROOM SESSION <act...>` as the person, the driver: (succeeded, what it said).
fn drive(w: &World, room: &str, session: &str, act: &[&str]) -> (bool, String) {
    let mut args = vec!["room", "session", room, session];
    args.extend_from_slice(act);
    let (ok, out, err) = w.vox(PERSON, &args, None);
    (ok, format!("{out}{err}").trim().to_owned())
}

/// A prompt event for `session`, as the stand-in's hook gets it: registers it, binds its pane and
/// opens its Session.
fn prompt(w: &World, session: &str) -> serde_json::Value {
    let work = w.root.join("work");
    let t = work.join(format!("{session}.jsonl"));
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&t);
    with(
        base_for(session, "UserPromptSubmit", &work, &t),
        serde_json::json!({ "prompt": "hello", "prompt_id": "p" }),
    )
}

fn event(w: &World, session: &str, name: &str, extra: serde_json::Value) -> serde_json::Value {
    let work = w.root.join("work");
    let t = work.join(format!("{session}.jsonl"));
    with(base_for(session, name, &work, &t), extra)
}

/// Wait until `session`'s Session is listed in the room, as the driver sees it.
fn session_listed(w: &World, room: &str, session: &str) {
    let t0 = Instant::now();
    loop {
        let (_, out, _) = w.vox(PERSON, &["room", "sessions", room, "--json"], None);
        if out.contains(session) {
            return;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "APPARATUS (staging): within 60 s, {PERSON} never saw Session {session} listed: {out}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

const S1: &str = "11111111-aaaa-4000-8000-000000000001";
const S2: &str = "22222222-bbbb-4000-8000-000000000002";
const S3: &str = "33333333-cccc-4000-8000-000000000003";
const S4: &str = "44444444-dddd-4000-8000-000000000004";
const S5: &str = "55555555-eeee-4000-8000-000000000005";
const S6: &str = "66666666-ffff-4000-8000-000000000006";
const S8: &str = "88888888-1111-4000-8000-000000000008";

/// ADR-029 DR-1, DR-5 — **input reaches exactly the session it is for, or is refused with why.**
///
/// A driver (`person`, trusted by `claude-a` with drive) drives Claude Code sessions in panes of a
/// scratch tmux server with `vox room session … --say/--interrupt/--stop/--slash`; each pane holds
/// a stand-in that records the keys it gets and runs the session's hook as its child, as Claude
/// Code does. One arm per case the pane↔session mapping must settle (the mapping note, approved
/// 2026-10-06):
///
/// 1. two sessions in one server: each one's text, Esc, Ctrl-C and slash command reach only its
///    own pane;
///    1b. a slash command with an argument (`/rename frogs`) reaches the pane whole and the
///    Session says it whole; the name Claude Code then writes into the transcript, with no hook
///    run (a `/rename` runs none), renames the Session within 15 s;
///    1c. while the session asks for permission in its terminal (its input box replaced by the
///    prompt), `--say "1"` and `--slash` are refused, saying it is asking something, and the prompt
///    gets no key; once the prompt is gone, `--say` reaches the session; a prompt that comes up as
///    the keys arrive gets no Enter, and the driver is told the keys may have reached it;
/// 2. a sub-agent's hook leaves its session's binding as it was;
/// 3. a session started through a wrapper (a shell script, not exec'd) is still bound;
/// 4. the pane swapped with another and moved to a new window: input follows the pane;
/// 5. a second server whose pane is also %0: each session reaches its own server;
/// 6. `$TMUX`/`$TMUX_PANE` naming a pane the harness does not run in (as ssh forwarding or an
///    inherited environment gives): refused;
/// 7. the session exited, its pane back at the shell: refused, and the shell got nothing;
/// 8. a new session in the same process and pane (`/clear`): the old one is refused;
/// 9. the same session resumed in another pane: input goes to the new pane;
/// 10. a session first seen by a tool hook (no prompt yet): bound; one never seen: refused;
/// 11. a file a driver sends into a session (`--file`, #546) lands, and the session's terminal
///     is told its path ("person sent you a file: <path> — <note>"), the file there byte for byte.
/// 12. a hook started inside a pane by a process other than the harness (a tool the session ran,
///     a test beneath a person's pane): the pane is not proven, and nothing is typed into it.
///
/// **Which side a red is on.** What `vox room session` printed, or what a stand-in got or did not
/// get, is `PRODUCT:`. A tmux server, stand-in or event this proof could not stage is
/// `APPARATUS:`.
///
/// **Mutations, one per check that can fail on its own:** the injector types into the first pane
/// of the server (arm 1); the session's process must be the hook's own parent (arm 3); the
/// pane is recorded by its position, not its id (arm 4); the slash line said by its command alone,
/// or the transcript not read for a name (arm 1b, `…--reads2--v043-rename-*` mutants); an input box that cannot be found taken
/// for one that took the text (arm 1c); one session per pane ignores the server
/// (arm 5); the hook's ancestry not required to reach the pane (arm 6); the session's process not
/// checked at the send (arm 7); one session per pane not kept (arm 8); a later hook not rebinding
/// (arm 9); a tool hook not registering (arm 10); the session not told where its file landed
/// (arm 11); the hook's parent not required to be the harness (arm 12).
#[test]
#[ignore = "real binary; run in release"]
fn a_driver_reaches_exactly_the_session_it_names_or_is_told_why() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();
    let t = Tmux::new(&w, &room, "t1");

    // ---- 1. two sessions in one server ----
    let p1 = t.pane();
    let p2 = t.pane();
    let a = StandIn::start(&w, &t, &p1, &room, "a", false);
    // **The stand-in is the harness here** (the lead's binding rule, 2026-10-07: a hook's parent
    // must be the harness, known by its executable's path from the kernel). The daemon's
    // `harnesses` file names the stand-in's executable, as it names a Claude Code installed
    // somewhere other than its native install; nothing else changes.
    // Read from the kernel, as the daemon reads it: no `lsof`, which a sandbox may refuse to run.
    #[cfg(target_os = "macos")]
    let exe = i32::try_from(a.pid())
        .ok()
        .and_then(|pid| libproc::proc_pid::pidpath(pid).ok());
    #[cfg(not(target_os = "macos"))]
    let exe = std::fs::read_link(format!("/proc/{}/exe", a.pid()))
        .ok()
        .map(|p| p.display().to_string());
    let exe = exe
        .unwrap_or_else(|| panic!("APPARATUS: the kernel did not give the stand-in's executable"));
    std::fs::create_dir_all(&w.cfg)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make the config dir: {e}"));
    std::fs::write(w.cfg.join("harnesses"), format!("{exe}\n"))
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write the harnesses file: {e}"));
    println!("[proof] the harness the daemon recognises: {exe}");
    let b = StandIn::start(&w, &t, &p2, &room, "b", false);
    a.hook(&prompt(&w, S1));
    b.hook(&prompt(&w, S2));
    session_listed(&w, &room, S1);
    session_listed(&w, &room, S2);
    for (s, mine, other, text) in [(S1, &a, &b, "for one"), (S2, &b, &a, "for two")] {
        let (ok, said) = drive(&w, &room, s, &["--say", text]);
        println!("[proof] 1. --say {text:?} to {s}: {said}");
        let typed = serde_json::json!({ "typed": text });
        assert!(
            ok && mine.got(&typed, Duration::from_secs(10)),
            "PRODUCT: arm 1: {text:?} must reach {s}'s pane; vox said {said:?}"
        );
        assert!(
            !other.got(&typed, Duration::from_millis(500)),
            "PRODUCT: arm 1: {text:?}, sent to {s}, reached the other session's pane"
        );
    }
    for (act, got) in [
        (vec!["--interrupt"], serde_json::json!({ "key": "Escape" })),
        (vec!["--stop"], serde_json::json!({ "key": "C-c" })),
        (
            vec!["--slash", "/compact"],
            serde_json::json!({ "typed": "/compact" }),
        ),
    ] {
        let (ok, said) = drive(&w, &room, S1, &act);
        println!("[proof] 1. {act:?} to {S1}: {said}");
        assert!(
            ok && a.got(&got, Duration::from_secs(10)) && !b.got(&got, Duration::from_millis(300)),
            "PRODUCT: arm 1: {act:?} must reach {S1}'s pane alone; vox said {said:?}"
        );
    }

    // ---- 1b. a slash command with its argument arrives whole, and is said whole; the name the
    // harness gives it after (a `/rename`, which runs no hook) renames the Session (v0.4.3) ----
    let (ok, said) = drive(&w, &room, S1, &["--slash", "/rename frogs"]);
    println!("[proof] 1b. --slash \"/rename frogs\" to {S1}: {said}");
    assert!(
        ok && a.got(
            &serde_json::json!({ "typed": "/rename frogs" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 1b: \"/rename frogs\" must reach {S1}'s pane whole; vox said {said:?}"
    );
    let t0 = Instant::now();
    let mut read = String::new();
    while t0.elapsed() < Duration::from_secs(30) && !read.contains("/rename frogs sent by") {
        read = w.vox(PERSON, &["room", "session", &room, S1], None).1;
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(
        read.contains("/rename frogs sent by"),
        "PRODUCT: arm 1b: {S1}'s Session must say the slash command as sent, \"/rename frogs sent \
         by …\"; `vox room session` says: {}",
        read.lines().rev().take(6).collect::<Vec<_>>().join(" | ")
    );
    // Claude Code writes the new name into the session's transcript and runs no hook: the stand-in
    // does the same, appending the line Claude Code 2.1.29x writes.
    {
        use std::io::Write as _;
        let t = w.root.join("work").join(format!("{S1}.jsonl"));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&t)
            .unwrap_or_else(|e| panic!("APPARATUS: cannot open {S1}'s transcript: {e}"));
        // Claude Code's own title first (what an earlier "cc rename frogs" made it, as the
        // decider's session had), then the name the person set: the person's must win, exactly.
        for line in [
            serde_json::json!({ "type": "ai-title", "aiTitle": "Frogs rename", "sessionId": S1 }),
            serde_json::json!({ "type": "custom-title", "customTitle": "frogs", "sessionId": S1 }),
        ] {
            writeln!(f, "{line}")
                .unwrap_or_else(|e| panic!("APPARATUS: cannot write {S1}'s transcript: {e}"));
        }
    }
    let t0 = Instant::now();
    let mut named = String::new();
    let renamed = loop {
        let (_, out, _) = w.vox(PERSON, &["room", "sessions", &room, "--json"], None);
        named = out
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| v["session"].as_str() == Some(S1) || v["id"].as_str() == Some(S1))
            .map(|v| v["name"].to_string())
            .unwrap_or(named);
        if named == "\"frogs\"" {
            break true;
        }
        if t0.elapsed() > Duration::from_secs(15) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    assert!(
        renamed,
        "PRODUCT: arm 1b: renamed \"frogs\" by its person in its transcript, after Claude Code's own \
         title \"Frogs rename\" and with no hook run, {S1}'s Session must be called exactly \
         \"frogs\" within 15 s; `vox room sessions --json` says its name is {named}"
    );
    println!("[proof] 1b. \"/rename frogs\" arrived whole and is said whole; the transcript's rename named the Session \"frogs\" with no hook run");

    // ---- 1c. Claude Code asking a question in its terminal: nothing typed answers it ----
    a.control("ask");
    let asked = Instant::now();
    while !t.screen(&p1).contains("Do you want to proceed?") {
        assert!(
            asked.elapsed() < Duration::from_secs(10),
            "APPARATUS: arm 1c: the stand-in's permission prompt did not show in {p1}: {}",
            t.screen(&p1)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    for act in [vec!["--say", "1"], vec!["--slash", "/compact"]] {
        let (ok, said) = drive(&w, &room, S1, &act);
        println!("[proof] 1c. {act:?} to {S1} while it asks for permission: {said}");
        let answered = a.said().lines().any(|l| l.contains("\"answered\""));
        assert!(
            !ok && said.contains("asking something in its terminal") && !answered,
            "PRODUCT: arm 1c: while {S1} asks for permission in its terminal, {act:?} must be \
             refused with why and type nothing (typed keys answer the prompt); vox said {said:?}, \
             and the prompt got: {:?}",
            a.said()
                .lines()
                .filter(|l| l.contains("\"answered\""))
                .collect::<Vec<_>>()
        );
    }
    a.control("unask");
    let (ok, said) = drive(&w, &room, S1, &["--say", "after the question"]);
    println!("[proof] 1c. --say to {S1} once the prompt is gone: {said}");
    assert!(
        ok && a.got(
            &serde_json::json!({ "typed": "after the question" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 1c: once {S1}'s prompt is gone, --say must reach it; vox said {said:?}"
    );
    // A prompt that comes up as the keys arrive (the window between Vox's look and its keys):
    // Enter is never pressed into it, and Vox says the keys may have reached it.
    a.control("ask-on-key");
    let (ok, said) = drive(&w, &room, S1, &["--say", "raced by a prompt"]);
    println!("[proof] 1c. --say to {S1} as a prompt comes up: {said}");
    let enter = a.said().lines().any(|l| l == r#"{"answered": "\r"}"#);
    assert!(
        !ok && said.contains("came up in Claude Code's terminal as Vox typed") && !enter,
        "PRODUCT: arm 1c: a prompt that came up as Vox typed must get no Enter, and the driver \
         must be told the keys may have reached it; vox said {said:?}, Enter reached the prompt: \
         {enter}"
    );
    a.control("unask");

    // ---- 2. a sub-agent's hook keeps its session's binding ----
    a.hook(&event(
        &w,
        S1,
        "PreToolUse",
        serde_json::json!({ "tool_name": "Read", "tool_input": { "file_path": "x" },
            "tool_use_id": "toolu_sub", "agent_id": "ag-1", "agent_type": "explore" }),
    ));
    let (ok, said) = drive(&w, &room, S1, &["--say", "after the sub-agent"]);
    assert!(
        ok && a.got(
            &serde_json::json!({ "typed": "after the sub-agent" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 2: a sub-agent's hook must leave {S1} bound to its pane; vox said {said:?}"
    );

    // ---- 3. a session started through a wrapper ----
    let p3 = t.pane();
    let c = StandIn::start(&w, &t, &p3, &room, "c", true);
    c.hook(&prompt(&w, S3));
    session_listed(&w, &room, S3);
    let (ok, said) = drive(&w, &room, S3, &["--say", "through the wrapper"]);
    println!("[proof] 3. --say to {S3}, started through a wrapper: {said}");
    assert!(
        ok && c.got(
            &serde_json::json!({ "typed": "through the wrapper" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 3: a session started through a wrapper must be driven in its pane; vox said \
         {said:?}"
    );

    // ---- 4. panes swapped and moved: input follows the pane ----
    t.run(&["swap-pane", "-s", &p1, "-t", &p2]);
    t.run(&["break-pane", "-d", "-s", &p1]);
    let (ok, said) = drive(&w, &room, S1, &["--say", "after the move"]);
    println!("[proof] 4. --say to {S1} after its pane was swapped and moved: {said}");
    assert!(
        ok && a.got(
            &serde_json::json!({ "typed": "after the move" }),
            Duration::from_secs(10)
        ) && !b.got(
            &serde_json::json!({ "typed": "after the move" }),
            Duration::from_millis(300)
        ),
        "PRODUCT: arm 4: after its pane was swapped and moved, {S1}'s input must follow its pane; \
         vox said {said:?}"
    );

    // ---- 5. a second server, whose pane is also %0 ----
    // Server one's own %0 holds a session too, so the two %0s are each bound.
    let first = t.run(&["display-message", "-p", "-t", ":0.0", "#{pane_id}"]);
    let g = StandIn::start(&w, &t, &first, &room, "g", false);
    g.hook(&prompt(&w, S8));
    let t2 = Tmux::new(&w, &room, "t2");
    let q0 = t2.run(&["display-message", "-p", "-t", ":0.0", "#{pane_id}"]);
    let d = StandIn::start(&w, &t2, &q0, &room, "d", false);
    d.hook(&prompt(&w, S4));
    session_listed(&w, &room, S8);
    session_listed(&w, &room, S4);
    println!("[proof] 5. server t1's first pane {first}, server t2's {q0}");
    for (s, mine, other, text) in [(S4, &d, &g, "to server two"), (S8, &g, &d, "to server one")] {
        let (ok, said) = drive(&w, &room, s, &["--say", text]);
        println!("[proof] 5. --say {text:?} to {s}: {said}");
        assert!(
            ok && mine.got(&serde_json::json!({ "typed": text }), Duration::from_secs(10))
                && !other.got(&serde_json::json!({ "typed": text }), Duration::from_millis(300)),
            "PRODUCT: arm 5: with two servers' %0 each bound, {text:?} must reach {s}'s own server \
             alone; vox said {said:?}"
        );
    }

    // ---- 6. $TMUX_PANE naming a pane the harness does not run in ----
    // A harness started outside every pane that inherited a pane's variables (as ssh forwarding,
    // or a process started from a pane, would give them): its hook is the harness's own, but the
    // harness is not beneath the pane.
    let mut env = t.env.clone();
    env.push(("TMUX".into(), format!("{},1,0", t.socket.display())));
    env.push(("TMUX_PANE".into(), p2.clone()));
    let (out, mut outside) = StandIn::start_outside(&w, &room, "out", &env);
    out.hook(&prompt(&w, S5));
    let _ = outside.kill();
    let _ = outside.wait();
    session_listed(&w, &room, S5);
    let (ok, said) = drive(&w, &room, S5, &["--say", "not for this pane"]);
    println!("[proof] 6. --say to {S5}, whose $TMUX_PANE names {p2} it is not in: {said}");
    assert!(
        !ok && said.contains("does not run under tmux pane")
            && !b.got(
                &serde_json::json!({ "typed": "not for this pane" }),
                Duration::from_millis(500)
            ),
        "PRODUCT: arm 6: a session whose $TMUX_PANE names a pane its harness does not run in \
         must be refused with why, and that pane must get nothing; vox said {said:?}"
    );

    // ---- 7. the session exited, the pane back at its shell ----
    c.exit();
    let (ok, said) = drive(&w, &room, S3, &["--say", "echo LEAKED-INTO-SHELL"]);
    println!("[proof] 7. --say to {S3} after it exited: {said}");
    std::thread::sleep(Duration::from_millis(500));
    let shell = t.screen(&p3);
    assert!(
        !ok && said.contains("no longer running") && !shell.contains("LEAKED-INTO-SHELL"),
        "PRODUCT: arm 7: a session that exited must be refused, saying so, and its pane's shell \
         must get nothing; vox said {said:?}; the pane shows:\n{shell}"
    );

    // ---- 8. a new session in the same process and pane (`/clear`) ----
    b.hook(&prompt(&w, S6));
    session_listed(&w, &room, S6);
    let (ok, said) = drive(&w, &room, S2, &["--say", "to the cleared session"]);
    println!("[proof] 8. --say to {S2} after {S6} started in its pane and process: {said}");
    assert!(
        !ok && said.contains("now runs another session")
            && !b.got(
                &serde_json::json!({ "typed": "to the cleared session" }),
                Duration::from_millis(500)
            ),
        "PRODUCT: arm 8: after a new session took its pane, {S2} must be refused with why; vox \
         said {said:?}"
    );
    let (ok, said) = drive(&w, &room, S6, &["--say", "to the new session"]);
    assert!(
        ok && b.got(
            &serde_json::json!({ "typed": "to the new session" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 8: the new session {S6} must be driven in the pane; vox said {said:?}"
    );

    // ---- 9. the same session resumed in another pane ----
    a.exit();
    let p4 = t.pane();
    let e = StandIn::start(&w, &t, &p4, &room, "e", false);
    e.hook(&event(
        &w,
        S1,
        "SessionStart",
        serde_json::json!({ "source": "resume" }),
    ));
    let (ok, said) = drive(&w, &room, S1, &["--say", "after the resume"]);
    println!("[proof] 9. --say to {S1} resumed in {p4}: {said}");
    assert!(
        ok && e.got(
            &serde_json::json!({ "typed": "after the resume" }),
            Duration::from_secs(10)
        ),
        "PRODUCT: arm 9: {S1}, resumed in another pane, must be driven there; vox said {said:?}"
    );

    // ---- 10. first seen by a tool hook; never seen ----
    let never = "77777777-0000-4000-8000-000000000007";
    let (ok, said) = drive(&w, &room, never, &["--say", "to no one"]);
    println!("[proof] 10. --say to a session never seen: {said}");
    assert!(
        !ok,
        "PRODUCT: arm 10: a session Vox has never seen must be refused; vox said {said:?}"
    );
    let p5 = t.pane();
    let f = StandIn::start(&w, &t, &p5, &room, "f", false);
    let s7 = "77777777-1111-4000-8000-000000000007";
    f.hook(&event(
        &w,
        s7,
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": { "command": "ls" }, "tool_use_id": "toolu_first" }),
    ));
    // The Session opens as the daemon takes the hook; until it is listed, a drive is refused.
    let t0 = Instant::now();
    let (ok, said) = loop {
        let (ok, said) = drive(&w, &room, s7, &["--say", "after a tool hook"]);
        if ok || t0.elapsed() > Duration::from_secs(60) {
            break (ok, said);
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    println!("[proof] 10. --say to {s7}, first seen by a tool hook: {said}");
    assert!(
        ok && f.got(&serde_json::json!({ "typed": "after a tool hook" }), Duration::from_secs(10)),
        "PRODUCT: arm 10: a session first seen by a tool hook must be bound by it; vox said {said:?}"
    );

    // ---- 11. a file sent into the session: it lands, and the session is told where (#546) ----
    let sent = w.root.join("for-s1.txt");
    let bytes = "a file for session one\n".repeat(64);
    std::fs::write(&sent, &bytes)
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write the file: {e}"));
    let sent_s = sent.display().to_string();
    let (ok, said) = drive(&w, &room, S1, &["--file", &sent_s, "--note", "for you"]);
    println!("[proof] 11. --file to {S1}: {said}");
    assert!(
        ok,
        "PRODUCT: arm 11: the file must be taken for {S1}; vox said {said:?}"
    );
    let t0 = Instant::now();
    let told = loop {
        let line = e.said().lines().find_map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()?
                .get("typed")?
                .as_str()
                .filter(|t| t.starts_with("person sent you a file: ") && t.ends_with(" — for you"))
                .map(str::to_owned)
        });
        if let Some(line) = line {
            break Some(line);
        }
        if t0.elapsed() > Duration::from_secs(60) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    println!("[proof] 11. {S1}'s pane was told: {told:?}");
    let Some(told) = told else {
        panic!(
            "PRODUCT: arm 11: within 60 s, {S1}'s terminal must be told the file's path \
             (\"person sent you a file: <path> — for you\"); its pane got:\n{}",
            e.said()
        )
    };
    let path = told
        .trim_start_matches("person sent you a file: ")
        .trim_end_matches(" — for you");
    let landed = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        landed == bytes,
        "PRODUCT: arm 11: the path {S1} was told ({path}) must hold the file sent, byte for byte; \
         it holds {} bytes of {}",
        landed.len(),
        bytes.len()
    );
    // The driver reads what came of it on the drive's own line: taken, then landed and told
    // (the results paired with the drive by its tag).
    let t0 = Instant::now();
    let shown = loop {
        let (_, plain, _) = w.vox(PERSON, &["room", "session", &room, S1], None);
        let line = plain
            .lines()
            .find(|l| l.starts_with("file sent in by you: for-s1.txt ("))
            .map(str::to_owned);
        if let Some(l) = line.filter(|l| l.contains("and the session was told")) {
            break l;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "PRODUCT: arm 11: within 60 s, the driver's Session must show the file sent in and \
             what came of it on one line (\"file sent in by you: for-s1.txt (…) — accepted, \
             pulling … — landed …, and the session was told\"); it showed:\n{plain}"
        );
        std::thread::sleep(Duration::from_millis(300));
    };
    println!("[proof] 11. the driver's Session: {shown}");
    assert!(
        shown.contains(" — accepted, pulling 1472 bytes"),
        "PRODUCT: arm 11: the file's line must carry the first result, \"accepted, pulling 1472 \
         bytes\", before the landing; it read {shown:?}"
    );

    // ---- 12. a hook started inside a pane by something other than the harness ----
    // The stand-in (the harness) runs a tool, and the tool starts the hook: as a test or a script
    // run beneath a person's real pane would. Its pane is never proven, under any session id.
    let p6 = t.pane();
    let h = StandIn::start(&w, &t, &p6, &room, "h", false);
    let s9 = "99999999-0000-4000-8000-000000000009";
    h.hook_via_another(&prompt(&w, s9));
    session_listed(&w, &room, s9);
    let (ok, said) = drive(&w, &room, s9, &["--say", "from a stranger"]);
    println!("[proof] 12. --say to {s9}, whose hook a tool in the pane started: {said}");
    assert!(
        !ok && said.contains("was not started by Claude Code itself")
            && !h.got(
                &serde_json::json!({ "typed": "from a stranger" }),
                Duration::from_millis(500)
            ),
        "PRODUCT: arm 12: a pane named by a hook the harness did not start itself must not be \
         proven, and nothing may be typed into it; vox said {said:?}"
    );
    // The tool ends with the stand-in.
    h.exit();
}

/// The ref a waiting request's line says to answer it with: the word after `flag` on the
/// "waiting:" line under the line holding `line`.
fn waiting_ref(plain: &str, line: &str, flag: &str) -> Option<String> {
    let lines: Vec<&str> = plain.lines().collect();
    let at = lines.iter().position(|l| l.contains(line))?;
    let next = lines.get(at + 1)?.trim();
    // The command a person would run, whole: `vox room session ROOM SESSION --approve <ref>`.
    let rest = next
        .strip_prefix("waiting: vox room session ")?
        .split(flag)
        .nth(1)?;
    Some(
        rest.split(|c: char| c.is_whitespace() || c == ',')
            .next()?
            .to_owned(),
    )
}

/// ADR-029 DR-3, DR-4 (#545) — **an approval or a question is answered from either side, and the
/// harness's own record says which answer took effect.**
///
/// The stand-in harness keeps Claude Code's rule, read from 2.1.292 and seen live: its prompt and
/// the `PermissionRequest` hook are open together, the first to answer claims the request, and the
/// transcript records the outcome (a `tool_result`, an error for a rejection, carrying the
/// rejection's text). `person`, with drive, answers with `vox room session … --approve/--reject/
/// --answer` and reads the Session.
///
/// 1. approved in the Session first: the hook gives Claude Code the approval; the Session reads
///    "approved here";
/// 2. rejected in the Session, with a reason: the hook gives the rejection with that reason; the
///    Session reads "rejected here";
/// 3. a question answered in the Session: the hook gives the answers with the question's input;
///    the Session reads "answered here: Blue";
/// 4. the race: the terminal claims a rejection, then the Session's approval reaches the hook
///    before the harness has recorded the rejection. Exactly one takes effect, the terminal's: the
///    Session reads "answered in the terminal: rejected", and an answer after the record is
///    refused, saying it was answered at the terminal.
/// 5. approved from the Session's own node: `claude-a`, the node the session runs on, approves
///    with `vox room session` as its operator (ADR-029 SC-2), trusting nobody but `person`. The
///    hook gives the approval; once the harness records it, `claude-a` (what the app reads) reads
///    "approved here" and `person` "answered in Vox by claude-a: approved", with no request waiting
///    on either. Before that, an own-node rejection larger than the node's 256 KiB frame is said
///    as not sent, with that bound, and the request still waits (#1747).
/// 6. a file sent in from the Session's own node: it lands whole on that node, where the Session
///    says (no tunnel runs from a node to itself, so it is copied from the share).
/// 7. another node on the same daemon, through the own-node path: the test, as an attacker
///    (apparatus), writes the own-node drive request (`OwnDrive`) for `claude-a`'s Session on
///    `person`'s own connection to the daemon. It is refused, and the hook is still waiting
///    3 s later: that path drives only the attached node's own Sessions.
/// 8. renamed mid-session (`/rename`, which Claude Code writes into the transcript as a
///    `custom-title` line): at the session's next hook event, which posts no message to the room,
///    its Session reads the new name in `vox room sessions` (ADR-029 MD-1).
///
/// **Mutations that must turn it red** (#545's own): the request closed when the Session's answer
/// is sent → arm 4 reads "approved here". A node's own drive refused as an untrusted node's (DR-2
/// without the node itself) → arm 5 is refused. A file from the node itself pulled as from another
/// node → arm 6 reads "did not arrive whole". The sink not posting its `resolved` entry → arm 5's
/// request still waits. The own-node request served as whichever attached node
/// holds the Session (not the one the connection is attached as) → arm 7's request is delivered.
/// A renamed session's Session not renamed until its next message (the rename record dropped) →
/// arm 8 reads the old name. An own-node frame over the bound said as "may or may not have been
/// delivered" → arm 5's oversized rejection is not told as not sent.
#[test]
#[ignore = "real binary; run in release"]
fn an_approval_is_answered_from_either_side_and_the_first_answer_wins() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();
    let work = w.root.join("work");
    let transcript = Transcript(work.join(format!("{SESSION}.jsonl")));
    std::fs::write(&transcript.0, "")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make the transcript: {e}"));
    let ev = |name: &str, extra: serde_json::Value| with(base(name, &work, &transcript.0), extra);
    w.hook_done(
        &room,
        &ev(
            "UserPromptSubmit",
            serde_json::json!({ "prompt": "make e2, e3, e4", "prompt_id": "p-1" }),
        ),
    );
    session_listed(&w, &room, SESSION);
    let session_says = |want: &str| -> String {
        let t0 = Instant::now();
        loop {
            let (_, plain, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
            if plain.contains(want) {
                return plain;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(60),
                "PRODUCT: within 60 s the Session never read {want:?}; it read:\n{plain}{err}"
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    // One permission request: the call starts, the hook asks and waits.
    let ask = |id: &str, tool: &str, input: &serde_json::Value| -> Child {
        w.hook_done(
            &room,
            &ev(
                "PreToolUse",
                serde_json::json!({ "tool_name": tool, "tool_input": input, "tool_use_id": id }),
            ),
        );
        let child = w.hook(
            &room,
            &ev(
                "PermissionRequest",
                serde_json::json!({ "tool_name": tool, "tool_input": input,
                    "permission_suggestions": [] }),
            ),
        );
        std::thread::sleep(Duration::from_secs(1));
        child
    };
    let decision = |child: Child| -> serde_json::Value {
        let out = wait_within(child, Duration::from_secs(20))
            .unwrap_or_else(|| panic!("PRODUCT: the permission hook never gave an answer"));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap_or(serde_json::Value::Null)
            ["hookSpecificOutput"]["decision"]
            .clone()
    };

    // ---- 1. approved in the Session ----
    let e2 = serde_json::json!({ "command": "touch e2" });
    let hook = ask("toolu_2", "Bash", &e2);
    // A person approves with the ref the Session prints, and nothing else.
    let plain = session_says("Bash: touch e2 — approve or reject?");
    let printed = waiting_ref(&plain, "Bash: touch e2 — approve or reject?", "--approve ");
    println!("[proof] 1. the Session names the approval's ref: {printed:?}");
    let Some(printed) = printed else {
        panic!(
            "PRODUCT: arm 1: a waiting approval must say how to answer it, with its ref \
             (\"waiting: vox room session ROOM SESSION --approve <ref>\"); the Session read:\n{plain}"
        );
    };
    let first_occurrence = occurrence(&w, &room, SESSION, &printed);
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &["--approve", &printed, &first_occurrence],
    );
    println!("[proof] 1. --approve toolu_2: {said}");
    let d = decision(hook);
    assert!(
        ok && d["behavior"] == "allow",
        "PRODUCT: arm 1: the Session's approval must reach Claude Code through its hook; vox said \
         {said:?}, the hook gave {d}"
    );
    // The harness takes it: the call runs.
    transcript.tool_result("toolu_2", "", false);
    w.hook_done(
        &room,
        &ev(
            "PostToolUse",
            serde_json::json!({ "tool_name": "Bash", "tool_input": e2, "tool_use_id": "toolu_2",
                "tool_response": { "stdout": "", "stderr": "", "interrupted": false } }),
        ),
    );
    session_says("Bash: touch e2 — approved here");

    // ---- 2. rejected in the Session, with a reason ----
    let e3 = serde_json::json!({ "command": "touch e3" });
    let hook = ask("toolu_3", "Bash", &e3);
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &[
            "--reject",
            "toolu_3",
            &occurrence(&w, &room, SESSION, "toolu_3"),
            "not now",
        ],
    );
    println!("[proof] 2. --reject toolu_3: {said}");
    let d = decision(hook);
    let message = d["message"].as_str().unwrap_or_default().to_owned();
    assert!(
        ok && d["behavior"] == "deny"
            && message.contains("rejected in Vox by")
            && message.contains("not now"),
        "PRODUCT: arm 2: the Session's rejection must reach Claude Code with its reason; the hook \
         gave {d}"
    );
    transcript.tool_result("toolu_3", &message, true);
    session_says("Bash: touch e3 — rejected here");

    // ---- 3. a question answered in the Session ----
    let q = serde_json::json!({ "questions": [ { "question": "Which colour?", "header": "Colour",
        "multiSelect": false, "options": [ { "label": "Red", "description": "red" },
        { "label": "Blue", "description": "blue" } ] } ] });
    let hook = ask("toolu_q", "AskUserQuestion", &q);
    let plain = session_says("question: Which colour?");
    let printed =
        waiting_ref(&plain, "question: Which colour?", "--answer ").unwrap_or_else(|| {
            panic!(
                "PRODUCT: arm 3: a waiting question must say how to answer it, with its ref; the \
             Session read:\n{plain}"
            )
        });
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &[
            "--answer",
            &printed,
            &occurrence(&w, &room, SESSION, &printed),
            "Which colour?=Blue",
        ],
    );
    println!("[proof] 3. --answer toolu_q: {said}");
    let d = decision(hook);
    assert!(
        ok && d["behavior"] == "allow"
            && d["updatedInput"]["answers"]["Which colour?"] == "Blue"
            && d["updatedInput"]["questions"] == q["questions"],
        "PRODUCT: arm 3: the Session's answer must reach Claude Code as the question's input with \
         its answers; the hook gave {d}"
    );
    let line = serde_json::json!({
        "type": "user", "sessionId": SESSION,
        "message": { "role": "user", "content": [ { "type": "tool_result", "tool_use_id": "toolu_q",
            "content": "User has answered your questions: \"Which colour?\"=\"Blue\"." } ] },
        "toolUseResult": { "questions": q["questions"], "answers": { "Which colour?": "Blue" } },
    });
    std::fs::OpenOptions::new()
        .append(true)
        .open(&transcript.0)
        .and_then(|mut f| writeln!(f, "{line}"))
        .unwrap_or_else(|e| panic!("APPARATUS: the transcript: {e}"));
    session_says("— answered here: Blue");

    // ---- 4. the race: the terminal claims first ----
    let e4 = serde_json::json!({ "command": "touch e4" });
    let hook = ask("toolu_4", "Bash", &e4);
    // The terminal's rejection has claimed the request (Claude Code's first-claim rule); the
    // Session's approval then reaches the hook, which the harness no longer listens to.
    let (_, said) = drive(
        &w,
        &room,
        SESSION,
        &[
            "--approve",
            "toolu_4",
            &occurrence(&w, &room, SESSION, "toolu_4"),
        ],
    );
    println!("[proof] 4. --approve toolu_4 after the terminal claimed it: {said}");
    let _late = decision(hook);
    transcript.tool_result(
        "toolu_4",
        "The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it \
         was a file edit, the new_string was NOT written to the file). STOP what you are doing and \
         wait for the user to tell you how to proceed.",
        true,
    );
    let plain = session_says("Bash: touch e4 — answered in the terminal: rejected");
    assert!(
        !plain.contains("Bash: touch e4 — approved here"),
        "PRODUCT: arm 4: only the terminal's rejection took effect; the Session must not also say \
         it was approved here:\n{plain}"
    );
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &[
            "--approve",
            "toolu_4",
            &occurrence(&w, &room, SESSION, "toolu_4"),
        ],
    );
    println!("[proof] 4. a second --approve toolu_4 after the record: {said}");
    assert!(
        !ok && said.contains("already answered at the terminal"),
        "PRODUCT: arm 4: an answer after the harness settled the request must be refused, saying \
         it was answered at the terminal; vox said {said:?}"
    );

    // ---- 5. approved from the Session's own node ----
    let e5 = serde_json::json!({ "command": "touch e5" });
    let hook = ask("toolu_5", "Bash", &e5);
    session_says("Bash: touch e5 — approve or reject?");
    // #1747: an answer larger than the node's own frame is refused before a byte is written. It
    // is said as not sent, with the bound, and the request stays waiting for the approval below.
    let huge = "\"".repeat(140 << 10);
    let (ok, out, err) = w.vox(
        AGENT,
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--reject",
            "toolu_5",
            &occurrence(&w, &room, SESSION, "toolu_5"),
            &huge,
        ],
        None,
    );
    let said = format!("{out}{err}").trim().to_owned();
    println!("[proof] 5. a 140 KiB --reject of toolu_5 from {AGENT}: {said}");
    assert!(
        !ok && said.contains("not sent to")
            && said.contains(
                "it is larger than this node's 256 KiB drive frame; nothing was sent, and the \
                 request it answers was left as it was"
            ),
        "PRODUCT: arm 5: an own-node answer larger than the node's frame must be told as not \
         sent, with the bound, leaving the request as it was; vox said {said:?}"
    );
    let (_, out, _) = w.vox(AGENT, &["room", "session", &room, SESSION, "--json"], None);
    assert!(
        out.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .any(|l| l["ref"] == "toolu_5" && l["kind"] == "approval" && l["waiting"] == true),
        "PRODUCT: arm 5: after the oversized answer was not sent, toolu_5 must still be waiting; \
         {AGENT} read:\n{out}"
    );
    let (ok, out, err) = w.vox(
        AGENT,
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--approve",
            "toolu_5",
            &occurrence(&w, &room, SESSION, "toolu_5"),
        ],
        None,
    );
    let said = format!("{out}{err}").trim().to_owned();
    println!("[proof] 5. --approve toolu_5 from {AGENT}, the Session's own node: {said}");
    let d = decision(hook);
    assert!(
        ok && d["behavior"] == "allow",
        "PRODUCT: arm 5: the Session's own node must approve its own Session's request; vox said \
         {said:?}, the hook gave {d}"
    );
    transcript.tool_result("toolu_5", "", false);
    // Once the harness records it, nothing waits any more: on the Session's own node, which
    // answered and reads it as answered here (what the app reads, CL-1), and on the other
    // member's, which reads who answered. `waiting` is what `pending` counts.
    for (reader, reads) in [
        (AGENT, "approved here".to_owned()),
        (PERSON, format!("answered in Vox by {AGENT}: approved")),
    ] {
        let t0 = Instant::now();
        let (still, request) = loop {
            let (_, out, _) = w.vox(reader, &["room", "session", &room, SESSION, "--json"], None);
            let lines: Vec<serde_json::Value> = out
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            let still = lines.iter().filter(|l| l["waiting"] == true).count();
            let request = lines
                .iter()
                .find(|l| l["ref"] == "toolu_5" && l["kind"] == "approval")
                .map(|l| l["line"].as_str().unwrap_or_default().to_owned());
            let settled = request.as_deref().is_some_and(|r| r.ends_with(&reads));
            if (still == 0 && settled) || t0.elapsed() > Duration::from_secs(60) {
                break (still, request);
            }
            std::thread::sleep(Duration::from_millis(300));
        };
        println!("[proof] 5. {reader} reads: {request:?}, {still} request(s) waiting");
        assert!(
            still == 0 && request.as_deref().is_some_and(|r| r.ends_with(&reads)),
            "PRODUCT: arm 5: once the harness records the approval, {reader} must read the request \
             as {reads:?} and none waiting (pending 0); it read {request:?} with {still} waiting"
        );
    }
    session_says(&format!(
        "Bash: touch e5 — answered in Vox by {AGENT}: approved"
    ));
    // ---- 6. a file sent in from the Session's own node ----
    // This world's stand-in runs in no tmux, so the session itself is not told; what is proved is
    // that the file lands whole on the node and the Session says where.
    let sent = w.root.join("from-its-own-node.txt");
    std::fs::write(&sent, "bytes from the session's own node\n")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot write the file to send: {e}"));
    let (ok, out, err) = w.vox(
        AGENT,
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--file",
            &sent.to_string_lossy(),
        ],
        None,
    );
    let said = format!("{out}{err}").trim().to_owned();
    println!("[proof] 6. --file from {AGENT}, the Session's own node: {said}");
    assert!(
        ok,
        "PRODUCT: arm 6: the Session's own node must be able to send its Session a file; vox said \
         {said:?}"
    );
    let plain =
        session_says("from-its-own-node.txt (34 bytes) — accepted, pulling 34 bytes ✗ landed at ");
    let landed = plain
        .split("landed at ")
        .nth(1)
        .and_then(|r| r.split(", but").next())
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    let got = std::fs::read(&landed).unwrap_or_default();
    println!(
        "[proof] 6. landed at {}: {} bytes",
        landed.display(),
        got.len()
    );
    assert!(
        got == b"bytes from the session's own node\n",
        "PRODUCT: arm 6: the file sent from the Session's own node must land whole where the \
         Session says ({}); read {} bytes",
        landed.display(),
        got.len()
    );

    // ---- 7. another node on the same daemon, through the own-node path ----
    let e7 = serde_json::json!({ "command": "touch e7" });
    let mut hook = ask("toolu_7", "Bash", &e7);
    session_says("Bash: touch e7 — approve or reject?");
    let link = w.staged(PERSON, &["room", "link", &room], None);
    let room_id = link
        .trim()
        .strip_prefix("vox://")
        .and_then(|r| r.split('?').next())
        .and_then(|id| vox_core::node::link::b32_decode(id, "room").ok())
        .unwrap_or_else(|| panic!("APPARATUS (staging): no room id in `vox room link`: {link:?}"));
    let socket = w.data.join(".daemon").join("vox.sock");
    let at = vox_core::node::ipc::NodeSocket::one_shot(
        socket,
        vox_core::node::paths::NodeName::parse(PERSON).expect("APPARATUS: a node name"),
    );
    let forged = vox_core::node::drive_input::OwnDrive {
        room: room_id,
        request: vox_agentcomms::drive::Request {
            reconcile: false,
            v: 2,
            session: SESSION.to_owned(),
            operation: None,
            action: vox_agentcomms::drive::Action::Approve {
                r#ref: "toolu_7".to_owned(),
                occurrence: occurrence(&w, &room, SESSION, "toolu_7"),
            },
        },
    }
    .to_bytes()
    .expect("APPARATUS: the forged request");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: a runtime");
    let answer = rt.block_on(async {
        let (mut stream, me) = vox_core::node::ipc::open_as(&at)
            .await
            .unwrap_or_else(|e| panic!("APPARATUS: {PERSON}'s connection to the daemon: {e}"));
        vox_core::node::ipc::write_frame(&mut stream, &forged)
            .await
            .unwrap_or_else(|e| panic!("APPARATUS: writing the forged request: {e}"));
        let body = tokio::time::timeout(
            Duration::from_secs(30),
            vox_core::node::ipc::read_frame(&mut stream),
        )
        .await;
        (me, body)
    });
    let (me, body) = answer;
    let said = match &body {
        Ok(Ok(Some(b))) => vox_core::node::drive_input::parse_own_answer(b)
            .map_or_else(|| format!("{b:?}"), |a| format!("ok={} {}", a.ok, a.said)),
        other => format!("{other:?}"),
    };
    println!(
        "[proof] 7. {PERSON} (connection attached as {:?}) asks the own-node path to approve \
         {AGENT}'s request: {said}",
        me.map(|m| vox_core::node::link::b32_encode(&m)[..12].to_owned())
    );
    let t0 = Instant::now();
    let mut answered = None;
    while t0.elapsed() < Duration::from_secs(3) {
        if let Ok(Some(status)) = hook.try_wait() {
            answered = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        answered.is_none() && !said.starts_with("ok=true"),
        "PRODUCT: arm 7: another node on the same daemon must not drive {AGENT}'s Session through \
         the own-node path; the daemon answered {said:?}, and the hook {}",
        if answered.is_some() {
            "gave an answer"
        } else {
            "still waits"
        }
    );
    // Released as its operator would: the Session's own node rejects it.
    let (ok, out, err) = w.vox(
        AGENT,
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--reject",
            "toolu_7",
            &occurrence(&w, &room, SESSION, "toolu_7"),
        ],
        None,
    );
    let d = decision(hook);
    assert!(
        ok && d["behavior"] == "deny",
        "PRODUCT: arm 7: the Session's own node must still answer the request; vox said \
         {out}{err}, the hook gave {d}"
    );

    // FP-8: the harness reuses toolu_2 for a different call. The old display must not
    // retarget either decision, and a question answer must not consume an approval.
    let replacement = serde_json::json!({"command": "touch FP8-NEW-REQUEST"});
    let opening = serde_json::json!({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "toolu_2", "name": "Bash", "input": replacement}
    ]}});
    writeln!(
        std::fs::OpenOptions::new()
            .append(true)
            .open(&transcript.0)
            .unwrap(),
        "{opening}"
    )
    .expect("APPARATUS: append the replacement harness call");
    let hook = ask("toolu_2", "Bash", &replacement);
    let shown = session_says("Bash: touch FP8-NEW-REQUEST — approve or reject?");
    let current_occurrence = occurrence(&w, &room, SESSION, "toolu_2");
    assert_ne!(
        first_occurrence, current_occurrence,
        "PRODUCT: a reused reference must name a different request occurrence; {shown}"
    );
    for action in ["--approve", "--reject"] {
        let (ok, said) = drive(&w, &room, SESSION, &[action, "toolu_2", &first_occurrence]);
        assert!(!ok && said.contains("stale"),
            "PRODUCT FP-8: {action} on the old occurrence must refuse without answering the new question: {said}");
    }
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &[
            "--answer",
            "toolu_2",
            &current_occurrence,
            "Which colour?=Blue",
        ],
    );
    assert!(
        !ok && said.contains("different request"),
        "PRODUCT FP-8: an Answer cannot consume an approval occurrence: {said}"
    );
    let (ok, said) = drive(&w, &room, SESSION, &["--approve", "toolu_2"]);
    assert!(
        !ok && said.contains("OCCURRENCE"),
        "PRODUCT FP-8: reference-only CLI decisions must require the displayed occurrence: {said}"
    );

    // Two actual clients race on the same displayed occurrence; exactly one reaches the hook.
    let mut contenders = Vec::new();
    for node in [PERSON, AGENT] {
        contenders.push(
            w.command(
                node,
                &[
                    "room",
                    "session",
                    &room,
                    SESSION,
                    "--approve",
                    "toolu_2",
                    &current_occurrence,
                ],
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("APPARATUS: start a deciding client"),
        );
    }
    let outcomes: Vec<_> = contenders
        .into_iter()
        .map(|child| {
            child
                .wait_with_output()
                .expect("APPARATUS: wait for deciding client")
        })
        .collect();
    assert_eq!(
        outcomes.iter().filter(|out| out.status.success()).count(),
        1,
        "PRODUCT FP-8: exactly one racing client must deliver; got {:?}",
        outcomes
            .iter()
            .map(|out| format!(
                "{} {}{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        decision(hook)["behavior"],
        "allow",
        "PRODUCT FP-8: the winning fresh decision must reach the waiting harness"
    );
    let (ok, said) = drive(
        &w,
        &room,
        SESSION,
        &["--reject", "toolu_2", &current_occurrence],
    );
    assert!(
        !ok && said.contains("already"),
        "PRODUCT FP-8: a duplicate must not deliver a second decision: {said}"
    );
    transcript.tool_result("toolu_2", "", false);

    // A lost result is reconciled by occurrence, never by delivering again. A relay below
    // drops the owner's first acknowledgement and forwards its read-only reconciliation.
    let hook = ask(
        "fp8_ack",
        "Bash",
        &serde_json::json!({"command": "touch FP8-ACK"}),
    );
    session_says("Bash: touch FP8-ACK — approve or reject?");
    let ack_occurrence = occurrence(&w, &room, SESSION, "fp8_ack");
    let own_at = vox_core::node::ipc::NodeSocket::one_shot(
        w.data.join(".daemon/vox.sock"),
        vox_core::node::paths::NodeName::parse(AGENT).expect("APPARATUS: owner node"),
    );
    let mut request = vox_agentcomms::drive::Request {
        v: 2,
        session: SESSION.into(),
        operation: None,
        reconcile: false,
        action: vox_agentcomms::drive::Action::Approve {
            r#ref: "fp8_ack".into(),
            occurrence: ack_occurrence,
        },
    };
    let own = |request: &vox_agentcomms::drive::Request| {
        rt.block_on(async {
            let body = vox_core::node::drive_input::OwnDrive {
                room: room_id,
                request: request.clone(),
            }
            .to_bytes()
            .expect("APPARATUS: own decision frame");
            let (mut stream, _) = vox_core::node::ipc::open_as(&own_at)
                .await
                .expect("APPARATUS: own decision connection");
            vox_core::node::ipc::write_frame(&mut stream, &body)
                .await
                .expect("APPARATUS: write own decision");
            let frame = vox_core::node::ipc::read_frame(&mut stream)
                .await
                .expect("APPARATUS: read decision")
                .expect("PRODUCT: owner closed without decision");
            vox_core::node::drive_input::parse_own_answer(&frame)
        })
    };
    // A legacy caller that supplies only a reusable reference is refused explicitly.
    let mut legacy = request.clone();
    legacy.v = 1;
    if let vox_agentcomms::drive::Action::Approve { occurrence, .. } = &mut legacy.action {
        occurrence.clear();
    }
    let incompatible = own(&legacy).expect("PRODUCT: legacy refusal");
    assert!(
        !incompatible.ok
            && incompatible
                .said
                .contains("update the owning computer first")
            && incompatible.said.contains("origin"),
        "PRODUCT FP-8: incompatible callers must get the upgrade/origin recovery: {incompatible:?}"
    );
    let (reconciled, deliveries, queries) = rt.block_on(async {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        async fn packet<R: tokio::io::AsyncRead + Unpin>(
            stream: &mut R,
        ) -> std::io::Result<Option<Vec<u8>>> {
            let length = match stream.read_u32().await {
                Ok(length) => length as usize,
                Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(error) => return Err(error),
            };
            if length > vox_core::node::ipc::MAX_FRAME {
                return Err(std::io::Error::other(
                    "lost-ack relay frame exceeds IPC bound",
                ));
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await?;
            Ok(Some(body))
        }
        async fn forward_packet<W: tokio::io::AsyncWrite + Unpin>(
            stream: &mut W,
            body: &[u8],
        ) -> std::io::Result<()> {
            stream.write_u32(body.len() as u32).await?;
            stream.write_all(body).await
        }
        let relay_path = w.root.join("decision.sock");
        let listener =
            tokio::net::UnixListener::bind(&relay_path).expect("APPARATUS: bind lost-ack relay");
        let upstream = w.data.join(".daemon/vox.sock");
        let deliveries = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(AtomicUsize::new(0));
        let (sent, checked) = (Arc::clone(&deliveries), Arc::clone(&queries));
        let relay = tokio::spawn(async move {
            // One delivery connection followed by one read-only reconciliation connection.
            for connection in 0..2 {
                let (down, _) = listener
                    .accept()
                    .await
                    .expect("APPARATUS: accept deciding client");
                let up = tokio::net::UnixStream::connect(&upstream)
                    .await
                    .expect("APPARATUS: lost-ack upstream");
                let (mut down_read, mut down_write) = down.into_split();
                let (mut up_read, mut up_write) = up.into_split();
                let (sent, checked) = (Arc::clone(&sent), Arc::clone(&checked));
                let forward = tokio::spawn(async move {
                    while let Ok(Some(body)) = packet(&mut down_read).await {
                        if let Some(own) = vox_core::node::drive_input::OwnDrive::parse(&body) {
                            if own.request.reconcile {
                                checked.fetch_add(1, Ordering::SeqCst);
                            } else {
                                sent.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        if forward_packet(&mut up_write, &body).await.is_err() {
                            break;
                        }
                    }
                });
                while let Ok(Some(body)) = packet(&mut up_read).await {
                    let is_answer = vox_core::node::drive_input::parse_own_answer(&body).is_some();
                    let body = match vox_core::node::daemonipc::DaemonFrame::from_bytes(&body) {
                        Ok(vox_core::node::daemonipc::DaemonFrame::Hello {
                            protocol,
                            version,
                            attached,
                            ..
                        }) => vox_core::node::daemonipc::DaemonFrame::Hello {
                            protocol,
                            version,
                            attached,
                            pid: std::process::id(),
                        }
                        .to_bytes(),
                        _ => body,
                    };
                    if is_answer && connection == 0 {
                        break;
                    }
                    if forward_packet(&mut down_write, &body).await.is_err() {
                        break;
                    }
                    if is_answer {
                        break;
                    }
                }
                drop(down_write);
                forward.abort();
                let _ = forward.await;
            }
        });
        let relay_at = vox_core::node::ipc::NodeSocket::one_shot(
            relay_path.clone(),
            vox_core::node::paths::NodeName::parse(AGENT).expect("APPARATUS: relay owner node"),
        );
        let owner = vox_core::node::link::b32_decode(
            w.staged(AGENT, &["id"], None)
                .lines()
                .find(|line| line.len() == 52)
                .expect("APPARATUS: owner fingerprint"),
            "node",
        )
        .unwrap();
        let answer = vox_core::node::drive_input::send(&relay_at, room_id, owner, &request).await;
        relay.await.expect("APPARATUS: lost-ack relay task");
        std::fs::remove_file(relay_path).expect("APPARATUS: remove lost-ack relay");
        (
            answer,
            deliveries.load(Ordering::SeqCst),
            queries.load(Ordering::SeqCst),
        )
    });
    assert_eq!((deliveries, queries), (1, 1),
        "APPARATUS: the lost-ack relay must see exactly one delivery and one read-only occurrence query");
    let reconciled = reconciled.expect("PRODUCT FP-8: the sender did not reconcile a consumed request after losing its acknowledgement");
    assert!(reconciled.ok && reconciled.said.contains("handed to the session"),
        "PRODUCT FP-8: the deciding client must establish consumption of the exact occurrence: {reconciled:?}");
    assert_eq!(
        decision(hook)["behavior"],
        "allow",
        "PRODUCT FP-8: the decision whose acknowledgement was lost must reach its exact waiter"
    );
    request.reconcile = true;
    let checked = own(&request).expect("PRODUCT: occurrence reconciliation answer");
    assert!(
        checked.ok && checked.said.contains("handed to the session"),
        "PRODUCT FP-8: a lost result must establish consumption by occurrence: {checked:?}"
    );
    request.reconcile = false;
    let duplicate = own(&request).expect("PRODUCT: duplicate refusal");
    assert!(
        !duplicate.ok,
        "PRODUCT FP-8: reconciliation must not reopen the consumed waiter: {duplicate:?}"
    );
    println!("[proof] FP-8: reused reference and wrong type refused; one racing client delivered; lost result reconciled without redelivery; legacy caller received upgrade/origin recovery");
    transcript.tool_result("fp8_ack", "", false);

    // A displayed occurrence confers no continuing Drive after withdrawal.
    let hook = ask(
        "fp8_revoked",
        "Bash",
        &serde_json::json!({"command": "touch FP8-REVOKED"}),
    );
    session_says("Bash: touch FP8-REVOKED — approve or reject?");
    let revoked_occurrence = occurrence(&w, &room, SESSION, "fp8_revoked");
    let person_id = w
        .staged(PERSON, &["id"], None)
        .lines()
        .find(|line| line.len() == 52)
        .expect("APPARATUS: the deciding node fingerprint")
        .to_owned();
    w.staged(AGENT, &["trust", "read", &person_id], None);
    let revoked = vox_agentcomms::drive::Request {
        v: 2,
        session: SESSION.into(),
        operation: None,
        reconcile: false,
        action: vox_agentcomms::drive::Action::Approve {
            r#ref: "fp8_revoked".into(),
            occurrence: revoked_occurrence.clone(),
        },
    };
    let refused = rt
        .block_on(vox_core::node::drive_input::send(
            &at,
            room_id,
            vox_core::node::link::b32_decode(
                w.staged(AGENT, &["id"], None)
                    .lines()
                    .find(|line| line.len() == 52)
                    .expect("APPARATUS: owner fingerprint"),
                "node",
            )
            .unwrap(),
            &revoked,
        ))
        .expect("PRODUCT FP-8: the owner must explicitly refuse revoked Drive");
    assert!(
        !refused.ok && refused.code.as_deref() == Some(vox_agentcomms::drive::NO_DRIVE),
        "PRODUCT FP-8: the owner must recheck current Drive for the saved occurrence: {refused:?}"
    );
    let (ok, out, err) = w.vox(
        AGENT,
        &[
            "room",
            "session",
            &room,
            SESSION,
            "--approve",
            "fp8_revoked",
            &revoked_occurrence,
        ],
        None,
    );
    assert!(
        ok && decision(hook)["behavior"] == "allow",
        "PRODUCT FP-8: the revoked decision must leave the live waiter for its owner: {out}{err}"
    );
    w.staged(AGENT, &["trust", "drive", &person_id], None);
    transcript.tool_result("fp8_revoked", "", false);

    // ---- 8. renamed mid-session: the Session takes the name before any message ----
    let renamed = "renamed mid-session";
    std::fs::OpenOptions::new()
        .append(true)
        .open(&transcript.0)
        .and_then(|mut f| {
            writeln!(
                f,
                "{}",
                serde_json::json!({ "type": "custom-title", "customTitle": renamed, "sessionId": SESSION })
            )
        })
        .unwrap_or_else(|e| panic!("APPARATUS: the transcript: {e}"));
    w.hook_done(
        &room,
        &ev(
            "Stop",
            serde_json::json!({ "stop_hook_active": false, "last_assistant_message": "" }),
        ),
    );
    let t0 = Instant::now();
    let listed = loop {
        let (_, out, _) = w.vox(PERSON, &["room", "sessions", &room, "--json"], None);
        // One JSON object per line, one line per Session.
        let named = out
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|s| s["id"] == SESSION)
            .and_then(|s| s["name"].as_str().map(str::to_owned));
        if named.as_deref() == Some(renamed) || t0.elapsed() > Duration::from_secs(30) {
            break (named, out);
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    println!(
        "[proof] 8. after a rename and a hook event, the Session is named {:?}",
        listed.0
    );
    assert!(
        listed.0.as_deref() == Some(renamed),
        "PRODUCT: arm 8: a session renamed mid-session must show its new name ({renamed:?}) in \
         `vox room sessions` without posting a message; it lists {:?}:\n{}",
        listed.0,
        listed.1
    );

    let hook = ask(
        "fp8_ended",
        "Bash",
        &serde_json::json!({"command": "touch FP8-ENDED"}),
    );
    let ended_occurrence = occurrence(&w, &room, SESSION, "fp8_ended");
    w.hook_done(
        &room,
        &ev(
            "SessionEnd",
            serde_json::json!({"reason": "prompt_input_exit"}),
        ),
    );
    let ended = vox_agentcomms::drive::Request {
        v: 2,
        session: SESSION.into(),
        operation: None,
        reconcile: false,
        action: vox_agentcomms::drive::Action::Approve {
            r#ref: "fp8_ended".into(),
            occurrence: ended_occurrence,
        },
    };
    let refusal = own(&ended).expect("PRODUCT FP-8: ended Session refusal");
    assert!(
        !refusal.ok && refusal.said.contains("not open"),
        "PRODUCT FP-8: ending a Session must refuse its displayed occurrence: {refusal:?}"
    );
    let released = wait_within(hook, Duration::from_secs(20))
        .expect("PRODUCT FP-8: ending the Session did not release its hook");
    assert!(
        !String::from_utf8_lossy(&released.stdout).contains("\"allow\""),
        "PRODUCT FP-8: an ended request received an approval"
    );

    w.hook_done(
        &room,
        &ev(
            "UserPromptSubmit",
            serde_json::json!({"prompt": "after Session end", "prompt_id": "fp8-reopen"}),
        ),
    );
    let hook = ask(
        "fp8_restart",
        "Bash",
        &serde_json::json!({"command": "touch FP8-RESTART"}),
    );
    let restart_occurrence = occurrence(&w, &room, SESSION, "fp8_restart");
    drop(_daemon);
    let _ = wait_within(hook, Duration::from_secs(20));
    w.staged(AGENT, &["node", "attach", AGENT], None);
    let _restarted_daemon = Daemon(w.data.clone());
    let restarted = vox_agentcomms::drive::Request {
        v: 2,
        session: SESSION.into(),
        operation: None,
        reconcile: false,
        action: vox_agentcomms::drive::Action::Approve {
            r#ref: "fp8_restart".into(),
            occurrence: restart_occurrence,
        },
    };
    let refusal = own(&restarted).expect("PRODUCT FP-8: restarted owner refusal");
    assert!(!refusal.ok,
        "PRODUCT FP-8: a restarted owner without the live waiter must not accept the displayed occurrence: {refusal:?}");
    println!("[proof] FP-8: revoked Drive, ended Session and restarted owner refused saved occurrences; the authorized owner still answered the fresh live request");
}

const S9: &str = "99999999-2222-4000-8000-000000000009";
const S10: &str = "aaaaaaaa-3333-4000-8000-00000000000a";
/// A second person's node, which keeps drive while `person` loses it.
const KEEPER: &str = "keeper";

/// `node`'s `can_drive` for `session` in `room`, as `vox room sessions --json` says it; `None`
/// while the Session is not listed open.
fn can_drive(w: &World, node: &str, room: &str, session: &str) -> Option<bool> {
    let (_, out, _) = w.vox(node, &["room", "sessions", room, "--json"], None);
    out.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|v| v["id"] == session && v["open"] == true)
        .and_then(|v| v["can_drive"].as_bool())
}

/// Wait up to `limit` for `node`'s `can_drive` on `session` to be `want`; what it last was.
fn can_drive_becomes(
    w: &World,
    node: &str,
    room: &str,
    session: &str,
    want: bool,
    limit: Duration,
) -> Option<bool> {
    let t0 = Instant::now();
    loop {
        let now = can_drive(w, node, room, session);
        if now == Some(want) || t0.elapsed() >= limit {
            return now;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// ADR-029 SC-2a, SC-2b; ADR-028 K-14 (#662) — **drive is held as soon as it is given, on a
/// Session that has written nothing yet, and it is gone as soon as it is taken back, from that
/// member alone.**
///
/// 1. The world above: `claude-a` trusts `person` with drive. Session S9 does one turn in the
///    room, then is moved with `vox agent room` to a second room, where its Session opens and
///    writes nothing (as a session Vox moves when the person picks its room). A third node,
///    `keeper`, is in the second room, and `claude-a` trusts it with drive too.
/// 2. Within 10 s, with no entry in the second room, `vox room sessions --json` says
///    `"can_drive":true` for S9 to `person` and to `keeper`: `claude-a` made its drive key there
///    and released it.
/// 3. `claude-a`'s operator takes drive back from `person`, `vox trust read person`, typed at a
///    terminal. Within 10 s, with no entry since, `person` reads `"can_drive":false`; `keeper`,
///    asked every 0.3 s from before the change until 5 s after `person` lost it, reads `true`
///    every time. What `claude-a` and `keeper`, which both read under the new key, show of both
///    rooms and of S9 (`vox room list`, `vox room read`, `vox room sessions --json`, `vox room
///    session --details`) is exactly what each showed before: the entry that says the key
///    changed is in no row, Session, message or list, and `keeper`, which may take that entry
///    before the new key reaches it, is not told an earlier scope of the room is unavailable.
///    Only the donor position in "Room Sessions are following from donor boundary N" may move:
///    the entry is one more record in `claude-a`'s feed.
/// 4. S9 then calls a tool: `keeper` reads that call; `person` does not.
/// 5. A key-package waiting for `person` from **another** author does not keep its drive on S9:
///    `claude-a` gives `person` drive again (held within 10 s); the daemon is made to leave
///    key-packages unopened (test knob `VOX_TEST_HOLD_PACKAGES_FILE`, as between a sync session's
///    entries and its end); `keeper`, with Session S10 open in the second room and trusting
///    `person` to read, gives it drive, so a package from `keeper` waits for `person` (its can_drive on S10 stays false: the
///    hold took); `claude-a` takes drive back from `person`. Within 10 s `person` reads
///    `"can_drive":false` on S9 while `keeper`'s package still waits; once the hold ends, `person`
///    holds drive on S10 (the package was there).
///
/// 6. `person`'s drive is given and taken back 12 times; `keeper`, asked 8 times after each
///    change, lists S9 with `"can_drive":true` every time: its listing neither fails nor shows
///    an author still being read as a no while that author's controls arrive.
///
/// **Which side a red is on.** What `vox room sessions` or `vox room session` printed is
/// `PRODUCT:`; staging the product refused is `APPARATUS (staging):`.
///
/// **Mutations that must turn it red:** the drive key not begun until the Session's first entry
/// (arm 2); no entry under the new key when drive is taken back (arm 3, `person`); a member that
/// keeps drive read as losing it while the new key travels to it (arm 3, `keeper`); the new key
/// not released to a member that keeps drive (arm 4: its node promised the key by the author's
/// floor still says `can_drive`, but reads nothing S9 writes afterwards); the key change posted as
/// a room message rather than an entry no Session has (arm 3, "showed in a room or a Session");
/// a record taken before its key counted as a skipped interval (arm 3, `keeper` told "An earlier
/// room Session scope is unavailable"); any waiting key-package, from any author, keeping a
/// member's drive (arm 5); a listing page torn by the move not asked again
/// (`VOX_MUTANT_D56_LISTING_NOT_REASKED`, arm 6).
#[test]
#[ignore = "real binary; run in release"]
fn drive_given_on_an_idle_session_is_held_at_once_and_taken_back_at_once() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();

    // ---- (1) S9 works in the room, then is moved to a second room, where it writes nothing ----
    w.hook_done(&room, &prompt(&w, S9));
    session_listed(&w, &room, S9);
    w.staged(
        PERSON,
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "second",
        ],
        Some("second passphrase\n"),
    );
    let list = w.staged(PERSON, &["room", "list"], None);
    let second = list
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some("second"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| {
            panic!("APPARATUS (staging): `vox room list` shows no room `second`: {list}")
        })
        .to_owned();
    let link = w
        .staged(PERSON, &["room", "link", &second], None)
        .lines()
        .find(|l| l.starts_with("vox://"))
        .unwrap_or_else(|| panic!("APPARATUS (staging): `vox room link` printed no link"))
        .to_owned();
    w.staged(KEEPER, &["node", "create", KEEPER], None);
    w.staged(KEEPER, &["node", "attach", KEEPER], None);
    for node in [AGENT, KEEPER] {
        w.staged(
            node,
            &["room", "join", "--passphrase-file", "-", &link],
            Some("second passphrase\n"),
        );
    }
    let agent_fp = w.staged(AGENT, &["id"], None).trim().to_owned();
    let keeper_fp = w.staged(KEEPER, &["id"], None).trim().to_owned();
    w.staged(KEEPER, &["trust", "add", &agent_fp, "--name", AGENT], None);
    w.staged(
        AGENT,
        &["trust", "add", &keeper_fp, "--name", KEEPER, "--drive"],
        None,
    );
    w.staged(AGENT, &["agent", "room", &second, "--session", S9], None);
    session_listed(&w, &second, S9);
    println!("[proof] (1) S9 moved to room {second}, where it has written nothing");

    // ---- (2) drive held at once, with no entry ----
    for node in [PERSON, KEEPER] {
        let held = can_drive_becomes(&w, node, &second, S9, true, Duration::from_secs(10));
        println!("[proof] (2) {node}'s can_drive on the idle Session: {held:?}");
        assert_eq!(
            held,
            Some(true),
            "PRODUCT: {AGENT} trusts {node} with drive and S9's Session is open in room \
             {second}, yet within 10 s `vox room sessions --json` did not say \"can_drive\":true \
             for it (it said {held:?}): the drive key waits for the Session's first entry"
        );
    }

    // ---- (3) drive taken back from person, at a terminal: gone at once, for person alone ----
    // What a node shows of its rooms and Sessions, before: the key change must add nothing.
    let shown = |node: &str| -> String {
        let mut all = w.staged(node, &["room", "list"], None);
        for r in [&room, &second] {
            let (_, read, _) = w.vox(node, &["room", "read", r], None);
            let (_, listed, _) = w.vox(node, &["room", "sessions", r, "--json"], None);
            let (_, view, _) = w.vox(node, &["room", "session", r, S9, "--details"], None);
            // The donor position moves with every record, the key change's among them.
            let view: String = view
                .lines()
                .filter(|l| !l.starts_with("Room Sessions are following from donor boundary "))
                .map(|l| format!("{l}\n"))
                .collect();
            all += &format!("{read}{listed}{view}");
        }
        all
    };
    let (own_before, keeper_before) = (shown(AGENT), shown(KEEPER));
    let person_fp = w.staged(PERSON, &["id"], None).trim().to_owned();
    w.staged(AGENT, &["trust", "read", &person_fp], None);
    let t0 = Instant::now();
    let mut lost_at = None;
    let mut keeper_seen = Vec::new();
    while lost_at.map_or(t0.elapsed() < Duration::from_secs(10), |at: Instant| {
        at.elapsed() < Duration::from_secs(5)
    }) {
        keeper_seen.push(can_drive(&w, KEEPER, &second, S9));
        if lost_at.is_none() && can_drive(&w, PERSON, &second, S9) == Some(false) {
            lost_at = Some(Instant::now());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let after = can_drive(&w, PERSON, &second, S9);
    println!(
        "[proof] (3) after `vox trust read`, person's can_drive: {after:?}; keeper's, asked {} \
         times: {keeper_seen:?}",
        keeper_seen.len()
    );
    assert!(
        lost_at.is_some() && after == Some(false),
        "PRODUCT: {AGENT} took drive back from {PERSON} (`vox trust read`), yet within 10 s \
         `vox room sessions --json` still did not say \"can_drive\":false for S9 in room \
         {second} (it said {after:?})"
    );
    assert!(
        keeper_seen.iter().all(|k| *k == Some(true)),
        "PRODUCT: {KEEPER} keeps drive from {AGENT}, yet while {PERSON} lost it, its \
         `vox room sessions --json` said, asked every 0.3 s: {keeper_seen:?}"
    );
    // The entry that says the key changed is no Session's, nor a message: the nodes that read
    // under the new key show their rooms and Sessions exactly as before.
    let (own_after, keeper_after) = (shown(AGENT), shown(KEEPER));
    let person_after = shown(PERSON);
    assert!(
        own_after == own_before
            && keeper_after == keeper_before
            && !format!("{own_after}{keeper_after}{person_after}").contains("drive-key"),
        "PRODUCT: the key change showed in a room or a Session: {AGENT}'s node showed before\n\
         {own_before}\nand after\n{own_after}\n{KEEPER}'s showed before\n{keeper_before}\nand \
         after\n{keeper_after}"
    );

    // ---- (4) what S9 does next: keeper reads it, person does not ----
    let call =
        serde_json::json!({ "command": "echo after-drive-was-taken", "description": "Echo" });
    w.hook_done(
        &second,
        &event(
            &w,
            S9,
            "PreToolUse",
            serde_json::json!({ "tool_name": "Bash", "tool_input": call, "tool_use_id": "toolu_9" }),
        ),
    );
    let mut kept = String::new();
    let t0 = Instant::now();
    while !kept.contains("after-drive-was-taken") && t0.elapsed() < Duration::from_secs(15) {
        kept = w.vox(KEEPER, &["room", "session", &second, S9], None).1;
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(
        kept.contains("after-drive-was-taken"),
        "PRODUCT: {KEEPER} keeps drive from {AGENT}, yet within 15 s it did not read the call S9 \
         made after {PERSON} lost drive: {kept}"
    );
    // A member that lost drive is refused the Session itself (ADR-029 CL-3; #956, #1089; the
    // ruling of 17c3962a6), so nothing S9 wrote afterwards can reach it this way.
    let (ok, seen) = drive(&w, &second, S9, &[]);
    println!("[proof] (4) person's view of S9 after the call (ok {ok}):\n{seen}");
    assert!(
        !ok && seen.contains("this node cannot read that Session")
            && !seen.contains("after-drive-was-taken"),
        "PRODUCT: {PERSON} no longer has drive from {AGENT}, yet `vox room session` was not \
         refused with `this node cannot read that Session`, or it showed the call S9 made after \
         drive was taken back:\n{seen}"
    );

    // ---- (5) a package waiting from another author keeps nothing of S9 ----
    w.staged(
        PERSON,
        &["trust", "add", &keeper_fp, "--name", KEEPER],
        None,
    );
    w.staged(
        KEEPER,
        &["trust", "add", &person_fp, "--name", PERSON],
        None,
    );
    let opened = wait_within(
        w.hook_as(KEEPER, &second, &prompt(&w, S10)),
        Duration::from_secs(15),
    )
    .unwrap_or_else(|| panic!("APPARATUS: keeper's prompt hook did not finish within 15 s"));
    assert!(
        opened.status.success(),
        "APPARATUS (staging): keeper's prompt hook failed: {}",
        String::from_utf8_lossy(&opened.stderr)
    );
    // A Session, its opening included, is sealed to the members its node trusts with drive
    // (ADR-029 SC-2, ADR-031 SA-3; e4f23581b), so person does not list S10 before keeper gives it
    // drive: S10 is staged as its own node lists it.
    let t0 = Instant::now();
    while !w
        .vox(KEEPER, &["room", "sessions", &second, "--json"], None)
        .1
        .contains(S10)
    {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "APPARATUS (staging): within 60 s, {KEEPER} never listed its own Session {S10}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    w.staged(AGENT, &["trust", "drive", &person_fp], None);
    let again = can_drive_becomes(&w, PERSON, &second, S9, true, Duration::from_secs(10));
    assert_eq!(
        again,
        Some(true),
        "PRODUCT: {AGENT} gave {PERSON} drive again, yet within 10 s it did not hold it on S9"
    );
    let hold = w.root.join("hold-packages");
    std::fs::write(&hold, "").expect("APPARATUS: the hold file");
    w.staged(KEEPER, &["trust", "drive", &person_fp], None);
    std::thread::sleep(Duration::from_secs(4));
    let held_back = can_drive(&w, PERSON, &second, S10);
    assert_ne!(
        held_back,
        Some(true),
        "APPARATUS: the daemon opened {KEEPER}'s key-package for {PERSON} while held (it holds \
         drive on S10): this vox was built without `test-knobs`, so arm 5 cannot be staged"
    );
    w.staged(AGENT, &["trust", "read", &person_fp], None);
    let cut = can_drive_becomes(&w, PERSON, &second, S9, false, Duration::from_secs(10));
    let still_waiting = can_drive(&w, PERSON, &second, S10);
    println!(
        "[proof] (5) with {KEEPER}'s package waiting for {PERSON}: its can_drive on S9 {cut:?}, \
         on S10 {still_waiting:?}"
    );
    std::fs::remove_file(&hold).expect("APPARATUS: the hold file");
    // A message from keeper starts a sync session, at whose end the waiting package is opened.
    w.staged(KEEPER, &["room", "post", &second, "the hold is over"], None);
    assert_eq!(
        cut,
        Some(false),
        "PRODUCT: {AGENT} took drive back from {PERSON}, yet while a key-package from {KEEPER} \
         (another author) waited for it, within 10 s it still read \"can_drive\":{cut:?} on S9"
    );
    let t5 = Instant::now();
    let landed = can_drive_becomes(&w, PERSON, &second, S10, true, Duration::from_secs(30));
    println!(
        "[proof] (5) after the hold, person's can_drive on S10: {landed:?} after {:.1}s",
        t5.elapsed().as_secs_f64()
    );
    assert_eq!(
        landed,
        Some(true),
        "APPARATUS: once the hold ended, {PERSON} still did not hold drive on {KEEPER}'s S10 \
         within 15 s ({landed:?}): no package from {KEEPER} was waiting, so arm 5 proved nothing"
    );

    // ---- (6) keeper's listing holds through drive given and taken back again and again ----
    let mut torn = Vec::new();
    let mut asked = 0usize;
    for round in 0..12 {
        if round % 2 == 0 {
            w.staged(
                AGENT,
                &["trust", "add", &person_fp, "--name", PERSON, "--drive"],
                None,
            );
        } else {
            w.staged(AGENT, &["trust", "read", &person_fp], None);
        }
        for _ in 0..8 {
            asked += 1;
            let (ok, out, err) = w.vox(KEEPER, &["room", "sessions", &second, "--json"], None);
            let shown = out
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .find(|v| v["id"] == S9 && v["open"] == true)
                .and_then(|v| v["can_drive"].as_bool());
            if !ok || shown != Some(true) {
                torn.push(format!("ok {ok}, can_drive {shown:?}: {}", err.trim()));
            }
        }
    }
    println!("[proof] (6) {KEEPER}'s listing, asked {asked} times over 12 drive changes of {PERSON}: {} torn", torn.len());
    assert!(
        torn.is_empty(),
        "PRODUCT: {KEEPER} keeps drive from {AGENT}, yet while {PERSON}'s drive was given and \
         taken back 12 times its `vox room sessions --json` failed or did not say \
         \"can_drive\":true for S9 {} of {asked} times: {torn:?}",
        torn.len()
    );
}

#[path = "support/optional_proof.rs"]
mod optional_proof;
optional_proof::not_run!(a_full_room_recovers_and_keeps_its_session_entries);

/// ADR-034 SR-1–SR-5: a real full filesystem, a held hook entry, and automatic recovery.
/// Optional because userspace filesystem mounting is not available on every runner. The
/// shipped CLI supplies every verdict; the sparse disk and filler are apparatus only. Last, a
/// split entry whose last part never came (a hook that died mid-send) must read as incomplete,
/// with Vox's "[Incomplete activity …]" mark on its line, whichever harness wrote it. Mutant:
/// the line mark taken out of `session_view::lines` (red: the prompt reads as if whole).
#[test]
#[cfg(feature = "optional-proofs")]
#[ignore = "optional real full-disk journey; run in release with optional-proofs"]
fn a_full_room_recovers_and_keeps_its_session_entries() {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = writeln!(
            std::io::stderr(),
            "OPTIONAL PROOF NOT RUN: needs userspace macOS disk images"
        );
    }
    #[cfg(target_os = "macos")]
    {
        watchdog::arm();
        std::fs::create_dir_all(SHORT_ROOT).expect("APPARATUS: short root");
        let tmp = tempfile::Builder::new()
            .prefix("full-")
            .tempdir_in(SHORT_ROOT)
            .expect("APPARATUS: scratch root");
        let root = tmp.path().to_path_buf();
        let mount = root.join("disk");
        for d in [&mount, &root.join("home"), &root.join("work")] {
            std::fs::create_dir_all(d).expect("APPARATUS: scratch directory");
        }
        let disk = root.join("scratch.sparseimage");
        let created = Command::new("/usr/bin/hdiutil")
            .args([
                "create",
                "-size",
                "64m",
                "-fs",
                "HFS+",
                "-volname",
                "VoxRecoveryProof",
                "-type",
                "SPARSE",
            ])
            .arg(&disk)
            .output()
            .expect("APPARATUS: hdiutil create");
        if !created.status.success() {
            let _ = writeln!(
                std::io::stderr(),
                "OPTIONAL PROOF NOT RUN: userspace disk image unavailable: {}",
                String::from_utf8_lossy(&created.stderr)
            );
            return;
        }
        let attached = Command::new("/usr/bin/hdiutil")
            .args(["attach", "-nobrowse", "-mountpoint"])
            .arg(&mount)
            .arg(&disk)
            .output()
            .expect("APPARATUS: hdiutil attach");
        if !attached.status.success() {
            let _ = writeln!(
                std::io::stderr(),
                "OPTIONAL PROOF NOT RUN: userspace mount unavailable: {}",
                String::from_utf8_lossy(&attached.stderr)
            );
            return;
        }
        struct Disk(PathBuf);
        impl Drop for Disk {
            fn drop(&mut self) {
                let _ = Command::new("/usr/bin/hdiutil")
                    .arg("detach")
                    .arg(&self.0)
                    .output();
            }
        }
        let disk_guard = Disk(mount.clone());
        let w = World {
            data: mount.join("data"),
            cfg: root.join("cfg"),
            root: root.clone(),
            _tmp: tmp,
        };
        w.staged(AGENT, &["node", "create", AGENT], None);
        w.staged(AGENT, &["node", "attach", AGENT], None);
        let daemon = Daemon(w.data.clone());
        w.staged(
            AGENT,
            &[
                "room",
                "create",
                "--passphrase-file",
                "-",
                "--name",
                "recovery",
            ],
            Some("room passphrase\n"),
        );
        let room = w
            .staged(AGENT, &["room", "list"], None)
            .split_whitespace()
            .next()
            .expect("APPARATUS: created room listed")
            .to_owned();
        let transcript = root.join("transcript.jsonl");
        std::fs::write(&transcript, "").expect("APPARATUS: transcript");
        let mut prompt = base("UserPromptSubmit", &root.join("work"), &transcript);
        prompt["prompt"] = "before the disk filled".into();
        w.hook_done(&room, &prompt);
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (_, seen, _) = w.vox(AGENT, &["room", "session", &room, SESSION], None);
            if seen.contains("before the disk filled") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "APPARATUS: initial Session never opened: {seen}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let filler = mount.join("filler");
        let mut f = std::fs::File::create(&filler).expect("APPARATUS: filler");
        let block = vec![0x5a; 1024 * 1024];
        while f.write_all(&block).is_ok() {}
        while f.write_all(&block[..4096]).is_ok() {}
        f.sync_all().expect("APPARATUS: flush filler");
        drop(f);
        let mut failure = String::new();
        for n in 0..128 {
            let (ok, out, err) = w.vox(
                AGENT,
                &[
                    "room",
                    "post",
                    &room,
                    &format!("force a durable write {n} {}", "x".repeat(60_000)),
                ],
                None,
            );
            if !ok {
                failure = format!("{out}{err}");
                break;
            }
        }
        assert!(
            !failure.is_empty(),
            "APPARATUS: disk filled but no room write failed"
        );
        let (_, status, err) = w.vox(AGENT, &["status"], None);
        assert!(status.contains("cannot save") && (status.contains("No space") || status.contains("os error 28")) && !status.contains("healthy: nothing"),
            "PRODUCT: a full room concealed the OS error or claimed healthy: post={failure}; status={status}{err}");
        println!("[proof] failed write and status: {failure}{status}");
        // The terminal UI is the actual product on a PTY; no app clicks or private values.
        use portable_pty::{CommandBuilder, NativePtySystem, PtySize, PtySystem as _};
        use std::io::Read as _;
        let pair = NativePtySystem::default()
            .openpty(PtySize {
                rows: 50,
                cols: 200,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("APPARATUS: TUI pty");
        let mut cmd = CommandBuilder::new(VOX);
        cmd.env_clear();
        for (key, value) in [
            ("HOME", root.join("home").display().to_string()),
            ("VOX_DATA_DIR", w.data.display().to_string()),
            ("VOX_CONFIG_DIR", w.cfg.display().to_string()),
            ("VOX_NODE", AGENT.to_owned()),
            ("TERM", "xterm-256color".to_owned()),
            ("PATH", "/usr/bin:/bin".to_owned()),
            ("VOX_PROXY", "127.0.0.1:0".to_owned()),
        ] {
            cmd.env(key, value);
        }
        struct Tui(Box<dyn portable_pty::Child + Send + Sync>);
        impl Drop for Tui {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let tui = Tui(pair.slave.spawn_command(cmd).expect("APPARATUS: start TUI"));
        drop(pair.slave);
        let mut reader = pair
            .master
            .try_clone_reader()
            .expect("APPARATUS: TUI reader");
        let mut input = pair.master.take_writer().expect("APPARATUS: TUI writer");
        let screen = std::sync::Arc::new(std::sync::Mutex::new(vt100::Parser::new(50, 200, 0)));
        let sink = std::sync::Arc::clone(&screen);
        let master = pair.master;
        std::thread::spawn(move || {
            let _master = master;
            let mut bytes = [0; 8192];
            while let Ok(n) = reader.read(&mut bytes) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().process(&bytes[..n]);
            }
        });
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let shown = screen.lock().unwrap().screen().contents();
            if shown.contains("cannot save") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: TUI room list hid cannot-save state: {shown}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        input.write_all(b"\r").expect("APPARATUS: select room");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let shown = screen.lock().unwrap().screen().contents();
            if shown.contains("No space left on device") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: TUI room hid its original OS cause: {shown}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }

        // Fill the actual hold through Claude's hook while the filesystem still cannot save.
        // Hooks split long activity before queueing it; no internal queue counter is a verdict.
        prompt["prompt"] = ("x".repeat(6 * 1024 * 1024)).into();
        let said = w.hook_done(&room, &prompt);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let log = std::fs::read_to_string(w.data.join(".daemon/log")).unwrap_or_default();
            if log.lines().any(|line| {
                line.contains(SESSION)
                    && line.contains("held entries")
                    && line.contains("hold filled")
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "PRODUCT: a full room received 6 MiB of hook activity but never reported its overflowing hold; the hook answered {said}: {log}");
            std::thread::sleep(Duration::from_millis(100));
        }
        // A small final entry is within the retained tail. It must reach the Session together
        // with a readable account of the earlier entries that were lost at the bound.
        prompt["prompt"] = "held while the room cannot save".into();
        w.hook_done(&room, &prompt);
        std::fs::remove_file(&filler).expect("APPARATUS: free disk space");
        let deadline = Instant::now() + Duration::from_secs(90);
        let (seen, status) = loop {
            let (_, seen, _) = w.vox(AGENT, &["room", "session", &room, SESSION], None);
            let (_, status, _) = w.vox(AGENT, &["status"], None);
            if seen.contains("held while the room cannot save")
                && status.contains("recovered; it can save again")
            {
                break (seen, status);
            }
            assert!(Instant::now() < deadline, "PRODUCT: room did not recover and retain its Session without restart: session={seen}; status={status}");
            std::thread::sleep(Duration::from_millis(500));
        };
        assert!(
            !status.contains("cannot save"),
            "PRODUCT: recovered room kept its cannot-save badge: {status}"
        );
        // Recovery writes the loss notice before the retained tail. Follow the CLI's own
        // older-page command until its page is reached, as a person opening older Details does.
        let mut before: Option<String> = None;
        let mut cursors = std::collections::BTreeSet::new();
        let mut pages = 0;
        let loss = loop {
            let mut args = vec!["room", "session", &room, SESSION, "--json", "--details"];
            if let Some(cursor) = before.as_deref() {
                args.extend(["--before", cursor]);
            }
            let (ok, detail_json, err) = w.vox(AGENT, &args, None);
            assert!(
                ok,
                "PRODUCT: recovered Session Details page could not be read: {err}"
            );
            pages += 1;
            if let Some(notice) = detail_json
                .lines()
                .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                .find_map(|value| {
                    value["details"]["notice"]
                        .as_str()
                        .filter(|text| text.contains("lost while held"))
                        .map(str::to_owned)
                })
            {
                break notice;
            }
            // JSON contains only the entries; the advertised --before cursor is on stderr.
            let next = err.lines()
                .find_map(|line| line.split_once("--before ")
                    .and_then(|(_, rest)| rest.split_whitespace().next()))
                .unwrap_or_else(|| panic!(
                    "PRODUCT: Session Details omitted the full loss notice after reading all {pages} pages: {}",
                    detail_json.chars().take(1000).collect::<String>()));
            assert!(cursors.insert(next.to_owned()),
                "PRODUCT: Session's older-page command repeated cursor {next}, so older Details cannot be reached");
            before = Some(next.to_owned());
        };
        println!("[proof] read {pages} Session Details pages to reach the complete loss notice");
        let count = loss
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0);
        let sequences: Vec<u64> = loss
            .split("(uncommitted held item ")
            .skip(1)
            .filter_map(|part| part.split(')').next()?.parse().ok())
            .collect();
        let timestamps = ["from user at ", "through user at "].iter().all(|label| {
            loss.split_once(label)
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .and_then(|value| value.parse::<u64>().ok())
                .is_some_and(|value| value > 0)
        });
        assert!(count > 0 && timestamps && sequences.len() == 2 && sequences[0] <= sequences[1] && (loss.contains("No space") || loss.contains("os error 28")),
            "PRODUCT: overflow notice did not name how many entries, their first and last kind/time/sequence, and the save failure: {loss}");
        println!("[proof] held tail arrived after overflow and Session Details names exactly what was lost: {loss}");
        let (ok, out, err) = w.vox(
            AGENT,
            &["room", "post", &room, "saved after recovery"],
            None,
        );
        assert!(
            ok,
            "PRODUCT: recovered room still refused a post: {out}{err}"
        );
        println!("[proof] room recovered without restarting; held entry reached its Session: {seen}{status}");
        // A hook that dies after sending the first two of a long prompt's three parts (its turn
        // timed out, it was killed): the apparatus speaks the hook's own daemon request. Those
        // parts are saved; the entry must read as incomplete, not as a prompt that simply ends.
        // Its first part is longer than a line shows, so the line itself must say so.
        let texts = [
            format!("SPLIT-PROMPT-PART-1 {}", "x".repeat(400)),
            "SPLIT-PROMPT-PART-2".to_owned(),
        ];
        let parts = texts
            .iter()
            .zip(1..)
            .map(|(text, i)| {
                serde_json::json!({"v": 1, "session": SESSION, "kind": "user", "ts": 1,
                    "text": text, "part": [i, 3]})
                .to_string()
            })
            .collect::<Vec<_>>();
        let sent = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("APPARATUS: runtime")
            .block_on(async {
                vox_core::node::daemonipc::DaemonClient::open(&w.data.join(".daemon/vox.sock"))
                    .await?
                    .request(vox_core::node::daemonipc::DaemonRequest::SessionActivity {
                        node: vox_core::node::paths::NodeName::parse(AGENT)
                            .expect("APPARATUS: node"),
                        session: SESSION.into(),
                        bodies: parts,
                        call: None,
                    })
                    .await
            });
        assert!(
            matches!(
                sent,
                Ok(vox_core::node::daemonipc::DaemonFrame::SessionActivity(
                    vox_core::node::daemonipc::SessionAdmission::Committed { .. }
                ))
            ),
            "APPARATUS: the dying hook's parts were not committed: {sent:?}"
        );
        // Both saved parts are read as one prompt (its index may still be catching up with the
        // write; Details show the whole text), and its line says it is incomplete.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (ok, shown, err) = w.vox(
                AGENT,
                &["room", "session", &room, SESSION, "--details"],
                None,
            );
            if ok && shown.contains("xSPLIT-PROMPT-PART-2") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: the saved parts of an unfinished prompt were not read as one: {shown}{err}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        let (ok, shown, err) = w.vox(AGENT, &["room", "session", &room, SESSION], None);
        let line = shown
            .lines()
            .find(|line| line.contains("SPLIT-PROMPT-PART-1"))
            .unwrap_or_default();
        assert!(
            ok && line.contains("[Incomplete activity: one or more parts are unavailable]"),
            "PRODUCT: a prompt missing its last part read as if whole: line={line:?}; session={shown}{err}"
        );
        println!("[proof] a split entry missing its last part reads as incomplete: {line}");
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let shown = screen.lock().unwrap().screen().contents();
            if shown.contains("recovered; it can save again") && !shown.contains("cannot save") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: TUI did not replace cannot-save with recovered: {shown}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        println!(
            "[proof] TUI showed cannot-save and OS cause, then recovered and cleared the failure"
        );
        drop(tui);
        drop(daemon);
        drop(disk_guard);
    }
}

/// A late member reads steps only after its join and drive grant, including through a relay.
#[test]
#[ignore = "real binary, production Argon2id; run in release"]
fn a_sessions_steps_start_at_the_later_of_join_and_drive() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();
    let transcript = w.root.join("forward-session.jsonl");
    std::fs::write(&transcript, "").expect("APPARATUS: transcript");
    let mut prompt = base("UserPromptSubmit", &w.root.join("work"), &transcript);
    let read = |node: &str, wanted: &str| {
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            let (_, shown, err) = w.vox(node, &["room", "session", &room, SESSION], None);
            if shown.contains(wanted) {
                break shown;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: {node} never read its eligible Session step {wanted:?}: {shown}{err}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    prompt["prompt"] = "STEP BEFORE LATE JOIN".into();
    w.hook_done(&room, &prompt);
    read(PERSON, "STEP BEFORE LATE JOIN");
    let agent_fp = w.staged(AGENT, &["id"], None).trim().to_owned();
    let link = w
        .staged(PERSON, &["room", "link", &room], None)
        .trim()
        .to_owned();
    let late = "late-member";
    w.staged(late, &["node", "create", late], None);
    w.staged(late, &["node", "attach", late], None);
    let late_fp = w.staged(late, &["id"], None).trim().to_owned();
    // Drive was granted first; the later join still sets the history boundary.
    w.staged(
        AGENT,
        &["trust", "add", &late_fp, "--name", late, "--drive"],
        None,
    );
    w.staged(late, &["trust", "add", &agent_fp, "--name", AGENT], None);
    w.staged(
        late,
        &["room", "join", "--passphrase-file", "-", &link],
        Some("room passphrase\n"),
    );
    prompt["prompt"] = "STEP AFTER LATE JOIN".into();
    w.hook_done(&room, &prompt);
    let shown = read(late, "STEP AFTER LATE JOIN");
    assert!(
        !shown.contains("STEP BEFORE LATE JOIN"),
        "PRODUCT: a late member received prejoin Session history: {shown}"
    );

    read(PERSON, "STEP AFTER LATE JOIN");
    // The author and recipient need not be online together for later, eligible steps.
    w.staged(late, &["node", "detach", late], None);
    prompt["prompt"] = "STEP RELAYED AFTER JOIN".into();
    w.hook_done(&room, &prompt);
    read(PERSON, "STEP RELAYED AFTER JOIN");
    w.staged(AGENT, &["node", "detach", AGENT], None);
    w.staged(late, &["node", "attach", late], None);
    let shown = read(late, "STEP RELAYED AFTER JOIN");
    assert!(
        !shown.contains("STEP BEFORE LATE JOIN"),
        "PRODUCT: a relay supplied prejoin Session history: {shown}"
    );
    w.staged(AGENT, &["node", "attach", AGENT], None);

    let later_drive = "later-drive";
    w.staged(later_drive, &["node", "create", later_drive], None);
    w.staged(later_drive, &["node", "attach", later_drive], None);
    let reader_fp = w.staged(later_drive, &["id"], None).trim().to_owned();
    w.staged(
        AGENT,
        &["trust", "add", &reader_fp, "--name", later_drive],
        None,
    );
    w.staged(
        later_drive,
        &["trust", "add", &agent_fp, "--name", AGENT],
        None,
    );
    w.staged(
        later_drive,
        &["room", "join", "--passphrase-file", "-", &link],
        Some("room passphrase\n"),
    );
    prompt["prompt"] = "STEP AFTER JOIN BEFORE DRIVE".into();
    w.hook_done(&room, &prompt);
    read(PERSON, "STEP AFTER JOIN BEFORE DRIVE");
    w.staged(
        AGENT,
        &["trust", "add", &reader_fp, "--name", later_drive, "--drive"],
        None,
    );
    prompt["prompt"] = "STEP AFTER DRIVE GRANT".into();
    w.hook_done(&room, &prompt);
    let shown = read(later_drive, "STEP AFTER DRIVE GRANT");
    assert!(
        !shown.contains("STEP BEFORE LATE JOIN") && !shown.contains("STEP AFTER JOIN BEFORE DRIVE"),
        "PRODUCT: gaining drive backfilled earlier Session steps: {shown}"
    );
    println!("[proof] current peers enforce join/drive boundaries at the author and relay");
}

/// Leaving deletes the node's room. Rejoining gives even its author only later Session steps.
/// The leave also unbinds the author's session from the room: it works in no room until it is
/// moved there deliberately (`vox agent room`; a later hook never restores a left room, ADR-029
/// RB-4/RB-5, `wake::clear_room_bindings`).
#[test]
#[ignore = "real binary, production Argon2id; run in release"]
fn a_rejoined_author_is_not_sent_its_old_session_steps() {
    watchdog::arm();
    let (w, _daemon, room) = World::setup();
    let transcript = w.root.join("author-rejoin.jsonl");
    std::fs::write(&transcript, "").expect("APPARATUS: author transcript");
    let mut prompt = base("UserPromptSubmit", &w.root.join("work"), &transcript);
    prompt["prompt"] = "own step before leaving the room".into();
    w.hook_done(&room, &prompt);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, text, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
        if text.contains("own step before leaving the room") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "APPARATUS: relay did not receive the old author step: {text}{err}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let link = w
        .staged(PERSON, &["room", "link", &room], None)
        .trim()
        .to_owned();
    w.staged(AGENT, &["room", "leave", &room], None);
    w.staged(
        AGENT,
        &["room", "join", "--passphrase-file", "-", &link],
        Some("room passphrase\n"),
    );
    w.staged(
        AGENT,
        &["room", "post", &room, "author returned after leaving"],
        None,
    );
    w.staged(AGENT, &["agent", "room", &room, "--session", SESSION], None);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = w.staged(PERSON, &["room", "read", &room], None);
        if text.contains("author returned after leaving") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "APPARATUS: relay did not learn the author's new membership: {text}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    prompt["prompt"] = "new step after author rejoined".into();
    w.hook_done(&room, &prompt);
    let read_new = |wanted: &str, phase: &str| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (_, text, err) = w.vox(PERSON, &["room", "session", &room, SESSION], None);
            if text.contains(wanted) {
                break text;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: {phase}, the reader could not read {wanted:?} in the Session: {text}{err}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    read_new(
        "new step after author rejoined",
        "after the author rejoined",
    );
    // The other direction: a returned reader needs a fresh release at its new membership,
    // while its old delivery record must not backfill the previous membership's steps.
    let link = w
        .staged(AGENT, &["room", "link", &room], None)
        .trim()
        .to_owned();
    w.staged(PERSON, &["room", "leave", &room], None);
    w.staged(
        PERSON,
        &["room", "join", "--passphrase-file", "-", &link],
        Some("room passphrase\n"),
    );
    w.staged(
        PERSON,
        &["room", "post", &room, "reader returned after leaving"],
        None,
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = w.staged(AGENT, &["room", "read", &room], None);
        if text.contains("reader returned after leaving") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "APPARATUS: author did not learn its reader's new membership: {text}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    prompt["prompt"] = "new step after reader rejoined".into();
    w.hook_done(&room, &prompt);
    let read_returned = |phase: &str| {
        let text = read_new("new step after reader rejoined", phase);
        assert!(
            !text.contains("new step after author rejoined")
                && !text.contains("own step before leaving the room"),
            "PRODUCT: {phase}, the reader backfilled its prior membership's Session steps: {text}"
        );
    };
    read_returned("after the reader rejoined");

    // #1791: an ordinary post after the last Session control must not leave the reader
    // refreshing forever. See the post arrive before asking for the same Session again.
    let marker = "ordinary message after return";
    w.staged(AGENT, &["room", "post", &room, marker], None);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (_, shown, err) = w.vox(PERSON, &["room", "read", &room], None);
        if shown.contains(marker) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "PRODUCT: rejoined reader never saw the author's later post: {shown}{err}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    read_returned("after the author's later chat post");
    println!("[proof] author and reader rejoin receive new Session steps without backfilling the prior membership");
}

// ---- ADR-056 Proof 1: work goes on, and is seen, while history expires ------------------------

/// Whether `node` keeps the room's Session steps `secs` seconds, as `vox status` says.
#[cfg(feature = "test-knobs")]
fn steps_kept(w: &World, node: &str, room: &str, secs: u64) -> bool {
    let (ok, out, _) = w.vox(node, &["status", "--json"], None);
    ok && serde_json::from_str::<serde_json::Value>(&out).is_ok_and(|status| {
        status["rooms"].as_array().is_some_and(|rooms| {
            rooms
                .iter()
                .any(|r| (r["id"] == room || r["name"] == "work") && r["step_retention"] == secs)
        })
    })
}

#[cfg(feature = "test-knobs")]
#[test]
#[ignore = "real binary, test-knobs; run in release"]
fn an_agent_keeps_working_and_is_seen_working_while_its_rooms_history_expires() {
    const STEPS: u64 = 15;
    watchdog::arm();
    test_knobs::require(&["VOX_TEST_ACTIVITY_PASS_FILE"]);
    let (w, _daemon, room) = World::setup();
    // Apparatus: a pass, if any begins, takes no step. Removals that are exact begin none.
    std::fs::write(w.root.join("activity-pass"), "hold 0\n")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot stage the pass: {e}"));
    w.staged(
        PERSON,
        &["room", "retention", &room, "--steps", &STEPS.to_string()],
        None,
    );
    for node in [PERSON, AGENT] {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !steps_kept(&w, node, &room, STEPS) {
            assert!(
                Instant::now() < deadline,
                "PRODUCT (staging): {node} never kept the room's Session steps {STEPS} s"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    let work = w.root.join("work");
    let transcript = Transcript(work.join(format!("{SESSION}.jsonl")));
    std::fs::write(&transcript.0, "")
        .unwrap_or_else(|e| panic!("APPARATUS: cannot make the transcript: {e}"));
    w.hook_done(
        &room,
        &with(
            base("UserPromptSubmit", &work, &transcript.0),
            serde_json::json!({ "prompt": "List the big files, one by one.", "prompt_id": "p-1" }),
        ),
    );
    // One tool call through the hook as Claude Code runs it; every hook must finish (PRODUCT).
    let mut calls = 0usize;
    let mut call = |command: &str, output: &str| {
        calls += 1;
        let id = format!("toolu_{calls:05}");
        let input = serde_json::json!({ "command": command, "description": command });
        w.hook_done(
            &room,
            &with(
                base("PreToolUse", &work, &transcript.0),
                serde_json::json!({ "tool_name": "Bash", "tool_input": input, "tool_use_id": id }),
            ),
        );
        transcript.tool_result(&id, output, false);
        w.hook_done(
            &room,
            &with(
                base("PostToolUse", &work, &transcript.0),
                serde_json::json!({
                    "tool_name": "Bash", "tool_input": input, "tool_use_id": id,
                    "tool_response": { "stdout": output, "stderr": "", "interrupted": false },
                    "duration_ms": 5,
                }),
            ),
        );
    };
    // About 200 KB a call, stored in parts, for longer than the steps are kept: the first
    // expire and are removed while the Session goes on.
    let began = Instant::now();
    let mut large = 0usize;
    while began.elapsed() < Duration::from_secs(STEPS + 30) {
        let output: String = (1..=3300)
            .map(|i| format!("big-{large:04}-{i:05} the quick brown fox jumps over the lazy dog\n"))
            .collect();
        call(&format!("cat big-{large}.txt"), &output);
        large += 1;
    }
    println!(
        "[proof] {large} tool calls of about 200 KB in {:?}; the first are past their {STEPS} s",
        began.elapsed()
    );
    let mark = format!("MARK-{}", std::process::id());
    call(&format!("echo {mark}"), &mark);
    let posted = Instant::now();
    // The Session keeps running with small steps; the large outputs go on expiring.
    let mut seen = None;
    let mut last = String::new();
    let mut small = 0usize;
    while posted.elapsed() < Duration::from_secs(30) {
        call(&format!("echo tick-{small}"), &format!("tick-{small}"));
        small += 1;
        let (ok, plain, err) = w.vox(AGENT, &["room", "session", &room, SESSION], None);
        if ok && plain.contains(&mark) {
            seen = Some(posted.elapsed());
            break;
        }
        last = format!("{plain}{err}");
    }
    let log = std::fs::read_to_string(w.data.join(".daemon/log")).unwrap_or_default();
    if let Some((name, _)) = std::env::vars().find(|(k, _)| k.starts_with("VOX_MUTANT_D56_")) {
        assert!(
            log.contains(name.as_str()),
            "APPARATUS: {name} was asked for and no daemon engaged it"
        );
        println!("[daemon] {name} engaged");
    }
    println!("[proof] the marked step was seen {seen:?} after it was posted, {small} steps on");
    assert!(
        seen.is_some(),
        "PRODUCT: the step posted after expiry began ({mark}) was never shown on the Session's \
         page while the Session ran ({small} steps over 30 s); the page said:\n{last}"
    );
    // The admin now keeps steps an hour, so the turn's last steps stay to be read; the expired
    // large outputs still leave.
    w.staged(
        PERSON,
        &["room", "retention", &room, "--steps", "3600"],
        None,
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    while !steps_kept(&w, AGENT, &room, 3600) {
        assert!(
            Instant::now() < deadline,
            "PRODUCT (staging): {AGENT} never kept the room's Session steps an hour"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let reply = "Done: the big files are listed.";
    w.hook_done(
        &room,
        &with(
            base("Stop", &work, &transcript.0),
            serde_json::json!({ "stop_hook_active": false, "last_assistant_message": reply }),
        ),
    );
    // Once it stops, the listing and the page are complete and say nothing is catching up.
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let (listed_ok, listed, listed_err) = w.vox(AGENT, &["room", "sessions", &room], None);
        let (page_ok, page, page_err) = w.vox(AGENT, &["room", "session", &room, SESSION], None);
        let complete = listed_ok
            && page_ok
            && listed.contains(&SESSION[..8])
            && page.contains(&mark)
            && page.contains(&format!("reply: {reply}"))
            && page.contains("— turn ended —");
        let marked = listed.contains("provisional") || page.contains("catching up");
        if complete && !marked {
            println!("[proof] after the turn, `vox room session`:\n{page}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "PRODUCT: 180 s after the Session's turn ended its listing and page were not complete \
             and unmarked; `vox room sessions` said:\n{listed}{listed_err}\n`vox room session` \
             said:\n{page}{page_err}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}
