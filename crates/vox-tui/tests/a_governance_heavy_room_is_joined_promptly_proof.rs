//! V210-71 (#262) — **a room with a long governance history is joined promptly**, through the
//! shipped binary.
//!
//! Every consent and every revocation is a governance entry, and a node folds them into its
//! evaluator: who is an admin, which epoch is in force, who may read whom. A joiner's first sync
//! brings the whole governance history at once, and each synced governance entry rebuilt the
//! evaluator from scratch — an O(N^3) causal closure plus a signature check of every entry —
//! under the room's lock. So the joiner's first sync of a room with a few hundred consents took
//! minutes, and its own posts and reads waited behind it. The fix folds a run of governance
//! entries in once, verifies each signature once, and computes the closure in O(N^2).
//!
//! **Staging.** Every node is the real `vox` binary, set up as a person sets it up: an anchor
//! (`vox node`), a host `vox daemon` that creates a room, and [`MEMBERS`] members that join it,
//! each trusting the host and trusted by it with `vox trust add`. Each member then changes its mind
//! [`CYCLES`] times — `vox trust remove` and `vox trust add` of the host — each of which puts a
//! consent revocation or a consent grant on the room's log. The members do so at the same time:
//! every trust change costs one production Argon2id check of the operator's passphrase, so one
//! node making all of them took minutes on a busy machine. Only then does a newcomer, which the
//! host trusts and which trusts the host (a node reads only members its owner trusts, V210-118),
//! join with `vox room join`.
//!
//! **Asserted.**
//! 1. The history exists: at least [`MIN_ENTRIES`] of the members' trust changes succeeded (each
//!    is one governance entry). Fewer is `PRODUCT (staging)`: vox refused trust changes.
//! 2. **The join, from the start of the attempt that got in to the newcomer reading a post the
//!    host made after it, takes less than [`JOIN_BOUND`] of work** — its time less the two steps
//!    that are the joiner's own CPU and nothing else: the admission puzzle (`solve`) and sealing
//!    the room key (`seal`), as the newcomer's daemon reports them in `join got in — …`. That span
//!    holds the whole join and the first sync, which has to fold the whole governance history (the
//!    host's consent to the newcomer is the last of it). The two CPU steps are subtracted because
//!    on a loaded machine they alone take tens of seconds (a 3.7 s solve on this one, idle), and
//!    they are the same with the defect or without it; a join refused and retried is timed from
//!    the attempt that got in.
//! 3. After its join returns, the read lands **within [`READ_BOUND`]**.
//! 4. Meanwhile the newcomer's own `vox room post`, once a second, **each return within
//!    [`POST_BOUND`]**: the room's lock is not held for the fold.
//! 5. **A crash while catching up costs only time** (ADR-054 Amendment 5: a join's catch-up does
//!    not flush each entry to disk). A second newcomer joins, the host posts, and the second
//!    newcomer's daemon is killed (SIGKILL) while it has not yet read that post; started again,
//!    it reads the host's post within [`READ_CAP`] and posts.
//!
//! **Mutation that must turn it red.** Rebuild the evaluator from scratch for every synced
//! governance entry, with the cubic closure and every signature checked again (revert this fix's
//! `evaluator.rs` and `channel.rs`): the newcomer's first sync then takes tens of seconds to
//! minutes, and its read and its posts wait behind it. Claim 5 has no mutant that a person could
//! see: a crash returns the store to its last flush, and what was lost is fetched again; it rests
//! on review (ADR-054 Amendment 5).

#![cfg(unix)]

#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;
#[path = "support/world.rs"]
mod world;

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use world::{args, vox_once, VoxProc, IDENTITY, VOX};

/// Members making trust changes at the same time.
const MEMBERS: usize = 6;
/// How many times each member withdraws and restores its trust in the host: two governance
/// entries each, so 300 in all.
const CYCLES: usize = 25;
/// Governance entries the history must hold for the measurement to mean anything.
const MIN_ENTRIES: usize = 280;
/// The join's work, from the start of the attempt that got in to the read showing the host's post,
/// less its `solve` and `seal`. The decider's bound (2026-12-06, ADR-054 Amendment 5), lifted
/// from 4 s: a newcomer admits the room's whole governance history before the host's post.
const JOIN_BOUND: Duration = Duration::from_secs(10 * DEBUG_SCALE);
/// From the newcomer's `vox room join` returning to its read showing the host's post: the same
/// bound, since that read waits for the same catch-up.
const READ_BOUND: Duration = Duration::from_secs(10 * DEBUG_SCALE);
/// Any one of the newcomer's posts while it catches up. Measured: 68 ms with the fix, 8.3 s with
/// the evaluator rebuilt per entry.
const POST_BOUND: Duration = Duration::from_secs(2 * DEBUG_SCALE);
/// **The unoptimized build's bounds are the release bounds times this.** It does the same work
/// about eight times slower: the join's work measured 6.42 s in debug against 0.70–0.85 s in
/// release, and a post 4.03 s against 68 ms. Unscaled, a debug run of the fixed build failed
/// every bound; the release bounds above are the measured ones and are unchanged.
const DEBUG_SCALE: u64 = if cfg!(debug_assertions) { 8 } else { 1 };
/// The cap on any one verb, so a stopped node is reported rather than waited on.
const VERB_CAP: Duration = Duration::from_secs(120);
/// How long the read is polled for before the verdict, so a red says how slow it was.
const READ_CAP: Duration = Duration::from_secs(240);
const SETUP: Duration = Duration::from_secs(120);
const ROOM_PASS: &str = "room passphrase";

fn vox_in(data: &Path, argv: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(VOX)
        .args(argv)
        .env("VOX_DATA_DIR", data)
        .env("VOX_CONFIG_DIR", data.join("cfg"))
        .env("VOX_IDENTITY_PASSPHRASE", IDENTITY)
        .env_remove("VOX_ROOM_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS (harness): run vox");
    child
        .stdin
        .take()
        .expect("APPARATUS: a piped stdio handle")
        .write_all(stdin.as_bytes())
        .expect("PRODUCT (staging): vox exited without reading its stdin");
    let out = child
        .wait_with_output()
        .expect("APPARATUS (harness): vox finished");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Run a one-shot `vox` verb, killing it (by PID) if it has not finished in `cap`. Returns
/// whether it succeeded, how long it ran, and what it printed.
fn vox_timed(data: &Path, argv: &[&str], cap: Duration) -> (bool, Duration, String) {
    let out_file = data.join(format!("timed-{}.out", std::process::id()));
    let t0 = Instant::now();
    let mut child = Command::new(VOX)
        .args(argv)
        .env("VOX_DATA_DIR", data)
        .env("VOX_CONFIG_DIR", data.join("cfg"))
        .env("VOX_IDENTITY_PASSPHRASE", IDENTITY)
        .env_remove("VOX_ROOM_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            std::fs::File::create(&out_file).expect("APPARATUS: create a staging file"),
        ))
        .stderr(Stdio::from(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&out_file)
                .expect("APPARATUS: open a log file"),
        ))
        .spawn()
        .expect("APPARATUS (harness): run vox");
    let ok = loop {
        if let Some(status) = child.try_wait().expect("APPARATUS: poll a child process") {
            break status.success();
        }
        if t0.elapsed() >= cap {
            let _ = child.kill();
            let _ = child.wait();
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let took = t0.elapsed();
    (
        ok,
        took,
        std::fs::read_to_string(&out_file).unwrap_or_default(),
    )
}

fn daemon(name: &str, data: &Path, spec: &str, pass_file: &Path) -> VoxProc {
    let p = VoxProc::spawn(
        name,
        data,
        &args(&[
            "daemon",
            "--listen",
            "127.0.0.1:0",
            "--anchor",
            spec,
            "--passphrase-file",
            pass_file
                .to_str()
                .expect("APPARATUS: a path that is not UTF-8"),
        ]),
    );
    let deadline = Instant::now() + SETUP;
    while Instant::now() < deadline {
        if vox_once(data, &args(&["room", "list"])).0 {
            return p;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("PRODUCT (staging): {name}'s daemon never answered `vox room list`");
}

fn fingerprint(data: &Path) -> String {
    let (ok, out, err) = vox_once(data, &args(&["id"]));
    assert!(ok, "PRODUCT (staging): vox id: {err}");
    out.trim().to_owned()
}

fn trust(data: &Path, verb: &str, fp: &str, name: &str) -> bool {
    let mut argv = vec!["trust", verb, fp];
    if verb == "add" {
        argv.extend(["--name", name]);
    }
    let (ok, out, err) = vox_once(data, &args(&argv));
    if !ok {
        eprintln!("[proof] `vox trust {verb}` said: {} {}", out.trim(), err.trim());
    }
    ok
}

#[test]
#[ignore = "real vox processes, production Argon2id and hundreds of trust changes; run in release"]
fn a_room_with_hundreds_of_consents_is_joined_promptly() {
    watchdog::arm();
    let tmp = tempfile::tempdir().expect("APPARATUS: no temp dir");
    let dir = |n: &str| {
        let d = tmp.path().join(n);
        std::fs::create_dir_all(d.join("cfg")).expect("APPARATUS: create a staging directory");
        d
    };
    let (anchor_dir, host_dir, newcomer_dir) = (dir("anchor"), dir("host"), dir("newcomer"));
    let pass_file = tmp.path().join("identity.pass");
    std::fs::write(&pass_file, format!("{IDENTITY}\n")).expect("APPARATUS: write a staging file");

    // ---- staging, all through the shipped binary ----------------------------------------
    let mut anchor = VoxProc::spawn(
        "anchor",
        &anchor_dir,
        &args(&["node", "--listen", "127.0.0.1:0"]),
    );
    let spec = anchor
        .expect_line("the anchor's spec", |l| l.contains("@/ip4/127.0.0.1/udp/"))
        .split_whitespace()
        .find(|w| w.contains("@/ip4/127.0.0.1/udp/"))
        .expect("APPARATUS: the line matched for the spec holds it")
        .to_owned();
    let host_fp = fingerprint(&host_dir);
    let newcomer_fp = fingerprint(&newcomer_dir);
    let members: Vec<(String, std::path::PathBuf, String)> = (1..=MEMBERS)
        .map(|i| {
            let name = format!("member{i}");
            let d = dir(&name);
            let fp = fingerprint(&d);
            (name, d, fp)
        })
        .collect();
    let _host = daemon("host", &host_dir, &spec, &pass_file);
    let _members: Vec<VoxProc> = members
        .iter()
        .map(|(name, d, _)| daemon(name, d, &spec, &pass_file))
        .collect();

    let (ok, out, err) = vox_in(
        &host_dir,
        &["room", "create", "--passphrase-file", "-", "--name", "team"],
        ROOM_PASS,
    );
    assert!(ok, "PRODUCT (staging): room create: {out}\n{err}");
    let (_, list, _) = vox_once(&host_dir, &args(&["room", "list"]));
    let prefix = list
        .split_whitespace()
        .next()
        .expect("PRODUCT (staging): the new room in `vox room list`")
        .to_owned();
    let (ok, link, err) = vox_once(&host_dir, &args(&["room", "link", &prefix]));
    assert!(ok, "PRODUCT (staging): room link: {err}");
    let link = link.trim().to_owned();
    // Which attempt got in, and when it started: `None` if none did.
    let attempts = |data: &Path, who: &str| {
        (1..=6).find_map(|attempt| {
            let started = Instant::now();
            let (ok, out, err) = vox_in(
                data,
                &["room", "join", "--passphrase-file", "-", &link],
                ROOM_PASS,
            );
            if !ok {
                eprintln!("[proof] {who}'s join attempt {attempt} refused: {out} {err}");
                std::thread::sleep(Duration::from_secs(5));
            }
            ok.then_some((attempt, started))
        })
    };
    let join = |data: &Path, who: &str| attempts(data, who).is_some();
    let t_setup = Instant::now();
    for (name, d, fp) in &members {
        assert!(join(d, name), "PRODUCT (staging): {name} could not join");
        assert!(
            trust(d, "add", &host_fp, "host"),
            "PRODUCT (staging): {name} could not trust the host"
        );
        assert!(
            trust(&host_dir, "add", fp, name),
            "PRODUCT (staging): the host could not trust {name}"
        );
    }
    println!(
        "[proof] {MEMBERS} members joined and trusted in {:?}",
        t_setup.elapsed()
    );
    let (ok, _, err) = vox_once(&host_dir, &args(&["room", "post", &prefix, "hello"]));
    assert!(ok, "PRODUCT (staging): first post: {err}");
    let (_, rows, _) = vox_once(&host_dir, &args(&["room", "read", &prefix, "--json"]));
    let room = rows
        .lines()
        .find_map(|l| {
            serde_json::from_str::<serde_json::Value>(l)
                .ok()?
                .get("room")?
                .as_str()
                .map(str::to_owned)
        })
        .expect("PRODUCT (staging): the host's read names its room");

    // ---- the governance history: every member changes its mind, again and again --------
    let t_hist = Instant::now();
    let entries: usize = std::thread::scope(|scope| {
        let flips: Vec<_> = members
            .iter()
            .map(|(name, d, _)| {
                let host_fp = &host_fp;
                scope.spawn(move || {
                    let mut made = 0usize;
                    for i in 1..=CYCLES {
                        for verb in ["remove", "add"] {
                            if trust(d, verb, host_fp, "host") {
                                made += 1;
                            } else {
                                eprintln!("[proof] {name} cycle {i}: trust {verb} refused");
                            }
                        }
                    }
                    made
                })
            })
            .collect();
        flips
            .into_iter()
            .map(|t| t.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .sum()
    });
    println!(
        "[proof] history: {entries} trust changes by {MEMBERS} members in {:?}",
        t_hist.elapsed()
    );
    assert!(
        entries >= MIN_ENTRIES,
        "PRODUCT (staging): only {entries} of {} trust changes succeeded (need {MIN_ENTRIES})",
        MEMBERS * CYCLES * 2
    );

    // ---- the newcomer and the host trust each other before it joins ----------------------
    // Both ways: a node reads only the members its owner trusts (V210-118), so a newcomer that
    // had not trusted the host would never read the host's post, however fast its sync.
    assert!(
        trust(&host_dir, "add", &newcomer_fp, "newcomer"),
        "PRODUCT (staging): the host could not trust the newcomer"
    );
    assert!(
        trust(&newcomer_dir, "add", &host_fp, "host"),
        "PRODUCT (staging): the newcomer could not trust the host"
    );
    let newcomer = daemon("newcomer", &newcomer_dir, &spec, &pass_file);
    let t_join = Instant::now();
    let Some((tries, got_in_from)) = attempts(&newcomer_dir, "newcomer") else {
        panic!("PRODUCT: the newcomer could not join");
    };
    let joined = Instant::now();
    // The newcomer's daemon names each step of its join: `vox: node <name>: join got in — board
    // …, solve …` (the node's name in each line since 8fc345cf6).
    let steps: Vec<String> = newcomer
        .said_since(t_join)
        .into_iter()
        .filter(|l| l.contains(": join "))
        .collect();
    println!(
        "[proof] the newcomer's join returned in {:?} after {tries} attempt(s); its steps: \
         {steps:?}",
        t_join.elapsed()
    );
    // The joiner's own CPU, as its daemon names it: `<peer>: solve 3.68s` and `seal 0.56s`.
    let step_secs = |name: &str| -> f64 {
        steps
            .iter()
            .filter(|l| l.contains("join got in"))
            .flat_map(|l| l.split(", "))
            .filter_map(|part| {
                let (_, rest) = part.split_once(&format!("{name} "))?;
                rest.trim_end_matches('s').parse::<f64>().ok()
            })
            .sum()
    };
    let (solve, seal) = (step_secs("solve"), step_secs("seal"));
    assert!(
        solve > 0.0 && seal > 0.0,
        "PRODUCT: the newcomer's daemon did not name its join's solve and seal: {steps:?}"
    );
    let marker = "posted by the host after the newcomer joined";
    let (ok, _, err) = vox_once(&host_dir, &args(&["room", "post", &room, marker]));
    assert!(
        ok,
        "PRODUCT (staging): the host's post after the join: {err}"
    );

    let mut posts: Vec<Duration> = Vec::new();
    let mut last_post = Instant::now() - Duration::from_secs(1);
    let read_at = loop {
        if last_post.elapsed() >= Duration::from_secs(1) {
            last_post = Instant::now();
            let text = format!("the newcomer catching up {}", posts.len() + 1);
            let (ok, t, said) = vox_timed(&newcomer_dir, &["room", "post", &room, &text], VERB_CAP);
            println!(
                "[proof] newcomer post {}: ok={ok} in {t:?} at +{:?}",
                posts.len() + 1,
                joined.elapsed()
            );
            assert!(
                ok,
                "PRODUCT: the newcomer's post failed after {t:?}: {said}"
            );
            posts.push(t);
        }
        let (ok, _, read) = vox_timed(&newcomer_dir, &["room", "read", &room], VERB_CAP);
        if ok && read.contains(marker) {
            break joined.elapsed();
        }
        assert!(
            t_join.elapsed() < READ_CAP,
            "PRODUCT: the newcomer never read the host's post in {READ_CAP:?} after joining a room of \
             {entries} consents and revocations"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let slowest = posts.iter().max().copied().unwrap_or_default();
    let end_to_end = got_in_from.elapsed().saturating_sub(joined.elapsed()) + read_at;
    let work = end_to_end.saturating_sub(Duration::from_secs_f64(solve + seal));
    println!(
        "[proof] from the attempt that got in to the read, {end_to_end:?}, of which solve \
         {solve:.2}s and seal {seal:.2}s: the join's work {work:?}"
    );
    println!(
        "[proof] {entries} governance entries: the newcomer read the host {read_at:?} after \
         its join returned; {} posts meanwhile, slowest {slowest:?}",
        posts.len()
    );

    // ---- a second newcomer, killed while it catches up, then started again --------------
    // A join's catch-up saves its history without flushing every entry to disk (ADR-054
    // Amendment 5). A crash then loses only what was not flushed, which the node fetches again.
    let second_dir = dir("second");
    let second_fp = fingerprint(&second_dir);
    assert!(
        trust(&host_dir, "add", &second_fp, "second"),
        "PRODUCT (staging): the host could not trust the second newcomer"
    );
    assert!(
        trust(&second_dir, "add", &host_fp, "host"),
        "PRODUCT (staging): the second newcomer could not trust the host"
    );
    let second = daemon("second", &second_dir, &spec, &pass_file);
    assert!(
        attempts(&second_dir, "second").is_some(),
        "PRODUCT (staging): the second newcomer could not join"
    );
    let marker2 = "posted by the host before the second newcomer's crash";
    let (ok, _, err) = vox_once(&host_dir, &args(&["room", "post", &room, marker2]));
    assert!(ok, "PRODUCT (staging): the host's post for the second newcomer: {err}");
    // Let its catch-up save some of the history, then kill it before it has all of it.
    std::thread::sleep(Duration::from_secs(3));
    let (_, _, before) = vox_timed(&second_dir, &["room", "read", &room], VERB_CAP);
    assert!(
        !before.contains(marker2),
        "APPARATUS (staging not achieved): the second newcomer had caught up before it could \
         be killed while catching up"
    );
    drop(second); // SIGKILL by its PID, and reaped
    let _second = daemon("second", &second_dir, &spec, &pass_file);
    let restarted = Instant::now();
    let shown = loop {
        let (ok, _, read) = vox_timed(&second_dir, &["room", "read", &room], VERB_CAP);
        if ok && read.contains(marker2) {
            break None;
        }
        if restarted.elapsed() >= READ_CAP {
            break Some(read);
        }
        std::thread::sleep(Duration::from_millis(250));
    };
    assert!(
        shown.is_none(),
        "PRODUCT: killed while catching up and started again, the second newcomer never read \
         the host's post in {READ_CAP:?}; its last read: {}",
        shown.unwrap_or_default()
    );
    let (ok, _, said) = vox_timed(
        &second_dir,
        &["room", "post", &room, "back after a crash"],
        VERB_CAP,
    );
    assert!(
        ok,
        "PRODUCT: killed while catching up and started again, the second newcomer could not \
         post: {said}"
    );
    println!(
        "[proof] the second newcomer, killed while catching up, read the host's post {:?} \
         after it was started again, and posted",
        restarted.elapsed()
    );

    assert!(
        work < JOIN_BOUND,
        "PRODUCT: the newcomer's join and first sync took {work:?} of work (bound {JOIN_BOUND:?}; \
         {end_to_end:?} in all, less solve {solve:.2}s and seal {seal:.2}s) before it showed the \
         host's post, in a room of {entries} consents and revocations"
    );
    assert!(
        read_at < READ_BOUND,
        "PRODUCT: the newcomer read the host's post {read_at:?} after its join returned (bound \
         {READ_BOUND:?}) in a room of {entries} consents and revocations"
    );
    assert!(
        slowest < POST_BOUND,
        "PRODUCT: a newcomer post took {slowest:?} (bound {POST_BOUND:?}) while it caught up on {entries} \
         governance entries: the room's lock is held for the fold"
    );
}
