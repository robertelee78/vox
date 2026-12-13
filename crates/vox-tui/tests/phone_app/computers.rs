//! ADR-057 H-15 (#1632) — **My Computers on the phone** (IO-17; screens S12, S13 and S19 of
//! `docs/design/ios-app-screens.md`): one leg of the iPhone app's journey, driven through the app's
//! screen against two real scratch `vox daemon`s built from the same commit: the journey's daemon,
//! computer A, with its node `default` selected as personal and an agent node `agent`, and a second
//! computer B, which this leg starts. The journey calls it last, after H-7's leg, with a node made
//! after the erase; the leg joins that node to A's new room `computers`, which B joins too.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 3. **This phone's code, cancelled** (S13): Create Pairing Code shows this phone's pairing code;
//!    once Cancel Pairing has finished, A pasting that code (`vox computer pair <code> --preview`)
//!    is refused in the product's words.
//! 1. **Add Computer by pasting a code** (S12, S13): the person pastes A's pairing code and
//!    Review Computer shows A's computer by its name and the policy in the core's words; after
//!    Trust This Computer and A's `vox computer approve`, My Computers says this phone is in a
//!    group with A and shows A's application confirmed, and A's `vox computer status` lists the
//!    phone's computer under the name My Computers shows for it (the device's name).
//! 2. **The policy applies** (ADR-035 CT-3, ADR-038 FX-3): A's agent node's keyring (`vox trust
//!    list --node agent`) lets the phone's node read and drive.
//! 4. **Remove Computer with the room choice** (S13): paired with B as with A, the person removes
//!    B, whose review names B's node in the room `computers` and offers to evict it or keep it; with
//!    Keep chosen, once the removal has finished My Computers lists B among the removed
//!    computers, and B's `vox computer status` says "This computer was removed from its group."
//! 5. **Removed, then Retire** (S19): once A removes the phone's computer (`vox computer remove
//!    --keep-rooms`), My Computers says "This computer was removed from its group." and offers the
//!    local retirement; once Retire Group Locally has finished, it says this computer is in no
//!    group.
//! 6. **Add Computer by scanning a code** (S12, S28; H-37): B's pairing code, given to the scanner
//!    Add Computer's Scan opens, reaches Review Computer, which shows B's computer by its name, as
//!    for a pasted code. The simulator has no camera: the code is given through the scanner's
//!    paste-or-type field, whose Use goes through the same `read` as a code the camera saw (H-33).
//! 7. **Something else, scanned there, is refused in the scanner's words**: A's room link, given
//!    to that scanner, is "This QR code is not a pairing code.", and the scanner stays open.
//!
//! Attribution: a refusal on the screen, or a screen read once an action has finished (its
//! "Working…" gone) that does not say what the action did, is PRODUCT; so is a daemon's own `vox`
//! read after the app finished. What travels between the computers (A's approval reaching the
//! phone, a removal reaching B or the phone) has no clock-free end: a give-up with every program
//! running is CANNOT MEASURE (ADR-018 §6).
//!
//! Not claims here: the camera reading a Mac's QR code from its screen (the simulator has none; the
//! physical iPhone spike, H-22, `docs/release/ios-physical-iphone-spike.md`); evicting a member
//! (the evict choice is shown, Keep is taken: the phone's node is no admin of `computers`, so an
//! eviction would be named for the room's creator, as `vox computer remove` names it); that a lock
//! clears what My Computers shows (it is covered on the screen while it is, so nothing on the
//! screen can tell).
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (3) Cancel Pairing reads the
//! status instead of cancelling; (1) the review shows this computer instead of the one to add;
//! (2) the phone's node is not selected as its computer's personal node (`vox-ffi` `phone.rs`);
//! (4) Remove Computer confirms with a review instead of the removal; (5) Retire Group Locally
//! reads the status instead of retiring; (6) Add Computer reviews the scanned code less its last
//! character; (7) the scanner takes any text as a pairing code.

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use vox_core::node::computer::POLICY;

use super::qr::{refused, scan};
use super::{said, simctl, until_shown, Daemon, PhoneApp, Watch, Watched, TIMEOUT};

/// The refusal `vox computer pair --preview` gives for a code its maker cancelled.
const CANCELLED: &str =
    "computer pairing code expired, cancelled, or unknown; no new trust was established";
/// What the scanner says of a code that is not a pairing code (H-37).
const NOT_A_PAIRING_CODE: &str = "This QR code is not a pairing code.";

/// The leg. `a` is the journey's daemon; `phone_fp` is the phone's node; `udid` the simulated
/// iPhone; scratch state goes under `tmp`.
pub fn the_phone_is_one_of_my_computers(
    app: &mut PhoneApp,
    a: &Daemon,
    watch: &Watch,
    phone_fp: &str,
    udid: &str,
    tmp: &Path,
) {
    // Staging: A's node makes the room `computers`, which the phone and B join (a node holds one
    // room of a name, and the phone already holds H-7's `calls`).
    a.run(
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "computers",
        ],
        "room passphrase\n",
    );
    let listed = a.run(&["room", "list"], "");
    let short = listed
        .lines()
        .find(|l| l.contains("computers"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): A's `vox room list` lists no `computers`: {listed}")
        })
        .to_owned();
    let link = a.run(&["room", "link", &short], "").trim().to_owned();
    let a_rooms = status_of(a, &["status", "--json"]);
    let full = a_rooms["rooms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["id"].as_str())
        .find(|id| id.starts_with(&short))
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): A's `vox status --json` lists no room {short}")
        })
        .to_owned();
    // Staging: A's node `default` is its computer's personal node, beside an agent node `agent`.
    a.run(&["id", "--node", "agent"], "");
    a.run(
        &["node", "unlock", "agent", "--passphrase-file", "-"],
        "daemon identity\n",
    );
    a.run(&["computer", "personal", "default", "--json"], "");
    let a_this = status(a)["this_computer"].clone();
    let (a_name, a_fp) = (text(&a_this["name"]), text(&a_this["fingerprint"]));
    // Staging: B, a second computer of the person's, a member of `computers`.
    let b = Daemon {
        data: tmp.join("b/data"),
        cfg: tmp.join("b/cfg"),
        identity: "b identity",
    };
    b.id();
    let (b_daemon, b_out) = b.start("b identity\n");
    watch.borrow_mut().push(Watched {
        name: "computer B's daemon (`vox daemon`)",
        proc: b_daemon,
        out: b_out,
        seen: Arc::default(),
    });
    b.run(
        &["room", "join", "--passphrase-file", "-", &link],
        "room passphrase\n",
    );
    let b_this = status(&b)["this_computer"].clone();
    let (b_name, b_fp) = (text(&b_this["name"]), text(&b_this["fingerprint"]));
    // Staging: the phone's node joins A's `computers` on the join screen, as a person does (H-7's
    // leg proves that screen).
    app.act("terminate");
    app.act("launch");
    app.tap("rooms-add", "joining A's room: + menu");
    app.tap("rooms-join", "joining A's room: Join Room…");
    app.type_in("join-link", &link, "joining A's room: the link");
    app.type_in(
        "join-passphrase",
        "room passphrase",
        "joining A's room: the passphrase",
    );
    app.tap("join-submit", "joining A's room");
    let until = Instant::now() + TIMEOUT;
    loop {
        let refused = now(app, "join-refusal");
        assert!(
            refused["ok"] != true,
            "PRODUCT (staging): joining A's room was refused: {}",
            refused["label"]
        );
        if now(app, "composer-field")["ok"] == true {
            break;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: joining A's room, the app running showed neither the room nor a \
             refusal within {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // Back to Rooms, where You is.
    app.act("terminate");
    app.act("launch");
    app.see(&format!("room-{full}"), "the phone's node in A's room");
    app.tap("you-button", "My Computers");
    app.tap("computers-open", "My Computers");
    let this_name = app.see("computer-this-name", "My Computers");
    let this_fp = app.see("computer-this-fingerprint", "My Computers");
    // The device's name, as the simulator holds it: what iOS gives the app (ADR-057 IO-17).
    let devices: serde_json::Value =
        serde_json::from_slice(&simctl(&["list", "devices", "--json"]).stdout)
            .expect("APPARATUS: simctl listed no devices");
    let device = devices["devices"]
        .as_object()
        .into_iter()
        .flat_map(|runtimes| runtimes.values())
        .filter_map(|list| list.as_array())
        .flatten()
        .find(|d| d["udid"] == udid)
        .map(|d| text(&d["name"]))
        .expect("APPARATUS: simctl does not list the journey's simulator");
    eprintln!("My Computers: this computer is {this_name:?} ({this_fp}); the device is {device:?}");

    // (3) This phone's code, cancelled: A pasting it is refused.
    finish(app, "computer-pairing-begin", "(3) Create Pairing Code");
    let code = app.see("computer-pairing-code", "(3) the phone's pairing code");
    assert!(
        code.starts_with("vox-computer://"),
        "PRODUCT: Create Pairing Code must show this phone's pairing code; My Computers shows \
         {code:?}"
    );
    finish(app, "computer-pairing-cancel", "(3) Cancel Pairing");
    let (pasted, _, refused) = said(a, &["computer", "pair", &code, "--preview", "--json"]);
    assert!(
        !pasted && refused.contains(CANCELLED),
        "PRODUCT: a pairing code the person cancelled on the phone must be refused to computer A \
         in the product's words ({CANCELLED:?}); `vox computer pair --preview` {}: {refused}",
        if pasted { "succeeded" } else { "failed" }
    );

    // (1) Add Computer: A's code pasted, reviewed and trusted; A approves.
    let review = add(app, a, watch, "(1)", None);
    assert!(
        review.0 == a_name && review.1 == POLICY,
        "PRODUCT: Review Computer must show the computer whose code was pasted, A ({a_name:?}), \
         and the policy in the core's words ({POLICY:?}); it shows {:?} and {:?}",
        review.0,
        review.1
    );
    let applied = until_label(
        app,
        &format!("computer-application-{a_fp}"),
        "Application confirmed",
        "(1) A's application",
    );
    let grouped = until_label(
        app,
        "computer-state",
        &format!("This computer is in a group with {a_name}."),
        "(1) the group",
    );
    let a_status = until_shown(
        watch,
        "A's group confirmed",
        || status(a),
        |s| s["state"] == "confirmed",
    );
    let (_, a_said, _) = said(a, &["computer", "status"]);
    assert!(
        this_name == device
            && a_said.contains(&format!("This computer is in a group with {this_name}."))
            && a_status["computers"].as_array().is_some_and(|c| {
                c.iter().any(|c| {
                    c["name"] == this_name.as_str() && c["fingerprint"] == this_fp.as_str()
                })
            }),
        "PRODUCT: paired, My Computers must show this computer under the device's name, {device:?}, \
         and A's `vox computer status` must list it so: My Computers shows {this_name:?} \
         ({this_fp}); A said {a_said}"
    );
    eprintln!("(1) My Computers: {grouped} A: {applied}\nA's status: {a_said}");

    // (2) A's agent node lets the phone's node read and drive.
    let by_agent = until_shown(
        watch,
        "the phone's node in A's agent keyring",
        || said(a, &["trust", "list", "--node", "agent"]),
        |(ok, out, _)| *ok && out.contains(phone_fp),
    )
    .1
    .lines()
    .find(|l| l.contains(phone_fp))
    .unwrap_or_default()
    .to_owned();
    assert!(
        by_agent.ends_with("read + drive"),
        "PRODUCT: paired, A's agent node must let the phone's node ({phone_fp}), its computer's \
         personal node, read and drive; its keyring says {by_agent:?}"
    );
    eprintln!("(2) A's agent keyring: {by_agent}");

    // (4) B paired as A was, its code scanned (6), A's room link refused first (7); then B is
    // removed with its room membership kept.
    let review = add(app, &b, watch, "(4)", Some(&link));
    assert_eq!(
        review.0, b_name,
        "PRODUCT (6): Review Computer must show B, whose code was scanned"
    );
    until_label(
        app,
        &format!("computer-application-{b_fp}"),
        "Application confirmed",
        "(4) B's application",
    );
    let room_row = reviewed_room(app, &b_fp);
    app.tap("computer-removal-keep", "(4) Keep their memberships");
    let kept = app.see("computer-removal-room", "(4) Keep their memberships");
    assert!(
        room_row.starts_with("default in room computers: ")
            && kept == "default in room computers: keep membership.",
        "PRODUCT: Remove Computer's review must name B's node `default` in the room `computers`, with \
         its removal there kept once Keep their memberships is chosen; it read {room_row:?}, then \
         {kept:?}"
    );
    finish(app, "computer-removal-confirm", "(4) Remove Computer");
    let listed = now(app, &format!("computer-removed-{b_fp}"));
    assert!(
        listed["ok"] == true,
        "PRODUCT: once Remove Computer finished, My Computers must list B ({b_fp}) among the \
         removed computers; its screen: {}",
        listed["screen"]
    );
    let b_said = until_shown(
        watch,
        "B's status saying it was removed",
        || said(&b, &["computer", "status"]),
        |(_, out, _)| out.contains("This computer was removed from its group."),
    );
    eprintln!("(4) B's status after the removal: {}", b_said.1);

    // (5) A removes the phone; the phone says so, and retires the old group.
    let mut remove = a
        .command(&["computer", "remove", &this_fp, "--keep-rooms"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: could not run vox computer remove");
    remove.stdin.take().unwrap().write_all(b"y\n").unwrap();
    let removal = remove
        .wait_with_output()
        .expect("APPARATUS: vox computer remove's output");
    assert!(
        removal.status.success(),
        "PRODUCT (staging): A's `vox computer remove` of the phone failed: {}{}",
        String::from_utf8_lossy(&removal.stdout),
        String::from_utf8_lossy(&removal.stderr)
    );
    app.see(
        "computer-retirement-review",
        "(5) the removal reaching the phone",
    );
    let removed = app.see("computer-state", "(5) removed");
    assert_eq!(
        removed, "This computer was removed from its group.",
        "PRODUCT: removed by A, My Computers must say so in the product's words"
    );
    app.tap("computer-retirement-review", "(5) Review Local Retirement");
    finish(app, "Retire Group Locally", "(5) Retire Group Locally");
    let retired = app.see("computer-state", "(5) retired");
    assert_eq!(
        retired, "This computer is not in a group.",
        "PRODUCT: once Retire Group Locally finished, My Computers must say this computer is in no \
         group"
    );
    eprintln!("(5) removed: {removed}; retired: {retired}");
}

/// Give `d`'s pairing code to Add Computer, review it and Trust This Computer, then approve on `d`
/// as its person does: the name and the policy the review showed. The code is pasted, or, given
/// `not_a_code`, scanned (6) once that has been refused by the scanner (7).
fn add(
    app: &mut PhoneApp,
    d: &Daemon,
    watch: &Watch,
    claim: &str,
    not_a_code: Option<&str>,
) -> (String, String) {
    let code = status_of(d, &["computer", "pair", "--json"]);
    let code = text(&code["invite_link"]);
    if let Some(other) = not_a_code {
        app.tap("computer-pairing-scan", "(7) Scan");
        refused(
            app,
            other,
            NOT_A_PAIRING_CODE,
            "(7) a room link asked for a pairing code",
        );
        eprintln!("(7) a room link, scanned in Add Computer, was refused: {NOT_A_PAIRING_CODE:?}");
        app.tap("computer-pairing-scan", "(6) Scan");
        scan(app, &code, "(6) B's pairing code");
        let (shown, words) = app.first(
            &["computer-review-name", "computer-action-problem"],
            "(6) the review of the scanned code",
        );
        assert!(
            shown == "computer-review-name",
            "PRODUCT (6): B's pairing code, scanned, must be reviewed as a pasted code is; My \
             Computers refused it: {words:?}"
        );
        eprintln!("(6) B's pairing code, scanned, is reviewed: {words:?}");
    } else {
        app.type_in(
            "computer-pairing-input",
            &code,
            &format!("{claim} pasting the code"),
        );
        finish(
            app,
            "computer-pairing-preview",
            &format!("{claim} Review Computer"),
        );
    }
    let name = app.see("computer-review-name", &format!("{claim} the review"));
    let policy = app.see("computer-review-policy", &format!("{claim} the review"));
    finish(
        app,
        "computer-pairing-approve",
        &format!("{claim} Trust This Computer"),
    );
    let waiting = until_shown(
        watch,
        &format!("{claim} the other computer's pairing waiting for its approval"),
        || status(d),
        |s| s["state"] == "needs-approval",
    );
    d.run(
        &[
            "computer",
            "approve",
            &text(&waiting["pairing"]["operation_id"]),
        ],
        "",
    );
    (name, policy)
}

/// Open B's removal review until it names the room the phone's node shares with B (the phone's
/// node learns B's membership as the room syncs), and return that row as it reads before a choice.
fn reviewed_room(app: &mut PhoneApp, b_fp: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        finish(
            app,
            &format!("computer-remove-{b_fp}"),
            "(4) Remove Computer",
        );
        app.see("computer-removal-confirm", "(4) the removal's review");
        let row = now(app, "computer-removal-room");
        if row["ok"] == true {
            return text(&row["label"]);
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE: B's removal review named no room within {}s, the app running; the \
             phone's node may not have learnt B's membership of `computers`; its screen: {}",
            TIMEOUT.as_secs(),
            row["screen"]
        );
        app.tap("computer-removal-cancel", "(4) the removal's review");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// Tap `id`, then wait until the action it started has finished (My Computers' "Working…" gone);
/// a refusal it then shows is PRODUCT.
fn finish(app: &mut PhoneApp, id: &str, step: &str) {
    app.tap(id, step);
    app.on(
        serde_json::json!({ "do": "gone", "id": "computer-busy" }),
        step,
    );
    let refused = now(app, "computer-action-problem");
    assert!(
        refused["ok"] != true,
        "PRODUCT ({step}): My Computers refused: {}",
        refused["label"]
    );
}

/// The driver's answer for `id` as the app shows it now, without waiting: `ok`, its `label`, or
/// the `screen` without it.
fn now(app: &mut PhoneApp, id: &str) -> serde_json::Value {
    app.ask(serde_json::json!({ "do": "find", "id": id, "within": 0 }))
}

/// Wait until the element `id` reads `want`; the app running without it is CANNOT MEASURE.
fn until_label(app: &mut PhoneApp, id: &str, want: &str, step: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        let label = app.see(id, step);
        if label == want {
            return label;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({step}): {id} did not come to read {want:?} within {}s, the app \
             running; it reads {label:?}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// `d`'s `vox computer status --json`.
fn status(d: &Daemon) -> serde_json::Value {
    status_of(d, &["computer", "status", "--json"])
}

fn status_of(d: &Daemon, args: &[&str]) -> serde_json::Value {
    let out = d.run(args, "");
    serde_json::from_str(&out).unwrap_or_else(|e| {
        panic!(
            "PRODUCT (staging): `vox {}` showed no status: {e}: {out}",
            args.join(" ")
        )
    })
}

fn text(v: &serde_json::Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}
