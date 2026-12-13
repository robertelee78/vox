//! ADR-057 H-15 (#1632) and H-24 (#1641) — **My Computers on the phone: it pairs, drives and
//! removes** (IO-8, IO-17; screens S12, S13 and S19 of `docs/design/ios-app-screens.md`): one leg
//! of the iPhone app's journey, driven through the app's screen against two real scratch `vox
//! daemon`s built from the same commit: the journey's daemon, computer A, with its node `default`
//! selected as personal and an agent node `agent`, and a second computer B, which this leg starts.
//! The journey calls it last, after H-7's leg, with a node made after the erase; the leg joins that
//! node to A's new room `computers`, which B joins too.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 3. **This phone's code, cancelled** (S13): Create Pairing Code shows this phone's pairing code;
//!    once Cancel Pairing has finished, B's `vox computer pair <code>`, its person answering yes,
//!    is refused in the product's words.
//! 1. **Add Computer by pasting a code** (S12, S13): the person pastes A's pairing code and
//!    Review Computer shows A's computer by its name and the policy in the core's words; after
//!    Trust This Computer and A's `vox computer approve`, My Computers says this phone is in a
//!    group with A and shows A's application confirmed, and A's `vox computer status` lists the
//!    phone's computer under the name My Computers shows for it (the device's name).
//! 2. **The policy lets the phone drive A's agent** (ADR-035 CT-3, ADR-038 FX-3): A's agent
//!    node's keyring (`vox trust list --node agent`) lets the phone's node read and drive, and the
//!    phone approves a step of the agent node's Session: the agent node joins `computers` and opens
//!    a Session through its own `vox agent hook` (Claude Code's hook JSON), a step of it asks
//!    permission and waits, and the person opens the room, the Session's tab and Approve; the app
//!    says the agent's node took it, and the waiting hook gives Claude Code `allow`, on which it
//!    goes on. Nothing but the computer policy lets the phone's node drive the agent node: the
//!    agent node, made in this leg, is given no individual grant.
//! 4. **Remove Computer, evicting** (S13): the person makes a room on the phone, `phoneroom`, with
//!    New Room (H-31), which B's node and A's node `default` join; paired with B as with A (B's
//!    fresh code, scanned: (6)), and once the rooms the removal acts on are settled (A's and B's
//!    applications confirmed; the phone's Room details of `computers` and `phoneroom` showing
//!    every member's room consent for the phone's node observed: the consents pairing makes
//!    owed), the person reviews B's removal once, whose review names B's node in `phoneroom` and,
//!    with Evict from these rooms chosen, says it is to be evicted from it, and confirms it once:
//!    a refusal is PRODUCT, its red quoting the rooms the review showed and the rooms a review
//!    shows after it. Once the removal has finished My Computers lists B among the removed
//!    computers (a phone that does not is PRODUCT, its red quoting B's `vox computer status` read
//!    then), and B's status says "This computer was removed from its group."; once My Computers
//!    says nothing of the removal is pending in `phoneroom` (the room's committed membership
//!    reconciled with it), the room's members, as the phone's Remove or Readmit Member… reads
//!    them (naming A's node, so a roster), do not name B's node.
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
//! phone, a removal reaching B or the phone, the agent's drive key reaching the phone) has no
//! clock-free end: a give-up with every program running is CANNOT MEASURE (ADR-018 §6), except
//! that the phone offering no way to approve the agent's waiting step (no tab of its Session, or
//! no Approve), with A's agent node's keyring, read then, not letting the phone's node drive, is
//! PRODUCT.
//!
//! NOT OBSERVED: a live Claude Code or OMP taking the approval and going on (an optional proof,
//! ADR-018 §10 item 2). Not claims here: the camera reading a Mac's QR code from its screen (the
//! simulator has none; the physical iPhone spike, H-22, `docs/release/ios-physical-iphone-spike.md`);
//! evicting B's node from `computers` (the phone's node is no admin there, so the review names
//! that eviction for the room's creator, as `vox computer remove` names it); that a lock clears
//! what My Computers shows (it is covered on the screen while it is, so nothing on the screen can
//! tell).
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (3) Cancel Pairing does
//! nothing (`cancel_computer_pairing` answers the status, `vox-ffi` `node_computer.rs`): B pairs
//! with the cancelled code; (1) the review shows this computer instead of the one to add; (2) the
//! phone's personal selection cleared (`ready` selects no personal node, `vox-ffi` `phone.rs`):
//! the drive step is refused; (4) Remove Computer does nothing (`remove_computer` answers its
//! review): B's status still says it is in the group; (4) the evict choice ignored (Remove
//! Computer sends Keep, `RemoveComputer.swift`): B's node stays in `phoneroom`'s members; (5)
//! Retire Group Locally does nothing
//! (`change_computer_binding` answers the status): the phone still says removed; (6) Add Computer
//! reviews the scanned code less its last character; (7) the scanner takes any text as a pairing
//! code.

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use vox_core::node::computer::POLICY;

use super::qr::{refused, scan};
use super::sessions::{answer, what_was_said};
use super::{
    agent_session, decision, hook_done, hook_of, said, simctl, until_shown, Daemon, PhoneApp, Proc,
    Watch, Watched, AGENT_SESSION, TIMEOUT,
};

/// The refusal `vox computer pair` gives for a code its maker cancelled.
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
    let b_node = b.id();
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

    // (3) This phone's code, cancelled: B pasting it is refused.
    finish(app, "computer-pairing-begin", "(3) Create Pairing Code");
    let code = app.see("computer-pairing-code", "(3) the phone's pairing code");
    assert!(
        code.starts_with("vox-computer://"),
        "PRODUCT: Create Pairing Code must show this phone's pairing code; My Computers shows \
         {code:?}"
    );
    finish(app, "computer-pairing-cancel", "(3) Cancel Pairing");
    let (paired, out, refused) = pair(&b, &code);
    assert!(
        !paired && refused.contains(CANCELLED),
        "PRODUCT: a pairing code the person cancelled on the phone must be refused to computer B's \
         `vox computer pair` in the product's words ({CANCELLED:?}); it {}: {out}{refused}",
        if paired { "succeeded" } else { "failed" }
    );
    eprintln!("(3) B's `vox computer pair` of the cancelled code: {refused}");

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

    // (2) The policy lets the phone drive A's agent node: once A's agent node's keyring names the
    // phone's node, a step of the agent's Session waits, and the person approves it on the phone.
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
    drive(
        app,
        a,
        watch,
        (phone_fp, &by_agent),
        (&short, &full, &link),
        tmp,
    );
    // Staging for (4): a room the person makes on the phone with New Room (H-31), which B's node
    // and A's node `default` join.
    app.act("terminate");
    app.act("launch");
    app.see(&format!("room-{full}"), "(4) staging: Rooms");
    let (own_link, own) = new_room(app);
    // A's data root holds two nodes, so its `vox` names the node.
    for d in [a, &b] {
        d.run(
            &[
                "room",
                "join",
                "--node",
                "default",
                "--passphrase-file",
                "-",
                &own_link,
            ],
            &format!("{OWN_PASSPHRASE}\n"),
        );
    }
    let a_node = a.run(&["id", "--node", "default"], "").trim().to_owned();
    // Back to My Computers.
    app.act("terminate");
    app.act("launch");
    app.see(&format!("room-{own}"), "back to My Computers");
    app.tap("you-button", "My Computers");
    app.tap("computers-open", "My Computers");

    // (4) B paired as A was, its fresh code scanned (6), A's room link refused first (7); then B
    // is removed, its node evicted from the room the phone made.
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
    // Staging settled before the review: A has applied the policy that now names B, and the
    // consents that pairing makes owed have reached the phone's node in both rooms the removal
    // acts on.
    until_label(
        app,
        &format!("computer-application-{a_fp}"),
        "Application confirmed",
        "(4) staging: A's application",
    );
    let a_agent = a.run(&["id", "--node", "agent"], "").trim().to_owned();
    app.act("terminate");
    app.act("launch");
    consented(
        app,
        &full,
        &[&a_node, &a_agent, &b_node],
        "(4) staging: computers' members",
    );
    consented(
        app,
        &own,
        &[&a_node, &b_node],
        "(4) staging: phoneroom's members",
    );
    app.tap("you-button", "My Computers");
    app.tap("computers-open", "My Computers");
    remove_evicting(app, &b_fp);
    let listed = now(app, &format!("computer-removed-{b_fp}"));
    if listed["ok"] != true {
        let (_, b_now, _) = said(&b, &["computer", "status"]);
        panic!(
            "PRODUCT: once Remove Computer finished, B ({b_fp}) must be removed from the group: My \
             Computers does not list it among the removed computers, and B's `vox computer \
             status` says {b_now:?}; the screen: {}",
            listed["screen"]
        );
    }
    let b_said = until_shown(
        watch,
        "B's status saying it was removed",
        || said(&b, &["computer", "status"]),
        |(_, out, _)| out.contains("This computer was removed from its group."),
    );
    eprintln!("(4) B's status after the removal: {}", b_said.1);
    evicted(app, (&own, &b_fp), (&a_node, &b_node));
    // Back to My Computers.
    app.act("terminate");
    app.act("launch");
    app.see(&format!("room-{own}"), "back to My Computers");
    app.tap("you-button", "My Computers");
    app.tap("computers-open", "My Computers");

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

/// The step of A's agent node's Session that asks permission, as Claude Code names the call.
const STEP: &str = "toolu_H24D";

/// (2) A's agent node joins `computers` and opens a Session there through its own `vox agent
/// hook`, as Claude Code at a person's terminal does, and a step of it asks permission and
/// waits; the person opens the room on the phone, then the Session's tab, and approves the step.
/// `by_agent` is the agent node's keyring line for the phone's node, `phone_fp`.
fn drive(
    app: &mut PhoneApp,
    a: &Daemon,
    watch: &Watch,
    (phone_fp, by_agent): (&str, &str),
    (short, full, link): (&str, &str, &str),
    tmp: &Path,
) {
    a.run(
        &[
            "room",
            "join",
            "--node",
            "agent",
            "--passphrase-file",
            "-",
            link,
        ],
        "room passphrase\n",
    );
    let work = tmp.join("agent-work");
    std::fs::create_dir_all(&work).expect("APPARATUS: the session's working directory");
    std::fs::write(work.join(format!("{AGENT_SESSION}.jsonl")), "")
        .expect("APPARATUS: its transcript");
    let hook = |event: &str, extra: serde_json::Value| {
        hook_done(a, "agent", short, &work, AGENT_SESSION, event, extra);
    };
    hook("SessionStart", serde_json::json!({ "source": "startup" }));
    hook(
        "UserPromptSubmit",
        serde_json::json!({ "prompt": "Deploy the beta." }),
    );
    let deploy = serde_json::json!({ "command": "./deploy.sh", "description": "Deploy" });
    hook(
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": deploy, "tool_use_id": STEP }),
    );
    let asking = Proc::new(hook_of(
        a,
        "agent",
        short,
        &work,
        AGENT_SESSION,
        "PermissionRequest",
        serde_json::json!({ "tool_name": "Bash", "tool_input": deploy, "permission_suggestions": [] }),
    ));
    until_shown(
        watch,
        "the agent's step waiting, in its own `vox room session`",
        || agent_session(a, short),
        |lines| {
            lines
                .iter()
                .any(|l| l["ref"] == STEP && l["waiting"] == true)
        },
    );
    // The person opens A's room on the phone, then the agent's Session.
    app.act("terminate");
    app.act("launch");
    app.tap(&format!("room-{full}"), "(2) A's room");
    app.see("composer-field", "(2) A's room");
    // The open Sessions' tab row lists only Sessions the phone may drive; the waiting step's
    // Approve is on the Session's newest page.
    let tab = format!("session-tab-{}", &AGENT_SESSION[..8]);
    let shown = app.ask(serde_json::json!({ "do": "find", "id": tab,
        "within": TIMEOUT.as_secs_f64() }));
    let offered = if shown["ok"] == true {
        app.tap(&tab, "(2) the agent's Session");
        app.ask(
            serde_json::json!({ "do": "find", "id": format!("request-approve-{STEP}"),
            "within": TIMEOUT.as_secs_f64() }),
        )
    } else {
        shown.clone()
    };
    if offered["ok"] != true {
        assert!(
            offered["state"] != 1,
            "PRODUCT (2): the app ended while the proof waited for the agent's Session"
        );
        // Not offered: the verdict is the product's when A's agent node, read now, does not let
        // the phone's node drive; else its drive key may still be on its way.
        let said_there = what_was_said(app, a, "agent", short, full, phone_fp, &tab);
        let (_, ring, _) = said(a, &["trust", "list", "--node", "agent"]);
        let ring = ring
            .lines()
            .find(|l| l.contains(phone_fp))
            .unwrap_or_default()
            .to_owned();
        let missing = if shown["ok"] == true {
            "the Session's tab shows no Approve for its waiting step"
        } else {
            "the phone shows no tab of the Session"
        };
        assert!(
            ring.ends_with("read + drive"),
            "PRODUCT (2): paired, the phone must be let drive A's agent node's Session, yet A's \
             agent node's keyring says {ring:?}, and {missing} within {}s. {said_there}",
            TIMEOUT.as_secs()
        );
        panic!(
            "CANNOT MEASURE (2): A's agent node's keyring lets the phone drive ({ring:?}), yet \
             {missing} within {}s, the app running. {said_there}",
            TIMEOUT.as_secs()
        );
    }
    let approved = answer(app, STEP, "approve", None);
    let given = decision(asking);
    eprintln!(
        "(2) A's agent keyring: {by_agent}; Approve: the app said {approved:?}; the hook gave \
         {given}"
    );
    assert!(
        approved.0 == "taken" && given["behavior"] == "allow" && by_agent.ends_with("read + drive"),
        "PRODUCT (2): paired, A's agent node must let the phone's node, its computer's personal \
         node, read and drive, and the phone's Approve of the agent's waiting step must reach \
         Claude Code through the waiting hook as allow, the app saying it was taken: the keyring \
         says {by_agent:?}; the app said {approved:?}; the hook gave {given}"
    );
}

/// `d`'s `vox computer pair <code>`, its person answering yes to trusting the computer it shows:
/// whether it succeeded, its stdout and its stderr.
fn pair(d: &Daemon, code: &str) -> (bool, String, String) {
    let mut pairing = d
        .command(&["computer", "pair", code, "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: could not run vox computer pair");
    // Read only if it shows a computer to trust; it may have ended before.
    let _ = pairing.stdin.take().unwrap().write_all(b"y\n");
    let out = pairing
        .wait_with_output()
        .expect("APPARATUS: vox computer pair's output");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// (4) Review B's (`b_fp`) removal once, choose Evict from these rooms, check the review names
/// B's node in [`OWN`] to be evicted, and Remove Computer once. The staging is settled before
/// (the members' consents observed; the phone's Room details lists B's node in [`OWN`]), so a
/// review that does not name B's node there is PRODUCT, and so is any refusal: its red quotes
/// the rooms the review showed and the rooms the review shows when opened again after it. The
/// review shows each room, the removed node and what is done there; were both the same, what
/// differed is what it does not show: the room's governance revision.
fn remove_evicting(app: &mut PhoneApp, b_fp: &str) {
    let remove = format!("computer-remove-{b_fp}");
    let reviewed = review(app, &remove, "(4) Remove Computer");
    let evicting = format!("default in room {OWN}: evict from this room.");
    assert!(
        reviewed.contains(&evicting),
        "PRODUCT: Remove Computer's review must name B's node `default` in the room the phone \
         made, {OWN}, whose members the phone's Room details shows it among, to be evicted from \
         it once Evict from these rooms is chosen ({evicting:?}); its rooms read {reviewed:?}"
    );
    app.tap("computer-removal-confirm", "(4) Remove Computer");
    app.on(
        serde_json::json!({ "do": "gone", "id": "computer-busy" }),
        "(4) Remove Computer",
    );
    let refused = now(app, "computer-action-problem");
    if refused["ok"] != true {
        eprintln!("(4) Remove Computer, reviewed and confirmed once, with the rooms {reviewed:?}");
        return;
    }
    let words = text(&refused["label"]);
    let current = review(
        app,
        &remove,
        "(4) Remove Computer reviewed after the refusal",
    );
    panic!(
        "PRODUCT ((4) Remove Computer): reviewed once with the rooms settled and confirmed once, \
         My Computers refused: {words:?}. The review showed the rooms {reviewed:?}; reviewed \
         again after the refusal, they are {current:?}{}",
        if reviewed == current {
            ": the same, so what differed is what the review does not show, a room's governance \
             revision"
        } else {
            ""
        }
    );
}

/// Open the removal review with `remove`, choose Evict from these rooms, and return its room rows
/// as the app shows them.
fn review(app: &mut PhoneApp, remove: &str, step: &str) -> Vec<String> {
    finish(app, remove, step);
    app.tap("computer-removal-evict", step);
    let shown = app.ask(serde_json::json!({ "do": "labels" }));
    shown["shown"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["id"] == "computer-removal-room")
        .map(|e| text(&e["label"]))
        .collect()
}

/// What the phone's Room details says of a member whose room consent for the phone's node it has
/// observed (`Trust.words`, `Theme.swift`: "local trust and room consent observed", or "not in
/// keyring, room consent observed").
const CONSENTED: &str = "room consent observed";

/// (4) staging: open the phone's room `room` from Rooms and its Room details until each of
/// `members` is listed and its row says [`CONSENTED`]; then back to Rooms. The app running without
/// that at the bound is CANNOT MEASURE.
fn consented(app: &mut PhoneApp, room: &str, members: &[&str], step: &str) {
    app.tap(&format!("room-{room}"), step);
    let until = Instant::now() + TIMEOUT;
    loop {
        app.tap("room-title", step);
        // Room details shows the retention with the members it read.
        app.see("details-retention", step);
        let rows: Vec<_> = members
            .iter()
            .map(|m| now(app, &format!("details-member-{m}")))
            .collect();
        app.act("back");
        if rows
            .iter()
            .all(|r| r["ok"] == true && text(&r["label"]).contains(CONSENTED))
        {
            app.act("back");
            let rows: Vec<_> = rows.iter().map(|r| text(&r["label"])).collect();
            eprintln!("{step}: {rows:?}");
            return;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({step}): Room details did not list each of {members:?} with its room \
             consent observed within {}s, the app running; it read {:?}",
            TIMEOUT.as_secs(),
            rows.iter()
                .map(|r| if r["ok"] == true {
                    text(&r["label"])
                } else {
                    "not listed".to_owned()
                })
                .collect::<Vec<_>>()
        );
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// The element whose label holds `words`, as the app shows it now, without waiting.
fn labeled(app: &mut PhoneApp, words: &str) -> serde_json::Value {
    app.ask(serde_json::json!({ "do": "labeled", "text": words, "within": 0 }))
}

/// The room the person makes on the phone for (4), with New Room (H-31), and its passphrase.
const OWN: &str = "phoneroom";
const OWN_PASSPHRASE: &str = "phone room passphrase";

/// Make [`OWN`] with New Room, from Rooms, as a person does: its link, as the new room's card
/// shows it, and its id.
fn new_room(app: &mut PhoneApp) -> (String, String) {
    app.tap("rooms-add", "(4) staging: + menu");
    app.tap("rooms-new", "(4) staging: New Room…");
    app.type_in("new-room-name", OWN, "(4) staging: the name");
    app.type_in(
        "new-room-passphrase",
        OWN_PASSPHRASE,
        "(4) staging: the passphrase",
    );
    app.tap("new-room-create", "(4) staging: Create");
    let (step, link) = app.first(
        &["room-link-url", "new-room-refusal"],
        "(4) staging: New Room",
    );
    assert!(
        step == "room-link-url",
        "PRODUCT (staging): New Room was refused: {link}"
    );
    let parsed = vox_core::node::link::InviteLink::parse(&link).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): the new room's card shows {link:?}, not a room link: {e}")
    });
    let id = vox_core::node::link::b32_encode(&parsed.channel_id);
    (link, id)
}

/// (4) Once My Computers says nothing of B's (`b_fp`) removal is pending in [`OWN`] (the room's
/// committed membership reconciled with it), the room's members, as the phone's Remove or
/// Readmit Member… reads them, must not name B's node, `b_node`, and must name A's node
/// `default`, `a_node`, which stays: the read is a roster. Still pending at the bound is CANNOT
/// MEASURE.
fn evicted(app: &mut PhoneApp, (own, b_fp): (&str, &str), (a_node, b_node): (&str, &str)) {
    let until = Instant::now() + TIMEOUT;
    loop {
        let pending = labeled(app, &format!("Room {OWN}, node "));
        if pending["ok"] != true {
            break;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (4): B's removal was still pending in {OWN} after {}s, the app \
             running: {}",
            TIMEOUT.as_secs(),
            pending["label"]
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    let kept = now(app, &format!("computer-removal-kept-{b_fp}"));
    app.act("terminate");
    app.act("launch");
    app.tap(&format!("room-{own}"), "(4) the room the phone made");
    app.tap("room-menu", "(4) the Room menu");
    app.tap("menu-membership", "(4) Remove or Readmit Member…");
    let stays = format!("membership-remove-{a_node}");
    let (shown, said) = app.first(
        &[stays.as_str(), "membership-failure"],
        "(4) the room's members",
    );
    assert!(
        shown != "membership-failure",
        "PRODUCT (staging): the phone's read of {OWN}'s members failed: {said}"
    );
    let b_listed = now(app, &format!("membership-remove-{b_node}"));
    assert!(
        b_listed["ok"] != true,
        "PRODUCT (4): the person removed B choosing to evict its node, and My Computers says \
         nothing of that is pending in {OWN}{}, yet {OWN}'s members, as the phone reads them, still \
         name B's node {b_node}",
        if kept["ok"] == true {
            format!(" (it says {})", kept["label"])
        } else {
            String::new()
        }
    );
    eprintln!("(4) {OWN}'s members, read on the phone, no longer name B's node {b_node}");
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
