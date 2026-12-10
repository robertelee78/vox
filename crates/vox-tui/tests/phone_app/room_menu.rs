//! ADR-057 H-31 (#1656) — **a person creates a room and uses the Room menu from the phone** (IO-21,
//! IO-14; ADR-014 M-21; screens S20, S21, S22–S25, S29–S31 of `docs/design/ios-app-screens.md`):
//! one leg of the iPhone app's journey, driven through the app's screen against the real scratch
//! `vox daemon` of H-7's leg ([`Joined`]) and a real headless anchor (`vox node`), all on loopback
//! and built from the same commit. The journey calls it after H-7's leg, with the app in H-7's
//! room.
//!
//! What must hold, each a claim with its own assertion and its own mutant:
//!
//! 1. **New Room with an anchor given in the field** (S20): the field takes the anchor as
//!    `fingerprint@address`, Keep for This Room keeps it, and the room created with it has a link
//!    that names it as an anchor. **Copy Room Link** (S21) puts that link on the phone's
//!    pasteboard, read by `simctl pbpaste` as another app would paste it; the daemon joins from it.
//! 2. **Rename…**: the daemon's `vox room list` shows the new name.
//! 3. **Retention…**: the daemon's `vox status --json` shows the room keeping messages 1 year.
//! 4. **Pause…** and 5. **Resume…** of the daemon's node, which trusts the phone with drive and has
//!    a Session in the room through its real hook: each outcome is said in the sheet, and the
//!    daemon's own `vox room session` says the Session is paused by the phone, then is not.
//! 6. **Anchors…**: Remove from Room takes the room's anchor off, the phone's own read of the
//!    room's anchors says so at once; given again in the field, it is back. The daemon's `vox
//!    anchor list --json` shows each (a wait: giving it up is CANNOT MEASURE).
//! 7. **Admins…**, Make a Member Admin, confirmed: the phone's admin list names the daemon at once,
//!    and the daemon's `vox room admin list` names it.
//! 8. **Remove or Readmit Member…**, Remove, confirmed: the phone's roster no longer names the
//!    daemon at once; once the daemon's own roster no longer names it (a wait), its `vox room
//!    post` is refused in the node's words. 9. Readmit, confirmed: the phone's roster names the
//!    daemon again at once, and the daemon's roster names itself again (a wait).
//! 10. **End for Everyone…** is offered to the creator; once it is done the room takes no post
//!     from the phone (the node's words) or is gone from Rooms; the daemon's `vox room list` no
//!     longer lists it (a wait).
//!
//! The second, small leg is a room the daemon created, which the phone joins as an ordinary member:
//!
//! 11. **Rename…** is refused in the node's words (`Fault::NotAdmin`), and **End for Everyone…**
//!     says "Only this room's creator or an admin can end it for everyone." and is not offered.
//! 12. **Leave…**, confirmed: the room is gone from the phone's Rooms at once; the daemon's roster
//!     then no longer names the phone (a wait).
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen, or a daemon read that
//! holds what the phone did after and still shows the old state, is PRODUCT. A daemon read that
//! has not shown the change when this stops waiting, with every program still running, is CANNOT
//! MEASURE (ADR-018 §6); a program that ended is PRODUCT (staging).
//!
//! Mutants, each run once, each red PRODUCT on its claim's own assertion: (1) New Room creates with
//! no anchor; (1) Copy Room Link copies nothing; (2) Rename… says renamed and sends nothing; (3)
//! Retention… sends nothing; (4) Pause… sends a resume; (5) Resume… sends a pause; (6) Remove from
//! Room sends nothing; (6) Keep for This Room sends nothing; (7) Make Admin sends nothing; (8)
//! Remove sends nothing; (9) Readmit sends nothing; (10) End for Everyone sends nothing; (11) the
//! refusal is swallowed and the sheet closes; (11) End for Everyone is offered to anyone; (12)
//! Leave sends nothing.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vox_core::node::api::Fault;

use super::chat::Joined;
use super::{ended, lines, said, Daemon, PhoneApp, Proc, Running, Simulator, Watch, TIMEOUT, VOX};

/// The created room's name and passphrase, typed in their own fields.
const ROOM: &str = "menuroom";
const PASSPHRASE: &str = "menu passphrase";
/// The name the phone renames it to.
const RENAMED: &str = "renamedroom";
/// One year, as Retention…'s choice "1 year" keeps messages (`Retention.choices`,
/// `apps/shared/RoomMenuWords.swift`).
const YEAR: u64 = 365 * 86_400;
/// The daemon's Session, opened through its real hook.
const SESSION: &str = "a31a31a3-0000-4aaa-8bbb-5e55fe550531";

/// The leg. `app` shows H-7's room; `phone_fp` is the phone's node; `joined` is H-7's daemon,
/// which trusts the phone as "phone"; the anchor's data root is made under `dir`.
pub fn a_person_creates_a_room_and_uses_its_menu(
    app: &mut PhoneApp,
    sim: &Simulator,
    phone_fp: &str,
    joined: &mut Joined,
    dir: &std::path::Path,
) {
    let watch = anchor(dir);
    let (anchor_fp, port) = anchor_spec(&watch);
    let pinned = format!("{anchor_fp}@127.0.0.1:{port}");
    let d_fp = joined.daemon_fp.clone();
    let mut wait = Waits {
        watch: &watch,
        daemon: &mut joined.process,
    };
    let d = &joined.daemon;
    app.act("back");

    // (1) New Room with the anchor given in the field as `fingerprint@address`. (A host and port
    // alone is resolved by asking the address within one second (`anchor_lookup.rs`), which this
    // proof does not stake a verdict on; H-30's proof resolves one.)
    app.tap("rooms-add", "(1) + menu");
    app.tap("rooms-new", "(1) New Room…");
    app.type_in("new-room-name", ROOM, "(1) the name");
    app.type_in("new-room-passphrase", PASSPHRASE, "(1) the passphrase");
    app.type_in("anchor-input", &pinned, "(1) the anchor field");
    app.tap("anchor-resolve", "(1) Resolve");
    let (step, said_) = first(
        app,
        &[
            format!("anchor-keep-{anchor_fp}").as_str(),
            "anchor-problem",
        ],
        "(1)",
    );
    assert!(
        step != "anchor-problem",
        "PRODUCT (1): the anchor field did not take {pinned}: {said_}"
    );
    app.tap(
        &format!("anchor-keep-{anchor_fp}"),
        "(1) Keep for This Room",
    );
    app.see(
        &format!("new-room-anchor-remove-{anchor_fp}"),
        "(1) the kept anchor",
    );
    app.tap("new-room-create", "(1) Create");
    let (step, said_) = first(app, &["room-link-url", "new-room-refusal"], "(1) created");
    assert!(
        step == "room-link-url",
        "PRODUCT (1): creating the room with its anchor was refused: {said_}"
    );
    let room = room_of_link(&app.see("room-link-url", "(1) the new room's link"));

    // Copy Room Link, from the Room menu; the link on the pasteboard, as another app pastes it.
    let _ = Command::new("xcrun")
        .args(["simctl", "pbcopy", &sim.udid])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(b"nothing copied yet")?;
            c.wait()
        });
    menu(app, "menu-copy-link", "(1) Copy Room Link");
    let copied = app.see("room-menu-said", "(1) Copy Room Link said");
    assert!(
        copied.starts_with("Room link copied."),
        "PRODUCT (1): Copy Room Link said {copied:?}"
    );
    let pasted = Command::new("xcrun")
        .args(["simctl", "pbpaste", &sim.udid])
        .output()
        .expect("APPARATUS: could not run simctl pbpaste");
    let url = String::from_utf8_lossy(&pasted.stdout).trim().to_owned();
    let parsed = vox_core::node::link::InviteLink::parse(&url).unwrap_or_else(|e| {
        panic!("PRODUCT (1): Copy Room Link left {url:?} on the pasteboard, not a room link: {e}")
    });
    let anchor_id = vox_core::node::link::b32_decode(&anchor_fp, "anchor")
        .expect("APPARATUS: the anchor's spec named a malformed fingerprint");
    assert!(
        parsed.anchors.iter().any(|a| a.id == anchor_id) && !parsed.members.contains(&anchor_id),
        "PRODUCT (1): the room created with the anchor {anchor_fp} must name it, as an anchor, in \
         its link: {url}"
    );
    assert!(
        room.starts_with(&vox_core::node::link::b32_encode(&parsed.channel_id)[..12]),
        "PRODUCT (1): the copied link {url} is not the room's ({room})"
    );
    eprintln!("(1) created {room} with the anchor {anchor_fp}; its copied link names it: {url}");
    d.run(
        &["room", "join", "--passphrase-file", "-", &url],
        &format!("{PASSPHRASE}\n"),
    );
    wait.until(
        "the daemon's roster naming the phone and itself",
        || said(d, &["room", "roster", &room]),
        |(ok, out, _)| *ok && out.contains(phone_fp) && out.contains(&d_fp),
    );

    // (2) Rename….
    menu(app, "menu-rename", "(2) Rename…");
    replacing(app, "rename-name", RENAMED, "(2) the new name");
    app.tap("rename-submit", "(2) Rename");
    let words = app.see("room-menu-said", "(2) renamed");
    assert!(
        words.starts_with(&format!("The room is now {RENAMED} for every member.")),
        "PRODUCT (2): Rename said {words:?}"
    );
    mark(app, &mut wait, d, &room, "MARK-renamed");
    let (_, list, _) = said(d, &["room", "list"]);
    assert!(
        list.lines().any(|l| {
            let mut w = l.split_whitespace();
            w.next().is_some_and(|s| room.starts_with(s)) && w.next() == Some(RENAMED)
        }),
        "PRODUCT (2): the phone renamed the room, and the daemon holds what the phone posted after, \
         yet its `vox room list` does not show {RENAMED:?}: {list}"
    );
    eprintln!("(2) the daemon's room list shows {RENAMED}");

    // (3) Retention….
    menu(app, "menu-retention", "(3) Retention…");
    app.tap("retention-choice", "(3) Keep messages");
    app.tap("1 year", "(3) 1 year");
    app.tap("retention-submit", "(3) Set message retention");
    let words = app.see("retention-said", "(3) set");
    assert!(
        words == "Messages here are kept for 1 year, then deleted everywhere.",
        "PRODUCT (3): Set message retention said {words:?}"
    );
    app.tap("retention-done", "(3) Done");
    mark(app, &mut wait, d, &room, "MARK-retention");
    let kept = retention(d, &room);
    assert!(
        kept == YEAR,
        "PRODUCT (3): the phone set messages to be kept {YEAR} s, and the daemon holds what the \
         phone posted after, yet its `vox status --json` keeps them {kept} s"
    );
    eprintln!("(3) the daemon keeps the room's messages {kept} s");

    // (4, 5) Pause and resume the daemon's Session: the daemon trusts the phone with drive.
    d.run(&["trust", "drive", phone_fp], "");
    session(d, &room, dir);
    wait.until(
        "the daemon's Session",
        || said(d, &["room", "sessions", &room, "--json"]),
        |(ok, out, _)| *ok && out.contains(SESSION),
    );
    for (pausing, item, claim) in [(true, "menu-pause", "(4)"), (false, "menu-resume", "(5)")] {
        menu(app, item, &format!("{claim} the menu"));
        // Every captured node is selected, as the sheet opens; the daemon's is among them.
        app.see(
            &format!("pause-target-{d_fp}"),
            &format!("{claim} the daemon's node"),
        );
        app.tap("pause-confirm", &format!("{claim} confirm"));
        let outcome = until_said(app, &format!("pause-outcome-{d_fp}"), claim);
        let want = if pausing {
            "Pause saved"
        } else {
            "Resumed; held news will arrive at the next turn"
        };
        assert!(
            outcome.starts_with(want),
            "PRODUCT {claim}: the daemon's {} came to {outcome:?}",
            if pausing { "pause" } else { "resume" }
        );
        app.tap("pause-done", &format!("{claim} Done"));
        let (_, out, err) = wait.until(
            "the daemon's read of its own Session",
            || said(d, &["room", "session", &room, SESSION, "--json"]),
            |(ok, out, err)| *ok && !out.trim().is_empty() && !err.contains("Pause status unknown"),
        );
        let shown = format!("{out}{err}");
        assert!(
            shown.contains("Paused by phone") == pausing,
            "PRODUCT {claim}: the daemon confirmed the phone's {}, yet its own `vox room session` \
             says: {shown}",
            if pausing { "pause" } else { "resume" }
        );
        eprintln!("{claim} {outcome}; the daemon's Session agrees");
    }

    // (6) Anchors…: off, then given again in the field.
    menu(app, "menu-anchors", "(6) Anchors…");
    app.tap(
        &format!("anchors-remove-{anchor_fp}"),
        "(6) Remove from Room",
    );
    let row = format!("anchors-row-{anchor_fp}");
    let shown = anchors_after_change(app, &row, "(6) removed");
    assert!(
        !shown,
        "PRODUCT (6): Remove from Room is done, yet the phone's own read of the room's anchors \
         still shows {anchor_fp}"
    );
    let room_anchor = |d: &Daemon| {
        let (ok, out, _) = said(d, &["anchor", "list", "--json"]);
        let list: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
        let from_room = list["anchors"].as_array().is_some_and(|a| {
            a.iter().any(|a| {
                a["fingerprint"] == anchor_fp.as_str()
                    && a["sources"].as_array().is_some_and(|s| {
                        s.iter().any(|s| {
                            s["kind"] == "room"
                                && s["room"].as_str().is_some_and(|id| room.starts_with(id))
                        })
                    })
            })
        });
        (ok, from_room, out)
    };
    wait.until(
        "the daemon's anchor list without the room's anchor",
        || room_anchor(d),
        |(ok, from_room, _)| *ok && !from_room,
    );
    app.type_in("anchor-input", &pinned, "(6) the anchor field");
    app.tap("anchor-resolve", "(6) Resolve");
    app.tap(
        &format!("anchor-keep-{anchor_fp}"),
        "(6) Keep for This Room",
    );
    let shown = anchors_after_change(app, &row, "(6) kept");
    assert!(
        shown,
        "PRODUCT (6): Keep for This Room is done, yet the phone's own read of the room's anchors \
         does not show {anchor_fp}"
    );
    app.tap("anchors-done", "(6) Done");
    wait.until(
        "the daemon's anchor list with the room's anchor again",
        || room_anchor(d),
        |(ok, from_room, _)| *ok && *from_room,
    );
    eprintln!("(6) the room's anchor taken off and given again, as the daemon's anchor list shows");

    // (7) Admins…: make the daemon an admin.
    menu(app, "menu-admins", "(7) Admins…");
    app.tap("admins-make", "(7) Make a Member Admin");
    app.tap(&format!("admins-make-{d_fp}"), "(7) the daemon");
    app.tap("Make Admin", "(7) confirmed");
    let words = app.see("admins-said", "(7) made");
    assert!(
        words == "Made the member an admin.",
        "PRODUCT (7): Make Admin said {words:?}"
    );
    let listed = app.ask(
        serde_json::json!({ "do": "find", "id": format!("admins-admin-{d_fp}"), "within": 0 }),
    );
    assert!(
        listed["ok"] == true,
        "PRODUCT (7): the app said the daemon was made an admin, yet its admin list does not name it"
    );
    app.tap("admins-done", "(7) Done");
    mark(app, &mut wait, d, &room, "MARK-admin");
    let (_, admins, _) = said(d, &["room", "admin", "list", &room]);
    assert!(
        admins.contains(&d_fp),
        "PRODUCT (7): the phone made the daemon an admin, and the daemon holds what the phone \
         posted after, yet its `vox room admin list` says: {admins}"
    );
    eprintln!("(7) the daemon is an admin, as its own admin list says");

    // (8) Remove the daemon's node; (9) readmit it.
    menu(app, "menu-membership", "(8) Remove or Readmit Member…");
    app.tap(&format!("membership-remove-{d_fp}"), "(8) Remove…");
    app.tap("membership-confirm", "(8) Remove");
    let result = app.see("membership-result", "(8) removed");
    assert!(
        result.starts_with(&format!("Removal of {d_fp}")),
        "PRODUCT (8): removing the daemon's node said {result:?}"
    );
    let still = app.ask(
        serde_json::json!({ "do": "find", "id": format!("membership-remove-{d_fp}"), "within": 0 }),
    );
    assert!(
        still["ok"] != true,
        "PRODUCT (8): the app said the daemon's node was removed, yet the room's roster still names it"
    );
    wait.until(
        "the daemon's own roster without its node",
        || said(d, &["room", "roster", &room]),
        |(ok, out, _)| *ok && !out.contains(&d_fp),
    );
    let (posted, _, err) = said(d, &["room", "post", &room, "after the removal"]);
    let words = Fault::RoomMemberRemoved.explain();
    assert!(
        !posted && err.contains(words),
        "PRODUCT (8): the daemon's node, removed from the room, must be refused a post in the \
         node's words {words:?}; it was {}: {err}",
        if posted { "taken" } else { "refused" }
    );
    eprintln!("(8) removed: the daemon's post is refused: {}", err.trim());
    app.type_in(
        "membership-readmit-fingerprint",
        &d_fp,
        "(9) the fingerprint",
    );
    app.tap("membership-review-readmission", "(9) Review Readmission");
    app.tap("membership-confirm", "(9) Readmit");
    let result = until_said(app, "membership-result", "(9)");
    assert!(
        result.starts_with(&format!("Readmission of {d_fp}")),
        "PRODUCT (9): readmitting the daemon's node said {result:?}"
    );
    let back = app.ask(
        serde_json::json!({ "do": "find", "id": format!("membership-remove-{d_fp}"), "within": 0 }),
    );
    assert!(
        back["ok"] == true,
        "PRODUCT (9): the app said the daemon's node was readmitted, yet the room's roster does not \
         name it"
    );
    app.tap("membership-done", "(9) Done");
    wait.until(
        "the daemon's own roster naming its node again",
        || said(d, &["room", "roster", &room]),
        |(ok, out, _)| *ok && out.contains(&d_fp),
    );
    eprintln!("(9) readmitted: the daemon's own roster names it again");

    // (10) End for Everyone.
    menu(app, "menu-end", "(10) End for Everyone…");
    let reason = app.ask(
        serde_json::json!({ "do": "gone", "id": "end-reason", "within": TIMEOUT.as_secs_f64() }),
    );
    assert!(
        reason["ok"] == true,
        "CANNOT MEASURE (10): the app had not finished checking whether the phone may end its own \
         room within {}s; its screen: {}",
        TIMEOUT.as_secs(),
        reason["screen"]
    );
    app.tap("end-confirm", "(10) End for Everyone");
    app.see("departure-done", "(10) ended");
    app.tap("departure-close", "(10) Done");
    app.see("you-button", "(10) back at Rooms");
    let row =
        app.ask(serde_json::json!({ "do": "find", "id": format!("room-{room}"), "within": 0 }));
    if row["ok"] == true {
        // Still listed while the end winds down: it takes no post.
        app.tap(&format!("room-{room}"), "(10) the ended room");
        app.type_in("composer-field", "after the end", "(10) a post");
        app.tap("composer-send", "(10) Send");
        let words = Fault::RoomEnded
            .explain()
            .lines()
            .next()
            .unwrap_or_default();
        let label = sent(app, "after the end", "(10)");
        assert!(
            label.to_lowercase().contains(&words.to_lowercase()),
            "PRODUCT (10): a post in the room the phone ended for everyone must be refused in the \
             node's words {words:?}; the app said {label:?}"
        );
        app.act("back");
    }
    wait.until(
        "the daemon's room list without the ended room",
        || said(d, &["room", "list"]),
        |(ok, out, _)| {
            *ok && !out
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .any(|s| room.starts_with(s))
        },
    );
    eprintln!("(10) ended for everyone: the daemon no longer lists the room");

    // The second leg: a room of the daemon's, which the phone joins as an ordinary member.
    d.run(
        &[
            "room",
            "create",
            "--passphrase-file",
            "-",
            "--name",
            "ordinary",
        ],
        "ordinary passphrase\n",
    );
    let (_, list, _) = said(d, &["room", "list"]);
    let short = list
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some("ordinary"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or_else(|| panic!("PRODUCT (staging): the daemon lists no room ordinary: {list}"))
        .to_owned();
    let link = d.run(&["room", "link", &short], "").trim().to_owned();
    app.tap("rooms-add", "(11) + menu");
    app.tap("rooms-join", "(11) Join Room…");
    app.type_in("join-link", &link, "(11) the link");
    app.type_in(
        "join-passphrase",
        "ordinary passphrase",
        "(11) the passphrase",
    );
    app.tap("join-submit", "(11) Join");
    let (opened, said_) = first(app, &["composer-field", "join-refusal"], "(11) join");
    assert!(
        opened == "composer-field",
        "PRODUCT (staging): the phone could not join the daemon's room: {said_}"
    );
    let ordinary = room_of_link(&link);

    // (11) Rename… is refused in the node's words; End for Everyone… is not offered.
    menu(app, "menu-rename", "(11) Rename…");
    replacing(app, "rename-name", "taken", "(11) the new name");
    app.tap("rename-submit", "(11) Rename");
    let (step, said_) = first(app, &["rename-refusal", "room-menu-said"], "(11) refused");
    let words = Fault::NotAdmin.explain().lines().next().unwrap_or_default();
    assert!(
        step == "rename-refusal" && said_.to_lowercase().contains(&words.to_lowercase()),
        "PRODUCT (11): an ordinary member's Rename… must be refused in the node's words {words:?}; \
         the app showed {step}: {said_:?}"
    );
    app.tap("rename-cancel", "(11) Cancel");
    menu(app, "menu-end", "(11) End for Everyone…");
    let reason = app.ask(serde_json::json!({ "do": "gone", "id": "Checking whether you are this room's creator or an admin…", "within": TIMEOUT.as_secs_f64() }));
    assert!(
        reason["ok"] == true,
        "CANNOT MEASURE (11): the app had not finished checking who may end the room within {}s",
        TIMEOUT.as_secs()
    );
    let reason = app.see("end-reason", "(11) why not");
    let confirm = app.ask(serde_json::json!({ "do": "find", "id": "end-confirm", "within": 0 }));
    assert!(
        reason == "Only this room's creator or an admin can end it for everyone."
            && confirm["enabled"] == false,
        "PRODUCT (11): to an ordinary member End for Everyone must say only the creator or an admin \
         can end it, and not be offered; it says {reason:?}, offered: {}",
        confirm["enabled"]
    );
    app.tap("departure-cancel", "(11) Cancel");
    eprintln!(
        "(11) an ordinary member: Rename refused in the node's words; End not offered: {reason}"
    );

    // (12) Leave….
    menu(app, "menu-leave", "(12) Leave…");
    app.tap("leave-confirm", "(12) Leave");
    app.see("departure-done", "(12) left");
    app.tap("departure-close", "(12) Done");
    app.see("you-button", "(12) back at Rooms");
    let row =
        app.ask(serde_json::json!({ "do": "find", "id": format!("room-{ordinary}"), "within": 0 }));
    assert!(
        row["ok"] != true,
        "PRODUCT (12): the app said the phone left the room, yet Rooms still lists it"
    );
    wait.until(
        "the daemon's roster without the phone",
        || said(d, &["room", "roster", &short]),
        |(ok, out, _)| *ok && !out.contains(phone_fp),
    );
    eprintln!("(12) left: the daemon's roster no longer names the phone");
}

/// The headless anchor, running: the one program in the watch.
fn anchor(dir: &std::path::Path) -> Watch {
    let root = dir.join("menu-anchor");
    std::fs::create_dir_all(root.join("cfg")).expect("APPARATUS: make the anchor's root");
    let mut anchor = Command::new(VOX)
        .args(["node", "--listen", "127.0.0.1:0"])
        .env("VOX_DATA_DIR", &root)
        .env("VOX_CONFIG_DIR", root.join("cfg"))
        .env_remove("VOX_ROOM")
        .env_remove("VOX_ANCHORS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: could not start vox node");
    let out = vec![
        lines(anchor.stdout.take().unwrap()),
        lines(anchor.stderr.take().unwrap()),
    ];
    std::cell::RefCell::new(vec![Running {
        name: "the anchor (`vox node`)",
        proc: Proc(anchor),
        out,
        said: Vec::new(),
        unread: false,
    }])
}

/// The anchor's fingerprint and UDP port, from the spec it says it serves at.
fn anchor_spec(watch: &Watch) -> (String, String) {
    let spec = super::until_shown(
        watch,
        "the anchor's spec",
        || {
            watch.borrow()[0]
                .said
                .iter()
                .flat_map(|l| l.split_whitespace())
                .find(|w| w.contains("@/ip4/127.0.0.1/udp/"))
                .map(str::to_owned)
        },
        Option::is_some,
    )
    .unwrap_or_default();
    let (fp, at) = spec.split_once('@').unwrap_or_default();
    let port: String = at
        .split("/udp/")
        .nth(1)
        .unwrap_or_default()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (fp.to_owned(), port)
}

/// The room id a `vox://` link names, base32.
fn room_of_link(url: &str) -> String {
    let parsed = vox_core::node::link::InviteLink::parse(url.trim())
        .unwrap_or_else(|e| panic!("PRODUCT: the app shows {url:?} as the room's link: {e}"));
    vox_core::node::link::b32_encode(&parsed.channel_id)
}

/// Whichever of `ids` the app shows first, and its label. The app ending is PRODUCT; none shown
/// with the app running is CANNOT MEASURE ([`PhoneApp::on`]).
fn first(app: &mut PhoneApp, ids: &[&str], step: &str) -> (String, String) {
    let answer = app.on(serde_json::json!({ "do": "first", "ids": ids }), step);
    (
        answer["id"].as_str().unwrap_or_default().to_owned(),
        answer["label"].as_str().unwrap_or_default().to_owned(),
    )
}

/// Clear the field `id` and type `text` into it, as a person replaces what it holds.
fn replacing(app: &mut PhoneApp, id: &str, text: &str, step: &str) {
    let answer = app.on(
        serde_json::json!({ "do": "type", "id": id, "text": text, "replace": true }),
        step,
    );
    let value = answer["value"].as_str().unwrap_or_default();
    assert!(
        value == text,
        "APPARATUS ({step}): the driver's typing into {id} left {value:?}, not {text:?}"
    );
}

/// Once the Anchors sheet has done a change (its "Checking with Vox…" gone), whether the room's
/// anchors, as the sheet read them again, show `row`. A change still going on when this stops
/// waiting is CANNOT MEASURE; the app ending is PRODUCT.
fn anchors_after_change(app: &mut PhoneApp, row: &str, step: &str) -> bool {
    let done = app.ask(
        serde_json::json!({ "do": "gone", "id": "Checking with Vox…", "within": TIMEOUT.as_secs_f64() }),
    );
    assert!(
        done["ok"] == true,
        "CANNOT MEASURE {step}: the Anchors sheet still said \"Checking with Vox…\" after {}s",
        TIMEOUT.as_secs()
    );
    if let Some(problem) = app
        .ask(serde_json::json!({ "do": "find", "id": "anchors-problem", "within": 0 }))
        .get("label")
        .and_then(|l| l.as_str().map(str::to_owned))
    {
        panic!("PRODUCT {step}: the room's anchors were not changed: {problem}");
    }
    app.ask(serde_json::json!({ "do": "find", "id": row, "within": 0 }))["ok"] == true
}

/// What became of `text` sent from the composer of the open room: the refusal the app shows, in
/// its words. A post the room took (the field cleared, no refusal) is PRODUCT; neither when this
/// stops waiting is CANNOT MEASURE.
fn sent(app: &mut PhoneApp, text: &str, step: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        let refusal =
            app.ask(serde_json::json!({ "do": "find", "id": "composer-refusal", "within": 0 }));
        if refusal["ok"] == true {
            return refusal["label"].as_str().unwrap_or_default().to_owned();
        }
        let field =
            app.ask(serde_json::json!({ "do": "find", "id": "composer-field", "within": 0 }));
        let held = field["value"].as_str().unwrap_or_default();
        let sending =
            app.ask(serde_json::json!({ "do": "find", "id": "composer-sending", "within": 0 }));
        assert!(
            sending["ok"] == true || held.contains(text),
            "PRODUCT {step}: the room took the phone's post {text:?}: the composer was cleared and \
             said no refusal"
        );
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE {step}: the post {text:?} was still being sent after {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Open the Room menu and choose `item`.
fn menu(app: &mut PhoneApp, item: &str, step: &str) {
    app.tap("room-menu", step);
    app.tap(item, step);
}

/// The words the element `id` shows once it says how an action ended (not "Pausing", "Resuming"
/// or "Waiting" while it goes on). The app ending is PRODUCT; still going on when this stops
/// waiting is CANNOT MEASURE.
fn until_said(app: &mut PhoneApp, id: &str, step: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        let words = app.see(id, step);
        if !["Pausing", "Resuming", "Waiting"].contains(&words.as_str()) {
            return words;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE {step}: {id} still said {words:?} after {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The phone posts `marker` in the open room; once the daemon's folded read holds it, the daemon
/// holds every change the phone made before it.
fn mark(app: &mut PhoneApp, wait: &mut Waits, d: &Daemon, room: &str, marker: &str) {
    app.type_in("composer-field", marker, "a marker");
    app.tap("composer-send", "a marker");
    wait.until(
        &format!("the daemon's read of {marker:?}, its room folded"),
        || said(d, &["room", "read", room]),
        |(ok, out, err)| *ok && out.contains(marker) && !err.contains("still folding"),
    );
}

/// How long the daemon's `vox status --json` says `room` keeps messages, in seconds.
fn retention(d: &Daemon, room: &str) -> u64 {
    let (_, status, _) = said(d, &["status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&status).unwrap_or_default();
    status["rooms"]
        .as_array()
        .and_then(|rooms| {
            rooms
                .iter()
                .find(|r| r["id"].as_str().is_some_and(|id| room.starts_with(id)))
        })
        .and_then(|r| r["retention"].as_u64())
        .unwrap_or_else(|| {
            panic!(
                "PRODUCT: the daemon's `vox status --json` gives no retention of {room}: {status}"
            )
        })
}

/// A Session of the daemon's node in `room`, opened through its real hook as Claude Code runs it:
/// with Claude Code's environment for a session a person is at, and none of this process's.
fn session(d: &Daemon, room: &str, dir: &std::path::Path) {
    let work = dir.join("menu-work");
    std::fs::create_dir_all(&work).expect("APPARATUS: make the session's working directory");
    let transcript = work.join(format!("{SESSION}.jsonl"));
    std::fs::write(&transcript, "").expect("APPARATUS: make the session's transcript");
    let payload = serde_json::json!({
        "session_id": SESSION,
        "transcript_path": transcript.display().to_string(),
        "cwd": work.display().to_string(),
        "permission_mode": "default",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Work while the phone may pause this room.",
    });
    let mut hook = d.command(&["agent", "hook", "--node", "default", "--room", room]);
    for v in [
        "CLAUDE_CODE_MESSAGING_SOCKET",
        "CLAUDE_CODE_MESSAGING_TOKEN",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_THREAD_ID",
        "VOX_SESSION",
        "VOX_HARNESS",
        "VOX_OPENCODE_WAKE_SOCKET",
        "VOX_OPENCODE_WAKE_TOKEN",
    ] {
        hook.env_remove(v);
    }
    let mut hook = hook
        .env("CLAUDE_CODE_ENTRYPOINT", "cli")
        .current_dir(&work)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("APPARATUS: could not start `vox agent hook`");
    hook.stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .expect("APPARATUS: could not give the hook its JSON");
    let hooked = hook
        .wait_with_output()
        .expect("APPARATUS: `vox agent hook` did not finish");
    assert!(
        hooked.status.success(),
        "PRODUCT (staging): the UserPromptSubmit hook exited {}: {}",
        hooked.status,
        String::from_utf8_lossy(&hooked.stderr)
    );
}

/// Waits on a daemon read, watching the anchor and H-7's daemon.
struct Waits<'a> {
    watch: &'a Watch,
    daemon: &'a mut Proc,
}

impl Waits<'_> {
    /// Look with `look` until `shown` holds of what it saw. The anchor or the daemon having ended
    /// is PRODUCT (staging); not shown when this stops waiting, every program still running, is
    /// CANNOT MEASURE (ADR-018 §6).
    fn until<T: std::fmt::Debug>(
        &mut self,
        what: &str,
        mut look: impl FnMut() -> T,
        shown: impl Fn(&T) -> bool,
    ) -> T {
        let until = Instant::now() + TIMEOUT;
        loop {
            if let Some(why) = ended(self.watch) {
                panic!("{why} (waiting for {what})");
            }
            if let Ok(Some(status)) = self.daemon.0.try_wait() {
                panic!("PRODUCT (staging): the daemon ended ({status}) while this proof waited for {what}");
            }
            let seen = look();
            if shown(&seen) {
                return seen;
            }
            assert!(
                Instant::now() < until,
                "CANNOT MEASURE: {what} had not been shown when this proof stopped waiting \
                 ({TIMEOUT:?}), every program it needs still running; last seen: {seen:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}
