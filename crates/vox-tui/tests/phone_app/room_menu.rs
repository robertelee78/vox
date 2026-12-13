//! ADR-057 H-31 (#1656) — **a person creates a room and uses the Room menu from the phone** (IO-21,
//! IO-14; ADR-014 M-21; screens S8, S20, S21, S22–S25, S29–S31 of `docs/design/ios-app-screens.md`):
//! one leg of the iPhone app's journey, driven through the app's screen against the real scratch
//! `vox daemon` of H-7's leg ([`Joined`]) and a real headless anchor (`vox node`), all on loopback
//! and built from the same commit. The journey calls it after H-19's leg, with the app on Rooms,
//! and leaves the app on Rooms for H-29's leg; `the_iphone_app_creates_a_room_and_uses_its_menu`
//! calls it alone, after first run.
//!
//! What must hold, each a claim with its own assertion and its own mutant:
//!
//! 1. **New Room with an anchor given in the field** (S20): the field takes the anchor as
//!    `fingerprint@address`, Keep for This Room keeps it, and the room created with it has a link
//!    that names it as an anchor. **Copy Room Link** (S21) puts that link on the phone's
//!    pasteboard, read by `simctl pbpaste` as another app would paste it; the daemon joins from it.
//!    The QR code the room's card shows reads as that link, read from a screenshot as a scanning
//!    app reads it (`support/qr_payload.swift`). (1a) The card's Copy hands over the link the card
//!    shows, the value its Share… offers.
//! 2. **Rename…**: the daemon's `vox room list` shows the new name.
//! 3. **Retention…**: the daemon's `vox status --json` shows the room keeping messages 1 year,
//!    and (3b) its Session steps 1 day, the room's rule its creator set.
//! 13. **Pause… without drive**: before the daemon trusts the phone with drive, the sheet says the
//!     daemon's node refused, in that node's words (ADR-033 PA-3).
//! 4. **Pause…** and 5. **Resume…** of the daemon's node, which trusts the phone with drive and has
//!    a Session in the room through its real hook: each outcome is said in the sheet, and the
//!    daemon's own `vox room session` says the Session is paused by the phone, then is not.
//! 6. **Anchors…**: Remove from Room takes the room's anchor off, the phone's own read of the
//!    room's anchors says so at once; given again in the field, it is back. The daemon's `vox
//!    anchor list --json` shows each (a wait: giving it up is CANNOT MEASURE).
//! 7. **Admins…**, Make a Member Admin, confirmed: the phone's admin list names the daemon at once,
//!    and the daemon's `vox room admin list` names it. (7b) Remove Admin: neither names it.
//! 14. **The node card's Remove…** (S8, as the Mac's `NodeCard`): confirmed, it takes the daemon's
//!     node out of the phone's keyring: once the card says so it shows "not in keyring" and offers
//!     Trust…, and Room details still lists the daemon as a member.
//! 15. **The node card's Trust…** (S9): once the Trust sheet says it is done, the card shows the
//!     node by the alias given, in the keyring, and no longer offers Trust…; so does its row in
//!     Room details.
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
//! 16. **Mark Room as Read**: a reply of the daemon's in a thread, posted while the phone is on
//!     Rooms, is counted unread on the room's row, and still is once the room was opened (the
//!     room's timeline shows the thread's start, not its replies); Mark Room as Read says "Room
//!     marked as read." and the row then counts nothing unread.
//! 17. **Leave…** of a room where the phone shares a file (Files…, as H-29's leg shares one): once
//!     the confirmation is offered, it says "Your services offered here go with it: 1 shared
//!     file.", as `vox room leave` says it.
//! 12. **Leave…**, confirmed: the room is gone from the phone's Rooms at once; the daemon's roster
//!     then no longer names the phone (a wait).
//! 19. **A lock clears what was typed**: New Room… with a name and a passphrase typed, the phone
//!     locked (the daemon sees its node go) and unlocked (and come back): both fields are empty
//!     (XCTest gives an empty field's prompt as its value).
//! 18. **New Room with no anchor** is created, not refused (ADR-012): the sheet says what having
//!     none costs in the design's words (S20), and the link names no anchor but the phone.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen, or a daemon read that
//! holds what the phone did after and still shows the old state, is PRODUCT. A daemon read that
//! has not shown the change when this stops waiting, with every program still running, is CANNOT
//! MEASURE (ADR-018 §6); a program that ended is PRODUCT (staging).
//!
//! Not observed here: what the system share sheet shows for Share… (the driver does not read it;
//! (1a) reads the value it is given); an admin list longer than a page (64 admins, each a member
//! node: not staged); a second tap on a destructive confirmation (each is disabled while its
//! action runs, with no clock-free observable of a second request: on review); a lock while
//! Retention… reads back its change, and a member losing or gaining the admin role while
//! Retention… is open (no clock-free way to order either with the phone's own fold: on review);
//! Leave… while the offered files are still being read; a node card whose read again after a
//! saved keyring change fails (it says "The change was saved; this card could not be refreshed:
//! …" and shows no trust as current: no clock-free way to fail that read: on review).
//!
//! Mutants, each run once, each red PRODUCT on its claim's own assertion: (1) New Room creates with
//! no anchor; (1) Copy Room Link copies nothing; (1) the QR code holds the room's id; (1a) the
//! card's Copy copies the room's id; (2) Rename… says renamed and sends nothing; (3) Retention…
//! sends nothing; (3b) the step rule sends nothing; (13) a refusal is said as "Pause saved"; (4)
//! Pause… sends a resume; (5) Resume… sends a pause; (6) Remove from Room sends nothing; (6) Keep
//! for This Room sends nothing; (7) Make Admin sends nothing; (7b) Remove Admin sends nothing; (14)
//! the card's Remove… removes the member from the room; (15) the card is not read again after a
//! trust; (15) Room details is not read again after a trust; (8) Remove sends nothing; (9) Readmit
//! sends nothing; (10) End for Everyone sends nothing; (11) the refusal is said as done; (11) End
//! for Everyone is offered to anyone; (16) Mark Room as Read marks nothing and says it did; (17)
//! the confirmation is given no shares; (12) Leave sends nothing; (19) a lock keeps what was
//! typed; (18) New Room refuses a room with no anchor.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vox_core::node::api::Fault;

use super::chat::{post, post_reply, Joined, ALIAS};
use super::{
    hook_done, read_watched, said, start_anchor, Daemon, PhoneApp, Proc, Simulator, Watch, TIMEOUT,
};

/// The created room's name and passphrase, typed in their own fields.
const ROOM: &str = "menuroom";
const PASSPHRASE: &str = "menu passphrase";
/// The name the phone renames it to.
const RENAMED: &str = "renamedroom";
/// One year, as Retention…'s choice "1 year" keeps messages (`Retention.choices`,
/// `apps/shared/RoomMenuWords.swift`).
const YEAR: u64 = 365 * 86_400;
/// One day, as the choice "1 day" keeps Session steps (the same `Retention.choices`).
const DAY: u64 = 86_400;
/// The prompts of New Room…'s name and passphrase fields (`NewRoom.swift`), which XCTest gives as
/// the value of each while it is empty.
const NAME_PROMPT: &str = "Its name, as every member sees it";
const PASSPHRASE_PROMPT: &str = "Passphrase";
/// The daemon's Session, opened through its real hook.
const SESSION: &str = "a31a31a3-0000-4aaa-8bbb-5e55fe550531";

/// The leg. `app` shows Rooms; `phone_fp` is the phone's node, whose identity passphrase is
/// `identity` (asked for a keyring change when its window has closed); `joined` is H-7's daemon,
/// which trusts the phone as "phone" and which the phone trusts as [`ALIAS`]; the anchor's data
/// root is made under `dir`.
pub fn a_person_creates_a_room_and_uses_its_menu(
    app: &mut PhoneApp,
    sim: &Simulator,
    phone_fp: &str,
    identity: &str,
    joined: &mut Joined,
    dir: &std::path::Path,
) {
    let watch: Watch = std::cell::RefCell::default();
    let (anchor_fp, port) =
        start_anchor(&watch, &dir.join("menu-anchor"), "the anchor (`vox node`)");
    let pinned = format!("{anchor_fp}@127.0.0.1:{port}");
    let d_fp = joined.daemon_fp.clone();
    let wait = Waits {
        watch: &watch,
        daemon: &joined.process,
    };
    let d = &joined.daemon;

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
    let shown = app.see("room-link-url", "(1) the new room's link");
    let room = room_of_link(&shown);
    // The QR code the room's card shows is its link, read from the screen as a scanning phone
    // reads it.
    app.see("room-link-qr", "(1) the link's QR code");
    let scanned = qr_on_screen(sim, dir);
    assert!(
        scanned.contains(&shown),
        "PRODUCT (1): the room's QR code reads {scanned:?}, not its link {shown}"
    );
    eprintln!("(1) the room's QR code reads its link");

    // (1a) Share… on the card offers the link the card shows (its item); the system's share sheet
    // is not read here. The card's Copy hands over that same value, as another app pastes it.
    pbcopy(sim, "nothing copied yet");
    app.tap("room-link-copy", "(1a) the card's Copy");
    app.see("room-link-said", "(1a) copied");
    let pasted = pbpaste(sim);
    assert!(
        pasted == shown,
        "PRODUCT (1a): the room's card shows its link {shown} and its Copy hands over {pasted:?}"
    );
    eprintln!("(1a) the card's Copy hands over the link it shows");

    // Copy Room Link, from the Room menu; the link on the pasteboard, as another app pastes it.
    pbcopy(sim, "nothing copied yet");
    menu(app, "menu-copy-link", "(1) Copy Room Link");
    let copied = app.see("room-menu-said", "(1) Copy Room Link said");
    assert!(
        copied.starts_with("Room link copied."),
        "PRODUCT (1): Copy Room Link said {copied:?}"
    );
    let url = pbpaste(sim);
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
    mark(app, &wait, d, &room, "MARK-renamed");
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
    // (3b) The room's Session-step rule, set by its creator for every member.
    app.tap("step-retention-choice", "(3b) Room keeps steps");
    app.tap("1 day", "(3b) 1 day");
    app.tap("step-retention-submit", "(3b) Set Session step retention");
    let words = app.see("step-retention-said", "(3b) set");
    assert!(
        words == "The room's Session step rule is 1 day. Message retention still applies.",
        "PRODUCT (3b): Set Session step retention said {words:?}"
    );
    app.tap("retention-done", "(3) Done");
    mark(app, &wait, d, &room, "MARK-retention");
    let (kept, steps) = retention(d, &room);
    assert!(
        kept == YEAR,
        "PRODUCT (3): the phone set messages to be kept {YEAR} s, and the daemon holds what the \
         phone posted after, yet its `vox status --json` keeps them {kept} s"
    );
    eprintln!("(3) the daemon keeps the room's messages {kept} s");
    assert!(
        steps == DAY,
        "PRODUCT (3b): the phone set the room's Session steps to be kept {DAY} s, and the daemon \
         holds what the phone posted after, yet its `vox status --json` keeps them {steps} s"
    );
    eprintln!("(3b) the daemon keeps the room's Session steps {steps} s");

    // (13) While the daemon trusts the phone with read only, pausing it is refused by the
    // daemon's node (ADR-033 PA-3), and the sheet says so in that node's words (`host.rs`). In
    // the journey H-19's leg gave the phone drive on this daemon: it is taken back first, as a
    // person types `vox trust read` (staging).
    d.run(&["trust", "read", phone_fp], "");
    menu(app, "menu-pause", "(13) the menu");
    app.see(&format!("pause-target-{d_fp}"), "(13) the daemon's node");
    app.tap("pause-confirm", "(13) confirm");
    until_enabled(app, "pause-confirm", "(13)");
    let outcome = app.see(&format!("pause-outcome-{d_fp}"), "(13)");
    assert!(
        outcome.starts_with("Refused: ")
            && outcome.contains("accepts drive only from nodes it trusts with drive"),
        "PRODUCT (13): the daemon's node, which does not trust the phone with drive, must refuse \
         its pause, said as refused in that node's words (\"… accepts drive only from nodes it \
         trusts with drive …\"); the sheet says {outcome:?}"
    );
    eprintln!("(13) without drive, the pause is refused: {outcome}");
    app.tap("pause-done", "(13) Done");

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
        // Every selected node's change is over once the sheet offers its action again.
        until_enabled(app, "pause-confirm", claim);
        let outcome = app.see(&format!("pause-outcome-{d_fp}"), claim);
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
    mark(app, &wait, d, &room, "MARK-admin");
    let (_, admins, _) = said(d, &["room", "admin", "list", &room]);
    assert!(
        admins.contains(&d_fp),
        "PRODUCT (7): the phone made the daemon an admin, and the daemon holds what the phone \
         posted after, yet its `vox room admin list` says: {admins}"
    );
    eprintln!("(7) the daemon is an admin, as its own admin list says");

    // (7b) Remove Admin: the daemon is no longer an admin.
    menu(app, "menu-admins", "(7b) Admins…");
    app.tap(&format!("admins-remove-{d_fp}"), "(7b) Remove Admin");
    let words = app.see("admins-said", "(7b) removed");
    assert!(
        words == "Removed the member's admin role.",
        "PRODUCT (7b): Remove Admin said {words:?}"
    );
    let listed = app.ask(
        serde_json::json!({ "do": "find", "id": format!("admins-admin-{d_fp}"), "within": 0 }),
    );
    assert!(
        listed["ok"] != true,
        "PRODUCT (7b): the app said the daemon's admin role was removed, yet its admin list still \
         names it"
    );
    app.tap("admins-done", "(7b) Done");
    mark(app, &wait, d, &room, "MARK-admin-removed");
    let (_, admins, _) = said(d, &["room", "admin", "list", &room]);
    assert!(
        !admins.contains(&d_fp),
        "PRODUCT (7b): the phone removed the daemon's admin role, and the daemon holds what the \
         phone posted after, yet its `vox room admin list` still names it: {admins}"
    );
    eprintln!("(7b) the daemon is no longer an admin, as its own admin list says");

    // (14) The daemon's node card, from Room details: Remove… takes it out of the phone's keyring
    // and leaves it a member of the room.
    app.tap("room-title", "(14) the room's title");
    let row = format!("details-member-{d_fp}");
    app.tap(&row, "(14) the daemon's row");
    app.tap("member-remove", "(14) Remove…");
    app.see("member-remove-effect", "(14) what removing does");
    app.tap("member-remove-confirm", "(14) Remove");
    let (step, said_) = keyring_change(
        app,
        identity,
        "member-remove-confirm",
        &["member-did", "member-failed"],
        "(14)",
    );
    assert!(
        step == "member-did",
        "PRODUCT (14): the card's Remove… did not say the daemon's node is out of the keyring, \
         once the card and Room details read it again; it said {said_:?}"
    );
    // The card says it is done once it and Room details have read the member again.
    let card = app.see("member-trust-mark", "(14) the card");
    let offered = app.ask(serde_json::json!({ "do": "find", "id": "member-trust", "within": 0 }));
    assert!(
        card.contains("not in keyring") && offered["ok"] == true,
        "PRODUCT (14): the card said {said_:?}, yet it shows the daemon's node as {card:?} and \
         offers Trust… {}: Remove… did not take it out of the keyring",
        offered["ok"]
    );
    app.tap("member-done", "(14) Done");
    let listed = app.ask(serde_json::json!({ "do": "find", "id": row, "within": 0 }));
    assert!(
        listed["ok"] == true,
        "PRODUCT (14): the card's Remove… took the daemon's node out of the keyring, yet Room \
         details no longer lists it as a member: its Remove… is not the room's"
    );
    eprintln!("(14) removed from the keyring, still a member: {card:?}");

    // (15) Trust… on the card puts it back under the alias the person gives (S9); the card and
    // Room details then show it by that alias, in the keyring.
    app.tap(&row, "(15) the daemon's row");
    app.tap("member-trust", "(15) Trust…");
    replacing(app, "trust-alias", ALIAS, "(15) the alias");
    app.tap("trust-submit", "(15) Trust");
    let (step, said_) = keyring_change(
        app,
        identity,
        "trust-submit",
        &["trust-done", "trust-refusal"],
        "(15)",
    );
    assert!(
        step == "trust-done" && said_ == format!("You now trust {ALIAS}."),
        "PRODUCT (15): trusting the daemon's node from its card did not say it was done, once \
         the card and Room details read it again; the sheet says {said_:?}"
    );
    app.tap("trust-close", "(15) Done");
    let card = app.see("member-trust-mark", "(15) the card");
    let offered = app.ask(serde_json::json!({ "do": "find", "id": "member-trust", "within": 0 }));
    assert!(
        card.starts_with(&format!("{ALIAS}, local trust")) && offered["ok"] != true,
        "PRODUCT (15): the Trust sheet said {said_:?}, yet the card shows the daemon's node as \
         {card:?} and offers Trust… {}",
        offered["ok"]
    );
    app.tap("member-done", "(15) Done");
    let listed = app.ask(serde_json::json!({ "do": "find", "id": row, "within": 0 }));
    let label = listed["label"].as_str().unwrap_or_default();
    assert!(
        label.contains(&format!("{ALIAS}, local trust")),
        "PRODUCT (15): the person trusted the daemon's node as {ALIAS:?} from its card, yet Room \
         details shows its row as {label:?}"
    );
    eprintln!("(15) trusted again as {ALIAS:?}: the card {card:?}, Room details {label:?}");
    app.on(serde_json::json!({ "do": "back" }), "(15) back to the room");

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
    // The field holds the fingerprint just removed (the sheet keeps what was chosen); a person
    // clears it and types the one to readmit.
    replacing(
        app,
        "membership-readmit-fingerprint",
        &d_fp,
        "(9) the fingerprint",
    );
    app.tap("membership-review-readmission", "(9) Review Readmission");
    app.tap("membership-confirm", "(9) Readmit");
    let result = app.see("membership-result", "(9) readmitted");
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
        app.on(serde_json::json!({ "do": "back" }), "(10) back to Rooms");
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
    // The check is over: what End for Everyone offers and says, read together.
    let confirm = app.ask(serde_json::json!({ "do": "find", "id": "end-confirm", "within": 0 }));
    let reason = app.ask(serde_json::json!({ "do": "find", "id": "end-reason", "within": 0 }));
    let reason = reason["label"].as_str().unwrap_or_default().to_owned();
    assert!(
        confirm["ok"] == true
            && confirm["enabled"] == false
            && reason == "Only this room's creator or an admin can end it for everyone.",
        "PRODUCT (11): to an ordinary member End for Everyone must say only the creator or an admin \
         can end it, and not be offered; it says {reason:?}, offered: {}",
        confirm["enabled"]
    );
    app.tap("departure-cancel", "(11) Cancel");
    eprintln!(
        "(11) an ordinary member: Rename refused in the node's words; End not offered: {reason}"
    );

    // (16) Mark Room as Read. The daemon posts here, and the phone shows it (read as it is
    // seen); with the phone on Rooms, the daemon replies to it in its thread, and the room's row
    // counts the reply unread. Opening the room shows the post, not the reply (replies are in
    // the thread), so the reply stays unread, as the row says once the phone is back on Rooms.
    // Mark Room as Read, from the room, then says so in the Mac's words, and the row counts
    // nothing unread.
    let root = post(d, &short, "for the phone to mark read");
    app.see(&format!("message-{root}"), "(16) the daemon's post");
    app.on(serde_json::json!({ "do": "back" }), "(16) back to Rooms");
    post_reply(
        d,
        &short,
        &root,
        "a reply the room's timeline does not show",
    );
    let row = format!("room-{ordinary}");
    let badge = format!("room-badge-{ordinary}");
    let counted =
        app.ask(serde_json::json!({ "do": "find", "id": badge, "within": TIMEOUT.as_secs_f64() }));
    assert!(
        counted["ok"] == true,
        "CANNOT MEASURE (16): the room's row did not count the daemon's reply unread within {}s",
        TIMEOUT.as_secs()
    );
    app.tap(&row, "(16) opening the room");
    app.see(&format!("message-{root}"), "(16) the room open");
    app.on(serde_json::json!({ "do": "back" }), "(16) back to Rooms");
    app.see(&row, "(16) the room's row");
    let unread = app.ask(serde_json::json!({ "do": "find", "id": badge, "within": 0 }));
    let unread = unread["label"].as_str().unwrap_or_default().to_owned();
    assert!(
        unread.ends_with(" unread"),
        "APPARATUS (16): staging not achieved: once the room was opened, its row no longer counts \
         the daemon's reply unread (it says {unread:?}), so Mark Room as Read has nothing to mark"
    );
    app.tap(&row, "(16) opening the room again");
    app.see(&format!("message-{root}"), "(16) the room open again");
    menu(app, "menu-mark-read", "(16) Mark Room as Read");
    let marked = app.see("room-menu-said", "(16) said");
    assert!(
        marked == "Room marked as read.",
        "PRODUCT (16): the room's row counted {unread:?}, and Mark Room as Read said {marked:?}"
    );
    app.on(serde_json::json!({ "do": "back" }), "(16) back to Rooms");
    app.see(&row, "(16) the room's row once marked");
    let left = app.ask(serde_json::json!({ "do": "find", "id": badge, "within": 0 }));
    assert!(
        left["ok"] != true,
        "PRODUCT (16): the room's row counted {unread:?}, Mark Room as Read said {marked:?}, and \
         the row still counts {}",
        left["label"]
    );
    eprintln!("(16) Mark Room as Read: {marked:?}; the row counted {unread:?}, now nothing");
    app.tap(&row, "(17) opening the room");
    app.see("composer-field", "(17) the room");

    // (17) The phone shares a file here, as H-29's leg shares one with Files…; Leave… then says
    // the share goes with it, once it offers to leave.
    let name = "leaving-share.txt";
    super::files::stage_in_files(sim, name, b"a file the phone offers in this room");
    app.tap("composer-attach", "(17) the paperclip");
    app.tap("attach-files", "(17) Files…");
    super::files::pick(app, "leaving-share", "(17) the document picker");
    app.tap("attach-send", "(17) Share");
    let shared = app.ask(
        serde_json::json!({ "do": "gone", "id": "attach-send", "within": TIMEOUT.as_secs_f64() }),
    );
    if shared["ok"] != true {
        let (seen, said_) = first(app, &["attach-refusal", "attach-sharing"], "(17) Share");
        assert!(
            seen != "attach-refusal",
            "PRODUCT (17) (staging): sharing {name} was refused: {said_}"
        );
        panic!(
            "CANNOT MEASURE (17): sharing {name} had not ended within {}s",
            TIMEOUT.as_secs()
        );
    }
    menu(app, "menu-leave", "(12) Leave…");
    until_enabled(app, "leave-confirm", "(17) the confirmation");
    let offered =
        app.ask(serde_json::json!({ "do": "find", "id": "departure-offered", "within": 0 }));
    let want = "Your services offered here go with it: 1 shared file.";
    assert!(
        offered["label"] == want,
        "PRODUCT (17): the phone shares {name} in this room, and Leave… offers to leave saying \
         {} of what goes with it, not {want:?}",
        if offered["ok"] == true {
            offered["label"].to_string()
        } else {
            "nothing".into()
        }
    );
    eprintln!("(17) Leave… says: {want}");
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

    // (19) New Room… with a name and a passphrase typed; the phone locked, its node stopped (the
    // daemon sees it go), then unlocked and open again (the daemon sees it back): nothing typed
    // is kept (IO-13).
    app.tap("rooms-add", "(19) + menu");
    app.tap("rooms-new", "(19) New Room…");
    app.type_in("new-room-name", "lockedroom", "(19) a name");
    app.type_in(
        "new-room-passphrase",
        "typed before the lock",
        "(19) a passphrase",
    );
    app.act("lock");
    d.until_connected(phone_fp, false, "(19) locked");
    app.act("unlock");
    d.until_connected(phone_fp, true, "(19) unlocked");
    let name = app.value("new-room-name", "(19) unlocked");
    let pass = app.value("new-room-passphrase", "(19) unlocked");
    // XCTest gives an empty field's prompt as its value.
    let empty = |value: &str, prompt: &str| value.is_empty() || value == prompt;
    assert!(
        empty(&name, NAME_PROMPT) && empty(&pass, PASSPHRASE_PROMPT),
        "PRODUCT (19): New Room… was open while the phone locked and its node stopped, and once \
         unlocked its fields are not empty: the name {name:?} (empty, it gives {NAME_PROMPT:?}), \
         the passphrase {pass:?} (empty, it gives {PASSPHRASE_PROMPT:?})"
    );
    eprintln!("(19) after a lock, New Room…'s name and passphrase are empty: {name:?}, {pass:?}");

    // (18) A room with no anchor, and no passphrase: created, with what having no anchor costs
    // said in the design's words (S20), and a link naming no anchor but the phone.
    app.type_in("new-room-name", "plainroom", "(18) the name");
    app.see(
        "The room link will carry no room anchors.",
        "(18) the link's preview",
    );
    let cost =
        app.ask(serde_json::json!({ "do": "find", "id": "new-room-no-anchor", "within": 0 }));
    let want = super::design_words("S20", "With no anchor");
    assert!(
        cost["label"] == want.as_str(),
        "PRODUCT (18): with no anchor kept, New Room… must say what that costs, {want:?}; it says \
         {}",
        cost["label"]
    );
    app.tap("new-room-create", "(18) Create");
    let (step, said_) = first(app, &["room-link-url", "new-room-refusal"], "(18) created");
    assert!(
        step == "room-link-url",
        "PRODUCT (18): creating a room with no anchor was refused (ADR-012: never refused): \
         {said_}"
    );
    let link = app.see("room-link-url", "(18) the link");
    let parsed = vox_core::node::link::InviteLink::parse(&link)
        .unwrap_or_else(|e| panic!("PRODUCT (18): the app shows {link:?} as the room's link: {e}"));
    let me = vox_core::node::link::b32_decode(phone_fp, "phone")
        .expect("APPARATUS: the phone's fingerprint is malformed");
    let others = parsed.anchors.iter().filter(|a| a.id != me).count();
    assert!(
        others == 0,
        "PRODUCT (18): a room created with no anchor has a link naming {others} anchors other \
         than the phone: {link}"
    );
    eprintln!("(18) created with no anchor, said {want:?}: {link}");
    app.on(serde_json::json!({ "do": "back" }), "(18) back to Rooms");
}

/// The room id a `vox://` link names, base32.
fn room_of_link(url: &str) -> String {
    let parsed = vox_core::node::link::InviteLink::parse(url.trim())
        .unwrap_or_else(|e| panic!("PRODUCT: the app shows {url:?} as the room's link: {e}"));
    vox_core::node::link::b32_encode(&parsed.channel_id)
}

/// Staging for [`a_person_creates_a_room_and_uses_its_menu`] run alone: what H-7's leg leaves.
/// The phone joins a room of the daemon's `d` from its link, the daemon trusts the phone as
/// "phone", and the person trusts the daemon's node back from its offer, giving the identity
/// passphrase `identity` when asked (a member reads only what an author that trusts it posted).
/// The app is left on Rooms. A step that does not come to pass is PRODUCT (staging).
pub fn trusting_each_other(
    app: &mut PhoneApp,
    d: &Daemon,
    phone_fp: &str,
    daemon_fp: &str,
    identity: &str,
) {
    let (_, link) = d.room();
    app.tap("rooms-add", "staging: + menu");
    app.tap("rooms-join", "staging: Join Room…");
    app.type_in("join-link", &link, "staging: the link");
    app.type_in(
        "join-passphrase",
        "room passphrase",
        "staging: the passphrase",
    );
    app.tap("join-submit", "staging: join");
    let (opened, said_) = first(app, &["composer-field", "join-refusal"], "staging: join");
    assert!(
        opened == "composer-field",
        "PRODUCT (staging): the phone could not join the daemon's room: {said_}"
    );
    d.run(&["trust", "add", phone_fp, "--name", "phone"], "");
    app.tap(
        &format!("offer-trust-{}", &daemon_fp[..12]),
        "staging: the offer's Trust…",
    );
    replacing(app, "trust-alias", ALIAS, "staging: the alias");
    app.tap("trust-submit", "staging: Trust");
    let (step, said_) = keyring_change(
        app,
        identity,
        "trust-submit",
        &["trust-done", "trust-refusal"],
        "staging: trust",
    );
    assert!(
        step == "trust-done",
        "PRODUCT (staging): trusting the daemon's node was refused: {said_}"
    );
    app.tap("trust-close", "staging: Done");
    app.on(
        serde_json::json!({ "do": "back" }),
        "staging: back to Rooms",
    );
}

/// The text of every QR code on the simulator's screen now, read from a screenshot as a scanning
/// app reads it (`support/qr_payload.swift`). A screenshot or reader that fails is APPARATUS.
fn qr_on_screen(sim: &Simulator, dir: &std::path::Path) -> Vec<String> {
    let shot = dir.join("menu-qr.png");
    let taken = Command::new("xcrun")
        .args(["simctl", "io", &sim.udid, "screenshot"])
        .arg(&shot)
        .output()
        .expect("APPARATUS: could not run simctl io screenshot");
    assert!(
        taken.status.success(),
        "APPARATUS: the simulator's screenshot failed: {}",
        String::from_utf8_lossy(&taken.stderr)
    );
    let reader =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/qr_payload.swift");
    let read = Command::new("xcrun")
        .arg("swift")
        .arg(&reader)
        .arg(&shot)
        .output()
        .expect("APPARATUS: could not run the QR reader");
    assert!(
        read.status.success(),
        "APPARATUS: the QR reader failed: {}",
        String::from_utf8_lossy(&read.stderr)
    );
    String::from_utf8_lossy(&read.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Put `text` on the simulator's pasteboard, as another app copies it (apparatus).
fn pbcopy(sim: &Simulator, text: &str) {
    let _ = Command::new("xcrun")
        .args(["simctl", "pbcopy", &sim.udid])
        .stdin(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().unwrap().write_all(text.as_bytes())?;
            c.wait()
        });
}

/// What the simulator's pasteboard holds, as another app pastes it.
fn pbpaste(sim: &Simulator) -> String {
    let pasted = Command::new("xcrun")
        .args(["simctl", "pbpaste", &sim.udid])
        .output()
        .expect("APPARATUS: could not run simctl pbpaste");
    String::from_utf8_lossy(&pasted.stdout).trim().to_owned()
}

/// What a keyring change just asked for with `submit` came to: whichever of `ids` the app shows,
/// and its label. When the node asks for the identity passphrase first (the keyring window has
/// closed, ADR-028 K-12), `identity` is typed and the change asked for again.
fn keyring_change(
    app: &mut PhoneApp,
    identity: &str,
    submit: &str,
    ids: &[&str],
    step: &str,
) -> (String, String) {
    let asked: Vec<&str> = std::iter::once("keyring-passphrase")
        .chain(ids.iter().copied())
        .collect();
    let (seen, said_) = first(app, &asked, step);
    if seen != "keyring-passphrase" {
        return (seen, said_);
    }
    app.type_in("keyring-passphrase", identity, step);
    app.tap(submit, step);
    first(app, ids, step)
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

/// Wait until the element `id` is enabled again: what it does is no longer under way. The app
/// ending is PRODUCT; still under way when this stops waiting is CANNOT MEASURE.
fn until_enabled(app: &mut PhoneApp, id: &str, step: &str) {
    let until = Instant::now() + TIMEOUT;
    loop {
        let seen = app.on(serde_json::json!({ "do": "find", "id": id }), step);
        if seen["enabled"] == true {
            return;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE {step}: {id} was still not offered again after {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The phone posts `marker` in the open room; once the daemon's folded read holds it, the daemon
/// holds every change the phone made before it.
fn mark(app: &mut PhoneApp, wait: &Waits, d: &Daemon, room: &str, marker: &str) {
    app.type_in("composer-field", marker, "a marker");
    app.tap("composer-send", "a marker");
    wait.until(
        &format!("the daemon's read of {marker:?}, its room folded"),
        || said(d, &["room", "read", room]),
        |(ok, out, err)| *ok && out.contains(marker) && !err.contains("still folding"),
    );
}

/// How long the daemon's `vox status --json` says `room` keeps messages and Session steps, in
/// seconds.
fn retention(d: &Daemon, room: &str) -> (u64, u64) {
    let (_, status, _) = said(d, &["status", "--json"]);
    let status: serde_json::Value = serde_json::from_str(&status).unwrap_or_default();
    status["rooms"]
        .as_array()
        .and_then(|rooms| {
            rooms
                .iter()
                .find(|r| r["id"].as_str().is_some_and(|id| room.starts_with(id)))
        })
        .and_then(|r| Some((r["retention"].as_u64()?, r["step_retention"].as_u64()?)))
        .unwrap_or_else(|| {
            panic!(
                "PRODUCT: the daemon's `vox status --json` gives no retention of {room}: {status}"
            )
        })
}

/// A Session of the daemon's node in `room`, opened through its real hook as Claude Code runs it
/// at a person's terminal ([`hook_done`]: none of this process's harness reaches it).
fn session(d: &Daemon, room: &str, dir: &std::path::Path) {
    let work = dir.join("menu-work");
    std::fs::create_dir_all(&work).expect("APPARATUS: make the session's working directory");
    std::fs::write(work.join(format!("{SESSION}.jsonl")), "")
        .expect("APPARATUS: make the session's transcript");
    hook_done(
        d,
        "default",
        room,
        &work,
        SESSION,
        "UserPromptSubmit",
        serde_json::json!({ "prompt": "Work while the phone may pause this room." }),
    );
}

/// Waits on a daemon read, watching the anchor and H-7's daemon.
struct Waits<'a> {
    watch: &'a Watch,
    daemon: &'a Proc,
}

impl Waits<'_> {
    /// Look with `look` until `shown` holds of what it saw. The anchor or the daemon having ended
    /// is PRODUCT (staging); not shown when this stops waiting, every program still running, is
    /// CANNOT MEASURE (ADR-018 §6).
    fn until<T: std::fmt::Debug>(
        &self,
        what: &str,
        mut look: impl FnMut() -> T,
        shown: impl Fn(&T) -> bool,
    ) -> T {
        let until = Instant::now() + TIMEOUT;
        loop {
            read_watched(self.watch, what);
            if let Ok(Some(status)) = self.daemon.0.lock().unwrap().try_wait() {
                panic!(
                    "PRODUCT (staging): the daemon ended ({status}) while this proof waited for \
                     {what}"
                );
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
