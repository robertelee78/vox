//! ADR-057 H-9 (#1626) — **the app says truthfully how messages reach a closed phone** (IO-5,
//! IO-10, IO-12; PRD-001 R11; S6, S8 and S10 of `docs/design/ios-app-screens.md`): one leg of the
//! iPhone app's journey, after H-7's, in the room H-7 joined, which holds only the phone and one
//! scratch `vox daemon` built from the same commit.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **Room Details, not the conversation**, shows how messages reach this phone in the
//!    decider's words ([`R25`], ADR-057 Amendment 2 (a) 1).
//! 2. **No room claims a member that stays on**: on the room screen and on Rooms no element but
//!    that statement, and none that a person wrote (a message, its author's alias), speaks of a
//!    member or node that stays on (or is always on).
//! 3. **A post no member holds is shown as held here only**: with the daemon stopped (its PID,
//!    started by H-7's leg), the phone's post shows in the room with the words under it that
//!    `vox-text` gives a message no other node holds ([`ONLY_HERE`]) and no read receipt.
//!    Read receipts of earlier posts are the product's
//!    (ADR-028 RR-1, R-6) and not judged here.
//! 4. **You says it too** (S10): the same statement, in the same words.
//! 5. **The post arrives once the members overlap**: the daemon started again, its own
//!    `vox room read --json` shows the phone's post, authored by the phone's node. The journey
//!    finishes only when it does; a give-up after [`TIMEOUT`] with nothing read is CANNOT MEASURE
//!    (elapsed time alone), and no mutant gates the arrival; its author is a completed value.
//!
//! The nodes are named by the person's alias for them: H-7's leg asserts it (its claim 3).
//!
//! Attribution: the app ending, or a wrong or missing element on a screen whose content is shown
//! (its messages, its rows, its version, the post's footer), is PRODUCT. A screen or footer not
//! shown within [`TIMEOUT`] with the app running is CANNOT MEASURE (ADR-018 §6).
//!
//! Mutants: (1) the conversation shows the statement or Room Details omits it;
//! (1) one word of the app's statement changed; (2) the room screen says its
//! member stays on; (3) this node's posts show a read receipt whether or not one was received;
//! (4) You does not show the statement.

use std::time::{Duration, Instant};

use vox_text::read::ONLY_HERE;

use super::chat::Joined;
use super::{PhoneApp, TIMEOUT};

/// The statement's accessibility identifier.
const STATEMENT: &str = "delivery-sentence";
/// What the phone posts while the daemon is stopped.
const POSTED: &str = "posted while studio was stopped";
/// Words that claim a member stays on.
const STAYS_ON: [&str; 5] = ["stays on", "stay on", "stayed on", "always on", "always-on"];

/// The decider's words on how messages reach this phone (ruling R25; ADR-057 Amendment 2 (a) 1).
const R25: &str = "Vox keeps no messages on a server. When you open Vox, it catches up from any \
                   member's node that stayed on; if none did, a message waits until a node that \
                   has it and this phone are open at the same time. While Vox is closed, nothing \
                   arrives and nothing alerts you.";

/// One element on the screen: its accessibility identifier and its label.
#[derive(Debug)]
pub(super) struct Shown {
    id: String,
    pub(super) label: String,
}

/// The leg. `joined` is H-7's room, the app on its screen; `phone_fp` is the phone's node. The
/// daemon is stopped and started again; the leg gives the room back with the app on its screen.
pub fn a_post_waits_for_a_member_and_the_app_says_how(
    app: &mut PhoneApp,
    joined: Joined,
    phone_fp: &str,
) -> Joined {
    let Joined {
        daemon,
        process,
        room,
        daemon_fp,
    } = joined;
    let words = R25;

    // (1, 2) The room screen, its messages shown.
    let shown = screen(app, "(1) the room screen", |s| {
        s.iter().any(|e| e.id.starts_with("message-"))
    });
    check_chat(&shown);
    app.tap("room-title", "(1) Room Details");
    let details = screen(app, "(1) Room Details", |s| {
        s.iter().any(|e| e.id.starts_with("details-member-"))
    });
    says_how(&details, words, "(1) Room Details");
    app.act("back");
    app.see("composer-field", "(1) back to chat");

    // (3) The daemon stopped, by its PID; the phone posts.
    drop(process);
    eprintln!("(3) the daemon is stopped");
    app.type_in("composer-field", POSTED, "(3) the composer");
    app.tap("composer-send", "(3) Send");
    let shown = screen(app, "(3) the phone's post", |s| {
        s.iter().any(|e| {
            e.id == "composer-refusal" || (e.id.starts_with("message-") && e.label.contains(POSTED))
        })
    });
    if let Some(refusal) = shown.iter().find(|e| e.id == "composer-refusal") {
        panic!(
            "PRODUCT (3): posting with the room's other member stopped was refused: {:?}",
            refusal.label
        );
    }
    let post = shown
        .iter()
        .find(|e| e.id.starts_with("message-") && e.label.contains(POSTED))
        .map(|e| e.id["message-".len()..].to_owned())
        .unwrap_or_default();
    // The words under it: where it is, or who read it.
    let (whereabouts, read_by) = (format!("whereabouts-{post}"), format!("read-by-{post}"));
    let shown = screen(app, "(3) the words under the phone's post", |s| {
        s.iter().any(|e| e.id == whereabouts || e.id == read_by)
    });
    if let Some(receipt) = shown.iter().find(|e| e.id == read_by) {
        panic!(
            "PRODUCT (3): the phone's post, posted with the room's only other member stopped, \
             shows a read receipt: {:?}",
            receipt.label
        );
    }
    let under = shown
        .iter()
        .find(|e| e.id == whereabouts)
        .map(|e| e.label.as_str())
        .unwrap_or_default();
    assert!(
        under == ONLY_HERE,
        "PRODUCT (3): the phone's post, held by no other node, says {under:?} under it, not \
         {ONLY_HERE:?}"
    );
    check_chat(&shown);
    eprintln!("(3) the phone's post, no other node holding it, says {under:?} and no receipt");

    // (2) Rooms, with the room's row.
    app.act("back");
    let row = format!("room-{room}");
    let shown = screen(app, "(2) Rooms", |s| {
        s.iter().any(|e| e.id.starts_with(&row))
    });
    claims_no_member_stays_on(&shown, "(2) Rooms");
    let full = shown
        .iter()
        .find(|e| e.id.starts_with(&row))
        .map(|e| e.id.clone())
        .unwrap_or_default();
    eprintln!("(2) Rooms claims no member that stays on");

    // (4) You.
    app.tap("you-button", "(4) You");
    let shown = screen(app, "(4) You", |s| s.iter().any(|e| e.id == "you-version"));
    says_how(&shown, words, "(4) You");
    app.act("back");
    eprintln!("(4) You says the same statement");

    // (5) The daemon started again: it reads the phone's post.
    let (process, _said) = daemon.start("daemon identity\n");
    let until = Instant::now() + TIMEOUT;
    let read = loop {
        let rows = daemon.run(&["room", "read", &room, "--json"], "");
        if let Some(row) = rows
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| r["envelope"]["body"] == POSTED)
        {
            break row;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (5): the phone shows its post {POSTED:?}, and the daemon, started \
             again, had not read it within {}s; the daemon's `vox status`: {}",
            TIMEOUT.as_secs(),
            daemon.run(&["status"], "")
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    assert!(
        read["author"] == phone_fp,
        "PRODUCT (5): the daemon read the phone's post as another node's: {read}"
    );
    eprintln!("(5) the daemon, started again, reads the phone's post: {read}");

    app.tap(&full, "(5) back into the room");
    app.see("composer-field", "(5) the room open again");
    Joined {
        daemon,
        process,
        room,
        daemon_fp,
    }
}

/// What the screen shows once `ready` holds of it. The app ending is PRODUCT; `ready` not holding
/// within [`TIMEOUT`] with the app running is CANNOT MEASURE.
pub(super) fn screen(
    app: &mut PhoneApp,
    step: &str,
    ready: impl Fn(&[Shown]) -> bool,
) -> Vec<Shown> {
    let until = Instant::now() + TIMEOUT;
    loop {
        let answer = app.ask(serde_json::json!({ "do": "labels" }));
        // XCUIApplication.State: 1 is not running.
        assert!(
            answer["state"] != 1,
            "PRODUCT ({step}): the app ended; screen: {}",
            answer["screen"]
        );
        assert!(
            answer["ok"] == true,
            "APPARATUS ({step}): the driver could not read the screen: {answer}"
        );
        let shown: Vec<Shown> = answer["shown"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| Shown {
                id: e["id"].as_str().unwrap_or_default().to_owned(),
                label: e["label"].as_str().unwrap_or_default().to_owned(),
            })
            .collect();
        if ready(&shown) {
            return shown;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({step}): the app, running, did not come to it within {}s; it \
             showed: {shown:?}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn check_chat(shown: &[Shown]) {
    assert!(
        !shown.iter().any(|e| e.id == STATEMENT || e.label == R25),
        "PRODUCT (1): the delivery explanation takes up space in chat"
    );
    claims_no_member_stays_on(shown, "(2) the room screen");
}

/// The screen shows the statement, in the decider's words.
fn says_how(shown: &[Shown], words: &str, step: &str) {
    let said = shown.iter().find(|e| e.id == STATEMENT).unwrap_or_else(|| {
        panic!(
            "PRODUCT ({step}): the screen, its content shown, says nothing of how messages \
                 reach this phone: {shown:?}"
        )
    });
    assert!(
        said.label == words,
        "PRODUCT ({step}): the statement on how messages reach this phone says {:?}; the \
         decider's words (R25) are {words:?}",
        said.label
    );
}

/// No element the product words, other than the statement, claims a member that stays on. What a
/// person wrote is not the product's claim: a message row (its spoken label holds its text), its
/// author's alias, and its text (each said in its row's label after ": ").
fn claims_no_member_stays_on(shown: &[Shown], step: &str) {
    let rows: Vec<&str> = shown
        .iter()
        .filter(|e| e.id.starts_with("message-"))
        .map(|e| e.label.as_str())
        .collect();
    let written = |e: &Shown| {
        e.id.starts_with("message-")
            || e.id.starts_with("author-")
            || (e.id.is_empty() && rows.iter().any(|r| r.contains(&format!(": {}", e.label))))
    };
    for e in shown.iter().filter(|e| e.id != STATEMENT && !written(e)) {
        let label = e.label.to_lowercase();
        if let Some(w) = STAYS_ON.iter().find(|w| label.contains(*w)) {
            panic!(
                "PRODUCT ({step}): {:?} claims a member that stays on ({w:?}): {:?}",
                e.id, e.label
            );
        }
    }
}
