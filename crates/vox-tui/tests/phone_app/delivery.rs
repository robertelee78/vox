//! ADR-057 H-9 (#1626) — **the app says truthfully how messages reach a closed phone** (IO-5,
//! IO-10, IO-12; PRD-001 R11; S6 and S10 of `docs/design/ios-app-screens.md`): one leg of the
//! iPhone app's journey, after H-7's, in the room H-7 joined, which holds only the phone and one
//! scratch `vox daemon` built from the same commit.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **One general sentence** says how messages reach this phone: the room screen shows it, its
//!    words the source's ([`sentence`], read from `DeliverySentence.swift`, never copied here).
//! 2. **No room claims a member that stays on**: on the room screen and on Rooms no element but
//!    that sentence speaks of a member or node that stays on (or is always on).
//! 3. **A post no member has read is not shown as delivered**: with the daemon stopped (its PID,
//!    started by H-7's leg), the phone's post shows in the room as the product shows any post, and
//!    nothing on the room screen or on Rooms says it was delivered, received or seen; the sentence
//!    is on the screen as it shows.
//! 4. **You says it too** (S10): the same sentence, in the same words.
//! 5. **The post arrives once the members overlap**: the daemon started again, its own
//!    `vox room read --json` shows the phone's post, authored by the phone's node.
//!
//! The nodes are named by the person's alias for them: H-7's leg asserts it (its claim 3).
//!
//! Attribution: the app ending, or a wrong or missing element on a screen whose content is shown
//! (its messages, its rows, its version), is PRODUCT. A screen not shown within [`TIMEOUT`] with
//! the app running is CANNOT MEASURE. The daemon not reading the post within [`TIMEOUT`] while
//! the phone shows it is CANNOT MEASURE: delivery was not observed (ADR-018 §6).
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) the room screen does not
//! show the sentence; (2) the room screen says its member stays on; (3) the phone's own post shows
//! "delivered"; (4) You does not show the sentence.

use std::time::{Duration, Instant};

use super::chat::Joined;
use super::{PhoneApp, TIMEOUT};

/// The sentence's accessibility identifier.
const SENTENCE: &str = "delivery-sentence";
/// What the phone posts while the daemon is stopped.
const POSTED: &str = "posted while studio was stopped";
/// Words that claim a member stays on.
const STAYS_ON: [&str; 4] = ["stays on", "stay on", "always on", "always-on"];
/// Words that claim a post was delivered.
const DELIVERED: [&str; 4] = ["delivered", "received", "read by", "seen by"];

/// The sentence as `apps/ios/Vox/Delivery/DeliverySentence.swift` holds it.
fn sentence() -> &'static str {
    const SOURCE: &str = include_str!("../../../../apps/ios/Vox/Delivery/DeliverySentence.swift");
    let words = SOURCE
        .lines()
        .find_map(|l| l.trim().strip_prefix("static let words = \""))
        .and_then(|l| l.strip_suffix('"'))
        .expect("APPARATUS: DeliverySentence.swift holds no one-line `static let words = \"…\"`");
    assert!(
        !words.contains('\\'),
        "APPARATUS: the sentence holds an escape this reader does not decode: {words:?}"
    );
    words
}

/// One element on the screen: its accessibility identifier and its label.
#[derive(Debug)]
struct Shown {
    id: String,
    label: String,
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
    let words = sentence();

    // (1, 2) The room screen, its messages shown.
    let shown = screen(app, "(1) the room screen", |s| {
        s.iter().any(|e| e.id.starts_with("message-"))
    });
    says_how(&shown, words, "(1) the room screen");
    claims_nothing(&shown, "(2, 3) the room screen");
    eprintln!("(1, 2) the room screen says {words:?} and claims no member that stays on");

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
    says_how(&shown, words, "(1) the room screen after the post");
    claims_nothing(&shown, "(2, 3) the room screen after the post");
    let post = shown
        .iter()
        .find(|e| e.id.starts_with("message-") && e.label.contains(POSTED))
        .map(|e| e.label.clone())
        .unwrap_or_default();
    eprintln!("(3) the phone's post, no member having read it, shows as {post:?}");

    // (2, 3) Rooms, with the room's row.
    app.act("back");
    let row = format!("room-{room}");
    let shown = screen(app, "(2, 3) Rooms", |s| {
        s.iter().any(|e| e.id.starts_with(&row))
    });
    claims_nothing(&shown, "(2, 3) Rooms");
    let full = shown
        .iter()
        .find(|e| e.id.starts_with(&row))
        .map(|e| e.id.clone())
        .unwrap_or_default();
    eprintln!("(2, 3) Rooms claims no member that stays on and no delivery");

    // (4) You.
    app.tap("you-button", "(4) You");
    let shown = screen(app, "(4) You", |s| s.iter().any(|e| e.id == "you-version"));
    says_how(&shown, words, "(4) You");
    app.act("back");
    eprintln!("(4) You says the same sentence");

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
fn screen(app: &mut PhoneApp, step: &str, ready: impl Fn(&[Shown]) -> bool) -> Vec<Shown> {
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

/// The screen shows the sentence, in the source's words.
fn says_how(shown: &[Shown], words: &str, step: &str) {
    let said = shown.iter().find(|e| e.id == SENTENCE).unwrap_or_else(|| {
        panic!(
            "PRODUCT ({step}): the screen, its content shown, says nothing of how messages reach \
             this phone: {shown:?}"
        )
    });
    assert!(
        said.label == words,
        "PRODUCT ({step}): the sentence on how messages reach this phone says {:?}; its source \
         says {words:?}",
        said.label
    );
}

/// No element but the sentence claims a member that stays on, or that a post was delivered.
fn claims_nothing(shown: &[Shown], step: &str) {
    for e in shown.iter().filter(|e| e.id != SENTENCE) {
        let label = e.label.to_lowercase();
        if let Some(w) = STAYS_ON.iter().find(|w| label.contains(*w)) {
            panic!(
                "PRODUCT ({step}): {:?} claims a member that stays on ({w:?}): {:?}",
                e.id, e.label
            );
        }
        if let Some(w) = DELIVERED.iter().find(|w| label.contains(*w)) {
            panic!(
                "PRODUCT ({step}): {:?} claims delivery ({w:?}): {:?}",
                e.id, e.label
            );
        }
    }
}
