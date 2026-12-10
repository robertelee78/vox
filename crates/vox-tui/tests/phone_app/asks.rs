//! ADR-057 H-8 (#1625) — **a person reads an ask and answers it from the phone** (IO-1, IO-19;
//! ADR-028 R-8, W-2; screens S4, S6, S7 of `docs/design/ios-app-screens.md`): one leg of the iPhone
//! app's journey, driven through the app's screen, against the real scratch `vox daemon` H-7's leg
//! ([`super::chat`]) joined the phone to. It starts in that room, open on the phone.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **An ask shows as an ask, with who asked**: the daemon posts `vox room post --type ask` to
//!    the phone's node, and one to another member (its own node); each shows as its own card (S6:
//!    "Ask from studio"), the phone's saying "to you", the other's not.
//! 2. **The room is marked in Rooms for the ask to the person, not for the other** (W-2): its row
//!    says one thing waits on the person, and that it is the phone's ask.
//! 3. **Answering posts a typed answer in reply to that ask**: the person opens it with Answer
//!    (S7), types and sends; the daemon's own `vox room read --json` shows an `answer` by the
//!    phone's node whose `re` is the ask, in the ask's thread. The phone's card then reads
//!    "answered by you".
//! 4. **The mark clears**: the room's row no longer says anything waits on the person.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen, or a wrong row in the
//! daemon's read is PRODUCT. A daemon read that has not shown the answer while the phone sent it
//! with no refusal, a row not marked, or a mark not cleared, each within [`TIMEOUT`] with the app
//! running, is CANNOT MEASURE (ADR-018 §6): nothing wrong was observed, only nothing yet.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (3) the answer is posted as
//! a plain message (`Phone.answer` calls `post(room:text:)`); (2) an ask to another member marks
//! the room (`asks_for_you` keeps every ask).

use std::time::{Duration, Instant};

use super::chat::{full_id, Joined, ALIAS};
use super::{Daemon, PhoneApp, TIMEOUT};

/// The ask the daemon addresses to the phone, and the one to its own node.
const FOR_PHONE: &str = "Tag v0.5.0-beta.1 now, or wait for the device spike?";
const FOR_OTHER: &str = "Did the nightly build pass?";
/// What the person answers.
const ANSWER: &str = "Wait for the device spike, then tag.";
/// The daemon's sending session (`vox room post --session`).
const SESSION: &str = "release-notes";
/// What a room's row says while something waits on the person (`Rooms/RoomRow.swift`).
const WAITING: &str = "waiting on you";

/// The leg. `phone_fp` is the phone's node; the app shows `joined`'s room, open.
pub fn a_person_answers_an_ask(app: &mut PhoneApp, joined: &Joined, phone_fp: &str) {
    let d = &joined.daemon;
    let full = full_id(d, &joined.room);
    let row = format!("room-{full}");

    // (1) Two asks: one to another member (the daemon's own node), then one to the phone.
    let other = ask(d, &joined.room, &joined.daemon_fp, FOR_OTHER);
    let mine = ask(d, &joined.room, phone_fp, FOR_PHONE);
    let label = card(app, &mine, "(1) the ask to the phone");
    assert!(
        label.starts_with(&format!("Ask from {ALIAS}, to you,")) && label.contains(FOR_PHONE),
        "PRODUCT (1): the daemon's ask to the phone shows as {label:?}, not as an ask from \
         {ALIAS:?} to you saying {FOR_PHONE:?}"
    );
    let label = card(app, &other, "(1) the ask to another member");
    assert!(
        label.starts_with(&format!("Ask from {ALIAS},"))
            && !label.contains("to you")
            && label.contains(FOR_OTHER),
        "PRODUCT (1): the daemon's ask to its own node shows as {label:?}, not as an ask from \
         {ALIAS:?} to someone else saying {FOR_OTHER:?}"
    );
    eprintln!("(1) both asks show as asks from {ALIAS}, the phone's to you: {label}");

    // (2) Rooms marks the room for the phone's ask alone.
    app.act("back");
    let marked = until(app, &row, "(2) the room's row marked", |l| {
        l.contains(WAITING)
    });
    assert!(
        marked.contains(&format!("{ALIAS}: {FOR_PHONE}, 1 {WAITING}")),
        "PRODUCT (2): with one ask to the phone and one to another member, the room's row says \
         {marked:?}: it must mark the room for the phone's ask alone"
    );
    eprintln!("(2) the room's row: {marked}");

    // (3) Answer, from the room's ask card; the daemon reads a typed answer to that ask.
    app.tap(&row, "(3) opening the room");
    app.tap(&format!("ask-answer-{mine}"), "(3) Answer");
    app.type_in("answer-field", ANSWER, "(3) the answer");
    app.tap("answer-send", "(3) Send");
    let read = daemon_reads(app, d, &joined.room);
    let env = &read["envelope"];
    assert!(
        read["author"] == phone_fp && env["type"] == "answer" && env["re"] == mine.as_str(),
        "PRODUCT (3): the daemon read the phone's answer as {}, re {}, by {}: not an answer by \
         the phone's node to the ask {mine}: {read}",
        env["type"],
        env["re"],
        read["author"]
    );
    assert!(
        env["thread"] == mine.as_str(),
        "PRODUCT (3): the phone's answer to {mine} is not in the ask's thread: {read}"
    );
    let answer = read["entry_hash"].as_str().unwrap_or_default();
    let said = app.see(&format!("ask-answered-{answer}"), "(3) the ask answered");
    assert!(
        said.starts_with("answered by you at") && said.contains(ANSWER),
        "PRODUCT (3): once answered, the ask's card says {said:?}"
    );
    eprintln!("(3) the daemon's `vox room read` shows the answer to {mine}: {read}");

    // (4) The mark clears.
    app.act("back");
    app.act("back");
    let cleared = until(app, &row, "(4) the room's mark cleared", |l| {
        !l.contains(WAITING)
    });
    eprintln!("(4) the room's row, answered: {cleared}");
}

/// An ask saying `text`, posted by the daemon's node to `to` from the session [`SESSION`], as a
/// person posts one in their own terminal (a structured post names its sending session): its
/// entry hash.
fn ask(d: &Daemon, room: &str, to: &str, text: &str) -> String {
    let mut post = d.command(&[
        "room",
        "post",
        room,
        "--json",
        "--type",
        "ask",
        "--session",
        SESSION,
        "--to",
        to,
        text,
    ]);
    // No harness's own session marks: in a harness's environment the session is the harness's.
    for mark in [
        "VOX_SESSION",
        "CODEX_THREAD_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_CODE_ENTRYPOINT",
        "OPENCODE_SESSION_ID",
        "PI_SESSION_ID",
        "VOX_HARNESS",
        "VOX_OPENCODE_WAKE_SOCKET",
        "VOX_OPENCODE_MIRROR_SOCKET",
    ] {
        post.env_remove(mark);
    }
    let out = post
        .output()
        .expect("APPARATUS: could not start vox room post");
    let posted = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "PRODUCT (staging): `vox room post --type ask` failed: {posted}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let row: serde_json::Value = serde_json::from_str(&posted).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): `vox room post --type ask --json` said {posted:?}: {e}")
    });
    row["entry_hash"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): `vox room post --type ask --json` gave no entry_hash: {row}")
        })
        .to_owned()
}

/// The open room's card for the ask `id`: its spoken label. Shown as a plain message instead is
/// PRODUCT.
fn card(app: &mut PhoneApp, id: &str, step: &str) -> String {
    let (card, plain) = (format!("ask-{id}"), format!("message-{id}"));
    let answer = app.on(
        serde_json::json!({ "do": "first", "ids": [card, plain] }),
        step,
    );
    let label = answer["label"].as_str().unwrap_or_default().to_owned();
    assert!(
        answer["id"] == card.as_str(),
        "PRODUCT {step}: the ask shows as a plain message: {label:?}"
    );
    label
}

/// The label of the element `id` once `holds` holds of it. Never within [`TIMEOUT`], with the app
/// running, is CANNOT MEASURE.
fn until(app: &mut PhoneApp, id: &str, step: &str, holds: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let label = app.see(id, step);
        if holds(&label) {
            return label;
        }
        assert!(
            Instant::now() < deadline,
            "CANNOT MEASURE {step}: within {}s it still said {label:?}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The daemon's `vox room read --json` row of the phone's answer. Not read within [`TIMEOUT`] is
/// PRODUCT when the phone said why it did not send, else CANNOT MEASURE.
fn daemon_reads(app: &mut PhoneApp, d: &Daemon, room: &str) -> serde_json::Value {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        let rows = d.run(&["room", "read", room, "--json"], "");
        if let Some(row) = rows
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| r["envelope"]["body"] == ANSWER)
        {
            return row;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let refused = app.ask(serde_json::json!({ "do": "find", "id": "answer-refusal" }));
    assert!(
        refused["ok"] != true,
        "PRODUCT (3): the phone refused to send the answer: {}",
        refused["label"]
    );
    panic!(
        "CANNOT MEASURE (3): the phone sent its answer with no refusal, and the daemon's `vox \
         room read` had not shown it within {}s",
        TIMEOUT.as_secs()
    );
}
