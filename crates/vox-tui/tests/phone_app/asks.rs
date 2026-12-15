//! ADR-057 H-8 (#1625) — **a person reads an ask and answers it from the phone** (IO-1, IO-19;
//! ADR-028 R-8, W-2; screens S4, S6, S7 of `docs/design/ios-app-screens.md`): one leg of the iPhone
//! app's journey, driven through the app's screen, against the real scratch `vox daemon` H-7's leg
//! ([`super::chat`]) joined the phone to. It starts in that room, open on the phone.
//!
//! The daemon posts a message R, a window's worth of replies in its thread ([`PAGE_ENTRIES`]) and a
//! reply F, then two asks with `vox room post --type ask`: one to another member (its own node),
//! in General, and one to the phone, A, in R's thread as a reply to F. So A is beyond the thread's
//! first window: the person reaches it with Later replies. What must hold, each a claim with its
//! own assertion:
//!
//! 1. **An ask shows as an ask, with who asked**: each is its own card ("Ask from studio"), the
//!    phone's saying "to you" (in R's thread), the other's not (in General).
//! 2. **The room is marked in Rooms for the ask to the person, not for the other** (W-2): its row
//!    says one thing waits on the person, and that it is the phone's ask.
//! 3. **Answering keeps the ask and its thread in view**: Answer on A, in R's thread past its first
//!    window, opens the answer composer there, with A's card, F before it and the thread's first
//!    reply all still on the screen.
//! 4. **Cancelling an answer keeps the thread**: ✕ gives the thread its reply composer back, with
//!    A's card still on the screen.
//! 5. **Answering posts a typed answer in reply to that ask**: the person types and sends; the
//!    daemon's own `vox room read --json` shows an `answer` by the phone's node whose `re` is A,
//!    in R's thread. Sent past every window the screen has read (the daemon posts another
//!    window's worth of replies first), the answer's own row is on the screen as soon as Send gives
//!    the field back, with A's card quoting it, "answered by you at …", no Later replies tapped. A
//!    second answer sent after it (a correction): both answers' rows are on the screen, and the
//!    card quotes the second.
//! 6. **The mark clears**: Send gives the field back empty only once the answer is posted and the
//!    room's asks are read again after it (`Phone.answer`); from then the room's row says nothing
//!    waits on the person.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen, or a wrong row in the
//! daemon's read is PRODUCT. A daemon read that has not shown the answer while the phone sent it
//! with no refusal, a row not marked, or a field not given back, each within [`TIMEOUT`] with the
//! app running, is CANNOT MEASURE (ADR-018 §6): nothing wrong was observed, only nothing yet.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) the card never says
//! "to you" (`spoken` leaves out `forMe`'s part); (2) an ask to another member
//! marks the room (`asks_for_you` keeps every ask); (3) Answer in a thread opens the thread
//! afresh at its first window rather than answering in place (`answer: nil`); earlier, Answer
//! opening the thread the ask starts (`root: message.id`) was red here too; (4) ✕ leaves the
//! thread (`cancel: { dismiss() }`); (5) the answer is posted as a plain message (`Phone.answer`
//! calls `post(room:text:)`), and, apart, the card quotes no answer (`kind == "answered"`), and,
//! apart, the thread does not show the answer it sent (`sent: { _ in }`), and, apart, it keeps only
//! the last answer it sent (`sent = [posted]`); (6) an
//! answer does not clear the room's asks (`readAsks` keeps an ask once counted).

use std::time::{Duration, Instant};

use vox_core::node::ipc::PAGE_ENTRIES;

use super::chat::{full_id, Joined, ALIAS};
use super::{Daemon, PhoneApp, TIMEOUT};

/// The thread the phone's ask is posted in: its starting message and a reply already in it.
const ROOT: &str = "Release checklist for v0.5.0-beta.1";
const EARLIER: &str = "CI is green on the release branch.";
/// The ask the daemon addresses to the phone, and the one to its own node.
const FOR_PHONE: &str = "Tag v0.5.0-beta.1 now, or wait for the device spike?";
const FOR_OTHER: &str = "Did the nightly build pass?";
/// What the person answers.
const ANSWER: &str = "Wait for the device spike, then tag.";
/// The person's second answer, a correction.
const CORRECTION: &str = "Correction: tag now, the spike can follow.";
/// The daemon's sending session (`vox room post --session`).
const SESSION: &str = "release-notes";
/// What a room's row says while something waits on the person (`Rooms/RoomRow.swift`).
const WAITING: &str = "waiting on you";

/// The leg. `phone_fp` is the phone's node; the app shows `joined`'s room, open.
pub fn a_person_answers_an_ask(app: &mut PhoneApp, joined: &Joined, phone_fp: &str) {
    let d = &joined.daemon;
    let room = joined.room.as_str();
    let full = full_id(d, room);
    let row = format!("room-{full}");

    // The thread, then the two asks: the other member's in General, the phone's in the thread.
    let root = post(d, room, &[], ROOT);
    let first = post(d, room, &["--re", &root], "checklist item 1");
    for i in 2..=PAGE_ENTRIES {
        post(d, room, &["--re", &root], &format!("checklist item {i}"));
    }
    let earlier = post(d, room, &["--re", &root], EARLIER);
    let other = post(
        d,
        room,
        &["--type", "ask", "--to", &joined.daemon_fp],
        FOR_OTHER,
    );
    let mine = post(
        d,
        room,
        &["--type", "ask", "--to", phone_fp, "--re", &earlier],
        FOR_PHONE,
    );

    // (1) The other's ask in General; the phone's in the thread.
    let label = card(app, &other, "(1) the ask to another member");
    assert!(
        label.starts_with(&format!("Ask from {ALIAS},"))
            && !label.contains("to you")
            && label.contains(FOR_OTHER),
        "PRODUCT (1): the daemon's ask to its own node shows as {label:?}, not as an ask from \
         {ALIAS:?} to someone else saying {FOR_OTHER:?}"
    );
    // R sits a window's worth of replies back: General shows it after Earlier messages.
    page_to(
        app,
        &format!("thread-summary-{root}"),
        "room-earlier",
        "(1)",
    );
    app.tap(&format!("thread-summary-{root}"), "(1) opening the thread");
    page_to(app, &format!("ask-{mine}"), "thread-later", "(1)");
    let label = card(app, &mine, "(1) the ask to the phone");
    assert!(
        label.starts_with(&format!("Ask from {ALIAS}, to you,")) && label.contains(FOR_PHONE),
        "PRODUCT (1): the daemon's ask to the phone shows as {label:?}, not as an ask from \
         {ALIAS:?} to you saying {FOR_PHONE:?}"
    );
    eprintln!("(1) both asks show as asks from {ALIAS}, the phone's to you: {label}");

    // (2) Rooms marks the room for the phone's ask alone.
    app.act("back");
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

    // (3) Answer on the ask, past the thread's first window: the answer composer opens with the
    // thread's first reply on the screen (its first window read), and the ask and F with it.
    app.tap(&row, "(3) opening the room");
    page_to(
        app,
        &format!("thread-summary-{root}"),
        "room-earlier",
        "(3)",
    );
    app.tap(&format!("thread-summary-{root}"), "(3) opening the thread");
    page_to(app, &format!("ask-{mine}"), "thread-later", "(3)");
    app.tap(&format!("ask-answer-{mine}"), "(3) Answer");
    app.see("answer-field", "(3) the answer composer");
    app.see(&format!("message-{first}"), "(3) the thread's first reply");
    for (id, what) in [
        (format!("ask-{mine}"), FOR_PHONE),
        (format!("message-{earlier}"), EARLIER),
    ] {
        let kept = app.ask(serde_json::json!({ "do": "find", "id": id, "within": 0 }));
        assert!(
            kept["ok"] == true,
            "PRODUCT (3): answering the ask, past the first window of the thread of {ROOT:?}, the \
             screen shows the thread's first reply but not {what:?}; screen: {}",
            kept["screen"]
        );
    }
    eprintln!("(3) answering keeps the ask and its thread in view");

    // (4) ✕ gives up answering: the reply composer is back, on the thread, the ask still shown.
    app.tap("answer-cancel", "(4) cancel answering");
    app.see("composer-field", "(4) the reply composer");
    let kept =
        app.ask(serde_json::json!({ "do": "find", "id": format!("ask-{mine}"), "within": 0 }));
    assert!(
        kept["ok"] == true,
        "PRODUCT (4): cancelling the answer left the thread: the reply composer shows, the ask \
         {FOR_PHONE:?} does not; screen: {}",
        kept["screen"]
    );
    eprintln!(
        "(4) cancelling keeps the thread and the ask: {}",
        kept["label"]
    );

    // Another window's worth of replies after A: the answer is to land past every window read.
    for i in 1..=PAGE_ENTRIES {
        post(d, room, &["--re", &root], &format!("follow-up {i}"));
    }
    app.tap(&format!("ask-answer-{mine}"), "(5) Answer again");

    // (5) Send; the daemon reads a typed answer to that ask, in its thread.
    app.type_in("answer-field", ANSWER, "(5) the answer");
    app.tap("answer-send", "(5) Send");
    let given_back = until_value(app, "answer-field", "(5) Send done", |v| v != ANSWER);
    let read = daemon_reads(app, d, room, ANSWER);
    let env = &read["envelope"];
    assert!(
        read["author"] == phone_fp && env["type"] == "answer" && env["re"] == mine.as_str(),
        "PRODUCT (5): the daemon read the phone's answer as {}, re {}, by {}: not an answer by \
         the phone's node to the ask {mine}: {read}",
        env["type"],
        env["re"],
        read["author"]
    );
    assert!(
        env["thread"] == root.as_str(),
        "PRODUCT (5): the phone's answer to {mine} is not in the thread of {root}, the ask's: \
         {read}"
    );
    let answer = read["entry_hash"].as_str().unwrap_or_default();
    // Send gave the field back in the same update that put the sent answer in the thread's rows:
    // its row and the card's quote are on the screen from then, read once each.
    let row_shown = app
        .ask(serde_json::json!({ "do": "find", "id": format!("message-{answer}"), "within": 0 }));
    assert!(
        row_shown["ok"] == true,
        "PRODUCT (5): Send gave the field back ({given_back:?}) and the thread does not show the \
         answer it sent, {ANSWER:?}; screen: {}",
        row_shown["screen"]
    );
    let quoted = app.ask(
        serde_json::json!({ "do": "find", "id": format!("ask-answered-{answer}"), "within": 0 }),
    );
    let said = quoted["label"].as_str().unwrap_or_default();
    assert!(
        quoted["ok"] == true && said.starts_with("answered by you at") && said.contains(ANSWER),
        "PRODUCT (5): the thread shows the answer's row, and the ask's card quotes it as {said:?} \
         ({})",
        if quoted["ok"] == true {
            "shown"
        } else {
            "not shown"
        }
    );
    eprintln!("(5) the daemon's `vox room read` shows the answer to {mine}: {read}");

    // (5) A correction: both answers sent are on the screen, the card quoting the second.
    app.type_in("answer-field", CORRECTION, "(5) the correction");
    app.tap("answer-send", "(5) Send the correction");
    until_value(app, "answer-field", "(5) Send done", |v| v != CORRECTION);
    let second = daemon_reads(app, d, room, CORRECTION);
    let second = second["entry_hash"].as_str().unwrap_or_default();
    for (id, what) in [
        (format!("message-{answer}"), ANSWER),
        (format!("message-{second}"), CORRECTION),
    ] {
        let shown = app.ask(serde_json::json!({ "do": "find", "id": id, "within": 0 }));
        assert!(
            shown["ok"] == true,
            "PRODUCT (5): after a second answer, the thread does not show {what:?}, one of the two \
             answers it sent; screen: {}",
            shown["screen"]
        );
    }
    let quoted = app.ask(
        serde_json::json!({ "do": "find", "id": format!("ask-answered-{second}"), "within": 0 }),
    );
    let said = quoted["label"].as_str().unwrap_or_default();
    assert!(
        quoted["ok"] == true && said.contains(CORRECTION),
        "PRODUCT (5): the thread shows the correction's row, and the ask's card quotes it as \
         {said:?}"
    );
    eprintln!("(5) both answers shown, the card quoting the correction: {said}");

    // (6) Send gave the field back: the asks were read after the answer. The
    // room's row, read once, must not count it.
    app.act("back");
    app.act("back");
    let cleared = app.see(&row, "(6) the room's row");
    assert!(
        !cleared.contains(WAITING),
        "PRODUCT (6): the phone answered the ask (Send gave the field back as {given_back:?}), \
         and the room's row still says {cleared:?}"
    );
    eprintln!("(6) the room's row, answered: {cleared}");
}

/// `text` posted by the daemon's node with `extra` flags, from the session [`SESSION`], as a
/// person posts in their own terminal (a structured post names its sending session): its entry
/// hash.
fn post(d: &Daemon, room: &str, extra: &[&str], text: &str) -> String {
    let mut args = vec!["room", "post", room, "--json", "--session", SESSION];
    args.extend_from_slice(extra);
    args.push(text);
    let mut post = d.command(&args);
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
        "PRODUCT (staging): `vox room post {}` failed: {posted}{}",
        extra.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    let row: serde_json::Value = serde_json::from_str(&posted).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): `vox room post --json` said {posted:?}: {e}")
    });
    row["entry_hash"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): `vox room post --json` gave no entry_hash: {row}")
        })
        .to_owned()
}

/// `more` (Earlier messages, Later replies), as often as the screen offers it, until `id` shows. A
/// tap while a read is under way does nothing, so this is bounded by time: `id` not shown within
/// [`TIMEOUT`], with the app running, is CANNOT MEASURE.
fn page_to(app: &mut PhoneApp, id: &str, more: &str, step: &str) {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let seen = app.on(
            serde_json::json!({ "do": "first", "ids": [id, more] }),
            step,
        );
        if seen["id"] == id {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "CANNOT MEASURE {step}: {id} was not shown after {more} within {}s",
            TIMEOUT.as_secs()
        );
        app.tap(more, &format!("{step} {more}"));
        std::thread::sleep(Duration::from_secs(1));
    }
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

/// The value of the field `id` once `holds` holds of it. Never within [`TIMEOUT`], with the app
/// running, is CANNOT MEASURE, unless the app said why: a refusal under the composer is PRODUCT.
fn until_value(app: &mut PhoneApp, id: &str, step: &str, holds: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let value = app.value(id, step);
        if holds(&value) {
            return value;
        }
        if Instant::now() >= deadline {
            let refused = app.ask(serde_json::json!({ "do": "find", "id": "answer-refusal" }));
            assert!(
                refused["ok"] != true,
                "PRODUCT {step}: the phone refused to send the answer: {}",
                refused["label"]
            );
            panic!(
                "CANNOT MEASURE {step}: within {}s the field still held {value:?}",
                TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The daemon's `vox room read --json` row of the phone's answer. Not read within [`TIMEOUT`] is
/// PRODUCT when the phone said why it did not send, else CANNOT MEASURE.
fn daemon_reads(app: &mut PhoneApp, d: &Daemon, room: &str, text: &str) -> serde_json::Value {
    let deadline = Instant::now() + TIMEOUT;
    while Instant::now() < deadline {
        let rows = d.run(&["room", "read", room, "--json"], "");
        if let Some(row) = rows
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| r["envelope"]["body"] == text)
        {
            return row;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let refused = app.ask(serde_json::json!({ "do": "find", "id": "answer-refusal" }));
    assert!(
        refused["ok"] != true,
        "PRODUCT (5): the phone refused to send the answer: {}",
        refused["label"]
    );
    panic!(
        "CANNOT MEASURE (5): the phone sent its answer with no refusal, and the daemon's `vox \
         room read` had not shown it within {}s",
        TIMEOUT.as_secs()
    );
}
