//! ADR-057 H-7 (#1624) — **a person joins a room from its link and a separately typed passphrase,
//! reads it and posts to it** (IO-2, IO-3, IO-16, IO-18; screens S4, S5, S6, S9 of
//! `docs/design/ios-app-screens.md`): one leg of the iPhone app's journey, driven through the
//! app's screen, against a real scratch `vox daemon` built from the same commit. The chat-beta
//! journey (H-20) calls it after first run, with the app on Rooms.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **Join** takes the room's link and its passphrase as two entries (S5): the room opens. A
//!    refusal on the screen is PRODUCT, in the app's words.
//! 2. **Trust through the screen** (S6's offer card, S9): once the daemon trusts the phone's node
//!    (`vox trust add`, as a person does), its offer shows in the room; the person trusts it,
//!    read only, under an alias they type, giving the identity passphrase when the keyring is
//!    locked (ADR-028 K-11 – K-13).
//! 3. **The daemon member's post is read under the person's name for its author**, and it
//!    appears **while the room is open** (the node's subscription).
//! 4. **The phone's post is read by the daemon member**: typed in the composer and sent, the
//!    daemon's own `vox room read --json` shows it, authored by the phone's node; the daemon's
//!    next post appears on the phone while the room is open.
//! 5. **Pages back on demand**: with more than a page of posts ([`PAGE_ENTRIES`]), Earlier
//!    messages shows the room's first.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen is PRODUCT. A post not
//! shown while the room is open is PRODUCT only when the app itself shows the node held it: the
//! room's row in Rooms, whose preview is read from the node, says it. A daemon read that has not
//! shown the phone's post is PRODUCT only when the phone's own room, read again and done reading
//! (its Earlier messages or beginning shown), does not hold it either. Every other unresolved wait
//! is CANNOT MEASURE (ADR-018 §6): delivery was not observed.
//!
//! 7. **An addressed, urgent post** (ADR-028 K-4; ADR-033 CO-2): a leading `!` and `@studio`
//!    typed in the composer become removable tokens, and the daemon reads the post addressed to
//!    its node and urgent.
//! 8. **A message seen is marked read** (ADR-028 RR-1, IO-25 ruling 3): the daemon, holding the
//!    phone's post sent after the phone showed the daemon's, reads that the phone read it.
//!
//!    Not a claim here: the words under the phone's own post ("read by studio", else where it
//!    is). A peer's read record reaches the phone on no clock this proof can see, and a node is
//!    never in its own read-by, so no red of it could say PRODUCT; it is not waited on.
//! 10. **An unread count in the room list** (W-2): a post that arrives while the person is in
//!    Rooms shows in the row's preview with its unread count, both read from the node together.
//! 6. **Replies are not in General but under their thread** (ADR-033 TH-2): the daemon replies to
//!    its post; General shows the summary "1 reply · studio · …" under it, not the reply, and the
//!    summary opens the thread, which shows the reply.
//! 11. **Reply in Thread** (ADR-033 TH-3): a General message's long press offers Reply in Thread;
//!    the reply typed there reaches the daemon in that message's thread.
//! 12. **A reply seen in its thread is marked read**: as (8), for the daemon's reply the thread
//!    showed.
//!
//!    Not claims here, with no observation free of a clock: the room's Mark as Read (its count
//!    clearing has nothing to wait on that a red could tell from slowness), the room clearing what
//!    it shows when the node stops (covered on the screen while it is), a send keeping what was
//!    typed meanwhile, and the window read again when a new page does not meet it.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) Join passes an empty
//! passphrase; (2) Trust is not applied; (3, 4) the open room does not read again on an arrival;
//! (4) Send does not post; (5) Earlier messages shows none of the page it read; (6) General shows
//! replies; (7) Send drops the address and the urgency; (8) nothing seen is marked read; (10) the
//! row leaves out the unread count; (11) the thread's composer posts outside the thread; (12) the
//! thread does not mark what it shows.

use std::path::Path;
use std::time::Instant;

use vox_core::node::ipc::PAGE_ENTRIES;

use super::{mac_locked, Daemon, PhoneApp, Proc, TIMEOUT};

/// The room's passphrase, typed in its own field and never part of the link.
const ROOM_PASSPHRASE: &str = "room passphrase";
/// The alias the person gives the daemon's node.
pub const ALIAS: &str = "studio";

/// What the leg leaves for the journey's next leg: the daemon, running, and its room. Held
/// until the journey ends; the next legs (H-8, H-20) read it.
#[allow(dead_code)]
pub struct Joined {
    pub daemon: Daemon,
    pub process: Proc,
    pub room: String,
    pub daemon_fp: String,
}

/// The leg. `app` shows Rooms; `phone_fp` is the phone's node, `identity` its identity passphrase;
/// the daemon's data root is made under `dir`.
pub fn a_person_joins_a_room_reads_and_posts(
    app: &mut PhoneApp,
    phone_fp: &str,
    identity: &str,
    dir: &Path,
) -> Joined {
    let d = Daemon {
        data: dir.join("chat-daemon/data"),
        cfg: dir.join("chat-daemon/cfg"),
        identity: "daemon identity",
    };
    let daemon_fp = d.id();
    let (process, _said) = d.start("daemon identity\n");
    let (room, link) = d.room();
    let full = full_id(&d, &room);
    assert!(
        !link.contains(ROOM_PASSPHRASE),
        "PRODUCT (staging): `vox room link` printed the passphrase in the link: {link}"
    );

    // (1) Join: the link, then the passphrase in its own field.
    app.tap("rooms-add", "join: + menu");
    app.tap("rooms-join", "join: Join Room…");
    app.type_in("join-link", &link, "join: the link");
    app.type_in("join-passphrase", ROOM_PASSPHRASE, "join: the passphrase");
    app.tap("join-submit", "join");
    let (opened, said) = app.first(&["composer-field", "join-refusal"], "join");
    assert!(
        opened == "composer-field",
        "PRODUCT (1): joining with the link and the passphrase was refused: {said}"
    );
    eprintln!("(1) joined {full} with its link and its passphrase typed apart");

    // (2) The daemon trusts the phone's node, as a person does; its offer shows in the room, and
    // the person trusts it back, read only, under an alias.
    d.run(&["trust", "add", phone_fp, "--name", "phone"], "");
    let offer = &daemon_fp[..12];
    app.tap(&format!("offer-trust-{offer}"), "(2) the offer's Trust…");
    app.type_replacing("trust-alias", ALIAS, "(2) the alias");
    app.tap("trust-submit", "(2) Trust");
    let (step, said) = app.first(
        &["keyring-passphrase", "trust-done", "trust-refusal"],
        "(2)",
    );
    assert!(
        step != "trust-refusal",
        "PRODUCT (2): trusting the daemon's node was refused: {said}"
    );
    if step == "keyring-passphrase" {
        app.type_in(
            "keyring-passphrase",
            identity,
            "(2) the identity passphrase",
        );
        app.tap("trust-submit", "(2) Trust, with the passphrase");
    }
    let (step, said) = app.first(&["trust-done", "trust-refusal"], "(2) trusted");
    assert!(
        step == "trust-done",
        "PRODUCT (2): trusting the daemon's node with the identity passphrase was refused: {said}"
    );
    app.tap("trust-close", "(2) Done");
    // The app said "You now trust studio.": its node no longer offers that node (K-15: offered
    // until trusted), read at once from the room on the screen, with nothing to wait for.
    let still = app.ask(
        serde_json::json!({ "do": "find", "id": format!("offer-trust-{offer}"), "within": 0 }),
    );
    assert!(
        still["ok"] != true,
        "PRODUCT (2): the app said the person now trusts {ALIAS:?}, yet the room still offers \
         that node for trust"
    );
    eprintln!("(2) trusted the daemon's node from its offer as {ALIAS:?}; its offer is gone");

    // (3) The daemon posts more than a page; the newest shows while the room is open, under the
    // alias.
    let first = post(&d, &room, "earlier 1");
    for i in 2..=PAGE_ENTRIES + 1 {
        post(&d, &room, &format!("earlier {i}"));
    }
    let hello = post(&d, &room, "hello from the daemon");
    let label = shows_while_open(app, &d, &full, &hello, "hello from the daemon", "(3)");
    let author = app.see(&format!("author-{hello}"), "(3) its author");
    assert!(
        author == ALIAS,
        "PRODUCT (3): the daemon's post, after the person trusted its node as {ALIAS:?}, shows \
         its author as {author:?}"
    );
    eprintln!("(3) the daemon's post, shown while the room is open: {label}");

    // (4) The phone posts; the daemon reads it; the daemon's answer shows while the room is open.
    app.type_in("composer-field", "hello from the phone", "(4) the composer");
    app.tap("composer-send", "(4) Send");
    let read = daemon_reads(app, &d, &room, &full, "hello from the phone");
    assert!(
        read["author"] == phone_fp,
        "PRODUCT (4): the daemon read the phone's post as another node's: {read}"
    );
    eprintln!("(4) the daemon's `vox room read` shows the phone's post: {read}");

    // (8) The daemon's post, seen on the phone, was marked read: the daemon, holding the phone's
    // post sent after the phone saw its own, reads that the phone read it.
    let rows = d.run(&["room", "read", &room, "--json"], "");
    let seen = rows
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|r| r["entry_hash"] == hello.as_str())
        .unwrap_or_default();
    assert!(
        seen["read_by"]
            .as_array()
            .is_some_and(|names| names.iter().any(|n| n == "phone")),
        "PRODUCT (8): the phone showed the daemon's post, then posted, and the daemon, holding that \
         later post, does not read that the phone read it: {seen}"
    );
    eprintln!(
        "(8) the daemon reads that the phone read its post: {}",
        seen["read_by"]
    );

    let again = post(&d, &room, "read you, phone");
    let label = shows_while_open(app, &d, &full, &again, "read you, phone", "(4)");
    eprintln!("(4) the daemon's next post, shown while the room is open: {label}");

    // (7) An addressed, urgent post: typed as a person types it, `!` first and `@studio`, each
    // becomes a token; the daemon reads it addressed to its node and urgent.
    app.type_tokens(
        "composer-field",
        "! @studio are you there ",
        "(7) the composer",
    );
    app.see("composer-token-urgent", "(7) the urgent token");
    app.see(&format!("composer-token-{offer}"), "(7) the address token");
    app.tap("composer-send", "(7) Send");
    let read = daemon_reads(app, &d, &room, &full, "are you there");
    assert!(
        read["envelope"]["to"] == serde_json::json!([daemon_fp])
            && read["envelope"]["urgent"] == true,
        "PRODUCT (7): the phone's post, addressed to {ALIAS:?} and urgent on its screen, reached the \
         daemon as: {read}"
    );
    eprintln!("(7) the daemon reads the phone's post addressed to it and urgent: {read}");

    // (6) The daemon replies in the thread of its post: General shows the summary, not the reply,
    // and the thread shows the reply.
    let reply = post_reply(&d, &room, &hello, "a reply in the thread");
    let summary = app.see(
        &format!("thread-summary-{hello}"),
        "(6) the thread's summary",
    );
    let in_general =
        app.ask(serde_json::json!({ "do": "find", "id": format!("message-{reply}"), "within": 0 }));
    assert!(
        in_general["ok"] != true,
        "PRODUCT (6): General shows the reply in the thread of the daemon's post, beside its \
         summary {summary:?}: {}",
        in_general["label"]
    );
    assert!(
        summary.starts_with(&format!("1 reply · {ALIAS} · ")),
        "PRODUCT (6): the thread's summary under the daemon's post says {summary:?}"
    );
    app.tap(&format!("thread-summary-{hello}"), "(6) opening the thread");
    let label = app.see(&format!("message-{reply}"), "(6) the thread");
    app.act("back");
    eprintln!("(6) General shows the summary {summary:?}; the thread shows {label:?}");

    // (11) Reply in Thread, from a General message's long press: the phone's reply is in that
    // message's thread, as the daemon reads it.
    app.press(&format!("message-{hello}"), "(11) the long press");
    let (item, _) = app.first(
        &["reply-in-thread", "Reply in Thread"],
        "(11) Reply in Thread",
    );
    app.tap(&item, "(11) Reply in Thread");
    app.type_in(
        "composer-field",
        "replying in the thread",
        "(11) the thread's composer",
    );
    app.tap("composer-send", "(11) Send");
    let threaded = daemon_reads(app, &d, &room, &full, "replying in the thread");
    assert!(
        threaded["envelope"]["re"] == hello.as_str() && threaded["envelope"]["thread"] == hello.as_str(),
        "PRODUCT (11): the phone's Reply in Thread to the daemon's post reached the daemon outside \
         its thread: {threaded}"
    );
    eprintln!(
        "(11) the daemon reads the phone's reply in the thread: {}",
        threaded["envelope"]
    );

    // (12) The reply the thread showed was marked read: the daemon, holding the phone's reply
    // sent after the thread showed its own, reads that the phone read it.
    let rows = d.run(&["room", "read", &room, "--json"], "");
    let seen = rows
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find(|r| r["entry_hash"] == reply.as_str())
        .unwrap_or_default();
    assert!(
        seen["read_by"]
            .as_array()
            .is_some_and(|names| names.iter().any(|n| n == "phone")),
        "PRODUCT (12): the phone's thread showed the daemon's reply, then the phone replied, and \
         the daemon, holding that later reply, does not read that the phone read its own: {seen}"
    );
    eprintln!(
        "(12) the daemon reads that the phone read its reply: {}",
        seen["read_by"]
    );
    app.act("back");

    // (10) Away from the room, a new post counts as unread in its row: the row's preview and its
    // unread state are read together, so a row showing the post shows its count.
    app.act("back");
    let away = post(&d, &room, "while you were away");
    let preview = until_label(
        app,
        &format!("room-preview-{full}"),
        "while you were away",
        "(10)",
    );
    let badge = app
        .ask(serde_json::json!({ "do": "find", "id": format!("room-badge-{full}"), "within": 0 }));
    assert!(
        badge["ok"] == true
            && badge["label"]
                .as_str()
                .is_some_and(|l| l.ends_with("unread")),
        "PRODUCT (10): the room's row shows the new post ({preview:?}) and no unread count: {}",
        badge["label"]
    );
    eprintln!("(10) the room's row: {preview:?}, {}", badge["label"]);
    app.tap(&format!("room-{full}"), "(10) opening the room again");
    app.see(&format!("message-{away}"), "(10) the room open again");

    // (5) Earlier messages, until the room's first post shows.
    pages_back_to(app, &first);
    eprintln!("(5) Earlier messages showed the room's first post");

    Joined {
        daemon: d,
        process,
        room,
        daemon_fp,
    }
}

/// The label of the element `id` once it holds `text`: the app ending is PRODUCT; not so within
/// [`TIMEOUT`], with the app running, is CANNOT MEASURE (it waits on the network).
fn until_label(app: &mut PhoneApp, id: &str, text: &str, step: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        let label = app.see(id, step);
        if label.contains(text) {
            return label;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE {step}: {id} did not come to say {text:?} within {}s; it says {label:?}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// `text` posted by the daemon's node: its entry hash.
fn post(d: &Daemon, room: &str, text: &str) -> String {
    let posted = d.run(&["room", "post", room, "--json", text], "");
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

/// `text` posted by the daemon's node in reply to `re`, in its thread: its entry hash.
fn post_reply(d: &Daemon, room: &str, re: &str, text: &str) -> String {
    let posted = d.run(&["room", "post", room, "--re", re, "--json", text], "");
    let row: serde_json::Value = serde_json::from_str(&posted).unwrap_or_else(|e| {
        panic!("PRODUCT (staging): `vox room post --re --json` said {posted:?}: {e}")
    });
    row["entry_hash"]
        .as_str()
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): `vox room post --re --json` gave no entry_hash: {row}")
        })
        .to_owned()
}

/// The whole id of the room `vox room list` names by `short`, as the daemon's `vox status --json`
/// gives it: the id the phone holds the room by.
pub fn full_id(d: &Daemon, short: &str) -> String {
    let status: serde_json::Value = serde_json::from_str(&d.run(&["status", "--json"], ""))
        .expect("PRODUCT (staging): `vox status --json` must print JSON");
    status["rooms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["id"].as_str())
        .find(|id| id.starts_with(short))
        .unwrap_or_else(|| panic!("PRODUCT (staging): `vox status --json` lists no room {short}"))
        .to_owned()
}

/// The open room `room` (its whole id) shows the message `id`, saying `text`: its spoken label.
/// Not shown while open, while the room's row in Rooms (a read of the node) shows the node held
/// it, is PRODUCT; otherwise CANNOT MEASURE, with what the daemon's `vox status` says.
fn shows_while_open(
    app: &mut PhoneApp,
    d: &Daemon,
    room: &str,
    id: &str,
    text: &str,
    step: &str,
) -> String {
    let row = format!("message-{id}");
    let answer =
        app.ask(serde_json::json!({ "do": "find", "id": row, "within": TIMEOUT.as_secs_f64() }));
    if answer["ok"] == true {
        let label = answer["label"].as_str().unwrap_or_default().to_owned();
        assert!(
            label.contains(text),
            "PRODUCT {step}: the message the daemon posted as {text:?} shows as {label:?}"
        );
        return label;
    }
    assert!(
        answer["state"] != 1,
        "PRODUCT {step}: the app ended while the open room was to show {text:?}; screen: {}",
        answer["screen"]
    );
    // The simulator takes Complete protection from the Mac's keybag: a Mac locked meanwhile
    // stops the node, which is no verdict on the room.
    assert!(
        !mac_locked(),
        "CANNOT MEASURE (precondition unmet) {step}: the Mac locked while the room was to show \
         {text:?}"
    );
    let open = answer["screen"].clone();
    app.act("back");
    let preview = app.see(
        &format!("room-preview-{room}"),
        &format!("{step} the room's row"),
    );
    assert!(
        !preview.contains(text),
        "PRODUCT {step}: the room, open for {}s, did not show the daemon's post {text:?}, which \
         the node held: the room's row, read from it, says {preview:?}",
        TIMEOUT.as_secs()
    );
    panic!(
        "CANNOT MEASURE {step}: the daemon's post {text:?} was not shown within {}s and the room's \
         row does not show the node holds it ({preview:?}); the open room's screen: {open}\nthe \
         daemon's `vox status`: {}",
        TIMEOUT.as_secs(),
        d.run(&["status"], "")
    );
}

/// The daemon's `vox room read --json` row of the phone's post saying `text` (`room` as the daemon
/// names it, `full` its whole id). Not read while the phone's own room holds its post is CANNOT
/// MEASURE; not held by the phone either is PRODUCT.
fn daemon_reads(
    app: &mut PhoneApp,
    d: &Daemon,
    room: &str,
    full: &str,
    text: &str,
) -> serde_json::Value {
    let until = Instant::now() + TIMEOUT;
    while Instant::now() < until {
        let rows = d.run(&["room", "read", room, "--json"], "");
        if let Some(row) = rows
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| r["envelope"]["body"] == text)
        {
            return row;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(
        !mac_locked(),
        "CANNOT MEASURE (precondition unmet): the Mac locked while the daemon was to read {text:?}"
    );
    // Does the phone hold its own post? Its room opened again and done reading its newest page
    // (Earlier messages or the room's beginning shows only then), then its rows.
    app.act("back");
    app.tap(&format!("room-{full}"), "(4) opening the room again");
    app.first(
        &["room-earlier", "room-beginning"],
        "(4) the room read again",
    );
    let held =
        app.ask(serde_json::json!({ "do": "labeled", "text": format!(": {text}"), "within": 0 }));
    assert!(
        held["ok"] == true
            && held["label"]
                .as_str()
                .is_some_and(|l| l.starts_with("you, ")),
        "PRODUCT (4): Send left no post: the daemon did not read {text:?} within {}s, and the \
         phone's own room, read again, does not hold it either",
        TIMEOUT.as_secs()
    );
    panic!(
        "CANNOT MEASURE (4): the phone holds its post {text:?} but the daemon's `vox room read` \
         had not shown it within {}s",
        TIMEOUT.as_secs()
    );
}

/// Earlier messages, as often as it is offered, until the message `id` shows. The app saying the
/// room begins here while that message is not shown is PRODUCT; so is more reads than the room
/// has rows without it, since each read shows at least one.
fn pages_back_to(app: &mut PhoneApp, id: &str) {
    let row = format!("message-{id}");
    for _ in 0..=PAGE_ENTRIES + 2 {
        let (seen, said) = app.first(&[row.as_str(), "room-earlier", "room-beginning"], "(5)");
        if seen == row {
            return;
        }
        assert!(
            seen == "room-earlier",
            "PRODUCT (5): the app says {said:?} and the room's first post is not shown"
        );
        app.tap("room-earlier", "(5) Earlier messages");
    }
    panic!(
        "PRODUCT (5): Earlier messages was offered {} times and the room's first post never \
         showed",
        PAGE_ENTRIES + 3
    );
}

impl PhoneApp {
    /// Whichever of `ids` the app shows first, and its label. The app ending is PRODUCT; none
    /// shown within [`TIMEOUT`] with the app running is CANNOT MEASURE.
    fn first(&mut self, ids: &[&str], step: &str) -> (String, String) {
        let answer = self.on(serde_json::json!({ "do": "first", "ids": ids }), step);
        (
            answer["id"].as_str().unwrap_or_default().to_owned(),
            answer["label"].as_str().unwrap_or_default().to_owned(),
        )
    }

    /// Press and hold the element `id`, as a person's long press.
    fn press(&mut self, id: &str, step: &str) {
        self.on(serde_json::json!({ "do": "press", "id": id }), step);
    }

    /// Type `text` into the field `id` as a person does, where the field turns some of it into
    /// tokens as it is typed: what it then holds is the screen's to say, not this.
    fn type_tokens(&mut self, id: &str, text: &str, step: &str) {
        self.on(
            serde_json::json!({ "do": "type", "id": id, "text": text }),
            step,
        );
    }

    /// Clear the field `id` and type `text` into it, as a person replaces what it holds.
    fn type_replacing(&mut self, id: &str, text: &str, step: &str) {
        let answer = self.on(
            serde_json::json!({ "do": "type", "id": id, "text": text, "replace": true }),
            step,
        );
        let value = answer["value"].as_str().unwrap_or_default();
        assert!(
            value == text,
            "APPARATUS ({step}): the driver's typing into {id} left {value:?}, not {text:?}"
        );
    }
}
