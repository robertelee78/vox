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
//! 2. **The daemon member's post is read**, under its author's name, and it appears **while the
//!    room is open**: the daemon trusts the phone's node (`vox trust add`, as a person does),
//!    posts, and the open room shows the post (the node's subscription).
//! 3. **Trust through the screen** (S6's offer card, S9): the person trusts the daemon's node,
//!    read only, under an alias they type, giving the identity passphrase when the keyring is
//!    locked (ADR-028 K-11 – K-13). The daemon's next post shows under that alias.
//! 4. **The phone's post is read by the daemon member**: typed in the composer and sent, the
//!    daemon's own `vox room read --json` shows it, authored by the phone's node.
//! 5. **Pages back on demand**: with more than a page of posts ([`PAGE_ENTRIES`]), Earlier
//!    messages shows the room's first.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen is PRODUCT. A post that
//! does not show while the room is open but shows when it is opened again is PRODUCT: the node
//! held it and the open room did not show it. One not shown either way, or a daemon read that has
//! not shown the phone's post while the phone holds it, is CANNOT MEASURE (ADR-018 §6): delivery
//! was not observed. A phone post the daemon has not read while the phone's own room does not
//! hold it either is PRODUCT: Send made no post.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) Join passes an empty
//! passphrase; (2) the open room does not read again on an arrival; (3) Trust is not applied;
//! (4) Send does not post; (5) Earlier messages shows none of the page it read.

use std::path::Path;
use std::time::Instant;

use vox_core::node::ipc::PAGE_ENTRIES;

use super::{Daemon, PhoneApp, Proc, TIMEOUT};

/// The room's passphrase, typed in its own field and never part of the link.
const ROOM_PASSPHRASE: &str = "room passphrase";
/// The alias the person gives the daemon's node.
const ALIAS: &str = "studio";

/// What the leg leaves for the journey's next leg: the daemon, running, and its room.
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
    eprintln!("(1) joined {room} with its link and its passphrase typed apart");

    // (2) The daemon trusts the phone's node, as a person does, then posts more than a page:
    // the newest shows while the room is open.
    d.run(&["trust", "add", phone_fp, "--name", "phone"], "");
    let first = post(&d, &room, "earlier 1");
    for i in 2..=PAGE_ENTRIES + 1 {
        post(&d, &room, &format!("earlier {i}"));
    }
    let hello = post(&d, &room, "hello from the daemon");
    let label = shows_while_open(app, &room, &hello, "hello from the daemon", "(2)");
    eprintln!("(2) the daemon's post, shown while the room is open: {label}");

    // (3) Trust the daemon's node from its offer, read only, under an alias.
    let offer = &daemon_fp[..12];
    app.tap(&format!("offer-trust-{offer}"), "(3) the offer's Trust…");
    app.type_replacing("trust-alias", ALIAS, "(3) the alias");
    app.tap("trust-submit", "(3) Trust");
    let (step, said) = app.first(
        &["keyring-passphrase", "trust-done", "trust-refusal"],
        "(3)",
    );
    assert!(
        step != "trust-refusal",
        "PRODUCT (3): trusting the daemon's node was refused: {said}"
    );
    if step == "keyring-passphrase" {
        app.type_in(
            "keyring-passphrase",
            identity,
            "(3) the identity passphrase",
        );
        app.tap("trust-submit", "(3) Trust, with the passphrase");
    }
    let (step, said) = app.first(&["trust-done", "trust-refusal"], "(3) trusted");
    assert!(
        step == "trust-done",
        "PRODUCT (3): trusting the daemon's node with the identity passphrase was refused: {said}"
    );
    app.tap("trust-close", "(3) Done");
    let named = post(&d, &room, "named by the phone");
    shows_while_open(app, &room, &named, "named by the phone", "(3)");
    let author = app.see(&format!("author-{named}"), "(3) its author");
    assert!(
        author == ALIAS,
        "PRODUCT (3): the daemon's post, after the person trusted its node as {ALIAS:?}, shows \
         its author as {author:?}"
    );
    eprintln!("(3) trusted from the offer; its post shows under the alias {author:?}");

    // (4) The phone posts; the daemon reads it.
    app.type_in("composer-field", "hello from the phone", "(4) the composer");
    app.tap("composer-send", "(4) Send");
    let read = daemon_reads(app, &d, &room, "hello from the phone");
    assert!(
        read["author"] == phone_fp,
        "PRODUCT (4): the daemon read the phone's post as another node's: {read}"
    );
    eprintln!("(4) the daemon's `vox room read` shows the phone's post: {read}");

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

/// The open room shows the message `id`, saying `text`: its spoken label. Not shown while open
/// but shown on opening the room again is PRODUCT; not shown either way is CANNOT MEASURE.
fn shows_while_open(app: &mut PhoneApp, room: &str, id: &str, text: &str, step: &str) -> String {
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
    app.act("back");
    app.tap(
        &format!("room-{room}"),
        &format!("{step} opening the room again"),
    );
    let again =
        app.ask(serde_json::json!({ "do": "find", "id": row, "within": TIMEOUT.as_secs_f64() }));
    assert!(
        again["ok"] != true,
        "PRODUCT {step}: the daemon's post {text:?} did not show while the room was open for \
         {}s; opened again, the room shows it at once: {}",
        TIMEOUT.as_secs(),
        again["label"]
    );
    panic!(
        "CANNOT MEASURE {step}: the daemon's post {text:?} did not reach the phone within {}s, \
         open or opened again; screen: {}",
        TIMEOUT.as_secs(),
        again["screen"]
    );
}

/// The daemon's `vox room read --json` row of the phone's post saying `text`. Not read while the
/// phone's own room holds its post is CANNOT MEASURE; not held by the phone either is PRODUCT.
fn daemon_reads(app: &mut PhoneApp, d: &Daemon, room: &str, text: &str) -> serde_json::Value {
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
    // Does the phone hold its own post? Its room, opened again, then its row in Rooms.
    app.act("back");
    app.tap(&format!("room-{room}"), "(4) opening the room again");
    app.see("composer-field", "(4) the room open again");
    app.act("back");
    let preview = app.see(&format!("room-preview-{room}"), "(4) the room's row");
    let mine = format!("you: {text}");
    assert!(
        preview == mine,
        "PRODUCT (4): Send left no post: the daemon did not read {text:?} within {}s, and the \
         phone's own room does not hold it either (its row says {preview:?})",
        TIMEOUT.as_secs()
    );
    panic!(
        "CANNOT MEASURE (4): the phone holds its post {text:?} but the daemon's `vox room read` \
         had not shown it within {}s",
        TIMEOUT.as_secs()
    );
}

/// Earlier messages, as often as it is offered, until the message `id` shows. Each read shows at
/// least one row, so more reads than the room has rows without it is PRODUCT.
fn pages_back_to(app: &mut PhoneApp, id: &str) {
    let row = format!("message-{id}");
    for _ in 0..=PAGE_ENTRIES + 2 {
        let (seen, _) = app.first(&[row.as_str(), "room-earlier"], "(5)");
        if seen == row {
            return;
        }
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
