//! ADR-057 H-29 (#1654) — **a person sends a file to a room from the phone and opens a file and an
//! image a member shared** (IO-20; ADR-028 §5, F-1–F-11; screen S26 of
//! `docs/design/ios-app-screens.md`): one leg of the iPhone app's journey, driven through the app's
//! screen, against the real scratch `vox daemon` of the chat leg ([`super::chat`]), whose room the
//! phone has joined and whose node each trusts. The journey calls it after the asks leg
//! ([`super::asks`]), with the app on Rooms.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **A member's file, pulled when asked** (F-3, F-4): the daemon shares a small file addressed
//!    to its own node, so the phone's node leaves it be. The phone shows its card with its name
//!    and size; the person taps Download; the card then offers Quick Look, and the copy the app
//!    holds has the daemon's bytes. Apparatus: the bytes are read from the test's side, through
//!    the simulator's app container (`simctl get_app_container`), in the node's files directory.
//! 2. **A member's image, shown** (F-3, F-9): the daemon shares a 640 × 480 PNG to the room; the
//!    phone's node pulls it by itself (the sharer is in its keyring); the person taps its
//!    thumbnail and the app draws the verified copy full screen, as the accessibility tree says
//!    it: "image 640 by 480", the size of the image it decoded from the pulled file (the
//!    announced thumbnail is at most 320 pixels wide).
//! 3. **The phone's file, pulled by the daemon while the app is open** (F-1, F-2 as IO-20 amends
//!    it): the person picks a file with Files… (the system's document picker), sees before
//!    sharing that the phone serves it only while Vox is open, and shares it; the daemon reads it
//!    as one `file` message by the phone, and its `vox room get` pulls the same bytes. Apparatus:
//!    the file is put in the simulator's On My iPhone storage (the Files app's local storage
//!    group) before the picker opens, as a person would have saved it there.
//! 4. **A refused pull says why, in the node's words** (E-7; ADR-020 11.8): the daemon shares a
//!    file addressed to itself, then stops sharing it (`vox share stop`); the person taps Download
//!    and the card says "Not pulled: " and, word for word as a sentence, the reason the phone's
//!    node gave, as the node recorded the failed pull in its profile (apparatus: read through the
//!    app container). That reason names the file and studio's refusal to serve it to this node,
//!    and that the offer may be gone, never the transfer's socket error.
//!
//! 5. **A card for any announced size** (ADR-028 F-1): the daemon posts a file announcement whose
//!    size is the largest a share can announce (`u64::MAX`), as `vox room post` posts any
//!    envelope; the phone shows its card, by its name, and keeps running.
//! 6. **A file in a thread opens there** (ADR-033 TH-2; F-3): the daemon shares a file to the room
//!    in reply to its own post; once the phone's node holds it (apparatus: its copy read through
//!    the app container), the thread, opened from General, shows its card offering Quick Look.
//! 7. **Who pulled the phone's share** (F-7; S26): after the daemon pulled the phone's file in
//!    (3), the phone's own card, its room opened again, says "pulled by studio".
//! 8. **An image too large to draw is said so** (F-9; ADR-057 H-29): the daemon shares a 5000 ×
//!    5000 PNG of one grey, small in bytes, which it announces as an image with its thumbnail
//!    (that it does not is PRODUCT (staging)); the phone's node pulls it; the person opens it
//!    full screen and the app says it cannot draw it (`image-unreadable`), not an image decoded
//!    past its bounds of 4096 pixels a side and 16 million in all (`image-viewer`).
//!
//! Attribution: the app ending, a wrong value on its screen or in its files, or a refusal where
//! none is due, is PRODUCT. A wait that ends with the app running and nothing completed is
//! CANNOT MEASURE (ADR-018 §6), with the screen. A staging step the daemon refuses is PRODUCT
//! (staging); one of the simulator's is APPARATUS.
//!
//! Not claims here: Photos… (the system photo picker). It shares through the same node call as
//! Files…, with the photo's bytes copied in place of the file; driving the photo picker and
//! staging the Photos library is not done here, so it rests on review and a reported
//! observation. Nor the card's waiting words while the sharer is offline, Save a Copy… (the
//! system share sheet, which asks where), Quick Look's own screen, or what is cleared when the
//! node stops: covered on the screen while it is, with no clock-free observable here.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) Download says the file
//! pulled without asking the node, so the app's files hold no copy; (2) the viewer draws a 320
//! pixel crop of the copy; (3) Share posts nothing; (4) the card drops the node's reason, and,
//! apart, the node's pull returns its transfer's socket error, not the sharer's refusal; (5) the
//! size is converted to `Int64` unchecked; (6) the thread passes its cards no pull state; (7) the
//! card leaves out who pulled it; (8) the image bounds are raised to 8192 pixels a side and 64
//! million in all.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::chat::{full_id, Joined};
use super::{files, row, simctl, PhoneApp, Simulator, TIMEOUT};

/// The phone's bundle in a proof build.
const APP: &str = "us.vox.app.proof";

/// The leg. `app` shows the chat leg's room; `phone_fp` is the phone's node; `dir` the journey's
/// scratch directory.
pub fn a_person_shares_and_opens_files(
    app: &mut PhoneApp,
    joined: &Joined,
    phone_fp: &str,
    sim: &Simulator,
    dir: &Path,
) {
    let d = &joined.daemon;
    let room = &joined.room;
    let full = full_id(d, room);
    // The node refuses a pull that would leave its disk under its reserve: a guest that full
    // cannot show a pull, which is no verdict on the app.
    let short = vox_core::node::pulls::short_of_space(&profile(sim), 1 << 20);
    assert!(
        short.is_none(),
        "CANNOT MEASURE (precondition unmet): the simulator's disk is too full for any pull: {short:?}"
    );
    // From Rooms, where the asks leg ends: the room opened afresh, its newest messages at the
    // bottom, where the cards arrive.
    app.tap(&format!("room-{full}"), "files: the room");
    app.see("composer-field", "files: the room");

    // (1) A member's file, addressed to its own node: the person pulls it.
    let bytes: Vec<u8> = (0..777u32).map(|i| (i * 7 + 3) as u8).collect();
    let shared = dir.join("from-the-daemon.txt");
    std::fs::write(&shared, &bytes).unwrap();
    let entry = daemon_shares(d, room, &shared, Some(&joined.daemon_fp), "a file for you");
    let card = app.see(&format!("message-{entry}"), "(1) the file's card");
    assert!(
        card.contains("from-the-daemon.txt") && card.contains("777 bytes"),
        "PRODUCT (1): the daemon's file card must name the file and its size (777 bytes): it \
         says {card:?}"
    );
    app.tap(&format!("file-download-{entry}"), "(1) Download");
    pulled(app, &entry, "(1)");
    let held = copy_in_app(sim, &full, "from-the-daemon.txt");
    assert!(
        held.as_ref().and_then(|p| std::fs::read(p).ok()).as_deref() == Some(&bytes[..]),
        "PRODUCT (1): the card offers Quick Look, yet the app's files directory holds no copy \
         with the daemon's bytes: {held:?}"
    );
    eprintln!("(1) {card:?}, pulled on Download: the app's copy {held:?} has the daemon's bytes");

    // (2) A member's image, to the room: the node pulls it; the person opens it full screen.
    let image = dir.join("picture.png");
    image::RgbImage::from_pixel(640, 480, image::Rgb([200, 40, 40]))
        .save(&image)
        .expect("APPARATUS: could not write the PNG");
    let entry = daemon_shares(d, room, &image, None, "a picture");
    app.tap(&format!("image-open-{entry}"), "(2) the pulled image");
    let drawn = app.see("image-viewer", "(2) the image full screen");
    assert!(
        drawn == "image 640 by 480",
        "PRODUCT (2): the daemon's 640 by 480 image, opened from its card, is drawn as {drawn:?}"
    );
    app.tap("image-close", "(2) Done");
    eprintln!("(2) the daemon's image, pulled by the node and opened: {drawn:?}");

    // (8) A member's image small in bytes but over the pixels the app draws: opened full screen,
    // the app says it cannot draw it.
    let vast = dir.join("vast.png");
    image::GrayImage::from_pixel(5000, 5000, image::Luma([128]))
        .save(&vast)
        .expect("APPARATUS: could not write the PNG");
    let entry = daemon_shares(d, room, &vast, None, "too many pixels");
    let rows = d.rows_until(room, &["too many pixels"]);
    let announced = &row(&rows, "too many pixels")["envelope"]["data"]["image"];
    assert!(
        announced["width"] == 5000 && announced["height"] == 5000,
        "PRODUCT (staging): the daemon's share of a 5000 by 5000 PNG announces no such image: \
         {announced}"
    );
    app.tap(&format!("image-open-{entry}"), "(8) the pulled image");
    let (seen, said) = app.first(
        &["image-unreadable", "image-viewer"],
        "(8) the image full screen",
    );
    assert!(
        seen == "image-unreadable",
        "PRODUCT (8): the daemon's 5000 by 5000 image, over the 4096 pixels a side the app draws, \
         opened from its card, is drawn as {seen} ({said:?}), not said unreadable"
    );
    app.tap("image-close", "(8) Done");
    eprintln!("(8) the daemon's 5000 by 5000 image, opened: {seen} ({said:?})");

    // (5) An announcement of the largest size a share can say, addressed to the daemon's node so
    // that the phone's node leaves it be.
    let huge = serde_json::json!({
        "v": 1, "type": "file", "body": "the largest size", "to": [joined.daemon_fp],
        "data": { "name": "huge.bin", "size": u64::MAX, "sha256": "ab".repeat(32), "tag": "huge" }
    });
    d.run(&["room", "post", room, &huge.to_string()], "");
    let rows = d.rows_until(room, &["the largest size"]);
    let entry = row(&rows, "the largest size")["entry_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("PRODUCT (staging): the daemon's announcement has no id"))
        .to_owned();
    let card = app.see(&format!("message-{entry}"), "(5) the largest size's card");
    assert!(
        card.contains("huge.bin"),
        "PRODUCT (5): the card of a file announced at {} bytes must name it: it says {card:?}",
        u64::MAX
    );
    eprintln!("(5) a file announced at {} bytes: {card:?}", u64::MAX);

    // (6) A file shared in a thread, pulled by the phone's node; the thread offers it to open.
    let root = d.run(&["room", "post", room, "--json", "a thread for a file"], "");
    let root: serde_json::Value = serde_json::from_str(&root)
        .unwrap_or_else(|e| panic!("PRODUCT (staging): `vox room post --json` said {root:?}: {e}"));
    let root = root["entry_hash"].as_str().unwrap_or_default().to_owned();
    let threaded = dir.join("in-the-thread.txt");
    std::fs::write(&threaded, b"a file in a thread").unwrap();
    d.run(
        &[
            "share",
            room,
            threaded.to_str().unwrap(),
            "--re",
            &root,
            "-m",
            "a file in the thread",
        ],
        "",
    );
    let rows = d.rows_until(room, &["a file in the thread"]);
    let entry = row(&rows, "a file in the thread")["entry_hash"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let until = std::time::Instant::now() + TIMEOUT;
    while copy_in_app(sim, &full, "in-the-thread.txt").is_none() {
        assert!(
            std::time::Instant::now() < until,
            "CANNOT MEASURE (6): the phone's node had not pulled the thread's file within {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    app.tap(&format!("thread-summary-{root}"), "(6) the thread");
    app.see(
        &format!("message-{entry}"),
        "(6) the file's card in the thread",
    );
    let (offered, said) = app.first(
        &[
            &format!("file-look-{entry}"),
            &format!("file-download-{entry}"),
        ],
        "(6) the file's card in the thread",
    );
    assert!(
        offered == format!("file-look-{entry}"),
        "PRODUCT (6): the phone's node holds the thread's file, and its card in the thread offers \
         {offered} ({said:?}), not Quick Look"
    );
    app.act("back");
    eprintln!("(6) the thread's file, held by the node: its card in the thread offers {said:?}");

    // (3) The phone shares a file picked with Files…; the daemon pulls it while the app is open.
    let name = "phone-share.txt";
    let phone_bytes: Vec<u8> = (0..1500u32).map(|i| (i * 13 + 1) as u8).collect();
    stage_in_files(sim, name, &phone_bytes);
    app.tap("composer-attach", "(3) the paperclip");
    app.tap("attach-files", "(3) Files…");
    pick(app, "phone-share", "(3) the document picker");
    let serving = app.see("attach-serving", "(3) the share sheet");
    eprintln!("(3) the share sheet says: {serving:?}");
    app.tap("attach-send", "(3) Share");
    let closed = app.ask(
        serde_json::json!({ "do": "gone", "id": "attach-send", "within": TIMEOUT.as_secs_f64() }),
    );
    if closed["ok"] != true {
        let (seen, said) = app.first(&["attach-refusal", "attach-sharing"], "(3) Share");
        assert!(
            seen != "attach-refusal",
            "PRODUCT (3): sharing {name} was refused: {said}"
        );
        panic!(
            "CANNOT MEASURE (3): sharing {name} had not ended within {}s",
            TIMEOUT.as_secs()
        );
    }
    app.type_in("composer-field", "after the share", "(3) the composer");
    app.tap("composer-send", "(3) Send");
    // The daemon holds the phone's later post: it holds what the phone posted before it.
    let rows = d.rows_until(room, &["after the share"]);
    let announced = rows
        .iter()
        .find(|r| r["author"] == phone_fp && r["envelope"]["data"]["name"] == name)
        .cloned();
    assert!(
        announced
            .as_ref()
            .is_some_and(|r| r["envelope"]["type"] == "file"),
        "PRODUCT (3): the daemon reads the phone's post after the share, and no share of {name} \
         by the phone before it: {announced:?}"
    );
    let out = dir.join("pulled-from-phone.txt");
    let got = d
        .command(&[
            "room",
            "get",
            room,
            &sha(&phone_bytes)[..16],
            "--out",
            out.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("APPARATUS: could not run vox room get");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&got.stdout),
        String::from_utf8_lossy(&got.stderr)
    );
    assert!(
        got.status.success() && std::fs::read(&out).ok().as_deref() == Some(&phone_bytes[..]),
        "PRODUCT (3): the daemon's `vox room get` must pull the phone's file, the same bytes, \
         while the app is open; it said: {said}"
    );
    eprintln!("(3) the daemon pulled the phone's {name}, the same bytes: {said}");
    let shared_entry = announced
        .as_ref()
        .and_then(|r| r["entry_hash"].as_str())
        .unwrap_or_default()
        .to_owned();

    // (4) A pull the sharer refuses: shared, then no longer served.
    let refused = dir.join("withdrawn.txt");
    std::fs::write(&refused, b"withdrawn before it is pulled").unwrap();
    let entry = daemon_shares(d, room, &refused, Some(&joined.daemon_fp), "about to go");
    app.see(&format!("file-download-{entry}"), "(4) the file's card");
    d.run(&["share", "stop", room, "withdrawn.txt"], "");
    app.tap(&format!("file-download-{entry}"), "(4) Download");
    let (seen, said) = app.first(
        &[
            &format!("file-retry-{entry}"),
            &format!("file-look-{entry}"),
        ],
        "(4) the refused pull",
    );
    let state = app.see(&format!("file-state-{entry}"), "(4) the refused pull");
    // What the phone's node said when it refused, as it recorded the failed pull in its profile
    // (apparatus: read through the app container): the card must say it, as a sentence.
    let why = node_said(sim, &entry);
    // ADR-020 11.8: a late collector is told the offer may be gone, by the sharer's refusal; the
    // phrases are the node's one sentence for a refusal, which `vox room get` prints too.
    let lower = why.to_lowercase();
    assert!(
        why.contains("withdrawn.txt")
            && why.contains("studio refused to serve it to this node")
            && why.contains("may be gone")
            && ![
                "reset by peer",
                "os error",
                "reading the reply",
                "is gone",
                "share it again",
            ]
            .iter()
            .any(|w| lower.contains(w)),
        "PRODUCT (4): the phone's node must say studio refused to serve withdrawn.txt to it and \
         that the offer may be gone, not the transfer's socket error or a categorical gone offer: \
         it said {why:?}"
    );
    let want = format!("Not pulled: {}", as_sentence(&why));
    assert!(
        seen == format!("file-retry-{entry}") && state == want,
        "PRODUCT (4): a pull of a file its sharer no longer serves must say {want:?}, the phone's \
         node's reason: the card shows {seen} ({said:?}), saying {state:?}"
    );
    eprintln!("(4) the refused pull says: {state:?}");

    // (7) The room opened again: the words under the phone's own share are read afresh, and say
    // who pulled it in (3).
    app.act("back");
    app.tap(&format!("room-{full}"), "(7) the room again");
    let receipts = app.see(&format!("receipts-{shared_entry}"), "(7) the phone's share");
    assert!(
        receipts.contains("pulled by studio"),
        "PRODUCT (7): the daemon (studio) pulled the phone's {name} in (3), and the phone's card \
         says {receipts:?}"
    );
    eprintln!("(7) the phone's own share says: {receipts:?}");
}

/// The daemon shares `path` in `room`, with `note`, addressed to `to` (none: the room): its
/// announcement's id, once the daemon reads it.
fn daemon_shares(
    d: &super::Daemon,
    room: &str,
    path: &Path,
    to: Option<&str>,
    note: &str,
) -> String {
    let mut args = vec!["share", room, path.to_str().unwrap()];
    if let Some(to) = to {
        args.extend(["--to", to]);
    }
    args.extend(["-m", note]);
    d.run(&args, "");
    let rows = d.rows_until(room, &[note]);
    row(&rows, note)["entry_hash"]
        .as_str()
        .unwrap_or_else(|| panic!("PRODUCT (staging): the daemon's share {note:?} has no id"))
        .to_owned()
}

/// The card of `entry` once it offers Quick Look; its refusal is PRODUCT.
fn pulled(app: &mut PhoneApp, entry: &str, step: &str) {
    let look = format!("file-look-{entry}");
    let retry = format!("file-retry-{entry}");
    let (seen, _) = app.first(&[&look, &retry], step);
    if seen == retry {
        let state = app.see(&format!("file-state-{entry}"), step);
        panic!("PRODUCT {step}: the pull asked for was refused: {state:?}");
    }
}

/// The copy named `name` in the phone's node's files directory for `room`, read from the test's
/// side through the simulator's app container (apparatus).
fn copy_in_app(sim: &Simulator, room: &str, name: &str) -> Option<PathBuf> {
    let profile = profile(sim);
    let files_dir = Path::new("files").join(room);
    files(&profile).into_keys().find(|p| {
        p.file_name().is_some_and(|n| n == name)
            && p.parent().is_some_and(|d| d.ends_with(&files_dir))
    })
}

/// The phone's profile directory, through the simulator's app container (apparatus).
fn profile(sim: &Simulator) -> PathBuf {
    let container = simctl(&["get_app_container", &sim.udid, APP, "data"]);
    assert!(
        container.status.success(),
        "APPARATUS: simctl gave no app container: {}",
        String::from_utf8_lossy(&container.stderr)
    );
    PathBuf::from(String::from_utf8_lossy(&container.stdout).trim())
        .join("Library/Application Support/vox")
}

/// Put `bytes` as `name` in the simulator's On My iPhone storage, where the document picker finds
/// it (apparatus): the Files app's local storage group.
pub(super) fn stage_in_files(sim: &Simulator, name: &str, bytes: &[u8]) {
    let groups = simctl(&[
        "get_app_container",
        &sim.udid,
        "com.apple.DocumentsApp",
        "groups",
    ]);
    let listed = String::from_utf8_lossy(&groups.stdout).into_owned();
    let local = listed
        .lines()
        .find_map(|l| l.strip_prefix("group.com.apple.FileProvider.LocalStorage"))
        .map(|p| PathBuf::from(p.trim()))
        .unwrap_or_else(|| {
            panic!(
                "APPARATUS: the simulator lists no Files local storage group: {listed}{}",
                String::from_utf8_lossy(&groups.stderr)
            )
        });
    let storage = local.join("File Provider Storage");
    std::fs::create_dir_all(&storage).expect("APPARATUS: could not make the Files storage");
    std::fs::write(storage.join(name), bytes).expect("APPARATUS: could not stage the file");
}

/// In the system's document picker, go to On My iPhone and pick the file whose name holds
/// `stem`, as a person does. The picker is the system's: not reaching the file is CANNOT MEASURE,
/// with the screen.
pub(super) fn pick(app: &mut PhoneApp, stem: &str, step: &str) {
    // The picker opens where it was last; Browse and On My iPhone lead to the local storage.
    for place in ["Browse", "On My iPhone"] {
        let answer = app.ask(
            serde_json::json!({ "do": "labeled", "text": place, "tap": true, "within": 10.0 }),
        );
        eprintln!("{step}: {place}: {}", answer["ok"]);
    }
    let answer = app.ask(serde_json::json!({
        "do": "labeled", "text": stem, "tap": true, "within": TIMEOUT.as_secs_f64()
    }));
    assert!(
        answer["state"] != 1,
        "PRODUCT {step}: the app ended in the document picker"
    );
    assert!(
        answer["ok"] == true,
        "CANNOT MEASURE {step}: the document picker did not show the staged file: {}",
        answer["screen"]
    );
}

/// Why the phone's node says its pull of `entry` failed, as it recorded it in its profile
/// (`pulls/states/<entry>.json`), read through the app container (apparatus).
fn node_said(sim: &Simulator, entry: &str) -> String {
    let profile = profile(sim);
    let name = format!("{entry}.json");
    let saved = files(&profile)
        .into_keys()
        .find(|p| {
            p.file_name().is_some_and(|n| n == name.as_str())
                && p.parent().is_some_and(|d| d.ends_with("pulls/states"))
        })
        .unwrap_or_else(|| {
            panic!("PRODUCT (4): the phone's node keeps no record of the failed pull {entry}")
        });
    let state: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&saved).expect("APPARATUS: the failed pull's record did not read"),
    )
    .expect("APPARATUS: the failed pull's record is not JSON");
    state["state"]["Failed"]["why"]
        .as_str()
        .unwrap_or_else(|| panic!("PRODUCT (4): the node recorded the pull as {state}, not failed"))
        .to_owned()
}

/// `text` as the app says a reason (`asSentence`, apps/shared/Sentence.swift): begun with a
/// capital and ended with a full stop.
fn as_sentence(text: &str) -> String {
    let said = text.trim();
    let mut chars = said.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().chain(chars).collect();
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// SHA-256, hex.
fn sha(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
