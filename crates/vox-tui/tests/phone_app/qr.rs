//! ADR-057 H-33 (#1658) — **a person shows the phone's fingerprint as a QR code, scans a room link
//! to join and scans a fingerprint to compare it** (IO-23; screens S5, S9, S10, S28 of
//! `docs/design/ios-app-screens.md`): one leg of the iPhone app's journey, driven through the
//! app's screen, against the journey's first scratch `vox daemon`, in a room it makes for this
//! leg. The journey calls it after H-7's leg, the app in a room.
//!
//! The simulator gives the app no camera. The scanner (S28) then says so and offers a field to
//! paste or type into, whose Use goes through the same `read` a code the camera saw goes through
//! (`apps/ios/Vox/Common/Scanner.swift`); this leg drives that field. No test knob feeds it.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **The QR code You shows holds the phone's fingerprint** (S10, K-1): the driver reads the QR
//!    code from the screen's pixels (`{"do":"codes"}`) and it is the fingerprint Your node is
//!    ready showed as text.
//! 2. **A scanned room link fills Join's link field, and joining then works** (S5): the link the
//!    daemon's `vox room link` printed, given to the scanner, is what the link field holds; the
//!    passphrase is typed apart, Join opens the room, and the daemon's `vox room roster` names
//!    the phone's node.
//! 3. **A scanned fingerprint that is the node's is called a match** (S9's Compare, K-5): the
//!    daemon's own fingerprint, scanned in its offer's Trust sheet, is said to match all groups.
//! 4. **A scanned fingerprint that is not the node's is called a mismatch**, with "do not trust
//!    it", and nothing is trusted by it.
//!
//! Not claims here: the camera itself, iOS's camera permission prompt on the first scan, the words
//! when the camera is off, and the preview covered and the camera stopped while Vox is not active
//! or the node is stopped (IO-13). The simulator has no camera to show any of them; they rest on
//! review and the physical iPhone spike (ADR-057 H-22, SP-3;
//! `docs/release/ios-physical-iphone-spike.md`).
//!
//! Attribution: the app ending, or a wrong value on its screen, is PRODUCT; a wait for the screen
//! or the daemon not met while everything runs is CANNOT MEASURE (ADR-018 §6).
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) the QR code encodes the
//! fingerprint upper-cased; (2) Join drops what the scanner read; (3) Compare drops the last
//! character of what the scanner read; (4) Compare fills in the node's own fingerprint instead of
//! what the scanner read.

use super::{said, until_shown, Daemon, PhoneApp, Watch, TIMEOUT};

/// The leg. `app` is in a room; `phone_fp` is the phone's node; `d` the journey's first daemon,
/// running in `watch`. The room joined by a scan is one `d` makes here, "scans": the phone already
/// holds a room named "calls", and a node holds one room of a name.
pub fn a_person_shows_and_scans_qr_codes(
    app: &mut PhoneApp,
    watch: &Watch,
    phone_fp: &str,
    d: &Daemon,
) {
    let (room, link) = d.room_named("scans");

    // (1) You's QR code.
    app.act("back");
    app.tap("you-button", "(1) You");
    let read = app.on(
        serde_json::json!({ "do": "codes", "id": "you-qr" }),
        "(1) You's QR code",
    );
    let codes: Vec<&str> = read["codes"]
        .as_array()
        .map(|c| c.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    assert!(
        !codes.is_empty(),
        "CANNOT MEASURE (1): the driver found no QR code in You's QR code's pixels: {read}"
    );
    assert_eq!(
        codes,
        [phone_fp],
        "PRODUCT (1): the QR code You shows must hold the phone's fingerprint, as S2 showed it"
    );
    eprintln!("(1) You's QR code reads {codes:?}: the phone's fingerprint");
    app.act("back");

    // (2) Join from a scanned room link; the passphrase typed apart.
    app.tap("rooms-add", "(2) + menu");
    app.tap("rooms-join", "(2) Join Room…");
    app.tap("join-scan", "(2) Scan");
    let (shown, words) = app.first(&["scan-no-camera", "scan-camera-off"], "(2) the scanner");
    eprintln!("(2) the scanner, with no camera to read: {shown}: {words:?}");
    scan(app, &link, "(2)");
    let filled = app.value("join-link", "(2) the link field");
    assert_eq!(
        filled, link,
        "PRODUCT (2): the link field must hold the room link the scanner read"
    );
    app.type_in("join-passphrase", "room passphrase", "(2) the passphrase");
    app.tap("join-submit", "(2) Join");
    let (opened, said_) = app.first(&["composer-field", "join-refusal"], "(2) joined");
    assert!(
        opened == "composer-field",
        "PRODUCT (2): joining with the scanned link and the typed passphrase was refused: {said_}"
    );
    until_shown(
        watch,
        "the daemon's roster naming the phone's node after the scanned join",
        || said(d, &["room", "roster", &room]),
        |(ok, out, _)| *ok && out.contains(phone_fp),
    );
    eprintln!("(2) joined the daemon's room from the scanned link; its roster names the phone");

    // (3, 4) Compare in the daemon's offer, by scans.
    d.run(&["trust", "add", phone_fp, "--name", "phone-again"], "");
    let daemon_fp = d.id();
    let offer = &daemon_fp[..12];
    app.tap(&format!("offer-trust-{offer}"), "(3) the offer's Trust…");
    app.tap("trust-compare", "(3) Compare…");
    app.tap("trust-compare-scan", "(3) Scan");
    scan(app, &daemon_fp, "(3)");
    let said3 = app.see("trust-compare-said", "(3) the comparison");
    assert!(
        said3.starts_with("Matches"),
        "PRODUCT (3): the node's own fingerprint, scanned, must be called a match; Compare says \
         {said3:?}"
    );
    eprintln!("(3) the daemon's fingerprint scanned: {said3:?}");
    app.tap("trust-compare-scan", "(4) Scan");
    scan(app, phone_fp, "(4)");
    let said4 = app.see("trust-compare-said", "(4) the comparison");
    assert!(
        said4.contains("does not match") && said4.contains("do not trust it"),
        "PRODUCT (4): a fingerprint that is not the node's, scanned, must be called a mismatch; \
         Compare says {said4:?}"
    );
    eprintln!("(4) another fingerprint scanned: {said4:?}");
    app.tap("trust-close", "(4) Cancel");
    app.see(
        &format!("offer-trust-{offer}"),
        "(4) the offer, not trusted",
    );
}

/// Give `text` to the open scanner as a person with no camera does, through its field and Use,
/// and wait for the scanner to close.
fn scan(app: &mut PhoneApp, text: &str, step: &str) {
    app.type_in("scan-entry", text, step);
    app.tap("scan-use", step);
    let closed = app.ask(serde_json::json!({
        "do": "gone",
        "id": "scan-entry",
        "within": TIMEOUT.as_secs_f64(),
    }));
    if closed["ok"] != true {
        let refused =
            app.ask(serde_json::json!({ "do": "find", "id": "scan-refusal", "within": 0 }));
        assert!(
            refused["ok"] != true,
            "PRODUCT {step}: the scanner refused what it was given ({text:?}): {}",
            refused["label"]
        );
        assert!(
            closed["state"] != 1,
            "PRODUCT {step}: the app ended while the scanner closed"
        );
        panic!(
            "CANNOT MEASURE {step}: the scanner, the app running, did not close within {}s: {}",
            TIMEOUT.as_secs(),
            closed["screen"]
        );
    }
}
