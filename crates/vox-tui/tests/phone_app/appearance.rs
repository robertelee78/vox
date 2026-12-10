//! ADR-057 H-32 — **the iPhone app follows the system's light or dark appearance, and Dynamic Type
//! scales it** (IO-22, IO-25 ruling 10; ADR-028 L-1b, L-2, L-5, L-6 as amended for the iPhone):
//! two legs of the iPhone app's journey
//! ([`super::the_iphone_app_makes_reopens_and_erases_the_phones_node`]), one on the first-run
//! screen (Welcome, S1) and one on a room (S6) once H-7's leg has joined it.
//!
//! The person sets the phone's appearance and Increase Contrast as in Settings (`simctl ui`), and
//! sees, in a screenshot of the simulator's screen, at the places the XCUITest driver reports for
//! the screen's elements:
//!
//! 1. on Welcome, in light, dark, light with Increase Contrast and dark with Increase Contrast,
//!    the screen drawn in `bg.base`, Make Node filled with `text.primary` and the node name field
//!    with `bg.overlay`, each the token file's value for that appearance
//!    (`assets/theme/vox-tokens.json`: `hex`, `hex_hc`, `light`, `light_hc`);
//! 2. on Welcome at the largest text size (Accessibility XXXL) Make Node wholly on the screen
//!    once scrolled to, taller than at the standard size, and its label drawn whole: the words
//!    recognised in its pixels are its label, not cut short;
//! 3. on a room, in light and in dark, the messages' background in `bg.base`, a message's text in
//!    `text.primary`, the composer's bar in `bg.raised` and its field in `bg.overlay`. System
//!    chrome (the navigation bar, the keyboard) is iOS's and is not asserted (L-6 as amended).
//!
//! A value is judged once the system has the setting (`simctl ui` reads it back) and the screen
//! has settled: the same value read three times running, a second apart, is what the app draws
//! (a structural observation, not a deadline: an app given a new appearance draws it in its next
//! frame). A wrong settled value is PRODUCT; a screen that never settles within [`TIMEOUT`] is
//! CANNOT MEASURE (ADR-018 §6). (The status bar is no witness of the appearance: on iOS 27 its ink
//! follows the content beneath it, light over a dark screen in the light appearance.) A
//! screenshot that cannot be taken, or a setting `simctl ui` refuses or does not keep, is
//! APPARATUS.
//!
//! Mutants, each run once: the generator writing no light entries for the iPhone (`vox-theme`'s
//! `write_swift`, the `"iphone"` entries without an appearance and with only `high`): light draws
//! the dark values, red PRODUCT on (1). The composer's bar drawn in its own dark colour instead of
//! `raisedSurface()`: red PRODUCT on (3) in light. Make Node's label held to one line at a fixed
//! width: red PRODUCT on (2).

use std::path::Path;
use std::time::{Duration, Instant};

use super::{simctl, PhoneApp, Simulator, TIMEOUT};

/// The largest text size, as `simctl ui` names it.
const LARGEST: &str = "accessibility-extra-extra-extra-large";

/// The first leg, on Welcome: (1) and (2) of the module's documentation.
pub(super) fn the_first_run_screen_follows_the_system(
    app: &mut PhoneApp,
    sim: &Simulator,
    dir: &Path,
) {
    let tokens = vox_theme::load(&super::root().join("assets/theme/vox-tokens.json"))
        .unwrap_or_else(|e| panic!("APPARATUS: the token file could not be read: {e}"));
    let was = (
        ui(sim, &["appearance"]),
        ui(sim, &["increase_contrast"]),
        ui(sim, &["content_size"]),
    );
    let step = "the first-run screen";
    let find =
        |app: &mut PhoneApp, id: &str| app.on(serde_json::json!({ "do": "find", "id": id }), step);
    let standard = find(app, "new-node-make");
    let (button, window) = (frame(&standard, "frame"), frame(&standard, "window"));
    let name_field = frame(&find(app, "new-node-name"), "frame");
    // Where each surface is, in points: Make Node's fill beside its label, the screen right of
    // Make Node (which sits at the leading edge), and the name field's fill right of its text.
    let mid = |f: [f64; 4]| f[1] + f[3] / 2.0;
    let surfaces = [
        (
            "the screen",
            "bg.base",
            Probe::At(button[0] + button[2] + 16.0, mid(button)),
        ),
        (
            "Make Node",
            "text.primary",
            Probe::At(button[0] + 4.0, mid(button)),
        ),
        (
            "the node name field",
            "bg.overlay",
            Probe::At(name_field[0] + name_field[2] - 6.0, mid(name_field)),
        ),
    ];
    assert!(
        button[0] + button[2] + 16.0 < window[0],
        "APPARATUS: no screen is right of Make Node to read the background at: {button:?} in {window:?}"
    );

    // (1) Each appearance, with and without Increase Contrast.
    in_each_appearance(
        sim,
        &tokens,
        dir,
        "first run",
        window,
        &surfaces,
        &[
            ("light", false),
            ("dark", false),
            ("light", true),
            ("dark", true),
        ],
    );
    set(sim, "increase_contrast", &was.1);
    set(sim, "appearance", &was.0);

    // (2) The largest text size: Make Node grows, is on the screen and says all of its label.
    set(sim, "content_size", LARGEST);
    let step = "the largest text size";
    let read = |app: &mut PhoneApp| {
        app.on(
            serde_json::json!({ "do": "read", "id": "new-node-make" }),
            step,
        )
    };
    let mut last = serde_json::Value::Null;
    let height = settled(
        step,
        |h: &f64| *h > button[3],
        || {
            last = read(app);
            // Whole points, so a layout that has settled reads the same each time.
            frame(&last, "frame")[3].round()
        },
    );
    assert!(
        height > button[3],
        "PRODUCT ({step}): Make Node did not grow with the text size: {height} points tall, as at \
         the standard size"
    );
    let at = frame(&last, "frame");
    let screen = frame(&last, "window");
    assert!(
        last["hittable"] == true
            && at[0] >= 0.0
            && at[1] >= 0.0
            && at[0] + at[2] <= screen[0]
            && at[1] + at[3] <= screen[1],
        "PRODUCT ({step}): Make Node is not wholly on the screen once scrolled to: at {at:?} on a \
         screen of {screen:?}, hittable {}",
        last["hittable"]
    );
    assert!(
        last["read_error"].is_null(),
        "APPARATUS ({step}): the driver could not read Make Node's pixels: {}",
        last["read_error"]
    );
    let label = last["label"].as_str().unwrap_or_default();
    let shown = last["text"]
        .as_array()
        .map(|lines| {
            lines
                .iter()
                .filter_map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    assert!(
        !shown.is_empty(),
        "CANNOT MEASURE ({step}): no words were recognised in Make Node's pixels"
    );
    assert_eq!(
        words(&shown),
        words(label),
        "PRODUCT ({step}): Make Node must show its whole label {label:?}; it shows {shown:?}"
    );
    eprintln!(
        "{step}: Make Node is {height} points tall (standard {}) at {at:?}, and shows {shown:?}",
        button[3]
    );
    set(sim, "content_size", &was.2);
}

/// The second leg, on a room (S6) the journey has joined and is showing (H-7's leg): in light and
/// in dark, the messages' background in `bg.base`, a message's text in `text.primary`, the
/// composer's bar in `bg.raised` and its field in `bg.overlay`, each the token file's value. The
/// room's daemon member posts one message first, and the person opens the room again from Rooms,
/// so the newest row is on the screen to read.
pub(super) fn the_room_screen_follows_the_system(
    app: &mut PhoneApp,
    sim: &Simulator,
    joined: &super::chat::Joined,
    dir: &Path,
) {
    let tokens = vox_theme::load(&super::root().join("assets/theme/vox-tokens.json"))
        .unwrap_or_else(|e| panic!("APPARATUS: the token file could not be read: {e}"));
    let was = ui(sim, &["appearance"]);
    let posted = joined.daemon.run(
        &[
            "room",
            "post",
            &joined.room,
            "--json",
            "how the room looks, light and dark",
        ],
        "",
    );
    let id = serde_json::from_str::<serde_json::Value>(&posted)
        .ok()
        .and_then(|row| row["entry_hash"].as_str().map(str::to_owned))
        .unwrap_or_else(|| {
            panic!("PRODUCT (staging): `vox room post --json` gave no entry_hash: {posted:?}")
        });
    let step = "the room";
    // Opened again from Rooms, as a person returns to a room: it opens at its newest message.
    let full = super::chat::full_id(&joined.daemon, &joined.room);
    let row = format!("message-{id}");
    app.see(&row, step);
    app.act("back");
    app.tap(&format!("room-{full}"), step);
    let shown = app.on(serde_json::json!({ "do": "find", "id": row }), step);
    let (row, window) = (frame(&shown, "frame"), frame(&shown, "window"));
    assert!(
        row[1] >= 0.0 && row[1] + row[3] <= window[1],
        "CANNOT MEASURE ({step}): the room opened again does not have its newest message on the \
         screen to read: at {row:?} on a screen of {window:?}"
    );
    let field = frame(
        &app.on(
            serde_json::json!({ "do": "find", "id": "composer-field" }),
            step,
        ),
        "frame",
    );
    let mid = |f: [f64; 4]| f[1] + f[3] / 2.0;
    let surfaces = [
        // The messages' margin, right of every row.
        (
            "the messages' background",
            "bg.base",
            Probe::At(window[0] - 10.0, mid(row)),
        ),
        ("the message's text", "text.primary", Probe::Ink(row)),
        (
            "the composer's bar",
            "bg.raised",
            // The bar's leading edge: the field's edge (line.hair) is drawn half way to it.
            Probe::At(2.0, mid(field)),
        ),
        (
            "the composer's field",
            "bg.overlay",
            Probe::At(field[0] + field[2] - 6.0, mid(field)),
        ),
    ];
    in_each_appearance(
        sim,
        &tokens,
        dir,
        "the room",
        window,
        &surfaces,
        &[("light", false), ("dark", false)],
    );
    set(sim, "appearance", &was);
}

/// Where a surface's colour is read: a point, in points, or a row's ink, the pixel in its frame
/// furthest from the screen's first surface (the background beside it): its text.
enum Probe {
    At(f64, f64),
    Ink([f64; 4]),
}

/// For each appearance in `states`: set it, and assert every surface is drawn in its token's
/// value for that appearance, once the screen has settled (see the module's documentation).
fn in_each_appearance(
    sim: &Simulator,
    tokens: &vox_theme::Tokens,
    dir: &Path,
    screen: &str,
    window: [f64; 4],
    surfaces: &[(&str, &str, Probe)],
    states: &[(&str, bool)],
) {
    let mut shot = 0;
    for &(style, high) in states {
        let contrast = if high { "enabled" } else { "disabled" };
        set(sim, "increase_contrast", contrast);
        set(sim, "appearance", style);
        let want: Vec<[u8; 3]> = surfaces
            .iter()
            .map(|(_, token, _)| value(tokens, token, style, high))
            .collect();
        let step = format!("{screen}, {style}, Increase Contrast {contrast}");
        let seen = settled(
            &step,
            |seen: &Vec<[u8; 3]>| near(seen, &want),
            || {
                shot += 1;
                let png = dir.join(format!("appearance-{screen}-{shot}.png"));
                let pixels = screenshot(sim, &png);
                // Points to pixels: the screenshot is the screen at its scale.
                let scale = f64::from(pixels.width()) / window[0];
                let px = |v: f64| (v * scale) as u32;
                let at = |x: f64, y: f64| {
                    let p = pixels.get_pixel(px(x), px(y));
                    [p[0], p[1], p[2]]
                };
                let ground = match surfaces[0].2 {
                    Probe::At(x, y) => at(x, y),
                    Probe::Ink(_) => unreachable!("the first surface is the background"),
                };
                surfaces
                    .iter()
                    .map(|(_, _, probe)| match *probe {
                        Probe::At(x, y) => at(x, y),
                        Probe::Ink([x, y, w, h]) => {
                            let far = |p: &[u8; 3]| {
                                p.iter()
                                    .zip(&ground)
                                    .map(|(a, b)| u32::from(a.abs_diff(*b)))
                                    .sum::<u32>()
                            };
                            (px(x)..px(x + w))
                                .flat_map(|i| (px(y)..px(y + h)).map(move |j| (i, j)))
                                .map(|(i, j)| {
                                    let p = pixels.get_pixel(i, j);
                                    [p[0], p[1], p[2]]
                                })
                                .max_by_key(far)
                                .unwrap_or(ground)
                        }
                    })
                    .collect()
            },
        );
        for (((surface, token, _), got), want) in surfaces.iter().zip(&seen).zip(&want) {
            assert!(
                near(&[*got], &[*want]),
                "PRODUCT ({step}): {surface} must be drawn in {token}, {}; it is drawn in {}{}",
                hex(*want),
                hex(*got),
                which(tokens, token, *got)
            );
        }
        eprintln!(
            "{step}: {}",
            surfaces
                .iter()
                .zip(&seen)
                .map(|((surface, token, _), got)| format!("{surface} {token} {}", hex(*got)))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

/// `simctl ui <device> <args>`: the setting made, or read.
fn ui(sim: &Simulator, args: &[&str]) -> String {
    let mut all = vec!["ui", sim.udid.as_str()];
    all.extend_from_slice(args);
    let out = simctl(&all);
    assert!(
        out.status.success(),
        "APPARATUS: `simctl ui {}` failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Set the simulator's `option` to `value`, as a person does in Settings, and read it back: a
/// setting the simulator does not keep is the apparatus's staging not achieved.
fn set(sim: &Simulator, option: &str, value: &str) {
    ui(sim, &[option, value]);
    let kept = ui(sim, &[option]);
    assert!(
        kept == value,
        "APPARATUS (staging not achieved): the simulator's {option} was set to {value} and reads \
         {kept}"
    );
}

/// Read `sample` until it `holds`, or until it has read the same three times running, a second
/// apart: what the screen settled on. Returns the last value read; a screen that never settles
/// within [`TIMEOUT`] is CANNOT MEASURE (ADR-018 §6).
fn settled<T: PartialEq + std::fmt::Debug>(
    step: &str,
    holds: impl Fn(&T) -> bool,
    mut sample: impl FnMut() -> T,
) -> T {
    let until = Instant::now() + TIMEOUT;
    let mut seen: Vec<T> = Vec::new();
    loop {
        let now = sample();
        if holds(&now) {
            return now;
        }
        seen.push(now);
        if seen.len() >= 3 && seen[seen.len() - 3..].windows(2).all(|w| w[0] == w[1]) {
            return seen.pop().unwrap();
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({step}): the app's screen did not settle within {}s; it read {:?}",
            TIMEOUT.as_secs(),
            &seen[seen.len().saturating_sub(3)..]
        );
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The simulator's screen as it is now.
fn screenshot(sim: &Simulator, png: &Path) -> image::RgbImage {
    let out = std::process::Command::new("xcrun")
        .args(["simctl", "io", &sim.udid, "screenshot", "--type=png"])
        .arg(png)
        .output()
        .expect("APPARATUS: could not start simctl io screenshot");
    assert!(
        out.status.success(),
        "APPARATUS: the simulator's screen could not be taken: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    image::open(png)
        .unwrap_or_else(|e| {
            panic!(
                "APPARATUS: the screenshot {} could not be read: {e}",
                png.display()
            )
        })
        .to_rgb8()
}

/// The token's value for an appearance, as the token file gives it: `light` and `light_hc`;
/// `hex`, and `hex_hc` where the file has one (README.md).
fn value(tokens: &vox_theme::Tokens, token: &str, style: &str, high: bool) -> [u8; 3] {
    let c = tokens
        .color(token)
        .unwrap_or_else(|| panic!("APPARATUS: the token file has no {token}"));
    match (style, high) {
        ("light", false) => c.light,
        ("light", true) => c.light_hc,
        (_, false) => c.rgb,
        (_, true) => c.rgb_hc.unwrap_or(c.rgb),
    }
}

/// Whether each colour is its wanted one, to within the rounding of drawing it.
fn near(got: &[[u8; 3]], want: &[[u8; 3]]) -> bool {
    got.len() == want.len()
        && got
            .iter()
            .zip(want)
            .all(|(g, w)| g.iter().zip(w).all(|(a, b)| a.abs_diff(*b) <= 2))
}

/// Which of the token's four values `got` is, for a reader of a red.
fn which(tokens: &vox_theme::Tokens, token: &str, got: [u8; 3]) -> String {
    [
        ("light", false),
        ("dark", false),
        ("light", true),
        ("dark", true),
    ]
    .into_iter()
    .find(|(style, high)| near(&[got], &[value(tokens, token, style, *high)]))
    .map_or_else(
        || " (none of its values)".to_owned(),
        |(style, high)| {
            format!(
                " (its {style} value{})",
                if high { " with Increase Contrast" } else { "" }
            )
        },
    )
}

fn hex([r, g, b]: [u8; 3]) -> String {
    format!("#{r:02x}{g:02x}{b:02x}")
}

/// An element's `frame` ([x, y, width, height]) or `window` ([width, height]), in points.
fn frame(answer: &serde_json::Value, key: &str) -> [f64; 4] {
    let v: Vec<f64> = answer[key]
        .as_array()
        .map(|a| a.iter().filter_map(serde_json::Value::as_f64).collect())
        .unwrap_or_default();
    match v[..] {
        [x, y, w, h] => [x, y, w, h],
        [w, h] => [w, h, 0.0, 0.0],
        _ => panic!("APPARATUS: the driver gave no {key}: {answer}"),
    }
}

/// Words, without the spacing between them, an ellipsis as the three dots it is read as.
fn words(s: &str) -> Vec<String> {
    s.replace('…', "...")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}
