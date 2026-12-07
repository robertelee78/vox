//! **The mutant sender build a proof runs as a faulty peer is of the same source as the `vox` it
//! measures.** `scripts/build-mutant-sender.sh` builds it and names its source in the `commit`
//! file beside it; this test binary's own is `VOX_BUILD_COMMIT` (`crates/vox-tui/build.rs`). A
//! sender of another source may send requests and replies the `vox` under test cannot read, and
//! the proof would then report that as the product's fault (found 2026-12-07: a sender built
//! before `TrustList` grew a field; every `vox room list` bob was asked ended unanswered).

/// What the mutant sender build says on stderr at its first session, and what no shipped binary
/// carries. Hard-coded, not read from the product: the product's copy is compiled only into the
/// mutant.
pub const MARKER: &str = "VOX-MUTANT-SENDER";

/// The source this test binary, and the `vox` beside it, were built from.
pub const BUILD_COMMIT: &str = env!("VOX_BUILD_COMMIT");

fn carries_marker(path: &str) -> std::io::Result<bool> {
    let bytes = std::fs::read(path)?;
    let m = MARKER.as_bytes();
    Ok(bytes.windows(m.len()).any(|w| w == m))
}

/// The mutant sender build `VOX_MUTANT_SENDER` names, checked before anything is measured: it
/// carries the marker, `vox` (the binary under test) does not, and both were built from the same
/// source. Else an `APPARATUS (harness)` red, or `CANNOT MEASURE` when `vox` carries the marker.
pub fn mutant_sender(vox: &str) -> String {
    let path = std::env::var("VOX_MUTANT_SENDER").unwrap_or_else(|_| {
        panic!(
            "APPARATUS (harness): VOX_MUTANT_SENDER does not name the mutant sender build \
             (VOX_MUTANT_SENDER=$(scripts/build-mutant-sender.sh))"
        )
    });
    match carries_marker(&path) {
        Ok(true) => {}
        Ok(false) => panic!(
            "APPARATUS (harness): VOX_MUTANT_SENDER={path} is not a mutant sender build (it does \
             not carry {MARKER})"
        ),
        Err(e) => panic!("APPARATUS (harness): VOX_MUTANT_SENDER={path}: {e}"),
    }
    assert!(
        !carries_marker(vox).unwrap_or_else(|e| panic!(
            "APPARATUS: could not read the binary under test {vox}: {e}"
        )),
        "CANNOT MEASURE: the binary under test {vox} carries the mutant sender's marker {MARKER}, \
         so nothing here tells it from the mutant"
    );
    let stamp = std::path::Path::new(&path).with_file_name("commit");
    let sender = std::fs::read_to_string(&stamp).map_or_else(
        |e| format!("an unnamed source ({} unreadable: {e})", stamp.display()),
        |text| text.trim().to_owned(),
    );
    assert!(
        sender == BUILD_COMMIT && BUILD_COMMIT != "unknown" && !BUILD_COMMIT.is_empty(),
        "APPARATUS (harness): the mutant sender was built from {sender}, this test's vox from \
         {BUILD_COMMIT}; build it with scripts/build-mutant-sender.sh from the same tree"
    );
    path
}
