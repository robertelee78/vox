//! Turns the one token file (`assets/theme/vox-tokens.json`, ADR-028 L-1) into the TUI's colour
//! and motion constants, so the TUI defines no colour of its own. A token file this build cannot
//! read stops the build with the reason.
//!
//! It also names the source this build is of, `VOX_BUILD_COMMIT`, for the proofs that run a
//! second build beside it (the mutant sender, `scripts/build-mutant-sender.sh`): the commit, with
//! `-dirty` when the code differs from it, or `unknown` where there is no git checkout.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The commit the code in `repo` is, as `scripts/build-mutant-sender.sh` says it: `git rev-parse
/// HEAD`, with `-dirty` when a tracked file under `crates`, `Cargo.toml` or `Cargo.lock` differs.
fn source_commit(repo: &Path) -> String {
    let git = |args: &[&str]| {
        Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            // A status that refreshed the index would change what this script reruns on.
            .env("GIT_OPTIONAL_LOCKS", "0")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    let Some(head) = git(&["rev-parse", "HEAD"]) else {
        return "unknown".to_owned();
    };
    for path in ["HEAD", "index", "packed-refs", "refs/heads"] {
        if let Some(at) = git(&["rev-parse", "--path-format=absolute", "--git-path", path]) {
            println!("cargo:rerun-if-changed={at}");
        }
    }
    println!("cargo:rerun-if-changed={}", repo.join("crates").display());
    match git(&[
        "status",
        "--porcelain",
        "--untracked-files=no",
        "--",
        "crates",
        "Cargo.toml",
        "Cargo.lock",
    ]) {
        Some(changes) if changes.is_empty() => head,
        Some(_) => format!("{head}-dirty"),
        None => "unknown".to_owned(),
    }
}

fn main() {
    let manifest =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"));
    let tokens = manifest.join("../../assets/theme/vox-tokens.json");
    println!("cargo:rerun-if-changed={}", tokens.display());
    let parsed = match vox_theme::load(&tokens) {
        Ok(t) => t,
        Err(e) => panic!("the token file cannot be read: {e}"),
    };
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR"))
        .join("theme_tokens.rs");
    std::fs::write(&out, vox_theme::rust_source(&parsed))
        .expect("cannot write the generated tokens");
    println!(
        "cargo:rustc-env=VOX_BUILD_COMMIT={}",
        source_commit(&manifest.join("../.."))
    );
}
