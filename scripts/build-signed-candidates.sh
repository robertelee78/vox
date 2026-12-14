#!/usr/bin/env bash
# Produce non-published, source-bound macOS candidates using the release signers.
# Invoked in separate uncredentialed build and credentialed signing workflow steps.
set -euo pipefail

[[ $# -eq 1 && ( $1 == build || $1 == sign ) ]] || {
  echo "usage: $0 build|sign" >&2; exit 2; }
: "${RUNNER_TEMP:?}" "${EXPECTED_SHA:?}" "${MACOSX_DEPLOYMENT_TARGET:?}"
[[ $EXPECTED_SHA =~ ^[0-9a-f]{40}$ && $(git rev-parse HEAD) == "$EXPECTED_SHA" ]] || {
  echo 'candidate: checkout differs from the supplied SHA' >&2; exit 1; }
root="$RUNNER_TEMP/vox-candidates"
prior=abfa5ff939a90a50485ff17f66386d36c6159b1c
triple=aarch64-apple-darwin
source_version=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')

if [[ $1 == build ]]; then
  [[ ! -e $root ]] || { echo "candidate: $root already exists" >&2; exit 1; }
  [[ $(git rev-parse 'refs/tags/v0.4.44^{commit}') == "$prior" ]] || {
    echo 'candidate: v0.4.44 does not resolve to its pinned commit' >&2; exit 1; }
  mkdir -p "$root/source" "$root/output" "$root/scratch/data" "$root/scratch/config" "$root/target"
  export VOX_DATA_DIR="$root/scratch/data" VOX_CONFIG_DIR="$root/scratch/config"
  # The old side is the actual public v0.4.44, not a version-only source mutation.
  for variant in normal current-test-knobs; do
    feature=default
    if [[ $variant != normal ]]; then feature=vox-tui/test-knobs; fi
    src="$root/source/$variant"
    out="$root/output/$variant"
    mkdir -p "$src" "$out"
    git archive "$EXPECTED_SHA" | tar -x -C "$src"
    # Cargo fingerprints features; reuse dependency builds, not the mutable final helper.
    ln -s "$root/target" "$src/target"
    (
      cd "$src"
      actual=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
      [[ $actual == "$source_version" ]] || { echo "candidate: $variant workspace version is $actual, expected $source_version" >&2; exit 1; }
      if [[ $feature == default ]]; then
        echo '+ cargo build --locked --release --bin vox'
        cargo build --locked --release --bin vox
      else
        echo '+ cargo build --locked --release --bin vox --features vox-tui/test-knobs'
        cargo build --locked --release --bin vox --features vox-tui/test-knobs
      fi
      strip target/release/vox
      echo '+ target/release/vox --version'
      target/release/vox --version > "$out/compiled-version.txt"
      [[ $(cat "$out/compiled-version.txt") == "vox $source_version" ]] || {
        echo "candidate: compiled $variant version does not match $source_version" >&2; exit 1; }
      cp target/release/vox "$out/unsigned-vox"
      echo '+ scripts/build-macos-app.sh <isolated-derived-data>'
      scripts/build-macos-app.sh "$root/build/$variant" > "$out/app-build-path.txt"
    )
    jq -nS --arg source_sha "$EXPECTED_SHA" --arg public_prior_sha "$prior" \
      --arg version "$source_version" --arg features "$feature" --arg variant "$variant" \
      '{base_source_sha:$source_sha,public_prior_v0_4_44_reference_sha:$public_prior_sha,version:$version,features:$features,variant:$variant,shipping:false,version_delta:null}' \
      > "$out/source.json"
  done
  exit 0
fi

: "${APPLE_CODESIGN_IDENTIFIER:?}"
[[ -d $root/source && -d $root/output ]] || { echo 'candidate: build outputs are missing' >&2; exit 1; }
for variant in normal current-test-knobs; do
  src="$root/source/$variant"
  out="$root/output/$variant"
  (
    cd "$src"
    echo "+ scripts/sign_notarize_release.sh <captured-variant-vox> <cli-output> $source_version $triple <identifier> $MACOSX_DEPLOYMENT_TARGET"
    scripts/sign_notarize_release.sh "$out/unsigned-vox" "$out/cli" "$source_version" "$triple" \
      "$APPLE_CODESIGN_IDENTIFIER" "$MACOSX_DEPLOYMENT_TARGET"
    app=$(cat "$out/app-build-path.txt")
    echo "+ scripts/assemble-macos-app.sh <built-app> <signed-vox> <assembled-app> $source_version $MACOSX_DEPLOYMENT_TARGET"
    scripts/assemble-macos-app.sh "$app" "$out/cli/vox-$triple" \
      "$root/assembled/$variant/Vox.app" "$source_version" "$MACOSX_DEPLOYMENT_TARGET"
    echo "+ scripts/sign_notarize_app.sh <assembled-app> <app-output> $source_version $triple us.vox.app <identifier> $MACOSX_DEPLOYMENT_TARGET"
    scripts/sign_notarize_app.sh "$root/assembled/$variant/Vox.app" "$out/app" "$source_version" "$triple" \
      us.vox.app "$APPLE_CODESIGN_IDENTIFIER" "$MACOSX_DEPLOYMENT_TARGET"
  )
  rm "$out/app-build-path.txt" "$out/unsigned-vox"
  (cd "$out" && shasum -a 256 "cli/vox-$triple" "app/Vox-$source_version-$triple.zip" > SHA256SUMS)
done
