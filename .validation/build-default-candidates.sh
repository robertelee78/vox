#!/usr/bin/env bash
# Disposable validation branch only. Two real default-feature sources; never publish.
set -euo pipefail
[[ $# -eq 1 && ( $1 == build || $1 == sign ) ]] || { echo 'usage: build-default-candidates.sh build|sign' >&2; exit 2; }
: "${RUNNER_TEMP:?}" "${EXPECTED_SHA:?}" "${NEXT_SOURCE_SHA:?}" "${MACOSX_DEPLOYMENT_TARGET:?}"
[[ $EXPECTED_SHA =~ ^[0-9a-f]{40}$ && $NEXT_SOURCE_SHA =~ ^[0-9a-f]{40}$ && $(git rev-parse HEAD) == "$EXPECTED_SHA" ]] || { echo 'APPARATUS: selected immutable source differs' >&2; exit 1; }
git cat-file -e "$NEXT_SOURCE_SHA^{commit}"
base=46370dff37850893a881122c111d4b86dc0c3374
[[ $NEXT_SOURCE_SHA == 208d7a127e48c9bc2f4c83be1bef556d585f21d4 ]] || { echo 'APPARATUS: forward fixture is not the explicitly approved immutable source' >&2; exit 1; }
[[ $(git rev-parse "$NEXT_SOURCE_SHA^") == "$base" ]] || { echo 'APPARATUS: fixtures do not share the selected product base' >&2; exit 1; }
[[ $(git diff --name-only "$base" "$EXPECTED_SHA" | LC_ALL=C sort) == $'.github/workflows/release.yml\n.validation/build-default-candidates.sh\n.validation/candidate-recovery.py\n.validation/restore-default-builds.py' ]] || { echo 'APPARATUS: validation branch changes product source' >&2; exit 1; }
[[ $(git diff --name-only "$base" "$NEXT_SOURCE_SHA" | LC_ALL=C sort) == $'Cargo.lock\nCargo.toml' ]] || { echo 'APPARATUS: forward fixture changes more than version files' >&2; exit 1; }
BASE_SOURCE_SHA="$base" NEXT_SOURCE_SHA="$NEXT_SOURCE_SHA" python3 - <<'PY'
import os, subprocess
base, newer = os.environ["BASE_SOURCE_SHA"], os.environ["NEXT_SOURCE_SHA"]
def blob(sha, path):
    return subprocess.check_output(["git", "show", f"{sha}:{path}"])
manifest = blob(base, "Cargo.toml")
old = b'[workspace.package]\nversion = "0.4.37"'
if manifest.count(old) != 1 or blob(newer, "Cargo.toml") != manifest.replace(old, b'[workspace.package]\nversion = "0.4.38"', 1):
    raise SystemExit("APPARATUS: forward workspace manifest is not the exact version-only fixture")
lock = blob(base, "Cargo.lock")
old = b'\nversion = "0.4.37"\n'
if not lock.count(old) or blob(newer, "Cargo.lock") != lock.replace(old, b'\nversion = "0.4.38"\n'):
    raise SystemExit("APPARATUS: forward lockfile is not the exact workspace-version-only fixture")
PY
root="$RUNNER_TEMP/vox-candidates"
triple=aarch64-apple-darwin
if [[ $1 == build ]]; then
  [[ ! -e $root ]] || { echo 'APPARATUS: candidate build root exists' >&2; exit 1; }
  mkdir -p "$root/source" "$root/output" "$root/cargo-target" "$root/scratch/data" "$root/scratch/config"
  export CARGO_TARGET_DIR="$root/cargo-target" VOX_DATA_DIR="$root/scratch/data" VOX_CONFIG_DIR="$root/scratch/config"
  for variant in normal forward-default; do
    source_sha="$base"; version=0.4.37
    if [[ $variant == forward-default ]]; then source_sha="$NEXT_SOURCE_SHA"; version=0.4.38; fi
    src="$root/source/$variant"; out="$root/output/$variant"
    mkdir -p "$src" "$out"
    git archive "$source_sha" | tar -x -C "$src"
    ln -s "$CARGO_TARGET_DIR" "$src/target"
    (
      cd "$src"
      actual=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
      [[ $actual == "$version" ]] || { echo "APPARATUS: $variant source version is $actual" >&2; exit 1; }
      cargo build --locked --release --bin vox
      strip target/release/vox
      target/release/vox --version > "$out/compiled-version.txt"
      [[ $(cat "$out/compiled-version.txt") == "vox $version" ]] || { echo 'APPARATUS: compiled version mismatch' >&2; exit 1; }
      scripts/build-macos-app.sh "$root/build/$variant" > "$out/app-build-path.txt"
    )
    source_tree=$(git rev-parse "$source_sha^{tree}")
    jq -nS --arg source_sha "$source_sha" --arg source_tree "$source_tree" --arg product_base_sha "$base" --arg workflow_sha "$EXPECTED_SHA" --arg version "$version" --arg variant "$variant" \
      '{base_source_sha:$source_sha,source_tree:$source_tree,product_base_sha:$product_base_sha,build_workflow_sha:$workflow_sha,version:$version,features:"default",variant:$variant,shipping:false,published:false}' > "$out/source.json"
    # These exact default build outputs are recovery inputs, never installable artifacts.
    raw="$root/raw/$variant"
    mkdir -p "$raw"
    cp "$out/source.json" "$raw/source.json"
    cp "$src/target/release/vox" "$raw/unsigned-vox-aarch64-apple-darwin"
    /usr/bin/ditto -c -k --keepParent "$(cat "$out/app-build-path.txt")" "$raw/unsigned-Vox.app.zip"
    jq -nS --arg cli_sha "$(shasum -a 256 "$raw/unsigned-vox-aarch64-apple-darwin" | awk '{print $1}')" \
      --arg app_sha "$(shasum -a 256 "$raw/unsigned-Vox.app.zip" | awk '{print $1}')" \
      '{kind:"vox.nonshipping.raw-build-recovery",install_eligible:false,unsigned_cli_sha256:$cli_sha,raw_app_archive_sha256:$app_sha,note:"Recovery inputs only: not Developer-ID signed/Accepted/stapled release outputs."}' > "$raw/ineligible.json"
  done
  exit 0
fi
: "${APPLE_CODESIGN_IDENTIFIER:?}"
[[ -d $root/source && -d $root/output ]] || { echo 'APPARATUS: build outputs missing' >&2; exit 1; }
recovery_helper="$PWD/.validation/candidate-recovery.py"
for variant in normal forward-default; do
  src="$root/source/$variant"; out="$root/output/$variant"
  version=0.4.37
  if [[ $variant == forward-default ]]; then version=0.4.38; fi
  signers="$root/signers/$variant"
  python3 "$recovery_helper" instrument "$src" "$signers"
  (
    cd "$src"
    bash "$signers/sign_notarize_release.sh" "$root/raw/$variant/unsigned-vox-$triple" "$out/cli" "$version" "$triple" "$APPLE_CODESIGN_IDENTIFIER" "$MACOSX_DEPLOYMENT_TARGET"
    app=$(cat "$out/app-build-path.txt")
    scripts/assemble-macos-app.sh "$app" "$out/cli/vox-$triple" "$root/assembled/$variant/Vox.app" "$version" "$MACOSX_DEPLOYMENT_TARGET"
    bash "$signers/sign_notarize_app.sh" "$root/assembled/$variant/Vox.app" "$out/app" "$version" "$triple" us.vox.app "$APPLE_CODESIGN_IDENTIFIER" "$MACOSX_DEPLOYMENT_TARGET"
  )
  rm "$out/app-build-path.txt"
  (cd "$out" && shasum -a 256 "cli/vox-$triple" "app/Vox-$version-$triple.zip" > SHA256SUMS)
done
