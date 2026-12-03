#!/bin/sh
# Vox Lucis installer — ADR-015 §"Install and update".
#
#   curl -fsSL https://raw.githubusercontent.com/robertelee78/vox/main/install.sh | sh
#
# Installs the latest `vox` release for this machine into ~/.local/bin (override with
# VOX_INSTALL_DIR). On macOS it installs Vox.app instead, to /Applications when that is writable
# and ~/Applications otherwise (VOX_APPLICATIONS_DIR overrides /Applications), and makes
# ~/.local/bin/vox a link to the vox inside it: the CLI, the daemon and the app are one binary of
# one version (ADR-014 M-28). macOS needs Apple Silicon and macOS 13 or later (M-26a).
# On Linux, Vox needs glibc 2.28 or newer: Ubuntu 20.04, Debian 10, RHEL 8,
# and everything newer. On an older system the installer says so and installs nothing; where it
# can tell before downloading, it downloads nothing.
# Fetches the per-target release record through GitHub's releases/latest/download redirect,
# downloads the binary from that exact release, verifies size and SHA-256, installs it
# atomically, then runs `vox shell-setup` so PATH and tab completion work in your next
# shell (one marker-delimited block at the end of your rc; VOX_NO_SHELL_SETUP=1 skips it).
#
# GitHub only: no vanity domain, no package manager, no account, no token.
#
# POSIX sh only (no bashisms) so it runs under dash, macOS sh, and busybox.
set -eu

REPO="robertelee78/vox"
# ADR-015: every macOS release is signed by this team under this identifier, and notarized.
# Pinned HERE rather than read from the record: a first install has no previously-trusted vox to
# compare against, so the expectation has to live in the installer. (`vox update` does not need
# this — it requires the candidate to carry the same Developer ID as the binary it replaces.)
APPLE_TEAM_ID="3T2D2YNTVW"
APPLE_IDENTIFIER="us.vox.cli"
APPLE_APP_IDENTIFIER="us.vox.app"
LINUX_GLIBC_FLOOR=2.28
LINUX_SYSTEMS="glibc $LINUX_GLIBC_FLOOR or newer (Ubuntu 20.04, Debian 10, RHEL 8 and newer)"
# VOX_RELEASE_BASE exists for the installer's own end-to-end test against a local
# stand-in server; the origin check below still applies to redirects from it.
BASE="${VOX_RELEASE_BASE:-https://github.com/${REPO}/releases}"
INSTALL_DIR="${VOX_INSTALL_DIR:-$HOME/.local/bin}"
CHANNEL="${VOX_CHANNEL:-stable}"
MARKER=".vox-standalone.json"
SYSTEM_APPS="${VOX_APPLICATIONS_DIR:-/Applications}"
# The CLI is a link into the bundle, made in INSTALL_DIR: a relative path would resolve against
# INSTALL_DIR and dangle, so both must be absolute.
case "$SYSTEM_APPS" in /*) ;; *) printf 'vox install: VOX_APPLICATIONS_DIR must be an absolute path, not %s\n' "$SYSTEM_APPS" >&2; exit 1 ;; esac
case "$INSTALL_DIR" in /*) ;; *) printf 'vox install: VOX_INSTALL_DIR must be an absolute path, not %s\n' "$INSTALL_DIR" >&2; exit 1 ;; esac
# TLS is mandatory except against an explicit loopback test base.
case "$BASE" in
  https://*) CURL_PROTO="--proto =https --proto-redir =https --tlsv1.2" ;;
  http://127.0.0.1:*|http://localhost:*) CURL_PROTO="--proto =http" ;;
  *) printf 'vox install: VOX_RELEASE_BASE must be https:// (or a loopback http:// test server)\n' >&2; exit 1 ;;
esac

say()  { printf '%s\n' "$*"; }
fail() { printf 'vox install: %s\n' "$*" >&2; exit 1; }

# --- target triple -----------------------------------------------------------------
os=$(uname -s) ; arch=$(uname -m)
case "$os" in
  Darwin) os_t="apple-darwin" ;;
  Linux)  os_t="unknown-linux-gnu" ;;
  *)      fail "unsupported OS: $os (vox ships macOS and Linux)" ;;
esac
# On macOS, only Apple Silicon on macOS 13 or later, and said before anything is downloaded
# (ADR-014 M-26a). A shell under Rosetta reports x86_64 on an Apple Silicon Mac; that Mac is
# supported, so the hardware is asked rather than the shell.
if [ "$os" = Darwin ]; then
  if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  macos=$(sw_vers -productVersion 2>/dev/null || true)
  major=${macos%%.*}
  case "$major" in ''|*[!0-9]*) major=0 ;; esac
  if [ "$arch" != arm64 ]; then
    fail "this Mac is not supported: Vox needs a Mac with Apple Silicon and macOS 13 or later, and this is an Intel Mac. Nothing was downloaded or installed."
  fi
  if [ "$major" -lt 13 ]; then
    fail "this Mac is not supported: Vox needs a Mac with Apple Silicon and macOS 13 or later, and this one runs macOS ${macos:-of an unknown version}. Nothing was downloaded or installed."
  fi
fi
case "$arch" in
  arm64|aarch64) arch_t="aarch64" ;;
  x86_64|amd64)  arch_t="x86_64" ;;
  *)             fail "unsupported architecture: $arch" ;;
esac
TARGET="${arch_t}-${os_t}"
case "$TARGET" in
  aarch64-unknown-linux-gnu) fail "there is no aarch64 Linux release yet; build from source: cargo build --release" ;;
esac
ASSET="vox-${TARGET}"
RECORD="${CHANNEL}-${TARGET}.json"
APP_RECORD="app-${CHANNEL}-${TARGET}.json"

# Numeric components, padded with zeros: 2.28 is newer than 2.2.5.
version_above() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    n=split(a,x,"."); m=split(b,y,".");
    for(i=1;i<=n || i<=m;i++) {
      if(x[i]+0 > y[i]+0) exit 0;
      if(x[i]+0 < y[i]+0) exit 1;
    }
    exit 1;
  }'
}
system_glibc=
if [ "$os" = Linux ]; then
  libc=$(getconf GNU_LIBC_VERSION 2>/dev/null || true)
  system_glibc=$(printf '%s\n' "$libc" | sed -n 's/^glibc \([0-9][0-9]*\.[0-9][0-9]*\)$/\1/p')
  if [ -n "$system_glibc" ] && version_above "$LINUX_GLIBC_FLOOR" "$system_glibc"; then
    fail "this Linux is not supported: Vox needs $LINUX_SYSTEMS, and this system has glibc $system_glibc. Nothing was downloaded or installed."
  fi
fi

# --- tools --------------------------------------------------------------------------
command -v curl >/dev/null 2>&1 || fail "curl is required"
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "need sha256sum or shasum to verify the download"
fi
have_timeout=0
if [ "$os" = Linux ]; then
  if timeout --kill-after=1 5 true >/dev/null 2>&1; then
    have_timeout=1
  else
    say "vox install: this system has no GNU timeout; the check of the downloaded vox is not time-limited."
  fi
fi

# --- release record ------------------------------------------------------------------
# One small JSON per target on every release: {"kind","schema_version","package","channel",
# "target","version","size","sha256"}. `latest/download` 302s to the newest release's copy,
# so this one line is the whole "what is current" lookup.
#
# `-f` is not optional: without it a 404 exits 0 and writes the body ("Not Found") into the
# output file, which would then be read as the release record.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/vox-install.XXXXXX")
# Scratch belongs only to this invocation; updater recovery belongs to the target engine.
candidate=
previous_partial=
trap 'rm -rf "$tmp"; [ -z "$candidate" ] || rm -f "$candidate"; [ -z "$previous_partial" ] || rm -f "$previous_partial"' EXIT
trap 'exit 130' INT TERM HUP
curl -fsSL $CURL_PROTO --max-filesize 4096 \
  -o "$tmp/record.json" "${BASE}/latest/download/${RECORD}" \
  || fail "could not fetch release record ${RECORD} (no ${CHANNEL} release for ${TARGET} yet?)"

# Minimal field extraction without jq: every value is a simple scalar.
field() { sed -n "s/.*\"$1\":[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" "${2:-$tmp/record.json}" | head -1; }
kind=$(field kind); schema=$(field schema_version); pkg=$(field package)
rchannel=$(field channel); rtarget=$(field target)
version=$(field version); size=$(field size); sha256=$(field sha256)
[ "$kind" = "vox.standalone-release" ] && [ "$schema" = "1" ] && [ "$pkg" = "vox" ] \
  && [ "$rchannel" = "$CHANNEL" ] && [ "$rtarget" = "$TARGET" ] \
  || fail "release record identity mismatch (kind=$kind schema=$schema package=$pkg channel=$rchannel target=$rtarget)"
[ -n "$version" ] && [ -n "$size" ] && [ -n "$sha256" ] || fail "release record incomplete"
say "vox ${version} for ${TARGET}"

# --- download, pinned and confined to GitHub --------------------------------------------
# Pinned to the exact release the record came from — not `latest`, which could move between
# the two requests — and refused if the download leaves GitHub's origins.
fetch_asset() { # <asset name> <size> <sha256> <output>
  url="${BASE}/download/v${version}/$1"
  curl -fsSL $CURL_PROTO --max-filesize "$2" \
    -w '%{url_effective}\n' -o "$4" "$url" >"$tmp/final_url" \
    || fail "download failed: $url"
  final=$(cat "$tmp/final_url")
  case "$final" in
    https://github.com/*|https://release-assets.githubusercontent.com/*|https://objects.githubusercontent.com/*) ;;
    "$BASE"/*) ;;  # the configured base itself (test stand-in)
    *) fail "download redirected off GitHub: $final" ;;
  esac
  got_size=$(wc -c <"$4" | tr -d ' ')
  [ "$got_size" = "$2" ] || fail "size mismatch: expected $2, got $got_size"
  got_sha=$(sha "$4")
  [ "$got_sha" = "$3" ] || fail "sha256 mismatch: expected $3, got $got_sha"
}

# Every Linux --version has the same clean environment, output capture and bound.
run_check() { # <path> [expected version]
  run_status=0
  if [ "$have_timeout" = 1 ]; then
    env -i PATH="$PATH" HOME="$HOME" VOX_DATA_DIR="${VOX_DATA_DIR:-}" VOX_CONFIG_DIR="${VOX_CONFIG_DIR:-}" \
      timeout --kill-after=2 20 "$1" --version </dev/null >"$tmp/run-out" 2>"$tmp/run-err" || run_status=$?
  else
    env -i PATH="$PATH" HOME="$HOME" VOX_DATA_DIR="${VOX_DATA_DIR:-}" VOX_CONFIG_DIR="${VOX_CONFIG_DIR:-}" \
      "$1" --version </dev/null >"$tmp/run-out" 2>"$tmp/run-err" || run_status=$?
  fi
  run_output=$(cat "$tmp/run-out")
  run_verdict="did not run"
  case "$run_status" in
    124|137) run_verdict="did not answer" ;;
    126|127) run_verdict="could not start" ;;
    0)
      if [ -n "${2:-}" ]; then
        expected="vox $2"
      else
        case "$run_output" in
          "vox "?*)
            case "${run_output#vox }" in *[![:graph:]]*) return 1 ;; esac
            expected=$run_output ;;
          *) return 1 ;;
        esac
      fi
      # Compared here in the shell: a minimal RHEL-family system has no `cmp`, and with it
      # missing a vox that ran was reported as one that did not (seen on AlmaLinux 8).
      if [ "$run_output" = "$expected" ]; then run_verdict=ran; return 0; fi ;;
  esac
  return 1
}

explain_not_running() {
  if [ "$run_verdict" = "did not answer" ]; then
    printf 'vox install: vox %s did not answer `--version` within 20 seconds and was stopped. Before that it said:\n' "$version" >&2
  else
    printf 'vox install: vox %s did not run on this machine. It said:\n' "$version" >&2
  fi
  if [ -s "$tmp/run-err" ]; then
    head -n 20 "$tmp/run-err" | sed 's/^/  /' >&2
  elif [ -s "$tmp/run-out" ]; then
    printf '  it printed: ' >&2
    head -c 256 "$tmp/run-out" >&2
    printf '\n' >&2
  else
    printf '  (nothing)\n' >&2
  fi
  need=
  for name in $(sed -n "s/.*version \`GLIBC_\([0-9][0-9.]*\)' not found.*/\1/p" "$tmp/run-err"); do
    case "$name" in *.|*..*) continue ;; esac
    if [ -z "$need" ] || version_above "$name" "$need"; then need=$name; fi
  done
  if [ -n "$need" ]; then
    if [ -n "$system_glibc" ]; then
      system="and this system has glibc $system_glibc"
    else
      system="and this system's glibc version could not be read"
    fi
    if version_above "$need" "$LINUX_GLIBC_FLOOR"; then
      reason="a release that needs more than that is a defect in Vox, not in this machine: please report it."
    else
      reason="this system is older than that."
    fi
    printf 'vox install: this build needs glibc %s %s. Vox supports %s; %s\n' "$need" "$system" "$LINUX_SYSTEMS" "$reason" >&2
  elif [ "$run_verdict" != "did not answer" ] && [ ! -e /lib64/ld-linux-x86-64.so.2 ]; then
    # Whatever the failed start looked like (a shell's 127, or an emulator's own words and
    # status when an x86_64 container runs on another processor): without its loader this
    # build cannot start, and that is the cause to name.
    printf 'vox install: the program loader this build needs, /lib64/ld-linux-x86-64.so.2, is not on this system. Vox supports %s.\n' "$LINUX_SYSTEMS" >&2
  elif [ "$run_verdict" = "did not answer" ]; then
    printf 'vox install: a vox that does not answer `--version` is not installed. Vox supports %s; if this system is one of those, this is a defect in Vox: please report it with the lines above.\n' "$LINUX_SYSTEMS" >&2
  else
    printf 'vox install: the cause is not one this installer can name. Vox supports %s; if this system is one of those, this is a defect in Vox: please report it with the lines above.\n' "$LINUX_SYSTEMS" >&2
  fi
  if [ -e "$INSTALL_DIR/vox" ]; then
    if run_check "$INSTALL_DIR/vox"; then
      printf 'vox install: nothing was changed: %s/vox is still %s.\n' "$INSTALL_DIR" "$run_output" >&2
    else
      printf 'vox install: nothing was changed: %s/vox is still the vox that was there.\n' "$INSTALL_DIR" >&2
    fi
  else
    printf 'vox install: nothing was installed.\n' >&2
  fi
}

# --- Apple Developer ID + notarization (macOS) -------------------------------------------
# The bytes must carry a valid Developer ID signature from our team, under our identifier, with
# the hardened runtime — and Apple must confirm the notarization ticket online. None of this is
# optional, and none of it is read from the release record: the record is served by the same
# origin as the binary, so trusting it to describe its own signer would be circular.
# Against the loopback test base the bytes are a fixture, not a release, so the gate is
# meaningless there and is skipped. `VOX_PROOF_APPLE_VERIFY=1` turns it back on, which is how
# the proof measures that it refuses unsigned bytes — an override that can only ever *enable* a
# check is safe by construction.
apple_verify=0
[ "$os" = Darwin ] && case "$BASE" in https://*) apple_verify=1 ;; esac
[ "$os" = Darwin ] && [ -n "${VOX_PROOF_APPLE_VERIFY:-}" ] && apple_verify=1

apple_signed() { # <path> <identifier> <what>
  /usr/bin/codesign --verify --strict --deep --all-architectures "$1" 2>/dev/null \
    || fail "$3: Apple code-signature verification failed"
  info=$(/usr/bin/codesign --display --verbose=4 "$1" 2>&1)
  printf '%s\n' "$info" | grep -qx "TeamIdentifier=$APPLE_TEAM_ID" \
    || fail "$3 is not signed by team $APPLE_TEAM_ID"
  printf '%s\n' "$info" | grep -qx "Identifier=$2" \
    || fail "$3 is not signed as $2"
  printf '%s\n' "$info" | grep -q "^Authority=Developer ID Application: .* ($APPLE_TEAM_ID)$" \
    || fail "$3 is not signed with a Developer ID Application certificate"
  printf '%s\n' "$info" | grep -q '^CodeDirectory .*flags=0x[0-9a-f]*(runtime' \
    || fail "$3's signature lacks the hardened runtime"
  /usr/bin/codesign --verify --strict --deep --all-architectures --check-notarization \
    --test-requirement '=notarized' "$1" 2>/dev/null \
    || fail "Apple did not confirm $3's notarization ticket (is this machine online?)"
}

if [ "$os" = Darwin ]; then
  # --- Vox.app (macOS) ---------------------------------------------------------------------
  # Its own record, from the same release as vox's: the two are one version or neither installs.
  curl -fsSL $CURL_PROTO --max-filesize 4096 \
    -o "$tmp/app-record.json" "${BASE}/download/v${version}/${APP_RECORD}" \
    || fail "could not fetch release record ${APP_RECORD} (no ${CHANNEL} release of Vox.app for ${TARGET} yet?)"
  a_kind=$(field kind "$tmp/app-record.json"); a_schema=$(field schema_version "$tmp/app-record.json")
  a_pkg=$(field package "$tmp/app-record.json"); a_channel=$(field channel "$tmp/app-record.json")
  a_target=$(field target "$tmp/app-record.json"); a_version=$(field version "$tmp/app-record.json")
  a_size=$(field size "$tmp/app-record.json"); a_sha256=$(field sha256 "$tmp/app-record.json")
  [ "$a_kind" = "vox.app-release" ] && [ "$a_schema" = "1" ] && [ "$a_pkg" = "Vox.app" ] \
    && [ "$a_channel" = "$CHANNEL" ] && [ "$a_target" = "$TARGET" ] \
    || fail "app release record identity mismatch (kind=$a_kind schema=$a_schema package=$a_pkg channel=$a_channel target=$a_target)"
  [ -n "$a_size" ] && [ -n "$a_sha256" ] || fail "app release record incomplete"
  [ "$a_version" = "$version" ] \
    || fail "the release offers vox $version but Vox.app ${a_version:-of no version}; they install together or not at all"

  # Where the app goes, and what is already there, are settled before anything is downloaded.
  if [ -d "$SYSTEM_APPS" ] && [ -w "$SYSTEM_APPS" ]; then
    APPS="$SYSTEM_APPS"
  else
    APPS="$HOME/Applications"
  fi
  if [ -e "$APPS/Vox.app" ] && [ ! -e "$APPS/$MARKER" ]; then
    fail "$APPS/Vox.app exists without this installer's ownership record; it was preserved"
  fi
  if [ -e "$INSTALL_DIR/vox" ] && [ ! -e "$INSTALL_DIR/$MARKER" ]; then
    case "$(readlink "$INSTALL_DIR/vox" 2>/dev/null || true)" in
      */Vox.app/Contents/Helpers/vox) ;;  # a link this installer made
      *) fail "$INSTALL_DIR/vox exists without this installer's ownership record; it was preserved" ;;
    esac
  fi

  APP_ZIP="Vox-${version}-${TARGET}.zip"
  fetch_asset "$APP_ZIP" "$a_size" "$a_sha256" "$tmp/$APP_ZIP"
  mkdir "$tmp/app"
  /usr/bin/ditto -x -k "$tmp/$APP_ZIP" "$tmp/app" || fail "$APP_ZIP did not unpack"
  [ "$(ls -A "$tmp/app")" = Vox.app ] && [ -d "$tmp/app/Vox.app" ] \
    || fail "$APP_ZIP does not hold exactly Vox.app"
  new_app="$tmp/app/Vox.app"
  helper="$new_app/Contents/Helpers/vox"
  [ -f "$helper" ] || fail "Vox.app carries no Contents/Helpers/vox"
  # One binary of one version: the vox inside is the vox this release published.
  [ "$(wc -c <"$helper" | tr -d ' ')" = "$size" ] && [ "$(sha "$helper")" = "$sha256" ] \
    || fail "the vox inside Vox.app is not the vox ${version} the release record names"
  app_version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' \
    "$new_app/Contents/Info.plist" 2>/dev/null || true)
  [ "$app_version" = "$version" ] \
    || fail "Vox.app says it is version ${app_version:-unknown}, not $version"
  if [ "$apple_verify" = 1 ]; then
    apple_signed "$new_app" "$APPLE_APP_IDENTIFIER" "Vox.app"
    apple_signed "$helper" "$APPLE_IDENTIFIER" "Vox.app's vox"
    say "verified: Vox.app and its vox, Developer ID $APPLE_TEAM_ID, notarized"
  fi
  # It runs, and says its version, before anything already installed is touched.
  ran=$("$helper" --version 2>/dev/null || true)
  [ "$ran" = "vox $version" ] \
    || fail "the vox inside Vox.app reports ${ran:-nothing}, not vox $version; nothing was installed"

  # Owned reinstalls use the same verified target engine as `vox update`. The shell must never
  # recover or remove the updater's journal, archives or displaced bundles.
  mkdir -p "$APPS" "$INSTALL_DIR"
  # Keep pathname bytes, including a trailing newline, while resolving the parent directory.
  APPS=$(CDPATH= cd "$APPS" && pwd -P && printf x) || fail "cannot resolve applications directory"
  APPS=${APPS%?}
  APPS=${APPS%?}
  tmp=$(CDPATH= cd "$tmp" && pwd -P) || fail "cannot resolve private download directory"
  chmod 0600 "$tmp/$APP_ZIP"

  link_cli() {
    if [ -L "$INSTALL_DIR/vox" ] \
      && [ "$(readlink "$INSTALL_DIR/vox")" = "$APPS/Vox.app/Contents/Helpers/vox" ]; then
      return
    fi
    if { [ -e "$INSTALL_DIR/vox" ] || [ -L "$INSTALL_DIR/vox" ]; } \
      && [ ! -f "$INSTALL_DIR/$MARKER" ]; then
      fail "$INSTALL_DIR/vox belongs to another installation; it was preserved"
    fi
    link=$(mktemp "$INSTALL_DIR/.vox-link.XXXXXX") || fail "cannot stage the CLI link"
    rm "$link"
    ln -s "$APPS/Vox.app/Contents/Helpers/vox" "$link" || fail "cannot create the CLI link"
    mv -f "$link" "$INSTALL_DIR/vox" || fail "cannot publish the CLI link"
  }

  if [ -e "$APPS/Vox.app" ] || [ -L "$APPS/Vox.app" ]; then
    [ -d "$APPS/Vox.app" ] && [ ! -L "$APPS/Vox.app" ] \
      || fail "$APPS/Vox.app is not an owned regular bundle directory"
    # The archive request is supported starting with 0.4.14. Refuse older downloaded engines
    # before even changing the CLI link; their strict old request parser is not a fallback.
    protocol_major=${version%%.*}
    protocol_tail=${version#*.}
    protocol_minor=${protocol_tail%%.*}
    protocol_patch=${protocol_tail#*.}
    protocol_patch=${protocol_patch%%[-+]*}
    if [ "$protocol_major" -eq 0 ] && {
      [ "$protocol_minor" -lt 4 ] || {
        [ "$protocol_minor" -eq 4 ] && [ "$protocol_patch" -lt 14 ]
      }
    }; then
      fail "vox $version predates the owned-installer archive protocol; the installation was preserved"
    fi
    # Establish the CLI path before the engine starts its transaction, not after it reports
    # completion. The link keeps naming the same installed path across atomic bundle exchange.
    link_cli
    cp "$helper" "$tmp/vox"
    chmod 0500 "$tmp/vox"
    byte_array() {
      # od emits decimal octets, so shell word splitting cannot reinterpret pathname bytes.
      set -- $(printf '%s' "$1" | od -An -v -tu1)
      separator=
      for byte do
        printf '%s%s' "$separator" "$byte"
        separator=,
      done
    }
    (
      umask 077
      {
        printf '{"installed_exe":['
        byte_array "$APPS/Vox.app/Contents/Helpers/vox"
        printf '],"record":'
        cat "$tmp/record.json"
        printf ',"app_archive":['
        byte_array "$tmp/$APP_ZIP"
        printf ']}\n'
      } >"$tmp/request.json"
    )
    # An older engine rejects the unknown archive field before installation mutation. Do not
    # fall back to the shell writer or an installed older updater after a refusal.
    "$tmp/vox" update-apply "$tmp/request.json"
    exit 0
  fi

  # A first install creates only a new bundle. Recheck under the shared lock; recovery authority
  # or unknown leftovers belong to the engine, never to shell cleanup.
  cat >"$tmp/initial.sh" <<'INITIAL'
set -eu
umask 077
APPS=$1 NEW=$2 MARKER=$3 CHANNEL=$4
fail() { printf 'vox install: %s\n' "$*" >&2; exit 1; }
[ ! -e "$APPS/Vox.app" ] && [ ! -L "$APPS/Vox.app" ] \
  || fail "Vox.app appeared during installation; its existing installation was preserved"
for retained in "$APPS"/.Vox.app*; do
  if [ -e "$retained" ] || [ -L "$retained" ]; then
    fail "retained updater state exists at $retained; the shell will not change it"
  fi
done
stage=$(mktemp -d "$APPS/.vox-install.XXXXXX") || fail "cannot create private installation staging"
trap 'rm -rf "$stage"' EXIT
trap 'exit 130' INT TERM
/usr/bin/ditto "$NEW" "$stage/Vox.app" || fail "cannot stage Vox.app"
printf '{"kind":"vox.install-channel","schema_version":1,"package":"vox","channel":"%s"}\n' \
  "$CHANNEL" >"$stage/marker"
if [ -e "$APPS/$MARKER" ] || [ -L "$APPS/$MARKER" ]; then
  [ -f "$APPS/$MARKER" ] && [ ! -L "$APPS/$MARKER" ] \
    && cmp -s "$stage/marker" "$APPS/$MARKER" \
    || fail "existing installation marker is not the selected channel; it was preserved"
else
  mv -n "$stage/marker" "$APPS/$MARKER" || fail "cannot publish the installation marker"
  [ ! -e "$stage/marker" ] || fail "installation marker appeared concurrently; it was preserved"
fi
mv -n "$stage/Vox.app" "$APPS" || fail "cannot publish the initial Vox.app"
[ ! -e "$stage/Vox.app" ] || fail "Vox.app appeared concurrently; its installation was preserved"
INITIAL
  rc=0
  /usr/bin/lockf -k -t 0 "$APPS/.vox-standalone.lock" /bin/sh "$tmp/initial.sh" \
    "$APPS" "$new_app" "$MARKER" "$CHANNEL" || rc=$?
  [ "$rc" = 0 ] || {
    [ "$rc" = 75 ] && fail "another install or a \`vox update\` is changing $APPS/Vox.app now"
    exit "$rc"
  }
  link_cli
  installed=$("$INSTALL_DIR/vox" --version 2>/dev/null || true)
  [ "$installed" = "vox $version" ] \
    || fail "$INSTALL_DIR/vox reports ${installed:-nothing}, not vox $version"
else
  # --- vox (Linux) -------------------------------------------------------------------------
  fetch_asset "$ASSET" "$size" "$sha256" "$tmp/$ASSET"
  chmod 0755 "$tmp/$ASSET"

  # --- install (atomic) ------------------------------------------------------------------
  mkdir -p "$INSTALL_DIR"
  if [ -e "$INSTALL_DIR/vox" ] && [ ! -e "$INSTALL_DIR/$MARKER" ]; then
    fail "$INSTALL_DIR/vox exists but was not installed by this installer; remove it or set VOX_INSTALL_DIR"
  fi
  # Each invocation checks and publishes its own file on the destination filesystem.
  candidate=$(mktemp "$INSTALL_DIR/.vox-candidate.$$.XXXXXX")
  cp "$tmp/$ASSET" "$candidate"
  chmod 0755 "$candidate"
  if ! run_check "$candidate" "$version"; then
    explain_not_running
    rm -f "$candidate"
    exit 1
  fi
  if [ -e "$INSTALL_DIR/vox" ]; then
    previous_partial=$(mktemp "$INSTALL_DIR/.vox-previous.$$.XXXXXX")
    cp -p "$INSTALL_DIR/vox" "$previous_partial"
    mv -f "$previous_partial" "$INSTALL_DIR/.vox-previous"
  fi
  # The marker says "this install is ours" and names the channel `vox update` resolves the next
  # release on. Strict schema-1 JSON, the same shape the binary parses with deny_unknown_fields.
  printf '{"kind":"vox.install-channel","schema_version":1,"package":"vox","channel":"%s"}\n' \
    "$CHANNEL" >"$INSTALL_DIR/$MARKER"
  mv -f "$candidate" "$INSTALL_DIR/vox"

  if ! run_check "$INSTALL_DIR/vox" "$version"; then
    head -n 20 "$tmp/run-err" >&2
    fail "the installed binary did not run; see its output above"
  fi
  installed=$run_output
  say "installed: $INSTALL_DIR/vox ($installed)"

  # A killed installer cannot run its trap. Keep every live owner's partial.
  for partial in "$INSTALL_DIR/.vox-candidate.partial" \
    "$INSTALL_DIR"/.vox-candidate.*.* "$INSTALL_DIR"/.vox-previous.*.*; do
    [ -f "$partial" ] || continue
    if [ "$partial" != "$INSTALL_DIR/.vox-candidate.partial" ]; then
      owner=${partial##*/.vox-}
      owner=${owner#*.}
      owner=${owner%%.*}
      case "$owner" in ''|*[!0-9]*) continue ;; esac
      [ "$owner" != "$$" ] || continue
      if kill -0 "$owner" 2>/dev/null; then continue; fi
    fi
    rm -f "$partial" || say "warning: leftover installer partial $partial could not be removed; remove it when this directory is writable"
  done

  # Persist only Vox's receive-buffer setting, and report the kernel's readback.
  sysctl_dir=/etc/sysctl.d
  proc_sys=/proc/sys
  receive_cap=$(cat "$proc_sys/net/core/rmem_max" 2>/dev/null || true)
  case "$receive_cap" in ''|*[!0-9]*) receive_cap=unknown ;; esac
  if [ "$receive_cap" = unknown ] || [ "$receive_cap" -lt 4194304 ]; then
    configured=0
    if [ "$(id -u)" = 0 ] && [ -w "$sysctl_dir" ]; then
      if printf 'net.core.rmem_max = 4194304\n' >"$sysctl_dir/90-vox.conf"; then
        sysctl_ok=1
        sysctl --system || sysctl_ok=0
        receive_cap=$(cat "$proc_sys/net/core/rmem_max" 2>/dev/null || true)
        case "$receive_cap" in ''|*[!0-9]*) receive_cap=unknown ;; esac
        if [ "$sysctl_ok" = 1 ] && [ "$receive_cap" != unknown ] && [ "$receive_cap" -ge 4194304 ]; then
          say "net.core.rmem_max: set to 4194304 in /etc/sysctl.d/90-vox.conf (Vox's UDP receive buffer)"
          configured=1
        fi
      fi
    fi
    if [ "$configured" = 0 ]; then
      [ "$receive_cap" != unknown ] || receive_cap="an unknown number of"
      say "This host caps Vox's UDP receive buffer at $receive_cap bytes; Vox needs 4194304. As root, run:"
      say "  sysctl -w net.core.rmem_max=4194304"
      say "  echo 'net.core.rmem_max = 4194304' > /etc/sysctl.d/90-vox.conf"
    fi
  fi
fi

# --- shell integration (PATH first, then tab completion), and the agent skill pack ----------
# Run through the installed binary so the rc block records the real install path. It appends
# ONE marker-delimited block at the end of your shell's rc — at the end, so it wins the PATH
# race against version managers that prepend their shims earlier in the same file — and writes
# completion scripts into each shell's own autoload directory. Idempotent;
# `vox shell-setup --remove` undoes it exactly; VOX_NO_SHELL_SETUP=1 skips it.
# Then, for every harness here (Claude Code, Codex, OpenCode: its program on PATH, or its
# settings folder), the pack an agent reads goes in that harness's own skills folder, or is
# refreshed there. Idempotent; a file you changed is kept, and said so. VOX_NO_SKILL_INSTALL=1
# skips it. `vox update` runs the same command on the vox it puts in place.
if [ "$os" = Darwin ]; then
  "$INSTALL_DIR/vox" shell-setup </dev/null
  say "installed: $APPS/Vox.app (Vox $version); CLI: $INSTALL_DIR/vox"
else
  "$INSTALL_DIR/vox" shell-setup </dev/null || say "warning: shell setup or the agent skill reported a problem (vox itself is installed)"
  say 'Optional, as your ordinary Linux user: `vox daemon service install` explicitly installs, enables and starts the owned user service (requires a working systemd user manager).'
  say 'Inspect with `vox daemon service status`; `stop` leaves it stopped, and `uninstall` removes only the service, retaining your data. Enrollment never enables lingering.'
fi

say ""
say "also: \`vox\` opens the interactive client, \`vox serve ssh=22\` offers this machine's ssh in a new room, \`vox update\` installs the next release"
say "Next: run \`vox setup\`"
