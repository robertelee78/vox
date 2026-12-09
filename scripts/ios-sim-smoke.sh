#!/usr/bin/env bash
# Link the iOS-simulator slice of VoxFFI.xcframework into a small Swift program and run it
# inside an iOS simulator (PRD-001 R31). Run `scripts/build-xcframework.sh` first.
#
# Build a proof-only simulator library, keeping the distributed slice unchanged:
# IPHONEOS_DEPLOYMENT_TARGET=27.0 cargo build -p vox-ffi --features vox-core/test-knobs --lib --release --target aarch64-apple-ios-sim
# Put that library in a scratch copy of the XCFramework and set OUT to the copy.
# Create a scratch daemon room with passphrase "room passphrase", then run:
#   scripts/ios-sim-smoke.sh <simulator udid> <scratch room link> <daemon fingerprint>
# At "IOS fingerprint:", use `vox trust add` at a terminal to trust that fingerprint on
# the scratch daemon, then send `trust` on stdin. After "IOS posted:", read that post
# on the daemon, post "hello from daemon", and send `peer posted` on stdin.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/target/xcframework}"
DEVICE="${1:?APPARATUS: supply an iOS 27 simulator UDID}"
LINK="${2:?APPARATUS: supply a scratch daemon room link}"
PEER="${3:?APPARATUS: supply the scratch daemon fingerprint}"
SLICE="$OUT/VoxFFI.xcframework/ios-arm64-simulator"
BIN="$OUT/ios-smoke"
SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
NEARBY_PORT="$(awk '$1 == "pub" && $2 == "const" && $3 == "PORT:" && $4 == "u16" && $5 == "=" { gsub(/;/, "", $6); print $6 }' "$ROOT/crates/vox-core/src/node/nearby.rs")"
if [[ ! "$NEARBY_PORT" =~ ^[0-9]+$ ]] || (( NEARBY_PORT < 1 || NEARBY_PORT > 65535 )); then
    echo "APPARATUS: cannot read the nearby UDP port from vox-core" >&2
    exit 1
fi
for marker in VOX_TEST_GATEWAY VOX_TEST_UPNP; do
    if ! strings "$SLICE/libvox_ffi.a" | grep -F "$marker" >/dev/null; then
        echo "APPARATUS: simulator slice lacks $marker; build the proof-only test-knobs slice" >&2
        exit 1
    fi
done


xcrun --sdk iphonesimulator swiftc -O \
    -target arm64-apple-ios27.0-simulator -sdk "$SDK" \
    -o "$BIN" \
    "$ROOT/crates/vox-ffi/ios-smoke/main.swift" "$OUT/swift/vox_ffi.swift" \
    -I "$SLICE/Headers" -L "$SLICE" -lvox_ffi \
    -framework Security -framework SystemConfiguration
echo "ios-sim-smoke: linked $BIN for the simulator"

# Boot the device if it is not already; leave it as found otherwise.
state="$(xcrun simctl list devices | grep -F "($DEVICE)" | head -1 || true)"
booted_here=0
cleanup() {
    if [ "$booted_here" = 1 ]; then
        xcrun simctl shutdown "$DEVICE"
    fi
}
trap cleanup EXIT
if ! grep -q "(Booted)" <<<"$state"; then
    xcrun simctl boot "$DEVICE"
    booted_here=1
fi
xcrun simctl bootstatus "$DEVICE" -b
xcrun simctl spawn "$DEVICE" "$BIN" "$LINK" "$PEER" "$NEARBY_PORT"
