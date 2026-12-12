#!/usr/bin/env bash
# Build the iPhone app (apps/ios, ADR-057) for TestFlight from this commit, sign it with the
# decider's Apple Developer account and, when told to, upload it to App Store Connect (IO-7,
# H-21, H-25). The steps around it, and what App Store Connect asks, are in
# docs/release/ios-testflight.md.
#
#   scripts/ios-testflight.sh --unsigned   # an unsigned archive; needs no Apple account
#   scripts/ios-testflight.sh              # a signed .ipa for App Store Connect, not uploaded
#   scripts/ios-testflight.sh --upload     # the same, uploaded to App Store Connect
#
# Signing and upload read the account from the environment, never from the repository:
#   VOX_APPLE_TEAM_ID    the team's ten-character Team ID
#   VOX_ASC_KEY_ID       an App Store Connect team API key's Key ID
#   VOX_ASC_ISSUER_ID    that key's Issuer ID
#   VOX_ASC_KEY_PATH     the key's .p8 file, kept outside the repository
# Signing is Xcode's automatic signing (-allowProvisioningUpdates): Xcode makes or fetches the
# certificate and the profile itself, and keeps them where it keeps its own. Nothing here prints
# the key or its path.
#
# It refuses a dirty tree: the build is the commit it names. It prints the source commit, the
# version and the build number, the delivery evidence H-21 records. Everything it writes is
# under target/ios-testflight/.
set -euo pipefail

fail() {
    echo "ios-testflight: $*" >&2
    exit 1
}

mode="export"
case "${1:-}" in
    "") ;;
    --unsigned) mode=unsigned ;;
    --upload) mode=upload ;;
    *) fail "usage: $0 [--unsigned | --upload]" ;;
esac
[[ $# -le 1 ]] || fail "usage: $0 [--unsigned | --upload]"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
[[ $(uname -s) == Darwin ]] || fail "needs macOS with Xcode"

# **The build is the commit.** Uncommitted or untracked changes would ship in a build that names a
# commit that does not hold them.
[[ -z $(git status --porcelain) ]] || fail "the tree has uncommitted or untracked changes; commit or remove them first"
[[ $(git rev-parse --is-shallow-repository) == false ]] ||
    fail "this clone is shallow, so the build number cannot be counted; run: git fetch --unshallow"
commit=$(git rev-parse HEAD)

# The version is the workspace's, the single source of truth, as the Mac app's is
# (scripts/build-macos-app.sh).
VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "cannot read the workspace version from Cargo.toml"
# **The build number is the number of commits in this commit's history.** App Store Connect wants
# each upload's build number higher than the one before it for the same version. A commit's count
# is larger than that of every commit it descends from, so a later release commit (H-25 after
# H-21) always gets a larger number, and the same commit always gets the same one, so a second
# upload of one commit is refused as the build it already has rather than shipped under a new name.
# A clock would number one commit differently on each run.
BUILD=$(git rev-list --count HEAD)

echo "ios-testflight: source commit $commit"
echo "ios-testflight: version $VERSION, build $BUILD"

OUT="$ROOT/target/ios-testflight/$BUILD"
ICON=apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png
auth=()
if [[ $mode != unsigned ]]; then
    for v in VOX_APPLE_TEAM_ID VOX_ASC_KEY_ID VOX_ASC_ISSUER_ID VOX_ASC_KEY_PATH; do
        [[ -n ${!v:-} ]] || fail "$v is not set; see docs/release/ios-testflight.md"
    done
    [[ $VOX_APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]] || fail "VOX_APPLE_TEAM_ID is not a ten-character Team ID"
    [[ -f $VOX_ASC_KEY_PATH ]] || fail "VOX_ASC_KEY_PATH names no file"
    # App Store Connect refuses a build without its 1024 px icon, and an icon with an alpha channel.
    [[ -f $ICON ]] || fail "$ICON is missing: the app's icon is the decider's to supply"
    [[ $(sips -g pixelWidth -g pixelHeight -g hasAlpha "$ICON" | awk 'NR > 1 { printf "%s ", $2 }') == "1024 1024 no " ]] ||
        fail "$ICON must be 1024 x 1024 px with no alpha channel"
    auth=(-allowProvisioningUpdates
        -authenticationKeyPath "$VOX_ASC_KEY_PATH"
        -authenticationKeyID "$VOX_ASC_KEY_ID"
        -authenticationKeyIssuerID "$VOX_ASC_ISSUER_ID")
fi

rm -rf "$OUT"
mkdir -p "$OUT"

# The node for phones (the device slice) and the macOS slice its Swift bindings are generated
# from. The two settings are build-xcframework.sh's for a Mac with Xcode 27 and sccache.
CARGO_PROFILE_RELEASE_STRIP=none RUSTC_WRAPPER='' XCFRAMEWORK_SLICES=device OUT="$OUT/xcframework" \
    scripts/build-xcframework.sh

archive="$OUT/Vox.xcarchive"
build=(archive -quiet -project apps/ios/Vox.xcodeproj -scheme Vox -configuration Release
    -destination 'generic/platform=iOS' -archivePath "$archive" -derivedDataPath "$OUT/derived"
    VOX_FFI_DIR="$OUT/xcframework" MARKETING_VERSION="$VERSION" CURRENT_PROJECT_VERSION="$BUILD")
if [[ $mode == unsigned ]]; then
    build+=(CODE_SIGNING_ALLOWED=NO)
else
    build+=(DEVELOPMENT_TEAM="$VOX_APPLE_TEAM_ID" CODE_SIGN_STYLE=Automatic "${auth[@]}")
fi
RUSTC_WRAPPER='' xcodebuild "${build[@]}"

app="$archive/Products/Applications/Vox.app"
[[ -d $app ]] || fail "xcodebuild finished but $app is missing"
plist() { /usr/libexec/PlistBuddy -c "Print :$1" "$app/Info.plist" 2>/dev/null || true; }
id=$(plist CFBundleIdentifier)
# A proof build (us.vox.app.proof) is never a release; the release is us.vox.app.
[[ $id == us.vox.app ]] || fail "the archived app is $id, not us.vox.app"
[[ $(plist CFBundleShortVersionString) == "$VERSION" && $(plist CFBundleVersion) == "$BUILD" ]] ||
    fail "the archived app says version $(plist CFBundleShortVersionString), build $(plist CFBundleVersion)"
# The privacy answers filed with this build say it has no background refresh and no push (IO-7).
[[ -z $(plist UIBackgroundModes) ]] || fail "the archived app declares background modes: $(plist UIBackgroundModes)"
if [[ $mode != unsigned ]] && codesign -d --entitlements - --xml "$app" 2>/dev/null | grep -q aps-environment; then
    fail "the archived app is signed with the aps-environment (push) entitlement"
fi
echo "ios-testflight: archived $id $VERSION ($BUILD): $(lipo -info "$app/Vox")"
echo "ios-testflight: $archive"
if [[ $mode == unsigned ]]; then
    echo "ios-testflight: unsigned; not exported, not uploaded"
    exit 0
fi

# Made here, from the environment: the Team ID never enters the repository. Xcode must not renumber
# the build, or the number App Store Connect shows would not be the one printed above.
destination="export"
[[ $mode == export ]] || destination=upload
cat >"$OUT/ExportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>destination</key>
    <string>$destination</string>
    <key>teamID</key>
    <string>$VOX_APPLE_TEAM_ID</string>
    <key>signingStyle</key>
    <string>automatic</string>
    <key>manageAppVersionAndBuildNumber</key>
    <false/>
</dict>
</plist>
EOF
xcodebuild -exportArchive -archivePath "$archive" -exportOptionsPlist "$OUT/ExportOptions.plist" \
    -exportPath "$OUT/export" "${auth[@]}"

if [[ $mode == upload ]]; then
    echo "ios-testflight: uploaded $id $VERSION ($BUILD) from $commit; App Store Connect processes it next"
else
    echo "ios-testflight: signed, not uploaded: $OUT/export"
fi
