#!/usr/bin/env bash
# Build the iPhone app (apps/ios, ADR-057) for TestFlight from this commit, sign it with the
# decider's Apple Developer account and upload it to App Store Connect (IO-7; H-21 and H-25 are
# one upload). The steps around it, and what App Store Connect asks, are in
# docs/release/ios-testflight.md.
#
#   scripts/ios-testflight.sh --unsigned [--version X.Y.Z] [--build N]
#       an unsigned archive. Offline: contacts no Apple service, needs no account. Version and
#       build default to the workspace version and 1.
#   scripts/ios-testflight.sh --export --version X.Y.Z --build N
#       a signed .ipa for App Store Connect. Contacts Apple to sign (automatic signing makes or
#       fetches the certificate and the profile); uploads nothing.
#   scripts/ios-testflight.sh --upload --version X.Y.Z --build N
#       the same, signed and uploaded to App Store Connect.
#
# The version is the one testers see; the build number must be higher than every build of that
# version App Store Connect already has (the first is 1). The operator chooses both: nothing here
# can know what App Store Connect holds.
#
# --export and --upload read the account from the environment, never from the repository:
#   VOX_APPLE_TEAM_ID    the team's ten-character Team ID (always)
#   VOX_ASC_KEY_ID       an App Store Connect team API key's Key ID
#   VOX_ASC_ISSUER_ID    that key's Issuer ID
#   VOX_ASC_KEY_PATH     the key's .p8 file, kept outside the repository
# Leave the three key values unset to sign and upload as the Apple Account signed in to Xcode
# (Xcode › Settings › Accounts) instead. Xcode keeps the certificate and profile it makes where
# it keeps its own. Xcode's output is passed on with those four values replaced by [redacted].
#
# It refuses a dirty tree: the build is the commit it names. It prints the source commit, the
# version, the build number and the outcome, and writes them to delivery.txt beside the archive:
# the delivery evidence for the issue. Everything it writes is under target/ios-testflight/.
set -euo pipefail

fail() {
    echo "ios-testflight: $*" >&2
    exit 1
}
usage="usage: $0 --unsigned [--version X.Y.Z] [--build N] | --export|--upload --version X.Y.Z --build N"

mode=""
case "${1:-}" in
    --unsigned) mode="unsigned" ;;
    --export) mode="export" ;;
    --upload) mode="upload" ;;
    *) fail "$usage" ;;
esac
shift
VERSION=""
BUILD=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version) VERSION="${2:-}" ;;
        --build) BUILD="${2:-}" ;;
        *) fail "$usage" ;;
    esac
    shift 2 || fail "$usage"
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
[[ $(uname -s) == Darwin ]] || fail "needs macOS with Xcode"

# **The build is the commit.** Uncommitted or untracked changes would ship in a build that names a
# commit that does not hold them.
[[ -z $(git status --porcelain) ]] || fail "the tree has uncommitted or untracked changes; commit or remove them first"
commit=$(git rev-parse HEAD)

if [[ $mode == unsigned ]]; then
    [[ -n $VERSION ]] || VERSION=$(grep -m1 '^version' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
    [[ -n $BUILD ]] || BUILD=1
fi
[[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "--version must be X.Y.Z, three numbers; $usage"
[[ $BUILD =~ ^[1-9][0-9]*$ ]] || fail "--build must be a whole number above 0; $usage"

echo "ios-testflight: source commit $commit"
echo "ios-testflight: version $VERSION, build $BUILD"

OUT="$ROOT/target/ios-testflight/$VERSION-$BUILD"
ICON=apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png
auth=()
if [[ $mode != unsigned ]]; then
    [[ -n ${VOX_APPLE_TEAM_ID:-} ]] || fail "VOX_APPLE_TEAM_ID is not set; see docs/release/ios-testflight.md"
    [[ $VOX_APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]] || fail "VOX_APPLE_TEAM_ID is not a ten-character Team ID"
    # App Store Connect refuses a build without its 1024 px icon, and an icon with an alpha channel.
    [[ -f $ICON ]] || fail "$ICON is missing; scripts/brand-icon.sh makes it"
    [[ $(sips -g pixelWidth -g pixelHeight -g hasAlpha "$ICON" | awk 'NR > 1 { printf "%s ", $2 }') == "1024 1024 no " ]] ||
        fail "$ICON must be 1024 x 1024 px with no alpha channel"
    auth=(-allowProvisioningUpdates)
    if [[ -n ${VOX_ASC_KEY_ID:-}${VOX_ASC_ISSUER_ID:-}${VOX_ASC_KEY_PATH:-} ]]; then
        for v in VOX_ASC_KEY_ID VOX_ASC_ISSUER_ID VOX_ASC_KEY_PATH; do
            [[ -n ${!v:-} ]] || fail "$v is not set: give all three key values, or none to use Xcode's signed-in account"
        done
        [[ -f $VOX_ASC_KEY_PATH ]] || fail "VOX_ASC_KEY_PATH names no file"
        auth+=(-authenticationKeyPath "$VOX_ASC_KEY_PATH"
            -authenticationKeyID "$VOX_ASC_KEY_ID"
            -authenticationKeyIssuerID "$VOX_ASC_ISSUER_ID")
    fi
fi

# Xcode's output, with the account's identifiers and the key's path replaced: its signing and
# provisioning messages can name the team. One pass over one alternation, longest value first,
# so the key's path (which holds the Key ID) is replaced whole before the Key ID alone could be.
# pipefail keeps xcodebuild's exit status.
redact() {
    perl -pe 'BEGIN {
            $| = 1;
            my @s = sort { length $b <=> length $a } grep { defined && length }
                @ENV{qw(VOX_APPLE_TEAM_ID VOX_ASC_KEY_ID VOX_ASC_ISSUER_ID VOX_ASC_KEY_PATH)};
            $re = @s ? join("|", map { quotemeta } @s) : undef;
        }
        s/$re/[redacted]/go if defined $re'
}

rm -rf "$OUT"
mkdir -p "$OUT"
record="$OUT/delivery.txt"
printf 'source commit %s\nversion %s\nbuild %s\nmode %s\n' "$commit" "$VERSION" "$BUILD" "$mode" >"$record"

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
RUSTC_WRAPPER='' xcodebuild "${build[@]}" 2>&1 | redact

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
if [[ $mode != unsigned ]]; then
    # Read, then judge: entitlements that cannot be read are not entitlements without push.
    entitlements=$(codesign -d --entitlements - --xml "$app" 2>/dev/null) ||
        fail "codesign could not read the archived app's entitlements"
    [[ $entitlements == *application-identifier* ]] ||
        fail "codesign gave no entitlements for the archived app; it is not signed as expected"
    [[ $entitlements != *aps-environment* ]] ||
        fail "the archived app is signed with the aps-environment (push) entitlement"
fi
echo "ios-testflight: archived $id $VERSION ($BUILD): $(lipo -info "$app/Vox")"
echo "ios-testflight: $archive"

if [[ $mode == unsigned ]]; then
    outcome="unsigned archive; not signed, not uploaded; no Apple service contacted"
else
    # Made here, from the environment: the Team ID never enters the repository. Xcode must not
    # renumber the build, or the number App Store Connect shows would not be the one recorded.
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
    # Export and upload copy with /usr/bin/rsync, which starts its other side by name from PATH: a
    # Homebrew rsync first in PATH refuses Apple's options and the export fails "exportArchive Copy failed".
    PATH="/usr/bin:$PATH" xcodebuild -exportArchive -archivePath "$archive" \
        -exportOptionsPlist "$OUT/ExportOptions.plist" -exportPath "$OUT/export" "${auth[@]}" 2>&1 | redact
    if [[ $mode == upload ]]; then
        outcome="signed and uploaded to App Store Connect; it processes the build next"
    else
        outcome="signed, not uploaded: $OUT/export"
    fi
fi
printf 'outcome %s\nat %s\n' "$outcome" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$record"
echo "ios-testflight: delivery record ($record):"
cat "$record"
