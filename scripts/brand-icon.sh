#!/usr/bin/env bash
# Make the app icon and the menu bar image from the Vox mark (ADR-028 L-10): three drawings in
# assets/brand (the mark, its small form, its menu bar form), and everything else made from them.
#
#   scripts/brand-icon.sh
#
# Writes:
#   assets/brand/vox-icon.svg  the mark on its plate (bg.base, macOS icon grid), for the docs;
#   apps/macos/Vox/Assets.xcassets/AppIcon.appiconset/
#                              the macOS app icon, 16 to 1024 px, with its Contents.json, in the
#                              app's own asset catalogue (Xcode's asset compiler does not follow a
#                              symbolic link, so it lives there and nowhere else): vox-mark.svg on
#                              its plate, and at 16 and 32 px vox-mark-small.svg, which holds there;
#   apps/macos/Vox/Assets.xcassets/MenuBarIcon.imageset/
#                              the menu bar item's template image, vox-menubar.svg as a vector PDF;
#   apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png
#                              the iPhone app icon: vox-mark.svg on bg.base to every edge, 1024 px,
#                              opaque (iOS draws its own rounded mask; App Store Connect refuses an
#                              icon with an alpha channel).
# All are committed, so building the apps needs no SVG renderer; run this again after changing
# the mark. Needs `rsvg-convert` (librsvg: `brew install librsvg`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BRAND="$ROOT/assets/brand"
MARK="$BRAND/vox-mark.svg"
SMALL="$BRAND/vox-mark-small.svg"
MENUBAR="$BRAND/vox-menubar.svg"
ICON="$BRAND/vox-icon.svg"
ASSETS="$ROOT/apps/macos/Vox/Assets.xcassets"
SET="$ASSETS/AppIcon.appiconset"
BAR="$ASSETS/MenuBarIcon.imageset"

if ! command -v rsvg-convert >/dev/null; then
    echo "brand-icon: rsvg-convert is not installed; run: brew install librsvg" >&2
    exit 1
fi

# The plate is Apple's macOS icon grid on a 1024 canvas: an 824 px rounded square, 100 px in from
# each edge. bg.base fills it, and a 4 px edge a little lighter than line.hair (#3a3b40) keeps it
# apart from a dark Dock. A mark's 512 square is drawn in its middle at `scale`, `ty` from the top:
# a V's weight is at its top, so it sits a little low to look centred.
# plate MARK SCALE TY OUT
plate() {
    local body tx
    body="$(awk '/<\/svg>/ { inside = 0 } inside && !/<title>/ { print } /<svg[ >]/ { inside = 1 }' "$1")"
    tx="$(awk -v s="$2" 'BEGIN { printf "%g", 512 - 256 * s }')"
    cat >"$4" <<EOF
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <title>Vox</title>
  <!-- Made by scripts/brand-icon.sh from $(basename "$1"): edit the mark, not this file. -->
  <rect x="100" y="100" width="824" height="824" rx="185" fill="#0c0d0f"
        stroke="#3a3b40" stroke-width="4"/>
  <g transform="translate($tx,$3) scale($2)">
$body
  </g>
</svg>
EOF
}
plate "$MARK" 1.36 186 "$ICON"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
SMALL_ICON="$WORK/vox-icon-small.svg"
plate "$SMALL" 1.5 128 "$SMALL_ICON"

# The iPhone icon has no plate: bg.base fills the whole square and iOS masks it. The mark starts
# from the Mac icon's proportions to its plate, carried from the 824 px plate to the 1024 px
# square (its scale and its offset from the plate's top both times 1024/824, so it sits a little
# low as the Mac's does), and is then drawn 15% larger about its own centre (y 274 of its 512
# square): the decider's choice of 2026-12-12. It spans x 170-854 and y 240-900 of 1024, inside
# the middle 80% of the square, where iOS's mask never reaches.
PHONE_ICON="$ROOT/apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png"
phone_scale="$(awk 'BEGIN { printf "%g", 1.36 * 1024 / 824 * 1.15 }')"
phone_ty="$(awk -v s="$phone_scale" 'BEGIN { printf "%g", (186 - 100) * 1024 / 824 + 274 * (s / 1.15 - s) }')"
PHONE_SVG="$WORK/vox-icon-phone.svg"
cat >"$PHONE_SVG" <<EOF
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <rect width="1024" height="1024" fill="#0c0d0f"/>
  <g transform="translate($(awk -v s="$phone_scale" 'BEGIN { printf "%g", 512 - 256 * s }'),$phone_ty) scale($phone_scale)">
$(awk '/<\/svg>/ { inside = 0 } inside && !/<title>/ { print } /<svg[ >]/ { inside = 1 }' "$MARK")
  </g>
</svg>
EOF
rsvg-convert -w 1024 -h 1024 "$PHONE_SVG" -o "$PHONE_ICON"
if [[ $(sips -g hasAlpha "$PHONE_ICON" | awk 'NR > 1 { print $2 }') != no ]]; then
    echo "brand-icon: $PHONE_ICON has an alpha channel; App Store Connect refuses it" >&2
    exit 1
fi

mkdir -p "$SET"
images=""
for spec in 16:1 16:2 32:1 32:2 128:1 128:2 256:1 256:2 512:1 512:2; do
    pt="${spec%%:*}"
    scale="${spec##*:}"
    px=$((pt * scale))
    if [ "$scale" = 1 ]; then
        name="icon_${pt}x${pt}.png"
    else
        name="icon_${pt}x${pt}@2x.png"
    fi
    # At 16 and 32 px the five planes and the glint blur into one shape: the small mark holds.
    if [ "$px" -le 32 ]; then from="$SMALL_ICON"; else from="$ICON"; fi
    rsvg-convert -w "$px" -h "$px" "$from" -o "$SET/$name"
    images="$images${images:+,}
    { \"idiom\" : \"mac\", \"size\" : \"${pt}x${pt}\", \"scale\" : \"${scale}x\", \"filename\" : \"$name\" }"
done
cat >"$SET/Contents.json" <<EOF
{
  "images" : [$images
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
EOF

# The menu bar image: a template (black with alpha; macOS colours it for the bar), kept as a vector
# PDF so it is sharp at every scale. At 72 dpi its 18 px are 18 pt; at rsvg-convert's own 90 they
# were 13.5.
mkdir -p "$BAR"
rsvg-convert -f pdf -d 72 -p 72 "$MENUBAR" -o "$BAR/MenuBarIcon.pdf"
cat >"$BAR/Contents.json" <<EOF
{
  "images" : [
    { "idiom" : "universal", "filename" : "MenuBarIcon.pdf" }
  ],
  "info" : { "author" : "xcode", "version" : 1 },
  "properties" : {
    "preserves-vector-representation" : true,
    "template-rendering-intent" : "template"
  }
}
EOF
echo "brand-icon: wrote $ICON, $SET, $BAR and $PHONE_ICON from $MARK, $SMALL and $MENUBAR"
