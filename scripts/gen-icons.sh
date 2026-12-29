#!/usr/bin/env bash
# Renders the icons in ui/public/ from the two sources in ui/icons/. Run by hand after editing a source and commit
# the result: neither the UI build nor CI needs an image toolchain.
#
# librsvg renders; ImageMagick only reads the results back (its own SVG renderer is poor).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/ui/icons"
out="$root/ui/public"

for tool in rsvg-convert magick; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "gen-icons: $tool not found (librsvg, imagemagick)" >&2
		exit 1
	fi
done

mkdir -p "$out"
cp "$src/icon.svg" "$out/icon.svg"
rsvg-convert -w 192 -h 192 "$src/icon.svg" -o "$out/icon-192.png"
rsvg-convert -w 512 -h 512 "$src/icon.svg" -o "$out/icon-512.png"
rsvg-convert -w 180 -h 180 "$src/icon-tile.svg" -o "$out/apple-touch-icon.png"
rsvg-convert -w 512 -h 512 "$src/icon-tile.svg" -o "$out/icon-maskable-512.png"

# A lost or added ground looks fine in a viewer and shows only on a device, so it is checked here.
fail=0
check() { # <what> <got> <want>
	if [[ "$2" != "$3" ]]; then
		echo "gen-icons: $1 is $2, want $3" >&2
		fail=1
	fi
}
opaque() { magick identify -format '%[opaque]' "$out/$1" | tr '[:upper:]' '[:lower:]'; }
check "icon-192.png opaque" "$(opaque icon-192.png)" false
check "icon-512.png opaque" "$(opaque icon-512.png)" false
check "apple-touch-icon.png opaque" "$(opaque apple-touch-icon.png)" true
check "icon-maskable-512.png opaque" "$(opaque icon-maskable-512.png)" true

# The master at 512 px: a clear corner, the chip above the mark, the outer ring's left edge (radius 152 px).
pixel() { magick "$out/icon-512.png" -alpha on -format "$1" info:; }
check "corner alpha" "$(pixel '%[fx:p{0,0}.a]')" 0
check "chip alpha" "$(pixel '%[fx:p{256,40}.a]')" 1
check "ring colour" "$(pixel '%[hex:p{104,256}]' | tr '[:upper:]' '[:lower:]')" 1f1f1eff

exit "$fail"
