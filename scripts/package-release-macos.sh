#!/bin/sh
# Native Apple Silicon release build; no local preview profile embedded.
set -eu
[ "$(uname -s):$(uname -m)" = Darwin:arm64 ] || { echo 'Native Apple Silicon macOS required.' >&2; exit 2; }
[ "$#" -eq 1 ] || { echo "Usage: $0 /absolute/path/to/NEW-release.dmg" >&2; exit 2; }
case "$1" in /*.dmg) out="$1";; *) echo 'Absolute .dmg destination required.' >&2; exit 2;; esac
[ ! -e "$out" ] && [ ! -e "$out.sha256" ] || { echo 'Refusing to overwrite an existing release.' >&2; exit 2; }
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain --untracked-files=normal)" ] || { echo 'Commit changes first.' >&2; exit 2; }
revision=$(git rev-parse HEAD)
version=$(cargo pkgid --locked --offline -p netlab-desktop | sed 's/.*@//')
target=$(cargo metadata --locked --offline --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cargo build --locked --offline --release -p netlab-desktop -p netlab
[ "$(git rev-parse HEAD)" = "$revision" ] && [ -z "$(git status --porcelain --untracked-files=normal)" ] || { echo 'Source changed during build.' >&2; exit 2; }
[ "$(/usr/bin/lipo -archs "$target/release/netlab-desktop")" = arm64 ]
[ "$(/usr/bin/lipo -archs "$target/release/netlab")" = arm64 ]
stage=$(mktemp -d "$target/netlab-distribution.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT HUP INT TERM
app="$stage/CardBoard NetLab.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$target/release/netlab-desktop" "$app/Contents/MacOS/netlab-desktop"
cp "$target/release/netlab" "$app/Contents/MacOS/netlab"
cp apps/desktop/assets/netlab.icns LICENSE NOTICE "$app/Contents/Resources/"
/usr/bin/plutil -create xml1 "$app/Contents/Info.plist"
info="$app/Contents/Info.plist"
/usr/bin/plutil -insert CFBundleExecutable -string netlab-desktop "$info"
/usr/bin/plutil -insert CFBundleIconFile -string netlab.icns "$info"
/usr/bin/plutil -insert CFBundleIdentifier -string org.cardboardrockets.netlab "$info"
/usr/bin/plutil -insert CFBundleName -string 'CardBoard NetLab' "$info"
/usr/bin/plutil -insert CFBundlePackageType -string APPL "$info"
/usr/bin/plutil -insert CFBundleShortVersionString -string "$version" "$info"
/usr/bin/plutil -insert CFBundleVersion -string "$version" "$info"
/usr/bin/plutil -insert NSHighResolutionCapable -bool YES "$info"
cargo metadata --locked --offline --format-version 1 --filter-platform aarch64-apple-darwin | python3 scripts/collect-release-notices.py "$app/Contents/Resources/Third-party-notices" macOS-arm64
printf 'version=%s\nsource_commit=%s\ntarget=aarch64-apple-darwin\nsignature=ad-hoc\nnotarized=no\n' "$version" "$revision" > "$app/Contents/Resources/build-info.txt"
/usr/bin/plutil -lint "$info"
/usr/bin/codesign --force --sign - "$app/Contents/MacOS/netlab"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
ln -s /Applications "$stage/Applications"
/usr/bin/hdiutil create -quiet -volname "CardBoard NetLab $version" -srcfolder "$stage" -format UDZO -ov "$out"
/usr/bin/hdiutil verify "$out"
(cd "$(dirname "$out")"; /usr/bin/shasum -a 256 "$(basename "$out")" > "$(basename "$out").sha256")
printf '%s\n' "$out"
