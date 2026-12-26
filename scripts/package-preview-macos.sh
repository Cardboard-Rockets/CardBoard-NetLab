#!/bin/sh
# A separate native release candidate; never modifies /Applications or the live profile.
set -eu
[ "$(uname -s):$(uname -m)" = Darwin:arm64 ] || { echo "Apple Silicon macOS required." >&2; exit 2; }
[ "$#" -eq 1 ] || { echo "Usage: $0 /absolute/path/to/NEW-preview-directory" >&2; exit 2; }
case "$1" in /*) out="$1";; *) echo "Use an absolute output directory." >&2; exit 2;; esac
[ ! -e "$out" ] || { echo "Refusing to overwrite an existing preview." >&2; exit 2; }
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain --untracked-files=normal)" ] || { echo "Commit changes first." >&2; exit 2; }
revision="$(git rev-parse HEAD)"
version="$(cargo pkgid --locked --offline -p netlab-desktop | sed 's/.*@//')"
target="$(cargo metadata --locked --offline --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
cargo build --locked --offline --release -p netlab-desktop
[ -z "$(git status --porcelain --untracked-files=normal)" ] && [ "$(git rev-parse HEAD)" = "$revision" ] || { echo "Source changed during build." >&2; exit 2; }
[ "$(/usr/bin/lipo -archs "$target/release/netlab-desktop")" = arm64 ]
mkdir "$out"
app="$out/CardBoard NetLab 31 Preview.app"
info="$app/Contents/Info.plist"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$out/profile"
cp "$target/release/netlab-desktop" "$app/Contents/MacOS/netlab-desktop"
cp apps/desktop/assets/netlab.icns "$app/Contents/Resources/netlab.icns"
cp LICENSE "$app/Contents/Resources/LICENSE"
cat > "$info" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>netlab-desktop</string>
  <key>CFBundleIconFile</key><string>netlab.icns</string>
  <key>CFBundleName</key><string>CardBoard NetLab 31 Preview</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>31</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSEnvironment</key><dict/>
</dict></plist>
PLIST
/usr/bin/plutil -insert CFBundleIdentifier -string "org.cardboardrockets.netlab.preview.build31.$revision" "$info"
/usr/bin/plutil -insert CFBundleShortVersionString -string "$version" "$info"
/usr/bin/plutil -insert LSEnvironment.NETLAB_PREVIEW_PROFILE_DIR -string "$out/profile" "$info"
printf 'version=%s\nsource_commit=%s\nprofile=release\n' "$version" "$revision" > "$app/Contents/Resources/QA-build.txt"
/usr/bin/plutil -lint "$info"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/shasum -a 256 "$app/Contents/MacOS/netlab-desktop" > "$out/SHA256SUMS"
printf '%s\n' "$app"
