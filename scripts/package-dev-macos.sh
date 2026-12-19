#!/bin/sh
set -eu
test "$(uname -s)" = Darwin
cd "$(dirname "$0")/.."
cargo build --locked --offline -p netlab-desktop
app="$PWD/target/local-ui/CardBoard NetLab.app"
mkdir -p "$app/Contents/MacOS"
cp target/debug/netlab-desktop "$app/Contents/MacOS/netlab-desktop"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>netlab-desktop</string>
  <key>CFBundleIdentifier</key><string>org.cardboardrockets.netlab.development</string>
  <key>CFBundleName</key><string>CardBoard NetLab</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
printf '%s\n' "$app"
