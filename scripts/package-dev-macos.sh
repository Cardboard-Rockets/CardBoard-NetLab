#!/bin/sh
set -eu
test "$(uname -s)" = Darwin
cd "$(dirname "$0")/.."
cargo build --locked --offline -p netlab-desktop
case "${1:-}" in
    '') app="$PWD/target/local-ui/CardBoard NetLab.app" ;;
    --isolated) app="$PWD/target/local-ui/CardBoard NetLab QA.app" ;;
    *) printf 'Usage: %s [--isolated]\n' "$0" >&2; exit 2 ;;
esac
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp target/debug/netlab-desktop "$app/Contents/MacOS/netlab-desktop"
cp apps/desktop/assets/netlab.icns "$app/Contents/Resources/netlab.icns"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>netlab-desktop</string>
  <key>CFBundleIconFile</key><string>netlab.icns</string>
  <key>CFBundleIdentifier</key><string>org.cardboardrockets.netlab.development</string>
  <key>CFBundleName</key><string>CardBoard NetLab</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
if [ "${1:-}" = --isolated ]; then
    /usr/bin/plutil -replace CFBundleIdentifier -string org.cardboardrockets.netlab.development.qa "$app/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleName -string "CardBoard NetLab QA" "$app/Contents/Info.plist"
    /usr/bin/plutil -insert LSEnvironment -json '{}' "$app/Contents/Info.plist"
    /usr/bin/plutil -insert LSEnvironment.NETLAB_DEV_RECOVERY_DIR -string "$PWD/target/local-ui/qa-recovery" "$app/Contents/Info.plist"
fi
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
printf '%s\n' "$app"
