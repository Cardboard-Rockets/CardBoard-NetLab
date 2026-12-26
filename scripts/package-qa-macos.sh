#!/bin/sh
# Local, isolated debug candidate. Not a distribution build.
set -eu
[ "$#" -eq 0 ] || { printf 'Usage: %s\n' "$0" >&2; exit 2; }
[ "$(uname -s):$(uname -m)" = Darwin:arm64 ] || {
    printf 'An Apple Silicon Mac running natively is required.\n' >&2
    exit 1
}
cd "$(dirname "$0")/.."
root="$(pwd -P)"
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    printf 'Commit intended changes before building a traceable QA candidate.\n' >&2
    exit 1
fi
revision="$(git rev-parse HEAD)"
version="$(cargo pkgid --locked --offline -p netlab-desktop | sed 's/.*@//')"
case "$version" in
    ''|*[!0-9.]*) printf 'Unexpected package version: %s\n' "$version" >&2; exit 1 ;;
esac
out="$root/target/native-qa/$version-$revision"
if [ -e "$out" ]; then
    printf 'Refusing to overwrite an existing QA candidate: %s\n' "$out" >&2
    exit 1
fi
build="$root/target"
cargo build --locked --offline --target aarch64-apple-darwin --target-dir "$build" -p netlab-desktop
[ "$revision" = "$(git rev-parse HEAD)" ] && [ -z "$(git status --porcelain --untracked-files=normal)" ] || {
    printf 'Source changed during the build.\n' >&2; exit 1
}
binary="$build/aarch64-apple-darwin/debug/netlab-desktop"
[ "$(/usr/bin/lipo -archs "$binary")" = arm64 ]
mkdir -p "$(dirname "$out")"
mkdir "$out"
app="$out/CardBoard NetLab QA.app"
info="$app/Contents/Info.plist"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$out/recovery"
cp "$binary" "$app/Contents/MacOS/netlab-desktop"
cp LICENSE "$app/Contents/Resources/LICENSE"
cp apps/desktop/assets/netlab.icns "$app/Contents/Resources/netlab.icns"
cat > "$info" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>netlab-desktop</string>
  <key>CFBundleIconFile</key><string>netlab.icns</string>
  <key>CFBundleName</key><string>CardBoard NetLab QA</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSEnvironment</key><dict/>
</dict>
</plist>
PLIST
/usr/bin/plutil -insert CFBundleIdentifier -string "org.cardboardrockets.netlab.qa.$revision" "$info"
/usr/bin/plutil -insert CFBundleVersion -string "$version" "$info"
/usr/bin/plutil -insert CFBundleShortVersionString -string "$version" "$info"
/usr/bin/plutil -insert LSEnvironment.NETLAB_DEV_RECOVERY_DIR -string "$out/recovery" "$info"
{
    printf 'version=%s\nsource_commit=%s\ntarget=aarch64-apple-darwin\nprofile=debug\nsignature=ad-hoc\nnotarized=no\n' "$version" "$revision"
    rustc --version
    sw_vers
} > "$app/Contents/Resources/QA-build.txt"
/usr/bin/plutil -lint "$info"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"
(
    cd "$out"
    /usr/bin/shasum -a 256 "CardBoard NetLab QA.app/Contents/MacOS/netlab-desktop" "CardBoard NetLab QA.app/Contents/Resources/QA-build.txt" > SHA256SUMS
    /usr/bin/shasum -a 256 -c SHA256SUMS
)
printf '%s\n' "$app"
