#!/bin/sh
# Native Ubuntu 24.04 builds; no cross-built or pre-existing foreign binary.
set -eu
cd "$(dirname "$0")/.."
[ "$(uname -s)" = Linux ] || { echo "Run on Ubuntu Linux." >&2; exit 2; }
. /etc/os-release
[ "$ID" = ubuntu ] && [ "$VERSION_ID" = 24.04 ] || { echo "Use Ubuntu 24.04 LTS." >&2; exit 2; }
case "$(uname -m)" in
  x86_64) arch=amd64; rust_target=x86_64-unknown-linux-gnu ;;
  aarch64) arch=arm64; rust_target=aarch64-unknown-linux-gnu ;;
  *) echo "Unsupported architecture." >&2; exit 2 ;;
esac
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
[ -n "$version" ]
target_dir=${CARGO_TARGET_DIR:-target}
# Resolve Cargo's output path from metadata, including relative custom targets.
target_dir=$(cargo metadata --locked --offline --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cargo build --locked --offline --release -p netlab-desktop -p netlab
output="$target_dir/ubuntu-packages"
mkdir -p "$output"
staging=$(mktemp -d "$target_dir/ubuntu-pack.XXXXXX")
trap 'rm -rf -- "$staging"' EXIT HUP INT TERM
version="${version}-1"
name="cardboard-netlab_${version}_${arch}"
root="$staging/$name"
install -Dm755 "$target_dir/release/netlab-desktop" "$root/usr/bin/netlab-desktop"
install -Dm755 "$target_dir/release/netlab" "$root/usr/bin/netlab"
install -Dm644 packaging/linux/org.cardboardrockets.netlab.desktop "$root/usr/share/applications/org.cardboardrockets.netlab.desktop"
install -Dm644 packaging/linux/org.cardboardrockets.netlab.xml "$root/usr/share/mime/packages/org.cardboardrockets.netlab.xml"
install -Dm644 packaging/linux/org.cardboardrockets.netlab.png "$root/usr/share/icons/hicolor/256x256/apps/org.cardboardrockets.netlab.png"
install -Dm644 LICENSE "$root/usr/share/doc/cardboard-netlab/copyright"
install -Dm644 README.md "$root/usr/share/doc/cardboard-netlab/README.md"
doc="$root/usr/share/doc/cardboard-netlab"
install -Dm644 NOTICE "$doc/NOTICE"
cargo metadata --locked --offline --format-version 1 --filter-platform "$rust_target" | python3 scripts/collect-release-notices.py "$doc/Third-party-notices" "Ubuntu-$arch"
revision=${NETLAB_SOURCE_COMMIT:-$(git rev-parse HEAD 2>/dev/null || printf unknown)}
printf "%s\n" "$revision" | grep -Eq "^([0-9a-f]{40}|unknown)$"
printf "version=%s\nsource_commit=%s\ntarget=%s\n" "$version" "$revision" "$rust_target" > "$doc/build-info.txt"
mkdir -p "$root/DEBIAN"
cat > "$root/DEBIAN/control" <<CONTROL
Package: cardboard-netlab
Version: $version
Architecture: $arch
Section: education
Priority: optional
Maintainer: CardBoard Rockets
Depends: libc6 (>= 2.39), libgcc-s1, libstdc++6, libwayland-client0, libxkbcommon0, libx11-6, libxi6, libxcursor1, libxrandr2, libgl1, libegl1, libvulkan1, libdbus-1-3, xdg-desktop-portal, iproute2, curl, ca-certificates, ffmpeg
Recommends: mesa-vulkan-drivers, libgl1-mesa-dri, xdg-desktop-portal-gtk | xdg-desktop-portal-gnome | xdg-desktop-portal-kde
Description: CardBoard NetLab native network simulator
 An offline packet simulation and network education desktop application.
CONTROL
# Inspect direct ELF dependencies and fail if build host could not resolve them.
for binary in "$root/usr/bin/netlab" "$root/usr/bin/netlab-desktop"; do
  ldd "$binary" | tee "$staging/ldd"
  ! grep -F 'not found' "$staging/ldd"
done
dpkg-deb --root-owner-group --build "$root" "$output/$name.deb"
# Portable folder, same native binaries and accompanying documentation.
portable="$staging/cardboard-netlab-$version-$arch"
mkdir -p "$portable"
cp "$root/usr/bin/netlab" "$root/usr/bin/netlab-desktop" "$portable/"
cp README.md LICENSE NOTICE "$doc/build-info.txt" "$portable/"
cp -R "$doc/Third-party-notices" "$portable/"
tar -C "$staging" -czf "$output/$name.tar.gz" "$(basename "$portable")"
(cd "$output" && sha256sum "$name.deb" "$name.tar.gz" > "$name.sha256")
printf '%s\n' "$output/$name.deb" "$output/$name.tar.gz" "$output/$name.sha256"
