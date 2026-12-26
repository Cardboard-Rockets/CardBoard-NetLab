#!/bin/sh
# Cross-link the same Rust program for Windows x86_64 using MinGW-w64 and
# produce a genuine NSIS setup; does not execute Windows code on the host.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: $0 /absolute/path/to/release-directory" >&2; exit 2; }
case "$1" in /*) out="$1";; *) echo 'Absolute output directory required.' >&2; exit 2;; esac
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain --untracked-files=normal)" ] || { echo 'Commit changes first.' >&2; exit 2; }
for tool in x86_64-w64-mingw32-gcc x86_64-w64-mingw32-windres makensis; do
    command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 2; }
done
command -v 7zz >/dev/null || command -v 7z >/dev/null || { echo "Missing required tool: 7-Zip" >&2; exit 2; }
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$(command -v x86_64-w64-mingw32-gcc)"
export CC_x86_64_pc_windows_gnu="$CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"
export CXX_x86_64_pc_windows_gnu="$(command -v x86_64-w64-mingw32-g++)"
export AR_x86_64_pc_windows_gnu="$(command -v x86_64-w64-mingw32-ar)"
export NETLAB_WINDRES="$(command -v x86_64-w64-mingw32-windres)"
export CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
# The caller installs Rust's official x86_64-pc-windows-gnu std target.
cargo fetch --locked --target x86_64-pc-windows-gnu
cargo build --release --workspace --locked --offline --target x86_64-pc-windows-gnu

# Supply official compiler runtime notices; keep downloaded build inputs in a
# temporary folder, never in the source checkout or published app itself.
if [ -z "${NETLAB_GNU_NOTICES:-}" ]; then
    notices="$(mktemp -d)"
    trap 'rm -rf -- "$notices"' EXIT HUP INT TERM
    if [ -n "${NETLAB_MINGW_COPYING:-}" ]; then
        mingw="$NETLAB_MINGW_COPYING"
    elif command -v brew >/dev/null 2>&1; then
        mingw="$(brew --prefix mingw-w64)/COPYING"
    else
        mingw=/usr/share/doc/mingw-w64-common/copyright
    fi
    [ -f "$mingw" ] || { echo 'Provide MinGW copyright with NETLAB_MINGW_COPYING.' >&2; exit 2; }
    cp "$mingw" "$notices/MINGW-COPYING"
    gcc_version="$(x86_64-w64-mingw32-gcc -dumpfullversion)"
    case "$gcc_version" in *[!0-9.]*|'') echo 'Invalid GCC version.' >&2; exit 2;; esac
    base="https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-$gcc_version"
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' "$base/COPYING3" -o "$notices/GCC-COPYING3"
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' "$base/COPYING.RUNTIME" -o "$notices/GCC-COPYING.RUNTIME"
    grep -q 'GNU GENERAL PUBLIC LICENSE' "$notices/GCC-COPYING3"
    grep -q 'GCC RUNTIME LIBRARY EXCEPTION' "$notices/GCC-COPYING.RUNTIME"
    export NETLAB_GNU_NOTICES="$notices"
fi
python3 scripts/package-windows.py --target x86_64-pc-windows-gnu --output-dir "$out"
