#!/bin/sh
# Bounded native X11 software-renderer smoke, without WAN/physical sockets.
# The genuine Wayland desktop still needs a manual session test.
set -eu
[ "$(uname -s)" = Linux ]
binary=${1:?usage: smoke-ubuntu.sh /path/to/netlab-desktop [--open project.cnl]}
shift
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
export XDG_STATE_HOME="$scratch/state" LIBGL_ALWAYS_SOFTWARE=1 WGPU_BACKEND=vulkan
set +e
timeout --kill-after=3s 20s xvfb-run -a -s '-screen 0 1280x800x24' "$binary" "$@" > "$scratch/renderer.log" 2>&1
status=$?
set -e
cat "$scratch/renderer.log"
# Open and remain responsive enough to reach the real renderer callback. No
# success if app exited early, backend was wrong or timeout did not fire.
[ "$status" = 124 ] && grep -F 'NetLab renderer: Vulkan' "$scratch/renderer.log"
