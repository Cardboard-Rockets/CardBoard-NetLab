#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
# Cold-archive integration tests for switching, routing, administration, voice and recovery.
cargo test -p netlab-desktop --example stage08_report_variants --example stage09_fixtures --example stage13_nat --example stage13_console --example stage15_voice --example stage18_rehearsal --locked --offline
cargo build --release --workspace --locked --offline
# Verify provenance and reviewed license expressions for this platform's graph.
host=$(rustc -vV | sed -n 's/^host: //p')
cargo metadata --format-version 1 --locked --offline --filter-platform "$host" |
    python3 scripts/check-dependency-licenses.py
