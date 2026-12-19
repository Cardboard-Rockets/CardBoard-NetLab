#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo build --release --workspace --locked --offline
# Foundation uses the standard library only: reject any third-party lock entry.
if grep -q '^source =' Cargo.lock; then
    echo 'Review new dependency sources and licenses before extending the gate.' >&2
    exit 1
fi
