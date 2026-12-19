# Stage 01 — Headless foundation

- Scope: REQ-01/08/14/44/48/50/52, foundational portions only. The owner asked to continue after receiving the PARTIAL Packet Tracer probe result; this is not acceptance of REQ-39/40 or a waiver of the settlement/interop release gate.
- TEST-ENG-01: 4 core cases cover ordering across two owners, cancellation/removal, clock overflow, bounded queue/run and same-tick limits. TEST-ENG-02: separate processes match exact state and trace bytes for the same seed; different seed changes output. Invalid CLI inputs exit 2 without output on stdout. Six tests total.
- TEST-ISO-01 foundation slice: source uses no host networking or filesystem access; offline build/demo verified. Offline network labs themselves remain unimplemented.
- TEST-CI-01 local gate: rustfmt, Clippy with warnings denied, locked offline tests and release build all pass; lockfile has no external crates. Dispatch-only workflow added but not run remotely. No push or release.
- Verified on Apple Silicon (aarch64-apple-darwin), macOS 27.2.1, Rust 1.100.1. Foundation CLI binary's deployment target is macOS 11.0 (metadata; not tested on 11.0). Median 2.90 ms across 25 direct process starts. Desktop minimum remains unverified.
