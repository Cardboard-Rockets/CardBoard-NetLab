# Stage 00 — Packet Tracer compatibility — BLOCKED

- Planning source: [approved chat, question 11](https://chatgpt.com/c/6b261a36-5a4c-83ed-be36-e8e74fb1596d?messageId=32e6320f-1547-4420-bba4-832f7596e5fe) (release boundary), plus SPECIFICATION.md §9 for requirements. Stage order and decisions are taken from the planning chat, not inferred from ROADMAP alone.
- Branch: `stage/00-compat-research`, base: `697e080`. REQ-39/40 remain open.
- macOS Apple Silicon setup confirmed: Rust/Cargo 1.100.1, rustfmt, Clippy, Xcode Command Line Tools.
- Native evidence: inspected the already-open Cisco Packet Tracer 8.2.2 application. Its Extensions menu exposes IPC and Scripting. No relaunch, modification of the open project, extension install or change to listening ports was performed.
- Cisco's [official IPC documentation](https://tutorials.ptnetacad.net/help/default/ipc.htm) and [Network API reference](https://tutorials.ptnetacad.net/help/default/IpcAPI/class_network.html) establish an extension surface and topology queries. The presence of an API/menu does not establish independent .pkt interchange or end-to-end migration.
- TEST-COMPAT-01 (import): NOT RUN. TEST-COMPAT-02 (export): NOT RUN. No supported codec or end-to-end interchange proven; instructor version unconfirmed. Treat .pkt support as unavailable until actual acceptance succeeds. Do not copy closed implementations or bypass protections.
- Next: owner decision on whether to proceed with a standalone simulator while .pkt remains unverified. If compatibility is a gate, obtain the instructor's exact version and confirm a supported workflow on a disposable topology without disturbing the current Cisco session.
