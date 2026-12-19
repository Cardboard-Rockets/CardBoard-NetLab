# Stage 00 — Packet Tracer compatibility — BLOCKED

- Planning source: [approved chat, question 11](https://chatgpt.com/c/6b261a36-5a4c-83ed-be36-e8e74fb1596d?messageId=32e6320f-1547-4420-bba4-832f7596e5fe) (release boundary), plus SPECIFICATION.md §9 for requirements. Stage order and decisions are taken from the planning chat, not inferred from ROADMAP alone.
- Branch: `stage/00-compat-research`, base: `697e080`. REQ-39/40 remain open.
- macOS Apple Silicon setup confirmed: Rust/Cargo 1.100.1, rustfmt, Clippy, Xcode Command Line Tools.
- Native evidence: inspected the already-open Cisco Packet Tracer 8.2.2 application. Its Extensions menu exposes IPC and Scripting. No relaunch, modification of the open project, extension install or change to listening ports was performed.
- Cisco's [official IPC documentation](https://tutorials.ptnetacad.net/help/default/ipc.htm) and [Network API reference](https://tutorials.ptnetacad.net/help/default/IpcAPI/class_network.html) establish an extension surface and topology queries. The presence of an API/menu does not establish independent .pkt interchange or end-to-end migration.
- TEST-COMPAT-01 (import): NOT RUN. TEST-COMPAT-02 (export): NOT RUN. No supported codec or end-to-end interchange proven; instructor version unconfirmed. Treat .pkt support as unavailable until actual acceptance succeeds. Do not copy closed implementations or bypass protections.
- Next: owner decision on whether to proceed with a standalone simulator while .pkt remains unverified. If compatibility is a gate, obtain the instructor's exact version and confirm a supported workflow on a disposable topology without disturbing the current Cisco session.

## Follow-up — exact target and runtime probe

The owner confirmed that the instructor uses Packet Tracer 8.2.2. Cisco also documents topology creation in [LogicalWorkspace](https://tutorials.ptnetacad.net/help/default/IpcAPI/class_logical_workspace.html) and opening/saving documents in [AppWindow](https://tutorials.ptnetacad.net/help/default/IpcAPI/class_app_window.html). This is an app-dependent interoperability candidate, not an independent converter. The installed 8.2.2 GUI refused to start an unsaved PT Script Module and required adding it as a persistent module first. No module was installed or run; the current Cisco document was not edited, and Cisco was not closed or restarted. Next acceptance step: with permission, temporarily add a purpose-built test module through the normal interface, test exclusively on a disposable project, remove the module, and leave the program running. Confirm the exported PKT opens and the target topology actually works.

## Approved runtime probe — partial

In Packet Tracer 8.2.2, a manually launched temporary PT Script Module used the supported IPC interfaces against a new disposable topology. It created two PC-PT nodes, one 2960-24TT switch and two links, set 192.0.2.11/24 and 192.0.2.12/24, and read the addresses and link count back. The native Save As action wrote a 46,687-byte .pkt file. After the temporary module was removed from the configured module list, the native Open action reopened the file and showed all three devices and two links. The original user project was not edited and Packet Tracer was not restarted.

This establishes that Packet Tracer can persist a basic scripted topology without the module being required to open it. It does not establish a standalone codec, a working NetLab bridge, address readback after reopening, or successful ICMP after reopening. TEST-COMPAT-01 and TEST-COMPAT-02 remain pending full acceptance.
