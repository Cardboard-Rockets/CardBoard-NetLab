# ADR 0002 — Native editor prototype

Use eframe 0.33.3/egui backed by wgpu. The macOS app checks that the actual adapter is Metal before using it. The dependency is confined to the desktop crate. The catalog is a UI projection; creating a node uses an engine command, and simulation status reads its snapshot. The current canvas is a prototype, not spatial topology storage. The UI can dock the inspector on either side or hide it, and can open separate device windows. Menus are in-app; native file workflow belongs with storage and is not claimed by this prototype.

Cargo resolves only crates.io registry dependencies. License expressions are checked for the local dependency graph; any distribution must also ship third-party notices and bundled font licenses. Dependency advisory review is separate from the license check. No distribution or remote CI was run.
