# Stage 03 — Native topology and project storage (in progress)

This is the first usable editor checkpoint, not acceptance of G1.

- The native editor operates on the validated topology model: PC/server/router/switch, typed ports, cable compatibility, occupancy, deletion and stable IDs. The timer engine receives its own projection rather than editing the topology.
- Native File actions save and reopen the versioned .cnl topology draft. The reader bounds the archive, verifies its headers, entry names, checksums and topology references, and never extracts or executes a member. Save validates a temporary file before atomic replacement.
- On Apple Silicon / Metal, created a PC and switch, connected their copper ports, saved from the system dialog, cleared the document, opened the file from the system dialog, and confirmed the restored cable in the inspector. In the revised input build, selecting the relocated PC opened its detached view. Persisting a dragged position via the app and closing a dirty window still need independent native verification.
- Automated: workspace Clippy with warnings denied, 13 tests, and an ad-hoc signed local app build. The macOS GUI dependency graph still reports an upstream future compiler warning for block 0.1.6.
- Remaining: full editor and project requirements including recovery/autosave, startup and running config separation, undo/redo, navigation and scale, migration fixtures, and documented acceptance across the project isolation scenarios. No packet protocols or Packet Tracer exchange were verified at this checkpoint.
