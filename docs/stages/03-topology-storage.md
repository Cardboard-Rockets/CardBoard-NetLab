# Stage 03 — Native topology and project storage (in progress)

This is the first usable editor checkpoint, not acceptance of G1.

- The native editor operates on the validated topology model: PC/server/router/switch, typed ports, cable compatibility, occupancy, deletion and stable IDs. The timer engine receives its own projection rather than editing the topology.
- Native File actions save and reopen the versioned .cnl topology draft. The reader bounds the archive, verifies its headers, entry names, checksums and topology references, and never extracts or executes a member. Save validates a temporary file before atomic replacement.
- On Apple Silicon / Metal, created a PC and switch, connected their copper ports, saved from the system dialog, cleared the document, opened the file from the system dialog, and confirmed the restored cable in the inspector. Native Undo and Redo removed and restored a switch. A second native save after mouse drag stored PC 01 at (74, 111), up from (16, 16). The application opened that archive successfully; the native close-dirty guard still needs independent verification.
- Automated: workspace Clippy with warnings denied, 21 tests, and an ad-hoc signed local app build. The macOS GUI dependency graph still reports an upstream future compiler warning for block 0.1.6.
- Remaining: full editor and project requirements including specialist navigation and physical trackpad acceptance, expanded migration and write-failure fixtures, and documented acceptance across the project isolation scenarios. No packet protocols or Packet Tracer exchange were verified at this checkpoint.

Topology history keeps 24 revisions, makes a complete drag one edit, and preserves queued events on unchanged devices. Timers canceled by device deletion are not resurrected by Undo. History is session-local and not serialized.

Verified on macOS: New Project offered Keep editing / Discard changes. Native Quit closed the app without prompting; after restart, File → Recover last draft restored the unsaved synthetic router. The separate atomic snapshot runs in a worker and never overwrites a project. Recovery is best effort: the newest edit can be missing if the process exits before the worker saves it.

Verified the zoom controls on native macOS: 100% → 156% → 100%. A regression test converts pointer delta to world units at 200%; physical trackpad pan and zoom gestures are not certified. Full offline foundation verification (including release build and 200 dependency licenses) passed at the recovery checkpoint.

Schema 2 persists current and saved port settings independently. On the Mac, a PC port was opened as currently enabled and saved disabled; restoring saved settings turned the current setting off. A v1 file was opened, then migrated into a separate v2 file: the original was still schema 1 and the topology bytes matched. See ADR 0003.

Native cable inspector checked: selected the cable by number, saw both endpoints, detached it and restored it with Undo. Turning off one current port was shown in the cable inspector without deleting the physical cable.

Native input and duplication checked: a router accepted the Cyrillic name «Учебный роутер»; duplicate created a separate Router 02 and Undo removed the copy. A regression confirms that duplication copies both configuration snapshots without duplicating pending timers.

Failure and isolation checks: a simulated atomic replacement failure leaves the old archive byte-identical and cleans the temporary file. Independent project workspaces with the same stable device IDs do not share current configuration or timer queues. Disk-full and forced process-kill injection are not certified.

Native File → Quit NetLab now uses the dirty-project gate. Keep editing retained
the synthetic router; confirmed exit closed only NetLab. The macOS application
menu's Cmd+Q still uses the platform path; verified draft recovery covers that
path, but a platform quit intercept is not certified. Physical trackpad,
additional project panes, and advanced workspace navigation belong to the
remaining native/editor work; Stage 04 may depend on the verified domain model
as a stacked branch without treating all G1 criteria as accepted.
