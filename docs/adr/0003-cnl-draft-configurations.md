# ADR 0003 — Versioned .cnl project drafts

Status: accepted for the local development format, not a 1.0 compatibility promise.

Use a non-extracting ZIP reader with an explicit bounded member list. Schema 1
contained manifest.json, topology.json and checksums.json. Schema 2 adds
configuration.json: an ordered list keyed by stable node ID, with distinct
running and startup port settings. The absence of an entry means the current
profile defaults. Port references are validated against the device and profile.
Configuration is application data, never native network or shell instructions.

The architecture's per-device archive members remain the eventual release
layout. This development checkpoint uses one bounded configuration member rather
than introducing arbitrary member names before their schemas exist.

The reader accepts v1 with default configurations and rejects unknown newer
versions. The editor requires a different destination for migrated v1 projects.
Save verifies a temporary file before replacement; draft recovery writes a
separate file. Checksums are integrity checks, not authenticity. Project files
do not persist timer queues, learned tables, or transient packet state.
