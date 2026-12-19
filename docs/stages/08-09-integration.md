# Stages 08 and 09 integration

The integration branch combines the offline RIPv2 and VLAN implementations
without updating main. It retains existing CNL feature names and order;
switch VLAN configuration is appended independently.

- macOS workspace gate: 156 tests, strict Clippy, offline release build,
  dependency provenance/license review (202 entries).
- Eight disposable exercises regenerated and verified: three static routing,
  three RIPv2 and two VLAN examples. Two additional explicit example tests
  cover VLAN archive/isolation and RIPv2 over a tagged virtual transit link.
- The combined scenario proves routes and traffic work in both directions
  after reopening a project containing both configurations, and stop if
  the transit VLAN is removed. Router-facing access frames stay untagged.
- Native desktop acceptance is still separate: VLAN tab, four-router
  RIPv2 labs and original report comparison have not been completed.
