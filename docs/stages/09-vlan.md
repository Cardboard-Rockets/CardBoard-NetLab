# Stage 09 — Virtual access VLAN and trunks

Base: Stage 05, d79f355 (includes Stage 04). Independent implementation of
REQ-15/22/23/42. Integration with Stage 07–08 will be checked separately,
before any main merge. No host networking.

Domain checkpoint: validated VLAN IDs 1–4094; VLAN 1 is active by default
and cannot be deleted. Access accepts and emits untagged traffic for its
assigned active VLAN only. Trunks map untagged traffic to their native VLAN
and tag non-native egress; both ingress and egress enforce local active
membership and the allowed list. Allowed VLAN policy can be an inclusive
set or all IDs except a set. Removing a registry entry blocks its traffic,
rather than falling back to VLAN 1. This checkpoint does not yet affect
packets: rectangular inspector UI, CLI, project persistence and per-VLAN
learning are next. TEST-VLAN-01/02 and LAB-08A/B are not yet signed off.

Storage checkpoint: .cnl declares the switch-vlan-config capability only
when overrides exist. Running and startup switch configuration are
independent. Legacy projects retain implicit VLAN 1. Snapshot restoration
rejects policy on non-switches, overrides on console/non-Copper ports and
invalid names. Deleting a VLAN preserves dormant port assignments without
recategorizing them.

Packet checkpoint: virtual Ethernet carries one 802.1Q tag, checks FCS over
the tagged frame, and keeps tag overhead out of the IP MTU. The PDU
inspector displays the VID and exact prefix bytes. The switch classifies
ingress before learning and learns MACs within each VLAN. Unknown
destinations, including broadcasts, flood eligible ports only; trunk
pruning and access membership apply in both directions. Untagged traffic
on a trunk belongs to the configured native VID on each peer. Matching
native VLANs were tested; mismatch diagnostics, QoS priority semantics,
inter-VLAN routing, and UI/CLI configuration are not covered by this
checkpoint. Tagged traffic is not delivered to legacy host profiles.

Synthetic tests use two switches and two VLANs on the same IPv4 subnet:
same-VLAN data succeeds, cross-VLAN ARP never reaches the other host,
pruning VLAN 3 leaves VLAN 2 operational, and restored membership works.
Identical virtual source MACs are independently learned per VLAN. These
are packet-level tests, not the original full LAB-08A/B walkthroughs.

CLI checkpoint: switch-only VLAN creation, name and removal, config-vlan
prompt, access/trunk mode, access/native VID and all/none/add/remove trunk
allow-list operations. Comma lists and inclusive ranges are validated
before any mutation. Show commands distinguish VLAN membership from
configured trunk allow-lists; no router-on-a-stick or trunk negotiation is
implied. FastEthernet aliases for switch lab scripts resolve to the existing
virtual copper ports. Export and preflight round-trip both allow-list forms
and preserve startup configuration. Text import/export retains the existing
bounded document limit; CNL holds the whole supported model.

Desktop checkpoint: Switch device windows have a Russian/English VLAN tab
for directory edits, copper-port access/trunk mode, access/native VID,
and allow-lists (all/only/except). There is an inactive VID reminder and
warning for differing configured native VLANs across a trunk. The panel
uses the same project config and list grammar as the virtual CLI, honours
virtual device power, records undo/redo and does not change startup.
The workspace-level test exercises the GUI draft, CLI view and undo/redo.
Human interaction in the native window and LAB-08 A/B remain to verify.

## Reproducible laboratory exercises

`cargo test --locked --offline -p netlab-desktop --example stage09_fixtures`
checks two synthetic exercises, both before and after reopening a CNL archive.
Generate disposable copies for native QA with
`cargo run --locked --offline -p netlab-desktop --example stage09_fixtures -- <new-directory>`.

- LAB-08A follows the report's stated two-switch/four-PCs-per-switch layout
  and VLAN 2/3 assignment. The built-in terminal configures the switches;
  NetLab numbers its virtual ports from zero (trunk Fa0/0, access Fa0/1–4).
- LAB-08B is representative, not a reconstruction of report figures 6–10.
  It builds VLAN 10/20 through the typed configuration used by the desktop
  VLAN tab, with native VLAN 10 and allowed IDs 1–1005.
- All hosts in each exercise are in one documentation IPv4 subnet. Tests
  check all directional pairs, actual tag presence versus native untagged
  frames, pruning one lane without breaking the other, and restoring startup.
- macOS verification: 82 workspace tests and one explicit round-trip example
  covering both exercises; Clippy, offline release build and 202 dependency
  license checks passed. This does not substitute for clicking through the
  actual macOS UI or verifying the original report figures.
