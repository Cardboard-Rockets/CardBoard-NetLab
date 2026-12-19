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
