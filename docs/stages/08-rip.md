# Stage 08 — Virtual RIPv2

Base: Stage 07, 29e88f0. Scope: REQ-17/22/23/42, TEST-RIP-01/02 and
LAB-06A/B/C/D/E. No external socket APIs, host addresses, host shell or
non-virtual network activity. Copper forwarding is the tested Stage 07 base.

Initial checkpoint: RIPv2 response codec and bounded per-router distance vector,
with hop saturation, 180-second expiration, 120-second garbage collection and
poison reverse. Source: [RFC 2453](https://www.rfc-editor.org/rfc/rfc2453.html),
sections 3.4, 3.8, 3.9.2, 3.10 and 4. Still to connect: interface
configuration, real virtual UDP delivery, periodic/triggered scheduler,
learned routes driving forwarding, GUI/CLI and the original lab variants.
The codec deliberately excludes RIP-1, authentication and address families
other than IPv4; request messages are not implemented yet.

Runtime checkpoint: UDP multicast lives on NetLab's Copper/Ethernet queue
with TTL 1, passive send suppression, periodic and coalesced triggered
advertisements, and session-local ICMP forwarding. A two-router regression
exercises learned delivery in both directions, actual traceroute hops,
interface withdrawal/recovery and unchanged saved input. Native UI and
the broader original lab set are still pending.

The virtual router CLI now accepts `router rip`, `version 2`,
`no auto-summary`, `network`, and `passive-interface` with removals.
A bare IPv4 selector is IOS-style classful; explicit canonical CIDR is a
NetLab extension. Updates always preserve the actual subnet masks. Tested
configuration export, preflight import, and independent startup state.

Desktop checkpoint: RU/EN router inspector configures RIP networks and
passive interfaces, advances/reset its independent virtual clock, and
displays learned candidates and actual UDP/520 frame updates. PC ping and
traceroute share this runtime (including acknowledged DHCP leases when
available). Port-only edits preserve the runtime clock; unrelated edits
invalidate the snapshot. Native interaction and lab sign-off are pending.

Automated synthetic fixtures A/B/C (2/4/4 routers) passed in both directions
before and after CNL reopening. No static routes are present. Tests confirm
the exact learned /24 or /27, metric and next hop, ping plus actual trace,
loss/garbage collection after a transit break, and convergence after repair.
D/E need the original report figures for exact replication; synthetic A–C
alone are not the complete Stage 08 acceptance.

Native macOS/Metal QA, `ee0b27a`, LAB-06A: the RIPv2 inspector showed the
cold clock; +1 s installed 192.168.2.0/24 via 10.0.0.2 [120/2] and
displayed both UDP/520 frame directions. PC0 `tracert 192.168.2.10` showed
192.168.1.1 → 10.0.0.2 → destination in 16 ticks. R0 `show ip route`
matched. CLI `shutdown` on G0/1 kept the session and showed [120/16]
withdrawn; `no shutdown` and +30 s recovered [120/2]. Switching to Russian
preserved the learned table and translated the clock and update controls.
The fixture stayed unchanged on disk. B/C so far passed automated checks.

Follow-up: the original practical report No. 6 was located in the planning
conversation. Its pages 11–12 associate D and E with figures 26/27 and
28/29 respectively. The text confirms the addressing follows the annotations
on those figures, but it does not transcribe those annotations. Do not treat
synthetic fixtures as a reproduction of these two cases until the topology
and interface labels in the figures have been inspected.

Added a synthetic asymmetric-RIP regression: a passive transit interface
receives peer updates without transmitting them, installs the expected
/24 with metric 2, and an echo still fails because the peer lacks a return
route. No static fallback is configured.
