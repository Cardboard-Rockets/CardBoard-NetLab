# Stage 07 — Offline static IPv4 routing

Base: stage/06-services-basic, 339b0e7. Requirements: REQ-16/17/22/23/25/42;
acceptance LAB-05A/B/C and TEST-ROUTE-01/02.

## Model checkpoint

- Canonical CIDR, contiguous dotted masks, /31 peer addressing and /0 default.
- Up to 256 static destination prefixes per router, ordered canonically; no
  duplicate serialized entries. No host routing changes or network access.
- The model selects the most-specific active route, connected first on equal
  prefix. Next hops must be directly on an operational virtual interface;
  unreachable static routes remain configured, but inactive. ECMP and recursive
  next-hop resolution are outside this first checkpoint.
- Router routes and on-subnet host gateways persist in running/startup state.
  A PC changing to DHCP discards the static gateway; lease options will be consumed
  by the forwarding implementation. Archives validate settings/profile and
  advertise the ipv4-routing feature only when settings exist.
- Mac full offline gate: 127 tests, 202 dependency reviews. No forwarding,
  routed UI/CLI or LAB-05 acceptance yet.

## Wire checkpoint

IPv4 TTL now survives encoding and decoding separately from NetLab's internal
Ethernet delivery budget. Default packets still start at 64; encoding rejects
TTL zero, and header observations show the transmitted TTL. Forwarding and
Time Exceeded are still pending. Reference:
[RFC 1812 §5.3.1](https://www.rfc-editor.org/rfc/rfc1812.html#section-5.3.1).
Mac full gate: 128 tests and 202 dependency reviews.

Operational route test: disconnected → up → admin-down → restored retains the
configuration while changing lookup eligibility; directed broadcasts cannot fall
through to the default route. Full Mac offline gate: 129 tests.

## Copper forwarding checkpoint

The virtual packet engine now distinguishes final IP addresses from their
next-hop MAC addresses. A router answers ARP for its ingress interface address,
selects an active route, resolves the egress neighbor with at most three timed
attempts, and re-encodes the forwarded IPv4 packet with one less TTL. The source
and destination IPs do not change. There is no host network I/O. For Echo the
virtual PC uses its configured gateway, or the gateway from the DHCP ACK in a
lease session, independently on each half of the exchange.

Automated LAB-05A Copper fixture: two routers and two PCs; in both directions
Echo returns over the two routes. Observed request TTL at send is 64 → 63 → 62.
Removing the return route allows the request to reach PC1 but drops the reply
at R1; putting it back restores Echo. Missing gateway and unresolved final-hop
ARP are separate diagnostics. This is not yet full Stage 07 acceptance: native
configuration, serial forwarding, TTL error packets/traceroute and LAB-05B/C
are pending. Routed TCP and routed DHCP DNS/HTTP are not enabled in this
checkpoint.

Full Mac offline gate: 132 tests, release build and 202 dependency reviews.

## ICMP route trace checkpoint

The tracer sends one virtual Echo per TTL (maximum 30) and only reports a hop
when an ICMP Time Exceeded packet with the matching Echo quote returns. The
reply follows its own routing lookup. LAB-05A reports R0, then R1, then the
destination; removing R1's return route hides R1 and the destination, not R0.
This is the engine API, not yet a GUI control. ICMP errors for non-Echo
transports are not generated in this subset.

## Router console checkpoint

Virtual router commands: `ip route <network> <mask> <next-hop>`,
`no ip route <network> <mask> <next-hop>`, and `show ip route`. Removal
matches the exact next hop; a mistyped hop does not remove another route.
`show ip route` displays connected operational networks and marks unresolved
static entries with `S!`. These settings participate in running/startup copy,
reload and transactional device configuration previews.

## Desktop controls checkpoint

The computer/server IPv4 form exposes the optional static gateway, and the router
inspector has a scrollable IPv4 route editor. CIDR must be canonical, and entries
without an operational next hop remain visible with an unresolved marker.
The computer's Command Prompt supports `tracert <IPv4>` (not a system
command). The trace uses this workspace's configured addresses or active DHCP
leases and prints a star for a hop without a reply.

## Reproducible test projects

`cargo run --offline --locked -p netlab-desktop --example stage07_fixtures -- <new-directory>`
emits LAB-05A, LAB-05B and LAB-05C as three separate CNL projects without
overwriting existing files. All are original synthetic Copper variants, not
redistributions of course diagrams. The generator verifies ping and all trace
hops in both directions. B also validates default versus more-specific
selection. C tests /26 and /27 LANs with /30 transit and verifies break and
recovery after toggling an intermediate port.

## Native macOS evidence

Signed, isolated QA .app on MacBruh (Metal): opened generated LAB-05A through
the standard Open dialog. In PC0's IP settings the gateway 192.168.1.1 was
visible. In its virtual Command Prompt, `tracert 192.168.2.10` showed
192.168.1.1, 10.0.0.2 and 192.168.2.10; ping returned in 16 virtual ticks.
Removing R1's back route through its inspector produced NoEchoReply. Adding
192.168.1.0/24 via 10.0.0.1 in the inspector restored the 16-tick reply. The
original fixture was not saved over. B/C have automated evidence only.
The full local gate passed 135 tests, release build and 202 dependency reviews.

Automated DHCP variant of LAB-05A: PC0 starts with neither a saved IP nor a
static gateway, acquires its address and gateway from R0's actual virtual DHCP
ACK, then routes ping both ways and produces the same three-hop trace. Lease
acquisition and forwarding leave the saved PC configuration unchanged.

Native follow-up: LAB-05B showed five hops in both directions in the PC Command
Prompt, with each destination replying in 28 virtual ticks. In LAB-05C,
disabling R1 GigabitEthernet0/1 using Port configuration made PC0 report
NoEchoReply; re-enabling it restored Link up and a five-hop route to PC1
(28 ticks). Neither source file was overwritten. Final automatic gate after
the DHCP variant: 136 tests, release build, 202 dependency reviews.

The Stage 07 Copper scenarios are verified. The Serial DCE/DTE diagnostic from
Stage 04 is not routed data transfer, and Copper is not a claim about a
user's exact Packet Tracer topology. Serial IP framing and broader routed
transport support are still separate work. The native tests above used saved
static PC settings; the DHCP-gateway variant was verified in the engine.
