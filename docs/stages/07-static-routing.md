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
