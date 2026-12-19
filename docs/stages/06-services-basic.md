# Stage 06 — Local services (in progress)

Base: stage/05-cli-desktop at d79f355; its Mac and headless checks passed
for the supported scope. G1 and Stage 00 compatibility limitations are unchanged.

1. Model typed DHCP pools and virtual lease state, then transmit DHCP through
   the same simulated Ethernet/IPv4/UDP layer as other traffic. Handle
   broadcast before address assignment; do not model disconnected nodes as
   reachable. Trace DORA, bounded retry, exhaustion, exclusions and lease expiry.
2. Share service settings across GUI, CLI and CNL. Add DHCP to PC IP
   Configuration, renew/release to CMD, server controls and router commands.
3. Put DNS A replies, NXDOMAIN and timeout on the virtual UDP path. Add bounded
   TCP connection state and virtual HTTP/VFS. The browser only reads virtual
   HTTP responses; it never loads external resources or opens an OS socket.
4. Gate: LAB-02/03/04, TEST-TCP-01, TEST-DHCP-01/02, TEST-DNS-01, TEST-SVC-01,
   TEST-ISO-01. Exercise positive, disabled and disconnected scenarios,
   CNL save/open, and the actual native app on Mac. Routing and ACL integration
   remain conditional on their later stages.

## Checkpoint: DHCP pool boundaries

Pool candidates are deterministic and bounded. The start plus configured
slots fixes the address window; reservations for gateway/DNS and excluded
addresses do not extend it. Reject overflow, subnet edges, invalid prefixes,
and invalid exclusion ranges or options. This is policy only: no packets,
leases, GUI or CNL config yet. Four pool tests and the full local gate passed
(75 tests, Clippy, release build and 202 dependency licenses).

## Checkpoint: virtual lease state

Each service instance owns its pool and keeps offers distinct from active
leases. DISCOVER reservations expire on virtual time, only a matching
client/transaction/address can accept, retransmission does not extend an
active lease, and renew/release require the owning client and address.
A separate book may use the same subnet. Static occupied addresses supplied
by the simulation are not offered or committed. This is not yet a packet
exchange or an active address-conflict probe. Full local gate: 78 tests,
Clippy, release build and 202 dependency licenses.
