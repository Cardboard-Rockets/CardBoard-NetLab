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

## Checkpoint: real virtual DISCOVER delivery

A PC sends the bounded BOOTP/DHCP DISCOVER subset as UDP 68→67 from
0.0.0.0 to 255.255.255.255 over the simulated Ethernet broadcast path.
It uses the same wire validation, queue, virtual clock, switch and link
settings as the existing packet probes, not a connectivity shortcut.
See [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html) and
[RFC 2132](https://www.rfc-editor.org/rfc/rfc2132.html) for the packet fields.
Only the explicitly selected, eligible virtual service endpoint accepts this
probe. In Mac tests, a server and router each received in two ticks via the
switch; powered-off and unplugged scenarios did not deliver. Full local gate:
80 tests, Clippy, release build and 202 dependency licenses. No OFFER/REQUEST/ACK
on the wire yet, no address assignment, and no UI claim.

## Checkpoint: one complete virtual DORA exchange

A PC finishes DISCOVER, OFFER, REQUEST, ACK with an explicitly configured
Server or Router copper port on the same simulated Ethernet segment. The
pool and configured interface must match, and configured addresses are
excluded from allocation. The four messages use real scheduled packets
and are traceable independently. Server state commits only on received
REQUEST, and the simulated client reports an address only after ACK.
The MAC is now stable by node ID across DHCP, ARP and ordinary probes.
The offered mask/router/DNS and lease timing passed on both service types;
unconfigured, exhausted and disconnected service cases return no address.
Full local gate: 82 tests, Clippy, release build and 202 dependency licenses.
This remains a single lab run: no shared multi-client lease runtime,
on-wire renewal/release, retry or UI/CNL service wiring yet.

## Checkpoint: shared leases and repeatable headless lab

A snapshot-scoped service keeps leases across sequential acquisitions;
independent runs may reuse the same address range. The trace uses one
virtual tick base, explicitly advancing it expires leases, and the headless
ping uses addresses confirmed by ACK. No lease becomes a saved static address.
The Mac release binary's `lab-dhcp` issued .10 and .11, and ICMP replied in
four virtual ticks both PC-to-PC and PC-to-server. `--server-off` exited 1
with `DeviceUnpowered`, no ACK and no client address. The full local gate
passed: 84 tests, Clippy, release build and 202 dependency licenses.
This is not LAB-02 acceptance yet: no native setup, persistence, retry or
on-wire release/renew, and no dynamic topology changes within one session.

## Checkpoint: persisted DHCP settings, not leases

The topology owns one validated pool type shared by simulation and CNL.
Router/server pools are scoped to copper interfaces. The PC stores an
exclusive static/DHCP mode; switching modes does not save a runtime lease.
Running and startup are separate and use the existing copy/reload semantics.
CNL marks the extension as `dhcp-settings`, rejects malformed ranges and
invalid endpoints, and keeps earlier files without DHCP settings readable.
The configured runtime rejects a disabled service or a static client.
Local gate: 87 tests, Clippy, release build and 202 dependency licenses.
Native configuration and CNL round-trip through the GUI remain to be checked.

## Checkpoint: native DHCP controls and ephemeral PC leases

Server windows configure or disable the pool; PC IP Configuration selects
Static or Automatic DHCP and requests an address, reporting the lease or
a scoped error. With an active lease, the PC prompt reports it in ipconfig
and uses it in virtual ping. Device settings persist, not runtime leases;
a workspace edit invalidates that workspace's leases. The current native
runtime supports up to 64 devices and one pool. Router-side controls and
on-wire renew/release are not implemented yet.
Local gate: 89 tests, Clippy, release build and 202 dependency licenses.
A signed isolated QA app opened the Server 01 window. Native entry,
PC acquisition and save/reopen still need a hands-on pass after unlock;
the automated multi-PC runtime, failure and CNL checks passed.

## Checkpoint: virtual DNS A and NXDOMAIN

The packet core delivers one bounded DNS IN/A question and the matching
A or NXDOMAIN response through simulated Ethernet, ARP, IPv4 and UDP.
An absent binding or disconnected port produces timeout, not NXDOMAIN.
Case folding, deletion, transaction/question matching, reproducibility
and disconnected/disabled tests passed. Each leg currently has its own
probe clock; there is no recursive resolver, compression, host DNS, cache
or other record types. Zone persistence, DHCP-selected DNS, the UI and
LAB-03 remain pending.

The DHCP form also has wider inputs and can scroll in a short window.
That layout change passed the automated gate; native re-check is pending
after unlock. Latest local gate: 91 tests, Clippy, release build and 202
reviewed dependency licenses.

## Checkpoint: DNS selected by the DHCP ACK

The virtual resolver now uses the DNS option from an active lease and
sends the query from the leased address. There is no physical DNS fallback.
The integration test covers A, disabled service timeout, no DNS option
and refusal after expiry. This is core wiring; persisted server records,
PC resolver controls and HTTP are not yet part of the app.
Full local gate: 92 tests, Clippy, release build and 202 dependency licenses.

## Checkpoint: persisted virtual DNS service

Only a virtual Server owns DNS configuration. The enabled state and up
to 256 canonical, distinct A records are saved; disabling DNS preserves
records. Running/startup copies are independent. CNL uses the new
`dns-settings` required feature, rejects invalid/wrong-profile settings,
and preserves legacy projects without DNS. The DHCP client now resolves
against the actual stored server zone, not a zone passed by the caller.
Full local gate: 94 tests, Clippy, release build and 202 dependency licenses.

## Checkpoint: DNS in the Mac app

The Server has separate DHCP and DNS tabs. DNS enable/disable and A
record editing modify persisted project settings; disabling preserves the
records. The PC Command Prompt runs virtual `nslookup <hostname>` using
the DNS server learned by DHCP, with localized no-lease/timeout guidance.
The desktop integration test verifies a real workspace with connected
Server+PC, inbound option, A/NXDOMAIN, invalid hostname, no project edit
from lookup and timeout when the service is disabled. Local gate: 95
tests, Clippy, release build and 202 dependency licenses. Native visual
and save/reopen checks remain pending, as do Router DHCP CLI and TCP/HTTP.

## Mac native smoke: DHCP, DNS and CNL

In the signed isolated QA app, configured Server IPv4 .2/24, a DHCP pool
starting at .10 and DNS pointing to that server; enabled DNS and saved the
A record lab.example. A directly connected PC got .10/24 in Automatic mode
and showed DNS .2. In the native Command Prompt the A lookup returned .2
with TTL 60, ping replied in two virtual ticks, and an unknown name
returned NXDOMAIN. Saved and re-opened a new synthetic CNL in the temp
directory; Automatic mode survived, no lease survived, and after
requesting it again the A lookup returned the saved record. Disabled DNS
timeout remains covered by the automated desktop test. No Cisco state was
changed. This is native smoke, not LAB-03 completion (HTTP still pending).

## Router DHCP groundwork: exact subnet bounds

The router-style subnet builder derives every usable address from the
exact network and prefix, applies existing reservations/exclusions, and
rejects host bits or subnets beyond 4096 slots rather than silently
truncating. The LAB-04 /24 exclusion .1–.9 produces .10–.14 as the first
five eligible addresses. This is pool construction only, not the Router
CLI, a lease exchange, or LAB-04 acceptance. Full local gate: 96 tests,
Clippy, release build and 202 dependency licenses.

## Router DHCP groundwork: named subnets and global exclusions

The topology model accepts bounded named subnet settings and global
excluded address ranges. It rejects overlapping named subnets without
mutating prior configuration; a range crossing subnets is clipped to the
usable addresses of the connected subnet. A mismatched interface prefix
does not get a pool. This is still a standalone model: project persistence,
CLI mode, binding and the five-client packet lab are pending.
Full local gate: 97 tests, Clippy, release build and 202 dependency licenses.

## Router DHCP: persisted named settings and five-client packet gate

Named pools and global exclusions now round-trip through CNL under
`router-dhcp`, with independent running/startup; the effective pool binds
only to a matching Router copper interface and prefix. Existing direct
pools still load; trying to mix both representations on one running or
startup config is rejected. Invalid overlap and wrong profiles are
rejected. The real virtual packet engine gave five PCs .10–.14 through
the switch; ACK advertised /24, gateway .1 and DNS .2, and PC-to-PC ping
replied. This fixture uses typed settings, not the Router CLI, so LAB-04
is not accepted yet. Full local gate: 100 tests, Clippy, release build
and 202 reviewed dependency licenses.

## Router DHCP: virtual console configuration

The shared router terminal accepts the exact LAB-04 command sequence.
Named pools are edited as a draft in (dhcp-config)#; exit/end validates
and commits atomically, and abort discards the draft. A second console's
changed pool is not overwritten. The CLI accepts one or two excluded
addresses, and can remove a pool or exact exclusion. Completion and
parsing expose the same router-only command set. Running/startup text
shows named pools and exclusions, and replacing running configuration
through preview validates them without changing startup or legacy pools.
An end-to-end CLI + packet test acquired five addresses and pinged in
both directions; malformed input and overlapping pools did not change
the running configuration. Show ip dhcp pool reports declarations only.
Runtime bindings, native Router QA and completion of LAB-04 remain open.

The router console now also shows live server-side bindings from its
own virtual workspace revision via `show ip dhcp binding`. No pending,
expired or other router's leases appear. The standalone config interpreter
correctly reports that it has no runtime rather than inventing bindings.
An automated desktop test verifies real allocation and expiry without
any saved configuration changes. Native router QA is still pending.

## DHCP lease maintenance on the virtual wire

PC Command Prompt adds `ipconfig /renew` and `ipconfig /release`.
A client without an address acquires it; an active lease sends unicast
DHCPREQUEST, observes the matching ACK and only then updates local expiry.
DHCPRELEASE has no ACK; the client stops using the address, but the
server only frees it on delivery or expiry. The server and client keep
separate lease state, and repeating a successful renewal with the same
transaction does not lengthen the lease twice. See [RFC 2131 §4.4.5–6](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5).
Checks include framing, failed delivery, expiry, reuse and the PC console.
This is manual same-segment maintenance, not automatic T1/T2 or rebinding.

Interactive acquisition/renewal makes up to three bounded attempts when
there is no reply, with deterministic gaps of four and eight virtual
seconds. Retries reuse the transaction, have traced attempt numbers and
do not run for an exhausted pool or after success. No sleep or host
network is involved. Desktop remains a single-pool, 64-device runtime.

## Mac native smoke: Router CLI, runtime bindings and CNL

In the signed isolated QA app, entered the LAB-04 configuration in the
Router 01 terminal and directly connected one PC. The PC GUI showed
10.10.0.10/24 with gateway .1 and DNS .2. The PC prompt renewed the
address, released it, showed no configured IPv4, then acquired .10 again.
The router's live binding displayed the same .10 and the PC's virtual
MAC. `write memory`, removal from running config and `reload` restored
the pool. Saved a new synthetic CNL and reopened it: Automatic mode
persisted, the old lease did not, and a fresh request acquired .10.
The five-PC switch topology and bidirectional PC ping were checked
through the exact CLI sequence in the automated integration test, not
through five native windows. The full local gate passed (110 tests,
Clippy, release build and 202 dependency licenses); no Cisco state changed.
LAB-02/03 and remaining Stage 06 work are not accepted yet.

## TCP groundwork: virtual wire format

The virtual Ethernet/IPv4 codec now reads and writes TCP's 20-byte
base header, sequence and acknowledgment numbers, supported flags and
mandatory pseudoheader checksum. No options, fragments, urgent data or
host sockets. TCP preserves odd-sized payload and excludes Ethernet
padding; the packet trace retains the full fixed protocol header.
This change alone is not a TCP connection or TEST-TCP-01 acceptance.
See [RFC 9293 §3.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1).

## TCP: one bounded virtual connection

A typed, single request/reply connection uses the existing ARP, switch
and scheduled Ethernet/IPv4 path. SYN, SYN/ACK and ACK with request
data precede listener delivery; sequence/acknowledgment numbers count
bytes and wrap; a two-sided FIN/ACK exchange closes the transaction.
Reachable hosts return RST/ACK when the selected virtual listener is
off or mismatched. Unreachable hosts cannot answer. Each in-flight
segment has at most two retries on the same virtual clock. An unrelated
ACK is ignored; the local loss fixture verifies recovery, timeout and
no duplicate listener callback. One request and one response are each
bounded by one segment (1460 bytes before interface-specific MTU checks).
No OS networking, simultaneous streams, TCP options, reassembly,
window scaling, congestion control or HTTP UI in this checkpoint.

## Virtual HTTP and LAB-03 desktop controls

Server → HTTP toggles port 80, edits eight bounded UTF-8 virtual files
(.html/.htm/.txt, 1200 bytes each), and stores them in the project archive.
The root path displays /index.html. On a PC, choose Web Browser and enter
http://lab.test (or the virtual server IPv4). Go requests the typed address;
Reload requests the previous valid address again. DNS uses only the resolver
from the virtual lease, while a literal IPv4 bypasses DNS. Ping now follows
that same resolver for names. Editing only HTTP or DNS data updates the running
service snapshot without dropping the client's active lease; topology/IP/DHCP
edits still reset the runtime.

The request and response travel over the virtual TCP engine. The client
distinguishes NXDOMAIN, DNS timeout, unreachable IPv4, TCP refusal and HTTP
404. HTML is shown as native headings and text only. No external resources,
navigation from page content, scripts or host networking are enabled.
The wire subset uses origin-form and fixed-length bodies
([RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html)).

Native macOS QA (signed isolated build, 19 Dec): opened a synthetic server–PC
project, enabled HTTP and saved an HTML page on the server. After DHCP, the
PC browser loaded lab.example with 200 and rendered a heading and paragraph.
After editing the server page, Reload replaced the displayed content without
renewing DHCP. Enter opened the missing-file URL and displayed HTTP 404;
an unregistered name displayed NXDOMAIN separately. The source fixture on
disk and Cisco were left untouched. Full local gate: 123 tests and 202
dependency license entries. Native packet detail/persistence follow-up pending.

Second native QA run (19 Dec): saved a new .cnl, restarted only the isolated
QA app, opened that .cnl, and confirmed the edited page survived but the
runtime lease did not. After fresh DHCP, the virtual browser displayed separate
DNS request, DNS response and TCP/HTTP trace sections. With DNS disabled, name
failed with timeout and only DNS packets; direct IPv4 produced 200 with only
TCP/HTTP. With DNS enabled and HTTP disabled, trace showed DNS response and
TCP RST/ACK; re-enabling HTTP brought back 200 without DHCP renewal.
The automated LAB-03 network uses two switched PCs on 192.168.20.0/24, with
leases .10/.11 and working HTTP on both; the native run used the direct-link
one-PC variant. Trace view shows at most 120 rows per phase, preserving first
and last events and indicating omitted rows.
