# Stage 04 — Offline packet engine (local-subnet checkpoint verified)

This first checkpoint uses a bounded timed frame pipeline, not graph reachability.
The fixture is PC A → L2 switch → PC B. Typed ARP request/reply resolve the
destination MAC; switch learning, broadcast flooding and learned unicast forward
frames through actual project endpoints. ICMP echo request/reply complete with
4 virtual ticks of echo round-trip time after ARP. Disabled or disconnected
ports, off-subnet destinations and unresolved ARP are reported without success.
The runner creates no host sockets and never edits the project or host routes.

Protocol references: [ARP, RFC 826](https://www.rfc-editor.org/rfc/rfc826) and
[ICMP Echo, RFC 792](https://www.rfc-editor.org/rfc/rfc792). This implements only
the typed local-subnet path, not complete protocol conformance. The remaining
Stage 04 gates include Ethernet/IPv4 wire codecs, payload and MTU handling,
operational link states and counters, serial, UDP, ARP cache aging and retries,
and integration with arbitrary user lab configuration.

Verification: unit tests for deterministic four-protocol delivery and learning,
disabled/disconnected links, wrong subnet and unresolved ARP, and invalid
configs; CLI integration covers distinct success/failure codes and trace. The
full workspace gate passed 26 tests, release build and 201 dependency licenses
on macOS ARM64. This is not a release or acceptance of the full stage.

Native macOS check: opened Ping lab in the packaged app, ran the built-in
scenario and saw the ARP and ICMP trace plus the 4-tick echo result. Re-running
with the destination port disabled reported No echo reply and DisabledPort
without an EchoReply. The project is not used or changed by this lab.

Second checkpoint: PC/server IPv4 settings are editable in the inspector as
address/prefix. They round-trip in CNL, support running/startup separation and
participate in undo. Ping lab can probe from the selected configured device to a
destination IPv4 in the open project without modifying the project. This is
still an IPv4 local-subnet-only simulation (no routers in the packet path).
On macOS, built a new two-PC topology in the app, connected the copper ports,
set 192.0.2.1/24 and 192.0.2.2/24, and got a 2-tick reply. Disconnecting the cable
changed the result to No echo reply with a Disconnected trace. Closed the
disposable project without saving. Full workspace gate: 29 tests passed.

Third checkpoint: virtual copper delivery now carries Ethernet II bytes and
decodes them at ingress. ARP, unfragmented IPv4 with fixed 20-byte header, and
ICMP Echo are encoded, validated, and decoded; the model tracks Ethernet
minimum padding and verifies IPv4/ICMP checksums. The payload is echoed back
unchanged. The canvas ping lets the user choose its ICMP data length. Runs at
1472 data bytes passed in the packaged Mac app; 1473 bytes produced an
explicit MTU diagnostic before queuing any ARP or ICMP. The virtual link uses a
1500-byte IP MTU. Preamble, frame check sequence, IPv4 options, fragmentation
and non-Echo ICMP are outside this checkpoint. No host network access was
added. See [RFC 894](https://www.rfc-editor.org/rfc/rfc894) and
[RFC 791](https://www.rfc-editor.org/rfc/rfc791).
Full workspace gate: 33 tests passed; release and dev app built.

Fourth checkpoint: the ping report and its expandable port table distinguish
egress/ingress frames and bytes, and per-port frame drops. Byte counts include
Ethernet padding, not the physical preamble or FCS; run summaries such as
NoArpReply aren't counted again as lost frames. On Mac, the switch lab reported
exactly 2/134 B sent and 2/134 B received on all four ports. With the destination
port disabled, it showed zero deliveries and one drop on that port. Counters
are per-run, not persistent interface statistics. Full workspace gate: 34 tests.

Fifth checkpoint: if ARP is unanswered, the scheduler retries at virtual
ticks 80 and 160 and stops at 240; a successful reply cancels the retry
timer. MAC/ARP lookups apply local lifetimes of 300/600 ticks, respectively;
those are simulator values and dynamic state is not shared across distinct
Ping Lab runs. Port configuration now derives link status from local
shutdown, cable presence, and peer shutdown; an enabled serial pair currently
reports that it needs a clock. DCE clock settings/transmission remain pending.
Native Mac verification: disabled destination produced two ARP retries and
a timeout; successful ping had no retries. A manually connected pair went
from disconnected to up, then showed both local and peer shutdown correctly.
Full workspace gate: 37 tests, release build, and macOS dev package passed.

Sixth checkpoint: serial links assign DCE/DTE consistently (the smaller
endpoint is DCE on auto cables). Only the DCE can assign clock while connected;
the DTE uses the peer's clock. Running/startup clocks round-trip in CNL, with
old project configurations still readable. The port inspector runs a one-hop
virtual length/timing diagnostic through the scheduler. On Mac, two connected
routers first rejected the attempt without a clock; at 64,000 bps the 64-byte
transfer took 9 virtual ms including propagation. At 9,600 bps a DTE-side
transfer took 55 virtual ms. No HDLC/PPP or routed serial IPv4 yet; this probe
models timing/operability, not application traffic. Reference for DCE clock
behavior: [Cisco IOS interface command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/interface/command/ir-cr-book/ir-c2.html).
Full workspace gate: 39 tests, release build, and macOS dev package passed.

Seventh checkpoint: each copper port configures Auto/10/100/1000 Mb/s,
Auto/Half/Full duplex and MTU 68–1500 bytes. The deterministic model negotiates
with an Auto peer, reports incompatible forced settings, shares the wire in
half-duplex, and queues delivery based on frame size and speed (100 µs per
Ethernet tick). It checks each endpoint's MTU. No physical PHY timing or
collision emulation is claimed. CNL saves running/startup values separately.
On Mac, two directly connected PCs with a 10 Mb/s link exchanged a 1472-byte
echo in 26 ticks, and forcing the other port to 100 Mb/s showed a clear link
failure. The headless tests additionally checked configured MTU loss and
duplex mismatch. Full workspace gate: 41 tests; release and dev app built.
Reference: [Cisco Ethernet speed and duplex overview](https://www.cisco.com/c/en/us/support/docs/lan-switching/ethernet/10561-3.html);
the simulator's Auto rules and deterministic conflict handling are simpler.

Eighth checkpoint (REQ-18 / UDP portion of TEST-TCP-01): a unicast IPv4 UDP
datagram now travels through the same virtual Ethernet/ARP/switch pipeline.
Per-run host/port bindings are validated, duplicate bindings and unbound
senders are rejected, and an unbound destination is reported as a transport
drop, not a bad frame. The receive result includes sender address/port and
exact payload. Wire tests cover an odd-size, known-checksum vector, corrupted
data, and inconsistent length. The model emits an RFC 768 checksum and accepts
an omitted IPv4 checksum; this profile does not support port zero, IP options,
fragments, routing, broadcast, or persistent UDP sockets. No host socket or
host network access. [RFC 768](https://www.rfc-editor.org/rfc/rfc768).
Full workspace gate: 45 tests, release build and 201 dependency licenses
reviewed. UDP has no desktop controls yet; its native UI check is not applicable
to this backend increment. The full TEST-TCP-01 and Stage 04 remain open.

Ninth checkpoint (REQ-32 / partial TEST-SIM-01): Ping Lab opens on Simple PDU
with named device/IPv4 pickers. Manual address and isolated training examples
remain available in their own tabs. The Event List shows the captured time,
protocol, direction, port IDs and reason; Next/Previous walk the captured
events and Show All restores the list. This is inspection of a completed
probe, not live stepping of a persistent packet engine or a full header viewer.
Mac native: two disposable PCs configured/wired in the app, source/destination
chosen in the menu, 2-tick Echo RTT, nine events from ARP through ICMP completion,
forward/back and restored full list. With the link disconnected, the new run
reported Disconnected and NoArpReply; the disposable project was discarded.
Full workspace gate: 45 tests; release and dev app built.

Tenth checkpoint (REQ-31 / partial TEST-SIM-01): Simple PDU can start
paused on an immutable topology snapshot, step exactly one scheduled event,
or continue using elapsed wall time and at most 64 dispatches per UI frame.
Playback of old trace entries does not run the scheduler. Paused and
uninterrupted traces and counters match in the engine regression even if the
live workspace is separately edited. Ethernet and the isolated Serial
diagnostic now use the same 100 µs tick duration; the Serial diagnostic
retains a fixed 1 ms model propagation delay (64 B at 64k/9.6k bps: 90/544
ticks, checked headlessly). They still do not share an in-flight packet queue.
Mac native: PC → Switch → PC started at tick 0, one step reached ARP ingress
on the switch at tick 1, play completed at tick 8 with Echo RTT 4. With the
source port shut down, a manual step reached tick 80 and held there, then
play reached tick 240 and reported DisabledPort/NoArpReply. Disposable
topology closed. Full workspace gate: 46 tests; release and dev app built.
Filtering, header inspection and the full stage acceptance matrix remain open.

Eleventh checkpoint (REQ-31/32): the event list can show all events, ARP,
ICMP, or drops without changing the engine. Click an ingress/egress row to
inspect observed MAC/IP addresses, EtherType, IPv4 TTL/length and exact 42
header bytes from the encoded/decoded frame, without retaining its payload.
On Mac, ICMP filtering hid ARP, an Echo Request exposed EtherType 0x0800,
TTL 64, IPv4 length 60 and matching captured bytes; ARP exposed 0x0806 and
expected addresses; Drops showed DisabledPort and NoArpReply. No project
state changed. Existing ID/packet tests and known wire vectors passed.
Full workspace gate: 46 tests; release and dev app built.

Twelfth checkpoint (REQ-12/14/15/16, TEST-ETH-02 / TEST-ENG-03): Ethernet II
now appends the four-byte IEEE CRC-32 FCS over header, payload and pad,
checks it before MAC learning or transport delivery, and reports
BadFrameCheckSequence independently. Counters and serialization include FCS;
port MTU excludes it. Fixed CRC vectors, a damaged in-flight virtual ARP
request and the subsequent successful scheduled retry passed. A three-switch
loop terminated at the hop bound without a fictitious ARP reply. The
scheduler stopped a zero-delay event chain without losing other queued
work. The local Echo receiver now records ReplyOffSubnet when the return
subnet mask prevents an Echo Reply. This is a local diagnostic, not a routed
ICMP error on the wire. On macOS, the built-in switch lab showed 2 frames and
142 B in each direction per port. Two connected PCs with /24 and /32 showed
ReplyOffSubnet, then returned a 2-tick Echo when both used /24. No user
projects modified. Offline workspace gate: 51 tests, release build, dev app,
201 dependency licenses. Ethernet reference:
[IEEE 802.3as draft, MAC frame/FCS](https://www.ieee802.org/3/as/public/0503/3d0_1_CMP.pdf#page=6).

Gate review at this checkpoint:
- TEST-ENG-01/02/03: order, cancellation/removal, overflow, repeatability,
  queue bounds, zero-delay event chain and recovery covered.
- TEST-ETH-01/02: learning/flooding, aging primitives, loop bounds,
  packet/header/length/FCS regressions; no VLAN or STP in this stage.
- TEST-LINK-01/02: connection, shutdown, missing Serial clock, speed/duplex,
  serialization, MTU and counters covered. Copper straight/cross-over and
  auto-MDI/MDIX, device power and complete media behavior need separate gates.
- TEST-IP-01: masks, duplicate IP, ARP, Echo, local drop diagnostics and
  IPv4 MTU covered. Gateway and routed TTL/traceroute are Stage 07.
- TEST-SIM-01: time/pause/step/filter checked natively for a single snapshot
  probe. Persistent multi-traffic/project simulation is not claimed.
- Full Stage 04 acceptance stays open pending link/UI scope and evidence.

### Copper pinout and native CNL round trip
- Cable inspector offers Auto, Straight-through and Crossover. Ethernet ports
  have an independent, on-by-default Auto-MDI/MDIX setting. In this simplified
  wiring model, switches use MDIX and the other profiles use MDI when fixed.
  With both ends fixed, like pinouts require crossover and unlike pinouts
  require straight-through; an adaptive end accepts either. Auto cable selects
  compatible wiring. This is not a PHY waveform or a vendor-specific speed/duplex
  profile. Reference: [Cisco Auto-MDIX link-state table](https://www.cisco.com/c/en/us/td/docs/routers/connectedgrid/switch_module_swcg/cgr-esm-configuration/config_interfaces.html).
- Wrong wiring stops frame transmission before ARP, shows a distinct cable/port
  operational state and produces WiringMismatch events. Explicit wiring or fixed
  ports require the copper-wiring CNL feature; legacy defaults are omitted.
- Native macOS: disabled Auto-MDI/MDIX on both connected PCs; straight cable
  showed a pinout mismatch and no ARP reply after the retry budget. Switched to
  crossover, got an echo reply in 2 ticks, saved to a throwaway CNL, closed,
  reopened, confirmed Crossover + Link up and got the same 2-tick reply again.
- 53 automated tests passed; offline Clippy, release build, dev app and 201
  dependency license checks passed. Device power and final Stage 04 gate review
  are still open.

### Power and operational status
- Power is a virtual device property, on by default and independent from both
  interface administration and running/startup copies. CNL declares
  device-power only when needed. The canvas dims downed cables while the
  inspector distinguishes local loss, remote loss and administrative shutdown.
- Simulator: frames are dropped with DeviceUnpowered before serialization to
  or reception by an unpowered device. A paused probe still intentionally owns
  a topology snapshot; use a new probe for edited topology. This is not a
  boot-delay, PoE or hardware power-cycle simulation.
- Native macOS PC–Switch–PC: with the switch off, the cable showed Peer has no
  power; the trace reported DeviceUnpowered on switch port 1, followed by
  NoArpReply. Switched power on and the same PC pair got an Echo reply in
  4 virtual ticks. The disposable scheme was discarded.
- Automated: blocked switch receives and learns nothing; recovery when
  re-powered; power round trip is independent from interface shutdown and
  startup restore. All 55 tests, Clippy, release/dev builds and license check
  passed. The built-in checks do not certify downstream routed gateway/TTL or
  the eventual persistent multi-traffic simulation.

### Handoff to Stage 05 — verified local-subnet scope
Ethernet now reserves separate transmit and pending receive slots for each
scheduled frame (16 each per port); delivery frees both even on FCS failure.
The current point-to-point medium has one peer and no propagation gap, so
the identical limits normally first report TxQueueFull on the sender. This
is a finite pending-frame model, not an independently paced receive NIC.
The test fills the queue, observes refusal without extra transmission, frees
a slot on a damaged frame, and sends another frame. Hosts reject mismatched
destination MACs for their own IPv4 address, and accept Ethernet broadcast
only for ARP requests in the supported protocol set. Unknown unicast floods
eligible links, never ingress; known same-ingress unicast is filtered.

| Gate | Evidence and scope |
|---|---|
| TEST-ENG-01–03 | Deterministic order, repeated CLI trace, cancellation/removal at scheduler boundary, zero-time/queue/overflow limits. No live topology mutation of a running copied probe. |
| TEST-LINK-01 | Native wrong pinout, power off, disconnected/admin-down and Serial clock checks; typed drop events and recovery. |
| TEST-LINK-02 | Serialization, MTU, speed/duplex, counters and bounded pending frames checked. Independent RX service and general link fault models not part of this checkpoint. |
| TEST-ETH-01/02 | Learning/flood/filter and TTL of table entries; FCS/length checked before acceptance, invalid destination filtered. No VLAN/STP. |
| TEST-IP-01 (local) | CIDR, duplicate addresses, ARP request/reply/retries, ICMP echo/asymmetric off-subnet; native PC–Switch–PC RTT 4 and explicit shutdown failure. Gateway, routed TTL and routed ICMP errors stay open for Stage 07. |
| TEST-SIM-01 (single probe) | Native paused/step/play/event filters; captured frame headers and reproducible equivalent CLI trace. Persistent multi-traffic simulation remains open. |

Final check for this checkpoint: 57 automated tests, offline format/Clippy,
release and native dev build, 201 dependency licenses. Same build opened on
Apple Silicon/Metal: built-in PC–Switch–PC got an Echo reply in 4 ticks with
ARP and ICMP trace; disabled destination returned DisabledPort/NoArpReply
instead of success. This is a usable dependency for Stage 05, not full G1,
a public merge, or a release. The later gates above remain explicitly open.
