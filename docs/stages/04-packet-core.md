# Stage 04 — Offline packet engine (in progress)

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
