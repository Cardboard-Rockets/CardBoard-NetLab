# Stage 10: protective IPv4 traffic filtering (in progress)

- Standard and extended named lists are ordered; first match wins and a
  configured list without a match denies traffic. IPv4 wildcard masks may
  be non-contiguous. This subset has exact TCP/UDP port matches and any port;
  only Extended rules may match protocol, destination or transport ports.
- A virtual router supports one list per interface and direction. An
  unassigned direction is unchanged; an assigned empty list denies IPv4.
  ARP is not an IPv4 packet and is outside this filter. Router local service
  and routed IPv4 packets pass the corresponding input/output rule checks.
- Decisions run on actual virtual frame delivery/emission; denied packets
  surface interface, direction and explicit rule number or implicit deny.
- CNL uses the optional `ipv4-acl` feature, with separate running/startup
  settings, no runtime state. No system networking or real sockets.
- Mac gate: 163 workspace tests, two explicit RIPv2/VLAN example tests,
  strict Clippy, locked offline release build and 202 dependency reviews.
  Verified ACLs by opening saved configuration and by sending ordinary
  virtual ICMP through two routers in both ingress and egress scenarios.
- Remaining: ACL console and GUI management, rule counters, TCP/ICMP
  stateful inspection, LAB-065, native desktop and complete G2 regression.

## Virtual console checkpoint

`ip access-list standard|extended NAME`, `permit` / `deny`,
`no RULE_NUMBER`, `ip access-group NAME in|out`, and their removal
commands update the shared running configuration. `show access-lists
[NAME]` shows ordered rules and implicit deny (not live counters).
The export declares lists before referencing them on interfaces; preflight
validates all edits on a detached project and preserves startup on apply.
The supported input remains bounded, sized for 32 lists of 128 rules.

Mac gate after CLI integration: 165 workspace tests, strict Clippy, locked
offline release build and 202 dependency reviews. GUI management and
inspection sessions are still pending.

## ICMP correlation checkpoint

Virtual Echo Request now carries an identifier and sequence on the wire;
Echo Reply copies them, and traceroute validates them in Time Exceeded
quotes. This is matching within the simulator, not authentication.
The 74 packet-core tests passed, including tagged frames, routes and a
wire test that distinguishes otherwise equal request quotes. Inspection
sessions themselves are not implemented yet in this checkpoint.

## ICMP inspection checkpoint

Named policies and interface/direction bindings persist independently of
ACLs and session state. The offline router opens an ICMP return path only
after it has queued an allowed forwarded Echo Request. A reply is matched by
router, both interfaces, source/destination and the Echo identifier/sequence.
It consumes the opening after forwarding; openings expire after 10 virtual
seconds, with at most 256 pending exchanges per simulation. Other packets
still use their original ACL decision. The two-router test proves the inside
ping succeeds and an outside-initiated echo is denied on the same topology.

macOS gate: 170 workspace tests, strict Clippy, locked offline release build,
and 202 dependency reviews. Inspection CLI, live status and TCP remain pending.

## Routed TCP prerequisite

The bounded virtual TCP exchange now resolves the selected gateway and
uses the routed Ethernet path when peers are in different IPv4 subnets.
Transport correlation uses the original source/destination, TCP header and
data; last-hop Ethernet addresses are validated by the receiver and are not
expected to be identical along routed hops. Two-router test verifies a
successful request/reply/close and failure with no return gateway. This is
routing, not yet TCP inspection. The complete macOS gate passed with 171
workspace tests, strict Clippy, locked offline release build and 202 reviews.

## TCP inspection checkpoint

The same router can now inspect ordinary forwarded TCP in the simulator's
bounded stop-and-wait profile. It keys the session to both interfaces and
both IP/port pairs. A queued SYN opens the state, the corresponding return
SYN-ACK and forward ACK establish it, and virtual data advances the expected
sequence positions in both directions. Close, refused connections, and idle
expiration retire state. The simulator retains at most 256 TCP sessions per
run. This model does not implement a general TCP window, out-of-order
reassembly, or an arbitrary connection tracker.

On a two-router topology, the inbound ACL denies unsolicited connections;
an inside-initiated exchange can receive its reply and close when TCP
inspection is enabled, and fails again when inspection is removed. The
packet tests also check virtual expiry and capacity. CLI management,
runtime diagnostics, LAB-065 and native desktop acceptance are pending.
