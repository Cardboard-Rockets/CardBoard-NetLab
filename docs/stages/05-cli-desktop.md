# Stage 05 — Virtual CLI and PC Desktop (in progress)

Base: stage/04-packet-core at b2e2a00. The local-subnet packet dependency is
verified. G1 is still tracked separately. Nothing is merged or published.

1. Add a shared, host-I/O-free CLI engine: a typed input registry, bounded
   command/response and independent session mode per terminal. Start with
   enable/disable, configure terminal, hostname, interface, shutdown/no
   shutdown, exit/end and read-only show. Unknown, incomplete, ambiguous or
   inaccessible commands must leave the project unchanged. Validate tokens
   and report positions. Sessions are not persisted configuration.
2. Persist eligible per-interface IPv4 for CLI/GUI and save/restore; keep
   Computer/Server host IPv4 on the existing shared model. Do not expose
   routed forwarding before its packet implementation. Implement copy/write,
   reload and canonical config output. Preflight bounded config batches on a
   copy and commit once or report line/position and leave state unchanged.
3. Bind native virtual device windows and headless to the same dispatcher.
   Build PC IP Configuration and Command Prompt; use real Stage 04 packet
   behavior for supported ping and ARP diagnostics. Provide explicit
   unavailable statuses for DHCP/DNS, routing/tracert and remote services until
   implemented. Terminal cable attaches only to the compatible simulated
   device; virtual inputs are never passed to the Mac shell or socket APIs.
4. Gate: TEST-CLI-01..04 and TEST-UI-04 for supported scope, including native
   positive and negative checks, independent sessions, GUI↔CLI parity,
   running/startup reload after CNL reopen, and headless parity. Record
   deferred protocol-specific cases as not covered, not green.
