# Stage 05 — Virtual CLI and PC Desktop (local scope verified)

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

## First checkpoint — command modes and source of truth
- `netlab-device-cli` is a workspace library with only the topology dependency.
  Per-session modes: user, privileged, global and interface. The typed registry
  supports case-insensitive unique prefixes (`conf t`, `sh int`), names and
  short aliases for copper and Serial interfaces, and byte-column diagnostics.
- Implemented `enable`, `disable`, `configure terminal`, `hostname`,
  `interface`, `shutdown`, `no shutdown`, `show interfaces`, `exit`, `end`.
  Shutdown writes the same port administration state as the inspector; read-only
  output uses operational state. For now hostname updates the topology label;
  it has not yet been split into running/startup values. Powered-off or
  ineligible devices reject execution; unknown syntax is not delegated.
- 4 focused tests (61 total) cover modes, case, ambiguous/missing tokens,
  column positions, bounded input, disabled ports, model parity, isolation of
  sessions and identification of unsupported devices. Format/Clippy, offline
  release build and 202 dependency licenses checked. No native terminal yet.

## Second checkpoint — running/startup configuration
- Added `ip address <address> <mask>`, `no ip address`, `copy running-config
  startup-config`, `write memory`, `reload`, `show running-config` and
  `show startup-config`. Addresses go on virtual router copper/Serial ports
  only; masks must be contiguous. Switch SVI and routed operation remain
  deferred; setting an address is not proof of forwarding.
- The configured hostname is now independent of the canvas label. The CLI
  prompt uses running hostname with label fallback. Both snapshots store
  hostname/interface IP separately; the CNL extension flag guards older
  readers. Reload restores current config and returns the invoking session
  to user mode. No host configuration or process is touched.
- Programmatic checks: invalid mask reports the exact column without mutation;
  CLI restores saved hostname, IP and shutdown; CNL reload independently
  round-trips both snapshots and keeps the topology name unchanged.
  Full offline workspace gate: 63 tests, Clippy, release build and 202
  dependency license passes. Nothing is visible in the native terminal yet.

## Third checkpoint — native router/switch terminal
- Each virtual router/switch owns a separate CLI session and bounded transcript.
  The terminal and inspector use the same project state; failed and read-only
  commands do not introduce history entries. Project replacement clears sessions.
- Native macOS check in an isolated QA bundle: entered privileged, global and
  interface modes; set `Edge-A` and `10.1.2.3/24`; shut the port down; saved
  the settings; and confirmed the error for an unknown command. The inspector
  independently displayed the matching hostname, address and disabled startup
  state. The original workspace and Cisco application were not used for QA.
- Offline workspace gate: 64 tests, Clippy, release build and 202 dependency
  licenses. Still pending: interface changes in the reverse direction, two
  simultaneous device windows, native CNL reload and the remaining CLI/PC tasks.

## Fourth checkpoint — command help and configuration preview
- The native session and headless tool share the command registry. `?` lists
  mode-specific choices, `Tab` completes a unique or exact choice in the device
  terminal; argument placeholders are not inserted as values.
- The router/switch text tab copies running or startup configuration, validates a
  pasted input with a line/byte-column error, and shows before/after before a
  separate Apply. No shell is called. Apply is one undoable change; stale
  previews are rejected. The supported running fields are replaced; startup,
  power, media settings, other devices and links are preserved.
- Headless commands operate on an ephemeral virtual Router or Switch. Input is
  bounded; success emits command output, and a bad command exits nonzero with
  a line/column and no partial stdout. Configuration preview never persists.
- Follow-up native evidence from the third checkpoint: toggling the interface
  on in the inspector appears in `show interfaces`; `reload` restored the
  saved disabled state and exited privileged mode.
- Native macOS QA: Tab expanded `en`; `show ?` listed the available `show`
  choices. An invalid mask left Apply disabled and pointed to the bad line and
  byte column. Correcting it showed the old/proposed config; Apply updated
  hostname/IP/admin state in the inspector but left startup enabled. One Undo
  reverted all three settings. 69 tests passed; offline Clippy, release build
  and review of 202 dependency licenses passed.

## Fifth checkpoint — virtual PC desktop
- A PC has IP Configuration and Command Prompt tabs in its own window.
  The PC and inspector use the same validated static IPv4 command and undo.
- `ipconfig` and `ipconfig /all` show live virtual state; `ping <IPv4>` uses
  the sim's real ARP/ICMP frames. `arp -a` shows only the neighbor learned
  during the last probe, not a persistent ARP table. Workspace edits invalidate
  that result. No DNS lookup, real network or host command execution occurs.
- Native Mac QA: a directly cabled PC pair configured from their device windows
  had matching inspector values; `ping 10.1.2.4` replied in two virtual ticks,
  and `arp -a` showed the learned virtual MAC. Powering the peer off cleared
  the old ARP entry and caused `NoArpReply`. `nslookup` reported unavailable.
- The second device window once opened behind the main window (reachable via
  macOS window cycling); bring device windows forward on explicit open.
  Console-cable access and native two-window/CNL round-trip remain pending.
  DHCP, DNS and routed traceroute remain deferred to their protocol stages.
- Offline full gate: 70 tests, Clippy, release build, 202 dependency licenses.

## Sixth checkpoint — console cable and native CNL round-trip
- PC Console attaches to a powered virtual router or switch via an operational
  console cable only. It has independent modes and history from the device
  terminal; both apply the same configuration to the target device. Unlinking,
  powering off, or replacing the link invalidates the session. Opening a
  different project clears PC and device sessions.
- Native macOS QA: opened Router 01 and PC 02 windows, changed the router from
  its PC Console, and saw the router's own separate user-mode prompt with the
  updated hostname. Saved the project to CNL; removing the cable disabled the
  PC console. Reopening the saved file brought back the cable and running
  hostname with a fresh session. Virtual reload then restored the different
  startup hostname. The check used an isolated QA app, not Cisco or a user file.
- Local gate: 71 tests passed, including wrong medium, power, cable removal and
  independent mode; Clippy, release build and 202 dependency licenses passed.
  TEST-CLI-01..04 and TEST-UI-04 checked for the local CLI/PC scope. Clipboard
  preview/apply and headless stdin cover text config; native config-file import
  was not tested. VLAN, DHCP, routing, SSH/Telnet, and a persistent ARP table
  are not part of this acceptance. G1 tracking, cross-platform QA and the final
  native full-project pass remain separate. No push or merge into main.
