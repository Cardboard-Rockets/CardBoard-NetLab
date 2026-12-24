# CardBoard NetLab

CardBoard NetLab is an offline network simulator by CardBoard Rockets. It
runs virtual devices and packet-based exercises in a native macOS editor.
The current build is a development candidate, not an accepted 1.0 release.

- Build topologies, edit devices in the inspector or virtual console, and
  save projects as `.cnl`. Settings persist; live leases, packet queues and
  terminal history do not.
- Run IPv4 ping and traceroute, inspect packet events, and try DHCP, DNS and
  HTTP in the virtual network. There are offline lab fixtures for static
  routing, RIPv2, VLANs and interface filtering. Automated fixture coverage
  is not the same as a complete native walkthrough.
- [Test plan](TESTING.md) · [Development roadmap](ROADMAP.md) · [Architecture](ARCHITECTURE.md)

```sh
cargo run --locked --offline -p netlab -- demo 42
sh scripts/verify-foundation.sh
```

The demo prints its event trace and final counters. Repeating the same seed produces the same output. It does not open network sockets or change host networking. The timer fixture uses the seed to offset virtual time; it is separate from the packet lab.

In the desktop app, configure the IPv4 address and prefix of two PCs or
servers, connect their copper ports (directly or through a switch), then open
**Ping lab → Simple PDU**. Pick a source and destination and send an ICMP Echo,
or start paused and advance one scheduled event at a time. Click an event row
to inspect its headers, or filter by ARP, ICMP, and drops. The probe uses a
snapshot and never edits the open project or touches the host network.

**Ping lab → Examples** runs a standalone PC–switch–PC lab. The same example
is available from the terminal:

```sh
cargo run --locked --offline -p netlab -- lab-echo
cargo run --locked --offline -p netlab -- lab-echo --port-disabled
```

The first command traces ARP and ICMP in the standalone, same-subnet
fixture. The second reports a disabled virtual port and exits nonzero. That
fixture does not configure routes. For a routed IPv4 example see
LAB-05 in [TESTING.md](TESTING.md). Copper counters include Ethernet
FCS but not the preamble. General external packet import is not supported.

### Experimental autonomous Packet Tracer export

Choose **File → Save as Packet Tracer (.pkt, experimental)**. NetLab writes a
native file directly from the current validated project with its built-in Rust
writer and standard RustCrypto components. No running/installed Cisco app,
Python, script, native template, vendor firmware, external process, or network
access is needed for generation. The target reader tested is Packet Tracer
8.2.2 (macOS). It does not import PKT/PKA/PKZ.

The standalone writer constructs its own XML model, including device and port
references, logical positions, copper cable wiring, IPv4, VLAN, static routes,
DHCP server pools and CME configuration. Native 8.2.2 testing covers:

- 2811, 2960-24TT, PC-PT, Server-PT, 7960: direct ICMP, cross-VLAN isolation,
  DHCP and routed ICMP, both CME extensions (6000 and 7000) registered, rang,
  connected and disconnected across two network segments in an autonomously
  generated PKT. Initial ARP/STP/DHCP convergence can take simulated time.
- 1941, 2911 and ISR4331: standalone two-port routing and a combined three-router
  network with static routes, including the third GigabitEthernet port on 2911.
  Routers are assigned separate physical racks to prevent native rack-power
  allocation crashes without altering the logical topology.
- Router-PT: custom modular router with four GigabitEthernet and two
  FastEthernet interfaces; all six connections and routed ICMP verified.
- 3650-24PS (with AC power supply), Switch-PT, Hub-PT, Bridge-PT and Repeater-PT:
  both individual and combined copper-path ICMP tests passed; 3650's empty SFP
  slots are not counted as usable copper ports. Advanced L3/PoE, fiber/serial,
  router DHCP/relay and other device/protocol combinations require validation.

Model selection ranks compatible existing devices by capacity and actual port
speed; substitutions, port renames and downgrades are surfaced before saving.
Unsupported configurations fail explicitly; an existing file is never overwritten.
Do not advertise 100% compatibility or distribute the experimental writer as
release-grade until remaining native validation and format licensing review.

Container interoperability documentation: [python-pka-to-xml](https://github.com/izerhaf7/python-pka-to-xml)
(MIT; tested commit `23f1387f8bf5725c98215be7d7bb611c681a9484`); the NetLab writer
is independently implemented and only constructs own unprotected network files.
No proprietary Cisco binary, image, code, or assessment material is bundled.

Developer command:

```sh
cargo run --locked --offline -p netlab-project-format --example export_native_pkt -- practicals/PR8-VLAN10-20.cnl /tmp/lab.pkt
```

### Optional app-assisted bridge (fallback)

A generated script uses the documented Packet Tracer Script Module API to
construct a blank native document, select available models by required port
count/type and report port substitutions and speed downgrades. Save the
resulting document from Packet Tracer itself after checking the import result
and behavior. Unsupported CNL configurations are rejected, not silently stripped.

In NetLab choose File → Export for Packet Tracer (experimental) → Copy import
expression. In Packet Tracer create a **new empty document** and a temporary,
manually started PT Script Module (Application, Change User Interface,
Get Network Info, Change Network Info, Miscellaneous UI; no external network or
file privileges required). Open Debug, paste the expression and press Enter.
If it reports success, review the mappings, test the network and use File → Save
As `.pkt`. Remove the temporary module afterward. Never run on an existing project.
For developers, generate a script file with:

```sh
cargo run --locked --offline -p netlab-project-format --example export_packet_tracer -- practicals/PR8-VLAN10-20.cnl /tmp/lab.js
```

Import that JavaScript file into the module, choose Run File and invoke
`netlabImport()` in Debug explicitly. Native testing: the VLAN10/20 classroom
fixture was created in Packet Tracer 8.2.2 and reopened; within-VLAN ping passed
4/4 and cross-VLAN ping was blocked 0/4. The 10-device/9-link DHCP/CME classroom fixture was also generated by the bridge, saved in Packet Tracer and reopened. Both DHCP ranges and option 150 were retained; PC/Server Gigabit modules and phone power adapters were retained. DHCP renewal on all four clients succeeded, routed ping passed 4/4 after ARP convergence, and a GUI call from extension 6000 to 7000 rang, connected, and disconnected. The 7960 is limited to FastEthernet, so the simulated 1 Gbit/s handset port is reported as a downgrade. Other device models, cable media and application/protocol combinations still require native validation; release-level PKT support is not established.

## macOS editor prototype

```sh
cargo fetch --locked --target aarch64-apple-darwin
sh scripts/package-dev-macos.sh
open 'target/local-ui/CardBoard NetLab.app'
```

The development app uses Metal and works offline once dependencies are downloaded. Add devices from the catalog, select them to inspect, or double-click to open separate windows. Choose a cable type under Connections, click the first device and pick a compatible free interface, then click the second device and pick its interface. Hover the cable to see both endpoint names; click it to inspect/disconnect. The manual connector list is available in the inspector. Use File → Save or Open for the experimental local `.cnl` format; it preserves topology, not runtime timers. If the app closes with a recovery copy, File → Recover last draft opens it without overwriting the original project. Do not rely on this draft format for long-term storage. Queue a sample timer and use Step or F6. Change the UI language from View → Language / Вид → Язык without restarting.

## Supplied classroom exercises

Editable VLAN, IP telephony and opt-in WAN examples are in [practicals/](practicals/README.md). PR8.5 uses a simulated two-controller CME lesson, not a real telephony service.

## Offline virtual device CLI

Open a router or switch in the editor. CLI is a single terminal window: use `?` for help, Tab for completion, Up/Down for command history, Ctrl+C to interrupt and Ctrl+L to clear. `ping`, `traceroute`/`tracert`, `show ip interface brief`, ARP and MAC observation tables are available. **Text configuration** copies running/startup settings
or previews a pasted config before updating the running device. Only the
supported text fields are replaced; save to startup separately.

On a PC, IP Configuration changes the same IPv4 settings as the inspector.
Command Prompt supports local IPv4 ping and shows the most recently learned
neighbor with `arp -a`. To manage a router or switch from the PC, join their
Console ports and open the PC's Console tab. It uses a separate terminal session
from the device window. The virtual link and both device configurations survive
saving and reopening a project; terminal history does not.

To use the same interpreter without the editor, pass commands over stdin:

```sh
printf '%s\n' enable 'configure terminal' 'hostname Edge-A' end 'show running-config' |
  cargo run --locked --offline -p netlab -- device-cli router
```

`netlab config-preview router < config.txt` shows the current and proposed
settings of an ephemeral virtual router without writing to disk. Both commands
also accept `switch`. Neither command reaches the Mac terminal or the network.

## Offline DHCP lab

```sh
cargo run --locked --offline -p netlab -- lab-dhcp
cargo run --locked --offline -p netlab -- lab-dhcp --server-off
```

This standalone lab gives two virtual PCs distinct addresses via a switch.
It prints each Discover, Offer, Request and Ack, then runs PC-to-PC and
PC-to-server ping using the leased addresses. The second command reports a
powered-off virtual server and exits unsuccessfully. No host interfaces are changed.

In the desktop app, connect a Server and at least one PC, directly or
through a switch. Open the Server, set its IPv4/prefix, then configure a
DHCP pool on the same subnet. In each PC's IP Configuration select
Automatic (DHCP), then request an IPv4 address. Independent DHCP scopes deliver leases to their own LANs or relay paths. Visual edits do not clear active leases; network changes reconcile affected scopes. Saved projects retain configuration, not volatile leases.

On a Router, use the device console: configure the wired interface and
enter `ip dhcp excluded-address` and `ip dhcp pool <name>`. Define its exact
`network` and optional `default-router` and `dns-server`; `exit` applies
the validated pool and `abort` discards its draft. In privileged mode,
`show ip dhcp pool` lists the configured pools, and
`show ip dhcp binding` shows their current runtime leases for that router.
For a named pool in NetLab, `reservation hhhh.hhhh.hhhh IPv4` adds or
updates a virtual client's address, and `no reservation hhhh.hhhh.hhhh`
removes it. These are NetLab commands, not Cisco IOS syntax. The server
DHCP tab offers a PC picker for a direct server pool.
The PC prompt supports `ipconfig /renew` and `ipconfig /release`.

For a local DNS lab, set the pool's DNS IPv4 to the Server's address.
In the Server's DNS tab enable the service and save an A record (for
example, `lab.example` → `192.168.10.2`). After requesting the DHCP
address, enter `nslookup lab.example` in the PC Command Prompt. An unknown
name yields NXDOMAIN; disabling DNS yields timeout after requesting a
fresh DHCP lease. Settings save with the CNL project; leases do not.
DNS lookups never use the Mac's DNS or the internet.

To serve a virtual page, open the server's **HTTP** tab, enable the service,
and save `/index.html`. After the PC has a lease, open its **Web Browser**
tab and enter `http://lab.example/` (or use the server's virtual IPv4).
Go sends the request; Reload repeats it. The browser renders simple headings
and text without external assets or scripts. A missing file returns 404.

## Optional real Internet (macOS)

Open the included `practicals/WAN-OptIn.cnl` project, or connect an Internet Cloud
directly to a router's WAN port and configure a default route. In Router →
Config → WAN / Internet, check the virtual addresses and route. PC →
Desktop → Web Browser → Real WAN has a separate session opt-in and explicit
public IPv4 DNS and HTTP(S) request buttons. The host system's default route
is used, including an active VPN. TLS is verified by macOS; access to private
addresses, local networks, inbound connections and real ICMP is not supported.
The temporary permission resets on network edits or project close. There is
no automatic external traffic or full host-network bridge.

## License

Apache License 2.0. See [LICENSE](LICENSE).
