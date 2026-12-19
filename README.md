# CardBoard NetLab

An offline network simulator in development by CardBoard Rockets. The current prototype includes a deterministic timer engine and a native topology editor. An offline packet-engine prototype runs an IPv4 echo lab through a simulated switch.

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

The first command traces ARP and ICMP. The second reports a disabled
virtual port and exits unsuccessfully. Copper counters include Ethernet FCS
but not the preamble. IPv4 traffic is local-subnet only; there is no routing
or general packet import. UDP is supported in the packet engine only; Serial
in the editor is a clock and transfer-time diagnostic, not yet a routed link.

Packet Tracer 8.2.2 integration remains experimental. A disposable topology created through Cisco's documented scripting interface saved and reopened natively. That is not standalone .pkt import/export support.

## macOS editor prototype

```sh
cargo fetch --locked --target aarch64-apple-darwin
sh scripts/package-dev-macos.sh
open 'target/local-ui/CardBoard NetLab.app'
```

The development app uses Metal and works offline once dependencies are downloaded. Add devices from the catalog, select them to inspect, or double-click to open separate windows. Select a free port in the inspector, then select another device and compatible free port to connect them. Select an occupied port to disconnect it. Use File → Save or Open for the experimental local `.cnl` format; it preserves topology, not runtime timers. If the app closes with a recovery copy, File → Recover last draft opens it without overwriting the original project. Do not rely on this draft format for long-term storage. Queue a sample timer and use Step or F6. Change the UI language from Language / Язык without restarting.

## Offline virtual device CLI

Open a router or switch in the editor. Its terminal supports `?` for help
and Tab for completion. **Text configuration** copies running/startup settings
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
Automatic (DHCP), then request an IPv4 address. Configure all PCs before
requesting addresses: edits to the project clear runtime leases.

On a Router, use the device console: configure the wired interface and
enter `ip dhcp excluded-address` and `ip dhcp pool <name>`. Define its exact
`network` and optional `default-router` and `dns-server`; `exit` applies
the validated pool and `abort` discards its draft. In privileged mode,
`show ip dhcp pool` lists the configured pools, and
`show ip dhcp binding` shows their current runtime leases for that router.
The PC prompt supports `ipconfig /renew` and `ipconfig /release`.

For a local DNS lab, set the pool's DNS IPv4 to the Server's address.
In the Server's DNS tab enable the service and save an A record (for
example, `lab.example` → `192.168.10.2`). After requesting the DHCP
address, enter `nslookup lab.example` in the PC Command Prompt. An unknown
name yields NXDOMAIN; disabling DNS yields timeout after requesting a
fresh DHCP lease. Settings save with the CNL project; leases do not.
DNS lookups never use the Mac's DNS or the internet. This does not yet
include the virtual HTTP browser.

## License

Apache License 2.0. See [LICENSE](LICENSE).
