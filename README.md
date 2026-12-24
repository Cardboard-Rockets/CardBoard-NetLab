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

Packet Tracer 8.2.2 compatibility is still under investigation. A separate
topology created through Cisco's documented scripting interface was saved and
reopened in Packet Tracer. Successful traffic in that file and two-way
exchange with NetLab have not been verified. NetLab does not offer standalone
`.pkt`, `.pka` or `.pkz` import/export.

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

## Ubuntu Linux desktop (platform/ubuntu)

Target: **Ubuntu 24.04 LTS** on AMD64/x86-64, with ARM64/aarch64 native CI
as an optional manually triggered secondary target. This branch uses native wgpu Vulkan/GL, X11 and
Wayland, and XDG Desktop Portal file dialogs. It preserves the same .cnl
format as macOS. No browser, Wine, VM or emulated IOS is required.

### Install and run

Download the matching architecture's `.deb` from a successful Ubuntu
workflow artifact or build locally below. Verify the included SHA-256
manifest (`sha256sum -c cardboard-netlab_*.sha256`, with both archives
present). Install the package:

```sh
sudo apt install ./cardboard-netlab_0.1.0_amd64.deb
netlab-desktop
# Open a project from the desktop file manager, or:
netlab-desktop --open /absolute/path/project.cnl
```

The portable tar.gz contains both binaries, README and license; extract it
and run `./netlab-desktop`. You must install the runtime dependencies
listed by the Debian package; the archive does not bundle Mesa, the
desktop portal, system libraries or CA certificates. Portability to other
Linux releases is not promised (Ubuntu 24.04 glibc baseline).

### Build from source on Ubuntu

```sh
sudo apt update
sudo apt install build-essential pkg-config libwayland-dev libxkbcommon-dev libx11-dev libxi-dev libxcursor-dev libxrandr-dev libegl1-mesa-dev libgl1-mesa-dev libvulkan-dev mesa-vulkan-drivers libgl1-mesa-dri libdbus-1-dev xdg-desktop-portal xdg-desktop-portal-gtk iproute2 curl ca-certificates
# Rust toolchain 1.100.1 (rustup); see rust-toolchain.toml.
cargo fetch --locked --target "$(rustc -vV | sed -n 's/^host: //p')"
sh scripts/verify-foundation.sh
sh scripts/package-ubuntu.sh
```

Packages and SHA-256 file are written to `target/ubuntu-packages/` (or
the configured Cargo target directory). The Ubuntu workflow builds and
tests AMD64 natively (ARM64 on manual opt-in if the runner is available),
checks licenses and starts the actual
packaged application on Xvfb with software Vulkan. This is startup smoke,
not interactive native Wayland or full desktop QA. On a machine without a
working Vulkan driver, set `WGPU_BACKEND=gl` to choose the compiled GL
backend. Use a normal logged-in desktop session with working D-Bus and the
appropriate XDG portal backend for file pickers.

The state directory is `${XDG_STATE_HOME:-$HOME/.local/state}/cardboard-netlab`.
Preferences and recovery copies live there, separately from user-chosen
project files. Backups and normal project saves keep the existing atomic
archive write protections. Device file and SVG export refuse overwrites.
File shortcuts use Ctrl+S (save), Ctrl+Z / Ctrl+Shift+Z (undo/redo) and
Ctrl+F (topology search).

The virtual network remains offline by default. **Real WAN** remains an
explicit, per-project authorization for bounded DNS/HTTP/HTTPS requests.
It uses the current Linux IPv4 policy-routing default, including
recognized full-tunnel VPN defaults (and paired /1 VPN defaults), and
pins the connection to the selected interface. Private, special-use,
local interface prefixes, gateway/peer targets, unsupported or
more-specific routes, redirects, proxy environment and unverified TLS
are rejected. No root permission, TUN/TAP creation, automatic internet
access or inbound listener is required. Unsupported policy routes,
multipath, unavailable `ip`, interface-binding or CA trust fail closed;
the rest of the simulator remains usable. VPN routing and desktop portal
behavior should be verified on your actual Ubuntu desktop before relying
on this branch.
