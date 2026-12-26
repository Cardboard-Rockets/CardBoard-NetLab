<div align="center">
  <img src="apps/desktop/assets/netlab-header.png" width="360" alt="CardBoard NetLab logo">
  <h1>CardBoard NetLab</h1>
  <p><strong>A virtual networking laboratory.</strong></p>
  <p>Design topologies, configure devices, explore packets and test networks without physical equipment.</p>
  <p><a href="README.md">Русский</a> · <a href="https://github.com/Cardboard-Rockets/CardBoard-NetLab/releases/tag/v3.3.0">Download 3.3</a> · <a href="https://cardboard-rockets.github.io/CardBoard-NetLab/">Project website</a> · <a href="LICENSE">Apache-2.0</a></p>
</div>

## About

**CardBoard NetLab** is a free, open-source computer network simulator by CardBoard Rockets. It is designed for students, teachers and anyone who wants to learn networking hands-on, from connecting two computers to setting up routed networks with VLANs, DHCP, DNS, access rules and IP telephony.

NetLab simulates a network inside the application instead of merely drawing its diagram. Packets travel through virtual interfaces, links, forwarding and routing tables. Reachability depends on configuration and the actual paths in the virtual topology. PCs with identical IP addresses on two disconnected LANs, for example, do not interfere with each other.

NetLab is a standalone native Rust desktop application with Russian and English interfaces. Ordinary lab exercises do not require Internet access, physical routers or an installed Cisco Packet Tracer application.

## Download and install

Current release: **3.3.0**. The installers and SHA-256 checksums are available in [GitHub Releases](https://github.com/Cardboard-Rockets/CardBoard-NetLab/releases/tag/v3.3.0).

| OS | Architecture | Installer | Installation |
|---|---|---|---|
| macOS | Apple Silicon (ARM64) | [DMG](https://github.com/Cardboard-Rockets/CardBoard-NetLab/releases/download/v3.3.0/CardBoard-NetLab-3.3.0-macos-arm64.dmg) | Open the image and drag the app into Applications. |
| Windows 10/11 | x86-64 | [Setup.exe](https://github.com/Cardboard-Rockets/CardBoard-NetLab/releases/download/v3.3.0/CardBoard-NetLab-3.3.0-windows-x86_64-Setup.exe) | Open the installer and follow its instructions. |
| Ubuntu 24.04 | AMD64 | [DEB](https://github.com/Cardboard-Rockets/CardBoard-NetLab/releases/download/v3.3.0/cardboard-netlab_3.3.0-1_amd64.deb) | Install with the package manager (command below). |

```bash
sudo apt install ./cardboard-netlab_3.3.0-1_amd64.deb
```

The macOS build is ad-hoc signed, not Apple-notarized; Windows Setup is not Authenticode-signed. The OS may show warnings. Verify the download source and checksum, and do not disable system protection globally. NetLab 3.3 has been launched natively on macOS, passed native Ubuntu tests and CLI checks, and undergone Windows cross-build and installer payload verification. Native graphical and installer execution coverage on Windows and Ubuntu is still incomplete.

## Features

| Area | What you can learn and simulate |
|---|---|
| Workspace | Pan and zoom, minimap, search, place and move groups of devices, add text notes, copy topology fragments, bend cables, undo and redo. |
| Devices | PCs, servers, routers, switches, hubs, bridges, repeaters, Internet Cloud, access points, laptops, smartphones and IP phones. Configurable chassis, interfaces and equipment models. |
| Connections | Automatic connection or manual selection of Ethernet, Serial, Fiber and Console ports; link effects, status and endpoint tooltips. |
| Switching | Ethernet, ARP, MAC tables, access/trunk VLANs, STP/RSTP, EtherChannel (LACP/PAgP), DTP, VTP and neighbor discovery. |
| Routing | IPv4 and IPv6, static routes, RIPv2/RIPng, educational OSPF, EIGRP and HSRP models, SVI and inter-VLAN routing. |
| Address assignment | Static IP and prefix, DHCPv4/DHCPv6, relay, reservations, SLAAC and IPv6 neighbor discovery. |
| Services | DNS, HTTP and static websites, FTP/TFTP, educational mail, NTP, Syslog, SNMP and AAA; server configuration and client utilities. |
| Diagnostics | Ping and traceroute/tracert over virtual paths, protocol event inspection, PDUs, log filters, address, route, MAC and ARP tables. |
| Security | ACLs, interface filtering, virtual NAT, firewalls, DHCP snooping, Dynamic ARP Inspection, port security, passwords and CLI access restrictions. |
| Wireless | SSID association and educational security settings, transparent bridging to the wired LAN through an AP, DHCP and packet delivery. |
| IP telephony | CME-style controller configuration, DHCP option 150, extensions, dial peers, dialing, answering and educational media packet tests; attach a PC through the separate phone port. |
| Projects | Local `.cnl` files, virtual web server asset import, draft recovery, SVG export and experimental Packet Tracer export. |

Protocols and equipment models are designed for teaching scenarios. This list does not imply full compliance with every production standard, device or combination of settings.

## Quick start: your first LAN

1. Create a new project. Place two PCs and a switch onto the workspace.
2. Select the automatic cable tool and connect each PC to the switch. To choose ports manually, select a specific cable type.
3. Double-click the first PC → **Desktop → IP Configuration**. Set `192.168.10.10/24`. Assign `192.168.10.20/24` to the second PC; no gateway is needed within one subnet.
4. On the first PC, open **Desktop → Command Prompt**, type `ping 192.168.10.20` and inspect the result. If it fails, check ports, subnet masks, VLANs and links first.
5. Use **Ping lab → Simple PDU** to inspect individual packet events and headers, one step at a time.
6. Save your topology with **File → Save** in `.cnl` format.

Disconnect the second PC and ping again: the result reflects a missing packet path, not just matching addresses.

### Console and visual configuration

The virtual terminal supports command history, `?` help, Tab completion, Ctrl+C and Ctrl+L. Commands are typed in the same window. Config/Services settings use the same command interpreter as the CLI: an IOS-style equivalent when available, or the `netlab` extension otherwise. For protected console settings, authenticate in the virtual CLI first.

Example for a router with a GigabitEthernet0/0 port (the interface name depends on the equipment model):

```text
enable
configure terminal
interface GigabitEthernet0/0
ip address 192.168.10.1 255.255.255.0
no shutdown
end
show ip interface brief
```

For NetLab-specific settings use `netlab help`, `netlab schema`, `netlab show` and `netlab set`. This is a virtual console, not your host operating system shell.

### Workspace controls

| Action | Control |
|---|---|
| Repeat device or cable placement | Shift or Repeat toggle |
| Cancel the selected tool | Esc |
| Select multiple devices | Shift-click or selection marquee |
| Copy / cut / paste | Ctrl/Cmd + C / X / V |
| Delete selection | Delete / Backspace |
| Undo / redo | Ctrl/Cmd + Z / Y or Shift+Z for redo |
| Open device panel | Double-click |

Copying a topology fragment preserves relative positions, internal connections and their bends, and device settings. Pasted devices get new identities; static IP addresses are retained, so check for conflicts. External links and active DHCP leases are not copied.

## Sample labs

Open an included project with **File → Open**. Use Save As to keep your own changes in a new copy.

| Exercise | File | What to test |
|---|---|---|
| VLAN | [VLAN 10/20](practicals/PR8-VLAN10-20.cnl) | Same-VLAN reachability and inter-VLAN isolation. |
| IP telephony | [Two controllers](practicals/PR8.5-IP-Telephony-2811.cnl) | DHCP, phone registration and calls 6000 ↔ 7000. |
| HTTP | [Multi-asset website](practicals/HTTP-Multi-Asset.cnl) | Visit `http://192.168.50.20/` in the virtual browser and check CSS and local assets. |
| WAN | [Opt-in gateway](practicals/WAN-OptIn.cnl) | Configure virtual PAT; permit an explicit external request only if needed. |

## Project formats and simulation boundaries

- **CNL** is NetLab's own project format for topologies, configurations, devices, cables, notes and virtual assets. Validated DHCP preferences are used on reacquisition; active timers, Wi-Fi associations, calls and CLI sessions are not stored as live state. Keep backups of important projects.
- **Packet Tracer** — experimental standalone `.pkt` export from the File menu, without launching Cisco. Device selection considers interface requirements; substitutions and incompatibilities are reported explicitly. Selected Packet Tracer 8.2.2 scenarios have been tested, including VLANs, routing, DHCP and CME calls. This is not a full compatibility guarantee: Wi-Fi/APs, smartphones, advanced management settings and other features may be rejected. PKT/PKA/PKZ import is not supported.
- **HTTP** — native rendering of static HTML and a CSS subset, common image formats, links and bounded playback of supported audio. Virtual servers support new files and website folder imports. JavaScript, DOM APIs and complete web applications are not implemented.
- **Virtual security** — CLI, SSH/Telnet, Wi-Fi and telephony signaling model educational interactions; they are not implementations of real cryptographic protocols, radio equipment or a production phone network. Do not put real passwords in lab projects.
- **Real Internet** — a separate, session-scoped WAN opt-in. Supported host adapters (macOS and experimental Linux) allow explicit DNS/HTTP(S) requests to public IPv4 addresses through the virtual network and host route. VPN support depends on the platform; private networks, inbound traffic, real ICMP, a full host network bridge and automatic browsing are not provided. Windows 3.3 has no such host adapter. Ordinary lab work remains offline.

## Build from source

This repository is a Rust Cargo workspace (edition 2024). The toolchain is pinned in `rust-toolchain.toml` (1.100.1). Architecture:

| Component | Purpose |
|---|---|
| [apps/desktop](apps/desktop) | Native egui/eframe editor, wgpu rendering, device panels and workspace. |
| [apps/cli](apps/cli) | Command-line teaching scenarios and device interpreter without the GUI. |
| [crates/topology](crates/topology) | Device, port, link, configuration and topology types. |
| [crates/simulation-core](crates/simulation-core) | Deterministic virtual time and events. |
| [crates/packet-core](crates/packet-core) | Packet engine, protocols and virtual network delivery. |
| [crates/device-cli](crates/device-cli) | Command parsing, terminal state and device configuration changes. |
| [crates/project-format](crates/project-format) | Project serialization, validation and interchange formats. |

Source branches: [main (macOS)](https://github.com/Cardboard-Rockets/CardBoard-NetLab/tree/main), [platform/windows](https://github.com/Cardboard-Rockets/CardBoard-NetLab/tree/platform/windows), [platform/ubuntu](https://github.com/Cardboard-Rockets/CardBoard-NetLab/tree/platform/ubuntu). Select the branch for your OS. Install Rust via rustup and a native toolchain: Xcode Command Line Tools for macOS, MSVC build tools for Windows, and compiler plus X11/Wayland, XKB, EGL/OpenGL/Vulkan and D-Bus libraries for Ubuntu (see the branch workflow for exact packages).

```bash
git clone https://github.com/Cardboard-Rockets/CardBoard-NetLab.git
cd CardBoard-NetLab
# Windows: git switch platform/windows
# Ubuntu:  git switch platform/ubuntu
cargo fetch --locked
cargo run --locked -p netlab-desktop
cargo test --workspace --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Once dependencies are fetched, add `--offline` to Cargo commands. Try the command-line labs without opening the GUI:

```bash
cargo run --locked -p netlab -- lab-echo
cargo run --locked -p netlab -- lab-dhcp
cargo run --locked -p netlab -- demo 42
```

Each runs an isolated teaching scenario without changing host network settings. Negative scenarios are available as `lab-echo --port-disabled` and `lab-dhcp --server-off`. For building packages see `scripts/package-release-macos.sh`, `scripts/package-windows.ps1` (Windows) and `scripts/package-ubuntu.sh` (Ubuntu).

## Feedback and license

When reporting a problem via [Issues](https://github.com/Cardboard-Rockets/CardBoard-NetLab/issues), include your OS, NetLab version, a minimal reproducible topology (without personal information or real passwords), reproduction steps and expected behavior.

Source code is licensed under the [Apache License 2.0](LICENSE). Copyright and third-party notices: [NOTICE](NOTICE).

CardBoard NetLab is an independent CardBoard Rockets project. Cisco and Packet Tracer are third-party names identifying interoperability targets. NetLab is not affiliated with Cisco and includes no Cisco firmware, application binaries, native templates or assessment materials.
