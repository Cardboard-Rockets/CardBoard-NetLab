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
Unsupported configurations fail explicitly; an existing file is never overwritten. The new Wi-Fi AP and management/HTTP asset configurations are not yet validated for native PKT export; unsupported states are rejected rather than silently downgraded.
A manually configured SCCP handset with DHCP is translated to Cisco option-150
provisioning only if the virtual network verifies the same CME and unique
assigned extension. The conversion is reported; the original CNL is unchanged.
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

The macOS development app uses Metal; the Windows build uses Direct3D 12 or Vulkan. Both work offline once dependencies are downloaded. Select a device from the catalog and click the workspace to place it; hold Shift during placement or enable Repeat to place another of the same type. Esc cancels the tool. Select existing devices to inspect, or double-click to open movable, resizable device panels within the main application. Several panels may stay open at once; the toolbar’s Device panels menu brings any opened device to the front or closes one/all panels without changing the saved topology. Device panels share the root renderer rather than creating native child windows, so the desktop window manager cannot hide a new PC window behind the main app. The separate read-only topology presentation is unchanged. Automatic cable chooses both compatible free data interfaces itself; explicit cable types always display both port pickers. Shift or Repeat keeps the cable tool selected after a completed connection. Hover the cable to see both endpoint names; click it to inspect/disconnect. The manual connector list is available in the inspector. Use File → Save or Open for the experimental local `.cnl` format; it preserves topology, not runtime timers. If the app closes with a recovery copy, File → Recover last draft opens it without overwriting the original project. Do not rely on this draft format for long-term storage. Queue a sample timer and use Step or F6. Change the UI language from View → Language / Вид → Язык without restarting.

Select multiple devices using Shift-click or a marquee on the workspace. Ctrl/Command+C copies the selection, Ctrl/Command+X cuts it, and Ctrl/Command+V pastes the fragment at the current canvas cursor; all internal links and bends, device configuration and relative positions are kept. New device identities are allocated; configured addresses stay the same. Links to unselected devices and active DHCP leases are not copied. Backspace/Delete removes the selection. Ctrl/Command+Z undoes and Ctrl/Command+Y or Ctrl/Command+Shift+Z redoes a complete operation. These shortcuts do not intercept text editors or the device terminal. The schematic clipboard is private to the running application; the OS clipboard contains a non-secret marker rather than configuration data.

## Supplied classroom exercises

Editable VLAN, IP telephony, multi-resource HTTP and opt-in WAN examples are in [practicals/](practicals/README.md). PR8.5 uses a simulated two-controller CME lesson, not a real telephony service.

## Offline virtual device CLI

Open a router or switch in the editor. CLI is a single terminal window: use `?` for help, Tab for completion, Up/Down for command history, Ctrl+C to interrupt and Ctrl+L to clear. `ping`, `traceroute`/`tracert`, `show ip interface brief`, ARP and MAC observation tables are available. **Text configuration** copies running/startup settings
or previews a pasted config before updating the running device. Only the
supported text fields are replaced; save to startup separately.

Device Config/Services edits submit actual command strings to the same
local console session and parser as the device CLI tab. The terminal shows
the real prompts, commands, replies and history without a separate source
label. Ordinary router/switch edits prefer equivalent IOS-style commands. For settings without an IOS-style
syntax (including host addresses and server services), use the NetLab
extension in the CLI tab on any device or PC Command Prompt:

```
netlab help
netlab set host-ipv4 {"address":"192.168.10.10","prefix":24}
netlab set host-gateway "192.168.10.1"
netlab show host-ipv4
netlab schema ftp
netlab set ftp {"enabled":true,"allow_reader":true,"allow_writer":false,"files":[]}
netlab save
```

On managed devices, enable or enter global configuration mode before changing
settings. `netlab set interface-ipv4 0 {"address":"192.168.10.1","prefix":24}`
is the same typed operation as entering a router interface and setting its
address in IOS syntax. `netlab batch ["host-ipv4 {\"address\":\"192.168.10.10\",\"prefix\":24}","host-gateway \"192.168.10.1\""]`
accepts an array of complete setting/value entries and rolls back the full
batch if one value or device constraint is invalid. GUI edits do not bypass
console login or an enable secret: authenticate in the local CLI tab first
and return from a nested configuration draft before retrying the edit.
Private payloads use the same redaction in typed and GUI-submitted commands.
`netlab show` reads current values and `netlab schema` provides safe examples
where available; private configurations intentionally omit current content.
The JSON extension uses NetLab's own typed schema, not Cisco IOS syntax, and
supports bounded manifests for large service files. Module installation,
physical power switches, standalone device-file operations and topology
edits continue to use their dedicated physical/editor controls.

On a PC, IP Configuration changes the same IPv4 settings as the inspector.
Command Prompt uses four actual virtual ICMP probes by default, reports received bytes, measured simulated RTT, IPv4 TTL and loss, and shows the learned neighbor with `arp -a`. Traceroute probes successive TTLs and reports only returned hops. Duplicate IP addresses on disconnected LANs/VLANs do not conflict globally. When an IPv4 mask is omitted, the classful /8, /16 or /24 is suggested; explicit prefixes and masks are preserved.

To manage a router or switch from a PC, join their Console ports and open Desktop → Terminal. The separate Remote console app (or PC commands `ssh -l admin <IPv4-or-lab-DNS-name>` and `telnet <IPv4-or-lab-DNS-name>`) supports virtual management over actual simulated TCP, with independent `enable password` / `enable secret` (secret takes precedence), `username ... privilege ... secret`, `line console 0`, separate VTY ranges 0–15, `login`, `login local`, `transport input ssh telnet`, and standard named/numeric `access-class ... in` restrictions. The router/switch Access tab edits a standard ACL and line/password/user policies through the same command interpreter. AUX configuration is accepted for routers, but a separate physical AUX connection and concurrent VTY occupancy are not simulated. SSH requires the virtual domain/key setup. These are NetLab teaching sessions, not real encrypted SSH or real Telnet sockets. Credentials are lab-only; use no real passwords. The links and settings survive reopening; terminal sessions/history do not. Physical project-editor access does not require virtual CLI passwords; configuration commands sent to a managed device console do.

A dedicated Wi-Fi access point is available in the catalog. Configure its virtual SSID and protection, connect its FastEthernet uplink to a LAN, then associate a PC in Desktop → Wireless using matching lab credentials. The AP acts as a Layer-2 bridge, so DHCP, DNS and packet routing follow the wired LAN, not a separate fake network. Radio authentication is an educational association model, not an RF or WPA encryption implementation.

The Laptop and Smartphone catalog models have built-in virtual Wi-Fi and automatic IPv4 enabled on placement. In Desktop → Wi-Fi (also available in Config), choose a discovered virtual SSID and enter its lab password; authenticated clients use the AP's actual packet-engine bridge and obtain IPv4/DNS from the wired LAN's DHCP server. The laptop has a GigabitEthernet connector and an RS232 console port; plugging in Ethernet disconnects its Wi-Fi association. Desktop → Terminal can use the separate console cable. The smartphone has no Ethernet jack. Active authenticated radio relationships are drawn as dashed cyan Wi-Fi overlays, not physical cables. Other station joins/leaves do not revoke unaffected DHCP leases; the actual forwarding path is revalidated. Their schematic and lab credentials persist in CNL; live associations do not. Rejoin Wi-Fi before acquiring a lease. Autonomous PKT export rejects both models until native compatibility has been verified; it never silently remaps them to a wired PC.

To use the same interpreter without the editor, pass commands over stdin:

```sh
printf '%s\n' enable 'configure terminal' 'hostname Edge-A' end 'show running-config' |
  cargo run --locked --offline -p netlab -- device-cli router
```

`netlab config-preview router < config.txt` shows the current and proposed
settings of an ephemeral virtual router without writing to disk. Both commands
also accept `switch`. Neither command reaches the host terminal or the network.

## Synthetic routed Wi-Fi classroom lab (bob)

Generate a fresh offline reproduction (not a PKT import) with the documented synthetic credentials:

```sh
cargo run -p netlab-desktop --example bob_network -- /tmp/bob-synthetic.cnl
```

The fixture has a 192.168.44.0/24 LAN, ISR4331 gateway .5, DHCP/DNS server .2, switch VLAN 1 management address .55 and an offline HTTP server 8.8.8.8. The DHCP form excludes a final subnet broadcast address (entering 250 users from .6 results in 249 usable slots); DHCP also avoids configured static addresses including SVIs. Request DHCP on the three wired laptops; on Laptop4 and Smartphone0 select the `Synthetic lab` WPA2 network and use `synthetic-password`, then obtain DHCP. `ping google`, `nslookup google` and `http://google` are wholly virtual. The RS232-only Laptop5 can open Terminal separately; live associations and leases are not invented on file open. The example uses no original PKT data or real credentials. Only the Admin laptop (.4) passes VTY ACL 1 on R0 and Switch; `telnet r0` and `telnet sw0` use virtual DNS. Demonstration Telnet password: `lab-vty`; console password: `lab-console`; privileged enable password: `lab-enable`. The original unused ISR4331 GigabitEthernet0/0/2 is shut down, with existing console/NIM endpoint IDs preserved. Full native PKT export of this security/Wi-Fi lab is not verified and unsupported states must fail explicitly.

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
Automatic (DHCP), then request an IPv4 address. Independent DHCP scopes deliver leases to their own LANs or relay paths. Visual edits do not clear active leases; network changes reconcile affected scopes. Saved projects retain DHCP address preferences and reacquire them through real DHCP on reopen; stale or unreachable preferences are rejected. Live lease timers are not saved.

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
fresh DHCP lease. Settings and validated DHCP address preferences save with the CNL project; live lease timers do not.
Virtual DNS lookups never use the host's DNS or the internet.

To serve a virtual page, open the server's **HTTP** tab, enable the service,
and save `/index.html`. After the PC has a lease, open its **Web Browser**
tab and enter `http://lab.example/` (or use the server's virtual IPv4).
Go sends the request; Reload repeats it. Use New text file to edit HTML/CSS directly, Import file to copy a local asset, Import into path to choose its virtual path, or Import website folder to copy a full static directory. The native browser renders a bounded static HTML/CSS subset, PNG/JPEG/BMP images, links and explicit controls for supported audio files. Each resource travels through virtual TCP. JavaScript and automatic host/external traffic are not supported. Unknown binary types may be served without a preview. Text has no fixed character cap, but storage is bounded to 8 MiB per file, 16 MiB per server and 32 MiB per project. A missing file returns 404.

Try `practicals/HTTP-Multi-Asset.cnl`, then browse `http://192.168.50.20/` from Browser-PC.

## Optional real Internet (macOS)

Open the included `practicals/WAN-OptIn.cnl` project, or connect an Internet Cloud
directly to a router's WAN port and configure a default route. In Router →
Config → WAN / Internet, check the virtual addresses and route. PC →
Desktop → Web Browser → Real WAN has a separate session opt-in and explicit
public IPv4 DNS and HTTP(S) request buttons. The host system's default route
is used, including an active VPN. TLS is verified by macOS; access to private
addresses, local networks, inbound connections and real ICMP is not supported.
The temporary permission resets on network edits or project close. There is
no automatic external traffic unless you explicitly open the visual page action,
and no full host-network bridge.

**Open real page + assets** is an experimental visual GET browser, distinct
from the older one-packet raw **Real HTTP(S) GET** diagnostic. Enter an explicit
`http://` or `https://` URL and click the visual action after allowing WAN.
It uses native, inert HTML and basic CSS rendering and can fetch linked
stylesheets, supported PNG/JPEG/BMP images and CSS background-image URLs.
Each public DNS lookup and resource GET travels through the PC's virtual
network, router, ACL/NAT and WAN boundary; returned bytes traverse real
segmented virtual TCP with acknowledgments. Real host TLS is validated.
The page action permits up to 24 resource/redirect GETs, at most four
redirects per requested resource, 64 KiB inclusive headers per response,
1 MiB per page and a bounded 40-second loading window. Oversized, compressed,
unsupported or inaccessible resources are rejected rather than displayed as
complete. HTTPS-to-HTTP downgrades and non-public destinations are blocked.
Navigating an anchor is a separate explicit request; ordinary virtual browser
links never fall back to the real Internet.

This is **not a full modern browser**: JavaScript, the DOM APIs, login, POST,
cookies, WebSocket, streamed media, SVG and advanced CSS/browser layout are
not implemented. Script-dependent sites may show incomplete or blank content.
A separate throwaway headless Chromium process was evaluated on macOS, but its
own multiprocess sandbox failed under OS network-denial isolation. We do not
disable either sandbox, use the user's browser profile, or substitute a
network-capable host WebView. A future complete browser requires a separately
validated network-denied rendering process and a request interception bridge,
not merely proxy flags or a rendering engine with direct sockets. The real
host adapter is macOS-only in this branch; other platforms fail closed until
their own adapters are integrated and verified.

## License

Apache License 2.0. See [LICENSE](LICENSE).

IP phones expose two Ethernet ports: `Switch` (uplink, original port index 0) and `PC` (downstream, index 1). Existing CNL files keep their links. A powered handset passes untagged Ethernet traffic from the attached PC, while a distinct configured voice VLAN uses tagged frames on the uplink; the PC cannot inject those tags. Both Packet Tracer export paths map the jacks by name. Native PT validation of a phone with an attached PC remains separate from the NetLab packet-engine tests.

## Windows 10/11 x64 — version 3.3.0 (`platform/windows`)

The release setup is a genuine per-user NSIS installer
(CardBoard-NetLab-3.3.0-windows-x86_64-Setup.exe). It installs to
%LOCALAPPDATA%/Programs/CardBoard NetLab, adds a Start menu entry and
registered uninstaller, and does not require administrator access. The
uninstaller removes only the installed files; project/preferences/recovery
data and unrelated files are not removed. The optional portable ZIP contains
the same x64 desktop CardBoard NetLab.exe and CLI netlab.exe.
Both packages are unsigned (Windows may show a SmartScreen warning).

Windows 10 22H2 / Windows 11 x64 with a Direct3D 12 or Vulkan graphics driver
is the target. Build on Windows with Rust 1.100.1, the Visual Studio C++ Build
Tools (MSVC x64 and Windows SDK), NSIS and 7-Zip:

    rustup target add x86_64-pc-windows-msvc
    cargo run --locked --target x86_64-pc-windows-msvc -p netlab-desktop
    ./scripts/package-windows.ps1

For a genuine GNU Windows x64 cross-build on macOS/Linux, install
MinGW-w64, NSIS, 7-Zip and Rust's official Windows GNU target:

    rustup target add x86_64-pc-windows-gnu
    ./scripts/package-windows-gnu.sh /absolute/path/to/release-directory

The packaging script verifies the x64 PE desktop/CLI architecture, their
subsystems and imported libraries, compiles the NSIS installer, independently
extracts it with 7-Zip and compares every installed payload file byte. A
SHA-256 checksum, build provenance and original dependency/toolchain notices
are included. The native Windows CI runs tests, creates the installer,
installs it silently, checks payload hashes, launches the installed CLI and
desktop with fixtures, and tests uninstallation without deleting unrelated
user files. Actual Windows native GUI/driver, VPN, audio and installation
validation are still necessary before claiming verified Windows support.

- Projects use the same CNL format and atomic replacement as macOS. Native
  dialogs support project open/save, SVG export, and virtual-device file
  exchange. Device-file/SVG exports never overwrite an existing file.
  Windows host-file validation rejects UNC/device namespaces, alternate
  data streams, DOS reserved names, and reparse points. Pick ordinary
  local files instead of symlinks or OneDrive placeholders.
- The updated virtual HTTP editor imports a local file or a website folder using the native picker, rejects unsafe Windows paths and converts nested Windows directory separators into virtual URL paths. The experimental standalone Packet Tracer exporter also uses the native save dialog and the same no-overwrite/local-file boundary. Virtual browser audio playback supports PCM WAV on Windows via a fixed local player; other audio assets can be imported and served but are not playable on Windows yet. Native playback remains unverified.
- Per-user preferences and recovery files are in
  `%LOCALAPPDATA%\CardBoard NetLab` (no registry writes).
- Windows shortcuts use Ctrl rather than Command. In a focused virtual
  terminal, Ctrl+C interrupts when there is no selected text; selected
  text can be copied with Ctrl+C.
- Real WAN remains opt-in and public IPv4 TCP only. Windows asks the OS
  for its effective route and local prefixes through a fixed read-only
  NetTCPIP query; route changes, non-default routes, weak-host sending,
  local/private targets and unavailable route evidence fail closed. HTTPS and the
  bounded visual page/asset loader use the fixed system curl with its normal
  certificate validation for TLS, a
  pinned public destination and selected host source. No proxy or VPN
  bypass is attempted. Full-tunnel VPNs with a verifiable system default
  may work; split routes and unsupported VPN layouts are blocked.
  Native WAN/VPN tests on actual Windows are still pending.
