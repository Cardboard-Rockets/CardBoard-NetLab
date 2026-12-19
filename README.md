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

## License

Apache License 2.0. See [LICENSE](LICENSE).
