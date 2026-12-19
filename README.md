# CardBoard NetLab

An offline network simulator in development by CardBoard Rockets. The current prototype includes a deterministic timer engine and a native topology editor. An offline packet-engine prototype runs an IPv4 echo lab through a simulated switch.

```sh
cargo run --locked --offline -p netlab -- demo 42
sh scripts/verify-foundation.sh
```

The demo prints its event trace and final counters. Repeating the same seed produces the same output. It does not open network sockets or change host networking. The timer fixture uses the seed to offset virtual time; it is separate from the packet lab.

The synthetic packet lab is standalone and does not change the open project. Open **Ping lab** in the desktop app or run:

```sh
cargo run --locked --offline -p netlab -- lab-echo
cargo run --locked --offline -p netlab -- lab-echo --port-disabled
```

The first command traces ARP and ICMP. The second reports a disabled virtual port and exits unsuccessfully. Routing and general packet import are not included.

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
