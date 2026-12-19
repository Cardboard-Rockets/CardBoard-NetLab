# CardBoard NetLab

An offline network simulator in development by CardBoard Rockets. The current headless milestone is a deterministic timer engine, not yet a runnable network laboratory.

```sh
cargo run --locked --offline -p netlab -- demo 42
sh scripts/verify-foundation.sh
```

The demo prints its event trace and final counters. Repeating the same seed produces the same output. It does not open network sockets or change host networking. The current fixture uses the seed to offset virtual time; no packet protocols are implemented yet.

Packet Tracer 8.2.2 integration remains experimental. A disposable topology created through Cisco's documented scripting interface saved and reopened natively. That is not standalone .pkt import/export support.

## macOS editor prototype

```sh
cargo fetch --locked --target aarch64-apple-darwin
sh scripts/package-dev-macos.sh
open 'target/local-ui/CardBoard NetLab.app'
```

The development app uses Metal and works offline once dependencies are downloaded. Add devices from the catalog, select them to inspect, or double-click to open separate windows. Queue a sample timer and use Step or F6; no network protocols or project storage are provided by this prototype. Change the UI language from Language / Язык without restarting.

## License

Apache License 2.0. See [LICENSE](LICENSE).
