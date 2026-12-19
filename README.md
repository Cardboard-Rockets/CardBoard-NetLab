# CardBoard NetLab

An offline network simulator in development by CardBoard Rockets. The current headless milestone is a deterministic timer engine, not yet a runnable network laboratory.

```sh
cargo run --locked --offline -p netlab -- demo 42
sh scripts/verify-foundation.sh
```

The demo prints its event trace and final counters. Repeating the same seed produces the same output. It does not open network sockets or change host networking. The current fixture uses the seed to offset virtual time; no packet protocols are implemented yet.

Packet Tracer 8.2.2 integration remains experimental. A disposable topology created through Cisco's documented scripting interface saved and reopened natively. That is not standalone .pkt import/export support.

## License

Apache License 2.0. See [LICENSE](LICENSE).
