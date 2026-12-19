# ADR 0001 — Deterministic engine foundation

Accepted for the headless milestone. Simulation ticks are integer nanoseconds. Events are ordered by (tick, monotonic ordinal); scheduling is relative to the engine clock with checked addition. Device identities are never reused within the session. Removing a device eagerly cancels its pending timers, so no event is silently delivered to a deleted or recreated device. Event handles are scoped to one engine instance.

The queue and per-tick caps, plus a caller-supplied run budget, bound work. Reaching a cap is explicit and leaves undelivered events queued; a capped timestamp cannot advance without cancelling the blocking events. The initial core uses ordered standard-library collections: no I/O, host clock, dependencies, or GUI imports. Later transport and UI work must remain outside the engine.
