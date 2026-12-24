//! Per-router state for virtual IPv4 address translation. No forwarding or I/O.
use netlab_simulation_core::Tick;
use netlab_topology::nat::{Config, Dynamic, Side};
use std::{net::Ipv4Addr, num::NonZeroU16};

mod forwarding;
pub(super) use forwarding::{Forward, reverse_observation, set_target};

const MAX_FLOWS: usize = 256;
const IDLE_TICKS: u64 = 60_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Socket {
    pub address: Ipv4Addr,
    pub port: NonZeroU16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    pub transport: Transport,
    pub local: Socket,
    pub remote: Socket,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Unchanged,
    Translate(Socket),
    Unavailable,
}

#[derive(Clone, Copy)]
struct Binding {
    flow: Flow,
    alias: Socket,
    expires: Tick,
}

pub struct Table {
    config: Config,
    bindings: Vec<Binding>,
    now: Tick,
}

impl Table {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            bindings: Vec::new(),
            now: Tick(0),
        }
    }

    pub fn set_config(&mut self, config: Config) {
        if self.config != config {
            self.config = config;
            self.bindings.clear();
        }
    }

    fn advance(&mut self, now: Tick) {
        self.now = self.now.max(now);
        self.bindings.retain(|binding| binding.expires > self.now);
    }

    /// The caller still controls routing, policy and emission. Returning false from
    /// `accept` leaves the table unchanged apart from expiry.
    pub fn outbound(
        &mut self,
        now: Tick,
        ingress: u16,
        egress: u16,
        flow: Flow,
        accept: impl FnOnce(Decision) -> bool,
    ) -> Decision {
        self.advance(now);
        if self.config.side(ingress) != Some(Side::Inside)
            || self.config.side(egress) != Some(Side::Outside)
        {
            let decision = Decision::Unchanged;
            accept(decision);
            return decision;
        }
        if let Some(mapping) = self
            .config
            .static_maps()
            .iter()
            .find(|mapping| mapping.inside == flow.local.address)
        {
            let decision = Decision::Translate(Socket {
                address: mapping.translated,
                port: flow.local.port,
            });
            accept(decision);
            return decision;
        }
        let existing = self
            .bindings
            .iter()
            .position(|binding| binding.flow == flow);
        let alias = existing.map(|index| self.bindings[index].alias);
        let (decision, dynamic) = match (alias, self.config.dynamic()) {
            (Some(alias), _) => (Decision::Translate(alias), true),
            (None, Some(Dynamic::Pool { source, addresses }))
                if source.contains(flow.local.address) =>
            {
                let address = self
                    .bindings
                    .iter()
                    .find(|binding| binding.flow.local.address == flow.local.address)
                    .map(|binding| binding.alias.address)
                    .or_else(|| {
                        addresses.iter().copied().find(|address| {
                            !self
                                .bindings
                                .iter()
                                .any(|binding| binding.alias.address == *address)
                        })
                    });
                (
                    self.allocation(address.map(|address| Socket {
                        address,
                        port: flow.local.port,
                    })),
                    true,
                )
            }
            (
                None,
                Some(Dynamic::Pat {
                    source,
                    address,
                    first_port,
                    last_port,
                }),
            ) if source.contains(flow.local.address) => {
                let port = (first_port.get()..=last_port.get())
                    .filter_map(NonZeroU16::new)
                    .find(|port| {
                        !self.bindings.iter().any(|binding| {
                            binding.flow.transport == flow.transport && binding.alias.port == *port
                        })
                    });
                (
                    self.allocation(port.map(|port| Socket {
                        address: *address,
                        port,
                    })),
                    true,
                )
            }
            _ => (Decision::Unchanged, false),
        };

        if accept(decision)
            && dynamic
            && let Decision::Translate(alias) = decision
        {
            let expires = Tick(self.now.0.saturating_add(IDLE_TICKS));
            let binding = Binding {
                flow,
                alias,
                expires,
            };
            if let Some(index) = existing {
                self.bindings[index] = binding;
            } else {
                self.bindings.push(binding);
            }
        }
        decision
    }

    fn allocation(&self, available: Option<Socket>) -> Decision {
        if self.bindings.len() >= MAX_FLOWS || self.now.0 == u64::MAX {
            Decision::Unavailable
        } else {
            available.map_or(Decision::Unavailable, Decision::Translate)
        }
    }

    /// Look up the destination before routing; the caller must require an inside
    /// egress and apply its own policy. Replies alone do not renew the lease.
    pub fn inbound(&mut self, now: Tick, ingress: u16, reply: Flow) -> Decision {
        self.advance(now);
        if self.config.side(ingress) != Some(Side::Outside) {
            return Decision::Unchanged;
        }
        if let Some(mapping) = self
            .config
            .static_maps()
            .iter()
            .find(|mapping| mapping.translated == reply.local.address)
        {
            return Decision::Translate(Socket {
                address: mapping.inside,
                port: reply.local.port,
            });
        }
        if let Some(binding) = self.bindings.iter().find(|binding| {
            binding.alias == reply.local
                && binding.flow.remote == reply.remote
                && binding.flow.transport == reply.transport
        }) {
            return Decision::Translate(binding.flow.local);
        }

        let reserved = match self.config.dynamic() {
            Some(Dynamic::Pool { addresses, .. }) => {
                addresses.binary_search(&reply.local.address).is_ok()
            }
            Some(Dynamic::Pat { address, .. }) => *address == reply.local.address,
            None => false,
        };
        if reserved {
            Decision::Unavailable
        } else {
            Decision::Unchanged
        }
    }
}

#[cfg(test)]
mod tests;
