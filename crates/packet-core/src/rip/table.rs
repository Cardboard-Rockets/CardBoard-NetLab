//! One bounded, local RIP routing table. It has no topology access.
use super::{Entry, UNREACHABLE};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{Endpoint, routing::Network};
use std::{collections::BTreeMap, net::Ipv4Addr};

const TICKS_PER_SEC: u64 = 1_000_000 / MICROS_PER_TICK;
pub(super) const TIMEOUT: u64 = 180 * TICKS_PER_SEC;
pub(super) const GARBAGE: u64 = 120 * TICKS_PER_SEC;
const MAX_ROUTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Neighbor {
    pub via: Endpoint,
    pub address: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub learned_from: Neighbor,
    pub next_hop: Ipv4Addr,
    pub metric: u8,
    pub route_tag: u16,
    pub deadline: Tick,
}

#[derive(Default)]
pub struct Learned {
    now: Tick,
    routes: BTreeMap<Network, Candidate>,
}

fn after(now: Tick, duration: u64) -> Tick {
    Tick(now.0.saturating_add(duration))
}

impl Learned {
    pub fn iter(&self) -> impl Iterator<Item = (Network, Candidate)> + '_ {
        self.routes
            .iter()
            .map(|(&network, &route)| (network, route))
    }

    /// Consume an entry after the packet layer validates the advertising peer.
    /// The packet layer may accept or discard the advisory next hop separately.
    pub fn receive(&mut self, from: Neighbor, entry: Entry, resolved_next_hop: Ipv4Addr) -> bool {
        if !(1..=UNREACHABLE).contains(&entry.metric) {
            return false;
        }
        let metric = entry.metric.saturating_add(1).min(UNREACHABLE);
        let old = self.routes.get(&entry.network).copied();
        if let Some(old) = old {
            if old.learned_from != from && metric >= old.metric {
                return false;
            }
            if metric == UNREACHABLE && old.metric == UNREACHABLE {
                // A repeated poison from the same neighbor must not extend
                // garbage collection indefinitely.
                return false;
            }
        } else if metric == UNREACHABLE || self.routes.len() >= MAX_ROUTES {
            return false;
        }
        let route = Candidate {
            learned_from: from,
            next_hop: resolved_next_hop,
            metric,
            route_tag: entry.route_tag,
            deadline: after(
                self.now,
                if metric == UNREACHABLE {
                    GARBAGE
                } else {
                    TIMEOUT
                },
            ),
        };
        let changed = old.is_none_or(|old| {
            (old.learned_from, old.next_hop, old.metric, old.route_tag)
                != (from, resolved_next_hop, metric, entry.route_tag)
        });
        self.routes.insert(entry.network, route);
        changed
    }

    /// Suppress a configured interface immediately after a link-down event.
    pub fn withdraw_interface(&mut self, via: Endpoint) -> bool {
        let mut changed = false;
        for route in self
            .routes
            .values_mut()
            .filter(|r| r.learned_from.via == via && r.metric != UNREACHABLE)
        {
            route.metric = UNREACHABLE;
            route.deadline = after(self.now, GARBAGE);
            changed = true;
        }
        changed
    }

    /// The caller drives the virtual clock. A long jump applies timeout and
    /// garbage collection as if the intermediate deadlines were dispatched.
    pub fn advance(&mut self, now: Tick) -> bool {
        if now < self.now {
            return false;
        }
        self.now = now;
        let mut changed = false;
        self.routes.retain(|_, route| {
            if route.deadline > now {
                return true;
            }
            changed = true;
            if route.metric == UNREACHABLE {
                return false;
            }
            route.metric = UNREACHABLE;
            route.deadline = after(route.deadline, GARBAGE);
            route.deadline > now
        });
        changed
    }

    /// Poison reverse on the learned ingress interface, otherwise advertise
    /// the advertised distance; connected announcements are added by the router.
    pub fn advertisement(&self, out: Endpoint) -> impl Iterator<Item = Entry> + '_ {
        self.iter().map(move |(network, route)| Entry {
            network,
            route_tag: route.route_tag,
            next_hop: None,
            metric: if route.learned_from.via == out {
                UNREACHABLE
            } else {
                route.metric
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    #[test]
    fn higher_metric_alternate_is_not_installed_until_old_route_is_poisoned() {
        let mut p = Project::default();
        let Ok(Applied::NodeAdded(node)) = p.apply(Command::Add {
            profile: Profile::Router,
            name: "R".into(),
            position: Position { x: 0, y: 0 },
        }) else {
            panic!("router missing")
        };
        let peer = |port| Neighbor {
            via: Endpoint { node, port },
            address: Ipv4Addr::new(10, 0, port as u8, 2),
        };
        let network = Network::new(Ipv4Addr::new(192, 168, 2, 0), 24).unwrap();
        let offer = |metric| Entry {
            network,
            route_tag: 13,
            next_hop: None,
            metric,
        };
        let mut db = Learned::default();
        assert!(db.receive(peer(0), offer(1), peer(0).address));
        assert_eq!(db.iter().next().unwrap().1.metric, 2);
        assert!(!db.receive(peer(1), offer(4), peer(1).address));
        assert_eq!(
            db.advertisement(peer(0).via).next().unwrap().metric,
            UNREACHABLE
        );
        assert_eq!(db.advertisement(peer(1).via).next().unwrap().metric, 2);
        assert!(db.withdraw_interface(peer(0).via));
        assert!(db.receive(peer(1), offer(4), peer(1).address));
        assert_eq!(db.iter().next().unwrap().1.metric, 5);
        assert!(db.advance(Tick(TIMEOUT)));
        assert_eq!(db.iter().next().unwrap().1.metric, UNREACHABLE);
        assert!(!db.receive(peer(1), offer(16), peer(1).address));
        assert!(!db.advance(Tick(TIMEOUT + GARBAGE - 1)));
        assert!(db.advance(Tick(TIMEOUT + GARBAGE)));
        assert_eq!(db.iter().count(), 0);
    }
}
