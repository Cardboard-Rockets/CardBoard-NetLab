//! Area SPF built from received LSAs and only the observer's live first hops.
use super::{
    Endpoint, LsaPayload, NetworkPrefix, Route, Session, Version, database::route_order,
    interface_id,
};
use crate::ospf::{lsa_v2, lsa_v3};
use netlab_topology::{NodeId, routing::Network};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    net::{IpAddr, Ipv4Addr},
    num::NonZeroU32,
};

type Router = NonZeroU32;
type Hop = (Endpoint, IpAddr);

#[derive(Default)]
struct Seen<'a> {
    v2: &'a [lsa_v2::Link],
    v3: &'a [lsa_v3::Link],
    prefixes: &'a [lsa_v3::Prefix],
}

impl Seen<'_> {
    fn v2_links(&self) -> impl Iterator<Item = (Router, Ipv4Addr, u16)> + '_ {
        self.v2.iter().filter_map(|row| match row {
            lsa_v2::Link::PointToPoint {
                neighbor,
                local,
                cost,
            } => Some((*neighbor, *local, cost.get())),
            lsa_v2::Link::Stub { .. } => None,
        })
    }

    fn v2_stubs(&self) -> impl Iterator<Item = (Network, u16)> + '_ {
        self.v2.iter().filter_map(|row| match row {
            lsa_v2::Link::Stub { network, cost } => Some((*network, cost.get())),
            lsa_v2::Link::PointToPoint { .. } => None,
        })
    }

    fn networks(&self) -> impl Iterator<Item = (NetworkPrefix, u16)> + '_ {
        self.v2_stubs()
            .map(|(network, cost)| (NetworkPrefix::V4(network), cost))
            .chain(
                self.prefixes
                    .iter()
                    .map(|p| (NetworkPrefix::V6(p.network), p.cost)),
            )
    }
}

fn shares_stub(a: &Seen<'_>, a_ip: Ipv4Addr, b: &Seen<'_>, b_ip: Ipv4Addr) -> bool {
    a_ip != b_ip
        && a.v2_stubs().any(|(net, _)| {
            net.contains(a_ip) && net.contains(b_ip) && b.v2_stubs().any(|(stub, _)| stub == net)
        })
}

fn edges<'a>(
    graph: &'a BTreeMap<Router, Seen<'a>>,
    from: Router,
) -> impl Iterator<Item = (Router, u16)> + 'a {
    let own = &graph[&from];
    let v2 = own.v2_links().filter_map(move |(neighbor, local, cost)| {
        let other = graph.get(&neighbor)?;
        other
            .v2_links()
            .any(|(id, remote, _)| id == from && shares_stub(own, local, other, remote))
            .then_some((neighbor, cost))
    });
    let v3 = own.v3.iter().filter_map(move |link| {
        let other = graph.get(&link.neighbor)?;
        other
            .v3
            .iter()
            .any(|reverse| {
                reverse.neighbor == from
                    && reverse.local_interface == link.neighbor_interface
                    && reverse.neighbor_interface == link.local_interface
            })
            .then_some((link.neighbor, link.cost.get()))
    });
    v2.chain(v3)
}

impl Session {
    /// Learned routes from delivered, unexpired LSAs in locally attached
    /// areas. No routes are redistributed between areas.
    pub fn routes(&self, router: NodeId) -> Vec<Route> {
        let Some(node) = self.project.node(router) else {
            return Vec::new();
        };
        let areas: BTreeSet<_> = node
            .ports()
            .iter()
            .filter_map(|(port, _)| {
                self.project
                    .ospf_interface(Endpoint { node: router, port }, self.version, false)
                    .map(|config| config.area)
            })
            .collect();
        let mut routes = BTreeMap::<NetworkPrefix, Route>::new();
        // Only identity mapping here; no remote port or address snapshot is consulted.
        let ids = self
            .project
            .nodes()
            .filter_map(|(node, _)| self.project.ospf_router_id(node).map(|id| (id, node)))
            .collect::<BTreeMap<_, _>>();
        for area in areas {
            self.observed_area_routes(router, area, &ids, &mut routes);
        }
        routes.into_values().collect()
    }

    fn observed_area_routes(
        &self,
        router: NodeId,
        area: u32,
        ids: &BTreeMap<Router, NodeId>,
        routes: &mut BTreeMap<NetworkPrefix, Route>,
    ) {
        let Some(own) = self.advertisement(router, area) else {
            return;
        };
        let root = own.router_id;
        let mut graph = BTreeMap::<Router, Seen<'_>>::new();
        for row in self.observed_database().records(root, area) {
            let item = graph.entry(row.origin).or_default();
            match &row.payload {
                LsaPayload::V2Router(links) => item.v2 = links,
                LsaPayload::V3Router(links) => item.v3 = links,
                LsaPayload::V3Prefix(prefixes) => item.prefixes = prefixes,
            }
        }
        let mut best = BTreeMap::<Router, (u32, Hop)>::new();
        let mut pending = BinaryHeap::new();
        for link in &own.links {
            let Some(neighbor) = self.project.ospf_router_id(link.to.node) else {
                continue;
            };
            let Some(remote) = graph.get(&neighbor) else {
                continue;
            };
            let reverse = match (self.version, link.next_hop) {
                (Version::V2, IpAddr::V4(peer)) => self
                    .project
                    .interface_ipv4(link.from, false)
                    .is_some_and(|local| {
                        Network::containing(local.address(), local.prefix()).is_some_and(|subnet| {
                            subnet.contains(peer)
                                && remote.v2_stubs().any(|(stub, _)| stub == subnet)
                                && remote
                                    .v2_links()
                                    .any(|(id, address, _)| id == root && address == peer)
                        })
                    }),
                (Version::V3, IpAddr::V6(peer)) => {
                    peer.is_unicast_link_local()
                        && remote.v3.iter().any(|reverse| {
                            reverse.neighbor == root
                                && reverse.local_interface == interface_id(link.to)
                                && reverse.neighbor_interface == interface_id(link.from)
                        })
                }
                _ => false,
            };
            if reverse {
                let hop = (link.from, link.next_hop);
                record_path(
                    neighbor,
                    u32::from(link.cost.get()),
                    hop,
                    &mut best,
                    &mut pending,
                );
            }
        }
        while let Some(Reverse((cost, hop, from))) = pending.pop() {
            if best.get(&from) != Some(&(cost, hop)) {
                continue;
            }
            for (to, edge_cost) in edges(&graph, from) {
                record_path(
                    to,
                    cost + u32::from(edge_cost),
                    hop,
                    &mut best,
                    &mut pending,
                );
            }
        }
        let connected: BTreeSet<_> = own.prefixes.iter().map(|row| row.prefix).collect();
        for (router_id, (distance, (interface, next_hop))) in best {
            let Some(&advertiser) = ids.get(&router_id) else {
                continue;
            };
            for (prefix, cost) in graph[&router_id].networks() {
                if connected.contains(&prefix) {
                    continue;
                }
                let candidate = Route {
                    prefix,
                    cost: distance + u32::from(cost),
                    interface,
                    next_hop,
                    advertiser,
                    area,
                };
                if routes
                    .get(&prefix)
                    .is_none_or(|old| route_order(&candidate) < route_order(old))
                {
                    routes.insert(prefix, candidate);
                }
            }
        }
    }
}

fn record_path(
    router: Router,
    cost: u32,
    hop: Hop,
    best: &mut BTreeMap<Router, (u32, Hop)>,
    pending: &mut BinaryHeap<Reverse<(u32, Hop, Router)>>,
) {
    if best.get(&router).is_none_or(|known| (cost, hop) < *known) {
        best.insert(router, (cost, hop));
        pending.push(Reverse((cost, hop, router)));
    }
}

#[cfg(test)]
mod tests {
    use super::super::database::tests::{lab, prefix};
    use super::*;
    use netlab_simulation_core::{MICROS_PER_TICK, Tick};
    const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

    #[test]
    fn received_spf_waits_for_real_hops_then_uses_live_first_hop() {
        let (mut project, a, b1, c, shortcut) = lab();
        project.set_running_port(shortcut, false).unwrap();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&project, version).unwrap();
            let route = |s: &Session| {
                s.routes(a.node)
                    .into_iter()
                    .find(|row| row.prefix == prefix(version, 5))
            };
            assert!(s.routes(a.node).is_empty());
            s.advance(Tick(11 * SECOND)).unwrap();
            assert!(route(&s).is_none());
            assert!(
                s.area_database(a.node, 7)
                    .unwrap()
                    .shortest_paths()
                    .iter()
                    .any(|row| row.prefix == prefix(version, 5))
            );
            s.advance(Tick(21 * SECOND)).unwrap();
            assert!(route(&s).is_none());
            s.advance(Tick(31 * SECOND)).unwrap();
            let learned = route(&s).unwrap();
            assert_eq!(
                (learned.cost, learned.interface, learned.advertiser),
                (27, a, c.node)
            );
            assert!(s.routes(a.node).iter().all(|row| row.prefix != prefix(version, 2) && row.prefix != prefix(version, 6)));
            s.set_port(a, false).unwrap();
            assert!(route(&s).is_none());
            s.set_port(a, true).unwrap();
            s.set_port(b1, false).unwrap();
            // The local first hop reappears, but a fresh B LSA drops B-C.
            s.advance(Tick(65 * SECOND)).unwrap();
            assert!(route(&s).is_none());
        }
    }

    #[test]
    fn observed_spf_changes_remote_path_only_after_received_topology_update() {
        let (project, a, b1, c, shortcut) = lab();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&project, version).unwrap();
            let route = |s: &Session| {
                s.routes(a.node)
                    .into_iter()
                    .find(|row| row.prefix == prefix(version, 5))
                    .unwrap()
            };
            s.advance(Tick(21 * SECOND)).unwrap();
            assert_eq!(
                (route(&s).cost, route(&s).interface, route(&s).advertiser),
                (27, a, c.node)
            );
            s.set_port(b1, false).unwrap();
            assert_eq!(route(&s).cost, 27);
            s.advance(Tick(31 * SECOND)).unwrap();
            assert_eq!((route(&s).cost, route(&s).interface), (95, shortcut));
            s.set_port(b1, true).unwrap();
            s.advance(Tick(65 * SECOND)).unwrap();
            assert_eq!((route(&s).cost, route(&s).interface), (27, a));
        }
    }
}
