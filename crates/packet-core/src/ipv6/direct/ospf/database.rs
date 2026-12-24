//! Area-scoped logical advertisements and deterministic intra-area SPF.
//! A snapshot is not the OSPF database-exchange state machine.
use super::{Endpoint, HostIpv4, LinkState, Session, Version};
use netlab_simulation_core::Tick;
use netlab_topology::{NodeId, ipv6, routing};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
    net::IpAddr,
    num::{NonZeroU16, NonZeroU32},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NetworkPrefix {
    V4(routing::Network),
    V6(ipv6::Network),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkAdvertisement {
    pub from: Endpoint,
    pub to: Endpoint,
    pub cost: NonZeroU16,
    pub next_hop: IpAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixAdvertisement {
    pub at: Endpoint,
    pub prefix: NetworkPrefix,
    pub cost: NonZeroU16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterAdvertisement {
    pub origin: NodeId,
    pub router_id: NonZeroU32,
    pub links: Vec<LinkAdvertisement>,
    pub prefixes: Vec<PrefixAdvertisement>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub prefix: NetworkPrefix,
    pub cost: u32,
    pub interface: Endpoint,
    pub next_hop: IpAddr,
    pub advertiser: NodeId,
    pub area: u32,
}

/// Read-only snapshot for one observing router and one area, containing only
/// advertisements reachable via mutual Hellos. No on-wire LSU synchronization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AreaDatabase {
    version: Version,
    root: NodeId,
    area: u32,
    at: Tick,
    routers: BTreeMap<NodeId, RouterAdvertisement>,
}

impl Session {
    pub fn area_database(&self, root: NodeId, area: u32) -> Option<AreaDatabase> {
        let local = self.advertisement(root, area)?;
        let mut todo: VecDeque<_> = local.links.iter().map(|link| link.to.node).collect();
        let mut routers = BTreeMap::from([(root, local)]);
        while let Some(node) = todo.pop_front() {
            if routers.contains_key(&node) {
                continue;
            }
            if let Some(record) = self.advertisement(node, area) {
                todo.extend(record.links.iter().map(|link| link.to.node));
                routers.insert(node, record);
            }
        }
        Some(AreaDatabase {
            version: self.version,
            root,
            area,
            at: self.now(),
            routers,
        })
    }

    pub(super) fn advertisement(&self, origin: NodeId, area: u32) -> Option<RouterAdvertisement> {
        let router_id = self.project.ospf_router_id(origin)?;
        let device = self.project.node(origin)?;
        let mut links = Vec::new();
        let mut prefixes = Vec::new();
        let mut operational = false;
        for (port, _) in device.ports().iter() {
            let at = Endpoint { node: origin, port };
            let Some(cfg) = self.project.ospf_interface(at, self.version, false) else {
                continue;
            };
            if cfg.area != area || self.project.link_state(at) != Some(LinkState::Up) {
                continue;
            }
            operational = true;
            if let Some(prefix) = self.connected_prefix(at) {
                prefixes.push(PrefixAdvertisement {
                    at,
                    prefix,
                    cost: cfg.cost,
                });
            }
            if let Some(neighbor) = self.neighbors().find(|row| row.at == at)
                && neighbor.area == area
                && self.mutually_two_way(at)
            {
                links.push(LinkAdvertisement {
                    from: at,
                    to: neighbor.from,
                    cost: cfg.cost,
                    next_hop: neighbor.source,
                });
            }
        }
        operational.then_some(RouterAdvertisement {
            origin,
            router_id,
            links,
            prefixes,
        })
    }

    fn connected_prefix(&self, at: Endpoint) -> Option<NetworkPrefix> {
        match self.version {
            Version::V2 => {
                let ip: HostIpv4 = self.project.interface_ipv4(at, false)?;
                routing::Network::containing(ip.address(), ip.prefix()).map(NetworkPrefix::V4)
            }
            Version::V3 => self
                .project
                .interface_ipv6(at, false)?
                .unicast()
                .map(|address| NetworkPrefix::V6(address.network())),
        }
    }
}

pub(super) fn route_order(route: &Route) -> (u32, Endpoint, IpAddr, NodeId, u32) {
    (
        route.cost,
        route.interface,
        route.next_hop,
        route.advertiser,
        route.area,
    )
}

impl AreaDatabase {
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn root(&self) -> NodeId {
        self.root
    }
    pub fn area(&self) -> u32 {
        self.area
    }
    pub fn now(&self) -> Tick {
        self.at
    }
    pub fn advertisements(&self) -> impl Iterator<Item = &RouterAdvertisement> {
        self.routers.values()
    }

    /// Lowest accumulated interface cost plus the prefix's own attachment
    /// cost. For ties use a stable first hop rather than installing ECMP.
    /// Connected prefixes are not returned as learned routes.
    pub fn shortest_paths(&self) -> Vec<Route> {
        let mut best = BTreeMap::from([(self.root, (0_u32, None))]);
        let mut pending = BinaryHeap::from([Reverse((0_u32, None, self.root))]);
        while let Some(Reverse((cost, hop, from))) = pending.pop() {
            if best.get(&from) != Some(&(cost, hop)) {
                continue;
            }
            for link in &self.routers[&from].links {
                let dest = link.to.node;
                if !self.routers.contains_key(&dest) {
                    continue;
                }
                let candidate = (
                    cost + u32::from(link.cost.get()),
                    hop.or(Some((link.from, link.next_hop))),
                );
                if best.get(&dest).is_none_or(|&known| candidate < known) {
                    best.insert(dest, candidate);
                    pending.push(Reverse((candidate.0, candidate.1, dest)));
                }
            }
        }

        let local: BTreeSet<_> = self.routers[&self.root]
            .prefixes
            .iter()
            .map(|prefix| prefix.prefix)
            .collect();
        let mut routes: BTreeMap<_, Route> = BTreeMap::new();
        for (advertiser, (router_cost, hop)) in best {
            let Some((interface, next_hop)) = hop else {
                continue;
            };
            for prefix in &self.routers[&advertiser].prefixes {
                if local.contains(&prefix.prefix) {
                    continue;
                }
                let route = Route {
                    prefix: prefix.prefix,
                    cost: router_cost + u32::from(prefix.cost.get()),
                    interface,
                    next_hop,
                    advertiser,
                    area: self.area,
                };
                if routes
                    .get(&route.prefix)
                    .is_none_or(|old| route_order(&route) < route_order(old))
                {
                    routes.insert(route.prefix, route);
                }
            }
        }
        routes.into_values().collect()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use netlab_simulation_core::MICROS_PER_TICK;
    use netlab_topology::{
        Applied, Command, CustomLayout, Position, Profile, Project,
        ospf::{Interface, Mode},
    };

    const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

    fn add(p: &mut Project, name: &str, profile: Profile) -> Endpoint {
        let position = Position { x: 0, y: 0 };
        let command = if profile == Profile::Router {
            Command::AddCustom {
                profile,
                name: name.into(),
                position,
                layout: CustomLayout {
                    copper: 4,
                    fast_ethernet: 0,
                    uplink: 0,
                },
            }
        } else {
            Command::Add {
                profile,
                name: name.into(),
                position,
            }
        };
        let Applied::NodeAdded(node) = p.apply(command).unwrap() else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    }

    fn pair(p: &mut Project, a: Endpoint, b: Endpoint) {
        p.apply(Command::Connect { a, b, cable: None }).unwrap();
    }

    fn configure(
        p: &mut Project,
        port: Endpoint,
        subnet: u8,
        host: u8,
        area: u32,
        cost: u16,
        mode: Mode,
    ) {
        let ip = std::net::Ipv4Addr::new(192, 0, subnet, host);
        p.set_running_interface_ipv4(port, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
        let v6 = format!("2001:db8:{subnet}::{host}").parse().unwrap();
        let ll = format!("fe80::{host}").parse().unwrap();
        p.set_running_interface_ipv6(
            port,
            ipv6::Interface::new(ipv6::Address::new(v6, 64), ipv6::Address::new(ll, 64)),
        )
        .unwrap();
        for version in [Version::V2, Version::V3] {
            p.set_running_ospf_interface(
                port,
                version,
                Some(Interface {
                    area,
                    cost: cost.try_into().unwrap(),
                    mode,
                }),
            )
            .unwrap();
        }
    }

    pub(in crate::ipv6::direct::ospf) fn lab() -> (Project, Endpoint, Endpoint, Endpoint, Endpoint)
    {
        let mut p = Project::default();
        let a = add(&mut p, "R0", Profile::Router);
        let b = add(&mut p, "R1", Profile::Router);
        let c = add(&mut p, "R2", Profile::Router);
        let pc = add(&mut p, "PC0", Profile::Computer);
        let pc_other = add(&mut p, "PC1", Profile::Computer);
        let a1 = Endpoint { port: 1, ..a };
        let b1 = Endpoint { port: 1, ..b };
        let c1 = Endpoint { port: 1, ..c };
        let c2 = Endpoint { port: 2, ..c };
        let c3 = Endpoint { port: 3, ..c };
        for (local, remote) in [(a, b), (b1, c), (a1, c1), (c2, pc), (c3, pc_other)] {
            pair(&mut p, local, remote);
        }
        for (end, subnet, host, cost) in [
            (a, 2, 1, 10),
            (b, 2, 2, 10),
            (b1, 3, 1, 12),
            (c, 3, 2, 12),
            (a1, 4, 1, 90),
            (c1, 4, 2, 80),
        ] {
            configure(&mut p, end, subnet, host, 7, cost, Mode::Active);
        }
        configure(&mut p, c2, 5, 1, 7, 5, Mode::Passive);
        configure(&mut p, c3, 6, 1, 8, 3, Mode::Passive);
        (p, a, b1, c, a1)
    }

    pub(in crate::ipv6::direct::ospf) fn prefix(version: Version, subnet: u8) -> NetworkPrefix {
        match version {
            Version::V2 => NetworkPrefix::V4(
                routing::Network::new(std::net::Ipv4Addr::new(192, 0, subnet, 0), 24).unwrap(),
            ),
            Version::V3 => NetworkPrefix::V6(
                ipv6::Network::new(format!("2001:db8:{subnet}::").parse().unwrap(), 64).unwrap(),
            ),
        }
    }

    #[test]
    fn cheaper_two_hop_route_wins_then_falls_back_and_recovers_in_both_families() {
        let (p, a, b1, c, a1) = lab();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&p, version).unwrap();
            let cold = s.area_database(a.node, 7).unwrap();
            assert_eq!(cold.advertisements().count(), 1);
            assert!(cold.shortest_paths().is_empty());
            s.advance(Tick(11 * SECOND)).unwrap();
            let route = |s: &Session| {
                s.area_database(a.node, 7)
                    .unwrap()
                    .shortest_paths()
                    .into_iter()
                    .find(|r| r.prefix == prefix(version, 5))
            };
            let learned = route(&s).unwrap();
            assert_eq!(
                (learned.cost, learned.interface, learned.advertiser),
                (27, a, c.node)
            );
            assert_eq!(
                learned.next_hop,
                match version {
                    Version::V2 => "192.0.2.2".parse::<IpAddr>().unwrap(),
                    Version::V3 => "fe80::2".parse::<IpAddr>().unwrap(),
                }
            );
            assert_eq!(
                s.area_database(a.node, 7).unwrap().advertisements().count(),
                3
            );
            s.set_port(b1, false).unwrap();
            let fallback = route(&s).unwrap();
            assert_eq!((fallback.cost, fallback.interface), (95, a1));
            s.set_port(a1, false).unwrap();
            assert!(route(&s).is_none());
            assert_eq!(
                s.area_database(a.node, 7).unwrap().advertisements().count(),
                2
            );
            s.set_port(b1, true).unwrap();
            s.advance(Tick(32 * SECOND)).unwrap();
            assert_eq!(route(&s), Some(learned));
        }
    }

    #[test]
    fn v2_forwards_real_echo_both_ways_and_uses_the_fallback_after_link_loss() {
        let (mut p, a, b1, c, a1) = lab();
        let left = add(&mut p, "PC2", Profile::Computer);
        let left_lan = Endpoint { port: 2, ..a };
        pair(&mut p, left_lan, left);
        configure(&mut p, left_lan, 7, 1, 7, 5, Mode::Passive);
        let c_lan = Endpoint { port: 2, ..c };
        let right = p
            .links()
            .find_map(|(_, link)| {
                link.ends
                    .contains(&c_lan)
                    .then(|| link.ends.into_iter().find(|&at| at != c_lan).unwrap())
            })
            .unwrap();
        let left_ip = "192.0.7.10".parse().unwrap();
        let right_ip = "192.0.5.10".parse().unwrap();
        for (host, address, gateway) in
            [(left, left_ip, "192.0.7.1"), (right, right_ip, "192.0.5.1")]
        {
            p.set_running_host_ipv4(host.node, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
            p.set_running_host_gateway(host.node, Some(gateway.parse().unwrap()))
                .unwrap();
        }
        let mut s = Session::new(&p, Version::V2).unwrap();
        assert!(s.echo_v4(left.node, right_ip).unwrap().rtt.is_none());
        s.advance(Tick(11 * SECOND)).unwrap();
        assert!(s.echo_v4(left.node, right_ip).unwrap().rtt.is_none());
        s.advance(Tick(21 * SECOND)).unwrap();
        let sent = |report: &crate::EchoReport, port, expected| {
            report.trace.iter().any(|entry| {
            matches!(entry.action, crate::Action::Sent {from, protocol, ..} if from == port && protocol == expected)
        })
        };
        let forward = s.echo_v4(left.node, right_ip).unwrap();
        assert!(forward.rtt.is_some());
        assert!(sent(&forward, a, crate::Protocol::ArpRequest));
        assert!(sent(&forward, b1, crate::Protocol::EchoRequest));
        assert!(sent(&forward, c, crate::Protocol::EchoReply));
        assert!(s.echo_v4(right.node, left_ip).unwrap().rtt.is_some());
        s.set_port(b1, false).unwrap();
        s.advance(Tick(31 * SECOND)).unwrap();
        let alternate = s.echo_v4(left.node, right_ip).unwrap();
        assert!(alternate.rtt.is_some());
        assert!(sent(&alternate, a1, crate::Protocol::EchoRequest));
        assert!(!sent(&alternate, b1, crate::Protocol::EchoRequest));
        s.set_port(a1, false).unwrap();
        assert!(s.echo_v4(left.node, right_ip).unwrap().rtt.is_none());
        assert!(s.echo_v4(right.node, left_ip).unwrap().rtt.is_none());
        s.set_port(b1, true).unwrap();
        s.advance(Tick(75 * SECOND)).unwrap();
        assert!(s.echo_v4(left.node, right_ip).unwrap().rtt.is_some());
        assert!(
            crate::project_echo(&p, left.node, right_ip)
                .unwrap()
                .rtt
                .is_none()
        );
    }

    #[test]
    fn v3_forwards_echo_through_scoped_ndp_and_switches_to_the_expensive_path() {
        let (mut p, a, b1, c, a1) = lab();
        let left = add(&mut p, "PC2", Profile::Computer);
        let left_lan = Endpoint { port: 2, ..a };
        pair(&mut p, left_lan, left);
        configure(&mut p, left_lan, 7, 1, 7, 5, Mode::Passive);
        let c_lan = Endpoint { port: 2, ..c };
        let right = p
            .links()
            .find_map(|(_, link)| {
                link.ends
                    .contains(&c_lan)
                    .then(|| link.ends.into_iter().find(|&at| at != c_lan).unwrap())
            })
            .unwrap();
        let left_ip = "2001:db8:7::10".parse().unwrap();
        let right_ip = "2001:db8:5::10".parse().unwrap();
        for (host, address) in [(left, left_ip), (right, right_ip)] {
            p.set_running_interface_ipv6(
                host,
                ipv6::Interface::new(
                    ipv6::Address::new(address, 64),
                    ipv6::Address::new("fe80::10".parse().unwrap(), 64),
                ),
            )
            .unwrap();
            p.set_running_ipv6_gateway(
                host.node,
                Some(ipv6::HostGateway {
                    port: host.port,
                    next_hop: "fe80::1".parse().unwrap(),
                }),
            )
            .unwrap();
        }
        let mut s = Session::new(&p, Version::V3).unwrap();
        assert!(s.echo_v6(left, right_ip, 32).is_err());
        s.advance(Tick(11 * SECOND)).unwrap();
        assert!(s.echo_v6(left, right_ip, 32).is_err());
        s.advance(Tick(21 * SECOND)).unwrap();
        let through = |report: &super::super::super::DirectReport, port, kind| {
            report
                .exchanges
                .iter()
                .any(|item| item.from == port && item.kind == kind)
        };
        use super::super::super::ExchangeKind;
        let forward = s.echo_v6(left, right_ip, 32).unwrap();
        assert!(through(&forward, a, ExchangeKind::NeighborSolicitation));
        assert!(through(&forward, b1, ExchangeKind::EchoRequest));
        assert!(through(&forward, c, ExchangeKind::EchoReply));
        assert!(s.echo_v6(right, left_ip, 32).is_ok());
        let hop_limit = 64.try_into().unwrap();
        let options = super::super::super::HostObservations {
            now: s.now(),
            slaac: &[],
            dhcp: &[],
        };
        let path = super::super::super::EchoPathMtus {
            request: 1280,
            reply: 1280,
        };
        let fragmented = s
            .echo_v6_with_options(left, right_ip, 1300, hop_limit, options, Some(path))
            .unwrap();
        assert_eq!(
            fragmented
                .exchanges
                .iter()
                .filter(|row| row.from == b1 && row.kind == ExchangeKind::EchoRequest)
                .count(),
            2
        );
        s.set_port(b1, false).unwrap();
        s.advance(Tick(31 * SECOND)).unwrap();
        let alternate = s.echo_v6(left, right_ip, 32).unwrap();
        assert!(through(&alternate, a1, ExchangeKind::NeighborSolicitation));
        assert!(through(&alternate, a1, ExchangeKind::EchoRequest));
        assert!(!through(&alternate, b1, ExchangeKind::EchoRequest));
        s.set_port(a1, false).unwrap();
        assert!(s.echo_v6(left, right_ip, 32).is_err());
        assert!(s.echo_v6(right, left_ip, 32).is_err());
        s.set_port(b1, true).unwrap();
        s.advance(Tick(75 * SECOND)).unwrap();
        assert!(s.echo_v6(left, right_ip, 32).is_ok());
        assert!(super::super::super::routed_echo(&p, left, right_ip, 32).is_err());
        assert_eq!(s.now(), Tick(75 * SECOND));
    }

    #[test]
    fn area_snapshot_excludes_other_area_and_local_or_link_local_prefixes() {
        let (p, a, _, c, _) = lab();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&p, version).unwrap();
            s.advance(Tick(11 * SECOND)).unwrap();
            let a7 = s.area_database(a.node, 7).unwrap();
            assert_eq!(
                (a7.root(), a7.area(), a7.version(), a7.now()),
                (a.node, 7, version, s.now())
            );
            assert!(s.area_database(a.node, 8).is_none());
            let c8 = s.area_database(c.node, 8).unwrap();
            let [only] = c8.advertisements().collect::<Vec<_>>().try_into().unwrap();
            assert_eq!(only.prefixes.len(), 1);
            assert_eq!(only.prefixes[0].prefix, prefix(version, 6));
            assert!(only.links.is_empty());
            for row in a7.shortest_paths() {
                assert!(![2, 4, 6].map(|n| prefix(version, n)).contains(&row.prefix));
                if let NetworkPrefix::V6(network) = row.prefix {
                    assert!(!network.address().is_unicast_link_local());
                }
            }
        }
    }
}
