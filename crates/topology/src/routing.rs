//! Typed, data-only IPv4 configuration for virtual devices.
use crate::{Endpoint, HostIpv4};
use serde::{Deserialize, Deserializer, Serialize};
use std::net::Ipv4Addr;

const MAX_STATIC_ROUTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "NetworkData")]
pub struct Network {
    address: Ipv4Addr,
    prefix: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkData {
    address: Ipv4Addr,
    prefix: u8,
}

impl TryFrom<NetworkData> for Network {
    type Error = &'static str;
    fn try_from(data: NetworkData) -> Result<Self, Self::Error> {
        Self::new(data.address, data.prefix).ok_or("invalid IPv4 network")
    }
}

impl Network {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        let subnet = Self::containing(address, prefix)?;
        (subnet.address == address).then_some(subnet)
    }

    pub fn containing(address: Ipv4Addr, prefix: u8) -> Option<Self> {
        let mask = mask(prefix)?;
        Some(Self {
            address: Ipv4Addr::from(u32::from(address) & mask),
            prefix,
        })
    }

    pub fn prefix_from_mask(bits: Ipv4Addr) -> Option<u8> {
        let bits = u32::from(bits);
        let prefix = bits.leading_ones() as u8;
        (mask(prefix) == Some(bits)).then_some(prefix)
    }

    pub fn address(self) -> Ipv4Addr {
        self.address
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        Self::containing(address, self.prefix) == Some(self)
    }

    pub fn contains_host(self, address: Ipv4Addr) -> bool {
        if !HostIpv4::valid_address(address) || !self.contains(address) {
            return false;
        }
        let broadcast = u32::from(self.address) | !mask(self.prefix).unwrap();
        self.prefix >= 31 || (address != self.address && u32::from(address) != broadcast)
    }
}

fn mask(prefix: u8) -> Option<u32> {
    match prefix {
        0 => Some(0),
        1..=32 => Some(u32::MAX << (32 - prefix)),
        _ => None,
    }
}

pub(crate) fn valid_gateway(interface: HostIpv4, gateway: Ipv4Addr) -> bool {
    interface.address() != gateway
        && Network::containing(interface.address(), interface.prefix())
            .is_some_and(|network| network.contains_host(gateway))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Static {
    pub destination: Network,
    pub next_hop: Ipv4Addr,
}

/// One configured static route per network. Adding the same prefix replaces its
/// next hop; serialized duplicates are rejected.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Table(Vec<Static>);

impl Table {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Static> {
        self.0.iter()
    }

    pub fn put(&mut self, route: Static) -> Result<(), crate::Error> {
        if !HostIpv4::valid_address(route.next_hop) {
            return Err(crate::Error::InvalidRoute);
        }
        match self
            .0
            .binary_search_by_key(&route.destination, |edge| edge.destination)
        {
            Ok(index) => self.0[index] = route,
            Err(index) if self.0.len() < MAX_STATIC_ROUTES => self.0.insert(index, route),
            Err(_) => return Err(crate::Error::InvalidRoute),
        }
        Ok(())
    }

    pub fn remove(&mut self, network: Network) -> bool {
        if let Ok(index) = self
            .0
            .binary_search_by_key(&network, |edge| edge.destination)
        {
            self.0.remove(index);
            true
        } else {
            false
        }
    }
}

impl<'de> Deserialize<'de> for Table {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Routes;
        impl<'de> serde::de::Visitor<'de> for Routes {
            type Value = Table;

            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("at most 256 valid, distinct static IPv4 routes")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut source: A,
            ) -> Result<Table, A::Error> {
                let mut table = Table::default();
                while let Some(route) = source.next_element::<Static>()? {
                    if table
                        .0
                        .binary_search_by_key(&route.destination, |edge| edge.destination)
                        .is_ok()
                    {
                        return Err(serde::de::Error::custom("duplicate static IPv4 route"));
                    }
                    table.put(route).map_err(|_| {
                        serde::de::Error::custom("invalid or excessive static IPv4 route")
                    })?;
                }
                Ok(table)
            }
        }
        deserializer.deserialize_seq(Routes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Choice {
    pub destination: Network,
    pub interface: Endpoint,
    /// Destination itself for connected routes; configured peer for static routes.
    pub next_hop: Ipv4Addr,
    pub connected: bool,
}

/// Choose among connected and directly resolvable static routes. Unresolved
/// static entries remain configured but are not installed. No ECMP or recursive
/// next-hop resolution in this initial model.
pub fn select(
    destination: Ipv4Addr,
    links: &[(Endpoint, HostIpv4)],
    table: Option<&Table>,
) -> Option<Choice> {
    if !HostIpv4::valid_address(destination)
        || links.iter().any(|(_, ip)| ip.address() == destination)
    {
        return None;
    }
    if links.iter().any(|(_, ip)| {
        Network::containing(ip.address(), ip.prefix()).is_some_and(|network| {
            network.contains(destination) && !network.contains_host(destination)
        })
    }) {
        // Do not leak directed broadcast or network identifiers through a default route.
        return None;
    }
    let direct = connected(links, destination).map(|(network, interface)| Choice {
        destination: network,
        interface,
        next_hop: destination,
        connected: true,
    });
    let static_routing = table.into_iter().flat_map(Table::iter).filter_map(|route| {
        if !route.destination.contains(destination) {
            return None;
        }
        let interface = resolve_next_hop(links, route.next_hop)?;
        Some(Choice {
            destination: route.destination,
            interface,
            next_hop: route.next_hop,
            connected: false,
        })
    });
    direct
        .into_iter()
        .chain(static_routing)
        .max_by_key(|choice| (choice.destination.prefix(), choice.connected))
}

fn connected(links: &[(Endpoint, HostIpv4)], address: Ipv4Addr) -> Option<(Network, Endpoint)> {
    links
        .iter()
        .filter(|(_, ip)| valid_gateway(*ip, address))
        .filter_map(|(endpoint, ip)| {
            Some((Network::containing(ip.address(), ip.prefix())?, *endpoint))
        })
        .max_by_key(|(network, endpoint)| (network.prefix(), std::cmp::Reverse(*endpoint)))
}

/// Resolve a configured next hop without treating a local address as its peer.
pub fn resolve_next_hop(links: &[(Endpoint, HostIpv4)], next_hop: Ipv4Addr) -> Option<Endpoint> {
    if links.iter().any(|(_, ip)| ip.address() == next_hop) {
        return None;
    }
    connected(links, next_hop).map(|(_, endpoint)| endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Applied, Command, Position, Profile, Project};

    #[test]
    fn validates_canonical_cidr_masks_and_point_to_point_hosts() {
        let ip = |s: &str| s.parse().unwrap();
        assert_eq!(Network::prefix_from_mask(ip("255.255.192.0")), Some(18));
        assert_eq!(Network::prefix_from_mask(ip("255.254.255.0")), None);
        assert!(Network::new(ip("192.168.10.3"), 24).is_none());
        assert!(Network::new(ip("192.168.10.0"), 33).is_none());
        let subnet = Network::new(ip("10.0.0.0"), 30).unwrap();
        assert!(!subnet.contains_host(ip("10.0.0.0")));
        assert!(!subnet.contains_host(ip("10.0.0.3")));
        assert!(
            Network::new(ip("10.0.0.2"), 31)
                .unwrap()
                .contains_host(ip("10.0.0.3"))
        );
    }

    #[test]
    fn operational_link_changes_activate_routes_without_changing_configuration() {
        let mut project = Project::default();
        let mut add = |name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Router,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("router not created");
            };
            Endpoint { node, port: 0 }
        };
        let local = add("R0");
        let remote = add("R1");
        let ip = |s: &str| s.parse().unwrap();
        project
            .set_running_interface_ipv4(local, Some(HostIpv4::new(ip("10.0.0.1"), 30).unwrap()))
            .unwrap();
        let mut table = Table::default();
        table
            .put(Static {
                destination: Network::new(ip("0.0.0.0"), 0).unwrap(),
                next_hop: ip("10.0.0.2"),
            })
            .unwrap();
        project
            .set_running_static_routes(local.node, table.clone())
            .unwrap();
        let target = ip("192.168.3.8");
        assert!(project.select_route(local.node, target).is_none());
        project
            .apply(Command::Connect {
                a: local,
                b: remote,
                cable: None,
            })
            .unwrap();
        assert_eq!(
            project.select_route(local.node, target).unwrap().next_hop,
            ip("10.0.0.2")
        );
        assert!(project.select_route(local.node, ip("10.0.0.3")).is_none());
        project.set_running_port(remote, false).unwrap();
        assert!(project.select_route(local.node, target).is_none());
        assert_eq!(project.static_routes(local.node, false), Some(&table));
        project.set_running_port(remote, true).unwrap();
        assert_eq!(
            project.select_route(local.node, target).unwrap().interface,
            local
        );
    }

    #[test]
    fn active_longest_prefix_wins_and_connected_wins_equal_prefix() {
        let mut project = Project::default();
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("router not created");
        };
        let eth = Endpoint { node, port: 0 };
        let serial = Endpoint { node, port: 2 };
        let ip = |s: &str| s.parse().unwrap();
        let links = [
            (eth, HostIpv4::new(ip("192.168.1.1"), 24).unwrap()),
            (serial, HostIpv4::new(ip("10.0.0.1"), 30).unwrap()),
        ];
        let mut table = Table::default();
        let route = |s, width, peer| Static {
            destination: Network::new(ip(s), width).unwrap(),
            next_hop: ip(peer),
        };
        for candidate in [
            route("0.0.0.0", 0, "10.0.0.2"),
            route("192.168.0.0", 16, "10.0.0.2"),
            route("192.168.1.0", 24, "10.0.0.2"),
            route("192.168.2.0", 24, "192.168.1.8"),
            route("192.168.2.128", 25, "172.16.0.1"),
            route("192.168.2.160", 27, "10.0.0.1"),
        ] {
            table.put(candidate).unwrap();
        }
        assert!(
            select(ip("192.168.1.8"), &links, Some(&table))
                .unwrap()
                .connected
        );
        assert_eq!(
            select(ip("192.168.2.162"), &links, Some(&table))
                .unwrap()
                .next_hop,
            ip("192.168.1.8")
        );
        assert_eq!(
            select(ip("172.22.1.1"), &links, Some(&table))
                .unwrap()
                .destination
                .prefix(),
            0
        );
        table.remove(Network::new(ip("0.0.0.0"), 0).unwrap());
        assert!(select(ip("172.22.1.1"), &links, Some(&table)).is_none());
    }
}
