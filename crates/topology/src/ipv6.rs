//! IPv6 address and route decisions for the offline simulator.
use crate::{Endpoint, Error, NodeId};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "AddressData")]
pub struct Network {
    address: Ipv6Addr,
    prefix: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressData {
    address: Ipv6Addr,
    prefix: u8,
}

impl TryFrom<AddressData> for Network {
    type Error = &'static str;

    fn try_from(data: AddressData) -> Result<Self, Self::Error> {
        Self::new(data.address, data.prefix).ok_or("invalid or non-canonical IPv6 prefix")
    }
}

impl Network {
    pub fn new(address: Ipv6Addr, prefix: u8) -> Option<Self> {
        let network = Self::containing(address, prefix)?;
        (network.address == address).then_some(network)
    }

    pub fn containing(address: Ipv6Addr, prefix: u8) -> Option<Self> {
        let mask = match prefix {
            0 => 0,
            1..=128 => u128::MAX << (128 - prefix),
            _ => return None,
        };
        Some(Self {
            address: Ipv6Addr::from(u128::from(address) & mask),
            prefix,
        })
    }

    pub fn address(self) -> Ipv6Addr {
        self.address
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn contains(self, address: Ipv6Addr) -> bool {
        Self::containing(address, self.prefix) == Some(self)
    }
}

/// Opt-in persisted IPv6 router discovery settings, scoped to one copper port.
/// An advertised prefix is not an assigned address and creates no route by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Discovery {
    Automatic {},
    Advertise {
        router_lifetime_seconds: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<AdvertisedPrefix>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvertisedPrefix {
    pub network: Network,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_seconds: u32,
    pub preferred_seconds: u32,
}

impl Discovery {
    pub fn is_valid(self) -> bool {
        match self {
            Self::Automatic {} => true,
            Self::Advertise {
                router_lifetime_seconds,
                prefix,
            } => {
                router_lifetime_seconds <= 9000
                    && prefix.is_none_or(|value| {
                        value.network.prefix() == 64
                            && is_unicast(value.network.address())
                            && !value.network.address().is_unicast_link_local()
                            && value.preferred_seconds <= value.valid_seconds
                    })
            }
        }
    }
}

/// A bounded, finite address pool for one virtual DHCPv6 IA_NA server port.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "DhcpPoolData")]
pub struct DhcpPool {
    network: Network,
    first: Ipv6Addr,
    slots: u16,
    preferred_seconds: u32,
    valid_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpPoolData {
    network: Network,
    first: Ipv6Addr,
    slots: u16,
    preferred_seconds: u32,
    valid_seconds: u32,
}

impl TryFrom<DhcpPoolData> for DhcpPool {
    type Error = &'static str;

    fn try_from(data: DhcpPoolData) -> Result<Self, Self::Error> {
        Self::new(
            data.network,
            data.first,
            data.slots,
            data.preferred_seconds,
            data.valid_seconds,
        )
        .map_err(|_| "invalid DHCPv6 address pool")
    }
}

impl DhcpPool {
    pub const MAX_SLOTS: u16 = 256;
    pub const MAX_VALID_SECONDS: u32 = 604_800;

    pub fn new(
        network: Network,
        first: Ipv6Addr,
        slots: u16,
        preferred_seconds: u32,
        valid_seconds: u32,
    ) -> Result<Self, Error> {
        if !(1..=Self::MAX_SLOTS).contains(&slots)
            || !(1..=Self::MAX_VALID_SECONDS).contains(&valid_seconds)
            || preferred_seconds > valid_seconds
            || network.prefix() == 0
        {
            return Err(Error::InvalidIpv6);
        }
        let end = u128::from(first)
            .checked_add(u128::from(slots - 1))
            .ok_or(Error::InvalidIpv6)?;
        for address in (u128::from(first)..=end).map(Ipv6Addr::from) {
            if !network.contains(address)
                || !is_unicast(address)
                || address.is_unicast_link_local()
                || (network.prefix() < 127 && address == network.address())
            {
                return Err(Error::InvalidIpv6);
            }
        }
        Ok(Self {
            network,
            first,
            slots,
            preferred_seconds,
            valid_seconds,
        })
    }

    pub fn network(self) -> Network {
        self.network
    }
    pub fn first(self) -> Ipv6Addr {
        self.first
    }
    pub fn slots(self) -> u16 {
        self.slots
    }
    pub fn preferred_seconds(self) -> u32 {
        self.preferred_seconds
    }
    pub fn valid_seconds(self) -> u32 {
        self.valid_seconds
    }

    pub fn addresses(self) -> impl ExactSizeIterator<Item = Ipv6Addr> {
        (0..self.slots)
            .map(move |offset| Ipv6Addr::from(u128::from(self.first) + u128::from(offset)))
    }
}

/// Resolver addresses returned by this virtual interface via DHCPv6.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "DhcpDnsData")]
pub struct DhcpDns {
    resolvers: Vec<Ipv6Addr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpDnsData {
    resolvers: Vec<Ipv6Addr>,
}

impl TryFrom<DhcpDnsData> for DhcpDns {
    type Error = &'static str;

    fn try_from(data: DhcpDnsData) -> Result<Self, Self::Error> {
        Self::new(data.resolvers).map_err(|_| "invalid DNS resolver list for DHCPv6")
    }
}

impl DhcpDns {
    pub const MAX_RESOLVERS: usize = 4;

    pub fn new(resolvers: Vec<Ipv6Addr>) -> Result<Self, Error> {
        if resolvers.is_empty()
            || resolvers.len() > Self::MAX_RESOLVERS
            || resolvers.iter().enumerate().any(|(index, &address)| {
                !is_unicast(address) || resolvers[..index].contains(&address)
            })
        {
            return Err(Error::InvalidIpv6);
        }
        Ok(Self { resolvers })
    }

    pub fn resolvers(&self) -> &[Ipv6Addr] {
        &self.resolvers
    }
}

/// Native IPv6 unicast only. Do not map IPv4-compatible or mapped addresses to IPv4.
pub fn is_unicast(address: Ipv6Addr) -> bool {
    !address.is_multicast() && address.to_ipv4().is_none()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AddressData")]
pub struct Address {
    address: Ipv6Addr,
    prefix: u8,
}

impl TryFrom<AddressData> for Address {
    type Error = &'static str;

    fn try_from(data: AddressData) -> Result<Self, Self::Error> {
        Self::new(data.address, data.prefix).ok_or("invalid unicast IPv6 interface address")
    }
}

impl Address {
    pub fn new(address: Ipv6Addr, prefix: u8) -> Option<Self> {
        if !is_unicast(address) || prefix > 128 {
            return None;
        }
        // Model the RFC 4291 link-local layout, not arbitrary FE80::/10 subnets.
        if address.is_unicast_link_local()
            && (prefix != 64 || address.segments()[..4] != [0xfe80, 0, 0, 0])
        {
            return None;
        }
        Some(Self { address, prefix })
    }

    pub fn address(self) -> Ipv6Addr {
        self.address
    }

    pub fn network(self) -> Network {
        Network::containing(self.address, self.prefix).expect("validated interface prefix")
    }
}

/// Configured addresses only; learned addresses and neighbor tables live in the simulator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "InterfaceData")]
pub struct Interface {
    #[serde(skip_serializing_if = "Option::is_none")]
    unicast: Option<Address>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_local: Option<Address>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfaceData {
    unicast: Option<Address>,
    link_local: Option<Address>,
}

impl TryFrom<InterfaceData> for Interface {
    type Error = &'static str;

    fn try_from(data: InterfaceData) -> Result<Self, Self::Error> {
        Self::new(data.unicast, data.link_local).ok_or("invalid IPv6 interface configuration")
    }
}

impl Interface {
    pub fn new(unicast: Option<Address>, link_local: Option<Address>) -> Option<Self> {
        if (unicast.is_none() && link_local.is_none())
            || unicast.is_some_and(|item| item.address().is_unicast_link_local())
            || link_local.is_some_and(|item| !item.address().is_unicast_link_local())
        {
            return None;
        }
        Some(Self {
            unicast,
            link_local,
        })
    }

    pub fn unicast(self) -> Option<Address> {
        self.unicast
    }

    pub fn link_local(self) -> Option<Address> {
        self.link_local
    }

    pub fn addresses(self) -> impl Iterator<Item = Address> {
        [self.unicast, self.link_local].into_iter().flatten()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Static {
    pub destination: Network,
    pub next_hop: Ipv6Addr,
    /// Required for link-local gateways, optional for other gateways.
    pub interface: Option<Endpoint>,
}

/// Persisted route refers only to the owner's connector, never to another node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredRoute {
    pub destination: Network,
    pub next_hop: Ipv6Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl ConfiguredRoute {
    pub fn scoped(self, node: NodeId) -> Static {
        Static {
            destination: self.destination,
            next_hop: self.next_hop,
            interface: self.port.map(|port| Endpoint { node, port }),
        }
    }

    fn valid(self) -> bool {
        gateway_address(self.next_hop)
            && (!self.next_hop.is_unicast_link_local() || self.port.is_some())
            && !(self.destination.prefix() >= 10
                && self.destination.address.is_unicast_link_local())
            && !(self.destination.prefix() >= 8 && self.destination.address.is_multicast())
    }
}

/// Default next hop of an ordinary PC/server, scoped to one copper port.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostGateway {
    pub port: u16,
    pub next_hop: Ipv6Addr,
}

impl HostGateway {
    pub(crate) fn valid(self) -> bool {
        gateway_address(self.next_hop)
    }

    pub fn scoped(self, node: NodeId) -> Static {
        Static {
            destination: Network {
                address: Ipv6Addr::UNSPECIFIED,
                prefix: 0,
            },
            next_hop: self.next_hop,
            interface: Some(Endpoint {
                node,
                port: self.port,
            }),
        }
    }
}

fn gateway_address(address: Ipv6Addr) -> bool {
    Address::new(
        address,
        if address.is_unicast_link_local() {
            64
        } else {
            128
        },
    )
    .is_some()
}

const MAX_STATIC_ROUTES: usize = 256;

/// One bounded entry per canonical network. Local edits replace a matching
/// entry, but duplicates on disk are rejected rather than silently resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RouteTable(Vec<ConfiguredRoute>);

impl RouteTable {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn routes(&self) -> &[ConfiguredRoute] {
        &self.0
    }

    pub fn put(&mut self, route: ConfiguredRoute) -> Result<(), Error> {
        if !route.valid() {
            return Err(Error::InvalidRoute);
        }
        match self
            .0
            .binary_search_by_key(&route.destination, |old| old.destination)
        {
            Ok(index) => self.0[index] = route,
            Err(index) if self.0.len() < MAX_STATIC_ROUTES => self.0.insert(index, route),
            _ => return Err(Error::InvalidRoute),
        }
        Ok(())
    }

    pub fn remove(&mut self, destination: Network) -> bool {
        let Ok(index) = self
            .0
            .binary_search_by_key(&destination, |old| old.destination)
        else {
            return false;
        };
        self.0.remove(index);
        true
    }
}

impl<'de> Deserialize<'de> for RouteTable {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Routes;
        impl<'de> serde::de::Visitor<'de> for Routes {
            type Value = RouteTable;
            fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                out.write_str("at most 256 valid, distinct static IPv6 routes")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut source: A,
            ) -> Result<RouteTable, A::Error> {
                let mut table = RouteTable::default();
                while let Some(route) = source.next_element::<ConfiguredRoute>()? {
                    if table
                        .0
                        .binary_search_by_key(&route.destination, |old| old.destination)
                        .is_ok()
                    {
                        return Err(serde::de::Error::custom("duplicate static IPv6 route"));
                    }
                    table.put(route).map_err(|_| {
                        serde::de::Error::custom("invalid or excessive static IPv6 route")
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
    pub next_hop: Ipv6Addr,
    pub connected: bool,
}

/// The caller provides only one node's operational links. A scope is mandatory
/// for on-link link-local traffic, even if only one usable interface exists.
/// Next hops are resolved on directly connected networks, not recursively.
pub fn select(
    destination: Ipv6Addr,
    scope: Option<Endpoint>,
    links: &[(Endpoint, Address)],
    routes: &[Static],
) -> Option<Choice> {
    if !is_unicast(destination)
        || (destination.is_unicast_link_local() && scope.is_none())
        || is_own_address(links, destination, scope)
    {
        return None;
    }
    let direct = on_link(links, destination, scope).map(|(network, interface)| Choice {
        destination: network,
        interface,
        next_hop: destination,
        connected: true,
    });
    if destination.is_unicast_link_local() {
        return direct;
    }
    let configured = routes.iter().filter_map(|route| {
        if !route.destination.contains(destination) || !is_unicast(route.next_hop) {
            return None;
        }
        let interface = match (scope, route.interface) {
            (Some(requested), Some(configured)) if requested != configured => return None,
            (requested, configured) => configured.or(requested),
        };
        if (route.next_hop.is_unicast_link_local() && route.interface.is_none())
            || is_own_address(links, route.next_hop, interface)
        {
            return None;
        }
        let (_, interface) = on_link(links, route.next_hop, interface)?;
        Some(Choice {
            destination: route.destination,
            interface,
            next_hop: route.next_hop,
            connected: false,
        })
    });
    direct.into_iter().chain(configured).max_by_key(|route| {
        (
            route.destination.prefix(),
            route.connected,
            std::cmp::Reverse(route.interface),
            std::cmp::Reverse(route.next_hop),
        )
    })
}

fn is_own_address(
    links: &[(Endpoint, Address)],
    candidate: Ipv6Addr,
    scope: Option<Endpoint>,
) -> bool {
    links.iter().any(|(endpoint, address)| {
        address.address() == candidate
            && (!candidate.is_unicast_link_local() || scope.is_none_or(|scope| scope == *endpoint))
    })
}

fn on_link(
    links: &[(Endpoint, Address)],
    candidate: Ipv6Addr,
    scope: Option<Endpoint>,
) -> Option<(Network, Endpoint)> {
    links
        .iter()
        .filter(|(endpoint, address)| {
            scope.is_none_or(|scope| scope == *endpoint)
                && candidate.is_unicast_link_local() == address.address().is_unicast_link_local()
                && address.network().contains(candidate)
        })
        .map(|(endpoint, address)| (address.network(), *endpoint))
        .max_by_key(|(network, interface)| (network.prefix(), std::cmp::Reverse(*interface)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Applied, Command, Position, Profile, Project};

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }
    fn network(s: &str, prefix: u8) -> Network {
        Network::new(ip(s), prefix).unwrap()
    }
    fn address(s: &str) -> Address {
        Address::new(ip(s), 64).unwrap()
    }

    #[test]
    fn dhcpv6_pool_bounds_addresses_and_finite_lifetimes() {
        let subnet = network("2001:db8:1::", 120);
        let build = |first, slots, preferred, valid| {
            DhcpPool::new(subnet, ip(first), slots, preferred, valid)
        };
        let pool = build("2001:db8:1::fd", 3, 10, 30).unwrap();
        assert_eq!(
            pool.addresses().collect::<Vec<_>>(),
            [
                ip("2001:db8:1::fd"),
                ip("2001:db8:1::fe"),
                ip("2001:db8:1::ff")
            ]
        );
        assert_eq!(pool.network(), subnet);
        assert!(build("2001:db8:1::fd", 4, 10, 30).is_err());
        assert!(build("2001:db8:1::", 1, 0, 30).is_err());
        assert!(build("2001:db8:1::1", 0, 1, 30).is_err());
        assert!(build("2001:db8:1::1", 257, 1, 30).is_err());
        assert!(build("2001:db8:1::1", 1, 31, 30).is_err());
        assert!(build("2001:db8:1::1", 1, 0, 0).is_err());
        assert!(build("2001:db8:1::1", 1, 0, DhcpPool::MAX_VALID_SECONDS + 1).is_err());
        for text in ["fe80::2", "ff02::1", "::ffff:192.0.2.1", "::1"] {
            let first = ip(text);
            assert!(DhcpPool::new(Network::new(first, 128).unwrap(), first, 1, 0, 30).is_err());
        }
        let max = Ipv6Addr::from(u128::MAX);
        assert!(DhcpPool::new(Network::new(max, 128).unwrap(), max, 2, 0, 30).is_err());
        assert!(build("2001:db8:1::1", 1, 0, 30).is_ok());
    }

    fn interfaces() -> (Endpoint, Endpoint) {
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
        (Endpoint { node, port: 0 }, Endpoint { node, port: 1 })
    }

    #[test]
    fn validates_ipv6_network_boundaries_and_host_values() {
        assert!(network("::", 0).contains(ip("2001:db8::ff")));
        assert!(!network("2001:db8::", 128).contains(ip("2001:db8::1")));
        assert!(Network::new(ip("2001:db8::1"), 64).is_none());
        assert!(Network::containing(ip("::"), 129).is_none());
        for invalid in [
            "::",
            "::1",
            "::ffff:192.0.2.1",
            "::192.0.2.1",
            "ff02::1",
            "fe90::1",
            "fe80:1::1",
        ] {
            assert!(Address::new(ip(invalid), 64).is_none(), "{invalid}");
        }
        assert!(Address::new(ip("fe80::1"), 80).is_none());
        assert!(Address::new(ip("fd12:3456::1"), 128).is_some());
    }

    #[test]
    fn link_local_is_scoped_and_never_uses_default_route() {
        let (a, b) = interfaces();
        let links = [
            (a, address("fe80::1")),
            (b, address("fe80::2")),
            (b, address("2001:db8::1")),
        ];
        let fallback = Static {
            destination: network("::", 0),
            next_hop: ip("2001:db8::2"),
            interface: None,
        };
        assert!(select(ip("fe80::3"), None, &links, &[fallback]).is_none());
        assert!(select(ip("fe80::1"), Some(a), &links, &[fallback]).is_none());
        assert!(select(ip("fe80::3"), Some(a), &links[1..], &[fallback]).is_none());
        assert_eq!(
            select(ip("fe80::1"), Some(b), &links, &[fallback])
                .unwrap()
                .interface,
            b
        );
    }

    #[test]
    fn longest_prefix_skips_unresolved_gateways_and_prefers_connected_on_tie() {
        let (a, b) = interfaces();
        let links = [(a, address("2001:db8:1::1")), (b, address("fe80::1"))];
        let routes = [
            Static {
                destination: network("::", 0),
                next_hop: ip("2001:db8:1::2"),
                interface: None,
            },
            Static {
                destination: network("2001:db8:1::", 64),
                next_hop: ip("fe80::2"),
                interface: Some(b),
            },
            Static {
                destination: network("2001:db8:2::", 64),
                next_hop: ip("fe80::2"),
                interface: Some(b),
            },
            Static {
                destination: network("2001:db8:2::3", 128),
                next_hop: ip("fe80::2"),
                interface: None,
            },
            Static {
                destination: network("2001:db8:2::4", 128),
                next_hop: ip("2001:db8:3::2"),
                interface: None,
            },
        ];
        assert!(
            select(ip("2001:db8:1::3"), None, &links, &routes)
                .unwrap()
                .connected
        );
        for dst in ["2001:db8:2::3", "2001:db8:2::4"] {
            assert_eq!(select(ip(dst), None, &links, &routes).unwrap().interface, b);
            assert_eq!(
                select(ip(dst), None, &links[..1], &routes)
                    .unwrap()
                    .interface,
                a
            );
        }
        assert!(select(ip("::ffff:192.0.2.1"), None, &links, &routes).is_none());
    }
}
