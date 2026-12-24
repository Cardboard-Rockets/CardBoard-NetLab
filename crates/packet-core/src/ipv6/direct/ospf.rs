//! Ordinary OSPF Hello exchange over private, direct virtual copper links.
use super::{DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Project, Wire, mac};
use crate::{Mac, ospf, wire::internet_checksum};
mod database;
mod observed;
mod observed_spf;
mod relay;
pub use observed::{LsaPayload, Lsdb, LsdbError, LsdbRecord};
mod session;
mod update;
mod update_v3;
pub use database::{
    AreaDatabase, LinkAdvertisement, NetworkPrefix, PrefixAdvertisement, Route, RouterAdvertisement,
};
use netlab_simulation_core::Tick;
use netlab_topology::{
    HostIpv4, Medium,
    ospf::{Mode, Version},
    routing::Network,
};
pub use session::{Neighbor, NeighborState, Session};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
};
pub use update::{V2UpdateExchange, V2UpdateReceipt};
pub use update_v3::{V3UpdateExchange, V3UpdateReceipt};

const HOP_LIMIT: u8 = 1;
const MAX_SENDERS: usize = 64;
const IPV4_BYTES: usize = 20;
const IPV6_BYTES: usize = 40;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub at: Endpoint,
    pub from: Endpoint,
    pub source: IpAddr,
    pub arrived: Tick,
    pub version: Version,
    pub hello: ospf::Hello,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HelloExchange {
    pub receipts: Vec<Receipt>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Copy)]
enum Address {
    V4(HostIpv4),
    V6(Ipv6Addr),
}

impl Address {
    fn ip(self) -> IpAddr {
        match self {
            Self::V4(address) => address.address().into(),
            Self::V6(address) => address.into(),
        }
    }
}

#[derive(Clone, Copy)]
struct Sender {
    peer: Endpoint,
    area: u32,
    router: NonZeroU32,
    address: Address,
}

fn senders(project: &Project, version: Version) -> Result<BTreeMap<Endpoint, Sender>, DirectError> {
    let mut result = BTreeMap::new();
    for (_, link) in project.links() {
        let [a, b] = link.ends;
        if link.medium != Medium::Copper || a.node == b.node {
            continue;
        }
        for (port, peer) in [(a, b), (b, a)] {
            if project.connected_state(link, port) != Some(LinkState::Up) {
                continue;
            }
            let Some(cfg) = project.ospf_interface(port, version, false) else {
                continue;
            };
            if cfg.mode != Mode::Active {
                continue;
            }
            let Some(router) = project.ospf_router_id(port.node) else {
                continue;
            };
            let address = match version {
                Version::V2 => project.interface_ipv4(port, false).map(Address::V4),
                Version::V3 => project
                    .interface_ipv6(port, false)
                    .and_then(|cfg| cfg.link_local())
                    .map(|local| Address::V6(local.address())),
            };
            let Some(address) = address else { continue };
            if result.len() >= MAX_SENDERS {
                return Err(DirectError::Scheduler);
            }
            result.insert(
                port,
                Sender {
                    peer,
                    area: cfg.area,
                    router,
                    address,
                },
            );
        }
    }
    Ok(result)
}

fn interface_id(port: Endpoint) -> NonZeroU32 {
    NonZeroU32::new(u32::from(port.port) + 1).unwrap()
}

const V4_GROUP: Mac = Mac([0x01, 0x00, 0x5e, 0, 0, 5]);
const V6_GROUP: Mac = Mac([0x33, 0x33, 0, 0, 0, 5]);

fn v4_packet(source: HostIpv4, body: &[u8]) -> Vec<u8> {
    let len = IPV4_BYTES + body.len();
    let mut bytes = vec![0; len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    bytes[8..10].copy_from_slice(&[HOP_LIMIT, ospf::PROTOCOL]);
    bytes[12..16].copy_from_slice(&source.address().octets());
    bytes[16..20].copy_from_slice(&ospf::ALL_ROUTERS_V4.octets());
    let checksum = internet_checksum(&bytes[..IPV4_BYTES]);
    bytes[10..12].copy_from_slice(&checksum.to_be_bytes());
    bytes[IPV4_BYTES..].copy_from_slice(body);
    bytes
}

fn read_v4(local: HostIpv4, remote: HostIpv4, bytes: &[u8]) -> Option<&[u8]> {
    if local.address() == remote.address()
        || local.prefix() != remote.prefix()
        || !Network::containing(local.address(), local.prefix())?.contains(remote.address())
        || bytes.len() < IPV4_BYTES
        || bytes[0] != 0x45
        || bytes[6..8] != [0, 0]
        || bytes[8..10] != [HOP_LIMIT, ospf::PROTOCOL]
        || bytes[12..16] != remote.address().octets()
        || bytes[16..20] != ospf::ALL_ROUTERS_V4.octets()
        || usize::from(u16::from_be_bytes(bytes[2..4].try_into().ok()?)) != bytes.len()
        || internet_checksum(&bytes[..IPV4_BYTES]) != 0
    {
        return None;
    }
    Some(&bytes[IPV4_BYTES..])
}

fn v6_packet(source: Ipv6Addr, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; IPV6_BYTES + body.len()];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
    bytes[6..8].copy_from_slice(&[ospf::PROTOCOL, HOP_LIMIT]);
    bytes[8..24].copy_from_slice(&source.octets());
    bytes[24..40].copy_from_slice(&ospf::ALL_ROUTERS_V6.octets());
    bytes[IPV6_BYTES..].copy_from_slice(body);
    bytes
}

fn read_v6(local: Ipv6Addr, remote: Ipv6Addr, bytes: &[u8]) -> Option<&[u8]> {
    if local == remote
        || !local.is_unicast_link_local()
        || !remote.is_unicast_link_local()
        || bytes.len() < IPV6_BYTES
        || bytes[0] >> 4 != 6
        || bytes[6..8] != [ospf::PROTOCOL, HOP_LIMIT]
        || bytes[8..24] != remote.octets()
        || bytes[24..40] != ospf::ALL_ROUTERS_V6.octets()
        || usize::from(u16::from_be_bytes(bytes[4..6].try_into().ok()?)) + IPV6_BYTES != bytes.len()
    {
        return None;
    }
    Some(&bytes[IPV6_BYTES..])
}

fn packet(source: Address, at: Endpoint, hello: &ospf::Hello) -> Result<Vec<u8>, DirectError> {
    let rejected = |_| DirectError::Frame;
    match source {
        Address::V4(src) => {
            let body = ospf::encode_v2(hello, src.prefix()).map_err(rejected)?;
            Ok(v4_packet(src, &body))
        }
        Address::V6(src) => {
            let body = ospf::encode_v3(hello, interface_id(at), src).map_err(rejected)?;
            Ok(v6_packet(src, &body))
        }
    }
}

fn read(local: Address, remote: Address, from: Endpoint, bytes: &[u8]) -> Option<ospf::Hello> {
    if local.ip() == remote.ip() {
        return None;
    }
    match (local, remote) {
        (Address::V4(local), Address::V4(remote)) => {
            let (hello, prefix) = ospf::decode_v2(read_v4(local, remote, bytes)?).ok()?;
            (prefix == local.prefix()).then_some(hello)
        }
        (Address::V6(local), Address::V6(remote)) => {
            let (hello, port) = ospf::decode_v3(read_v6(local, remote, bytes)?, remote).ok()?;
            (port == interface_id(from)).then_some(hello)
        }
        _ => None,
    }
}

/// Run one finite bootstrap round with no previously observed neighbor IDs.
pub fn exchange_initial_hellos(
    project: &Project,
    version: Version,
) -> Result<HelloExchange, DirectError> {
    exchange(project, version, &BTreeMap::new(), &mut BTreeMap::new())
}

fn exchange(
    project: &Project,
    version: Version,
    previous: &BTreeMap<Endpoint, NonZeroU32>,
    loss: &mut BTreeMap<Endpoint, u64>,
) -> Result<HelloExchange, DirectError> {
    use super::transport::Family;
    let active = senders(project, version)?;
    if active.is_empty() {
        return Ok(HelloExchange::default());
    }
    let (family, group, kind) = match version {
        Version::V2 => (Family::Ipv4, V4_GROUP, ExchangeKind::Ospfv2Hello),
        Version::V3 => (Family::Ipv6, V6_GROUP, ExchangeKind::Ospfv3Hello),
    };
    let mut wire = Wire::for_family(project, family)?;
    let mut state = loss.clone();
    wire.swap_loss_state(&mut state);
    for (&at, sender) in &active {
        let hello = ospf::Hello {
            router: sender.router,
            area: sender.area,
            seconds_between_hellos: 10.try_into().unwrap(),
            dead_after_seconds: 40.try_into().unwrap(),
            neighbors: previous.get(&at).copied().into_iter().collect(),
        };
        let bytes = packet(sender.address, at, &hello)?;
        match wire.send_payload(at, group, kind, &bytes) {
            Ok(())
            | Err(
                DirectError::Link(_) | DirectError::MtuExceeded | DirectError::UnsupportedEndpoint,
            ) => {}
            Err(error) => return Err(error),
        }
    }
    let mut receipts = Vec::new();
    while let Some(delivery) = wire.next_receiver(true)? {
        let at = delivery.at;
        let Some(local) = active.get(&at) else {
            continue;
        };
        let from = local.peer;
        let Some(remote) = active.get(&from) else {
            continue;
        };
        if delivery.kind != kind
            || delivery.header.to != group
            || delivery.header.from != mac(from)?
        {
            continue;
        }
        let Some(hello) = read(local.address, remote.address, from, &delivery.payload) else {
            continue;
        };
        if hello.router != remote.router
            || hello.area != remote.area
            || hello.area != local.area
            || hello.seconds_between_hellos.get() != 10
            || hello.dead_after_seconds.get() != 40
        {
            continue;
        }
        receipts.push(Receipt {
            at,
            from,
            source: remote.address.ip(),
            arrived: wire.now(),
            version,
            hello,
        });
    }
    wire.swap_loss_state(loss);
    Ok(HelloExchange {
        receipts,
        exchanges: wire.exchanges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, LinkId, Position, Profile,
        ipv6::{Address, Interface},
        ospf::Interface as OspfInterface,
    };

    fn config(area: u32, mode: Mode) -> OspfInterface {
        OspfInterface {
            area,
            mode,
            cost: 10.try_into().unwrap(),
        }
    }

    pub(super) fn pair() -> (Project, Endpoint, Endpoint, LinkId) {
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
                unreachable!("command returns router");
            };
            Endpoint { node, port: 0 }
        };
        let a = add("R0");
        let b = add("R1");
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            unreachable!("command returns link")
        };
        for (port, ipv4, local) in [(a, "192.0.2.1", "fe80::a"), (b, "192.0.2.2", "fe80::b")] {
            project
                .set_running_interface_ipv4(
                    port,
                    Some(HostIpv4::new(ipv4.parse().unwrap(), 24).unwrap()),
                )
                .unwrap();
            project
                .set_running_interface_ipv6(
                    port,
                    Interface::new(None, Address::new(local.parse().unwrap(), 64)),
                )
                .unwrap();
            for version in [Version::V2, Version::V3] {
                project
                    .set_running_ospf_interface(port, version, Some(config(7, Mode::Active)))
                    .unwrap();
            }
        }
        (project, a, b, link)
    }

    #[test]
    fn both_families_use_the_copper_wire_and_report_link_timing() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        for (version, kind, expected_bytes) in [
            (Version::V2, ExchangeKind::Ospfv2Hello, 82),
            (Version::V3, ExchangeKind::Ospfv3Hello, 94),
        ] {
            let result = exchange_initial_hellos(&project, version).unwrap();
            assert_eq!(result.receipts.len(), 2);
            assert_eq!(result.exchanges.len(), 2);
            for (from, to) in [(a, b), (b, a)] {
                let received = result.receipts.iter().find(|row| row.at == to).unwrap();
                assert_eq!(received.from, from);
                assert_eq!(received.version, version);
                assert_eq!(
                    received.hello.router,
                    project.ospf_router_id(from.node).unwrap()
                );
                assert_eq!(received.hello.area, 7);
                assert!(received.hello.neighbors.is_empty());
                let frame = result
                    .exchanges
                    .iter()
                    .find(|row| row.from == from)
                    .unwrap();
                assert_eq!(
                    (frame.to, frame.kind, frame.wire_bytes),
                    (to, kind, expected_bytes)
                );
                assert!(
                    (frame.arrived.0 - frame.sent.0) * netlab_simulation_core::MICROS_PER_TICK
                        >= 50_000
                );
            }
            let previous = BTreeMap::from([(a, project.ospf_router_id(b.node).unwrap())]);
            let followup = exchange(&project, version, &previous, &mut BTreeMap::new()).unwrap();
            assert_eq!(
                followup
                    .receipts
                    .iter()
                    .find(|row| row.at == b)
                    .unwrap()
                    .hello
                    .neighbors,
                vec![previous[&a]]
            );
        }
    }

    #[test]
    fn area_address_family_and_passive_checks_are_independent() {
        let (mut project, a, b, _) = pair();
        project
            .set_running_ospf_interface(b, Version::V2, Some(config(8, Mode::Active)))
            .unwrap();
        let other_area = exchange_initial_hellos(&project, Version::V2).unwrap();
        assert_eq!(other_area.exchanges.len(), 2);
        assert!(other_area.receipts.is_empty());
        assert_eq!(
            exchange_initial_hellos(&project, Version::V3)
                .unwrap()
                .receipts
                .len(),
            2
        );

        project
            .set_running_ospf_interface(b, Version::V2, Some(config(7, Mode::Active)))
            .unwrap();
        project
            .set_running_interface_ipv4(
                b,
                Some(HostIpv4::new("198.51.100.2".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        assert!(
            exchange_initial_hellos(&project, Version::V2)
                .unwrap()
                .receipts
                .is_empty()
        );
        project
            .set_running_interface_ipv4(
                b,
                Some(HostIpv4::new("192.0.2.2".parse().unwrap(), 25).unwrap()),
            )
            .unwrap();
        assert!(
            exchange_initial_hellos(&project, Version::V2)
                .unwrap()
                .receipts
                .is_empty()
        );

        project
            .set_running_ospf_interface(b, Version::V3, Some(config(7, Mode::Passive)))
            .unwrap();
        let passive = exchange_initial_hellos(&project, Version::V3).unwrap();
        assert_eq!(passive.exchanges.len(), 1);
        assert_eq!(passive.exchanges[0].from, a);
        assert!(passive.receipts.is_empty());
        project
            .set_running_ospf_interface(b, Version::V3, None)
            .unwrap();
        project
            .set_running_ospf_interface(a, Version::V2, None)
            .unwrap();
        for version in [Version::V2, Version::V3] {
            assert!(
                exchange_initial_hellos(&project, version)
                    .unwrap()
                    .receipts
                    .is_empty()
            );
        }
    }

    #[test]
    fn link_loss_in_one_direction_cannot_be_reported_as_two_deliveries() {
        let (mut project, a, b, link) = pair();
        let loss = |project: &mut Project, loss_per_mille| {
            project
                .apply(Command::SetLinkEffects {
                    link,
                    effects: LinkEffects {
                        loss_per_mille,
                        seed: 2,
                        ..LinkEffects::default()
                    },
                })
                .unwrap();
        };
        loss(&mut project, 500);
        for version in [Version::V2, Version::V3] {
            let partial = exchange_initial_hellos(&project, version).unwrap();
            assert_eq!(partial.receipts.len(), 1);
            assert_eq!((partial.receipts[0].from, partial.receipts[0].at), (a, b));
        }
        loss(&mut project, 1000);
        let full = exchange_initial_hellos(&project, Version::V2).unwrap();
        assert!(full.receipts.is_empty());
        assert!(full.exchanges.is_empty());
        project.set_running_port(a, false).unwrap();
        assert_eq!(
            exchange_initial_hellos(&project, Version::V3).unwrap(),
            HelloExchange::default()
        );
    }
}
