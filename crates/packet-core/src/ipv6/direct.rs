//! Bounded on-link request/reply with Ethernet switching. No host networking.
use super::{
    IcmpError, MAX_ECHO_DATA, Message, Packet, decode, multicast_link_address, solicited_node,
};
use crate::Mac;
use netlab_simulation_core::Tick;
use netlab_topology::{Endpoint, LinkState, Profile, Project, ipv6::Address};
use std::net::Ipv6Addr;

mod dad;
mod dhcpv6;
mod dhcpv6_state;
mod discovery;
pub(crate) mod eigrp;
pub(crate) mod hsrp;
pub(crate) mod ospf;
mod ripng;
mod routed;
mod slaac;
mod transport;
pub use dad::{DadOutcome, DadReport, check_address};
pub use dhcpv6::{
    DnsService, InformationError, InformationReply, InformationReport,
    request_configured_ipv6_information, request_ipv6_information,
};
pub use dhcpv6_state::{
    AddressActivation, AddressAssignment, AddressReport, AddressSession, CheckedAddress,
    CheckedAddressReport, RenewalReport, StatefulError,
};
pub use discovery::{RouterDiscoveryReport, RouterObservation, discover_routers};
pub use ripng::{
    RipngCandidate, RipngExchange, RipngReceived, RipngSession, exchange_connected_ripng,
};
pub use routed::{
    EchoPathMtus, HostObservations, routed_echo, routed_echo_with_limit,
    routed_echo_with_observations, routed_echo_with_path_mtus, routed_echo_with_slaac,
};
pub use slaac::{SlaacAddress, SlaacError, SlaacSnapshot, bootstrap_slaac};
use transport::{HostDelivery, Wire};

const IDENTIFIER: u16 = 0x4342;
const SEQUENCE: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectError {
    UnsupportedEndpoint,
    Link(LinkState),
    InvalidAddress,
    OffLink,
    NoNeighbor,
    NoEchoReply,
    MtuExceeded,
    Icmp {
        from: Ipv6Addr,
        reason: IcmpError,
        /// Measured from the first observed Echo transmission, never fabricated.
        rtt: Option<Tick>,
    },
    Frame,
    LinkLoss(ExchangeKind),
    Scheduler,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeKind {
    DadProbe,
    DadReply,
    DhcpInformationRequest,
    DhcpSolicit,
    DhcpAdvertise,
    DhcpRequest,
    DhcpRenew,
    DhcpReply,
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    EchoRequest,
    EchoReply,
    IcmpError,
    RipngUpdate,
    Ospfv2Hello,
    Ospfv2Update,
    Ospfv3Hello,
    Ospfv3Update,
    EigrpHello,
    EigrpUpdate,
    HsrpHello,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Exchange {
    pub from: Endpoint,
    pub to: Endpoint,
    pub kind: ExchangeKind,
    pub sent: Tick,
    pub arrived: Tick,
    pub wire_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectReport {
    pub neighbor: [u8; 6],
    pub echo_rtt: Tick,
    pub exchanges: Vec<Exchange>,
}

fn host_port(project: &Project, end: Endpoint) -> bool {
    project
        .node(end.node)
        .is_some_and(|node| matches!(node.profile, Profile::Computer | Profile::Server))
        && project.permits_interface_ipv6(end)
}

fn mac(end: Endpoint) -> Result<Mac, DirectError> {
    Mac::for_node(end.node).map_err(|_| DirectError::UnsupportedEndpoint)
}

fn address(project: &Project, port: Endpoint, target: Ipv6Addr) -> Option<Address> {
    project.interface_ipv6(port, false).and_then(|cfg| {
        if target.is_unicast_link_local() {
            cfg.link_local()
        } else {
            cfg.unicast()
        }
    })
}

/// Run one on-link IPv6 echo between virtual PC/server interfaces over copper,
/// with optional virtual learning switches. The source connector supplies the
/// link-local zone. No retries, routing, or system-network fallback.
pub fn direct_echo(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
) -> Result<DirectReport, DirectError> {
    if !netlab_topology::ipv6::is_unicast(destination) {
        return Err(DirectError::InvalidAddress);
    }
    if !host_port(project, from) {
        return Err(DirectError::UnsupportedEndpoint);
    }
    let state = project
        .link_state(from)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if state != LinkState::Up {
        return Err(DirectError::Link(state));
    }
    let local = address(project, from, destination).ok_or(DirectError::InvalidAddress)?;
    let source = local.address();
    if destination == source || !local.network().contains(destination) {
        return Err(DirectError::OffLink);
    }
    if size > MAX_ECHO_DATA {
        return Err(DirectError::MtuExceeded);
    }
    let client = mac(from)?;
    let group = solicited_node(destination);
    let group_mac = Mac(multicast_link_address(group).ok_or(DirectError::Frame)?);
    let mut link = Wire::new(project)?;
    link.send(
        from,
        group_mac,
        ExchangeKind::NeighborSolicitation,
        Packet {
            source,
            destination: group,
            hop_limit: 255,
            message: Message::NeighborSolicitation {
                target: destination,
                link_address: client.0,
            },
        },
    )?;
    let data = vec![0x4e; size];
    let mut discovered = None;
    let mut echo_start = None;
    while let Some(HostDelivery {
        at,
        header,
        payload,
        kind,
    }) = link.next_host()?
    {
        let packet = decode(&payload).map_err(|_| DirectError::Frame)?;
        let sender = mac(at)?;
        match (kind, packet.message) {
            (
                ExchangeKind::NeighborSolicitation,
                Message::NeighborSolicitation {
                    target,
                    link_address,
                },
            ) if packet.source == source
                && packet.destination == group
                && header.to == group_mac
                && header.from == client
                && link_address == client.0
                && target == destination
                && let Some(local) =
                    address(project, at, target).filter(|a| a.address() == target) =>
            {
                if !local.network().contains(source) {
                    return Err(DirectError::OffLink);
                }
                link.send(
                    at,
                    client,
                    ExchangeKind::NeighborAdvertisement,
                    Packet {
                        source: target,
                        destination: source,
                        hop_limit: 255,
                        message: Message::NeighborAdvertisement {
                            target,
                            link_address: sender.0,
                            router: false,
                        },
                    },
                )?;
            }
            (
                ExchangeKind::NeighborAdvertisement,
                Message::NeighborAdvertisement {
                    target,
                    link_address,
                    router: false,
                },
            ) if at == from
                && target == destination
                && packet.source == destination
                && packet.destination == source
                && header.to == client
                && header.from == Mac(link_address)
                && discovered.is_none() =>
            {
                discovered = Some(Mac(link_address));
                echo_start = Some(link.now());
                link.send(
                    from,
                    Mac(link_address),
                    ExchangeKind::EchoRequest,
                    Packet {
                        source,
                        destination,
                        hop_limit: 64,
                        message: Message::Echo {
                            reply: false,
                            identifier: IDENTIFIER,
                            sequence: SEQUENCE,
                            data: &data,
                        },
                    },
                )?;
            }
            (
                ExchangeKind::EchoRequest,
                Message::Echo {
                    reply: false,
                    identifier: IDENTIFIER,
                    sequence: SEQUENCE,
                    data: echoed,
                },
            ) if packet.source == source
                && packet.destination == destination
                && header.to == sender
                && header.from == client
                && Some(sender) == discovered
                && address(project, at, destination)
                    .is_some_and(|a| a.address() == destination) =>
            {
                link.send(
                    at,
                    client,
                    ExchangeKind::EchoReply,
                    Packet {
                        source: destination,
                        destination: source,
                        hop_limit: 64,
                        message: Message::Echo {
                            reply: true,
                            identifier: IDENTIFIER,
                            sequence: SEQUENCE,
                            data: echoed,
                        },
                    },
                )?;
            }
            (
                ExchangeKind::EchoReply,
                Message::Echo {
                    reply: true,
                    identifier: IDENTIFIER,
                    sequence: SEQUENCE,
                    data: echoed,
                },
            ) if at == from
                && packet.source == destination
                && packet.destination == source
                && header.to == client
                && Some(header.from) == discovered
                && echoed == data =>
            {
                let start = echo_start.ok_or(DirectError::Scheduler)?;
                return Ok(DirectReport {
                    neighbor: header.from.0,
                    echo_rtt: Tick(link.now().0 - start.0),
                    exchanges: link.exchanges,
                });
            }
            _ => {}
        }
    }
    Err(link.initial_loss.map_or(
        if discovered.is_some() {
            DirectError::NoEchoReply
        } else {
            DirectError::NoNeighbor
        },
        DirectError::LinkLoss,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position,
        ipv6::{Address, Interface},
    };

    fn add(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("host not created");
        };
        Endpoint { node, port: 0 }
    }

    fn fixture() -> (Project, Endpoint, Endpoint) {
        let mut project = Project::default();
        let a = add(&mut project, Profile::Computer, "PC");
        let b = add(&mut project, Profile::Server, "Server");
        for (port, unicast, local) in [
            (a, "2001:db8:1::a", "fe80::a"),
            (b, "2001:db8:1::b", "fe80::b"),
        ] {
            let address = |text: &str| Address::new(text.parse().unwrap(), 64).unwrap();
            let config = Interface::new(Some(address(unicast)), Some(address(local))).unwrap();
            project
                .set_running_interface_ipv6(port, Some(config))
                .unwrap();
        }
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
        (project, a, b)
    }

    #[test]
    fn four_link_exchanges_carry_ipv6_neighbor_discovery_and_echo() {
        let (project, a, b) = fixture();
        for (from, to, destination) in [(a, b, "fe80::b"), (b, a, "2001:db8:1::a")] {
            let report = direct_echo(&project, from, destination.parse().unwrap(), 7).unwrap();
            assert_eq!(report.neighbor, Mac::for_node(to.node).unwrap().0);
            assert_eq!(report.echo_rtt, Tick(2));
            assert_eq!(
                report
                    .exchanges
                    .iter()
                    .map(|item| item.kind)
                    .collect::<Vec<_>>(),
                [
                    ExchangeKind::NeighborSolicitation,
                    ExchangeKind::NeighborAdvertisement,
                    ExchangeKind::EchoRequest,
                    ExchangeKind::EchoReply
                ]
            );
            for (index, event) in report.exchanges.iter().enumerate() {
                let (tx, rx) = if index % 2 == 0 {
                    (from, to)
                } else {
                    (to, from)
                };
                assert_eq!((event.from, event.to), (tx, rx));
                assert_eq!(event.sent, Tick(index as u64));
                assert_eq!(event.arrived, Tick(index as u64 + 1));
                assert_eq!(event.wire_bytes, if index < 2 { 90 } else { 73 });
            }
        }
    }

    #[test]
    fn probe_respects_scope_link_state_loss_and_mtu_without_mutating_topology() {
        let (mut project, a, b) = fixture();
        let target = "fe80::b".parse().unwrap();
        assert_eq!(
            direct_echo(&project, a, "fe80::c".parse().unwrap(), 7),
            Err(DirectError::NoNeighbor)
        );
        assert_eq!(
            direct_echo(&project, a, "2001:db8:2::b".parse().unwrap(), 7),
            Err(DirectError::OffLink)
        );
        assert_eq!(
            direct_echo(&project, a, target, MAX_ECHO_DATA + 1),
            Err(DirectError::MtuExceeded)
        );
        project.set_running_port(b, false).unwrap();
        assert_eq!(
            direct_echo(&project, a, target, 7),
            Err(DirectError::Link(LinkState::PeerAdminDown))
        );
        project.set_running_port(b, true).unwrap();
        let id = project.links().next().unwrap().0;
        project
            .apply(Command::SetLinkEffects {
                link: id,
                effects: netlab_topology::LinkEffects {
                    delay_ms: 10,
                    loss_per_mille: 0,
                    ..Default::default()
                },
            })
            .unwrap();
        let snapshot = project.clone();
        let delayed = direct_echo(&project, a, target, 7).unwrap();
        assert!(delayed.echo_rtt.0 > 2);
        assert_eq!(project, snapshot);
        project
            .apply(Command::SetLinkEffects {
                link: id,
                effects: netlab_topology::LinkEffects {
                    loss_per_mille: 1000,
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(
            direct_echo(&project, a, target, 7),
            Err(DirectError::LinkLoss(ExchangeKind::NeighborSolicitation))
        );
    }
    #[test]
    fn vlan_switches_forward_multicast_then_learn_unicast_over_tagged_trunk() {
        use netlab_topology::vlan::{Allowed, Id, Port, SwitchConfig};
        let (mut project, a, b) = fixture();
        let link = project.links().next().unwrap().0;
        project.apply(Command::Disconnect(link)).unwrap();
        let s0 = add(&mut project, Profile::Switch, "A");
        let s1 = add(&mut project, Profile::Switch, "B");
        let stray = add(&mut project, Profile::Computer, "Another host");
        let port = |sw: Endpoint, port| Endpoint {
            node: sw.node,
            port,
        };
        for (a, b) in [
            (a, s0),
            (b, s1),
            (port(s0, 1), port(s1, 1)),
            (stray, port(s0, 2)),
        ] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        let vlan = Id::try_from(9).unwrap();
        let other = Id::try_from(12).unwrap();
        let mut cfg = SwitchConfig::default();
        for (id, name) in [(vlan, "Main"), (other, "Other")] {
            cfg.registry_mut().configure(id, name.into()).unwrap();
        }
        cfg.set_port(0, Port::Access { id: vlan });
        cfg.set_port(
            1,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::Only([vlan].into()),
            },
        );
        cfg.set_port(2, Port::Access { id: vlan });
        for switch in [s0, s1] {
            project
                .set_running_switch_vlan(switch.node, cfg.clone())
                .unwrap();
        }
        let target = "fe80::b".parse().unwrap();
        let before = project.clone();
        let report = direct_echo(&project, a, target, 7).unwrap();
        assert_eq!(report.echo_rtt, Tick(6));
        assert_eq!(report.exchanges.len(), 13);
        assert_eq!(
            report
                .exchanges
                .iter()
                .filter(|e| e.to == stray)
                .map(|e| e.kind)
                .collect::<Vec<_>>(),
            [ExchangeKind::NeighborSolicitation]
        );
        let on_trunk = report
            .exchanges
            .iter()
            .filter(|e| e.from.port == 1 && e.to.port == 1)
            .map(|e| e.wire_bytes)
            .collect::<Vec<_>>();
        assert_eq!(on_trunk, [94, 94, 77, 77]); // includes real 802.1Q bytes
        assert_eq!(before, project);
        project.set_running_port(s1, false).unwrap();
        assert_eq!(
            direct_echo(&project, a, target, 7),
            Err(DirectError::NoNeighbor)
        );
        project.set_running_port(s1, true).unwrap();
        assert_eq!(
            direct_echo(&project, a, target, 7).unwrap().echo_rtt,
            Tick(6)
        );
        cfg.set_port(0, Port::Access { id: other });
        project.set_running_switch_vlan(s1.node, cfg).unwrap();
        assert_eq!(
            direct_echo(&project, a, target, 7),
            Err(DirectError::NoNeighbor)
        );
    }
}
