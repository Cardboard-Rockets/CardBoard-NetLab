use super::{
    DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Project, Wire, host_port, mac,
};
use crate::{
    Mac,
    ipv6::{
        ALL_NODES, ALL_ROUTERS, Message, Packet, PrefixInformation, RouterAdvertisement, decode,
        multicast_link_address,
    },
};
use netlab_simulation_core::Tick;
use netlab_topology::ipv6::Discovery;
use std::{collections::BTreeSet, net::Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouterObservation {
    pub router: Ipv6Addr,
    pub ethernet_address: [u8; 6],
    pub received: Tick,
    pub advertisement: RouterAdvertisement,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterDiscoveryReport {
    pub host: Endpoint,
    pub routers: Vec<RouterObservation>,
    pub exchanges: Vec<Exchange>,
}

fn multicast(address: Ipv6Addr) -> Mac {
    Mac(multicast_link_address(address).expect("fixed IPv6 multicast group"))
}

/// Observe one scoped RS and the actual RAs it elicits from eligible virtual
/// router interfaces. No cached results, real host network or address assignment.
pub fn discover_routers(
    project: &Project,
    host: Endpoint,
) -> Result<RouterDiscoveryReport, DirectError> {
    let source = project
        .interface_ipv6(host, false)
        .and_then(|cfg| cfg.link_local())
        .map_or(Ipv6Addr::UNSPECIFIED, |address| address.address());
    discover_from(project, host, source)
}

pub(super) fn discover_from(
    project: &Project,
    host: Endpoint,
    source: Ipv6Addr,
) -> Result<RouterDiscoveryReport, DirectError> {
    if !host_port(project, host)
        || project.ipv6_discovery(host, false) != Some(Discovery::Automatic {})
    {
        return Err(DirectError::UnsupportedEndpoint);
    }
    let link = project
        .link_state(host)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if link != LinkState::Up {
        return Err(DirectError::Link(link));
    }
    let host_mac = mac(host)?;
    let source_link = (!source.is_unspecified()).then_some(host_mac.0);
    let response_address = if source.is_unspecified() {
        ALL_NODES
    } else {
        source
    };
    let response_mac = if source.is_unspecified() {
        multicast(ALL_NODES)
    } else {
        host_mac
    };
    let mut wire = Wire::new(project)?;
    wire.send(
        host,
        multicast(ALL_ROUTERS),
        ExchangeKind::RouterSolicitation,
        Packet {
            source,
            destination: ALL_ROUTERS,
            hop_limit: 255,
            message: Message::RouterSolicitation {
                link_address: source_link,
            },
        },
    )?;
    let mut seen_requests = BTreeSet::new();
    let mut observed = BTreeSet::new();
    let mut routers = Vec::new();
    while let Some(delivery) = wire.next_receiver(true)? {
        let packet = decode(&delivery.payload).map_err(|_| DirectError::Frame)?;
        match (delivery.kind, packet.message) {
            (ExchangeKind::RouterSolicitation, Message::RouterSolicitation { link_address })
                if packet.source == source
                    && packet.destination == ALL_ROUTERS
                    && delivery.header.from == host_mac
                    && delivery.header.to == multicast(ALL_ROUTERS)
                    && link_address == source_link =>
            {
                let Some(Discovery::Advertise {
                    router_lifetime_seconds,
                    prefix,
                }) = project.ipv6_discovery(delivery.at, false)
                else {
                    continue;
                };
                let Some(router) = project
                    .interface_ipv6(delivery.at, false)
                    .and_then(|cfg| cfg.link_local())
                else {
                    continue;
                };
                if router.address() == source || !seen_requests.insert(delivery.at) {
                    continue;
                }
                let sender = mac(delivery.at)?;
                let advertisement = RouterAdvertisement {
                    current_hop_limit: 64,
                    managed: false,
                    other_configuration: false,
                    router_lifetime_seconds,
                    reachable_time_ms: 0,
                    retransmit_timer_ms: 0,
                    link_address: Some(sender.0),
                    prefix: prefix.map(|prefix| PrefixInformation {
                        network: prefix.network,
                        on_link: prefix.on_link,
                        autonomous: prefix.autonomous,
                        valid_seconds: prefix.valid_seconds,
                        preferred_seconds: prefix.preferred_seconds,
                    }),
                };
                match wire.send(
                    delivery.at,
                    response_mac,
                    ExchangeKind::RouterAdvertisement,
                    Packet {
                        source: router.address(),
                        destination: response_address,
                        hop_limit: 255,
                        message: Message::RouterAdvertisement(advertisement),
                    },
                ) {
                    Ok(()) | Err(DirectError::Link(_) | DirectError::MtuExceeded) => {}
                    Err(error) => return Err(error),
                }
            }
            (ExchangeKind::RouterAdvertisement, Message::RouterAdvertisement(advertisement))
                if delivery.at == host
                    && delivery.header.to == response_mac
                    && packet.destination == response_address
                    && advertisement.link_address == Some(delivery.header.from.0)
                    && observed.insert((packet.source, delivery.header.from.0)) =>
            {
                routers.push(RouterObservation {
                    router: packet.source,
                    ethernet_address: delivery.header.from.0,
                    received: wire.now(),
                    advertisement,
                });
            }
            _ => {}
        }
    }
    Ok(RouterDiscoveryReport {
        host,
        routers,
        exchanges: wire.exchanges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, Position, Profile,
        ipv6::{Address, AdvertisedPrefix, Interface, Network},
        vlan::{Allowed, Id, Port, SwitchConfig},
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
            panic!("expected virtual device")
        };
        Endpoint { node, port: 0 }
    }

    fn set_local(project: &mut Project, endpoint: Endpoint, address: &str) {
        project
            .set_running_interface_ipv6(
                endpoint,
                Interface::new(None, Address::new(address.parse().unwrap(), 64)),
            )
            .unwrap();
    }

    fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }

    fn advertisement(lifetime: u16) -> Discovery {
        Discovery::Advertise {
            router_lifetime_seconds: lifetime,
            prefix: Some(AdvertisedPrefix {
                network: Network::new("2001:db8:20::".parse().unwrap(), 64).unwrap(),
                on_link: true,
                autonomous: true,
                valid_seconds: 900,
                preferred_seconds: 600,
            }),
        }
    }

    #[test]
    fn only_a_configured_router_with_link_local_can_reply_on_the_wire() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Computer, "PC");
        let router = add(&mut project, Profile::Router, "R1");
        connect(&mut project, host, router);
        assert_eq!(
            discover_routers(&project, host),
            Err(DirectError::UnsupportedEndpoint)
        );
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        project
            .set_running_ipv6_discovery(router, Some(advertisement(0)))
            .unwrap();
        assert!(discover_routers(&project, host).unwrap().routers.is_empty());
        set_local(&mut project, router, "fe80::a");
        let before = project.clone();
        let report = discover_routers(&project, host).unwrap();
        assert_eq!(report.routers.len(), 1);
        assert_eq!(
            report.routers[0].router,
            "fe80::a".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(report.routers[0].ethernet_address, mac(router).unwrap().0);
        assert_eq!(report.routers[0].advertisement.router_lifetime_seconds, 0);
        assert_eq!(report.routers[0].received, Tick(2));
        assert_eq!(
            report
                .exchanges
                .iter()
                .map(|event| (event.from, event.to, event.kind, event.wire_bytes))
                .collect::<Vec<_>>(),
            [
                (host, router, ExchangeKind::RouterSolicitation, 66),
                (router, host, ExchangeKind::RouterAdvertisement, 114)
            ]
        );
        assert_eq!(project, before);
        assert!(project.active_ipv6_addresses(host.node).is_empty());
        project.set_running_ipv6_discovery(router, None).unwrap();
        assert!(discover_routers(&project, host).unwrap().routers.is_empty());
    }

    #[test]
    fn discovery_respects_tagged_vlans_loss_and_scope_and_only_unicasts_to_assigned_host() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Server, "Host");
        let router = add(&mut project, Profile::Router, "R1");
        let second = add(&mut project, Profile::Router, "R2");
        let stray = add(&mut project, Profile::Computer, "Unrelated");
        let s0 = add(&mut project, Profile::Switch, "A");
        let s1 = add(&mut project, Profile::Switch, "B");
        let p = |sw: Endpoint, port| Endpoint {
            node: sw.node,
            port,
        };
        for (a, b) in [
            (host, s0),
            (stray, p(s0, 2)),
            (router, s1),
            (second, p(s1, 2)),
            (p(s0, 1), p(s1, 1)),
        ] {
            connect(&mut project, a, b);
        }
        let vlan = Id::try_from(9).unwrap();
        let other = Id::try_from(12).unwrap();
        let mut settings = SwitchConfig::default();
        for (id, name) in [(vlan, "Main"), (other, "Other")] {
            settings.registry_mut().configure(id, name.into()).unwrap();
        }
        for port in [0, 2] {
            settings.set_port(port, Port::Access { id: vlan });
        }
        settings.set_port(
            1,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::Only([vlan].into()),
            },
        );
        for switch in [s0, s1] {
            project
                .set_running_switch_vlan(switch.node, settings.clone())
                .unwrap();
        }
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        for (end, source) in [(router, "fe80::a"), (second, "fe80::b")] {
            set_local(&mut project, end, source);
            project
                .set_running_ipv6_discovery(end, Some(advertisement(900)))
                .unwrap();
        }
        let multicast_report = discover_routers(&project, host).unwrap();
        assert_eq!(multicast_report.routers.len(), 2);
        assert_eq!(multicast_report, discover_routers(&project, host).unwrap());
        assert!(
            multicast_report
                .exchanges
                .iter()
                .any(|e| e.to == stray && e.kind == ExchangeKind::RouterAdvertisement)
        );
        assert!(
            multicast_report
                .exchanges
                .iter()
                .any(|e| e.from == p(s1, 1) && e.to == p(s0, 1) && e.wire_bytes == 118)
        );
        set_local(&mut project, host, "fe80::c");
        let assigned = discover_routers(&project, host).unwrap();
        assert_eq!(assigned.routers.len(), 2);
        assert!(
            !assigned
                .exchanges
                .iter()
                .any(|e| e.to == stray && e.kind == ExchangeKind::RouterAdvertisement)
        );
        settings.set_port(0, Port::Access { id: other });
        project.set_running_switch_vlan(s1.node, settings).unwrap();
        let isolated = discover_routers(&project, host).unwrap();
        assert_eq!(isolated.routers.len(), 1);
        assert_eq!(
            isolated.routers[0].router,
            "fe80::b".parse::<Ipv6Addr>().unwrap()
        );
        let trunk = project
            .links()
            .find(|(_, link)| link.ends.contains(&p(s0, 1)))
            .unwrap()
            .0;
        project
            .apply(Command::SetLinkEffects {
                link: trunk,
                effects: LinkEffects {
                    loss_per_mille: 1000,
                    ..Default::default()
                },
            })
            .unwrap();
        let lost = discover_routers(&project, host).unwrap();
        assert!(lost.routers.is_empty());
        assert!(!lost.exchanges.iter().any(|e| e.to == second));
    }
}
