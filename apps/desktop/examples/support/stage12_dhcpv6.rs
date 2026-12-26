//! Reproducible switched IPv6 DHCP lab shared by the generator and integration tests.
use netlab_packet_core::ipv6::{
    AddressAssignment, AddressSession, ExchangeKind, request_configured_ipv6_information,
};
use netlab_topology::{
    Applied, Command, Endpoint, Position, Profile, Project,
    ipv6::{Address, DhcpDns, DhcpPool, Discovery, Interface, Network},
    vlan::{Id, Port, SwitchConfig},
};
use std::io::Cursor;

pub fn checked_archive(isolated: bool) -> (Vec<u8>, String) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x, y| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let a = add(Profile::Computer, "PC-DHCP-A", -190, -65);
    let b = add(Profile::Computer, "PC-DHCP-B", -190, 65);
    let switch = add(Profile::Switch, "SW1", 0, 0);
    let server = add(Profile::Server, "DHCPv6 Server", 190, 0);
    let s_port = Endpoint { port: 2, ..switch };
    for (host, port) in [
        (a, switch),
        (b, Endpoint { port: 1, ..switch }),
        (server, s_port),
    ] {
        project
            .apply(Command::Connect {
                a: host,
                b: port,
                cable: None,
            })
            .unwrap();
    }
    for host in [a, b] {
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
    }
    let ip = |text: &str| text.parse().unwrap();
    project
        .set_running_interface_ipv6(
            server,
            Interface::new(
                Address::new(ip("2001:db8:20::10"), 64),
                Address::new(ip("fe80::20"), 64),
            ),
        )
        .unwrap();
    project
        .set_running_dhcpv6_dns(
            server,
            Some(DhcpDns::new(vec![ip("2001:db8:20::10")]).unwrap()),
        )
        .unwrap();
    let network = Network::new(ip("2001:db8:20::"), 64).unwrap();
    project
        .set_running_dhcpv6_pool(
            server,
            Some(DhcpPool::new(network, ip("2001:db8:20::10"), 2, 5, 10).unwrap()),
        )
        .unwrap();
    if isolated {
        let mut config = SwitchConfig::default();
        let other = Id::try_from(20).unwrap();
        config
            .registry_mut()
            .configure(other, "Isolated".into())
            .unwrap();
        config.set_port(s_port.port, Port::Access { id: other });
        project
            .set_running_switch_vlan(switch.node, config)
            .unwrap();
    }
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&archive))
        .unwrap()
        .project;
    assert_eq!(reopened, project);
    let mut session = AddressSession::new(&reopened, server).unwrap();
    let dns = request_configured_ipv6_information(&reopened, a, [0, 1, 0]).unwrap();
    let first = session.request(a, 0, [0, 1, 1], [0, 1, 2]).unwrap();
    if isolated {
        assert!(dns.replies.is_empty());
        assert_eq!(
            first.result,
            AddressAssignment::NotDelivered(ExchangeKind::DhcpSolicit)
        );
        assert!(first.exchanges.iter().all(|row| row.to != server));
        return (
            archive,
            "isolated server: neither DNS reply nor address offer".into(),
        );
    }
    assert_eq!(dns.replies.len(), 1);
    assert_eq!(dns.replies[0].resolvers, [ip("2001:db8:20::10")]);
    let AddressAssignment::Acknowledged(lease) = first.result else {
        panic!("{first:?}")
    };
    assert_eq!(lease.address.address, ip("2001:db8:20::11"));
    assert_eq!(
        first.exchanges.last().unwrap().kind,
        ExchangeKind::DhcpReply
    );
    assert_eq!(
        session.request(b, 0, [0, 1, 3], [0, 1, 4]).unwrap().result,
        AddressAssignment::NoAvailableAddress
    );
    session.advance(lease.valid_until).unwrap();
    let second = session.request(b, 0, [0, 1, 5], [0, 1, 6]).unwrap();
    let AddressAssignment::Acknowledged(replacement) = second.result else {
        panic!("{second:?}")
    };
    assert_eq!(replacement.address.address, lease.address.address);
    assert_eq!(replacement.client.iaid, lease.client.iaid);
    assert_ne!(replacement.client.duid, lease.client.duid);
    for host in [a, b] {
        assert!(reopened.interface_ipv6(host, false).is_none());
        assert!(reopened.ipv6_gateway(host.node, false).is_none());
    }
    assert_eq!(
        netlab_project_format::write_to(Cursor::new(Vec::new()), &reopened)
            .unwrap()
            .into_inner(),
        archive,
    );
    (archive, "DNS 2001:db8:20::10; first lease 2001:db8:20::11, reused after expiry; no saved address or gateway".into())
}

pub fn routed_archive(gateway: bool) -> (Vec<u8>, String) {
    routed_case(gateway, false)
}

pub fn renewal_archive() -> (Vec<u8>, String) {
    routed_case(true, true)
}

fn routed_case(gateway: bool, renew: bool) -> (Vec<u8>, String) {
    use netlab_packet_core::ipv6::{
        AddressActivation, DirectError, HostObservations, routed_echo_with_observations,
    };
    use netlab_simulation_core::{MICROS_PER_TICK, Tick};
    use netlab_topology::ipv6::HostGateway;
    use std::{net::Ipv6Addr, num::NonZeroU8};

    let mut project = Project::default();
    let mut add = |profile, name: &str, x, y| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let pc = add(Profile::Computer, "PC-Leased", -220, -60);
    let pool_host = add(Profile::Server, "DHCPv6 Server", -220, 78);
    let switch = add(Profile::Switch, "SW1", -70, 0);
    let left = add(Profile::Router, "R1", 68, 0);
    let right = Endpoint { port: 1, ..left };
    let peer = add(Profile::Computer, "PC-Static", 220, 0);
    for (a, b) in [
        (pc, switch),
        (pool_host, Endpoint { port: 1, ..switch }),
        (left, Endpoint { port: 2, ..switch }),
        (right, peer),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    let ip = |text: &str| text.parse::<Ipv6Addr>().unwrap();
    for (port, unicast, link_local) in [
        (pc, None, "fe80::a"),
        (pool_host, None, "fe80::d"),
        (left, Some("2001:db8:40::ff"), "fe80::1"),
        (right, Some("2001:db8:41::ff"), "fe80::2"),
        (peer, Some("2001:db8:41::b"), "fe80::b"),
    ] {
        project
            .set_running_interface_ipv6(
                port,
                Interface::new(
                    unicast.and_then(|address| Address::new(ip(address), 64)),
                    Address::new(ip(link_local), 64),
                ),
            )
            .unwrap();
    }
    project
        .set_running_ipv6_gateway(
            peer.node,
            Some(HostGateway {
                port: peer.port,
                next_hop: ip("fe80::2"),
            }),
        )
        .unwrap();
    if gateway {
        project
            .set_running_ipv6_gateway(
                pc.node,
                Some(HostGateway {
                    port: pc.port,
                    next_hop: ip("fe80::1"),
                }),
            )
            .unwrap();
    }
    let address = ip("2001:db8:40::1");
    let remote = ip("2001:db8:41::b");
    let network = Network::new(ip("2001:db8:40::"), 64).unwrap();
    project
        .set_running_dhcpv6_pool(
            pool_host,
            Some(if renew {
                DhcpPool::new(network, address, 1, 15, 25).unwrap()
            } else {
                DhcpPool::new(network, address, 1, 5, 10).unwrap()
            }),
        )
        .unwrap();

    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&archive))
        .unwrap()
        .project;
    assert_eq!(reopened, project);
    assert!(
        reopened
            .interface_ipv6(pc, false)
            .unwrap()
            .unicast()
            .is_none()
    );
    assert_eq!(reopened.ipv6_gateway(pc.node, false).is_some(), gateway);
    let mut session = AddressSession::new(&reopened, pool_host).unwrap();
    let acquire = |session: &mut AddressSession, octet| {
        let report = session
            .request_checked(pc, 0, [0, octet, 1], [0, octet, 2])
            .unwrap();
        let AddressActivation::Ready(addr) = report.activation else {
            panic!("{report:?}")
        };
        assert_eq!(addr.address_at(report.completed), Some(address));
        addr
    };
    let lease = acquire(&mut session, 1);
    let now = session.now();
    let send = |from, destination, observed, limit, lease: &[_]| {
        routed_echo_with_observations(
            &reopened,
            from,
            destination,
            32,
            NonZeroU8::new(limit).unwrap(),
            HostObservations {
                now: observed,
                slaac: &[],
                dhcp: lease,
            },
        )
    };
    let summary = if renew {
        let step = |seconds: u64| Tick(now.0 + seconds * 1_000_000 / MICROS_PER_TICK);
        session.advance(step(10)).unwrap();
        let reply = session.renew_checked(lease, [0, 9, 1]).unwrap();
        let renewed = reply.address.unwrap();
        assert_eq!(renewed.address_at(session.now()), Some(address));
        assert!(lease.address_at(step(30)).is_none());
        assert_eq!(renewed.address_at(step(30)), Some(address));
        for (from, destination) in [(pc, remote), (peer, address)] {
            assert!(send(from, destination, step(30), 64, &[renewed]).is_ok());
            assert!(send(from, destination, step(30), 64, &[lease]).is_err());
            assert!(send(from, destination, step(40), 64, &[renewed]).is_err());
        }
        session.advance(step(40)).unwrap();
        let next = acquire(&mut session, 2);
        for (from, destination) in [(pc, remote), (peer, address)] {
            assert!(send(from, destination, session.now(), 64, &[next]).is_ok());
            assert!(send(from, destination, session.now(), 64, &[]).is_err());
        }
        "leased IPv6 renewed at +10s; both directions pass at +30s and stop at +40s"
    } else if gateway {
        for (from, destination) in [(pc, remote), (peer, address)] {
            assert!(send(from, destination, now, 64, &[lease]).is_ok());
        }
        let Err(DirectError::Icmp {
            from,
            reason: netlab_packet_core::ipv6::IcmpError::HopLimitExceeded,
            ..
        }) = send(pc, remote, now, 1, &[lease])
        else {
            panic!("router did not report expiry")
        };
        assert_eq!(from, ip("2001:db8:40::ff"));
        assert!(send(pc, remote, now, 2, &[lease]).is_ok());
        let later = Tick(now.0 + 10_000_000 / MICROS_PER_TICK);
        for (from, destination) in [(pc, remote), (peer, address)] {
            assert!(send(from, destination, later, 64, &[lease]).is_err());
        }
        session.advance(later).unwrap();
        let next = acquire(&mut session, 2);
        for (from, destination) in [(pc, remote), (peer, address)] {
            assert!(send(from, destination, session.now(), 64, &[next]).is_ok());
        }
        "leased 2001:db8:40::1/128; both directions, 2 hops, +10s expiry and reacquisition"
    } else {
        assert_eq!(
            send(pc, remote, now, 64, &[lease]),
            Err(DirectError::OffLink)
        );
        assert_eq!(
            send(peer, address, now, 64, &[lease]),
            Err(DirectError::NoEchoReply)
        );
        "lease verified but both directions fail without an explicit gateway or router advertisement"
    };
    assert_eq!(
        netlab_project_format::write_to(Cursor::new(Vec::new()), &reopened)
            .unwrap()
            .into_inner(),
        archive
    );
    (archive, summary.into())
}
