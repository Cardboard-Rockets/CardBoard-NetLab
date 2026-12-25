use super::*;
use netlab_topology::{Applied as Edit, Command as Change, Position};

fn add(project: &mut Project, profile: Profile, name: &str) -> NodeId {
    let Edit::NodeAdded(node) = project
        .apply(Change::Add {
            profile,
            name: name.into(),
            position: Position { x: 0, y: 0 },
        })
        .unwrap()
    else {
        panic!("add node")
    };
    node
}

fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
    project
        .apply(Change::Connect { a, b, cable: None })
        .unwrap();
}

fn lan(project: &mut Project, prefix: &str, profile: Profile) -> [Host; 2] {
    let pc = add(project, Profile::Computer, &format!("{prefix}-pc"));
    let target = add(project, profile, &format!("{prefix}-target"));
    let switch = add(project, Profile::Switch, &format!("{prefix}-switch"));
    let hosts = [
        Host {
            port: host_port(pc),
            address: Ipv4Addr::new(192, 168, 10, 10),
            prefix: 24,
        },
        Host {
            port: host_port(target),
            address: Ipv4Addr::new(192, 168, 10, 20),
            prefix: 24,
        },
    ];
    for (index, host) in hosts.iter().enumerate() {
        project
            .set_running_host_ipv4(
                host.port.node,
                Some(HostIpv4::new(host.address, 24).unwrap()),
            )
            .unwrap();
        connect(
            project,
            host.port,
            Endpoint {
                node: switch,
                port: index as u16,
            },
        );
    }
    hosts
}

#[test]
fn disconnected_duplicate_subnets_resolve_only_local_arp_and_echo() {
    let mut project = Project::default();
    let a = lan(&mut project, "a", Profile::Computer);
    let b = lan(&mut project, "b", Profile::Computer);
    for (local, remote) in [(a, b), (b, a)] {
        let echo = project_echo(&project, local[0].port.node, local[1].address).unwrap();
        assert!(echo.rtt.is_some());
        assert_eq!(
            echo.neighbor,
            Some((
                local[1].address,
                Mac::for_node(local[1].port.node).unwrap().0
            ))
        );
        assert!(echo.ports.contains_key(&local[1].port));
        assert!(!echo.ports.contains_key(&remote[1].port));
        let trace = routing::project_trace_route(
            &project,
            local[0].port.node,
            local[1].address,
            NonZeroU16::new(3).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            trace.as_slice(),
            [routing::TraceHop {
                ttl: 1,
                outcome: routing::TraceOutcome::Reached { .. },
                ..
            }]
        ));
    }
    // A disconnected duplicate is not an alternate destination after link loss.
    project.set_running_port(a[1].port, false).unwrap();
    let echo = project_echo(&project, a[0].port.node, a[1].address).unwrap();
    assert!(echo.rtt.is_none());
    assert!(!echo.ports.contains_key(&b[1].port));
    let trace = routing::project_trace_route(
        &project,
        a[0].port.node,
        a[1].address,
        NonZeroU16::new(2).unwrap(),
    )
    .unwrap();
    assert_eq!(trace.len(), 2);
    assert!(
        trace
            .iter()
            .all(|hop| hop.outcome == routing::TraceOutcome::NoResponse)
    );
    assert!(
        project_echo(&project, b[0].port.node, b[1].address)
            .unwrap()
            .rtt
            .is_some()
    );
}

#[test]
fn same_dns_and_tcp_address_delivers_to_actual_listener_not_global_first() {
    let mut project = Project::default();
    let a = lan(&mut project, "dns-a", Profile::Server);
    let b = lan(&mut project, "dns-b", Profile::Server);
    let name = dns::Name::parse("lab.test").unwrap();
    let record_a = dns::Record {
        address: Ipv4Addr::new(192, 168, 10, 31),
        ttl: 60,
    };
    let record_b = dns::Record {
        address: Ipv4Addr::new(192, 168, 10, 32),
        ttl: 60,
    };
    for (server, record) in [(a[1], record_a), (b[1], record_b)] {
        let mut zone = dns::Zone::default();
        assert!(zone.put(name.clone(), record));
        project
            .set_running_dns_config(
                server.port.node,
                Some(netlab_topology::DnsConfig {
                    enabled: true,
                    zone,
                }),
            )
            .unwrap();
    }
    let ask = |project: &Project, client: Host, server: Host| {
        dns::query_project(
            project,
            &project_hosts(project),
            UdpBinding {
                host: client.port,
                port: NonZeroU16::new(53000).unwrap(),
            },
            server.address,
            &name,
            7,
        )
        .unwrap()
    };
    for (lan, record) in [(a, record_a), (b, record_b)] {
        let answer = ask(&project, lan[0], lan[1]);
        assert_eq!(answer.outcome, dns::Outcome::Address(record));
        assert_eq!(answer.query.received.unwrap().to.host, lan[1].port);
    }
    let port = NonZeroU16::new(80).unwrap();
    let sockets = [a[1], b[1]].map(|host| tcp::Socket {
        host: host.port,
        port,
    });
    let respond = |endpoint, _: &[u8]| {
        if endpoint == a[1].port {
            b"A".to_vec()
        } else if endpoint == b[1].port {
            b"B".to_vec()
        } else {
            panic!("no other listener")
        }
    };
    let get = |project: &Project, lan: [Host; 2], listeners: Vec<tcp::Socket>| {
        tcp::exchange_listeners_on_network(
            project,
            &project_hosts(project),
            listeners,
            &respond,
            tcp::Send {
                from: tcp::Socket {
                    host: lan[0].port,
                    port: NonZeroU16::new(54000).unwrap(),
                },
                destination: lan[1].address,
                port,
                data: b"GET",
            },
            LeaseNetwork::default(),
        )
        .unwrap()
    };
    assert_eq!(
        get(&project, a, sockets.to_vec()).outcome,
        tcp::Outcome::Received(b"A".to_vec())
    );
    assert_eq!(
        get(&project, b, sockets.to_vec()).outcome,
        tcp::Outcome::Received(b"B".to_vec())
    );
    assert_eq!(
        get(&project, b, vec![sockets[0]]).outcome,
        tcp::Outcome::Refused
    );
    project
        .set_running_dns_config(b[1].port.node, None)
        .unwrap();
    assert_eq!(ask(&project, b[0], b[1]).outcome, dns::Outcome::Timeout);
    assert_eq!(
        ask(&project, a[0], a[1]).outcome,
        dns::Outcome::Address(record_a)
    );
    let absent = Host {
        address: Ipv4Addr::new(192, 168, 10, 125),
        ..b[1]
    };
    let answer = ask(&project, b[0], absent);
    assert_eq!(answer.outcome, dns::Outcome::Timeout);
    assert!(answer.query.trace.iter().any(|entry| matches!(
        entry.action,
        Action::Dropped {
            reason: Drop::NoArpReply,
            ..
        }
    )));
}

#[test]
fn shared_switch_vlans_allow_duplicate_addresses_without_crossing_broadcast_domains() {
    use netlab_topology::vlan::{Port, SwitchConfig};
    let mut project = Project::default();
    let switch = add(&mut project, Profile::Switch, "shared");
    let vlan_a = VlanId::new(10).unwrap();
    let vlan_b = VlanId::new(20).unwrap();
    let mut config = SwitchConfig::default();
    config.registry_mut().configure(vlan_a, "A".into()).unwrap();
    config.registry_mut().configure(vlan_b, "B".into()).unwrap();
    let hosts: [Host; 4] = std::array::from_fn(|i| {
        let node = add(&mut project, Profile::Computer, &format!("pc-{i}"));
        let address = Ipv4Addr::new(10, 0, 0, if i % 2 == 0 { 10 } else { 20 });
        let host = Host {
            port: host_port(node),
            address,
            prefix: 24,
        };
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(address, 24).unwrap()))
            .unwrap();
        connect(
            &mut project,
            host.port,
            Endpoint {
                node: switch,
                port: i as u16,
            },
        );
        config.set_port(
            i as u16,
            Port::Access {
                id: if i < 2 { vlan_a } else { vlan_b },
            },
        );
        host
    });
    project.set_running_switch_vlan(switch, config).unwrap();
    for (source, target, isolated) in [
        (hosts[0], hosts[1], hosts[3]),
        (hosts[2], hosts[3], hosts[1]),
    ] {
        let report = project_echo(&project, source.port.node, target.address).unwrap();
        assert_eq!(
            report.neighbor,
            Some((target.address, Mac::for_node(target.port.node).unwrap().0))
        );
        assert!(report.rtt.is_some());
        assert!(!report.ports.contains_key(&isolated.port));
        let own = project_echo(&project, source.port.node, source.address).unwrap();
        assert_eq!(own.rtt, Some(Tick(0)));
        assert!(own.ports.is_empty());
    }
    project.set_running_port(hosts[1].port, false).unwrap();
    let fail = project_echo(&project, hosts[0].port.node, hosts[1].address).unwrap();
    assert!(fail.rtt.is_none());
    assert!(!fail.ports.contains_key(&hosts[3].port));
    assert!(
        project_echo(&project, hosts[2].port.node, hosts[3].address)
            .unwrap()
            .rtt
            .is_some()
    );
}

#[test]
fn same_broadcast_domain_duplicate_targets_are_wire_arp_competition_not_global_lookup() {
    let mut project = Project::default();
    let source = add(&mut project, Profile::Computer, "source");
    let switch = add(&mut project, Profile::Switch, "switch");
    let first = add(&mut project, Profile::Computer, "first");
    let second = add(&mut project, Profile::Computer, "second");
    let destination = Ipv4Addr::new(192, 168, 50, 20);
    for (index, node) in [source, first, second].into_iter().enumerate() {
        let address = if node == source {
            Ipv4Addr::new(192, 168, 50, 10)
        } else {
            destination
        };
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(address, 24).unwrap()))
            .unwrap();
        connect(
            &mut project,
            host_port(node),
            Endpoint {
                node: switch,
                port: index as u16,
            },
        );
    }
    let report = project_echo(&project, source, destination).unwrap();
    // Two stations really reply to the broadcast; first received ARP reply
    // determines the deterministic probe. No globally chosen IP -> Node map.
    for node in [first, second] {
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, protocol: Protocol::ArpReply, .. } if from.node == node)));
    }
    assert!(report.rtt.is_some());
    let resolved = report.neighbor.unwrap().1;
    let receiver = [first, second]
        .into_iter()
        .find(|&node| Mac::for_node(node).unwrap().0 == resolved)
        .unwrap();
    assert!(report.trace.iter().any(|entry| matches!(entry.action,Action::Received { at, protocol: Protocol::EchoRequest, .. } if at.node == receiver)));
    let other = if receiver == first { second } else { first };
    assert!(!report.trace.iter().any(|entry| matches!(entry.action,Action::Received { at, protocol: Protocol::EchoRequest, .. } if at.node == other)));
    project
        .set_running_port(host_port(receiver), false)
        .unwrap();
    let next = project_echo(&project, source, destination).unwrap();
    assert_eq!(
        next.neighbor,
        Some((destination, Mac::for_node(other).unwrap().0))
    );
    assert!(next.rtt.is_some());
}
