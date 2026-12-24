//! Exercise a virtual 10 Mb/s fan-out hub after CNL reopen.
use netlab_packet_core::{Action, Protocol, project_echo};
use netlab_topology::{
    Applied, Command, CopperSettings, CopperWiring, Duplex, Endpoint, HostIpv4, Position, Profile,
    Project,
};
use std::io::Cursor;

#[test]
fn powered_hub_copies_unicast_without_learning_or_changing_ttl() {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device");
        };
        node
    };
    let hub = add(Profile::Hub, "H1", 0);
    let hosts = [
        add(Profile::Computer, "PC1", 100),
        add(Profile::Computer, "PC2", 200),
        add(Profile::Computer, "PC3", 300),
    ];
    let addresses = ["192.0.2.11", "192.0.2.12", "192.0.2.13"].map(|value| value.parse().unwrap());
    for (i, (&node, ip)) in hosts.iter().zip(addresses).enumerate() {
        let a = Endpoint { node, port: 0 };
        let b = Endpoint {
            node: hub,
            port: i as u16,
        };
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
        assert_eq!(
            project.negotiate_copper(a, b, CopperWiring::Auto),
            Some(Ok((10, Duplex::Half)))
        );
    }
    assert_eq!(project.node(hub).unwrap().ports().iter().count(), 4);
    let hub_port = Endpoint { node: hub, port: 0 };
    assert!(
        project
            .set_running_copper(
                hub_port,
                CopperSettings {
                    speed_mbps: 10,
                    duplex: Duplex::Full,
                    ..Default::default()
                }
            )
            .is_err()
    );
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(reopened, project);
    let observer = Endpoint {
        node: hosts[2],
        port: 0,
    };
    let query = |project: &Project| project_echo(project, hosts[0], addresses[1]).unwrap();
    let report = query(&reopened);
    assert!(report.rtt.is_some());
    let echo_frames = |report: &netlab_packet_core::EchoReport| {
        report
            .trace
            .iter()
            .filter_map(|e| match e.action {
                Action::Sent {
                    from,
                    protocol: Protocol::EchoRequest,
                    headers,
                    ..
                } => Some((from, headers)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let sent = echo_frames(&report);
    let original = sent
        .iter()
        .find(|(from, _)| from.node == hosts[0])
        .unwrap()
        .1;
    assert!(original.ipv4().is_some_and(|(ttl, _)| ttl == 64));
    let copied: Vec<_> = sent
        .iter()
        .filter(|(from, _)| from.node == hub)
        .map(|(from, headers)| (from.port, *headers))
        .collect();
    assert_eq!(copied, vec![(1, original), (2, original)]);
    assert!(report.trace.iter().any(|e| matches!(e.action,
        Action::Received { at, protocol: Protocol::EchoRequest, .. } if at == observer
    )));
    assert!(!report.trace.iter().any(|e| matches!(e.action,
        Action::Sent { from, protocol: Protocol::EchoReply, .. } if from == observer
    )));
    let port = Endpoint { node: hub, port: 1 };
    reopened.set_running_port(port, false).unwrap();
    assert!(query(&reopened).rtt.is_none());
    reopened.set_running_port(port, true).unwrap();
    reopened.set_power(hub, false).unwrap();
    assert!(query(&reopened).rtt.is_none());
    reopened.set_power(hub, true).unwrap();
    assert!(query(&reopened).rtt.is_some());
}

fn add(project: &mut Project, profile: Profile, name: &str, x: i32) -> netlab_topology::NodeId {
    let Applied::NodeAdded(node) = project
        .apply(Command::Add {
            profile,
            name: name.into(),
            position: Position { x, y: 0 },
        })
        .unwrap()
    else {
        panic!("expected virtual device");
    };
    node
}

#[test]
fn hub_preserves_trunk_tags_and_edge_switches_keep_vlans_isolated() {
    use netlab_topology::vlan::{Allowed, Id, Port, SwitchConfig};

    let mut project = Project::default();
    let left = add(&mut project, Profile::Switch, "SW1", 50);
    let hub = add(&mut project, Profile::Hub, "H1", 100);
    let right = add(&mut project, Profile::Switch, "SW2", 150);
    let hosts = [
        add(&mut project, Profile::Computer, "PC1", 0),
        add(&mut project, Profile::Computer, "PC2", 200),
        add(&mut project, Profile::Computer, "PC3", 250),
    ];
    let ips = ["192.0.2.11", "192.0.2.12", "192.0.2.13"].map(|v| v.parse().unwrap());
    for (node, ip) in hosts.into_iter().zip(ips) {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }
    for ((a, ap), (b, bp)) in [
        ((hosts[0], 0), (left, 1)),
        ((left, 0), (hub, 0)),
        ((hub, 1), (right, 0)),
        ((right, 1), (hosts[1], 0)),
        ((right, 2), (hosts[2], 0)),
    ] {
        project
            .apply(Command::Connect {
                a: Endpoint { node: a, port: ap },
                b: Endpoint { node: b, port: bp },
                cable: None,
            })
            .unwrap();
    }
    let vlan10 = Id::new(10).unwrap();
    let vlan20 = Id::new(20).unwrap();
    let policy = |only: Id| {
        let mut config = SwitchConfig::default();
        for (vid, name) in [(vlan10, "Blue"), (vlan20, "Green")] {
            config.registry_mut().configure(vid, name.into()).unwrap();
        }
        config.set_port(
            0,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::Only([only].into()),
            },
        );
        config.set_port(1, Port::Access { id: vlan10 });
        config.set_port(2, Port::Access { id: vlan20 });
        config
    };
    project
        .set_running_switch_vlan(left, policy(vlan10))
        .unwrap();
    project
        .set_running_switch_vlan(right, policy(vlan10))
        .unwrap();
    let success = project_echo(&project, hosts[0], ips[1]).unwrap();
    assert!(success.rtt.is_some());
    let snapshot = |report: &netlab_packet_core::EchoReport, who, protocol| {
        report.trace.iter().find_map(|e| match e.action {
            Action::Sent {
                from,
                protocol: observed,
                headers,
                ..
            } if from == who && protocol == observed => Some(headers),
            _ => None,
        })
    };
    let from_left = Endpoint {
        node: left,
        port: 0,
    };
    let from_hub = Endpoint { node: hub, port: 1 };
    for protocol in [Protocol::ArpRequest, Protocol::EchoRequest] {
        let original = snapshot(&success, from_left, protocol).unwrap();
        assert_eq!(original.vlan(), Some(vlan10));
        assert_eq!(snapshot(&success, from_hub, protocol), Some(original));
    }
    let no_access = project_echo(&project, hosts[0], ips[2]).unwrap();
    assert!(no_access.rtt.is_none());
    assert!(!no_access.trace.iter().any(|e| matches!(e.action,
        Action::Received { at, protocol: Protocol::ArpRequest, .. } if at.node == hosts[2]
    )));
    project
        .set_running_switch_vlan(right, policy(vlan20))
        .unwrap();
    let pruned = project_echo(&project, hosts[0], ips[1]).unwrap();
    assert!(pruned.rtt.is_none());
    assert!(pruned.trace.iter().any(|e| matches!(e.action,
        Action::Dropped { at, reason: netlab_packet_core::Drop::VlanFiltered } if at.node == right
    )));
}

#[test]
fn repeated_arp_in_an_unmanaged_hub_loop_has_a_deterministic_bound() {
    let mut project = Project::default();
    let pc = add(&mut project, Profile::Computer, "PC1", 0);
    let left = add(&mut project, Profile::Hub, "H1", 100);
    let right = add(&mut project, Profile::Hub, "H2", 200);
    let endpoint = |node, port| Endpoint { node, port };
    for (a, b) in [
        (endpoint(pc, 0), endpoint(left, 0)),
        (endpoint(left, 1), endpoint(right, 0)),
        (endpoint(left, 2), endpoint(right, 1)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    project
        .set_running_host_ipv4(
            pc,
            Some(HostIpv4::new("192.0.2.11".parse().unwrap(), 24).unwrap()),
        )
        .unwrap();
    let run = || project_echo(&project, pc, "192.0.2.99".parse().unwrap()).unwrap();
    let report = run();
    assert_eq!(report, run());
    assert!(report.rtt.is_none() && !report.trace_truncated);
    assert!(report.trace.len() < 1024);
    assert!(report.trace.iter().any(|e| matches!(
        e.action,
        Action::Dropped {
            reason: netlab_packet_core::Drop::HopBudget,
            ..
        }
    )));
}

#[test]
fn two_port_repeater_regenerates_copper_frames_after_reopen() {
    let mut project = Project::default();
    let left = add(&mut project, Profile::Computer, "PC1", 0);
    let repeater = add(&mut project, Profile::Repeater, "Rep1", 100);
    let right = add(&mut project, Profile::Computer, "PC2", 200);
    let addresses = ["192.0.2.11", "192.0.2.12"].map(|v| v.parse().unwrap());
    let mut cables = Vec::new();
    for (i, node) in [left, right].into_iter().enumerate() {
        let a = Endpoint { node, port: 0 };
        let b = Endpoint {
            node: repeater,
            port: i as u16,
        };
        let Applied::LinkAdded(cable) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            panic!("expected virtual copper cable")
        };
        cables.push(cable);
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(addresses[i], 24).unwrap()))
            .unwrap();
        assert_eq!(
            project.negotiate_copper(a, b, CopperWiring::Auto),
            Some(Ok((10, Duplex::Half)))
        );
    }
    assert_eq!(project.node(repeater).unwrap().ports().iter().count(), 2);
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(reopened, project);
    let ping = |project: &Project| {
        [left, right]
            .into_iter()
            .enumerate()
            .map(|(i, node)| project_echo(project, node, addresses[1 - i]).unwrap())
            .collect::<Vec<_>>()
    };
    for report in ping(&reopened) {
        assert!(report.rtt.is_some());
        assert!(
            !report
                .trace
                .iter()
                .any(|event| matches!(event.action, Action::Learned { at } if at.node == repeater))
        );
        for protocol in [Protocol::EchoRequest, Protocol::EchoReply] {
            let from = report
                .trace
                .iter()
                .find_map(|event| match event.action {
                    Action::Received {
                        at,
                        protocol: observed,
                        headers,
                    } if at.node == repeater && observed == protocol => Some((at.port, headers)),
                    _ => None,
                })
                .unwrap();
            assert!(report.trace.iter().any(|event| matches!(event.action,
                Action::Sent { from: at, protocol: observed, headers, .. } if at.node == repeater
                    && at.port == 1 - from.0 && observed == protocol && headers == from.1
            )));
        }
    }
    reopened.set_power(repeater, false).unwrap();
    assert!(ping(&reopened).iter().all(|report| report.rtt.is_none()));
    reopened.set_power(repeater, true).unwrap();
    reopened.apply(Command::Disconnect(cables[0])).unwrap();
    assert!(ping(&reopened).iter().all(|report| report.rtt.is_none()));
}
