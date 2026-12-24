//! Verify the virtual learning bridge separates two copper segments.
use netlab_packet_core::{Action, Protocol, project_echo};
use netlab_topology::{Applied, Command, Endpoint, HostIpv4, Position, Profile, Project};
use std::io::Cursor;

#[test]
fn learning_bridge_keeps_local_unicast_local_and_forwards_cross_segment() {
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
    let hub = add(Profile::Hub, "H1", 50);
    let bridge = add(Profile::Bridge, "B1", 100);
    let hosts = [
        add(Profile::Computer, "PC1", 0),
        add(Profile::Computer, "PC2", 150),
        add(Profile::Computer, "PC3", 200),
    ];
    let ips = ["192.0.2.11", "192.0.2.12", "192.0.2.13"].map(|v| v.parse().unwrap());
    for (node, ip) in hosts.into_iter().zip(ips) {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }
    let endpoint = |node, port| Endpoint { node, port };
    for (a, b) in [
        (endpoint(hosts[0], 0), endpoint(hub, 0)),
        (endpoint(hosts[1], 0), endpoint(hub, 1)),
        (endpoint(hub, 2), endpoint(bridge, 0)),
        (endpoint(bridge, 1), endpoint(hosts[2], 0)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(project, reopened);
    assert_eq!(reopened.node(bridge).unwrap().ports().iter().count(), 2);

    let local = project_echo(&reopened, hosts[0], ips[1]).unwrap();
    assert!(local.rtt.is_some());
    assert!(local.trace.iter().any(|e| matches!(e.action,
        Action::Sent { from, protocol: Protocol::ArpRequest, .. } if from == endpoint(bridge, 1)
    )));
    // ARP establishes both MACs on the same segment. Echo frames still
    // arrive at the bridge from the hub, but need not leave that segment.
    assert!(local.trace.iter().any(|e| matches!(e.action,
        Action::Received { at, protocol: Protocol::EchoRequest, .. } if at == endpoint(bridge, 0)
    )));
    assert!(!local.trace.iter().any(|e| matches!(e.action,
        Action::Sent { from, protocol: Protocol::EchoRequest | Protocol::EchoReply, .. } if from.node == bridge
    )));
    let across = |project: &Project| project_echo(project, hosts[0], ips[2]).unwrap();
    let report = across(&reopened);
    assert!(report.rtt.is_some());
    for (port, protocol) in [(1, Protocol::EchoRequest), (0, Protocol::EchoReply)] {
        let sent = report
            .trace
            .iter()
            .find_map(|e| match e.action {
                Action::Sent {
                    from,
                    protocol: observed,
                    headers,
                    ..
                } if observed == protocol && from == endpoint(bridge, port) => Some(headers),
                _ => None,
            })
            .unwrap();
        assert!(sent.ipv4().is_some_and(|(ttl, _)| ttl == 64));
        assert!(report.trace.iter().any(|e| matches!(e.action,
            Action::Received { at, protocol: observed, headers } if at == endpoint(bridge, 1 - port) && observed == protocol && headers == sent
        )));
    }
    reopened.set_power(bridge, false).unwrap();
    assert!(across(&reopened).rtt.is_none());
    assert!(
        project_echo(&reopened, hosts[0], ips[1])
            .unwrap()
            .rtt
            .is_some()
    );
}
