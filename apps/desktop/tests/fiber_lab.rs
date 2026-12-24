//! An ordinary virtual Ethernet link over fiber, without copper-only settings.
use netlab_packet_core::{Action, Protocol, project_echo};
use netlab_topology::{
    Applied, Command, CopperWiring, CustomLayout, Endpoint, EquipmentModel, Error, HostIpv4,
    LinkState, Medium, NodeId, Position, Profile, Project,
};
use std::io::Cursor;

fn added(result: Result<Applied, Error>) -> NodeId {
    let Applied::NodeAdded(id) = result.unwrap() else {
        panic!("expected virtual device");
    };
    id
}

#[test]
fn fiber_link_carries_untagged_ethernet_in_both_directions_after_reopen() {
    check_fiber_link(false);
}

#[test]
fn same_fiber_path_is_available_on_custom_switches() {
    check_fiber_link(true);
}

fn check_fiber_link(custom: bool) {
    let mut project = Project::default();
    let mut i = 0;
    let [left, right] = ["SW1", "SW2"].map(|name| {
        i += 100;
        let position = Position { x: i, y: 0 };
        let command = if custom {
            Command::AddCustom {
                profile: Profile::Switch,
                layout: CustomLayout {
                    copper: 4,
                    fast_ethernet: 0,
                    uplink: 2,
                },
                name: name.into(),
                position,
            }
        } else {
            Command::AddModel {
                model: EquipmentModel::GenericFiberSwitch,
                name: name.into(),
                position,
            }
        };
        added(project.apply(command))
    });
    let [pc_a, pc_b] = ["PC1", "PC2"].map(|name| {
        i += 100;
        added(project.apply(Command::Add {
            profile: Profile::Computer,
            name: name.into(),
            position: Position { x: i, y: 0 },
        }))
    });
    let [a_ip, b_ip] = ["192.0.2.11", "192.0.2.12"].map(|v| v.parse().unwrap());
    for (node, ip) in [(pc_a, a_ip), (pc_b, b_ip)] {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }
    let port = |node, port| Endpoint { node, port };
    let uplink = if custom {
        CustomLayout::FIRST_UPLINK
    } else {
        2
    };
    let [a, b] = [port(left, uplink), port(right, uplink)];
    assert!(matches!(
        project.apply(Command::Connect {
            a,
            b: port(right, 0),
            cable: None
        }),
        Err(Error::IncompatiblePorts)
    ));
    assert!(matches!(
        project.apply(Command::Connect {
            a,
            b,
            cable: Some(Medium::Copper)
        }),
        Err(Error::WrongCable)
    ));
    let Applied::LinkAdded(fiber) = project
        .apply(Command::Connect {
            a,
            b,
            cable: Some(Medium::Fiber),
        })
        .unwrap()
    else {
        panic!("expected fiber link");
    };
    assert!(matches!(
        project.apply(Command::SetCopperWiring {
            link: fiber,
            wiring: CopperWiring::Crossover
        }),
        Err(Error::WrongCable)
    ));
    assert!(project.copper_settings(a, false).is_none());
    for (a, b) in [
        (port(pc_a, 0), port(left, 0)),
        (port(pc_b, 0), port(right, 0)),
    ] {
        project
            .apply(Command::Connect {
                a,
                b,
                cable: Some(Medium::Copper),
            })
            .unwrap();
    }
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(project, reopened);
    assert_eq!(reopened.link_state(a), Some(LinkState::Up));

    for (host, destination, forward, reverse) in [(pc_a, b_ip, a, b), (pc_b, a_ip, b, a)] {
        let report = project_echo(&reopened, host, destination).unwrap();
        assert!(report.rtt.is_some());
        for (from, to, protocol) in [
            (forward, reverse, Protocol::ArpRequest),
            (reverse, forward, Protocol::ArpReply),
            (forward, reverse, Protocol::EchoRequest),
            (reverse, forward, Protocol::EchoReply),
        ] {
            let sent = report
                .trace
                .iter()
                .find_map(|e| match e.action {
                    Action::Sent {
                        from: at,
                        protocol: observed,
                        headers,
                        ..
                    } if at == from && observed == protocol => Some(headers),
                    _ => None,
                })
                .expect("virtual Ethernet frame sent over fiber");
            if matches!(protocol, Protocol::EchoRequest | Protocol::EchoReply) {
                assert!(sent.ipv4().is_some_and(|(ttl, _)| ttl == 64));
            }
            assert!(report.trace.iter().any(|e| matches!(e.action,
                Action::Received { at, protocol: observed, headers } if at == to && observed == protocol && headers == sent
            )));
        }
    }

    let works = |p: &Project| project_echo(p, pc_a, b_ip).unwrap().rtt.is_some();
    reopened.set_power(right, false).unwrap();
    assert_eq!(reopened.link_state(a), Some(LinkState::PeerPowerOff));
    assert!(!works(&reopened));
    reopened.set_power(right, true).unwrap();
    assert!(works(&reopened));
    reopened.set_running_port(b, false).unwrap();
    assert_eq!(reopened.link_state(a), Some(LinkState::PeerAdminDown));
    assert!(!works(&reopened));
    reopened.set_running_port(b, true).unwrap();
    reopened.apply(Command::Disconnect(fiber)).unwrap();
    assert_eq!(reopened.link_state(a), Some(LinkState::Disconnected));
    assert!(!works(&reopened));
}
