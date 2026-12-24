use netlab_packet_core::{Action, Drop, Protocol, dtp::Session, project_echo};
use netlab_simulation_core::Tick;
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, LinkEffects, Position, Profile, Project,
    dtp::{Config, Mode, Port},
    vlan::{self, Allowed, Id, SwitchConfig},
};
use std::io::Cursor;

#[test]
fn negotiated_trunks_carry_only_allowed_virtual_vlans_after_reopen() {
    let mut project = Project::default();
    let mut add = |profile, name: &str| {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device");
        };
        id
    };
    let switches = ["SW1", "SW2"].map(|name| add(Profile::Switch, name));
    let hosts = ["PC1", "PC2", "PC3"].map(|name| add(Profile::Computer, name));
    let [a, b] = switches.map(|node| Endpoint { node, port: 0 });
    let Applied::LinkAdded(link) = project
        .apply(Command::Connect { a, b, cable: None })
        .unwrap()
    else {
        panic!("expected switch interconnect");
    };
    let addresses = ["192.0.2.11", "192.0.2.12", "192.0.2.13"].map(|s| s.parse().unwrap());
    for (i, (node, ip)) in hosts.into_iter().zip(addresses).enumerate() {
        let target = [(switches[0], 1), (switches[1], 1), (switches[1], 2)][i];
        project
            .apply(Command::Connect {
                a: Endpoint { node, port: 0 },
                b: Endpoint {
                    node: target.0,
                    port: target.1,
                },
                cable: None,
            })
            .unwrap();
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }
    let ten = Id::new(10).unwrap();
    let twenty = Id::new(20).unwrap();
    let mut vlan = SwitchConfig::default();
    vlan.registry_mut().configure(ten, "ten".into()).unwrap();
    vlan.registry_mut()
        .configure(twenty, "twenty".into())
        .unwrap();
    vlan.set_port(1, vlan::Port::Access { id: ten });
    vlan.set_port(2, vlan::Port::Access { id: twenty });
    let dynamic = |mode, native, allowed| {
        let mut config = Config::default();
        config.set_port(
            0,
            Some(Port::Dynamic {
                mode,
                native,
                allowed,
            }),
        );
        config
    };
    let auto = dynamic(Mode::Auto, Id::DEFAULT, Allowed::default());
    let desirable = dynamic(Mode::Desirable, Id::DEFAULT, Allowed::default());
    for switch in switches {
        project
            .set_running_switch_vlan(switch, vlan.clone())
            .unwrap();
        project.set_running_dtp(switch, auto.clone()).unwrap();
    }

    let ping =
        |p: &Project, from: usize, to: usize| project_echo(p, hosts[from], addresses[to]).unwrap();
    assert!(ping(&project, 0, 1).rtt.is_none());
    assert_eq!(Session::preview(&project).unwrap().settled_peer(a), None);
    project.set_running_dtp(switches[0], desirable).unwrap();
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(project, reopened);
    assert_eq!(
        reopened.switch_vlan(switches[0], false).unwrap().port(0),
        vlan::Port::default()
    );

    let mut session = Session::new(&reopened).unwrap();
    session.advance(Tick(1)).unwrap();
    assert!(session.negotiated(a).is_none());
    assert!(session.negotiated(b).is_none());
    assert_eq!(session.settled_peer(a), None);
    assert_eq!(session.settled_peer(b), None);
    session.advance(Tick(20)).unwrap();
    assert!(matches!(
        session.negotiated(a),
        Some(vlan::Port::Trunk {
            native: Id::DEFAULT,
            ..
        })
    ));
    assert!(session.negotiated(b).is_some());
    assert_eq!(session.settled_peer(a), Some(b));
    assert_eq!(session.settled_peer(b), Some(a));
    for (from, to, ingress, egress) in [(0, 1, a, b), (1, 0, b, a)] {
        let report = ping(&reopened, from, to);
        assert!(report.rtt.is_some());
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::EchoRequest, headers }
                if from == ingress && to == egress && headers.vlan() == Some(ten)
        )));
    }
    assert!(ping(&reopened, 0, 2).rtt.is_none());

    let pruned = dynamic(Mode::Auto, Id::DEFAULT, Allowed::Only([Id::DEFAULT].into()));
    reopened.set_running_dtp(switches[1], pruned).unwrap();
    let blocked = ping(&reopened, 0, 1);
    assert!(blocked.rtt.is_none());
    assert!(blocked.trace.iter().any(|entry| matches!(entry.action,
        Action::Dropped { at, reason: Drop::VlanFiltered } if at == b
    )));
    reopened
        .set_running_dtp(switches[1], dynamic(Mode::Auto, twenty, Allowed::default()))
        .unwrap();
    assert!(ping(&reopened, 0, 1).rtt.is_none());
    reopened.set_running_dtp(switches[1], auto).unwrap();
    reopened.set_power(switches[1], false).unwrap();
    assert!(ping(&reopened, 0, 1).rtt.is_none());
    reopened.set_power(switches[1], true).unwrap();
    assert!(ping(&reopened, 0, 1).rtt.is_some());
    reopened
        .apply(Command::SetLinkEffects {
            link,
            effects: LinkEffects {
                loss_per_mille: 1000,
                ..LinkEffects::default()
            },
        })
        .unwrap();
    let mut session = Session::new(&reopened).unwrap();
    session.advance(Tick(20)).unwrap();
    assert!(session.negotiated(a).is_none());
    reopened
        .apply(Command::SetLinkEffects {
            link,
            effects: LinkEffects::default(),
        })
        .unwrap();

    // A configured trunk without negotiation enabled cannot activate its peer.
    reopened
        .set_running_dtp(switches[0], Config::default())
        .unwrap();
    vlan.set_port(
        0,
        vlan::Port::Trunk {
            native: Id::DEFAULT,
            allowed: Allowed::default(),
        },
    );
    reopened.set_running_switch_vlan(switches[0], vlan).unwrap();
    assert!(ping(&reopened, 0, 1).rtt.is_none());
    let mut offer = Config::default();
    offer.set_port(0, Some(Port::OfferTrunk));
    reopened.set_running_dtp(switches[0], offer).unwrap();
    let view = Session::preview(&reopened).unwrap();
    assert_eq!(view.settled_peer(a), Some(b));
    assert_eq!(view.settled_peer(b), Some(a));
    assert!(view.negotiated(a).is_none(), "static offer has no overlay");
    assert!(view.negotiated(b).is_some());

    assert!(ping(&reopened, 0, 1).rtt.is_some());
    reopened.apply(Command::Disconnect(link)).unwrap();
    assert_eq!(Session::preview(&reopened).unwrap().settled_peer(b), None);
    assert!(ping(&reopened, 0, 1).rtt.is_none());
}
