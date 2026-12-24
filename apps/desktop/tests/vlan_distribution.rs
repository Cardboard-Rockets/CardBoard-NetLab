use netlab_packet_core::vtp::{Preview, State};
use netlab_topology::{
    Applied, Command, Endpoint, LinkEffects, Position, Profile, Project, dtp,
    vlan::{Allowed, Id, Port, SwitchConfig},
    vtp::{Config, Mode},
};
use std::io::Cursor;

fn role(project: &mut Project, endpoint: Endpoint, domain: &str, mode: Mode) {
    project
        .set_running_vtp(endpoint.node, Config::new(domain.into(), mode))
        .unwrap();
}

#[test]
fn vlan_distribution_keeps_client_state_virtual_and_follows_eligible_paths() {
    let mut project = Project::default();
    let [server, relay, client, remote] = ["North", "Relay", "Desk", "Other"].map(|name| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Switch,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("switch")
        };
        Endpoint { node, port: 0 }
    });
    let edge = |endpoint: Endpoint| Endpoint {
        port: 1,
        ..endpoint
    };
    let mut link = |a, b| {
        let Applied::LinkAdded(id) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            panic!("link")
        };
        id
    };
    let first = link(server, relay);
    let second = link(edge(relay), client);
    let third = link(edge(client), remote);
    role(&mut project, server, "Campus", Mode::Server);
    role(&mut project, relay, "Campus", Mode::Transparent);
    role(&mut project, client, "Campus", Mode::Client);
    role(&mut project, remote, "Other", Mode::Server);

    let twenty = Id::new(20).unwrap();
    let thirty = Id::new(30).unwrap();
    let trunk = Port::Trunk {
        native: Id::DEFAULT,
        allowed: Allowed::default(),
    };
    let mut config = SwitchConfig::default();
    config.set_port(0, trunk.clone());
    config.set_port(1, trunk.clone());
    for ep in [server, relay, client, remote] {
        let mut cfg = config.clone();
        if ep == server {
            cfg.registry_mut().configure(twenty, "Lab".into()).unwrap();
        }
        if ep == relay {
            cfg.registry_mut()
                .configure(thirty, "Local".into())
                .unwrap();
        }
        project.set_running_switch_vlan(ep.node, cfg).unwrap();
    }

    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut project = netlab_project_format::read_from(archive).unwrap().project;
    let before = project.clone();
    let view = Preview::new(&project).unwrap();
    assert_eq!(view.state(server.node), State::Origin);
    assert_eq!(
        view.state(relay.node),
        State::Relays {
            server: server.node
        }
    );
    assert_eq!(
        view.state(client.node),
        State::Learns {
            server: server.node
        }
    );
    assert_eq!(view.learned(client.node).unwrap().name(twenty), Some("Lab"));
    assert_eq!(view.learned(client.node).unwrap().name(thirty), None);
    assert!(view.learned(relay.node).is_none());
    assert_eq!(
        view.eligible_links().map(|(id, _)| id).collect::<Vec<_>>(),
        [first, second]
    );
    assert_eq!(
        project, before,
        "the preview never commits a learned registry"
    );

    role(&mut project, remote, "Campus", Mode::Server);
    let view = Preview::new(&project).unwrap();
    assert_eq!(view.state(client.node), State::MultipleServers);
    assert!(view.learned(client.node).is_none());
    assert_eq!(view.eligible_links().count(), 3);
    project.apply(Command::Disconnect(third)).unwrap();
    role(&mut project, relay, "Campus", Mode::Off);
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::NoServer
    );
    role(&mut project, relay, "campus", Mode::Transparent);
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::NoServer
    );
    role(&mut project, relay, "Campus", Mode::Transparent);
    project.set_power(relay.node, false).unwrap();
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::NoServer
    );
    project.set_power(relay.node, true).unwrap();
    project
        .apply(Command::SetLinkEffects {
            link: second,
            effects: LinkEffects {
                loss_per_mille: 1_000,
                ..Default::default()
            },
        })
        .unwrap();
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::NoServer
    );
    project
        .apply(Command::SetLinkEffects {
            link: second,
            effects: LinkEffects::default(),
        })
        .unwrap();

    // A configured access port doesn't become an eligible trunk unless the other
    // side explicitly offers and the real bounded virtual negotiation succeeds.
    let mut client_config = config;
    client_config.set_port(0, Port::default());
    project
        .set_running_switch_vlan(client.node, client_config)
        .unwrap();
    let mut auto = dtp::Config::default();
    auto.set_port(
        0,
        Some(dtp::Port::Dynamic {
            mode: dtp::Mode::Auto,
            native: Id::DEFAULT,
            allowed: Allowed::default(),
        }),
    );
    project.set_running_dtp(client.node, auto).unwrap();
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::NoServer
    );
    let mut offer = dtp::Config::default();
    offer.set_port(1, Some(dtp::Port::OfferTrunk));
    project.set_running_dtp(relay.node, offer).unwrap();
    assert_eq!(
        Preview::new(&project).unwrap().state(client.node),
        State::Learns {
            server: server.node
        }
    );

    // A previously computed view stays as the snapshot it represents.
    assert_eq!(view.state(client.node), State::MultipleServers);
}

#[test]
fn vlan_distribution_forwards_learned_vlan_without_saving_or_replacing_fallback() {
    use netlab_packet_core::{Action, Drop, Protocol, project_echo};
    use netlab_topology::HostIpv4;

    let mut project = Project::default();
    let mut add = |profile, name: &str| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("device")
        };
        node
    };
    let [server, client, other] = ["North", "Desk", "South"].map(|name| add(Profile::Switch, name));
    let hosts = ["PC1", "PC2", "PC3", "PC4"].map(|name| add(Profile::Computer, name));
    let edge = |node, port| Endpoint { node, port };
    for (a, b) in [
        (edge(server, 0), edge(client, 0)),
        (edge(client, 4), edge(other, 0)),
        (edge(hosts[0], 0), edge(server, 1)),
        (edge(hosts[1], 0), edge(client, 1)),
        (edge(hosts[2], 0), edge(client, 2)),
        (edge(hosts[3], 0), edge(client, 3)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    let ips = ["192.0.2.11", "192.0.2.12", "198.51.100.11", "198.51.100.12"]
        .map(|address| address.parse().unwrap());
    for (host, ip) in hosts.into_iter().zip(ips) {
        project
            .set_running_host_ipv4(host, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }

    let ten = Id::new(10).unwrap();
    let thirty = Id::new(30).unwrap();
    let trunk = Port::Trunk {
        native: Id::DEFAULT,
        allowed: Allowed::default(),
    };
    let mut source = SwitchConfig::default();
    source
        .registry_mut()
        .configure(ten, "Class".into())
        .unwrap();
    source.set_port(0, trunk.clone());
    source.set_port(1, Port::Access { id: ten });
    let mut local = SwitchConfig::default();
    local
        .registry_mut()
        .configure(thirty, "Fallback".into())
        .unwrap();
    local.set_port(0, trunk.clone());
    local.set_port(1, Port::Access { id: ten });
    local.set_port(2, Port::Access { id: thirty });
    local.set_port(3, Port::Access { id: thirty });
    local.set_port(4, trunk.clone());
    let mut third = SwitchConfig::default();
    third.set_port(0, trunk.clone());
    project
        .set_running_switch_vlan(server, source.clone())
        .unwrap();
    project
        .set_running_switch_vlan(client, local.clone())
        .unwrap();
    project.set_running_switch_vlan(other, third).unwrap();
    role(&mut project, edge(server, 0), "Campus", Mode::Server);
    role(&mut project, edge(client, 0), "Campus", Mode::Client);
    role(&mut project, edge(other, 0), "Other", Mode::Server);
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let mut project = netlab_project_format::read_from(bytes).unwrap().project;

    let ping = |model: &Project, from: usize, to: usize| {
        project_echo(model, hosts[from], ips[to]).unwrap()
    };
    let untouched = project.clone();
    for (from, to, ingress, egress) in [(0, 1, server, client), (1, 0, client, server)] {
        let report = ping(&project, from, to);
        assert!(report.rtt.is_some());
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::EchoRequest, headers }
                if from == edge(ingress, 0) && to == edge(egress, 0) && headers.vlan() == Some(ten)
        )));
    }
    assert!(
        ping(&project, 2, 3).rtt.is_none(),
        "active directory is authoritative"
    );
    assert_eq!(project, untouched, "simulation doesn't change CNL state");
    assert!(
        !project
            .switch_vlan(client, false)
            .unwrap()
            .registry()
            .contains(ten)
    );

    role(&mut project, edge(other, 0), "Campus", Mode::Server);
    assert_eq!(
        Preview::new(&project).unwrap().state(client),
        State::MultipleServers
    );
    assert!(ping(&project, 0, 1).rtt.is_none());
    assert!(
        ping(&project, 2, 3).rtt.is_some(),
        "conflict preserves local fallback"
    );
    role(&mut project, edge(other, 0), "Other", Mode::Server);
    project.set_running_port(edge(server, 0), false).unwrap();
    assert!(ping(&project, 0, 1).rtt.is_none());
    assert!(ping(&project, 2, 3).rtt.is_some());
    project.set_running_port(edge(server, 0), true).unwrap();
    role(&mut project, edge(server, 0), "Other", Mode::Server);
    assert!(ping(&project, 0, 1).rtt.is_none());
    assert!(ping(&project, 2, 3).rtt.is_some());
    role(&mut project, edge(server, 0), "Campus", Mode::Server);
    role(&mut project, edge(client, 0), "Campus", Mode::Transparent);
    assert!(ping(&project, 0, 1).rtt.is_none());
    assert!(ping(&project, 2, 3).rtt.is_some());
    role(&mut project, edge(client, 0), "Campus", Mode::Client);

    local.set_port(
        0,
        Port::Trunk {
            native: Id::DEFAULT,
            allowed: Allowed::Only([Id::DEFAULT].into()),
        },
    );
    project
        .set_running_switch_vlan(client, local.clone())
        .unwrap();
    assert!(
        Preview::new(&project)
            .unwrap()
            .learned(client)
            .unwrap()
            .contains(ten)
    );
    let report = ping(&project, 0, 1);
    assert!(report.rtt.is_none());
    assert!(report.trace.iter().any(|entry| matches!(entry.action,
        Action::Dropped { at, reason: Drop::VlanFiltered } if at == edge(client, 0)
    )));
    let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
    let opened = netlab_project_format::read_from(archive).unwrap().project;
    assert_eq!(opened.switch_vlan(client, false), Some(&local));
    assert!(opened.switch_vlan(client, true).is_none());
}
