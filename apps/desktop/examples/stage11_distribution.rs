//! Produce three reopen-verified CNL workspaces for native VLAN distribution QA.
use netlab_packet_core::{
    Action, Protocol, project_echo,
    vtp::{Preview, State},
};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    vlan::{Allowed, Id, Port, SwitchConfig},
    vtp::{Config, Mode},
};
use std::{fs::OpenOptions, io::Cursor, net::Ipv4Addr, path::PathBuf};

fn add(project: &mut Project, profile: Profile, name: &str, x: i32, y: i32) -> NodeId {
    let Applied::NodeAdded(id) = project
        .apply(Command::Add {
            profile,
            name: name.into(),
            position: Position { x, y },
        })
        .unwrap()
    else {
        unreachable!("add returns a node");
    };
    id
}

fn policy(project: &mut Project, node: NodeId, domain: &str, mode: Mode) {
    project
        .set_running_vtp(node, Config::new(domain.into(), mode))
        .unwrap();
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let output = args
        .next()
        .map(PathBuf::from)
        .ok_or("Pass a new output directory.")?;
    if args.next().is_some() {
        return Err("Pass one new output directory.".into());
    }
    let mut project = Project::default();
    let server = add(&mut project, Profile::Switch, "Campus-Server", -230, -55);
    let relay = add(&mut project, Profile::Switch, "Campus-Relay", 0, -55);
    let client = add(&mut project, Profile::Switch, "Campus-Client", 230, -55);
    let extra = add(&mut project, Profile::Switch, "Other-Server", 230, -205);
    let hosts = [
        add(&mut project, Profile::Computer, "Class-PC1", -230, 105),
        add(&mut project, Profile::Computer, "Class-PC2", 315, 105),
        add(&mut project, Profile::Computer, "Local-PC1", 125, 105),
        add(&mut project, Profile::Computer, "Local-PC2", 125, 235),
    ];
    let ep = |node, port| Endpoint { node, port };
    for (a, b) in [
        (ep(server, 0), ep(relay, 0)),
        (ep(relay, 1), ep(client, 0)),
        (ep(client, 4), ep(extra, 0)),
        (ep(server, 1), ep(hosts[0], 0)),
        (ep(client, 1), ep(hosts[1], 0)),
        (ep(client, 2), ep(hosts[2], 0)),
        (ep(client, 3), ep(hosts[3], 0)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    let addresses: [Ipv4Addr; 4] = ["192.0.2.11", "192.0.2.12", "198.51.100.11", "198.51.100.12"]
        .map(|address| address.parse().unwrap());
    for (host, address) in hosts.into_iter().zip(addresses) {
        project
            .set_running_host_ipv4(host, Some(HostIpv4::new(address, 24).unwrap()))
            .unwrap();
    }
    let classroom = Id::new(10).unwrap();
    let local = Id::new(30).unwrap();
    let trunk = Port::Trunk {
        native: Id::DEFAULT,
        allowed: Allowed::default(),
    };
    for (node, ports, directory) in [
        (server, [0].as_slice(), Some((classroom, "Classroom"))),
        (relay, [0, 1].as_slice(), Some((classroom, "Relay-Local"))),
        (client, [0, 4].as_slice(), Some((local, "Client-Local"))),
        (extra, [0].as_slice(), None),
    ] {
        let mut vlans = SwitchConfig::default();
        for port in ports {
            vlans.set_port(*port, trunk.clone());
        }
        if let Some((id, name)) = directory {
            vlans.registry_mut().configure(id, name.into()).unwrap();
        }
        if node == server || node == client {
            vlans.set_port(1, Port::Access { id: classroom });
        }
        if node == client {
            vlans.set_port(2, Port::Access { id: local });
            vlans.set_port(3, Port::Access { id: local });
        }
        project.set_running_switch_vlan(node, vlans).unwrap();
    }
    policy(&mut project, server, "Campus", Mode::Server);
    policy(&mut project, relay, "Campus", Mode::Transparent);
    policy(&mut project, client, "Campus", Mode::Client);
    policy(&mut project, extra, "Other", Mode::Server);
    let mut isolated = project.clone();
    policy(&mut isolated, relay, "Isolated", Mode::Transparent);
    let mut conflict = project.clone();
    policy(&mut conflict, extra, "Campus", Mode::Server);

    let mut ready = Vec::new();
    for (label, model, expected) in [
        ("vtp-learned", project, State::Learns { server }),
        ("vtp-isolated", isolated, State::NoServer),
        ("vtp-conflict", conflict, State::MultipleServers),
    ] {
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &model)
            .map_err(|error| format!("{error:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|error| format!("{error:?}"))?
            .project;
        let view = Preview::new(&reopened).map_err(|error| format!("{error:?}"))?;
        assert_eq!(view.state(client), expected, "{label}");
        let learns = expected == (State::Learns { server });
        if learns {
            assert_eq!(view.state(relay), State::Relays { server });
        }
        assert_eq!(
            view.learned(client)
                .is_some_and(|registry| registry.contains(classroom)),
            learns
        );
        assert!(
            !reopened
                .switch_vlan(client, false)
                .unwrap()
                .registry()
                .contains(classroom)
        );
        for (src, dst) in [(0, 1), (1, 0), (2, 3), (3, 2)] {
            let report = project_echo(&reopened, hosts[src], addresses[dst])
                .map_err(|error| format!("{error:?}"))?;
            let class_pair = src < 2;
            assert_eq!(
                report.rtt.is_some(),
                class_pair == learns,
                "{label}: {src} → {dst}"
            );
            if class_pair && learns {
                assert!(report.trace.iter().any(|entry| matches!(entry.action,
                    Action::Sent { from, protocol: Protocol::EchoRequest, headers, .. }
                        if from.node == relay && headers.vlan() == Some(classroom)
                )));
            }
        }
        assert_eq!(reopened, model, "{label}: archive changed");
        ready.push((label, archive.into_inner()));
    }
    std::fs::create_dir(&output)?;
    for (name, bytes) in ready {
        use std::io::Write;
        let path = output.join(format!("{name}.cnl"));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?
            .write_all(&bytes)?;
        println!("{}", path.display());
    }
    Ok(())
}
