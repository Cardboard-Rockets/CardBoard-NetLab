//! Reproducible offline configuration of a private LAN -> NAT router -> WAN.
//! It never enables the gateway or contacts the host network: the acceptance
//! exchange uses a deterministic stand-in for the explicitly consented adapter.
use netlab_packet_core::{tcp, wan};
use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile, Project, nat,
    routing::{Network, Static, Table},
};
use std::{net::Ipv4Addr, num::NonZeroU16, path::PathBuf};
fn ip(value: &str) -> Ipv4Addr {
    value.parse().unwrap()
}

fn fixture() -> (Project, NodeId, NodeId) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 220 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        node
    };
    let client = add(Profile::Computer, "PC-LAN", 60);
    let router = add(Profile::Router, "WAN-Router", 330);
    let Applied::NodeAdded(gateway) = project
        .apply(Command::AddModel {
            model: EquipmentModel::InternetCloud,
            name: "Internet Cloud".into(),
            position: Position { x: 620, y: 220 },
        })
        .unwrap()
    else {
        unreachable!()
    };
    let end = |node, port| Endpoint { node, port };
    for (a, b) in [
        (end(client, 0), end(router, 0)),
        (end(router, 1), end(gateway, 0)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (node, address, next) in [
        (client, "10.0.0.10", "10.0.0.1"),
        (gateway, "192.0.2.2", "192.0.2.1"),
    ] {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip(address), 24).unwrap()))
            .unwrap();
        project
            .set_running_host_gateway(node, Some(ip(next)))
            .unwrap();
    }
    for (port, address) in [(0, "10.0.0.1"), (1, "192.0.2.1")] {
        project
            .set_running_interface_ipv4(
                end(router, port),
                Some(HostIpv4::new(ip(address), 24).unwrap()),
            )
            .unwrap();
    }
    let mut table = Table::default();
    table
        .put(Static {
            destination: Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap(),
            next_hop: ip("192.0.2.2"),
        })
        .unwrap();
    project.set_running_static_routes(router, table).unwrap();
    let config = nat::Config::new(
        vec![0],
        vec![1],
        vec![],
        Some(nat::Dynamic::Pat {
            source: Network::new(ip("10.0.0.0"), 24).unwrap(),
            address: ip("203.0.113.42"),
            first_port: NonZeroU16::new(40000).unwrap(),
            last_port: NonZeroU16::new(40050).unwrap(),
        }),
    )
    .unwrap();
    project.set_running_nat(router, Some(config)).unwrap();
    (project, client, gateway)
}
fn main() {
    let destination = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .expect("Usage: stage20_wan <new-file.cnl>");
    assert!(
        !destination.exists(),
        "Refusing to overwrite an existing file"
    );
    let (project, client, gateway) = fixture();
    let report = wan::exchange(
        &project,
        gateway,
        tcp::Send {
            from: tcp::Socket {
                host: Endpoint {
                    node: client,
                    port: 0,
                },
                port: NonZeroU16::new(53001).unwrap(),
            },
            destination: ip("8.8.8.8"),
            port: NonZeroU16::new(80).unwrap(),
            data: b"offline test",
        },
        &|_| Ok(b"TEST adapter only".to_vec()),
    )
    .unwrap();
    assert_eq!(
        report.outcome,
        tcp::Outcome::Received(b"TEST adapter only".to_vec())
    );
    assert!(
        report
            .nat_hits
            .values()
            .any(|counts| counts.outbound > 0 && counts.inbound > 0)
    );
    netlab_project_format::save(&destination, &project).unwrap();
    assert_eq!(
        netlab_project_format::open(&destination).unwrap().project,
        project
    );
    println!(
        "Saved offline WAN topology; host networking NOT enabled or used: {}",
        destination.display()
    );
}
