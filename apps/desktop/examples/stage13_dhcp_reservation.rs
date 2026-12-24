//! Prepare disposable cold direct DHCP projects for the macOS window check.
use netlab_packet_core::{Action, DhcpSession, dhcp::Message, virtual_mac_address};
use netlab_topology::{
    Applied, Command, DhcpPool, DhcpReservation, Endpoint, HostIpv4, Position, Profile, Project,
};
use std::{fs, io::Cursor, net::Ipv4Addr, path::PathBuf};

fn ip(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, last)
}

fn lab() -> (Project, Endpoint, Endpoint, Endpoint) {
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
    let a = add(Profile::Computer, "PC-A", 0, 40);
    let b = add(Profile::Computer, "PC-B", 0, 200);
    let switch = add(Profile::Switch, "SW-Clients", 160, 120);
    let server = add(Profile::Server, "DHCP", 320, 120);
    for (client, port) in [(a, 0), (b, 1), (server, 2)] {
        project
            .apply(Command::Connect {
                a: client,
                b: Endpoint { port, ..switch },
                cable: None,
            })
            .unwrap();
    }
    for pc in [a, b] {
        project.set_running_dhcp_client(pc.node, true).unwrap();
    }
    project
        .set_running_host_ipv4(server.node, HostIpv4::new(ip(2), 24).ok())
        .unwrap();
    let exclusion = ip(24)..=ip(24);
    let pool = DhcpPool::new(ip(20), 24, 8, None, None, std::slice::from_ref(&exclusion)).unwrap();
    project.set_running_dhcp_pool(server, Some(pool)).unwrap();
    project.copy_running_to_startup(server.node).unwrap();
    (project, a, b, server)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&dir)?;
    let (baseline, a, b, server) = lab();
    for reserved in [false, true] {
        let mut project = baseline.clone();
        let name = if reserved {
            let client_mac = virtual_mac_address(a.node).expect("virtual PC MAC");
            let pool = project
                .dhcp_pool(server, false)
                .unwrap()
                .clone()
                .with_reservations(&[DhcpReservation {
                    client_mac,
                    address: ip(20),
                }])
                .expect("valid binding");
            project.set_running_dhcp_pool(server, Some(pool)).unwrap();
            "dhcp-direct-reserved.cnl"
        } else {
            "dhcp-direct-edit.cnl"
        };
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|why| format!("encode fixture: {why:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|why| format!("reopen fixture: {why:?}"))?
            .project;
        assert_eq!(reopened, project);
        assert!(
            reopened
                .dhcp_pool(server, true)
                .unwrap()
                .reservations()
                .is_empty()
        );
        let mut service = DhcpSession::configured(&reopened, server).expect("direct server pool");
        assert_eq!(service.bindings().count(), 0);
        for (index, client, address) in [
            (1, b, ip(if reserved { 21 } else { 20 })),
            (2, a, ip(if reserved { 20 } else { 21 })),
        ] {
            let report = service
                .acquire(client, index)
                .expect("virtual DHCP exchange");
            assert_eq!(report.address.unwrap().lease.address, address);
            assert!(!report.trace_truncated);
            let dora: Vec<_> = report
                .trace
                .iter()
                .filter_map(|row| match row.action {
                    Action::DhcpMessage { at, message } => Some((at, message)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                dora,
                [
                    (server, Message::Discover),
                    (client, Message::Offer),
                    (server, Message::Request),
                    (client, Message::Ack)
                ]
            );
        }
        let path = dir.join(name);
        fs::write(&path, archive.get_ref())?;
        println!("{}", path.display());
    }
    Ok(())
}
