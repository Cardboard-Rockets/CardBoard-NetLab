use netlab_device_cli::Session;
use netlab_packet_core::DhcpSession;
use netlab_topology::{Applied, Command, Endpoint, Position, Profile, Project};
use std::net::Ipv4Addr;

#[test]
fn lab04_commands_drive_five_packet_leases_and_ping() {
    fn add(project: &mut Project, profile: Profile, name: String, x: i32) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name,
                position: Position { x, y: 120 },
            })
            .unwrap()
        else {
            panic!("expected virtual node");
        };
        Endpoint { node, port: 0 }
    }

    let mut project = Project::default();
    let router = add(&mut project, Profile::Router, "R0".into(), 0);
    let switch = add(&mut project, Profile::Switch, "SW0".into(), 100);
    project
        .apply(Command::Connect {
            a: router,
            b: switch,
            cable: None,
        })
        .unwrap();
    let mut session = Session::default();
    for line in [
        "enable",
        "configure terminal",
        "interface GigabitEthernet0/0",
        " ip address 10.10.0.1 255.255.255.0",
        " no shutdown",
        "exit",
        "ip dhcp excluded-address 10.10.0.1 10.10.0.9",
        "ip dhcp pool student",
        " network 10.10.0.0 255.255.255.0",
        " default-router 10.10.0.1",
        " dns-server 10.10.0.2",
        "exit",
        "end",
    ] {
        session
            .execute(&mut project, router.node, line)
            .unwrap_or_else(|e| panic!("{line}: {e:?}"));
    }
    let pcs = (1..=5)
        .map(|i| {
            let pc = add(
                &mut project,
                Profile::Computer,
                format!("PC{i}"),
                100 * (1 + i32::from(i)),
            );
            project
                .apply(Command::Connect {
                    a: pc,
                    b: Endpoint {
                        node: switch.node,
                        port: i,
                    },
                    cable: None,
                })
                .unwrap();
            project.set_running_dhcp_client(pc.node, true).unwrap();
            pc
        })
        .collect::<Vec<_>>();
    let mut dhcp = DhcpSession::configured(&project, router).unwrap();
    let ip = |last| Ipv4Addr::new(10, 10, 0, last);
    for (i, &pc) in pcs.iter().enumerate() {
        let lease = dhcp.acquire(pc, i as u32 + 1).unwrap().address.unwrap();
        assert_eq!(lease.lease.address, ip(10 + i as u8));
        assert_eq!(lease.prefix, 24);
        assert_eq!(lease.router, Some(ip(1)));
        assert_eq!(lease.dns, Some(ip(2)));
    }
    assert!(dhcp.echo(pcs[0], ip(14)).unwrap().rtt.is_some());
    assert!(dhcp.echo(pcs[4], ip(10)).unwrap().rtt.is_some());
}
