//! PR8.5 worksheet: two independent routed LANs, two DHCP servers and IP phones.
use netlab_device_cli::Session;
use netlab_packet_core::{
    DhcpSession,
    voip::{CallError, Directory, Phase},
};
use netlab_topology::{
    Applied, Command, DhcpPool, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile,
    Project, routing::Table, voip::Extension,
};
use std::{
    io::{Cursor, Write},
    net::Ipv4Addr,
    path::PathBuf,
};

struct Lab {
    project: Project,
    routers: [NodeId; 2],
    servers: [NodeId; 2],
    pcs: [NodeId; 2],
    phones: [NodeId; 2],
}
fn ip(address: &str) -> Ipv4Addr {
    address.parse().unwrap()
}
fn end(node: NodeId, port: u16) -> Endpoint {
    Endpoint { node, port }
}
fn add(p: &mut Project, command: Command) -> NodeId {
    let Applied::NodeAdded(node) = p.apply(command).unwrap() else {
        panic!()
    };
    node
}
fn connect(p: &mut Project, a: Endpoint, b: Endpoint) {
    p.apply(Command::Connect { a, b, cable: None }).unwrap();
}
fn cli(p: &mut Project, device: NodeId, commands: &[String]) {
    let mut session = Session::default();
    for command in commands {
        session
            .execute(p, device, command)
            .unwrap_or_else(|err| panic!("{command}: {err:?}"));
    }
}
fn build(fast: bool) -> Lab {
    let mut p = Project::default();
    let routers = [0, 1].map(|i| {
        add(
            &mut p,
            if fast {
                Command::AddModel {
                    model: EquipmentModel::Router2811,
                    name: format!("Router{i}"),
                    position: Position {
                        x: 320 + i * 430,
                        y: 100,
                    },
                }
            } else {
                Command::Add {
                    profile: Profile::Router,
                    name: format!("Router{i}"),
                    position: Position {
                        x: 320 + i * 430,
                        y: 100,
                    },
                }
            },
        )
    });
    let switches = [0, 1].map(|i| {
        add(
            &mut p,
            Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: format!("Switch{i}"),
                position: Position {
                    x: 320 + i * 430,
                    y: 255,
                },
            },
        )
    });
    let servers = [0, 1].map(|i| {
        add(
            &mut p,
            Command::Add {
                profile: Profile::Server,
                name: format!("Server{i}"),
                position: Position {
                    x: 95 + i * 860,
                    y: 255,
                },
            },
        )
    });
    let pcs = [0, 1].map(|i| {
        add(
            &mut p,
            Command::Add {
                profile: Profile::Computer,
                name: format!("PC{i}"),
                position: Position {
                    x: 215 + i * 645,
                    y: 430,
                },
            },
        )
    });
    let phones = [0, 1].map(|i| {
        add(
            &mut p,
            Command::AddModel {
                model: EquipmentModel::IpPhone,
                name: format!("IP Phone{i}"),
                position: Position {
                    x: 430 + i * 215,
                    y: 430,
                },
            },
        )
    });
    connect(&mut p, end(routers[0], 1), end(routers[1], 1));
    for side in 0..2 {
        let r = routers[side];
        let s = switches[side];
        let server = servers[side];
        let pc = pcs[side];
        let phone = phones[side];
        connect(&mut p, end(r, 0), end(s, 0));
        connect(&mut p, end(server, 0), end(s, 1));
        connect(&mut p, end(pc, 0), end(s, 2));
        connect(&mut p, end(phone, 0), end(s, 3));
        let lan = if side == 0 { 10 } else { 20 };
        let remote = if side == 0 { 20 } else { 10 };
        let own_number = if side == 0 { 6000 } else { 7000 };
        let remote_number = if side == 0 { 7000 } else { 6000 };
        let gateway = format!("{lan}.0.0.2");
        let peer = format!("192.168.0.{}", 2 - side);
        let commands = [
            "enable".into(),
            "configure terminal".into(),
            if fast {
                "interface FastEthernet0/0"
            } else {
                "interface GigabitEthernet0/0"
            }
            .into(),
            format!("ip address {gateway} 255.0.0.0"),
            "no shutdown".into(),
            "exit".into(),
            if fast {
                "interface FastEthernet0/1"
            } else {
                "interface GigabitEthernet0/1"
            }
            .into(),
            format!("ip address 192.168.0.{} 255.255.255.0", side + 1),
            "no shutdown".into(),
            "exit".into(),
            format!("ip route {remote}.0.0.0 255.0.0.0 {peer}"),
            "telephony-service".into(),
            "max-ephones 5".into(),
            "max-dn 5".into(),
            format!("ip source-address {gateway} port 2000"),
            "auto assign 1 to 1".into(),
            "exit".into(),
            "ephone-dn 1".into(),
            format!("number {own_number}"),
            "exit".into(),
            "dial-peer voice 1 voip".into(),
            format!("destination-pattern {remote_number}"),
            format!("session target ipv4:{peer}"),
            "end".into(),
        ];
        cli(&mut p, r, &commands);
        cli(
            &mut p,
            s,
            &[
                "enable",
                "configure terminal",
                "interface FastEthernet0/4",
                "switchport mode access",
                "switchport access vlan 1",
                "switchport voice vlan 1",
                "end",
            ]
            .map(String::from),
        );
        let gateway = ip(&gateway);
        let server_ip = ip(&format!("{lan}.0.0.1"));
        p.set_running_host_ipv4(server, Some(HostIpv4::new(server_ip, 8).unwrap()))
            .unwrap();
        p.set_running_host_gateway(server, Some(gateway)).unwrap();
        p.set_running_dhcp_pool(
            end(server, 0),
            Some(
                DhcpPool::new(
                    ip(&format!("{lan}.0.0.10")),
                    8,
                    32,
                    Some(gateway),
                    None,
                    &[],
                )
                .unwrap()
                .with_tftp_server(Some(gateway))
                .unwrap(),
            ),
        )
        .unwrap();
        for client in [pc, phone] {
            p.set_running_dhcp_client(client, true).unwrap();
        }
        for node in [r, s, server, pc, phone] {
            p.copy_running_to_startup(node).unwrap();
        }
    }
    Lab {
        project: p,
        routers,
        servers,
        pcs,
        phones,
    }
}

fn acquire(lab: &Lab, p: &Project) -> DhcpSession<'static> {
    let scopes = lab
        .servers
        .map(|server| DhcpSession::configured_snapshot(p.clone(), end(server, 0)).unwrap());
    let mut runtime = DhcpSession::combine(scopes.into()).unwrap();
    let mut transaction = 1;
    for side in 0..2 {
        let lan = if side == 0 { 10 } else { 20 };
        for (offset, client) in [lab.pcs[side], lab.phones[side]].into_iter().enumerate() {
            let ack = runtime
                .acquire(end(client, 0), transaction)
                .unwrap()
                .address
                .expect("DORA");
            transaction += 1;
            assert_eq!(
                ack.lease.address,
                Ipv4Addr::new(lan, 0, 0, 10 + offset as u8)
            );
            assert_eq!(ack.router, Some(Ipv4Addr::new(lan, 0, 0, 2)));
            assert_eq!(ack.tftp_server, ack.router);
        }
    }
    runtime
}
fn register(lab: &Lab, p: &Project, runtime: &DhcpSession<'_>) -> Directory {
    let mut directory = Directory::new(p.clone());
    for (phone, number) in lab.phones.into_iter().zip(["6000", "7000"]) {
        let registered = directory
            .register_provisioned(phone, runtime)
            .expect("CME registration");
        assert_eq!(registered.extension.as_str(), number);
    }
    directory
}
fn verify(lab: &Lab, p: &Project) {
    let runtime = acquire(lab, p);
    for side in 0..2 {
        let destination = runtime
            .address(end(lab.pcs[1 - side], 0))
            .unwrap()
            .lease
            .address;
        assert!(
            runtime
                .echo(end(lab.pcs[side], 0), destination)
                .unwrap()
                .rtt
                .is_some()
        );
    }
    let mut directory = register(lab, p, &runtime);
    for (side, number) in ["7000", "6000"].into_iter().enumerate() {
        let caller = lab.phones[side];
        let callee = lab.phones[1 - side];
        let call = directory
            .dial(caller, &Extension::new(number).unwrap())
            .unwrap();
        assert_eq!(call.callee, callee);
        assert!(matches!(call.phase, Phase::Ringing { .. }));
        assert_eq!(
            directory.answer(callee, call.id).unwrap().phase,
            Phase::Connected
        );
        directory.probe_media(caller, call.id).unwrap();
        directory.probe_media(callee, call.id).unwrap();
        directory.hangup(caller, call.id).unwrap();
        assert!(directory.active_call(callee).is_none());
    }
    let mut broken = p.clone();
    broken
        .set_running_static_routes(lab.routers[0], Table::default())
        .unwrap();
    let runtime = acquire(lab, &broken);
    let mut directory = register(lab, &broken, &runtime);
    assert_eq!(
        directory.dial(lab.phones[0], &Extension::new("7000").unwrap()),
        Err(CallError::Undelivered)
    );
}
fn checked(fast: bool) -> Vec<u8> {
    let lab = build(fast);
    verify(&lab, &lab.project);
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &lab.project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&bytes))
        .unwrap()
        .project;
    assert_eq!(reopened, lab.project);
    verify(&lab, &reopened);
    bytes
}
#[test]
fn supplied_pr85_two_dhcp_lans_and_two_cme_calls() {
    checked(false);
    checked(true);
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("pass new .cnl output file")?,
    );
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?
        .write_all(&checked(std::env::args().any(|arg| arg == "--2811")))?;
    println!(
        "{}: 4 DHCP clients; bidirectional PC ping; 6000 ↔ 7000 ring/answer/media/hangup; missing route fails; CNL reopen PASS",
        path.display()
    );
    Ok(())
}
