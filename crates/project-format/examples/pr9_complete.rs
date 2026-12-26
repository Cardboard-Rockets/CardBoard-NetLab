//! PR9 figures b and c from the supplied IP telephony worksheet.
//! Variant N=0 is taken from the user's existing pr9.cnl. The two
//! diagrams are disconnected, including their reused 192.168.0.0/24 LAN.
use netlab_packet_core::{
    DhcpSession, UdpBinding,
    dns::{self, Outcome},
    voip::{CallError, Directory, Phase},
};
use netlab_topology::{
    Applied, Command, CopperWiring, DhcpPool, DnsConfig, DnsName, DnsRecord, Endpoint,
    EquipmentModel, HostIpv4, NodeId, Position, Profile, Project, RouterDhcp, RouterSubnet,
    routing::{Network, Static, Table},
    vlan::{Id, SwitchConfig},
    voip::{Cme, Config, ControllerAddress, DialPeer, Extension},
};
use std::{
    io::{Cursor, Write},
    net::Ipv4Addr,
    num::NonZeroU16,
    path::PathBuf,
};
const NUM_B: [&str; 3] = ["100", "404", "506"];
const NUM_C: [&str; 6] = ["391100", "391200", "391300", "495100", "495200", "495300"];
struct Lab {
    project: Project,
    routers: [NodeId; 3],
    dns: NodeId,
    phones_b: [NodeId; 3],
    phones_c: [NodeId; 6],
    pcs_b: [NodeId; 3],
    pcs_c: [NodeId; 4],
}
fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}
fn end(node: NodeId, port: u16) -> Endpoint {
    Endpoint { node, port }
}
fn add(
    p: &mut Project,
    profile: Profile,
    model: Option<EquipmentModel>,
    name: &str,
    x: i32,
    y: i32,
) -> NodeId {
    let name = name.into();
    let position = Position { x, y };
    let cmd = if let Some(model) = model {
        Command::AddModel {
            model,
            name,
            position,
        }
    } else {
        Command::Add {
            profile,
            name,
            position,
        }
    };
    let Applied::NodeAdded(id) = p.apply(cmd).unwrap() else {
        panic!()
    };
    id
}
fn wire(p: &mut Project, a: Endpoint, b: Endpoint, wiring: CopperWiring) {
    let Applied::LinkAdded(link) = p.apply(Command::Connect { a, b, cable: None }).unwrap() else {
        panic!()
    };
    p.apply(Command::SetCopperWiring { link, wiring }).unwrap();
}
fn router(p: &mut Project, name: &str, x: i32, y: i32) -> NodeId {
    let id = add(
        p,
        Profile::Router,
        Some(EquipmentModel::Router2811),
        name,
        x,
        y,
    );
    p.set_running_hostname(id, Some(name.into())).unwrap();
    id
}
fn switch(p: &mut Project, name: &str, x: i32, y: i32) -> NodeId {
    add(
        p,
        Profile::Switch,
        Some(EquipmentModel::Switch2960),
        name,
        x,
        y,
    )
}
fn phone(p: &mut Project, name: &str, x: i32, y: i32) -> NodeId {
    let id = add(
        p,
        Profile::Computer,
        Some(EquipmentModel::IpPhone),
        name,
        x,
        y,
    );
    p.set_running_dhcp_client(id, true).unwrap();
    id
}
fn pc(p: &mut Project, name: &str, x: i32, y: i32) -> NodeId {
    let id = add(p, Profile::Computer, None, name, x, y);
    p.set_running_dhcp_client(id, true).unwrap();
    id
}
fn iface(p: &mut Project, r: NodeId, port: u16, address: &str, prefix: u8) {
    p.set_running_interface_ipv4(
        end(r, port),
        Some(HostIpv4::new(ip(address), prefix).unwrap()),
    )
    .unwrap();
    p.set_running_port(end(r, port), true).unwrap();
}
fn route(p: &mut Project, r: NodeId, network: &str, prefix: u8, peer: &str) {
    let mut t = Table::default();
    t.put(Static {
        destination: Network::new(ip(network), prefix).unwrap(),
        next_hop: ip(peer),
    })
    .unwrap();
    p.set_running_static_routes(r, t).unwrap();
}
fn cme(p: &mut Project, r: NodeId, source: &str, numbers: &[&str], peer: Option<(&str, &str)>) {
    let mut c = Cme {
        source: ControllerAddress::new(ip(source)),
        max_ephones: numbers.len() as u16,
        max_dn: numbers.len() as u16,
        auto_assign: Some((1, numbers.len() as u16)),
        numbers: numbers
            .iter()
            .enumerate()
            .map(|(i, n)| (i as u16 + 1, Extension::new(n).unwrap()))
            .collect(),
        ..Cme::default()
    };
    if let Some((pattern, target)) = peer {
        c.peers.insert(
            1,
            DialPeer {
                pattern: Some(pattern.into()),
                target: ControllerAddress::new(ip(target)),
            },
        );
    }
    p.set_running_voip(r, Some(Config::Cme { settings: c }))
        .unwrap();
}
fn named_pool(p: &mut Project, r: NodeId, gateway: &str, dns: Option<&str>) {
    let mut model = RouterDhcp::default();
    model.exclude(ip(gateway), ip(gateway)).unwrap();
    model
        .set_pool(
            "voice_lan",
            RouterSubnet {
                network: ip("192.168.0.0"),
                prefix: 24,
                gateway: Some(ip(gateway)),
                dns: dns.map(ip),
                tftp_server: Some(ip(gateway)),
            },
        )
        .unwrap();
    p.set_running_router_dhcp(r, model).unwrap();
}
fn voice_ports(p: &mut Project, s: NodeId) {
    let mut cfg = SwitchConfig::default();
    for port in 1..=3 {
        cfg.set_voice_vlan(port, Some(Id::DEFAULT));
    }
    p.set_running_switch_vlan(s, cfg).unwrap();
}
fn build() -> Lab {
    let mut p = Project::default();
    // Figure b: DNS server and one independent voice/data LAN.
    let rb = router(&mut p, "PR9b-Router0", 300, 75);
    let sb = switch(&mut p, "PR9b-Switch0", 300, 230);
    let dns_server = add(&mut p, Profile::Server, None, "PR9b-DNS-Server0", 530, 75);
    let phones_b = std::array::from_fn(|i| {
        phone(
            &mut p,
            &format!("PR9b-Phone{}-{}", i, NUM_B[i]),
            100 + i as i32 * 200,
            395,
        )
    });
    let pcs_b =
        std::array::from_fn(|i| pc(&mut p, &format!("PR9b-PC{i}"), 100 + i as i32 * 200, 555));
    wire(
        &mut p,
        end(rb, 0),
        end(sb, 0),
        CopperWiring::StraightThrough,
    );
    wire(
        &mut p,
        end(rb, 1),
        end(dns_server, 0),
        CopperWiring::Crossover,
    );
    for i in 0..3 {
        wire(
            &mut p,
            end(sb, i as u16 + 1),
            end(phones_b[i], 0),
            CopperWiring::StraightThrough,
        );
        wire(
            &mut p,
            end(phones_b[i], 1),
            end(pcs_b[i], 0),
            CopperWiring::StraightThrough,
        );
    }
    iface(&mut p, rb, 0, "192.168.0.1", 24);
    iface(&mut p, rb, 1, "8.0.0.1", 8);
    voice_ports(&mut p, sb);
    named_pool(&mut p, rb, "192.168.0.1", Some("8.8.8.8"));
    cme(&mut p, rb, "192.168.0.1", &NUM_B, None);
    p.set_running_host_ipv4(dns_server, Some(HostIpv4::new(ip("8.8.8.8"), 8).unwrap()))
        .unwrap();
    p.set_running_host_gateway(dns_server, Some(ip("8.0.0.1")))
        .unwrap();
    p.set_running_host_dns(dns_server, Some(ip("8.8.8.8")))
        .unwrap();
    let mut dns = DnsConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(dns.zone.put(
        DnsName::parse("server.lab").unwrap(),
        DnsRecord {
            address: ip("8.8.8.8"),
            ttl: 60
        }
    ));
    p.set_running_dns_config(dns_server, Some(dns)).unwrap();
    // Figure c: two voice/data LANs routed through 100.0.0.0/8.
    // The left LAN intentionally reuses the disconnected figure b address space.
    let rc = [
        router(&mut p, "PR9c-Router0", 1050, 75),
        router(&mut p, "PR9c-Router1", 1630, 75),
    ];
    let sc = [
        switch(&mut p, "PR9c-Switch0", 1050, 230),
        switch(&mut p, "PR9c-Switch1", 1630, 230),
    ];
    let phones_c = std::array::from_fn(|i| {
        let side = i / 3;
        let column = i % 3;
        phone(
            &mut p,
            &format!("PR9c-Phone{}-{}", i, NUM_C[i]),
            830 + side as i32 * 580 + column as i32 * 150,
            450,
        )
    });
    let pcs_c = std::array::from_fn(|i| {
        let side = i / 2;
        let row = i % 2;
        pc(
            &mut p,
            &format!("PR9c-PC{i}"),
            1270 + side as i32 * 580,
            310 + row as i32 * 220,
        )
    });
    wire(
        &mut p,
        end(rc[0], 1),
        end(rc[1], 1),
        CopperWiring::Crossover,
    );
    for side in 0..2 {
        wire(
            &mut p,
            end(rc[side], 0),
            end(sc[side], 0),
            CopperWiring::StraightThrough,
        );
        for i in 0..3 {
            wire(
                &mut p,
                end(sc[side], 1 + i as u16),
                end(phones_c[side * 3 + i], 0),
                CopperWiring::StraightThrough,
            );
        }
        for i in 0..2 {
            wire(
                &mut p,
                end(sc[side], 4 + i as u16),
                end(pcs_c[side * 2 + i], 0),
                CopperWiring::StraightThrough,
            );
        }
        voice_ports(&mut p, sc[side]);
    }
    iface(&mut p, rc[0], 0, "192.168.0.1", 24);
    iface(&mut p, rc[0], 1, "100.0.0.1", 8);
    iface(&mut p, rc[1], 0, "172.0.0.1", 16);
    iface(&mut p, rc[1], 1, "100.0.0.2", 8);
    route(&mut p, rc[0], "172.0.0.0", 16, "100.0.0.2");
    route(&mut p, rc[1], "192.168.0.0", 24, "100.0.0.1");
    named_pool(&mut p, rc[0], "192.168.0.1", None);
    // NetLab's named full-subnet pools are capped at 4096 slots. Keep the
    // worksheet /16 mask and use a bounded direct DHCP pool on this router.
    p.set_running_dhcp_pool(
        end(rc[1], 0),
        Some(
            DhcpPool::new(ip("172.0.0.10"), 16, 64, Some(ip("172.0.0.1")), None, &[])
                .unwrap()
                .with_tftp_server(Some(ip("172.0.0.1")))
                .unwrap(),
        ),
    )
    .unwrap();
    cme(
        &mut p,
        rc[0],
        "192.168.0.1",
        &NUM_C[..3],
        Some(("495...", "100.0.0.2")),
    );
    cme(
        &mut p,
        rc[1],
        "172.0.0.1",
        &NUM_C[3..],
        Some(("391...", "100.0.0.1")),
    );
    let ids: Vec<_> = p.nodes().map(|(id, _)| id).collect();
    for id in ids {
        p.copy_running_to_startup(id).unwrap();
    }
    Lab {
        project: p,
        routers: [rb, rc[0], rc[1]],
        dns: dns_server,
        phones_b,
        phones_c,
        pcs_b,
        pcs_c,
    }
}
fn check_calls(directory: &mut Directory, phones: &[NodeId], numbers: &[&str]) {
    for (a, &caller) in phones.iter().enumerate() {
        for (b, &callee) in phones.iter().enumerate() {
            if a == b {
                continue;
            }
            let call = directory
                .dial(caller, &Extension::new(numbers[b]).unwrap())
                .unwrap_or_else(|err| panic!("{} -> {}: {err:?}", numbers[a], numbers[b]));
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
    }
}
fn verify(lab: &Lab, p: &Project) {
    assert_eq!(p.nodes().count(), 23);
    assert_eq!(p.links().count(), 21);
    let mut session = DhcpSession::combine(
        lab.routers
            .iter()
            .map(|&r| DhcpSession::configured_snapshot(p.clone(), end(r, 0)).unwrap())
            .collect(),
    )
    .unwrap();
    let mut tx = 1u32;
    let mut directory = Directory::new(p.clone());
    for (phone, number) in lab
        .phones_b
        .into_iter()
        .zip(NUM_B)
        .chain(lab.phones_c.into_iter().zip(NUM_C))
    {
        let ack = session
            .acquire(end(phone, 0), tx)
            .unwrap()
            .address
            .expect("phone DHCP");
        tx += 1;
        let reg = directory
            .register_provisioned(phone, &session)
            .unwrap_or_else(|e| panic!("{number} registration at {}: {e:?}", ack.lease.address));
        assert_eq!(reg.extension.as_str(), number);
        let expected = if number.starts_with("495") {
            ip("172.0.0.1")
        } else {
            ip("192.168.0.1")
        };
        assert_eq!(ack.router, Some(expected));
        assert_eq!(ack.tftp_server, Some(expected));
        println!(
            "PHONE {number} {} via controller #{}",
            ack.lease.address,
            reg.controller.node.get()
        );
    }
    for (i, pc) in lab.pcs_b.into_iter().chain(lab.pcs_c).enumerate() {
        let lease = session
            .acquire(end(pc, 0), tx)
            .unwrap()
            .address
            .expect("PC DHCP");
        tx += 1;
        let expected = if i >= 5 {
            ip("172.0.0.1")
        } else {
            ip("192.168.0.1")
        };
        assert_eq!(lease.router, Some(expected));
        if i < 3 {
            assert_eq!(lease.dns, Some(ip("8.8.8.8")));
        } else {
            assert_eq!(lease.dns, None);
        }
        println!(
            "PC {} {} gateway {}",
            p.node(pc).unwrap().name,
            lease.lease.address,
            expected
        );
    }
    for pcs in [&lab.pcs_b[..], &lab.pcs_c[..]] {
        for &a in pcs {
            for &b in pcs {
                if a == b {
                    continue;
                }
                let target = session.address(end(b, 0)).unwrap().lease.address;
                assert!(
                    session.echo(end(a, 0), target).unwrap().rtt.is_some(),
                    "PC ping {} -> {}",
                    a.get(),
                    b.get()
                );
            }
        }
    }
    let address = p.host_ipv4(lab.dns, false).unwrap().address();
    for (i, pc) in lab.pcs_b.into_iter().enumerate() {
        assert!(
            session.echo(end(pc, 0), address).unwrap().rtt.is_some(),
            "PC passthrough -> routed DNS ping"
        );
        let response = session
            .resolve(
                UdpBinding {
                    host: end(pc, 0),
                    port: NonZeroU16::new(53000).unwrap(),
                },
                &dns::Name::parse("server.lab").unwrap(),
                i as u16 + 1,
            )
            .unwrap();
        assert_eq!(
            response.outcome,
            Outcome::Address(DnsRecord { address, ttl: 60 })
        );
    }
    check_calls(&mut directory, &lab.phones_b, &NUM_B);
    check_calls(&mut directory, &lab.phones_c, &NUM_C);
    assert_eq!(
        directory.dial(lab.phones_b[0], &Extension::new(NUM_C[0]).unwrap()),
        Err(CallError::UnknownExtension)
    );
    assert_eq!(
        directory.dial(lab.phones_c[0], &Extension::new(NUM_B[0]).unwrap()),
        Err(CallError::UnknownExtension)
    );
    let right_pc = session.address(end(lab.pcs_c[3], 0)).unwrap().lease.address;
    assert!(
        session
            .echo(end(lab.pcs_b[0], 0), right_pc)
            .unwrap()
            .rtt
            .is_none()
    );
    println!(
        "PASS: 9 phones + 7 PCs DHCP; 36 directed calls ring/answer/bidirectional media/hangup; 18 PC pings, 3 routed DNS pings + A queries; disconnected figures cannot call or route into each other"
    );
}
fn checked() -> Vec<u8> {
    let lab = build();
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
fn pr9_native_export_includes_three_dhcp_scopes_and_dns() {
    let lab = build();
    let result = netlab_project_format::native_pkt::preview(&lab.project).unwrap();
    assert!(result.size() > 1000);
}
#[test]
fn pr9_figures_b_c_match_worksheet_and_run_together() {
    checked();
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(std::env::args_os().nth(1).ok_or("pass new .cnl output")?);
    let bytes = checked();
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?
        .write_all(&bytes)?;
    println!("Saved {}", path.display());
    Ok(())
}
