//! PR8: the two supplied diagrams, recreated as editable CNL fixtures.
use netlab_device_cli::Session;
use netlab_packet_core::{Action, Protocol, project_echo};
use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile, Project,
    vlan::{Allowed, Id, Port, SwitchConfig},
};
use std::{io::Cursor, net::Ipv4Addr, path::PathBuf};

struct Lab {
    project: Project,
    switches: [NodeId; 2],
    hosts: Vec<(NodeId, Ipv4Addr, Id, usize)>,
}

fn add(p: &mut Project, command: Command) -> NodeId {
    let Applied::NodeAdded(id) = p.apply(command).expect("add fixture device") else {
        panic!("expected device")
    };
    id
}

fn connect(p: &mut Project, a: NodeId, pa: u16, b: NodeId, pb: u16) {
    p.apply(Command::Connect {
        a: Endpoint { node: a, port: pa },
        b: Endpoint { node: b, port: pb },
        cable: None,
    })
    .expect("connect fixture devices");
}

fn execute(p: &mut Project, device: NodeId, session: &mut Session, command: &str) -> String {
    session
        .execute(p, device, command)
        .unwrap_or_else(|err| panic!("{command}: {err:?}"))
        .output
}

fn build(cli: bool) -> Lab {
    let mut p = Project::default();
    let switches = [0, 1].map(|i| {
        add(
            &mut p,
            Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: format!("Switch{i}"),
                position: Position {
                    x: 230 + i * 500,
                    y: 260,
                },
            },
        )
    });
    connect(&mut p, switches[0], 0, switches[1], 0);
    let (numbers, per_switch) = if cli { ([2, 3], 4) } else { ([10, 20], 3) };
    let vlans = numbers.map(|n| Id::new(n).unwrap());
    let mut hosts = Vec::new();
    for (side, sw) in switches.into_iter().enumerate() {
        let mut session = Session::default();
        let mut typed = SwitchConfig::default();
        if cli {
            for cmd in [
                "enable",
                "configure terminal",
                "vlan 2",
                "name two",
                "exit",
                "vlan 3",
                "name three",
                "exit",
            ] {
                execute(&mut p, sw, &mut session, cmd);
            }
        } else {
            for vlan in vlans {
                typed
                    .registry_mut()
                    .configure(vlan, format!("VLAN{}", u16::from(vlan)))
                    .unwrap();
            }
        }
        for i in 0..per_switch {
            let vlan = vlans[usize::from(i >= 2)];
            let number = if cli {
                side * 2 + i % 2 + usize::from(i >= 2) * 4
            } else {
                side * 3 + i
            };
            let x = 230 + side as i32 * 500 + if i % 2 == 0 { -115 } else { 115 };
            let y = if cli && i < 2 {
                95
            } else {
                430 + if !cli && i == 2 { 70 } else { 0 }
            };
            let x = if !cli && i == 2 { x + 115 } else { x };
            let pc = add(
                &mut p,
                Command::Add {
                    profile: Profile::Computer,
                    name: format!("PC{number}"),
                    position: Position { x, y },
                },
            );
            let address = Ipv4Addr::new(10, 0, 0, 1 + number as u8);
            p.set_running_host_ipv4(pc, Some(HostIpv4::new(address, 8).unwrap()))
                .unwrap();
            p.copy_running_to_startup(pc).unwrap();
            connect(&mut p, pc, 0, sw, 1 + i as u16);
            if cli {
                for command in [
                    format!("interface FastEthernet0/{}", 2 + i),
                    format!("switchport access vlan {}", u16::from(vlan)),
                    "exit".into(),
                ] {
                    execute(&mut p, sw, &mut session, &command);
                }
            } else {
                typed.set_port(1 + i as u16, Port::Access { id: vlan });
            }
            hosts.push((pc, address, vlan, side));
        }
        if cli {
            for cmd in [
                "interface FastEthernet0/1",
                "switchport mode trunk",
                "switchport trunk allowed vlan add 2",
                "switchport trunk allowed vlan add 3",
                "end",
            ] {
                execute(&mut p, sw, &mut session, cmd);
            }
            let brief = execute(&mut p, sw, &mut session, "show vlan brief");
            assert!(
                brief.lines().any(|line| line.contains("two")
                    && line.contains("FastEthernet0/2")
                    && line.contains("FastEthernet0/3")),
                "{brief}"
            );
            assert!(
                brief.lines().any(|line| line.contains("three")
                    && line.contains("FastEthernet0/4")
                    && line.contains("FastEthernet0/5")),
                "{brief}"
            );
            assert!(
                execute(&mut p, sw, &mut session, "show interfaces trunk")
                    .contains("FastEthernet0/1")
            );
        } else {
            typed.set_port(
                0,
                Port::Trunk {
                    native: Id::DEFAULT,
                    allowed: Allowed::Only(vlans.into_iter().collect()),
                },
            );
            p.set_running_switch_vlan(sw, typed).unwrap();
        }
        p.copy_running_to_startup(sw).unwrap();
    }
    Lab {
        project: p,
        switches,
        hosts,
    }
}

fn verify(lab: &Lab, p: &Project) -> (usize, usize) {
    let mut passed = 0;
    let mut isolated = 0;
    for &(node, _, vlan, side) in &lab.hosts {
        for &(target, ip, target_vlan, target_side) in &lab.hosts {
            if node == target {
                continue;
            }
            let report = project_echo(p, node, ip).expect("packet probe");
            assert_eq!(
                report.rtt.is_some(),
                vlan == target_vlan,
                "unexpected reachability {node:?} -> {target:?}"
            );
            if vlan == target_vlan {
                passed += 1;
                if side != target_side {
                    let source = Endpoint {
                        node: lab.switches[side],
                        port: 0,
                    };
                    let dest = Endpoint {
                        node: lab.switches[target_side],
                        port: 0,
                    };
                    assert!(report.trace.iter().any(|e| matches!(e.action, Action::Sent{from, to, protocol: Protocol::ArpRequest, headers} if from == source && to == dest && headers.vlan() == Some(vlan))));
                }
            } else {
                isolated += 1;
                assert!(
                    !report
                        .trace
                        .iter()
                        .any(|e| matches!(e.action, Action::Received{at,..} if at.node == target))
                );
            }
        }
    }
    (passed, isolated)
}

fn roundtrip(lab: &Lab) -> (Vec<u8>, usize, usize) {
    let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &lab.project)
        .unwrap()
        .into_inner();
    let mut restored = netlab_project_format::read_from(Cursor::new(&data))
        .unwrap()
        .project;
    assert_eq!(lab.project, restored);
    let (positive, negative) = verify(lab, &restored);
    // Disallow the second VLAN on one trunk and prove only its cross-switch traffic stops.
    let switch = lab.switches[1];
    let mut config = restored.switch_vlan(switch, false).unwrap().clone();
    let Port::Trunk {
        native,
        mut allowed,
    } = config.port(0)
    else {
        panic!("expected trunk");
    };
    let blocked = lab
        .hosts
        .iter()
        .find(|(_, _, vlan, _)| *vlan != lab.hosts[0].2)
        .unwrap()
        .2;
    allowed.set(blocked, false);
    config.set_port(0, Port::Trunk { native, allowed });
    restored.set_running_switch_vlan(switch, config).unwrap();
    for &(node, _, vlan, side) in &lab.hosts {
        for &(_, ip, target_vlan, target_side) in &lab.hosts {
            if side != target_side && vlan == target_vlan {
                assert_eq!(
                    project_echo(&restored, node, ip).unwrap().rtt.is_some(),
                    vlan != blocked
                );
            }
        }
    }
    restored.restore_startup(switch).unwrap();
    assert_eq!(verify(lab, &restored), (positive, negative));
    (data, positive, negative)
}

#[test]
fn practical_8_exact_worksheet_ports_vlan_and_save_reopen() {
    let (_, positive, negative) = roundtrip(&build(true));
    assert_eq!((positive, negative), (24, 32));
    let (_, positive, negative) = roundtrip(&build(false));
    assert_eq!((positive, negative), (14, 16));
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("pass a new output directory")?,
    );
    std::fs::create_dir(&output)?;
    use std::io::Write;
    for (cli, filename) in [(true, "PR8-VLAN2-3.cnl"), (false, "PR8-VLAN10-20.cnl")] {
        let (bytes, positive, negative) = roundtrip(&build(cli));
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(output.join(filename))?;
        f.write_all(&bytes)?;
        println!(
            "{filename}: {positive} reachable pairs; {negative} isolated pairs; trunk pruning and CNL reopen PASS"
        );
    }
    Ok(())
}
