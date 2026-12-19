//! Reproducible synthetic VLAN exercises for the local native QA app.
use netlab_device_cli::Session;
use netlab_packet_core::{Action, Protocol, project_echo};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    vlan::{Allowed, Id, Port, SwitchConfig},
};
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, String>;

fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|error| format!("{error:?}"))
}

fn add(project: &mut Project, profile: Profile, name: String, x: i32, y: i32) -> Result<NodeId> {
    match checked(project.apply(Command::Add {
        profile,
        name,
        position: Position { x, y },
    }))? {
        Applied::NodeAdded(node) => Ok(node),
        _ => Err("expected added node".into()),
    }
}

fn connect(project: &mut Project, a: Endpoint, b: Endpoint) -> Result<()> {
    checked(project.apply(Command::Connect { a, b, cable: None })).map(|_| ())
}

struct Lab {
    project: Project,
    trunk: [Endpoint; 2],
    hosts: Vec<(NodeId, Ipv4Addr, Id)>,
    native: Id,
}

fn build(cli: bool) -> Result<Lab> {
    let mut project = Project::default();
    let mut trunk = Vec::new();
    let mut hosts = Vec::new();
    let numbers = if cli { [2, 3] } else { [10, 20] };
    let ids = [
        checked(Id::try_from(numbers[0]))?,
        checked(Id::try_from(numbers[1]))?,
    ];
    let native = if cli { Id::DEFAULT } else { ids[0] };
    let per_switch = if cli { 4 } else { 2 };

    for side in 0..2 {
        let x = 340 + side * 480;
        let switch = add(
            &mut project,
            Profile::Switch,
            format!("SW{}", side + 1),
            x,
            180,
        )?;
        trunk.push(Endpoint {
            node: switch,
            port: 0,
        });
        let mut session = Session::default();
        if cli {
            for line in ["enable", "configure terminal"] {
                checked(session.execute(&mut project, switch, line))?;
            }
            for number in numbers {
                for line in [
                    format!("vlan {number}"),
                    format!("name VLAN{number}"),
                    "exit".into(),
                ] {
                    checked(session.execute(&mut project, switch, &line))?;
                }
            }
            for line in ["interface Fa0/0", "switchport mode trunk", "exit"] {
                checked(session.execute(&mut project, switch, line))?;
            }
        }
        let mut config = SwitchConfig::default();
        if !cli {
            for (id, number) in ids.into_iter().zip(numbers) {
                checked(config.registry_mut().configure(id, format!("VLAN{number}")))?;
            }
            config.set_port(
                0,
                Port::Trunk {
                    native,
                    allowed: Allowed::Only((1..=1005).filter_map(Id::new).collect()),
                },
            );
        }
        for index in 0..per_switch {
            let vlan_index = usize::from(index >= per_switch / 2);
            let host = add(
                &mut project,
                Profile::Computer,
                format!("PC{}", hosts.len()),
                x + (index * 100) - ((per_switch - 1) * 50),
                355,
            )?;
            let address = Ipv4Addr::new(192, 0, 2, 10 + u8::try_from(hosts.len()).unwrap());
            checked(
                project.set_running_host_ipv4(host, Some(checked(HostIpv4::new(address, 24))?)),
            )?;
            let port = u16::try_from(index + 1).unwrap();
            connect(
                &mut project,
                Endpoint {
                    node: host,
                    port: 0,
                },
                Endpoint { node: switch, port },
            )?;
            if cli {
                for line in [
                    format!("interface Fa0/{port}"),
                    "switchport mode access".into(),
                    format!("switchport access vlan {}", numbers[vlan_index]),
                    "exit".into(),
                ] {
                    checked(session.execute(&mut project, switch, &line))?;
                }
            } else {
                config.set_port(
                    port,
                    Port::Access {
                        id: ids[vlan_index],
                    },
                );
            }
            hosts.push((host, address, ids[vlan_index]));
        }
        if !cli {
            checked(project.set_running_switch_vlan(switch, config))?;
        }
        checked(project.copy_running_to_startup(switch))?;
    }
    let trunk: [_; 2] = trunk.try_into().map_err(|_| "expected two switches")?;
    connect(&mut project, trunk[0], trunk[1])?;
    Ok(Lab {
        project,
        trunk,
        hosts,
        native,
    })
}

fn verify(lab: &Lab, project: &Project) -> Result<()> {
    for endpoint in lab.trunk {
        let running = project.switch_vlan(endpoint.node, false);
        if running.is_none() || running != project.switch_vlan(endpoint.node, true) {
            return Err("expected the saved switch configuration in both copies".into());
        }
    }
    let half = lab.hosts.len() / 2;
    for (from, &(node, _, source_vlan)) in lab.hosts.iter().enumerate() {
        for (to, &(_, address, target_vlan)) in lab.hosts.iter().enumerate() {
            if from == to {
                continue;
            }
            let report = checked(project_echo(project, node, address))?;
            if report.rtt.is_some() != (source_vlan == target_vlan) {
                return Err(format!("PC{from} -> PC{to} disagrees with VLAN membership"));
            }
            if source_vlan == target_vlan && from / half != to / half {
                let direction = from / half;
                let expected = (source_vlan != lab.native).then_some(source_vlan);
                if !report.trace.iter().any(|entry| {
                    matches!(entry.action,
                        Action::Sent { from, to, protocol: Protocol::ArpRequest, headers }
                        if from == lab.trunk[direction] && to == lab.trunk[1 - direction]
                            && headers.vlan() == expected
                    )
                }) {
                    return Err(format!("unexpected trunk tagging from PC{from} to PC{to}"));
                }
            }
        }
    }
    let mut pruned = project.clone();
    let right = lab.trunk[1];
    let mut config = pruned.switch_vlan(right.node, false).unwrap().clone();
    let Port::Trunk {
        native,
        mut allowed,
    } = config.port(0)
    else {
        return Err("expected a trunk on SW2".into());
    };
    allowed.set(lab.hosts[half - 1].2, false);
    config.set_port(0, Port::Trunk { native, allowed });
    checked(pruned.set_running_switch_vlan(right.node, config))?;
    let ping = |p: &Project, from: usize, to: usize| {
        checked(project_echo(p, lab.hosts[from].0, lab.hosts[to].1))
    };
    if ping(&pruned, 0, half)?.rtt.is_none()
        || ping(&pruned, half - 1, lab.hosts.len() - 1)?.rtt.is_some()
    {
        return Err("trunk pruning did not isolate only the selected VLAN".into());
    }
    checked(pruned.restore_startup(right.node))?;
    if ping(&pruned, half - 1, lab.hosts.len() - 1)?.rtt.is_none() {
        return Err("restoring startup configuration did not recover the VLAN".into());
    }
    Ok(())
}

#[test]
fn cli_and_typed_vlan_exercises_round_trip() -> Result<()> {
    for cli in [true, false] {
        let lab = build(cli)?;
        verify(&lab, &lab.project)?;
        let bytes = checked(netlab_project_format::write_to(
            Cursor::new(Vec::new()),
            &lab.project,
        ))?;
        let reopened = checked(netlab_project_format::read_from(Cursor::new(
            bytes.into_inner(),
        )))?
        .project;
        if reopened != lab.project {
            return Err("archive changed the topology or saved configuration".into());
        }
        verify(&lab, &reopened)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let output = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("pass a new output directory")?;
    let mut fixtures = Vec::new();
    for (cli, name) in [(true, "LAB-08A"), (false, "LAB-08B")] {
        let lab = build(cli)?;
        verify(&lab, &lab.project)?;
        let bytes = checked(netlab_project_format::write_to(
            Cursor::new(Vec::new()),
            &lab.project,
        ))?;
        fixtures.push((name, bytes.into_inner()));
    }
    checked(std::fs::create_dir(&output))?;
    for (name, bytes) in fixtures {
        let path = output.join(format!("{name}.cnl"));
        let mut file = checked(
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path),
        )?;
        checked(file.write_all(&bytes))?;
        println!("{name}: {}", path.display());
    }
    Ok(())
}
