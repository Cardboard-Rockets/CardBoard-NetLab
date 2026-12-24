//! Export isolated CNL examples for the virtual phone lesson.
use netlab_packet_core::voip::{
    CallError, Directory, EndReason, Event, Phase, RING_SECONDS, RegistrationError,
};
use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile, Project,
    voip::{Config, ControllerAddress, Extension, Lesson, PowerSource, PowerStatus},
};
use std::{fs, io::Cursor, path::PathBuf};

const CASES: [(&str, bool, bool); 4] = [
    ("voice-connected.cnl", false, false),
    ("voice-no-return.cnl", true, false),
    ("voice-poe.cnl", false, true),
    ("voice-busy.cnl", false, false),
];

fn add(project: &mut Project, command: Command) -> NodeId {
    let Applied::NodeAdded(id) = project.apply(command).unwrap() else {
        unreachable!()
    };
    id
}

fn example(asymmetric: bool, poe: bool, busy: bool) -> Vec<u8> {
    let mut p = Project::default();
    let router = add(
        &mut p,
        Command::Add {
            profile: Profile::Router,
            name: "Call controller".into(),
            position: Position { x: 160, y: 65 },
        },
    );
    let switch = add(
        &mut p,
        Command::AddModel {
            model: if poe {
                EquipmentModel::GenericPoeSwitch
            } else {
                EquipmentModel::Switch2960
            },
            name: if poe { "NetLab PoE" } else { "2960" }.into(),
            position: Position { x: 160, y: 150 },
        },
    );
    let a = add(
        &mut p,
        Command::AddModel {
            model: EquipmentModel::IpPhone,
            name: "Desk 001".into(),
            position: Position { x: 70, y: 250 },
        },
    );
    let b = add(
        &mut p,
        Command::AddModel {
            model: EquipmentModel::IpPhone,
            name: "Desk 002".into(),
            position: Position { x: 250, y: 250 },
        },
    );
    let end = |node, port| Endpoint { node, port };
    for (i, node) in [router, a, b].into_iter().enumerate() {
        p.apply(Command::Connect {
            a: end(node, 0),
            b: end(switch, i as u16),
            cable: None,
        })
        .unwrap();
    }
    let ip = |address: &str, prefix| HostIpv4::new(address.parse().unwrap(), prefix).unwrap();
    let lesson = Lesson::Sip;
    let controller = ControllerAddress::new("192.0.2.1".parse().unwrap()).unwrap();
    p.set_running_interface_ipv4(end(router, 0), Some(ip("192.0.2.1", 24)))
        .unwrap();
    p.set_running_voip(router, Some(Config::Controller { lesson }))
        .unwrap();
    let extension = |s| Extension::new(s).unwrap();
    for (node, address, number) in [(a, "192.0.2.129", "001"), (b, "192.0.2.12", "002")] {
        p.set_running_host_ipv4(node, Some(ip(address, 24)))
            .unwrap();
        p.set_running_voip(
            node,
            Some(Config::Phone {
                controller,
                extension: extension(number),
                lesson,
            }),
        )
        .unwrap();
        p.copy_running_to_startup(node).unwrap();
    }
    p.copy_running_to_startup(router).unwrap();
    let third = busy.then(|| {
        let c = add(
            &mut p,
            Command::AddModel {
                model: EquipmentModel::IpPhone,
                name: "Desk 003".into(),
                position: Position { x: 430, y: 250 },
            },
        );
        p.apply(Command::Connect {
            a: end(c, 0),
            b: end(switch, 3),
            cable: None,
        })
        .unwrap();
        p.set_running_host_ipv4(c, Some(ip("192.0.2.13", 24)))
            .unwrap();
        p.set_running_voip(
            c,
            Some(Config::Phone {
                controller,
                extension: extension("003"),
                lesson,
            }),
        )
        .unwrap();
        p.copy_running_to_startup(c).unwrap();
        c
    });
    if poe {
        for node in [a, b] {
            p.set_phone_power_source(node, PowerSource::PoeOnly)
                .unwrap();
        }
    }
    if asymmetric {
        p.set_running_host_ipv4(b, Some(ip("192.0.2.12", 25)))
            .unwrap();
    }
    let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &p)
        .unwrap()
        .into_inner();
    let mut reopened = netlab_project_format::read_from(Cursor::new(&data))
        .unwrap()
        .project;
    assert_eq!(p, reopened);
    let open = |project: &Project| {
        let mut directory = Directory::new(project.clone());
        assert_eq!(
            directory.dial(a, &extension("002")),
            Err(CallError::NotRegistered)
        );
        directory.register(a).unwrap();
        directory.register(b).unwrap();
        directory
    };
    if asymmetric {
        let mut broken = open(&reopened);
        assert_eq!(
            broken.dial(b, &extension("001")),
            Err(CallError::Undelivered)
        );
        let call = broken.dial(a, &extension("002")).unwrap();
        assert_eq!(broken.answer(b, call.id), Err(CallError::Undelivered));
        broken.advance_calls(RING_SECONDS).unwrap();
        assert!(matches!(
            broken.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::NoAnswer,
                ..
            })
        ));
        reopened.restore_startup(b).unwrap();
    }
    let mut ready = open(&reopened);
    let call = ready.dial(a, &extension("002")).unwrap();
    assert_eq!(ready.active_call(b), Some(call));
    assert_eq!(ready.answer(b, call.id).unwrap().phase, Phase::Connected);
    ready.probe_media(a, call.id).unwrap();
    ready.probe_media(b, call.id).unwrap();
    if let Some(c) = third {
        ready.register(c).unwrap();
        assert_eq!(ready.dial(c, &extension("002")), Err(CallError::Busy));
        assert!(ready.active_call(c).is_none());
        assert_eq!(ready.active_call(b).unwrap().phase, Phase::Connected);
        ready.hangup(b, call.id).unwrap();
        let retry = ready.dial(c, &extension("002")).unwrap();
        assert_eq!(ready.answer(b, retry.id).unwrap().phase, Phase::Connected);
        ready.hangup(c, retry.id).unwrap();
    } else if poe {
        assert_eq!(
            reopened.phone_power_status(b),
            Some(PowerStatus::Poe {
                supplier: end(switch, 2)
            })
        );
        reopened.set_running_port(end(switch, 2), false).unwrap();
        assert_eq!(reopened.powered(b), Some(false));
        assert!(ready.replace_project(&reopened));
        assert!(ready.active_call(a).is_none());
        assert_eq!(ready.register(b), Err(RegistrationError::PhoneUnavailable));
        reopened.set_running_port(end(switch, 2), true).unwrap();
        assert_eq!(reopened.powered(b), Some(true));
        ready = open(&reopened);
        let recovered = ready.dial(a, &extension("002")).unwrap();
        assert_eq!(
            ready.answer(b, recovered.id).unwrap().phase,
            Phase::Connected
        );
        ready.hangup(b, recovered.id).unwrap();
    } else {
        ready.hangup(b, call.id).unwrap();
    }
    assert!(ready.active_call(a).is_none());
    data
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    fs::create_dir(&out)?;
    for (name, broken, poe) in CASES {
        let file = out.join(name);
        let data = example(broken, poe, name == "voice-busy.cnl");
        fs::write(&file, &data)?;
        println!(
            "{} ({} bytes, cold replay verified)",
            file.display(),
            data.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_voice_paths_and_startup_repair() {
        for (name, broken, poe) in CASES {
            assert!(!example(broken, poe, name == "voice-busy.cnl").is_empty());
        }
    }
}
