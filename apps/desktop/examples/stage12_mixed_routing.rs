//! Create a disposable CNL with parallel EIGRP and OSPF paths.
use std::{fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use netlab_topology::{
        Applied, Command, CustomLayout, Endpoint, HostIpv4, Position, Profile, Project,
        eigrp::Mode as EigrpMode, ospf::Mode as OspfMode,
    };
    let mut project = Project::default();
    let mut add = |name: &str, profile| {
        let x = match name {
            "PC-East" => -270,
            "R-East" => -90,
            "R-West" => 90,
            _ => 270,
        };
        let position = Position { x, y: 0 };
        let command = if profile == Profile::Router {
            Command::AddCustom {
                profile,
                name: name.into(),
                position,
                layout: CustomLayout {
                    copper: 4,
                    fast_ethernet: 0,
                    uplink: 0,
                },
            }
        } else {
            Command::Add {
                profile,
                name: name.into(),
                position,
            }
        };
        let Applied::NodeAdded(node) = project.apply(command).unwrap() else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let a = add("R-East", Profile::Router);
    let b = add("R-West", Profile::Router);
    let left = add("PC-East", Profile::Computer);
    let right = add("PC-West", Profile::Computer);
    let a1 = Endpoint { port: 1, ..a };
    let b1 = Endpoint { port: 1, ..b };
    let a2 = Endpoint { port: 2, ..a };
    let b2 = Endpoint { port: 2, ..b };
    for (one, other) in [(a, b), (a1, b1), (a2, left), (b2, right)] {
        project
            .apply(Command::Connect {
                a: one,
                b: other,
                cable: None,
            })
            .unwrap();
    }
    for (port, addr) in [
        (a, "10.0.10.1"),
        (b, "10.0.10.2"),
        (a1, "10.0.20.1"),
        (b1, "10.0.20.2"),
        (a2, "192.0.2.1"),
        (b2, "198.51.100.1"),
    ] {
        project
            .set_running_interface_ipv4(port, HostIpv4::new(addr.parse()?, 24).ok())
            .unwrap();
    }
    for (at, mode) in [
        (a, EigrpMode::Active),
        (b, EigrpMode::Active),
        (a2, EigrpMode::Passive),
        (b2, EigrpMode::Passive),
    ] {
        project
            .set_running_eigrp_interface(
                at,
                Some(netlab_topology::eigrp::Interface {
                    asn: 7.try_into().unwrap(),
                    mode,
                    bandwidth_kbps: 100_000.try_into().unwrap(),
                    delay_tens_us: 10.try_into().unwrap(),
                }),
            )
            .unwrap();
    }
    for (at, mode) in [
        (a1, OspfMode::Active),
        (b1, OspfMode::Active),
        (a2, OspfMode::Passive),
        (b2, OspfMode::Passive),
    ] {
        project
            .set_running_ospf_interface(
                at,
                netlab_topology::ospf::Version::V2,
                Some(netlab_topology::ospf::Interface {
                    area: 7,
                    cost: 10.try_into().unwrap(),
                    mode,
                }),
            )
            .unwrap();
    }
    let ip_a = "192.0.2.20".parse().unwrap();
    let ip_b = "198.51.100.20".parse().unwrap();
    for (at, addr, gateway) in [(left, ip_a, "192.0.2.1"), (right, ip_b, "198.51.100.1")] {
        project
            .set_running_host_ipv4(at.node, HostIpv4::new(addr, 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(at.node, Some(gateway.parse().unwrap()))
            .unwrap();
    }

    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output file")?,
    );
    let mut buffer = std::io::Cursor::new(Vec::new());
    netlab_project_format::write_to(&mut buffer, &project)
        .map_err(|error| format!("encode fixture: {error:?}"))?;
    let reopened = netlab_project_format::read_from(std::io::Cursor::new(buffer.get_ref()))
        .map_err(|error| format!("reopen fixture: {error:?}"))?
        .project;
    assert_eq!(project, reopened);
    use std::io::Write;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)?
        .write_all(buffer.get_ref())?;
    println!("{}", out.display());
    Ok(())
}
