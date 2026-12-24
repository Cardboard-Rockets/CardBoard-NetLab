//! Reopen the ordinary classful RIP lab before writing the QA archive.
use netlab_packet_core::rip;
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project,
    rip::{Config, Version},
    routing::Network,
};
use std::{
    fs,
    io::{Cursor, Write},
    net::Ipv4Addr,
    path::PathBuf,
};

fn add(project: &mut Project, profile: Profile, name: &str, x: i32) -> Endpoint {
    let Applied::NodeAdded(node) = project
        .apply(Command::Add {
            profile,
            name: name.into(),
            position: Position { x, y: 0 },
        })
        .unwrap()
    else {
        unreachable!("add returns a node")
    };
    Endpoint { node, port: 0 }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
    let mut project = Project::default();
    let a = add(&mut project, Profile::Computer, "PC-A", -240);
    let left = add(&mut project, Profile::Router, "R0", -80);
    let right = add(&mut project, Profile::Router, "R1", 80);
    let b = add(&mut project, Profile::Computer, "PC-B", 240);
    let link = Endpoint { port: 1, ..left };
    let lan = Endpoint { port: 1, ..right };
    for (a, b) in [(a, left), (link, right), (lan, b)] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (port, addr, prefix) in [
        (left, "192.168.10.1", 24),
        (link, "10.0.0.1", 30),
        (right, "10.0.0.2", 30),
        (lan, "172.16.8.1", 24),
    ] {
        project
            .set_running_interface_ipv4(port, Some(HostIpv4::new(ip(addr), prefix).unwrap()))
            .unwrap();
    }
    for (host, addr, gateway) in [
        (a, "192.168.10.10", "192.168.10.1"),
        (b, "172.16.8.10", "172.16.8.1"),
    ] {
        project
            .set_running_host_ipv4(host.node, Some(HostIpv4::new(ip(addr), 24).unwrap()))
            .unwrap();
        project
            .set_running_host_gateway(host.node, Some(ip(gateway)))
            .unwrap();
    }
    let config = |version, passive| {
        Config::with_version(
            version,
            vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
            vec![passive],
        )
    };
    for port in [left, lan] {
        project
            .set_running_rip_config(port.node, config(Version::V1, port.port))
            .unwrap();
    }
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let mut reopened = netlab_project_format::read_from(Cursor::new(&bytes))
        .unwrap()
        .project;
    assert_eq!(project, reopened);
    let mut session = rip::Session::new(&reopened).unwrap();
    let both = |session: &mut rip::Session| {
        [
            session
                .echo(a.node, ip("172.16.8.10"))
                .unwrap()
                .rtt
                .is_some(),
            session
                .echo(b.node, ip("192.168.10.10"))
                .unwrap()
                .rtt
                .is_some(),
        ]
    };
    assert_eq!(both(&mut session), [false, false]);
    let second = 1_000_000 / MICROS_PER_TICK;
    session.advance(Tick(second)).unwrap();
    let summary = Network::new(ip("172.16.0.0"), 16).unwrap();
    assert!(session.routes(left.node).any(|(net, route)| net == summary
        && route.metric == 2
        && route.next_hop == ip("10.0.0.2")));
    assert!(
        !session
            .routes(left.node)
            .any(|(net, _)| net == Network::new(ip("172.16.8.0"), 24).unwrap())
    );
    assert_eq!(both(&mut session), [true, true]);
    session.set_port(link, false).unwrap();
    assert_eq!(both(&mut session), [false, false]);
    session.advance(Tick(4 * second)).unwrap();
    session.set_port(link, true).unwrap();
    session.advance(Tick(34 * second)).unwrap();
    assert_eq!(both(&mut session), [true, true]);
    reopened
        .set_running_rip_config(right.node, config(Version::V2, lan.port))
        .unwrap();
    let mut mixed = rip::Session::new(&reopened).unwrap();
    mixed.advance(Tick(second)).unwrap();
    assert_eq!(both(&mut mixed), [false, false]);
    fs::create_dir(&path)?;
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path.join("ripv1-classful.cnl"))?
        .write_all(&bytes)?;
    println!(
        "Verified: classful /16 learned, two directions, down/recovery and mixed-version isolation"
    );
    Ok(())
}
