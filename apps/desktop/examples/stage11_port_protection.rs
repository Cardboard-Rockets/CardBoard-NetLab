//! Generate a disposable offline port-protection exercise for native QA.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project,
    port_security::{Config, Port, Violation},
};
use std::{fs::OpenOptions, io::Cursor, net::Ipv4Addr};

fn main() {
    let path = std::env::args_os().nth(1).expect("Pass a new .cnl path");
    let mut project = Project::default();
    let mut add = |profile, name: &str, x, y| {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y },
            })
            .unwrap()
        else {
            unreachable!()
        };
        id
    };
    let allowed = add(Profile::Computer, "PC-Allowed", 80, 110);
    let additional = add(Profile::Computer, "PC-Additional", 80, 360);
    let segment = add(Profile::Switch, "Training Switch", 300, 235);
    let edge = add(Profile::Switch, "Protected Switch", 520, 235);
    let destination = add(Profile::Computer, "PC-Destination", 740, 235);
    let at = |node, port| Endpoint { node, port };
    for (a, b) in [
        (at(allowed, 0), at(segment, 0)),
        (at(additional, 0), at(segment, 1)),
        (at(segment, 2), at(edge, 0)),
        (at(edge, 1), at(destination, 0)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    let [source, other, target] = [10, 30, 20].map(|n| Ipv4Addr::new(192, 0, 2, n));
    for (node, ip) in [
        (allowed, source),
        (additional, other),
        (destination, target),
    ] {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
    }
    let mut policy = Config::default();
    policy.set_port(0, Some(Port::new(1, Violation::Shutdown, vec![]).unwrap()));
    project.set_running_port_security(edge, policy).unwrap();
    project.copy_running_to_startup(edge).unwrap();

    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(bytes.as_slice()))
        .unwrap()
        .project;
    assert_eq!(project, reopened);
    let mut first = netlab_packet_core::start_project_echo(&reopened, allowed, target).unwrap();
    while first.step() {}
    assert!(first.view().rtt.is_some());
    let mut second = first.next_probe(additional, target).unwrap().unwrap();
    while second.step() {}
    assert!(second.view().rtt.is_none());
    assert!(second.recover_access_port(&reopened, at(edge, 0)));
    let mut third = second.next_probe(allowed, target).unwrap().unwrap();
    while third.step() {}
    assert!(third.view().rtt.is_some());

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, &bytes).unwrap();
}
