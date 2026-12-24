//! Generate a disposable routed IPv4 Serial exercise for native QA.
use netlab_packet_core::project_echo;
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Medium, Position, Profile, Project,
    routing::{Network, Static, Table},
};
use std::{fs::OpenOptions, io::Cursor, net::Ipv4Addr};

fn main() {
    let path = std::env::args_os().nth(1).expect("Pass a new .cnl path");
    let mut project = Project::default();
    let mut add = |name: &str, profile, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 180 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        node
    };
    let pc_a = add("PC-East", Profile::Computer, 80);
    let r_a = add("R-East", Profile::Router, 285);
    let r_b = add("R-West", Profile::Router, 490);
    let pc_b = add("PC-West", Profile::Computer, 695);
    let at = |node, port| Endpoint { node, port };
    let east_serial = at(r_a, 2);
    let west_serial = at(r_b, 2);
    for (a, b, cable) in [
        (at(pc_a, 0), at(r_a, 0), None),
        (east_serial, west_serial, Some(Medium::Serial)),
        (at(r_b, 0), at(pc_b, 0), None),
    ] {
        project.apply(Command::Connect { a, b, cable }).unwrap();
    }
    let east = |last| Ipv4Addr::new(192, 0, 2, last);
    let west = |last| Ipv4Addr::new(198, 51, 100, last);
    let transit = |last| Ipv4Addr::new(203, 0, 113, last);
    for (pc, ip, gw) in [(pc_a, east(10), east(1)), (pc_b, west(10), west(1))] {
        project
            .set_running_host_ipv4(pc, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
        project.set_running_host_gateway(pc, Some(gw)).unwrap();
    }
    for (port, ip, prefix) in [
        (at(r_a, 0), east(1), 24),
        (at(r_b, 0), west(1), 24),
        (east_serial, transit(1), 30),
        (west_serial, transit(2), 30),
    ] {
        project
            .set_running_interface_ipv4(port, Some(HostIpv4::new(ip, prefix).unwrap()))
            .unwrap();
    }
    for (router, remote, next_hop) in [(r_a, west(0), transit(2)), (r_b, east(0), transit(1))] {
        let mut routes = Table::default();
        routes
            .put(Static {
                destination: Network::new(remote, 24).unwrap(),
                next_hop,
            })
            .unwrap();
        project.set_running_static_routes(router, routes).unwrap();
    }
    assert!(
        project_echo(&project, pc_a, west(10))
            .unwrap()
            .rtt
            .is_none()
    );
    project
        .set_running_clock(east_serial, Some(64_000))
        .unwrap();
    for node in [pc_a, pc_b, r_a, r_b] {
        project.copy_running_to_startup(node).unwrap();
    }
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(&bytes))
        .unwrap()
        .project;
    assert_eq!(project, reopened);
    for (source, target) in [(pc_a, west(10)), (pc_b, east(10))] {
        let ticks = project_echo(&reopened, source, target)
            .unwrap()
            .rtt
            .expect("routed probe succeeds");
        println!("Echo to {target}: {} virtual ticks", ticks.0);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, &bytes).unwrap();
}
