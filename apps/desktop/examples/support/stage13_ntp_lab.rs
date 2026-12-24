//! Shared deterministic project for routed virtual NTP checks.
use netlab_packet_core::Host;
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project, ntp::Config,
};

pub fn build(enabled: bool, gateway: bool) -> (Project, [Host; 2]) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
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
        Endpoint { node, port: 0 }
    };
    let pc = add(Profile::Computer, "Workstation", 145);
    let router = add(Profile::Router, "Transit", 390);
    let server = add(Profile::Server, "Clock", 635);
    let outside = Endpoint { port: 1, ..router };
    let hosts = [
        (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
        (server, outside, [198, 51, 100, 30], [198, 51, 100, 1]),
    ]
    .map(|(port, hop, address, route)| {
        project
            .apply(Command::Connect {
                a: port,
                b: hop,
                cable: None,
            })
            .unwrap();
        project
            .set_running_host_ipv4(port.node, HostIpv4::new(address.into(), 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(
                port.node,
                (port != server || gateway).then_some(route.into()),
            )
            .unwrap();
        project
            .set_running_interface_ipv4(hop, HostIpv4::new(route.into(), 24).ok())
            .unwrap();
        Host {
            port,
            address: address.into(),
            prefix: 24,
        }
    });
    project
        .set_running_ntp_config(server.node, Config::new(true, -750))
        .unwrap();
    project
        .set_running_host_gateway(server.node, Some([198, 51, 100, 1].into()))
        .unwrap();
    project.copy_running_to_startup(server.node).unwrap();
    project
        .set_running_ntp_config(server.node, Config::new(enabled, -750))
        .unwrap();
    project
        .set_running_host_gateway(server.node, gateway.then_some([198, 51, 100, 1].into()))
        .unwrap();
    (project, hosts)
}
