//! Shared deterministic project for routed virtual AAA exercises.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project, aaa::Config,
};

pub fn build(config: Config, gateway: bool) -> (Project, [NodeId; 2]) {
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
    let server = add(Profile::Server, "Служба доступа", 635);
    let outside = Endpoint { port: 1, ..router };
    for (port, hop, address, route) in [
        (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
        (server, outside, [198, 51, 100, 30], [198, 51, 100, 1]),
    ] {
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
            .set_running_host_gateway(port.node, Some(route.into()))
            .unwrap();
        project
            .set_running_interface_ipv4(hop, HostIpv4::new(route.into(), 24).ok())
            .unwrap();
    }
    project
        .set_running_aaa_config(
            server.node,
            Some(Config {
                network_enabled: true,
                administration_enabled: true,
            }),
        )
        .unwrap();
    project.copy_running_to_startup(server.node).unwrap();
    project
        .set_running_aaa_config(server.node, Some(config))
        .unwrap();
    project
        .set_running_host_gateway(server.node, gateway.then_some([198, 51, 100, 1].into()))
        .unwrap();
    (project, [pc.node, server.node])
}
