//! Shared cold three-device topology for offline Syslog verification.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project, syslog::Config,
};

pub fn build(enabled: bool, forward_path: bool) -> (Project, NodeId, NodeId) {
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
    let collector = add(Profile::Server, "Journal", 635);
    for (host, hop, address, router_address) in [
        (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
        (
            collector,
            Endpoint { port: 1, ..router },
            [198, 51, 100, 30],
            [198, 51, 100, 1],
        ),
    ] {
        project
            .apply(Command::Connect {
                a: host,
                b: hop,
                cable: None,
            })
            .unwrap();
        project
            .set_running_host_ipv4(host.node, HostIpv4::new(address.into(), 24).ok())
            .unwrap();
        project
            .set_running_interface_ipv4(hop, HostIpv4::new(router_address.into(), 24).ok())
            .unwrap();
    }
    project
        .set_running_host_gateway(pc.node, Some([192, 0, 2, 1].into()))
        .unwrap();
    project
        .set_running_syslog_config(collector.node, Config::new(true, 4))
        .unwrap();
    for host in [pc, collector] {
        project.copy_running_to_startup(host.node).unwrap();
    }
    project
        .set_running_syslog_config(collector.node, Config::new(enabled, 4))
        .unwrap();
    if !forward_path {
        project.set_running_host_gateway(pc.node, None).unwrap();
    }
    (project, pc.node, collector.node)
}
