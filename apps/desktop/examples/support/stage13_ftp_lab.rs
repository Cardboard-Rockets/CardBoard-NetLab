//! Shared cold three-device topology for offline FTP verification.
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    ftp::{Config, FileName},
};

pub const TEXT: &str = "NetLab: проверка FTP.\n";
pub const BINARY: &[u8] = &[0, 0x7f, 0x80, 0xff];

pub fn build(enabled: bool, return_path: bool) -> (Project, NodeId, NodeId) {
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
    let server = add(Profile::Server, "Files", 635);
    for (host, hop, address, gateway) in [
        (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
        (
            server,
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
            .set_running_interface_ipv4(hop, HostIpv4::new(gateway.into(), 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(host.node, Some(gateway.into()))
            .unwrap();
    }
    let mut config = Config {
        enabled: true,
        allow_reader: true,
        allow_writer: true,
        ..Config::default()
    };
    for (name, bytes) in [("readme.txt", TEXT.as_bytes()), ("sample.bin", BINARY)] {
        config
            .files
            .insert(FileName::parse(name).unwrap(), bytes.to_vec())
            .unwrap();
    }
    project
        .set_running_ftp_config(server.node, Some(config.clone()))
        .unwrap();
    for host in [pc, server] {
        project.copy_running_to_startup(host.node).unwrap();
    }
    if !enabled {
        config.enabled = false;
        project
            .set_running_ftp_config(server.node, Some(config))
            .unwrap();
    }
    if !return_path {
        project.set_running_host_gateway(server.node, None).unwrap();
    }
    (project, pc.node, server.node)
}
