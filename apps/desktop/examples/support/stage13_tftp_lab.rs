//! Shared private-IP-only fixture for TEST-SVC-03.
use netlab_packet_core::{Host, UdpBinding, tftp::Request};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project,
    tftp::{Config, FileName},
};
use std::{net::Ipv4Addr, num::NonZeroU16};

pub const READ_ME: &str = "readme.cfg";
pub const READ_ME_BODY: &str = "NetLab: проверка TFTP.\n";

pub fn build(enabled: bool, allow_writes: bool, return_path: bool) -> (Project, [Host; 2]) {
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
    let outside = Endpoint { port: 1, ..router };
    let fixtures = [
        (
            pc,
            router,
            Ipv4Addr::new(192, 0, 2, 20),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            server,
            outside,
            Ipv4Addr::new(198, 51, 100, 30),
            Ipv4Addr::new(198, 51, 100, 1),
        ),
    ];
    let hosts = fixtures.map(|(port, hop, address, gateway)| {
        project
            .apply(Command::Connect {
                a: port,
                b: hop,
                cable: None,
            })
            .unwrap();
        project
            .set_running_host_ipv4(port.node, HostIpv4::new(address, 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(
                port.node,
                if port == server && !return_path {
                    None
                } else {
                    Some(gateway)
                },
            )
            .unwrap();
        project
            .set_running_interface_ipv4(hop, HostIpv4::new(gateway, 24).ok())
            .unwrap();
        Host {
            port,
            address,
            prefix: 24,
        }
    });
    let mut config = Config {
        enabled,
        allow_writes,
        ..Default::default()
    };
    config
        .files
        .insert(
            FileName::parse(READ_ME).unwrap(),
            READ_ME_BODY.as_bytes().to_vec(),
        )
        .unwrap();
    project
        .set_running_tftp_config(server.node, Some(config))
        .unwrap();
    project.copy_running_to_startup(server.node).unwrap();
    (project, hosts)
}

pub fn request<'a>(hosts: &[Host; 2], name: &'a str) -> Request<'a> {
    Request {
        client: UdpBinding {
            host: hosts[0].port,
            port: NonZeroU16::new(50_001).unwrap(),
        },
        server: hosts[1],
        transfer_port: NonZeroU16::new(50_002).unwrap(),
        name: FileName::parse(name).unwrap(),
    }
}
