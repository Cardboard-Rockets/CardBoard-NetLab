use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project, hsrp::Interface,
};
use std::net::Ipv4Addr;

pub fn build() -> (Project, [Endpoint; 3], [Endpoint; 2]) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x, y| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    };
    let a = add(Profile::Computer, "PC-A", 0, 100);
    let b = add(Profile::Computer, "PC-B", 640, 100);
    let local = add(Profile::Computer, "PC-Local", 0, 240);
    let left = add(Profile::Switch, "SW-A", 150, 100);
    let right = add(Profile::Switch, "SW-B", 490, 100);
    let primary = add(Profile::Router, "R-Primary", 320, 20);
    let backup = add(Profile::Router, "R-Backup", 320, 200);
    let link = |project: &mut Project, a, b| {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    };
    let addr = |prefix: [u8; 3], octet| Ipv4Addr::new(prefix[0], prefix[1], prefix[2], octet);
    for (n, switch, client, prefix) in [(0, left, a, [192, 0, 2]), (1, right, b, [198, 51, 100])] {
        let vip = addr(prefix, 1);
        link(&mut project, client, switch);
        project
            .set_running_host_ipv4(client.node, HostIpv4::new(addr(prefix, 20), 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(client.node, Some(vip))
            .unwrap();
        for (index, router, priority) in [(2, primary, 120), (3, backup, 100)] {
            let at = Endpoint { port: n, ..router };
            link(
                &mut project,
                at,
                Endpoint {
                    port: index,
                    ..switch
                },
            );
            project
                .set_running_interface_ipv4(at, HostIpv4::new(addr(prefix, index as u8), 24).ok())
                .unwrap();
            project
                .set_running_hsrp_interface(at, Interface::new(7 + n as u8, vip, priority, false))
                .unwrap();
        }
    }
    link(&mut project, local, Endpoint { port: 4, ..left });
    project
        .set_running_host_ipv4(
            local.node,
            HostIpv4::new("192.0.2.21".parse().unwrap(), 24).ok(),
        )
        .unwrap();
    (project, [a, b, local], [primary, backup])
}
