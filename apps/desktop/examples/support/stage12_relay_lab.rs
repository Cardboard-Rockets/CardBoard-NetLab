use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project, RouterDhcp, RouterSubnet,
    dhcp_relay::Relay,
    routing::{Network, Static, Table},
};
use std::net::Ipv4Addr;

pub fn clients(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, n)
}

pub fn remote_lan(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, n)
}

pub fn return_route(project: &mut Project, server: Endpoint) {
    set_return_route(project, server, clients(0), 24);
}

pub fn return_only_to_relay(project: &mut Project, server: Endpoint) {
    set_return_route(project, server, clients(1), 32);
}

fn set_return_route(project: &mut Project, server: Endpoint, address: Ipv4Addr, prefix: u8) {
    let mut routes = Table::default();
    routes
        .put(Static {
            destination: Network::containing(address, prefix).unwrap(),
            next_hop: remote_lan(1),
        })
        .unwrap();
    project
        .set_running_static_routes(server.node, routes)
        .unwrap();
}

pub fn build(return_path: bool) -> (Project, [Endpoint; 2], [Endpoint; 2]) {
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
    let a = add(Profile::Computer, "PC-A", 0, 40);
    let b = add(Profile::Computer, "PC-B", 0, 200);
    let switch = add(Profile::Switch, "SW-Clients", 155, 120);
    let relay = add(Profile::Router, "R-Relay", 310, 120);
    let server = add(Profile::Router, "R-DHCP", 465, 120);
    let uplink = Endpoint { port: 1, ..relay };
    for (a, b) in [
        (a, switch),
        (b, Endpoint { port: 1, ..switch }),
        (relay, Endpoint { port: 2, ..switch }),
        (uplink, server),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (endpoint, address) in [
        (relay, clients(1)),
        (uplink, remote_lan(1)),
        (server, remote_lan(2)),
    ] {
        project
            .set_running_interface_ipv4(endpoint, HostIpv4::new(address, 24).ok())
            .unwrap();
    }
    let mut pools = RouterDhcp::default();
    for (name, network, gateway) in [
        ("clients", clients(0), clients(1)),
        ("server_lan", remote_lan(0), remote_lan(1)),
    ] {
        pools
            .set_pool(
                name,
                RouterSubnet {
                    network,
                    prefix: 24,
                    gateway: Some(gateway),
                    dns: None,
                    tftp_server: None,
                },
            )
            .unwrap();
    }
    pools.exclude(clients(1), clients(19)).unwrap();
    project.set_running_router_dhcp(server.node, pools).unwrap();
    project
        .set_running_dhcp_relay(relay, Relay::new(remote_lan(2)))
        .unwrap();
    for pc in [a, b] {
        project.set_running_dhcp_client(pc.node, true).unwrap();
    }
    if return_path {
        return_route(&mut project, server);
    }
    (project, [a, b], [relay, server])
}

pub fn reserve_first_client(project: &mut Project, client: Endpoint, server: Endpoint) {
    let mut pools = project.router_dhcp(server.node, false).unwrap().clone();
    pools
        .set_reservations(
            "clients",
            &[netlab_topology::DhcpReservation {
                client_mac: netlab_packet_core::virtual_mac_address(client.node).unwrap(),
                address: clients(20),
            }],
        )
        .unwrap();
    project.set_running_router_dhcp(server.node, pools).unwrap();
}
