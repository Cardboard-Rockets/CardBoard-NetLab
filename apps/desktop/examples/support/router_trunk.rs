use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile, Project,
    subinterface,
    vlan::{Allowed, Id, Port, SwitchConfig},
};
use std::net::Ipv4Addr;

pub const CLIENTS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(198, 51, 100, 20),
];
pub const GATEWAYS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 1)];

fn node(project: &mut Project, command: Command) -> NodeId {
    let Applied::NodeAdded(id) = project.apply(command).unwrap() else {
        panic!("expected virtual device");
    };
    id
}

pub struct Lab {
    pub project: Project,
    pub clients: [NodeId; 2],
    pub router: NodeId,
    pub switch: NodeId,
}

pub fn setup() -> Lab {
    let mut project = Project::default();
    let router = node(
        &mut project,
        Command::AddModel {
            model: EquipmentModel::Router4331,
            name: "R1".into(),
            position: Position { x: 350, y: 120 },
        },
    );
    let switch = node(
        &mut project,
        Command::AddModel {
            model: EquipmentModel::Switch2960,
            name: "SW1".into(),
            position: Position { x: 350, y: 280 },
        },
    );
    let clients: [NodeId; 2] = std::array::from_fn(|i| {
        node(
            &mut project,
            Command::Add {
                profile: Profile::Computer,
                name: format!("PC{}", i + 1),
                position: Position {
                    x: 220 + 260 * i as i32,
                    y: 440,
                },
            },
        )
    });
    let endpoint = |node, port| Endpoint { node, port };
    let parent = endpoint(router, 0);
    project
        .apply(Command::Connect {
            a: parent,
            b: endpoint(switch, 24),
            cable: None,
        })
        .unwrap();
    let mut switch_config = SwitchConfig::default();
    let mut router_config = subinterface::Config::default();
    let vlans = [10, 20].map(|vid| Id::new(vid).unwrap());
    for (i, &client) in clients.iter().enumerate() {
        let port = i as u16;
        project
            .apply(Command::Connect {
                a: endpoint(client, 0),
                b: endpoint(switch, port),
                cable: None,
            })
            .unwrap();
        let host = HostIpv4::new(CLIENTS[i], 24).unwrap();
        project.set_running_host_ipv4(client, Some(host)).unwrap();
        project
            .set_running_host_gateway(client, Some(GATEWAYS[i]))
            .unwrap();
        switch_config
            .registry_mut()
            .configure(vlans[i], format!("LAN{}", i + 1))
            .unwrap();
        switch_config.set_port(port, Port::Access { id: vlans[i] });
        router_config
            .set(subinterface::Interface {
                id: subinterface::Id {
                    parent: parent.port,
                    vlan: vlans[i],
                },
                ipv4: HostIpv4::new(GATEWAYS[i], 24).unwrap(),
            })
            .unwrap();
    }
    let trunk = |native| Port::Trunk {
        native,
        allowed: Allowed::Only(vlans.into()),
    };
    switch_config.set_port(24, trunk(Id::DEFAULT));
    project
        .set_running_switch_vlan(switch, switch_config.clone())
        .unwrap();
    project
        .set_running_subinterfaces(router, router_config.clone())
        .unwrap();
    project.copy_running_to_startup(router).unwrap();
    Lab {
        project,
        clients,
        router,
        switch,
    }
}
