use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile, Project,
    svi::{Config, Interface},
    vlan::{Id, Port, SwitchConfig},
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy)]
pub struct Client {
    pub node: NodeId,
    pub address: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

pub struct Lab {
    pub project: Project,
    pub switch: NodeId,
    pub clients: [Client; 2],
}

pub fn setup() -> Lab {
    let mut project = Project::default();
    let Applied::NodeAdded(switch) = project
        .apply(Command::AddModel {
            model: EquipmentModel::GenericL3Switch,
            name: "MLS1".into(),
            position: Position { x: 120, y: 120 },
        })
        .unwrap()
    else {
        panic!("expected virtual switch");
    };
    let mut vlan = SwitchConfig::default();
    let mut gateways = Config::default();
    let clients = [
        (0, "192.0.2.10", "192.0.2.1"),
        (1, "198.51.100.10", "198.51.100.1"),
    ]
    .map(|(port, ip, gw)| {
        let client_ip: Ipv4Addr = ip.parse().unwrap();
        let gateway: Ipv4Addr = gw.parse().unwrap();
        let id = Id::new((port + 1) * 10).unwrap();
        let Applied::NodeAdded(host) = project
            .apply(Command::Add {
                profile: Profile::Computer,
                name: format!("PC{}", port + 1),
                position: Position {
                    x: i32::from(port) * 150,
                    y: 0,
                },
            })
            .unwrap()
        else {
            panic!("expected virtual PC");
        };
        project
            .set_running_host_ipv4(host, Some(HostIpv4::new(client_ip, 24).unwrap()))
            .unwrap();
        project
            .set_running_host_gateway(host, Some(gateway))
            .unwrap();
        project
            .apply(Command::Connect {
                a: Endpoint {
                    node: host,
                    port: 0,
                },
                b: Endpoint { node: switch, port },
                cable: None,
            })
            .unwrap();
        vlan.registry_mut()
            .configure(id, format!("LAN{}", (port + 1) * 10))
            .unwrap();
        vlan.set_port(port, Port::Access { id });
        gateways
            .set(Interface {
                vlan: id,
                ipv4: HostIpv4::new(gateway, 24).unwrap(),
                enabled: true,
            })
            .unwrap();
        Client {
            node: host,
            address: client_ip,
            gateway,
        }
    });
    project.set_running_switch_vlan(switch, vlan).unwrap();
    project
        .set_running_switch_interfaces(switch, gateways)
        .unwrap();
    project.copy_running_to_startup(switch).unwrap();
    Lab {
        project,
        switch,
        clients,
    }
}

impl Lab {
    pub fn disable_second(&self) -> Project {
        let mut project = self.project.clone();
        let mut config = project
            .switch_interfaces(self.switch, false)
            .unwrap()
            .clone();
        let entry = config.get(Id::new(20).unwrap()).unwrap();
        config
            .set(Interface {
                enabled: false,
                ..entry
            })
            .unwrap();
        project
            .set_running_switch_interfaces(self.switch, config)
            .unwrap();
        project
    }
}
