//! Synthetic reproduction of the observed bob lab; no user credentials or PKT bytes.
//! All IPs are virtual, including the public-looking offline HTTP server.
use netlab_topology::{
    Applied, Command, CopperWiring, DhcpPool, Endpoint, EquipmentModel, HostIpv4, Medium, NodeId,
    Position, Profile, Project, http, wireless,
};
use std::net::Ipv4Addr;

pub const SSID: &str = "Synthetic lab";
pub const PASSWORD: &str = "synthetic-password";

pub fn build() -> (Project, [NodeId; 12]) {
    let mut project = Project::default();
    let mut add = |model: Option<EquipmentModel>, profile: Profile, name: &str, x, y| {
        let position = Position { x, y };
        let command = if let Some(model) = model {
            Command::AddModel {
                model,
                name: name.into(),
                position,
            }
        } else {
            Command::Add {
                profile,
                name: name.into(),
                position,
            }
        };
        let Applied::NodeAdded(id) = project.apply(command).unwrap() else {
            panic!("fixture device")
        };
        id
    };
    let router = add(
        Some(EquipmentModel::Router4331),
        Profile::Router,
        "Router0",
        440,
        150,
    );
    let switch = add(
        Some(EquipmentModel::Switch2960),
        Profile::Switch,
        "Switch0",
        440,
        310,
    );
    let internet_server = add(None, Profile::Server, "Server0", 440, 20);
    let local_server = add(None, Profile::Server, "Server1", 140, 280);
    let admin = add(
        Some(EquipmentModel::Laptop),
        Profile::Computer,
        "Admin",
        80,
        440,
    );
    let wired = [
        add(
            Some(EquipmentModel::Laptop),
            Profile::Computer,
            "Laptop1",
            260,
            440,
        ),
        add(
            Some(EquipmentModel::Laptop),
            Profile::Computer,
            "Laptop2",
            440,
            470,
        ),
        add(
            Some(EquipmentModel::Laptop),
            Profile::Computer,
            "Laptop3",
            610,
            440,
        ),
    ];
    let wireless_laptop = add(
        Some(EquipmentModel::Laptop),
        Profile::Computer,
        "Laptop4",
        790,
        440,
    );
    let phone = add(
        Some(EquipmentModel::Smartphone),
        Profile::Computer,
        "Smartphone0",
        960,
        440,
    );
    let console = add(
        Some(EquipmentModel::Laptop),
        Profile::Computer,
        "Laptop5",
        160,
        130,
    );
    let ap = add(
        Some(EquipmentModel::WirelessAccessPoint),
        Profile::Bridge,
        "AccessPoint0",
        810,
        290,
    );
    let end = |node, port| Endpoint { node, port };
    // Ports mirror the actual lab: switch Fa0/1–7, router GE0/0/0–1,
    // and a separate RS232 management cable with no data-plane path.
    for (port, device) in [
        local_server,
        admin,
        wired[0],
        wired[1],
        wired[2],
        router,
        ap,
    ]
    .into_iter()
    .enumerate()
    {
        project
            .apply(Command::Connect {
                a: end(switch, port as u16),
                b: end(device, 0),
                cable: Some(Medium::Copper),
            })
            .unwrap();
    }
    let Applied::LinkAdded(internet_link) = project
        .apply(Command::Connect {
            a: end(router, 1),
            b: end(internet_server, 0),
            cable: Some(Medium::Copper),
        })
        .unwrap()
    else {
        panic!()
    };
    project
        .apply(Command::SetCopperWiring {
            link: internet_link,
            wiring: CopperWiring::Crossover,
        })
        .unwrap();
    project
        .apply(Command::Connect {
            a: end(console, 1),
            b: end(router, 2),
            cable: Some(Medium::Console),
        })
        .unwrap();
    assert_eq!(
        project.node(console).unwrap().port(1).unwrap().name,
        "RS232"
    );
    let lan = |last| Ipv4Addr::new(192, 168, 44, last);
    let external = Ipv4Addr::new(8, 8, 8, 8);
    let exterior_gateway = Ipv4Addr::new(8, 8, 8, 1);
    for (port, ip, prefix) in [(0, lan(5), 24), (1, exterior_gateway, 8)] {
        project
            .set_running_interface_ipv4(end(router, port), Some(HostIpv4::new(ip, prefix).unwrap()))
            .unwrap();
        project.set_running_port(end(router, port), true).unwrap();
    }
    project
        .set_running_switch_interfaces(
            switch,
            netlab_topology::svi::Config::try_from(vec![netlab_topology::svi::Interface {
                vlan: netlab_topology::vlan::Id::DEFAULT,
                ipv4: HostIpv4::new(lan(55), 24).unwrap(),
                enabled: true,
            }])
            .unwrap(),
        )
        .unwrap();
    for (node, ip, prefix, gateway, dns) in [
        (local_server, lan(2), 24, lan(5), lan(2)),
        (admin, lan(4), 24, lan(5), lan(2)),
        (internet_server, external, 8, exterior_gateway, lan(2)),
    ] {
        project
            .set_running_host_ipv4(node, Some(HostIpv4::new(ip, prefix).unwrap()))
            .unwrap();
        project
            .set_running_host_gateway(node, Some(gateway))
            .unwrap();
        project.set_running_host_dns(node, Some(dns)).unwrap();
    }
    // .255 is broadcast, not a lease; .6 through .254 contains 249 slots.
    assert!(DhcpPool::new(lan(6), 24, 250, Some(lan(5)), Some(lan(2)), &[]).is_err());
    project
        .set_running_dhcp_pool(
            end(local_server, 0),
            Some(DhcpPool::new(lan(6), 24, 249, Some(lan(5)), Some(lan(2)), &[]).unwrap()),
        )
        .unwrap();
    let mut dns = netlab_topology::DnsConfig {
        enabled: true,
        ..Default::default()
    };
    for (name, address) in [
        ("google", external),
        ("r0", lan(5)),
        ("server0", lan(2)),
        ("sw0", lan(55)),
    ] {
        assert!(dns.zone.put(
            netlab_topology::DnsName::parse(name).unwrap(),
            netlab_topology::DnsRecord {
                address,
                ttl: 86_400
            }
        ));
    }
    project
        .set_running_dns_config(local_server, Some(dns))
        .unwrap();
    let mut site = http::Config {
        enabled: true,
        ..Default::default()
    };
    site.files
        .put(
            http::Path::parse("/index.html").unwrap(),
            "<h1>Offline lab website</h1>".into(),
        )
        .unwrap();
    project
        .set_running_http_config(internet_server, Some(site))
        .unwrap();
    let mut local_site = http::Config {
        enabled: true,
        ..Default::default()
    };
    local_site
        .files
        .put(
            http::Path::parse("/index.html").unwrap(),
            "<h1>Local lab server</h1>".into(),
        )
        .unwrap();
    project
        .set_running_http_config(local_server, Some(local_site))
        .unwrap();
    project
        .set_running_wireless(
            ap,
            Some(wireless::Config {
                role: wireless::Role::AccessPoint,
                network: wireless::NetworkName::new(SSID).unwrap(),
                lesson: wireless::Lesson::Wpa2,
                passphrase: wireless::Passphrase::new(PASSWORD),
                ipv4: None,
            }),
        )
        .unwrap();
    (
        project,
        [
            router,
            switch,
            internet_server,
            local_server,
            admin,
            wired[0],
            wired[1],
            wired[2],
            wireless_laptop,
            phone,
            console,
            ap,
        ],
    )
}
