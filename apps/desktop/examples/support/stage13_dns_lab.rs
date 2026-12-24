use netlab_packet_core::{
    Host,
    dns::{Name, Record, RecordV6},
};
use netlab_topology::{
    Applied, Command, DhcpPool, DnsConfig, Endpoint, HostIpv4, Position, Profile, Project,
};
use std::net::Ipv4Addr;

pub const DUAL_NAME: &str = "lab.example";
pub const A_ONLY: &str = "legacy.example";
pub const DNS_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 30);

pub fn build(enabled: bool, return_path: bool, automatic: bool) -> (Project, [Host; 2]) {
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
    let dns = add(Profile::Server, "Names", 635);
    let hosts = [
        (
            pc,
            router,
            Ipv4Addr::new(192, 0, 2, 20),
            Ipv4Addr::new(192, 0, 2, 1),
        ),
        (
            dns,
            Endpoint { port: 1, ..router },
            DNS_ADDRESS,
            Ipv4Addr::new(198, 51, 100, 1),
        ),
    ]
    .map(|(port, hop, address, gateway)| {
        project
            .apply(Command::Connect {
                a: port,
                b: hop,
                cable: None,
            })
            .unwrap();
        project
            .set_running_interface_ipv4(hop, HostIpv4::new(gateway, 24).ok())
            .unwrap();
        if port == pc && automatic {
            project.set_running_dhcp_client(pc.node, true).unwrap();
            let pool =
                DhcpPool::new(address, 24, 2, Some(gateway), Some(DNS_ADDRESS), &[]).unwrap();
            project.set_running_dhcp_pool(router, Some(pool)).unwrap();
        } else {
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address, 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(
                    port.node,
                    (port != dns || return_path).then_some(gateway),
                )
                .unwrap();
        }
        Host {
            port,
            address,
            prefix: 24,
        }
    });
    let mut config = DnsConfig {
        enabled,
        ..Default::default()
    };
    for host in [DUAL_NAME, A_ONLY] {
        assert!(config.zone.put(
            Name::parse(host).unwrap(),
            Record {
                address: DNS_ADDRESS,
                ttl: 30
            }
        ));
    }
    for ip in ["2001:db8::8", "2001:db8::9"] {
        assert!(config.zone.insert_ipv6(
            Name::parse(DUAL_NAME).unwrap(),
            RecordV6 {
                address: ip.parse().unwrap(),
                ttl: 60
            }
        ));
    }
    project
        .set_running_dns_config(dns.node, Some(config))
        .unwrap();
    for node in [pc.node, router.node, dns.node] {
        project.copy_running_to_startup(node).unwrap();
    }
    (project, hosts)
}
