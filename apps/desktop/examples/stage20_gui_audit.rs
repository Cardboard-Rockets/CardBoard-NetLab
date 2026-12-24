//! Read-only audit fixture generator; no host traffic, no app state mutation.
use netlab_topology::{
    Applied, Command, DhcpPool, DnsConfig, DnsName, DnsRecord, Endpoint, HostIpv4, Position,
    Profile, Project, routing::Network,
};
use std::{net::Ipv4Addr, path::PathBuf};
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 20, 2, 20);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 20, 1, 10);
const NAME: &str = "services.netlab.test";
fn main() {
    let dest = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("pass new CNL destination"),
    );
    assert!(!dest.exists());
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 150 },
            })
            .unwrap()
        else {
            panic!()
        };
        id
    };
    let pc = add(Profile::Computer, "Audit-PC", 0);
    let r1 = add(Profile::Router, "Audit-R1", 210);
    let r2 = add(Profile::Router, "Audit-R2", 420);
    let server = add(Profile::Server, "Audit-Server", 630);
    let end = |node, port| Endpoint { node, port };
    for (a, b) in [
        (end(pc, 0), end(r1, 0)),
        (end(r1, 1), end(r2, 1)),
        (end(r2, 0), end(server, 0)),
    ] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (at, ip, prefix) in [
        (end(r1, 0), [10, 20, 1, 1], 24),
        (end(r2, 0), [10, 20, 2, 1], 24),
        (end(r1, 1), [10, 20, 3, 1], 30),
        (end(r2, 1), [10, 20, 3, 2], 30),
    ] {
        project
            .set_running_interface_ipv4(at, HostIpv4::new(ip.into(), prefix).ok())
            .unwrap();
    }
    project
        .set_running_host_ipv4(server, HostIpv4::new(SERVER, 24).ok())
        .unwrap();
    project
        .set_running_host_gateway(server, Some([10, 20, 2, 1].into()))
        .unwrap();
    project
        .set_running_dhcp_pool(
            end(r1, 0),
            Some(
                DhcpPool::new(
                    CLIENT,
                    24,
                    4,
                    Some([10, 20, 1, 1].into()),
                    Some(SERVER),
                    &[],
                )
                .unwrap(),
            ),
        )
        .unwrap();
    for router in [r1, r2] {
        project
            .set_running_rip_config(
                router,
                netlab_topology::rip::Config::new(
                    vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                    vec![0],
                ),
            )
            .unwrap();
    }
    let mut dns = DnsConfig {
        enabled: true,
        ..Default::default()
    };
    assert!(dns.zone.put(
        DnsName::parse(NAME).unwrap(),
        DnsRecord {
            address: SERVER,
            ttl: 60
        }
    ));
    project.set_running_dns_config(server, Some(dns)).unwrap();
    let mut http = netlab_topology::http::Config {
        enabled: true,
        ..Default::default()
    };
    http.files
        .put(
            netlab_topology::http::Path::parse("/index.html").unwrap(),
            "<h1>Service fixture</h1>".into(),
        )
        .unwrap();
    project.set_running_http_config(server, Some(http)).unwrap();
    project
        .set_running_ftp_config(
            server,
            Some({
                let mut c = netlab_topology::ftp::Config {
                    enabled: true,
                    allow_reader: true,
                    allow_writer: true,
                    ..Default::default()
                };
                c.files
                    .insert(
                        netlab_topology::ftp::FileName::parse("readme.txt").unwrap(),
                        b"GUI audit FTP file".to_vec(),
                    )
                    .unwrap();
                c
            }),
        )
        .unwrap();
    project
        .set_running_tftp_config(
            server,
            Some({
                let mut c = netlab_topology::tftp::Config {
                    enabled: true,
                    allow_writes: true,
                    ..Default::default()
                };
                c.files
                    .insert(
                        netlab_topology::tftp::FileName::parse("boot.txt").unwrap(),
                        b"GUI audit TFTP file".to_vec(),
                    )
                    .unwrap();
                c
            }),
        )
        .unwrap();
    project
        .set_running_mail_config(
            server,
            netlab_topology::mail::Config::new(true, true, ["a@mail.example", "b@mail.example"]),
        )
        .unwrap();
    project
        .set_running_ntp_config(server, netlab_topology::ntp::Config::new(true, -750))
        .unwrap();
    project
        .set_running_syslog_config(server, netlab_topology::syslog::Config::new(true, 4))
        .unwrap();
    project
        .set_running_snmp_config(
            server,
            Some(netlab_topology::snmp::Config { enabled: true }),
        )
        .unwrap();
    project
        .set_running_aaa_config(
            server,
            Some(netlab_topology::aaa::Config {
                network_enabled: true,
                administration_enabled: true,
            }),
        )
        .unwrap();
    project
        .set_running_remote_console(
            server,
            netlab_topology::remote_console::Config::new(
                0,
                netlab_topology::remote_console::Profile::EitherExercise,
                30,
            ),
        )
        .unwrap();
    project.set_running_dhcp_client(pc, true).unwrap();
    for node in [pc, r1, r2, server] {
        project.copy_running_to_startup(node).unwrap();
    }
    netlab_project_format::save(&dest, &project).unwrap();
    println!("Audit input fixture: {}", dest.display());
}
