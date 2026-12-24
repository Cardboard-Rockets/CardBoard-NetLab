//! Generate and verify cold, isolated NAT and zone-firewall training archives.
use netlab_packet_core::{Action, DhcpSession, Drop, dns, http, project_echo};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project, RouterDhcp, RouterSubnet,
    firewall::{self, Action as RuleAction, Member, Protocol, Rule, Zone},
    nat::{Config, Dynamic, Mapping},
    routing::{Network, Static, Table},
};
use std::{
    fs,
    io::{Cursor, Write},
    net::Ipv4Addr,
    num::NonZeroU16,
    path::PathBuf,
};

const LAN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 0);
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EDGE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const SERVICE_GW: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const SERVICE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
const ALIAS: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 42);
const NAME: &str = "nat-lab.example";
const CANONICAL: &str = "records.nat-lab.example";
const PAGE: &str = "<h1>NetLab NAT</h1><p>Virtual DNS and HTTP are reachable.</p>";

fn lab() -> (Project, Endpoint, Endpoint, Endpoint) {
    let mut project = Project::default();
    let mut add = |profile, name: &str, x| {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 120 },
            })
            .unwrap()
        else {
            unreachable!("add returns a node")
        };
        Endpoint { node, port: 0 }
    };
    let pc = add(Profile::Computer, "PC-Inside", 70);
    let edge = add(Profile::Router, "R-NAT", 230);
    let peer = add(Profile::Router, "R-Outside", 390);
    let server = add(Profile::Server, "DNS and HTTP", 550);
    let uplink = Endpoint { port: 1, ..edge };
    let outside_lan = Endpoint { port: 1, ..peer };
    for (a, b) in [(pc, edge), (uplink, peer), (outside_lan, server)] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    for (end, ip, bits) in [
        (edge, GATEWAY, 24),
        (uplink, EDGE, 30),
        (peer, PEER, 30),
        (outside_lan, SERVICE_GW, 24),
    ] {
        project
            .set_running_interface_ipv4(end, Some(HostIpv4::new(ip, bits).unwrap()))
            .unwrap();
    }
    project
        .set_running_host_ipv4(server.node, Some(HostIpv4::new(SERVICE, 24).unwrap()))
        .unwrap();
    project
        .set_running_host_gateway(server.node, Some(SERVICE_GW))
        .unwrap();
    project.set_running_dhcp_client(pc.node, true).unwrap();
    let mut dhcp = RouterDhcp::default();
    dhcp.set_pool(
        "inside",
        RouterSubnet {
            network: LAN,
            prefix: 24,
            gateway: Some(GATEWAY),
            dns: Some(SERVICE),
            tftp_server: None,
        },
    )
    .unwrap();
    dhcp.exclude(GATEWAY, Ipv4Addr::new(192, 0, 2, 19)).unwrap();
    project.set_running_router_dhcp(edge.node, dhcp).unwrap();
    project
        .set_running_static_routes(edge.node, route(SERVICE, 24, PEER))
        .unwrap();
    let mut zone = dns::Zone::default();
    assert!(zone.put(
        dns::Name::parse(CANONICAL).unwrap(),
        dns::Record {
            address: SERVICE,
            ttl: 90
        }
    ));
    assert!(zone.put_alias(
        dns::Name::parse(NAME).unwrap(),
        dns::AliasRecord {
            target: dns::Name::parse(CANONICAL).unwrap(),
            ttl: 45
        }
    ));
    project
        .set_running_dns_config(
            server.node,
            Some(netlab_topology::DnsConfig {
                enabled: true,
                zone,
            }),
        )
        .unwrap();
    let mut web = netlab_topology::http::Config {
        enabled: true,
        ..Default::default()
    };
    web.files
        .put(
            netlab_topology::http::Path::parse("/index.html").unwrap(),
            PAGE.into(),
        )
        .unwrap();
    project
        .set_running_http_config(server.node, Some(web))
        .unwrap();
    for end in [pc, server] {
        project.copy_running_to_startup(end.node).unwrap();
    }
    (project, pc, edge, peer)
}

fn route(ip: Ipv4Addr, bits: u8, next_hop: Ipv4Addr) -> Table {
    let mut table = Table::default();
    table
        .put(Static {
            destination: Network::containing(ip, bits).unwrap(),
            next_hop,
        })
        .unwrap();
    table
}

fn verify(
    project: &Project,
    pc: Endpoint,
    edge: Endpoint,
    peer: Endpoint,
    return_path: bool,
    pat: bool,
) {
    let mut session = DhcpSession::configured(project, edge).unwrap();
    assert_eq!(
        session
            .acquire(pc, 21)
            .unwrap()
            .address
            .unwrap()
            .lease
            .address,
        CLIENT
    );
    let visit = session.browse(pc, &http::Url::parse("http://nat-lab.example/").unwrap());
    let dns = visit.dns.unwrap();
    let query = dns.query.received.unwrap();
    assert_eq!(query.from.0, ALIAS);
    assert_eq!(query.from.1.get() == 4000, pat);
    assert_eq!(dns.query.nat_hits[&edge.node].outbound, 1);
    let reply = dns.reply.unwrap();
    if return_path {
        assert!(matches!(dns.outcome, dns::Outcome::Address(record) if record.address == SERVICE));
        assert_eq!(dns.cache_ttl, Some(45));
        assert_eq!(reply.nat_hits[&edge.node].inbound, 1);
        let tcp = visit.tcp.unwrap();
        assert!(tcp.nat_hits[&edge.node].outbound > 0 && tcp.nat_hits[&edge.node].inbound > 0);
        let page = visit.result.unwrap();
        assert_eq!(page.status, 200);
        assert_eq!(page.body, PAGE);
    } else {
        assert_eq!(visit.result, Err(http::Failure::DnsTimeout));
        assert!(visit.tcp.is_none());
        assert!(reply.trace.iter().any(|row| matches!(row.action, Action::Dropped { at, reason: Drop::NoRoute } if at.node == peer.node)));
        assert!(!reply.nat_hits.contains_key(&edge.node));
    }
}

fn archives() -> Vec<(&'static str, Vec<u8>)> {
    let (base, pc, edge, peer) = lab();
    let network = Network::new(LAN, 24).unwrap();
    let pool = Dynamic::Pool {
        source: network,
        addresses: vec![ALIAS],
    };
    let pat = Dynamic::Pat {
        source: network,
        address: ALIAS,
        first_port: NonZeroU16::new(4000).unwrap(),
        last_port: NonZeroU16::new(4001).unwrap(),
    };
    [
        ("nat-static.cnl", None, true),
        ("nat-pool.cnl", Some(pool), true),
        ("nat-pat.cnl", Some(pat.clone()), true),
        ("nat-no-return.cnl", Some(pat), false),
    ]
    .into_iter()
    .map(|(name, dynamic, return_path)| {
        let mut project = base.clone();
        let is_pat = matches!(dynamic, Some(Dynamic::Pat { .. }));
        let mappings = if dynamic.is_none() {
            vec![Mapping {
                inside: CLIENT,
                translated: ALIAS,
            }]
        } else {
            Vec::new()
        };
        let policy = Config::new(vec![0], vec![1], mappings, dynamic).unwrap();
        project
            .set_running_nat(edge.node, Some(policy.clone()))
            .unwrap();
        if return_path {
            project
                .set_running_static_routes(peer.node, route(ALIAS, 32, EDGE))
                .unwrap();
        }
        for end in [edge, peer] {
            project.copy_running_to_startup(end.node).unwrap();
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let mut reopened = netlab_project_format::read_from(Cursor::new(&bytes))
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.nat(edge.node, true), Some(&policy));
        verify(&reopened, pc, edge, peer, return_path, is_pat);
        reopened.set_running_nat(edge.node, None).unwrap();
        assert!(reopened.nat(edge.node, false).is_none());
        reopened.restore_startup(edge.node).unwrap();
        assert_eq!(reopened.nat(edge.node, false), Some(&policy));
        verify(&reopened, pc, edge, peer, return_path, is_pat);
        (name, bytes)
    })
    .collect()
}

fn zones(reverse_drop: Option<Protocol>) -> firewall::Config {
    let inside = Zone::try_from(1).unwrap();
    let outside = Zone::try_from(2).unwrap();
    let mut rules: Vec<_> = [Protocol::Echo, Protocol::Udp, Protocol::Tcp]
        .into_iter()
        .map(|protocol| Rule {
            from: inside,
            to: outside,
            protocol,
            action: RuleAction::Inspect,
        })
        .collect();
    if let Some(protocol) = reverse_drop {
        rules.push(Rule {
            from: outside,
            to: inside,
            protocol,
            action: RuleAction::Drop,
        });
    }
    firewall::Config::new(
        vec![
            Member {
                port: 0,
                zone: inside,
            },
            Member {
                port: 1,
                zone: outside,
            },
        ],
        rules,
    )
    .unwrap()
}

fn echo_fixture(
    project: &Project,
    pc: Endpoint,
    edge: Endpoint,
    server: Endpoint,
    reply_expected: bool,
) {
    let inside = project_echo(project, pc.node, SERVICE).unwrap();
    assert_eq!(inside.rtt.is_some(), reply_expected);
    let outside = project_echo(project, server.node, CLIENT).unwrap();
    assert!(outside.rtt.is_none());
    let transit = Endpoint { port: 1, ..edge };
    let denied = |row: &netlab_packet_core::Entry| {
        matches!(row.action, Action::Dropped {
        at, reason: Drop::FirewallDenied,
    } if at == transit)
    };
    assert!(outside.trace.iter().any(denied));
    assert_eq!(inside.trace.iter().any(denied), !reply_expected);
}

fn firewall_archives() -> Vec<(&'static str, Vec<u8>)> {
    let (base, pc, edge, peer) = lab();
    let (server, _) = base
        .nodes()
        .find(|(_, node)| node.profile == Profile::Server)
        .unwrap();
    let server = Endpoint {
        node: server,
        port: 0,
    };
    let baseline = zones(None);
    [
        ("firewall-ping.cnl", false, None),
        ("firewall-ping-blocked.cnl", false, Some(Protocol::Echo)),
        ("firewall-web-pat.cnl", true, None),
        ("firewall-web-dns-blocked.cnl", true, Some(Protocol::Udp)),
    ]
    .into_iter()
    .map(|(name, pat, reverse_drop)| {
        let mut project = base.clone();
        if pat {
            project
                .set_running_nat(
                    edge.node,
                    Some(
                        Config::new(
                            vec![0],
                            vec![1],
                            Vec::new(),
                            Some(Dynamic::Pat {
                                source: Network::new(LAN, 24).unwrap(),
                                address: ALIAS,
                                first_port: NonZeroU16::new(4000).unwrap(),
                                last_port: NonZeroU16::new(4001).unwrap(),
                            }),
                        )
                        .unwrap(),
                    ),
                )
                .unwrap();
        } else {
            project.set_running_dhcp_client(pc.node, false).unwrap();
            project
                .set_running_host_ipv4(pc.node, Some(HostIpv4::new(CLIENT, 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(pc.node, Some(GATEWAY))
                .unwrap();
        }
        project
            .set_running_static_routes(
                peer.node,
                route(
                    if pat { ALIAS } else { CLIENT },
                    if pat { 32 } else { 24 },
                    EDGE,
                ),
            )
            .unwrap();
        project
            .set_running_firewall(edge.node, Some(baseline.clone()))
            .unwrap();
        for end in [pc, edge, peer] {
            project.copy_running_to_startup(end.node).unwrap();
        }

        let applied = zones(reverse_drop);
        project
            .set_running_firewall(edge.node, Some(applied.clone()))
            .unwrap();
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let mut reopened = netlab_project_format::read_from(Cursor::new(&bytes))
            .unwrap()
            .project;
        assert_eq!(reopened, project);
        assert_eq!(reopened.firewall(edge.node, false), Some(&applied));
        assert_eq!(reopened.firewall(edge.node, true), Some(&baseline));
        if pat {
            if reverse_drop.is_none() {
                verify(&reopened, pc, edge, peer, true, true);
            } else {
                let mut session = DhcpSession::configured(&reopened, edge).unwrap();
                assert_eq!(
                    session
                        .acquire(pc, 21)
                        .unwrap()
                        .address
                        .unwrap()
                        .lease
                        .address,
                    CLIENT
                );
                let visit =
                    session.browse(pc, &http::Url::parse(&format!("http://{NAME}/")).unwrap());
                assert_eq!(visit.result, Err(http::Failure::DnsTimeout));
                assert!(visit.tcp.is_none());
                let dns = visit.dns.unwrap();
                assert_eq!(dns.query.received.unwrap().from.0, ALIAS);
                let reply = dns.reply.unwrap();
                assert!(!reply.nat_hits.contains_key(&edge.node));
                assert!(
                    reply
                        .trace
                        .iter()
                        .any(|row| matches!(row.action, Action::Dropped {
                    at, reason: Drop::FirewallDenied,
                } if at == (Endpoint { port: 1, ..edge })))
                );
            }
        } else {
            echo_fixture(&reopened, pc, edge, server, reverse_drop.is_none());
        }
        reopened.restore_startup(edge.node).unwrap();
        assert_eq!(reopened.firewall(edge.node, false), Some(&baseline));
        if pat {
            verify(&reopened, pc, edge, peer, true, true);
        } else {
            echo_fixture(&reopened, pc, edge, server, true);
        }
        (name, bytes)
    })
    .collect()
}

fn switch_dhcp_archives() -> Vec<(&'static str, Vec<u8>)> {
    use netlab_topology::{
        DhcpPool, DnsConfig,
        dhcp_snooping::{Config, VlanPolicy},
        vlan::Id,
    };
    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const LEASE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const URL: &str = "leases-lab.example";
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
    let pc = add(Profile::Computer, "PC-Lease", 100, 170);
    let switch = add(Profile::Switch, "SW-Leases", 290, 170);
    let server = add(Profile::Server, "Lab Services", 480, 170);
    let server_port = Endpoint { port: 1, ..switch };
    for (a, b) in [(pc, switch), (server, server_port)] {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }
    project.set_running_dhcp_client(pc.node, true).unwrap();
    project
        .set_running_host_ipv4(server.node, Some(HostIpv4::new(IP, 24).unwrap()))
        .unwrap();
    project
        .set_running_dhcp_pool(
            server,
            Some(DhcpPool::new(LEASE, 24, 4, None, Some(IP), &[]).unwrap()),
        )
        .unwrap();
    let mut dns = dns::Zone::default();
    assert!(dns.put(
        dns::Name::parse(URL).unwrap(),
        dns::Record {
            address: IP,
            ttl: 30
        }
    ));
    project
        .set_running_dns_config(
            server.node,
            Some(DnsConfig {
                enabled: true,
                zone: dns,
            }),
        )
        .unwrap();
    let mut web = netlab_topology::http::Config {
        enabled: true,
        ..Default::default()
    };
    let home = netlab_topology::http::Path::parse("/index.html").unwrap();
    web.files
        .put(
            home,
            "<h1>CardBoard NetLab</h1><p>Confirmed lease, DNS and HTTP.</p>".into(),
        )
        .unwrap();
    project
        .set_running_http_config(server.node, Some(web))
        .unwrap();
    let policy = |port| {
        Some(
            Config::new(vec![VlanPolicy {
                vlan: Id::DEFAULT,
                trusted: vec![port],
                check_arp: true,
            }])
            .unwrap(),
        )
    };
    project
        .set_running_dhcp_snooping(switch.node, policy(server_port.port))
        .unwrap();
    project.copy_running_to_startup(switch.node).unwrap();

    let check = |project: &Project| {
        let mut dhcp = DhcpSession::configured(project, server).unwrap();
        assert_eq!(dhcp.switch_leases().count(), 0);
        let report = dhcp.acquire(pc, 1).unwrap();
        assert_eq!(report.address.unwrap().lease.address, LEASE);
        let row = dhcp.switch_leases().next().unwrap();
        assert_eq!(
            (row.client_port, row.server_port, row.vlan),
            (switch, server_port, Id::DEFAULT)
        );
        assert!(dhcp.echo(pc, IP).unwrap().rtt.is_some());
        let visit = dhcp.browse(pc, &http::Url::parse(URL).unwrap());
        assert!(visit.dns.unwrap().query.received.is_some());
        assert_eq!(visit.result.unwrap().status, 200);
        assert!(dhcp.release(pc, 2).unwrap().released);
        assert_eq!(dhcp.switch_leases().count(), 0);
    };
    [("switch-dhcp.cnl", false), ("switch-dhcp-wrong-port.cnl", true)].into_iter().map(|(name, broken)| {
        let mut design = project.clone();
        if broken {
            design.set_running_dhcp_snooping(switch.node, policy(switch.port)).unwrap();
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &design).unwrap().into_inner();
        let mut reopened = netlab_project_format::read_from(Cursor::new(&bytes)).unwrap().project;
        if broken {
            {
                let mut dhcp = DhcpSession::configured(&reopened, server).unwrap();
                let denied = dhcp.acquire(pc, 1).unwrap();
                assert!(denied.address.is_none());
                assert!(denied.trace.iter().any(|entry| matches!(
                    entry.action, Action::Dropped { at, reason: Drop::DhcpUntrustedServerPort } if at == server_port
                )));
                assert_eq!(dhcp.switch_leases().count(), 0);
            }
            reopened.restore_startup(switch.node).unwrap();
        }
        check(&reopened);
        (name, bytes)
    }).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let output = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    let fixtures = archives()
        .into_iter()
        .chain(firewall_archives())
        .chain(switch_dhcp_archives());
    fs::create_dir(&output)?;
    for (name, bytes) in fixtures {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(output.join(name))?
            .write_all(&bytes)?;
        println!("Verified {name}: cold reopen, virtual traffic and startup");
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn nat_archives_reopen_and_restore_startup() {
    assert_eq!(archives().len(), 4);
}

#[cfg(test)]
#[test]
fn firewall_archives_reopen_and_restore_startup() {
    assert_eq!(firewall_archives().len(), 4);
}

#[cfg(test)]
#[test]
fn dhcp_switch_archives_reopen_and_restore_startup() {
    assert_eq!(switch_dhcp_archives().len(), 2);
}
