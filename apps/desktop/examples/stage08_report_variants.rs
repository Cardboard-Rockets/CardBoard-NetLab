//! Offline reconstructions of the visible portions of report 6, figures 26–29.
//! Prefix lengths and unshown addresses are fixture assumptions, not transcriptions.
use netlab_packet_core::{DhcpSession, TraceOutcome, rip};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Applied, Command, DhcpPool, Endpoint, EquipmentModel, HostIpv4, NodeId, Position, Profile,
    Project, rip::Config, routing::Network,
};
use std::{io::Cursor, net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

type Result<T> = std::result::Result<T, String>;
const SEC: u64 = 1_000_000 / MICROS_PER_TICK;

fn ck<T>(r: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    r.map_err(|e| format!("{e:?}"))
}
struct Variant {
    name: &'static str,
    devices: &'static [&'static str],
    // Pairs are from left to right, from one device's outward port to the next.
    addresses: &'static [[&'static str; 2]],
    forward: &'static [&'static str],
}
const VARIANTS: [Variant; 2] = [
    Variant {
        name: "LAB-06D-report-reconstruction",
        devices: &["PC10", "Router13", "Router14", "Router15", "PC11"],
        addresses: &[
            ["192.168.0.1", "192.168.0.5"],
            ["10.0.0.5", "10.0.0.10"],
            ["20.0.0.10", "20.0.0.15"],
            ["172.20.0.15", "172.20.0.1"],
        ],
        forward: &["192.168.0.5", "10.0.0.10", "20.0.0.15", "172.20.0.1"],
    },
    Variant {
        name: "LAB-06E-report-reconstruction",
        devices: &["PC12", "Router16", "Router17", "PC13"],
        addresses: &[
            ["10.0.0.1", "10.0.0.5"],
            ["20.0.0.5", "20.0.0.10"],
            ["30.0.0.10", "30.0.0.1"],
        ],
        forward: &["10.0.0.5", "20.0.0.10", "30.0.0.1"],
    },
];

const DHCP_A: Variant = Variant {
    name: "LAB-06A-dhcp-exclusions",
    devices: &["PC-DHCP", "R0", "R1", "PC-Static"],
    addresses: &[
        ["192.168.1.10", "192.168.1.1"],
        ["10.0.0.1", "10.0.0.2"],
        ["192.168.2.1", "192.168.2.10"],
    ],
    forward: &["192.168.1.1", "10.0.0.2", "192.168.2.10"],
};

fn fixture(v: &Variant) -> Result<(Project, Vec<NodeId>)> {
    let mut project = Project::default();
    let mut nodes = Vec::new();
    let end = v.devices.len() - 1;
    let addr = |i: usize, side: usize| ck(v.addresses[i][side].parse::<Ipv4Addr>());
    for (i, &name) in v.devices.iter().enumerate() {
        let position = Position {
            x: (i as i32) * 180,
            y: if end == 3 && (i == 0 || i == end) {
                120
            } else {
                0
            },
        };
        let command = if i == 0 || i == end {
            Command::Add {
                profile: Profile::Computer,
                name: name.into(),
                position,
            }
        } else {
            Command::AddModel {
                model: EquipmentModel::Router4331,
                name: name.into(),
                position,
            }
        };
        let Applied::NodeAdded(node) = ck(project.apply(command))? else {
            return Err("device not added".into());
        };
        nodes.push(node);
    }
    let ep = |i: usize, port| Endpoint {
        node: nodes[i],
        port,
    };
    for edge in 0..end {
        let a = ep(edge, if edge == 0 { 0 } else { 1 });
        let b = ep(edge + 1, 0);
        ck(project.apply(Command::Connect { a, b, cable: None }))?;
        for (i, endpoint) in [a, b].into_iter().enumerate() {
            let assigned = Some(ck(HostIpv4::new(addr(edge, i)?, 24))?);
            if endpoint.node == nodes[0] || endpoint.node == nodes[end] {
                ck(project.set_running_host_ipv4(endpoint.node, assigned))?;
                ck(project.set_running_host_gateway(endpoint.node, Some(addr(edge, 1 - i)?)))?;
            } else {
                ck(project.set_running_interface_ipv4(endpoint, assigned))?;
            }
        }
    }
    for (i, &router) in nodes.iter().enumerate().take(end).skip(1) {
        let local = [addr(i - 1, 1)?, addr(i, 0)?].map(|ip| Network::containing(ip, 24).unwrap());
        let passive = if i == 1 {
            vec![0]
        } else if i == end - 1 {
            vec![1]
        } else {
            vec![]
        };
        ck(project.set_running_rip_config(router, Config::new(local.to_vec(), passive)))?;
        ck(project.copy_running_to_startup(router))?;
    }
    Ok((project, nodes))
}

fn reopen(project: &Project) -> Result<(Vec<u8>, Project)> {
    let bytes = ck(netlab_project_format::write_to(
        Cursor::new(Vec::new()),
        project,
    ))?
    .into_inner();
    let reopened = ck(netlab_project_format::read_from(Cursor::new(&bytes)))?.project;
    assert_eq!(&reopened, project);
    Ok((bytes, reopened))
}

fn archive(v: &Variant) -> Result<Vec<u8>> {
    let (project, nodes) = fixture(v)?;
    let (bytes, reopened) = reopen(&project)?;
    let last = v.addresses.last().unwrap();
    verify(
        v,
        &reopened,
        &nodes,
        [ck(v.addresses[0][0].parse())?, ck(last[1].parse())?],
    )?;
    Ok(bytes)
}

fn archive_dhcp_exclusions() -> Result<Vec<u8>> {
    let (mut project, nodes) = fixture(&DHCP_A)?;
    let [client, left, right, peer] = nodes.try_into().map_err(|_| "expected four devices")?;
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    let pool_start = Ipv4Addr::new(192, 168, 1, 10);
    let available = Ipv4Addr::new(192, 168, 1, 12);
    let destination = Ipv4Addr::new(192, 168, 2, 10);
    let service = Endpoint {
        node: left,
        port: 0,
    };
    let client_port = Endpoint {
        node: client,
        port: 0,
    };
    let transit = Endpoint {
        node: left,
        port: 1,
    };
    let excluded = pool_start..=Ipv4Addr::new(192, 168, 1, 11);
    ck(project.set_running_host_ipv4(client, None))?;
    ck(project.set_running_host_gateway(client, None))?;
    ck(project.set_running_dhcp_client(client, true))?;
    ck(project.set_running_dhcp_pool(
        service,
        Some(ck(DhcpPool::new(
            pool_start,
            24,
            3,
            Some(gateway),
            None,
            std::slice::from_ref(&excluded),
        ))?),
    ))?;
    for node in [client, left] {
        ck(project.copy_running_to_startup(node))?;
    }
    let (bytes, p) = reopen(&project)?;

    for state in [false, true] {
        assert!(p.host_ipv4(client, state).is_none());
        assert!(p.host_gateway(client, state).is_none());
        assert!(
            p.dhcp_pool(service, state)
                .unwrap()
                .exclusions()
                .eq(std::iter::once(excluded.clone()))
        );
        assert!(
            [left, right]
                .into_iter()
                .all(|router| p.static_routes(router, state).is_none())
        );
    }
    let mut dhcp = ck(DhcpSession::configured(&p, service))?;
    assert!(dhcp.address(client_port).is_none());
    let lease = ck(dhcp.acquire(client_port, 42))?.address.unwrap();
    assert_eq!(lease.lease.address, available);
    assert_eq!(lease.router, Some(gateway));

    let mut live = ck(rip::Session::new(&p))?;
    let reach = |live: &mut rip::Session, expected| -> Result<()> {
        let clock = live.time();
        let routes: Vec<_> = live.routes(left).collect();
        for (src, dst) in [(client, destination), (peer, available)] {
            let mut probe = ck(live.start_echo(src, dst, Some(&dhcp)))?;
            assert_eq!(probe.now(), Tick(0));
            assert!(!probe.is_complete());
            for _ in 0..1_024 {
                if probe.is_complete() {
                    break;
                }
                assert!(probe.step());
            }
            assert!(probe.is_complete());
            assert_eq!(probe.view().rtt.is_some(), expected);
            assert_eq!(
                ck(live.echo_with_dhcp(src, dst, Some(&dhcp)))?
                    .rtt
                    .is_some(),
                expected
            );
        }
        assert_eq!(live.time(), clock);
        assert!(live.routes(left).eq(routes));
        Ok(())
    };
    reach(&mut live, false)?;
    ck(live.advance(Tick(30 * SEC)))?;
    reach(&mut live, true)?;
    let hops = ck(live.trace_with_dhcp(
        client,
        destination,
        NonZeroU16::new(4).unwrap(),
        Some(&dhcp),
    ))?;
    assert_eq!(hops.len(), 3);
    assert!(
        matches!(hops.last().unwrap().outcome, TraceOutcome::Reached { address, .. } if address == destination)
    );
    ck(live.set_port(transit, false))?;
    ck(live.advance(Tick(60 * SEC)))?;
    reach(&mut live, false)?;
    ck(live.set_port(transit, true))?;
    ck(live.advance(Tick(90 * SEC)))?;
    reach(&mut live, true)?;
    assert_eq!(dhcp.address(client_port).unwrap(), lease);
    Ok(bytes)
}

fn verify(v: &Variant, p: &Project, nodes: &[NodeId], addresses: [Ipv4Addr; 2]) -> Result<()> {
    for &router in &nodes[1..nodes.len() - 1] {
        assert!(p.static_routes(router, false).is_none());
        assert!(p.static_routes(router, true).is_none());
    }
    let mut sim = ck(rip::Session::new(p))?;
    let first = nodes[0];
    let last = *nodes.last().unwrap();
    let paths = [(first, addresses[1]), (last, addresses[0])];
    let last_router = nodes[nodes.len() - 2];
    let edge_routes = [
        (nodes[1], Network::containing(addresses[1], 24).unwrap()),
        (last_router, Network::containing(addresses[0], 24).unwrap()),
    ];
    let verify_routes = |sim: &rip::Session, reachable| {
        for (router, prefix) in edge_routes {
            assert_eq!(
                sim.routes(router)
                    .any(|(net, row)| net == prefix && row.metric < rip::UNREACHABLE),
                reachable,
                "{}: unexpected learned prefix {prefix:?} on {router:?}",
                v.name,
            );
        }
    };
    verify_routes(&sim, false);
    for (pc, target) in paths {
        assert!(ck(sim.echo(pc, target))?.rtt.is_none());
    }
    ck(sim.advance(Tick(30 * SEC)))?;
    verify_routes(&sim, true);
    for (pc, target) in paths {
        assert!(ck(sim.echo(pc, target))?.rtt.is_some());
    }
    let observed: Vec<_> = ck(sim.trace_route(first, addresses[1], NonZeroU16::new(8).unwrap()))?
        .into_iter()
        .map(|hop| match hop.outcome {
            TraceOutcome::ExpiredAt(a) | TraceOutcome::Reached { address: a, .. } => Some(a),
            TraceOutcome::NoResponse => None,
        })
        .collect();
    let expected = v
        .forward
        .iter()
        .map(|s| Some(s.parse::<Ipv4Addr>().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(expected, observed);
    let trunk = Endpoint {
        node: nodes[1],
        port: 1,
    };
    ck(sim.set_port(trunk, false))?;
    ck(sim.advance(Tick(250 * SEC)))?;
    verify_routes(&sim, false);
    for (pc, target) in paths {
        assert!(ck(sim.echo(pc, target))?.rtt.is_none());
    }
    ck(sim.set_port(trunk, true))?;
    ck(sim.advance(Tick(285 * SEC)))?;
    verify_routes(&sim, true);
    for (pc, target) in paths {
        assert!(ck(sim.echo(pc, target))?.rtt.is_some());
    }
    Ok(())
}

fn main() -> Result<()> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("supply a new output directory")?,
    );
    ck(std::fs::create_dir(&dir))?;
    for v in VARIANTS {
        let file = dir.join(format!("{}.cnl", v.name));
        ck(std::fs::write(&file, archive(&v)?))?;
        println!(
            "{}: trace {:?}; bidirectional ping and transit failure/recovery passed",
            file.display(),
            v.forward
        );
    }
    let dhcp_file = dir.join(format!("{}.cnl", DHCP_A.name));
    ck(std::fs::write(&dhcp_file, archive_dhcp_exclusions()?))?;
    println!(
        "{}: DHCP excludes .10–.11; bidirectional RIPv2 outage/recovery passed",
        dhcp_file.display()
    );
    Ok(())
}

#[test]
fn dhcp_exclusions_persist_and_rip_forwards_leased_client() -> Result<()> {
    assert_eq!(archive_dhcp_exclusions()?, archive_dhcp_exclusions()?);
    Ok(())
}

#[test]
fn report_paths_match_the_visible_hops_after_reopen() -> Result<()> {
    for v in VARIANTS {
        assert_eq!(archive(&v)?, archive(&v)?);
    }
    Ok(())
}
