//! Offline PERF-07 rehearsal and low-duty, wall-clock headless sampler.
#[path = "support/stage13_dns_lab.rs"]
mod lab;

use netlab_packet_core::{DhcpSession, dns, http, project_echo};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, Position, Profile, Project,
    http::{Config, Path},
};
use std::{
    io::Cursor,
    net::Ipv4Addr,
    path::PathBuf,
    time::{Duration, Instant},
};

const CYCLES: u32 = 32;
const PAGE: &str = "<h1>NetLab rehearsal</h1>";

fn add(project: &mut Project, profile: Profile, name: String, x: i32) -> Endpoint {
    let Applied::NodeAdded(node) = project
        .apply(Command::Add {
            profile,
            name,
            position: Position { x, y: 380 },
        })
        .unwrap()
    else {
        unreachable!()
    };
    Endpoint { node, port: 0 }
}

fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
    project
        .apply(Command::Connect { a, b, cable: None })
        .unwrap();
}

fn archive(project: &Project, checkpoint: Option<&std::path::Path>) -> Project {
    if let Some(path) = checkpoint {
        netlab_project_format::save(path, project).unwrap();
        let reopened = netlab_project_format::open(path).unwrap().project;
        assert_eq!(project, &reopened);
        return reopened;
    }
    let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), project)
        .unwrap()
        .into_inner();
    let reopened = netlab_project_format::read_from(Cursor::new(bytes))
        .unwrap()
        .project;
    assert_eq!(project, &reopened);
    reopened
}

// Grow a tree of switch branches without loops. Background endpoints are
// link-only, except the last peer, which makes the far branch observable.
fn add_access_tree(project: &mut Project, service_switch: Endpoint, extra: usize) -> Endpoint {
    assert!(extra >= 2);
    let mut uplinks = (10..26)
        .map(|port| Endpoint {
            port,
            ..service_switch
        })
        .collect::<std::collections::VecDeque<_>>();
    let mut remaining = extra;
    let mut last_peer = None;
    while remaining >= 2 {
        let parent = uplinks.pop_front().unwrap();
        let Applied::NodeAdded(node) = project
            .apply(Command::AddModel {
                model: netlab_topology::EquipmentModel::Switch2960,
                name: format!("Access {}", extra - remaining + 1),
                position: Position { x: 760, y: 120 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        let switch = Endpoint { node, port: 0 };
        connect(project, parent, switch);
        remaining -= 1;
        let peers = remaining.min(23);
        for port in 1..=u16::try_from(peers).unwrap() {
            let client = add(
                project,
                Profile::Computer,
                format!("Access peer {}", extra - remaining + 1),
                840,
            );
            connect(project, Endpoint { port, ..switch }, client);
            last_peer = Some(client);
            remaining -= 1;
        }
        uplinks.extend((24..26).map(|port| Endpoint { port, ..switch }));
    }
    if remaining == 1 {
        let peer = add(project, Profile::Computer, "Last access peer".into(), 840);
        connect(project, uplinks.pop_front().unwrap(), peer);
        last_peer = Some(peer);
    }
    let peer = last_peer.unwrap();
    project
        .set_running_host_ipv4(
            peer.node,
            HostIpv4::new(Ipv4Addr::new(198, 51, 100, 70), 24).ok(),
        )
        .unwrap();
    peer
}

fn rehearsal(cycles: u32, checkpoint: Option<&std::path::Path>, nodes: usize) {
    let start = Instant::now();
    let (mut project, hosts) = lab::build(true, true, true);
    let [client, server] = hosts.map(|row| row.port);
    let router = project
        .nodes()
        .map(|(node, _)| Endpoint { node, port: 0 })
        .find(|port| project.dhcp_pool(*port, false).is_some())
        .unwrap();
    let uplink = Endpoint { port: 1, ..router };
    let direct = project
        .links()
        .find(|(_, cable)| cable.ends.contains(&uplink))
        .unwrap()
        .0;
    project.apply(Command::Disconnect(direct)).unwrap();
    let Applied::NodeAdded(switch) = project
        .apply(Command::AddModel {
            model: netlab_topology::EquipmentModel::Switch2960,
            name: "Service switch".into(),
            position: Position { x: 600, y: 380 },
        })
        .unwrap()
    else {
        unreachable!()
    };
    let switch = Endpoint {
        node: switch,
        port: 0,
    };
    connect(&mut project, uplink, switch);
    connect(&mut project, server, Endpoint { port: 1, ..switch });
    let peers = (2..10u16)
        .map(|port| {
            let peer = add(
                &mut project,
                Profile::Computer,
                format!("Peer {port}"),
                60 * i32::from(port),
            );
            connect(&mut project, peer, Endpoint { port, ..switch });
            let address = Ipv4Addr::new(198, 51, 100, 40 + u8::try_from(port).unwrap());
            project
                .set_running_host_ipv4(peer.node, HostIpv4::new(address, 24).ok())
                .unwrap();
            peer
        })
        .collect::<Vec<_>>();
    let far_peer = (nodes > 12).then(|| add_access_tree(&mut project, switch, nodes - 12));
    assert_eq!(project.nodes().count(), nodes);
    assert_eq!(project.links().count(), nodes - 1);
    let mut web = Config {
        enabled: true,
        ..Default::default()
    };
    web.files
        .put(Path::parse("/index.html").unwrap(), PAGE.into())
        .unwrap();
    project
        .set_running_http_config(server.node, Some(web))
        .unwrap();
    let url = http::Url::parse(lab::DUAL_NAME).unwrap();
    let verify = |project: &Project, transaction, routed| {
        assert!(project.host_ipv4(client.node, false).is_none());
        let mut session = DhcpSession::configured(project, router).unwrap();
        let lease = session
            .acquire(client, transaction)
            .unwrap()
            .address
            .unwrap();
        assert_eq!(lease.lease.address, hosts[0].address);
        assert_eq!(lease.dns, Some(lab::DNS_ADDRESS));
        assert_eq!(
            session
                .echo(client, lab::DNS_ADDRESS)
                .unwrap()
                .rtt
                .is_some(),
            routed
        );
        let visit = session.browse(client, &url);
        if routed {
            assert!(matches!(visit.dns.unwrap().outcome,
                dns::Outcome::Address(record) if record.address == lab::DNS_ADDRESS));
            let page = visit.result.unwrap();
            assert_eq!(page.status, 200);
            assert_eq!(page.body, PAGE);
        } else {
            assert!(visit.result.is_err());
            assert!(visit.tcp.is_none());
        }
    };
    let setup = start.elapsed();
    let verify_access = |project: &Project, cycle: u32| {
        let peer = far_peer.unwrap_or(peers[cycle as usize % peers.len()]);
        assert!(
            project_echo(project, peer.node, lab::DNS_ADDRESS)
                .unwrap()
                .rtt
                .is_some()
        );
    };
    for cycle in 0..cycles {
        project = archive(&project, checkpoint);
        verify(&project, cycle * 3 + 1, true);
        project.set_running_port(uplink, false).unwrap();
        project = archive(&project, checkpoint);
        verify(&project, cycle * 3 + 2, false);
        verify_access(&project, cycle);
        project.set_running_port(uplink, true).unwrap();
        project = archive(&project, checkpoint);
        verify(&project, cycle * 3 + 3, true);
        if far_peer.is_some() {
            verify_access(&project, cycle);
        }
    }
    eprintln!(
        "{nodes} nodes; setup={setup:?}; {cycles} failure/repair cycles; {} CNL reopen and DHCP/DNS/HTTP/ping rounds in {:?}",
        cycles * 3,
        start.elapsed() - setup
    );
}

#[test]
fn routed_services_repeat_after_saved_outage_and_repair() {
    rehearsal(CYCLES, None, 12);
}

#[test]
fn segmented_tree_retains_local_access_through_uplink_failure() {
    rehearsal(1, None, 100);
}

const MAX_SECONDS: u64 = 24 * 60 * 60;
const INTERVAL: Duration = Duration::from_secs(10);
const MAX_GAP: Duration = Duration::from_secs(30);

fn sampled(seconds: u64, directory: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    if !(30..=MAX_SECONDS).contains(&seconds) {
        return Err("duration must be from 30 through 86400 seconds".into());
    }
    // Never open or replace a user-supplied project; reserve a fresh directory.
    std::fs::create_dir(&directory)?;
    let checkpoint = directory.join("scratch.cnl");
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let mut previous = start;
    let mut samples = 0u32;
    loop {
        let now = Instant::now();
        if now.duration_since(previous) > MAX_GAP {
            return Err("sample gap exceeded thirty seconds; run is incomplete".into());
        }
        if samples > 0 && now >= deadline {
            break;
        }
        previous = now;
        rehearsal(1, Some(&checkpoint), 12);
        samples += 1;
        eprintln!(
            "sample={samples} elapsed_ms={}",
            start.elapsed().as_millis()
        );
        std::thread::sleep(
            (previous + INTERVAL)
                .min(deadline)
                .saturating_duration_since(Instant::now()),
        );
    }
    eprintln!(
        "completed samples={samples} elapsed_ms={}",
        start.elapsed().as_millis()
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [] => {
            rehearsal(CYCLES, None, 12);
            Ok(())
        }
        [mode, seconds, dir] if mode == "--sample" => sampled(
            seconds.to_str().ok_or("invalid duration")?.parse()?,
            PathBuf::from(dir),
        ),
        [mode, nodes, dir] if mode == "--segmented" => {
            let nodes = nodes.to_str().ok_or("invalid node count")?.parse()?;
            if !matches!(nodes, 100 | 1000) {
                return Err("segmented node count must be 100 or 1000".into());
            }
            let directory = PathBuf::from(dir);
            std::fs::create_dir(&directory)?;
            rehearsal(1, Some(&directory.join("scratch.cnl")), nodes);
            Ok(())
        }
        _ => Err("usage: stage18_rehearsal [--sample <seconds> | --segmented <100|1000>] <new directory>".into()),
    }
}
