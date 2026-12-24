//! Reopen- and wire-verified virtual IPv6 fixtures for desktop QA.
#[path = "support/stage12_dhcpv6.rs"]
mod dhcpv6;

use netlab_packet_core::ipv6::{
    DirectError, ExchangeKind, bootstrap_slaac, routed_echo, routed_echo_with_slaac,
};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Applied, Command, Endpoint, NodeId, Position, Profile, Project,
    ipv6::{
        Address, AdvertisedPrefix, ConfiguredRoute, Discovery, HostGateway, Interface, Network,
        RouteTable,
    },
};
use std::{
    fs,
    io::{Cursor, Write},
    net::Ipv6Addr,
    num::NonZeroU8,
    path::PathBuf,
};

fn add(project: &mut Project, profile: Profile, name: &str, x: i32) -> NodeId {
    let Applied::NodeAdded(node) = project
        .apply(Command::Add {
            profile,
            name: name.into(),
            position: Position { x, y: 0 },
        })
        .unwrap()
    else {
        unreachable!("add returns a node");
    };
    node
}

fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
    project
        .apply(Command::Connect { a, b, cable: None })
        .unwrap();
}

fn configure(project: &mut Project, port: Endpoint, unicast: &str, local: &str) {
    let addr = |text: &str| Address::new(text.parse().unwrap(), 64).unwrap();
    project
        .set_running_interface_ipv6(port, Interface::new(Some(addr(unicast)), Some(addr(local))))
        .unwrap();
}

fn route(project: &mut Project, iface: Endpoint, network: &str, next_hop: &str) {
    let mut table = RouteTable::default();
    table
        .put(ConfiguredRoute {
            destination: Network::new(network.parse().unwrap(), 64).unwrap(),
            next_hop: next_hop.parse().unwrap(),
            port: Some(iface.port),
        })
        .unwrap();
    project.set_running_ipv6_routes(iface.node, table).unwrap();
}

fn append_slaac(files: &mut Vec<(&str, Vec<u8>, String)>) -> Result<(), String> {
    let mut project = Project::default();
    let at = |node, port| Endpoint { node, port };
    let client = at(add(&mut project, Profile::Computer, "PC-Auto", -205), 0);
    let router = add(&mut project, Profile::Router, "R1", 0);
    let server = at(add(&mut project, Profile::Computer, "PC-Static", 205), 0);
    connect(&mut project, client, at(router, 0));
    connect(&mut project, server, at(router, 1));
    configure(&mut project, at(router, 0), "2001:db8:1::1", "fe80::1");
    configure(&mut project, at(router, 1), "2001:db8:2::1", "fe80::2");
    configure(&mut project, server, "2001:db8:2::b", "fe80::b");
    project
        .set_running_ipv6_gateway(
            server.node,
            Some(HostGateway {
                port: server.port,
                next_hop: "fe80::2".parse().unwrap(),
            }),
        )
        .unwrap();
    project
        .set_running_ipv6_discovery(client, Some(Discovery::Automatic {}))
        .unwrap();
    for announce in [true, false] {
        let config = announce.then(|| Discovery::Advertise {
            router_lifetime_seconds: 4,
            prefix: Some(AdvertisedPrefix {
                network: Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
                on_link: true,
                autonomous: true,
                preferred_seconds: 4,
                valid_seconds: 8,
            }),
        });
        project
            .set_running_ipv6_discovery(at(router, 0), config)
            .unwrap();
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .map_err(|e| format!("{e:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|e| format!("{e:?}"))?
            .project;
        assert_eq!(project, reopened);
        let remote = "2001:db8:2::b".parse().unwrap();
        assert!(routed_echo(&reopened, client, remote, 32).is_err());
        let snap = bootstrap_slaac(&reopened, client, Tick(0)).map_err(|e| format!("{e:?}"))?;
        let now = snap.completed();
        let learned = snap.address_at(now);
        let summary = if announce {
            let ip = learned.ok_or("no learned IPv6 address")?.address();
            assert_eq!(
                snap.default_router_at(now),
                Some("fe80::1".parse().unwrap())
            );
            let expired = Tick(now.0 + 10 * (1_000_000 / MICROS_PER_TICK));
            let send = |from, destination, time, snapshots| {
                routed_echo_with_slaac(
                    &reopened,
                    from,
                    destination,
                    32,
                    NonZeroU8::new(64).unwrap(),
                    time,
                    snapshots,
                )
            };
            for (from, destination) in [(client, remote), (server, ip)] {
                assert!(send(from, destination, now, std::slice::from_ref(&snap)).is_ok());
                assert!(send(from, destination, expired, std::slice::from_ref(&snap)).is_err());
            }
            let refreshed =
                bootstrap_slaac(&reopened, client, expired).map_err(|e| format!("{e:?}"))?;
            let refreshed_time = refreshed.completed();
            assert_eq!(refreshed.address_at(refreshed_time), learned);
            assert!(send(client, remote, refreshed_time, &[refreshed]).is_ok());
            format!(
                "client {ip}, gateway fe80::1; both directions; expires after +10s; refresh restores"
            )
        } else {
            assert!(snap.discovery().routers.is_empty());
            assert!(learned.is_none());
            assert!(snap.default_router_at(now).is_none());
            format!(
                "link-local {} only; no advertisement, address or default router",
                snap.link_local().address()
            )
        };
        let name = if announce {
            "v6-slaac"
        } else {
            "v6-slaac-no-ra"
        };
        files.push((name, archive.into_inner(), summary));
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let output = args
        .next()
        .map(PathBuf::from)
        .ok_or("Pass a new output directory.")?;
    if args.next().is_some() {
        return Err("Pass one new output directory.".into());
    }
    let mut project = Project::default();
    let ep = |node, port| Endpoint { node, port };
    let a = ep(add(&mut project, Profile::Computer, "PC-A", -255), 0);
    let r1 = add(&mut project, Profile::Router, "R1", -85);
    let r2 = add(&mut project, Profile::Router, "R2", 85);
    let b = ep(add(&mut project, Profile::Computer, "PC-B", 255), 0);
    let first = "2001:db8:1::a";
    let last = "2001:db8:2::b";
    for (port, unicast, local) in [
        (a, first, "fe80::a"),
        (ep(r1, 0), "2001:db8:1::1", "fe80::1"),
        (ep(r1, 1), "2001:db8:100::1", "fe80::1"),
        (ep(r2, 1), "2001:db8:100::2", "fe80::2"),
        (ep(r2, 0), "2001:db8:2::1", "fe80::1"),
        (b, last, "fe80::b"),
    ] {
        configure(&mut project, port, unicast, local);
    }
    for (start, end) in [(a, ep(r1, 0)), (ep(r1, 1), ep(r2, 1)), (ep(r2, 0), b)] {
        connect(&mut project, start, end);
    }
    for pc in [a, b] {
        project
            .set_running_ipv6_gateway(
                pc.node,
                Some(HostGateway {
                    port: pc.port,
                    next_hop: "fe80::1".parse().unwrap(),
                }),
            )
            .unwrap();
    }
    route(&mut project, ep(r1, 1), "2001:db8:2::", "fe80::2");
    route(&mut project, ep(r2, 1), "2001:db8:1::", "fe80::1");
    let mut broken = project.clone();
    broken
        .set_running_ipv6_routes(r2, RouteTable::default())
        .unwrap();

    let mut switched = Project::default();
    let x = ep(add(&mut switched, Profile::Computer, "PC-A", -220), 0);
    let s = add(&mut switched, Profile::Switch, "SW1", 0);
    let y = ep(add(&mut switched, Profile::Computer, "PC-B", 220), 0);
    configure(&mut switched, x, "2001:db8:5::a", "fe80::a");
    configure(&mut switched, y, "2001:db8:5::b", "fe80::b");
    connect(&mut switched, x, ep(s, 0));
    connect(&mut switched, y, ep(s, 1));

    let mut files = Vec::new();
    for (id, model, left, right, left_ip, right_ip, success, echoes) in [
        ("v6-two-routers", project, a, b, first, last, true, 6),
        ("v6-missing-return", broken, a, b, first, last, false, 0),
        (
            "v6-switched",
            switched,
            x,
            y,
            "2001:db8:5::a",
            "2001:db8:5::b",
            true,
            4,
        ),
    ] {
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &model)
            .map_err(|error| format!("{error:?}"))?;
        let reopened = netlab_project_format::read_from(Cursor::new(archive.get_ref()))
            .map_err(|error| format!("{error:?}"))?
            .project;
        assert_eq!(model, reopened, "{id}");
        let mut results = Vec::new();
        for (from, destination) in [(left, right_ip), (right, left_ip)] {
            let ip = destination.parse::<Ipv6Addr>()?;
            let result = routed_echo(&reopened, from, ip, 32);
            if success {
                let report = result.map_err(|error| format!("{id}: {error:?}"))?;
                let count = report
                    .exchanges
                    .iter()
                    .filter(|event| {
                        matches!(
                            event.kind,
                            ExchangeKind::EchoRequest | ExchangeKind::EchoReply
                        )
                    })
                    .count();
                assert_eq!(count, echoes);
                results.push(format!("{} ticks", report.echo_rtt.0));
            } else {
                assert_eq!(result, Err(DirectError::NoEchoReply), "{id}");
                results.push("no reply".into());
            }
        }
        files.push((id, archive.into_inner(), results.join(" / ")));
    }

    append_slaac(&mut files)?;
    for (name, isolated) in [("v6-dhcp", false), ("v6-dhcp-isolated", true)] {
        let (archive, summary) = dhcpv6::checked_archive(isolated);
        files.push((name, archive, summary));
    }
    for (name, gateway) in [("v6-dhcp-routed", true), ("v6-dhcp-no-gateway", false)] {
        let (archive, summary) = dhcpv6::routed_archive(gateway);
        files.push((name, archive, summary));
    }
    let (archive, summary) = dhcpv6::renewal_archive();
    files.push(("v6-dhcp-renew", archive, summary));
    fs::create_dir(&output)?;
    for (id, bytes, summary) in files {
        let path = output.join(format!("{id}.cnl"));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?
            .write_all(&bytes)?;
        println!("{}: {summary}", path.display());
    }
    Ok(())
}
