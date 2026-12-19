//! Reproducible, synthetic Stage 07 projects for native QA.
use netlab_packet_core::{TraceOutcome, project_echo, project_trace_route};
use netlab_topology::{
    Applied, Command, Endpoint, HostIpv4, NodeId, Position, Profile, Project,
    routing::{Network, Static},
};
use std::{fs::OpenOptions, net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

type Result<T> = std::result::Result<T, String>;

fn add(p: &mut Project, profile: Profile, name: String, x: i32) -> Result<NodeId> {
    match p.apply(Command::Add {
        profile,
        name,
        position: Position { x, y: 180 },
    }) {
        Ok(Applied::NodeAdded(id)) => Ok(id),
        other => Err(format!("could not add fixture node: {other:?}")),
    }
}

fn connect(p: &mut Project, a: Endpoint, b: Endpoint) -> Result<()> {
    p.apply(Command::Connect { a, b, cable: None })
        .map(drop)
        .map_err(|e| format!("{e:?}"))
}

fn port(node: NodeId, port: u16) -> Endpoint {
    Endpoint { node, port }
}
fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|e| format!("{e:?}"))
}
fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}
fn fixture(
    count: usize,
    masks: (u8, u8),
    fallback: bool,
) -> Result<(Project, [NodeId; 2], Vec<NodeId>)> {
    let mut p = Project::default();
    let left = add(&mut p, Profile::Computer, "PC0".into(), 120)?;
    let routers: Vec<_> = (0..count)
        .map(|n| {
            add(
                &mut p,
                Profile::Router,
                format!("R{n}"),
                245 + n as i32 * 125,
            )
        })
        .collect::<Result<_>>()?;
    let right = add(
        &mut p,
        Profile::Computer,
        "PC1".into(),
        245 + count as i32 * 125,
    )?;
    let head = routers[0];
    let tail = routers[count - 1];
    let config_host = |p: &mut Project, node, network, prefix| -> Result<()> {
        checked(p.set_running_host_ipv4(
            node,
            Some(checked(HostIpv4::new(ip(192, 168, network, 10), prefix))?),
        ))?;
        checked(p.set_running_host_gateway(node, Some(ip(192, 168, network, 1))))?;
        checked(p.copy_running_to_startup(node))
    };
    config_host(&mut p, left, 1, masks.0)?;
    config_host(&mut p, right, 2, masks.1)?;
    let config_router = |p: &mut Project, endpoint, address, prefix| {
        checked(
            p.set_running_interface_ipv4(endpoint, Some(checked(HostIpv4::new(address, prefix))?)),
        )
    };
    config_router(&mut p, port(head, 0), ip(192, 168, 1, 1), masks.0)?;
    config_router(&mut p, port(tail, 1), ip(192, 168, 2, 1), masks.1)?;
    connect(&mut p, port(left, 0), port(head, 0))?;
    connect(&mut p, port(tail, 1), port(right, 0))?;
    for (index, pair) in routers.windows(2).enumerate() {
        let a = port(pair[0], 1);
        let b = port(pair[1], 0);
        config_router(&mut p, a, ip(10, 0, index as u8, 1), 30)?;
        config_router(&mut p, b, ip(10, 0, index as u8, 2), 30)?;
        connect(&mut p, a, b)?;
    }
    for (i, &node) in routers.iter().enumerate() {
        let mut table = netlab_topology::routing::Table::default();
        let mut add = |network, prefix, next_hop| -> Result<()> {
            let destination = Network::new(network, prefix).ok_or("bad fixture CIDR")?;
            checked(table.put(Static {
                destination,
                next_hop,
            }))
        };
        if i > 0 {
            add(ip(192, 168, 1, 0), masks.0, ip(10, 0, (i - 1) as u8, 1))?;
        }
        if i + 1 < count {
            add(ip(192, 168, 2, 0), masks.1, ip(10, 0, i as u8, 2))?;
        }
        if fallback && i == 1 {
            // The broad route goes opposite the more-specific right LAN route.
            add(Ipv4Addr::UNSPECIFIED, 0, ip(10, 0, 0, 1))?;
        }
        checked(p.set_running_static_routes(node, table))?;
        checked(p.copy_running_to_startup(node))?;
    }
    Ok((p, [left, right], routers))
}

fn verify(p: &Project, pcs: [NodeId; 2], hops: usize) -> Result<()> {
    for (source, target) in [(pcs[0], ip(192, 168, 2, 10)), (pcs[1], ip(192, 168, 1, 10))] {
        let echo = checked(project_echo(p, source, target))?;
        let limit = NonZeroU16::new(8).unwrap();
        let trace = checked(project_trace_route(p, source, target, limit))?;
        if echo.rtt.is_none()
            || trace.len() != hops + 1
            || !trace[..hops]
                .iter()
                .all(|hop| matches!(hop.outcome, TraceOutcome::ExpiredAt(_)))
            || !matches!(trace[hops].outcome, TraceOutcome::Reached { .. })
        {
            return Err(format!("fixture failed: {trace:?}"));
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let dir = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("pass a new output directory")?;
    checked(std::fs::create_dir(&dir))?;
    for (name, count, masks, fallback) in [
        ("LAB-05A", 2, (24, 24), false),
        ("LAB-05B", 4, (24, 24), true),
        ("LAB-05C", 4, (26, 27), false),
    ] {
        let (p, pcs, routers) = fixture(count, masks, fallback)?;
        verify(&p, pcs, count)?;
        if fallback {
            let expected = [
                (ip(192, 168, 2, 10), 24, ip(10, 0, 1, 2)),
                (ip(198, 51, 100, 8), 0, ip(10, 0, 0, 1)),
            ];
            for (dest, prefix, next_hop) in expected {
                if !p.select_route(routers[1], dest).is_some_and(|route| {
                    route.destination.prefix() == prefix && route.next_hop == next_hop
                }) {
                    return Err(format!("default/specific choice failed for {dest}"));
                }
            }
        }
        if name == "LAB-05C" {
            let mut down = p.clone();
            checked(down.set_running_port(port(routers[1], 1), false))?;
            if checked(project_echo(&down, pcs[0], ip(192, 168, 2, 10)))?
                .rtt
                .is_some()
            {
                return Err("intermediate disabled port did not break forwarding".into());
            }
            checked(down.set_running_port(port(routers[1], 1), true))?;
            verify(&down, pcs, count)?;
        }
        let path = dir.join(format!("{name}.cnl"));
        let file = checked(OpenOptions::new().write(true).create_new(true).open(&path))?;
        checked(netlab_project_format::write_to(file, &p))?;
        println!(
            "{name}: {} routers, both directions, {}",
            count,
            path.display()
        );
    }
    Ok(())
}
