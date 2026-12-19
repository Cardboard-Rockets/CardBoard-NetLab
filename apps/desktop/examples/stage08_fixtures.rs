//! Reproducible, synthetic Stage 08 fixtures derived from synthetic Stage 07.
use netlab_packet_core::{TraceOutcome, rip};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Endpoint, NodeId, Profile, Project,
    rip::Config,
    routing::{Network, Table},
};
use std::io::Cursor;
use std::{fs::OpenOptions, net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

type Result<T> = std::result::Result<T, String>;
const LEFT: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
const RIGHT: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 10);
const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|error| format!("{error:?}"))
}

fn configure(
    mut project: Project,
    networks: &[Network],
) -> Result<(Project, [NodeId; 2], Vec<NodeId>)> {
    let routers: Vec<_> = project
        .nodes()
        .filter_map(|(id, node)| (node.profile == Profile::Router).then_some(id))
        .collect();
    let pcs: Vec<_> = project
        .nodes()
        .filter_map(|(id, node)| (node.profile == Profile::Computer).then_some(id))
        .collect();
    let pcs: [NodeId; 2] = pcs.try_into().map_err(|_| "expected two synthetic PCs")?;
    if routers.len() != 2 && routers.len() != 4 {
        return Err("expected two or four routers".to_owned());
    }
    for (index, &router) in routers.iter().enumerate() {
        checked(project.set_running_static_routes(router, Table::default()))?;
        let passive = if index == 0 {
            vec![0]
        } else if index == routers.len() - 1 {
            vec![1]
        } else {
            vec![]
        };
        checked(project.set_running_rip_config(router, Config::new(networks.to_vec(), passive)))?;
        checked(project.copy_running_to_startup(router))?;
    }
    Ok((project, pcs, routers))
}

fn verify(project: &Project, pcs: [NodeId; 2], routers: &[NodeId], mask: u8) -> Result<()> {
    for &router in routers {
        if project.static_routes(router, false).is_some()
            || project.static_routes(router, true).is_some()
        {
            return Err("static settings must not stand in for RIP".into());
        }
    }
    let test_target = Network::containing(RIGHT, mask).ok_or("bad fixture mask")?;
    let mut live = checked(rip::Session::new(project))?;
    let head = routers[0];
    if live.routes(head).count() != 0 || checked(live.echo(pcs[0], RIGHT))?.rtt.is_some() {
        return Err("traffic unexpectedly worked before convergence".into());
    }
    checked(live.advance(Tick(30 * SECOND)))?;
    if !live.routes(head).any(|(network, row)| {
        network == test_target
            && usize::from(row.metric) == routers.len()
            && row.next_hop == Ipv4Addr::new(10, 0, 0, 2)
    }) {
        return Err(format!(
            "missing exact advertised prefix/metric: {test_target:?}"
        ));
    }
    let paths = [(pcs[0], RIGHT), (pcs[1], LEFT)];
    for (source, target) in paths {
        let echo = checked(live.echo(source, target))?;
        let hops = checked(live.trace_route(source, target, NonZeroU16::new(8).unwrap()))?;
        if echo.rtt.is_none()
            || hops.len() != routers.len() + 1
            || !matches!(hops.last().map(|hop| hop.outcome), Some(TraceOutcome::Reached { address, .. }) if address == target)
        {
            return Err(format!("virtual ping or trace failed: {hops:?}"));
        }
    }
    let port = Endpoint {
        node: routers[routers.len() / 2 - 1],
        port: 1,
    };
    checked(live.set_port(port, false))?;
    checked(live.advance(Tick(40 * SECOND)))?;
    if checked(live.echo(pcs[0], RIGHT))?.rtt.is_some()
        || live
            .routes(head)
            .any(|(network, row)| network == test_target && row.metric < rip::UNREACHABLE)
    {
        return Err("route was not withdrawn after a transit failure".into());
    }
    // A poisoned candidate cannot live indefinitely after repeated updates.
    checked(live.advance(Tick(340 * SECOND)))?;
    if live.routes(head).any(|(network, _)| network == test_target) {
        return Err("withdrawn route was not garbage collected".into());
    }
    checked(live.set_port(port, true))?;
    checked(live.advance(Tick(375 * SECOND)))?;
    if checked(live.echo(pcs[0], RIGHT))?.rtt.is_none() {
        return Err("restored transit did not converge".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let source = args
        .next()
        .map(PathBuf::from)
        .ok_or("pass a synthetic Stage 07 directory")?;
    let target = args
        .next()
        .map(PathBuf::from)
        .ok_or("pass a new output directory")?;
    checked(std::fs::create_dir(&target))?;
    for (source_suffix, name, mask) in [
        ("A", "LAB-06A", 24),
        ("B", "LAB-06B", 24),
        ("C", "LAB-06C", 27),
    ] {
        let file = checked(std::fs::File::open(
            source.join(format!("LAB-05{source_suffix}.cnl")),
        ))?;
        let project = checked(netlab_project_format::read_from(file))?.project;
        let networks = [
            Network::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
            Network::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
        ];
        let (project, pcs, routers) = configure(project, &networks)?;
        verify(&project, pcs, &routers, mask)?;
        let bytes = checked(netlab_project_format::write_to(
            Cursor::new(Vec::new()),
            &project,
        ))?
        .into_inner();
        let reopened = checked(netlab_project_format::read_from(Cursor::new(&bytes)))?.project;
        if reopened != project {
            return Err("fixture archive changed saved settings".into());
        }
        verify(&reopened, pcs, &routers, mask)?;
        let path = target.join(format!("{name}.cnl"));
        let mut file = checked(OpenOptions::new().write(true).create_new(true).open(&path))?;
        checked(std::io::Write::write_all(&mut file, &bytes))?;
        println!(
            "{name}: {} routers, both directions, break/age/recover, after reopen: {}",
            routers.len(),
            path.display()
        );
    }
    Ok(())
}
