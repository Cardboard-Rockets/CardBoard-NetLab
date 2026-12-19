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

#[test]
fn routed_vlan_transit_carries_ripv2_and_preserves_isolation() -> Result<()> {
    use netlab_topology::{
        Applied, Command, HostIpv4, Position,
        vlan::{Allowed, Id, Port, SwitchConfig},
    };

    let mut project = Project::default();
    let mut add = |profile, name: &str| match checked(project.apply(Command::Add {
        profile,
        name: name.into(),
        position: Position { x: 0, y: 0 },
    }))? {
        Applied::NodeAdded(id) => Ok::<NodeId, String>(id),
        _ => Err("expected added device".into()),
    };
    let routers = [add(Profile::Router, "R0")?, add(Profile::Router, "R1")?];
    let switches = [add(Profile::Switch, "SW0")?, add(Profile::Switch, "SW1")?];
    let pcs = [
        add(Profile::Computer, "PC0")?,
        add(Profile::Computer, "PC1")?,
    ];
    let end = |node, port| Endpoint { node, port };
    let transit = checked(Id::try_from(9))?;
    let trunk = Port::Trunk {
        native: Id::DEFAULT,
        allowed: Allowed::Only([transit].into()),
    };
    let mut config = SwitchConfig::default();
    checked(config.registry_mut().configure(transit, "TRANSIT".into()))?;
    config.set_port(0, trunk);
    config.set_port(1, Port::Access { id: transit });
    for i in 0..2 {
        let gateway = Ipv4Addr::new(192, 168, (i + 1) as u8, 1);
        let host = Ipv4Addr::new(192, 168, (i + 1) as u8, 10);
        let router = routers[i];
        let pc = pcs[i];
        let switch = switches[i];
        checked(project.set_running_host_ipv4(pc, Some(checked(HostIpv4::new(host, 24))?)))?;
        checked(project.set_running_host_gateway(pc, Some(gateway)))?;
        for (port, addr, prefix) in [
            (0, gateway, 24),
            (1, Ipv4Addr::new(10, 0, 0, (i + 1) as u8), 30),
        ] {
            checked(project.set_running_interface_ipv4(
                end(router, port),
                Some(checked(HostIpv4::new(addr, prefix))?),
            ))?;
        }
        checked(project.set_running_rip_config(
            router,
            Config::new(
                vec![
                    Network::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
                    Network::containing(gateway, 24).unwrap(),
                ],
                vec![0],
            ),
        ))?;
        checked(project.set_running_switch_vlan(switch, config.clone()))?;
        for (a, b) in [
            (end(pc, 0), end(router, 0)),
            (end(router, 1), end(switch, 1)),
        ] {
            checked(project.apply(Command::Connect { a, b, cable: None }))?;
        }
    }
    let [a, b] = switches.map(|switch| end(switch, 0));
    checked(project.apply(Command::Connect { a, b, cable: None }))?;
    let check = |project: &Project, reachable| -> Result<()> {
        let mut live = checked(rip::Session::new(project))?;
        checked(live.advance(Tick(30 * SECOND)))?;
        for (i, dst) in [RIGHT, LEFT].into_iter().enumerate() {
            if checked(live.echo(pcs[i], dst))?.rtt.is_some() != reachable
                || live
                    .routes(routers[i])
                    .any(|(net, _)| net == Network::containing(dst, 24).unwrap())
                    != reachable
            {
                return Err(
                    "RIPv2 route learning or end-to-end traffic disagrees with VLAN policy".into(),
                );
            }
        }
        Ok(())
    };
    check(&project, true)?;
    let saved = checked(netlab_project_format::write_to(
        Cursor::new(Vec::new()),
        &project,
    ))?
    .into_inner();
    let mut reopened = checked(netlab_project_format::read_from(Cursor::new(saved)))?.project;
    assert_eq!(project, reopened);
    check(&reopened, true)?;
    config.set_port(
        0,
        Port::Trunk {
            native: Id::DEFAULT,
            allowed: Allowed::Only(Default::default()),
        },
    );
    checked(reopened.set_running_switch_vlan(switches[1], config))?;
    check(&reopened, false)
}
