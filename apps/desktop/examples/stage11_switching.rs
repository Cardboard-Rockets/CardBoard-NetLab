//! Produce synthetic offline archives for native STP and EtherChannel QA.
use netlab_packet_core::{
    aggregation::Session as BundleSession,
    project_echo,
    spanning_tree::{Phase, Role, Session as TreeSession},
};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Applied, Command, Endpoint, EquipmentModel, HostIpv4, LinkId, NodeId, Position, Profile,
    Project,
    aggregation::{Config as BundleConfig, Group, Id, Mode as BundleMode},
    spanning_tree::{Config as TreeConfig, Mode},
};
use std::{
    fs,
    io::{Cursor, Write},
    net::Ipv4Addr,
    path::PathBuf,
};

type Result<T> = std::result::Result<T, String>;

fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|error| format!("{error:?}"))
}

fn node(project: &mut Project, command: Command) -> Result<NodeId> {
    match checked(project.apply(command))? {
        Applied::NodeAdded(node) => Ok(node),
        _ => Err("expected node".into()),
    }
}

fn connect(project: &mut Project, a: Endpoint, b: Endpoint) -> Result<LinkId> {
    match checked(project.apply(Command::Connect { a, b, cable: None }))? {
        Applied::LinkAdded(id) => Ok(id),
        _ => Err("expected cable".into()),
    }
}

fn at(node: NodeId, port: u16) -> Endpoint {
    Endpoint { node, port }
}

fn seconds(value: u64) -> Tick {
    Tick(value * (1_000_000 / MICROS_PER_TICK))
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let output = args
        .next()
        .map(PathBuf::from)
        .ok_or("Pass a new directory.")?;
    if args.next().is_some() {
        return Err("Pass one new directory.".into());
    }
    let mut p = Project::default();
    let mut add_switch = |name: &str, x, y| {
        node(
            &mut p,
            Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: name.into(),
                position: Position { x, y },
            },
        )
    };
    let a = add_switch("Root-A", 330, 100)?;
    let b = add_switch("Peer-B", 110, 255)?;
    let c = add_switch("Peer-C", 550, 255)?;
    for switch in [a, b, c] {
        checked(p.set_running_spanning_tree(switch, Some(TreeConfig::new(Mode::Stp))))?;
    }
    let ab = connect(&mut p, at(a, 0), at(b, 0))?;
    let ac = connect(&mut p, at(a, 1), at(c, 0))?;
    let bc = connect(&mut p, at(b, 1), at(c, 1))?;
    let addresses = [Ipv4Addr::new(192, 0, 2, 20), Ipv4Addr::new(192, 0, 2, 21)];
    let mut pcs = Vec::new();
    for (i, switch) in [b, c].into_iter().enumerate() {
        let pc = node(
            &mut p,
            Command::Add {
                profile: Profile::Computer,
                name: format!("PC{}", i + 1),
                position: Position {
                    x: 110 + 440 * i as i32,
                    y: 440,
                },
            },
        )?;
        let ip = checked(HostIpv4::new(addresses[i], 24))?;
        checked(p.set_running_host_ipv4(pc, Some(ip)))?;
        connect(&mut p, at(pc, 0), at(switch, 2))?;
        pcs.push(pc);
    }
    let mut failover = p.clone();
    checked(failover.apply(Command::Disconnect(ac)))?;
    let mut bundle = p.clone();
    let spare = connect(&mut bundle, at(a, 3), at(b, 3))?;
    for (id, switch, mode) in [
        (1, a, BundleMode::LacpActive),
        (2, b, BundleMode::LacpPassive),
    ] {
        let mut cfg = BundleConfig::default();
        let id = Id::new(id).ok_or("invalid bundle ID")?;
        checked(cfg.set(checked(Group::new(id, mode, vec![0, 3]))?))?;
        checked(bundle.set_running_aggregation(switch, cfg))?;
    }
    let mut one_member = bundle.clone();
    checked(one_member.apply(Command::Disconnect(ab)))?;
    let mut both_down = one_member.clone();
    checked(both_down.apply(Command::Disconnect(spare)))?;
    let mut split = failover.clone();
    checked(split.apply(Command::Disconnect(bc)))?;
    let mut rapid_chain = failover.clone();
    for switch in [a, b, c] {
        checked(rapid_chain.set_running_spanning_tree(switch, Some(TreeConfig::new(Mode::Rstp))))?;
    }
    let mut rapid_split = rapid_chain.clone();
    checked(rapid_split.apply(Command::Disconnect(bc)))?;
    let mut pagp = bundle.clone();
    let mut pagp_passive = bundle.clone();
    for (project, first) in [
        (&mut pagp, BundleMode::PagpDesirable),
        (&mut pagp_passive, BundleMode::PagpAuto),
    ] {
        for (number, switch, mode) in [(1, a, first), (2, b, BundleMode::PagpAuto)] {
            let mut cfg = BundleConfig::default();
            let id = Id::new(number).ok_or("invalid bundle ID")?;
            checked(cfg.set(checked(Group::new(id, mode, vec![0, 3]))?))?;
            checked(project.set_running_aggregation(switch, cfg))?;
        }
    }
    let cases = [
        (
            "pagp-bundle",
            pagp,
            true,
            Some(Role::Alternate),
            Some([true, true]),
        ),
        (
            "pagp-no-initiator",
            pagp_passive,
            true,
            Some(Role::Designated),
            Some([false, false]),
        ),
        ("rstp-chain", rapid_chain, true, Some(Role::Root), None),
        ("rstp-chain-isolated", rapid_split, false, None, None),
        ("stp-triangle", p, true, Some(Role::Alternate), None),
        ("stp-root-link-down", failover, true, Some(Role::Root), None),
        ("stp-peer-isolated", split, false, None, None),
        (
            "lacp-bundle",
            bundle,
            true,
            Some(Role::Alternate),
            Some([true, true]),
        ),
        (
            "lacp-one-member",
            one_member,
            true,
            Some(Role::Alternate),
            Some([false, true]),
        ),
        (
            "lacp-no-members",
            both_down,
            true,
            Some(Role::Designated),
            Some([false, false]),
        ),
    ];
    let mut files = Vec::new();
    for (name, project, reachable, role, active) in cases {
        let bytes = checked(netlab_project_format::write_to(
            Cursor::new(Vec::new()),
            &project,
        ))?
        .into_inner();
        let reopened = checked(netlab_project_format::read_from(Cursor::new(&bytes)))?.project;
        let mut tree = checked(TreeSession::new(&reopened))?;
        checked(tree.advance(seconds(100)))?;
        let port = tree.port(at(c, 1));
        if project != reopened
            || port.map(|state| state.role) != role
            || port.map(|state| state.phase)
                != role.map(|role| {
                    if role == Role::Alternate {
                        Phase::Discarding
                    } else {
                        Phase::Forwarding
                    }
                })
        {
            return Err(format!("{name}: archive or bridge port mismatch: {port:?}"));
        }
        if let Some(expected) = active {
            let mut session = checked(BundleSession::new(&reopened))?;
            checked(session.advance(seconds(25)))?;
            if [0, 3].map(|port| session.active(at(a, port)).is_some()) != expected {
                return Err(format!("{name}: aggregation member mismatch"));
            }
        }
        for (i, pc) in pcs.iter().copied().enumerate() {
            if checked(project_echo(&reopened, pc, addresses[1 - i]))?
                .rtt
                .is_some()
                != reachable
            {
                return Err(format!("{name}: virtual echo mismatch"));
            }
        }
        files.push((name, bytes));
    }
    checked(fs::create_dir(&output))?;
    for (name, bytes) in files {
        let path = output.join(format!("{name}.cnl"));
        let mut file = checked(
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path),
        )?;
        checked(file.write_all(&bytes))?;
        println!("{name}: verified archive, bridge role, member state and echoes");
    }
    Ok(())
}
