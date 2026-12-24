//! Generate validated, disposable NetLab workspaces for native Stage 11 QA.
#[path = "support/router_trunk.rs"]
mod router_trunk;
#[path = "support/switch_gateways.rs"]
mod switch_gateways;

use netlab_packet_core::{TraceOutcome, project_echo, project_trace_route};
use netlab_topology::{
    Project, subinterface,
    vlan::{Allowed, Id, Port},
};
use router_trunk::{CLIENTS, GATEWAYS};
use std::{fs::OpenOptions, io::Cursor, net::Ipv4Addr, num::NonZeroU16, path::PathBuf};

type Result<T> = std::result::Result<T, String>;

fn checked<T>(value: std::result::Result<T, impl std::fmt::Debug>) -> Result<T> {
    value.map_err(|error| format!("{error:?}"))
}

fn verify(
    project: &Project,
    clients: [netlab_topology::NodeId; 2],
    addresses: [Ipv4Addr; 2],
    gateways: [Ipv4Addr; 2],
    reaches: bool,
) -> Result<()> {
    for (i, &from) in clients.iter().enumerate() {
        let target = addresses[1 - i];
        let report = checked(project_echo(project, from, target))?;
        if report.rtt.is_some() != reaches {
            return Err(format!("PC{} → {target}: reachability mismatch", i + 1));
        }
        if reaches {
            let hops = checked(project_trace_route(
                project,
                from,
                target,
                NonZeroU16::new(3).unwrap(),
            ))?;
            if !matches!(
                hops.as_slice(),
                [first, last] if first.outcome == TraceOutcome::ExpiredAt(gateways[i])
                    && matches!(last.outcome, TraceOutcome::Reached { address, .. } if address == target)
            ) {
                return Err(format!("PC{} → {target}: unexpected traceroute", i + 1));
            }
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let output = args
        .next()
        .map(PathBuf::from)
        .ok_or("Pass a new output directory.")?;
    if args.next().is_some() {
        return Err("Pass one new output directory.".into());
    }
    let lab = router_trunk::setup();
    let ready = &lab.project;
    let mut missing = ready.clone();
    let mut running = ready
        .subinterfaces(lab.router, false)
        .ok_or("router config missing")?
        .clone();
    let vid20 = Id::new(20).unwrap();
    running
        .remove(subinterface::Id {
            parent: 0,
            vlan: vid20,
        })
        .ok_or("VLAN 20 interface missing")?;
    checked(missing.set_running_subinterfaces(lab.router, running))?;
    let mut pruned = ready.clone();
    let mut ports = ready
        .switch_vlan(lab.switch, false)
        .ok_or("switch config missing")?
        .clone();
    ports.set_port(
        24,
        Port::Trunk {
            native: Id::DEFAULT,
            allowed: Allowed::Only([Id::new(10).unwrap()].into()),
        },
    );
    checked(pruned.set_running_switch_vlan(lab.switch, ports))?;
    let mls = switch_gateways::setup();
    let disabled = mls.disable_second();
    let mut disconnected = mls.project.clone();
    let node = mls.clients[1].node;
    let cable = disconnected
        .links()
        .find_map(|(id, link)| link.ends.iter().any(|port| port.node == node).then_some(id))
        .ok_or("PC2 cable missing")?;
    checked(disconnected.apply(netlab_topology::Command::Disconnect(cable)))?;
    let list = [
        ("vlan-gateways-ready", ready, true),
        ("vlan-gateway-20-missing", &missing, false),
        ("vlan-trunk-20-pruned", &pruned, false),
        ("l3-switch-vlans-ready", &mls.project, true),
        ("l3-switch-vlan20-disabled", &disabled, false),
        ("l3-switch-vlan20-disconnected", &disconnected, false),
    ];
    let mut validated = Vec::new();
    for (name, project, reaches) in list {
        let bytes = checked(netlab_project_format::write_to(
            Cursor::new(Vec::new()),
            project,
        ))?
        .into_inner();
        let reopened = checked(netlab_project_format::read_from(Cursor::new(&bytes)))?.project;
        if &reopened != project {
            return Err(format!("{name}: archive round-trip changed the workspace"));
        }
        if name.starts_with("l3-switch") {
            let client_ids = mls.clients.map(|c| c.node);
            let addresses = mls.clients.map(|c| c.address);
            let gateways = mls.clients.map(|c| c.gateway);
            verify(&reopened, client_ids, addresses, gateways, reaches)?;
            if name == "l3-switch-vlan20-disabled" {
                let mut restored = reopened.clone();
                checked(restored.restore_startup(mls.switch))?;
                verify(&restored, client_ids, addresses, gateways, true)?;
            }
        } else {
            verify(&reopened, lab.clients, CLIENTS, GATEWAYS, reaches)?;
        }
        validated.push((name, reaches, bytes));
    }
    checked(std::fs::create_dir(&output))?;
    for (name, reaches, bytes) in validated {
        let path = output.join(format!("{name}.cnl"));
        let mut file = checked(OpenOptions::new().write(true).create_new(true).open(&path))?;
        checked(std::io::Write::write_all(&mut file, &bytes))?;
        let expected = if reaches {
            "ping + two-hop trace"
        } else {
            "isolated"
        };
        println!(
            "{}: {expected} in both directions after reopen",
            path.display()
        );
    }
    Ok(())
}
