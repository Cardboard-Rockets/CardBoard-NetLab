use super::{Endpoint, Error, ErrorKind, Project, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::ospf::Interface;
pub(super) use netlab_topology::ospf::{Mode, Version};
use std::{fmt::Write as _, num::NonZeroU16};

pub(super) fn configure(
    project: &mut Project,
    port: Endpoint,
    version: Version,
    mode: Option<Mode>,
    args: &[Token<'_>],
    column: usize,
) -> Result<(), Error> {
    if !project.permits_ospf(port) {
        return Err(Error::new(ErrorKind::UnsupportedInterface, column));
    }
    let settings = if let Some(mode) = mode {
        let [area, cost] = args else {
            return Err(Error::new(ErrorKind::IncompleteCommand, column));
        };
        let rejected =
            |token: &Token<'_>| Error::new(ErrorKind::ConfigurationRejected, token.column);
        let decimal = |token: &Token<'_>| token.text.bytes().all(|byte| byte.is_ascii_digit());
        let Some(area_number) = decimal(area).then(|| area.text.parse().ok()).flatten() else {
            return Err(rejected(area));
        };
        let Some(cost_number) = decimal(cost)
            .then(|| cost.text.parse::<NonZeroU16>().ok())
            .flatten()
        else {
            return Err(rejected(cost));
        };
        Some(Interface {
            mode,
            area: area_number,
            cost: cost_number,
        })
    } else {
        None
    };
    project
        .cli_set_running_ospf_interface(port, version, settings)
        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, column))
}

pub(super) fn write_port(output: &mut String, project: &Project, port: Endpoint, startup: bool) {
    for (family, version) in [("ip", Version::V2), ("ipv6", Version::V3)] {
        if let Some(settings) = project.ospf_interface(port, version, startup) {
            let mode = match settings.mode {
                Mode::Active => "active",
                Mode::Passive => "passive",
            };
            let _ = writeln!(
                output,
                " {family} ospf {mode} {} {}",
                settings.area, settings.cost
            );
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Table {
    Neighbor,
    Database,
    Route,
}

pub(super) fn show(
    out: &mut String,
    project: &Project,
    device: super::NodeId,
    version: Version,
    table: Table,
    view: super::OspfView<'_>,
) {
    use netlab_packet_core::ospf::{LsaPayload, NeighborState, NetworkPrefix};
    use std::{collections::BTreeSet, net::Ipv4Addr};

    let name = match version {
        Version::V2 => "OSPFv2",
        Version::V3 => "OSPFv3",
    };
    let session = match view {
        super::OspfView::Advancing => {
            let _ = writeln!(out, "Virtual {name} clock is advancing.");
            return;
        }
        super::OspfView::Ready(session) if session.version() == version => session,
        _ => {
            let _ = writeln!(out, "Virtual {name} clock has not started.");
            return;
        }
    };
    let _ = writeln!(out, "{name} tick {}", session.now().0);
    let initial_len = out.len();
    let empty = match table {
        Table::Neighbor => {
            for row in session.neighbors().filter(|row| row.at.node == device) {
                let interface = super::device_interface_name(project, device, row.at.port)
                    .unwrap_or("unknown interface");
                let state = match row.state {
                    NeighborState::Init => "Init",
                    NeighborState::TwoWay => "TwoWay",
                };
                let _ = writeln!(
                    out,
                    "{} {state} area {} via {}, {interface}, expires at tick {}",
                    Ipv4Addr::from(row.router.get()),
                    row.area,
                    row.source,
                    row.expires_at.0
                );
            }
            "No OSPF neighbors."
        }
        Table::Database => {
            if let Some((observer, node)) = project.ospf_router_id(device).zip(project.node(device))
            {
                let areas: BTreeSet<_> = super::interfaces(node.ports())
                    .filter_map(|(port, _)| {
                        project.ospf_interface(Endpoint { node: device, port }, version, false)
                    })
                    .map(|config| config.area)
                    .collect();
                for area in areas {
                    for row in session.observed_database().records(observer, area) {
                        let kind = match row.payload {
                            LsaPayload::V2Router(_) | LsaPayload::V3Router(_) => "Router-LSA",
                            LsaPayload::V3Prefix(_) => "Intra-Area-Prefix-LSA",
                        };
                        let _ = writeln!(
                            out,
                            "Area {area} {kind} origin {} via {} seq {:08x}, received at tick {}, expires at tick {}",
                            Ipv4Addr::from(row.origin.get()),
                            Ipv4Addr::from(row.sender.get()),
                            row.sequence,
                            row.received.0,
                            row.expires.0
                        );
                    }
                }
            }
            "No received OSPF advertisements."
        }
        Table::Route => {
            for row in session.routes(device) {
                let interface = super::device_interface_name(project, device, row.interface.port)
                    .unwrap_or("unknown interface");
                let (address, length) = match row.prefix {
                    NetworkPrefix::V4(network) => {
                        (std::net::IpAddr::from(network.address()), network.prefix())
                    }
                    NetworkPrefix::V6(network) => {
                        (std::net::IpAddr::from(network.address()), network.prefix())
                    }
                };
                let _ = writeln!(
                    out,
                    "O {address}/{length} cost {} via {}, {interface}, area {}",
                    row.cost, row.next_hop, row.area
                );
            }
            "No learned OSPF routes."
        }
    };
    if out.len() == initial_len {
        let _ = writeln!(out, "{empty}");
    }
}
