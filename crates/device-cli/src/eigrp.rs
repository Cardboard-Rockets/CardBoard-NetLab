use super::{EigrpView, Endpoint, Error, ErrorKind, NodeId, Project, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::eigrp::Interface;
pub(super) use netlab_topology::eigrp::Mode;
use std::{fmt::Write as _, str::FromStr};

fn parse<T: FromStr>(token: &Token<'_>) -> Result<T, Error> {
    if !token.text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::new(ErrorKind::ConfigurationRejected, token.column));
    }
    token
        .text
        .parse()
        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, token.column))
}

pub(super) fn configure(
    project: &mut Project,
    port: Endpoint,
    mode: Option<Mode>,
    args: &[Token<'_>],
    column: usize,
) -> Result<(), Error> {
    if !project.permits_eigrp(port) {
        return Err(Error::new(ErrorKind::UnsupportedInterface, column));
    }
    let settings = if let Some(mode) = mode {
        let [asn, bandwidth, delay] = args else {
            return Err(Error::new(ErrorKind::IncompleteCommand, column));
        };
        Some(Interface {
            mode,
            asn: parse(asn)?,
            bandwidth_kbps: parse(bandwidth)?,
            delay_tens_us: parse(delay)?,
        })
    } else {
        None
    };
    project
        .cli_set_running_eigrp_interface(port, settings)
        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, column))
}

pub(super) fn write_port(out: &mut String, project: &Project, port: Endpoint, startup: bool) {
    if let Some(row) = project.eigrp_interface(port, startup) {
        let mode = match row.mode {
            Mode::Active => "active",
            Mode::Passive => "passive",
        };
        let _ = writeln!(
            out,
            " ip eigrp {mode} {} {} {}",
            row.asn, row.bandwidth_kbps, row.delay_tens_us
        );
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Table {
    Neighbors,
    Route,
}

pub(super) fn show(
    out: &mut String,
    project: &Project,
    device: NodeId,
    table: Table,
    view: EigrpView<'_>,
) {
    let session = match view {
        EigrpView::Advancing => {
            let _ = writeln!(out, "Virtual EIGRP clock is advancing.");
            return;
        }
        EigrpView::Ready(session) if session.matches_project(project) => session,
        _ => {
            let _ = writeln!(out, "Virtual EIGRP clock has not started.");
            return;
        }
    };
    let _ = writeln!(out, "EIGRP tick {}", session.now().0);
    let initial = out.len();
    let empty = match table {
        Table::Neighbors => {
            for row in session.neighbors().filter(|row| row.at.node == device) {
                let interface = super::device_interface_name(project, device, row.at.port)
                    .unwrap_or("unknown interface");
                let state = if session.mutually_discovered(row.at) {
                    "mutual"
                } else {
                    "one-way"
                };
                let _ = writeln!(
                    out,
                    "{} AS {} {state}, {interface}, expires at tick {}",
                    row.source, row.asn, row.expires_at.0
                );
            }
            "No EIGRP neighbors."
        }
        Table::Route => {
            for row in session.routes(device) {
                let interface = super::device_interface_name(project, device, row.interface.port)
                    .unwrap_or("unknown interface");
                let _ = writeln!(
                    out,
                    "D {}/{} metric {} via {}, {interface}, hops {}, MTU {}",
                    row.network.address(),
                    row.network.prefix(),
                    row.vector.distance(),
                    row.next_hop,
                    row.hops,
                    row.mtu
                );
            }
            "No learned EIGRP routes."
        }
    };
    if out.len() == initial {
        let _ = writeln!(out, "{empty}");
    }
}
