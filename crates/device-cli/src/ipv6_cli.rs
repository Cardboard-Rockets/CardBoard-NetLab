//! IOS-like IPv6 configuration and actual packet-backed router diagnostics.
use super::{
    Error, ErrorKind, Mode, Op, Reply, RuntimeView, Session, Token, device_interface_name,
    resolve_interface,
};
use crate::settings::SettingEditor as _;
use netlab_packet_core::ipv6::{DirectError, HostObservations, IcmpError};
use netlab_topology::{Endpoint, NodeId, Project, ipv6};
use std::{fmt::Write as _, net::Ipv6Addr, num::NonZeroU8};

impl Op {
    pub(super) fn is_ipv6_config(self) -> bool {
        matches!(
            self,
            Self::Ipv6Address | Self::ClearIpv6Address | Self::Ipv6Route(_) | Self::Ipv6Routing
        )
    }
}
fn prefix(token: Token<'_>) -> Result<(Ipv6Addr, u8), Error> {
    let rejected = || Error::new(ErrorKind::ConfigurationRejected, token.column);
    let (addr, len) = token.text.split_once('/').ok_or_else(rejected)?;
    Ok((
        addr.parse().map_err(|_| rejected())?,
        len.parse().map_err(|_| rejected())?,
    ))
}

impl Session {
    pub(super) fn execute_ipv6_config(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
    ) -> Result<Reply, Error> {
        let rejected = || {
            Error::new(
                ErrorKind::ConfigurationRejected,
                args.first().map_or(1, |a| a.column),
            )
        };
        match op {
            Op::Ipv6Routing => {
                return Ok(Reply {
                    output:
                        "IPv6 forwarding is enabled automatically on configured virtual routers.\n"
                            .into(),
                });
            }
            Op::Ipv6Address | Op::ClearIpv6Address => {
                let Mode::Interface(port) = self.mode else {
                    return Err(rejected());
                };
                let at = Endpoint { node: device, port };
                let cfg = project.interface_ipv6(at, false);
                let mut global = cfg.and_then(ipv6::Interface::unicast);
                let mut link = cfg.and_then(ipv6::Interface::link_local);
                if let Some(token) = args.first() {
                    let (addr, len) = prefix(*token)?;
                    let value = ipv6::Address::new(addr, len).ok_or_else(rejected)?;
                    let setter = if addr.is_unicast_link_local() {
                        &mut link
                    } else {
                        &mut global
                    };
                    if op == Op::Ipv6Address {
                        *setter = Some(value);
                    } else if *setter == Some(value) {
                        *setter = None;
                    } else {
                        return Err(rejected());
                    }
                } else {
                    global = None;
                    link = None;
                }
                project
                    .cli_set_running_interface_ipv6(at, ipv6::Interface::new(global, link))
                    .map_err(|_| rejected())?;
            }
            Op::Ipv6Route(add) => {
                let (addr, len) = prefix(args[0])?;
                let destination = ipv6::Network::new(addr, len).ok_or_else(rejected)?;
                let (port, hop) = if args.len() == 3 {
                    let ports = project.node(device).ok_or_else(rejected)?.ports();
                    (
                        Some(resolve_interface(ports, args[1].text).ok_or_else(rejected)?),
                        args[2],
                    )
                } else {
                    (None, args[1])
                };
                let next_hop = hop.text.parse().map_err(|_| rejected())?;
                let mut table = project
                    .ipv6_routes(device, false)
                    .cloned()
                    .unwrap_or_default();
                if add {
                    table
                        .put(ipv6::ConfiguredRoute {
                            destination,
                            next_hop,
                            port,
                        })
                        .map_err(|_| rejected())?;
                } else if !table.routes().iter().any(|r| {
                    r.destination == destination && r.next_hop == next_hop && r.port == port
                }) {
                    return Err(rejected());
                } else {
                    table.remove(destination);
                }
                project
                    .cli_set_running_ipv6_routes(device, table)
                    .map_err(|_| rejected())?;
            }
            _ => return Err(rejected()),
        }
        Ok(Reply::default())
    }
}

pub(super) fn write_port(output: &mut String, project: &Project, end: Endpoint, startup: bool) {
    if let Some(cfg) = project.interface_ipv6(end, startup) {
        for addr in cfg.addresses() {
            let _ = writeln!(
                output,
                " ipv6 address {}/{}",
                addr.address(),
                addr.network().prefix()
            );
        }
    }
}

pub(super) fn write_routes(output: &mut String, project: &Project, node: NodeId, startup: bool) {
    if let Some(table) = project.ipv6_routes(node, startup) {
        for route in table.routes() {
            let _ = write!(
                output,
                "ipv6 route {}/{}",
                route.destination.address(),
                route.destination.prefix()
            );
            if let Some(port) = route.port
                && let Some(name) = device_interface_name(project, node, port)
            {
                let _ = write!(output, " {name}");
            }
            let _ = writeln!(output, " {}", route.next_hop);
        }
    }
}

pub(super) fn show_routes(
    project: &Project,
    node: NodeId,
    view: RuntimeView<'_>,
) -> Result<Reply, Error> {
    let mut output = String::from("IPv6 Routing Table\nC = connected, S = configured static\n");
    for (end, addr) in project.active_ipv6_addresses(node) {
        let net = addr.network();
        let name = device_interface_name(project, node, end.port).unwrap_or("?");
        let _ = writeln!(output, "C {}/{} via {name}", net.address(), net.prefix());
    }
    if let Some(table) = project.ipv6_routes(node, false) {
        for route in table.routes() {
            let iface = route
                .port
                .and_then(|p| device_interface_name(project, node, p))
                .unwrap_or("recursive next hop");
            let _ = writeln!(
                output,
                "S {}/{} via {}, {iface}",
                route.destination.address(),
                route.destination.prefix(),
                route.next_hop
            );
        }
    }
    if let super::RipngView::Ready(session) = view.ripng {
        let _ = writeln!(output, "RIPng tick {}", session.time().0);
        for row in session.routes(node) {
            let _ = writeln!(
                output,
                "R {}/{} metric {} via {}",
                row.network.address(),
                row.network.prefix(),
                row.metric,
                row.next_hop
            );
        }
    }
    if matches!(view.ospfv3, super::OspfView::Ready(_)) {
        super::ospf::show(
            &mut output,
            project,
            node,
            super::ospf::Version::V3,
            super::ospf::Table::Route,
            view.ospfv3,
        );
    }
    Ok(Reply { output })
}

pub(super) fn probe(
    project: &Project,
    node: NodeId,
    target: Ipv6Addr,
    op: Op,
    view: RuntimeView<'_>,
    options: super::diagnostics::ProbeOptions<'_>,
    zone: Option<&str>,
) -> Result<Reply, Error> {
    let mut output = String::new();
    let ports = project
        .node(node)
        .ok_or(Error::new(ErrorKind::DeviceNotSupported, 1))?
        .ports();
    let invalid = || {
        Error::new(
            ErrorKind::InvalidInterface,
            options.source.map_or(1, |token| token.column),
        )
    };
    let mut selected = zone
        .map(|zone| resolve_interface(ports, zone).ok_or_else(invalid))
        .transpose()?;
    if let Some(source) = options.source {
        let port = if let Ok(ip) = source.text.parse::<Ipv6Addr>() {
            if ip.is_unicast_link_local() != target.is_unicast_link_local() {
                return Err(invalid());
            }
            project
                .active_ipv6_addresses(node)
                .into_iter()
                .find(|(_, addr)| addr.address() == ip)
                .map(|(end, _)| end.port)
                .ok_or_else(invalid)?
        } else {
            resolve_interface(ports, source.text).ok_or_else(invalid)?
        };
        if selected.is_some_and(|old| old != port) {
            return Err(invalid());
        }
        selected = Some(port);
    }
    if target.is_unicast_link_local() && selected.is_none() {
        output.push_str("IPv6 link-local destination requires an interface scope (use %interface or source interface).\n");
        return Ok(Reply { output });
    }
    if options.size > netlab_packet_core::ipv6::MAX_ECHO_DATA {
        return Err(Error::new(ErrorKind::ConfigurationRejected, 1));
    }
    let mut candidates = project
        .active_ipv6_addresses(node)
        .into_iter()
        .filter(|(end, addr)| {
            selected.is_none_or(|port| port == end.port)
                && addr.address().is_unicast_link_local() == target.is_unicast_link_local()
        })
        .map(|(end, _)| end)
        .collect::<Vec<_>>();
    if let Some(choice) = project.select_ipv6_route(node, target, None) {
        candidates.sort_by_key(|end| *end != choice.interface);
    }
    if let Some(local) = project
        .active_ipv6_addresses(node)
        .into_iter()
        .find(|(end, a)| selected.is_none_or(|port| port == end.port) && a.address() == target)
    {
        let _ = writeln!(
            output,
            "Local IPv6 address via {}",
            device_interface_name(project, node, local.0.port).unwrap_or("?")
        );
        if op == Op::Ping {
            let _ = writeln!(
                output,
                "{}\nSuccess rate is 100 percent ({}/{})",
                "!".repeat(options.repeat),
                options.repeat,
                options.repeat
            );
        } else {
            let _ = writeln!(output, "1  {target}  local");
        }
        return Ok(Reply { output });
    }
    let send = |ttl| {
        let hop = NonZeroU8::new(ttl).unwrap();
        let mut result = Err(DirectError::OffLink);
        for &from in &candidates {
            let ripng = match view.ripng {
                super::RipngView::Ready(s) => Some(s),
                _ => None,
            };
            let report = if let super::OspfView::Ready(ospf) = view.ospfv3 {
                ospf.echo_v6_with_ripng(
                    from,
                    target,
                    options.size,
                    hop,
                    HostObservations {
                        now: ospf.now(),
                        slaac: &[],
                        dhcp: &[],
                    },
                    (None, ripng),
                )
            } else if let Some(ripng) = ripng {
                ripng.echo_with_observations(
                    from,
                    target,
                    options.size,
                    hop,
                    HostObservations {
                        now: ripng.time(),
                        slaac: &[],
                        dhcp: &[],
                    },
                )
            } else {
                netlab_packet_core::ipv6::routed_echo_with_limit(
                    project,
                    from,
                    target,
                    options.size,
                    hop,
                )
            };
            result = report;
            if !matches!(
                result,
                Err(DirectError::OffLink | DirectError::InvalidAddress)
            ) {
                break;
            }
        }
        result
    };
    if op == Op::Ping {
        let _ = writeln!(
            output,
            "Sending {}, {}-byte ICMPv6 Echos to {target}",
            options.repeat, options.size
        );
        let mut count = 0;
        let mut times = Vec::new();
        for _ in 0..options.repeat {
            match send(64) {
                Ok(report) => {
                    count += 1;
                    times.push(report.echo_rtt.0 as f64 * 0.1);
                    output.push('!');
                }
                Err(_) => output.push('.'),
            }
        }
        let _ = writeln!(
            output,
            "\nSuccess rate is {} percent ({count}/{})",
            count * 100 / options.repeat,
            options.repeat
        );
        if !times.is_empty() {
            let min = times.iter().copied().fold(f64::INFINITY, f64::min);
            let max = times.iter().copied().fold(0., f64::max);
            let avg = times.iter().sum::<f64>() / times.len() as f64;
            let _ = writeln!(
                output,
                "round-trip min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms"
            );
        }
    } else {
        let _ = writeln!(output, "Tracing IPv6 route to {target}");
        for ttl in 1..=options.hops {
            match send(ttl) {
                Ok(report) => {
                    let _ = writeln!(
                        output,
                        "{ttl:2}  {target}  {:.1} ms",
                        report.echo_rtt.0 as f64 * 0.1
                    );
                    break;
                }
                Err(DirectError::Icmp {
                    from,
                    reason: IcmpError::HopLimitExceeded,
                    rtt,
                }) => {
                    if let Some(rtt) = rtt {
                        let _ = writeln!(output, "{ttl:2}  {from}  {:.1} ms", rtt.0 as f64 * 0.1);
                    } else {
                        let _ = writeln!(output, "{ttl:2}  {from}");
                    }
                }
                Err(_) => {
                    let _ = writeln!(output, "{ttl:2}  *");
                }
            }
        }
    }
    Ok(Reply { output })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile};

    fn add(project: &mut Project, profile: Profile, name: &str) -> NodeId {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        node
    }
    fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }
    #[test]
    fn ios_ipv6_config_round_trip_router_echo_and_hop_limit_trace() {
        let mut project = Project::default();
        let r1 = add(&mut project, Profile::Router, "R1");
        let r2 = add(&mut project, Profile::Router, "R2");
        let pc = add(&mut project, Profile::Computer, "PC");
        project
            .apply(Command::Connect {
                a: end(r1, 1),
                b: end(r2, 0),
                cable: None,
            })
            .unwrap();
        project
            .apply(Command::Connect {
                a: end(r2, 1),
                b: end(pc, 0),
                cable: None,
            })
            .unwrap();
        for (device, lines) in [
            (
                r1,
                vec![
                    "enable",
                    "conf t",
                    "ipv6 unicast-routing",
                    "int g0/1",
                    "ipv6 address 2001:db8:1::1/64",
                    "ipv6 address fe80::1/64",
                    "exit",
                    "ipv6 route 2001:db8:2::/64 2001:db8:1::2",
                    "end",
                ],
            ),
            (
                r2,
                vec![
                    "enable",
                    "conf t",
                    "int g0/0",
                    "ipv6 address 2001:db8:1::2/64",
                    "ipv6 address fe80::2/64",
                    "exit",
                    "int g0/1",
                    "ipv6 address 2001:db8:2::1/64",
                    "end",
                ],
            ),
        ] {
            let mut cli = Session::default();
            for cmd in lines {
                cli.execute(&mut project, device, cmd)
                    .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
            }
        }
        project
            .set_running_interface_ipv6(
                end(pc, 0),
                ipv6::Interface::new(
                    ipv6::Address::new("2001:db8:2::2".parse().unwrap(), 64),
                    None,
                ),
            )
            .unwrap();
        project
            .set_running_ipv6_gateway(
                pc,
                Some(ipv6::HostGateway {
                    port: 0,
                    next_hop: "2001:db8:2::1".parse().unwrap(),
                }),
            )
            .unwrap();
        let mut cli = Session::default();
        let scoped = cli
            .execute(&mut project, r1, "ping ipv6 fe80::2%g0/1 repeat 2 size 64")
            .unwrap()
            .output;
        assert!(scoped.contains("100 percent (2/2)"), "{scoped}");
        let ping = cli
            .execute(&mut project, r1, "ping 2001:db8:2::2")
            .unwrap()
            .output;
        assert!(ping.contains("100 percent (5/5)"), "{ping}");
        let trace = cli
            .execute(&mut project, r1, "traceroute 2001:db8:2::2")
            .unwrap()
            .output;
        assert!(
            trace.contains("1  2001:db8:1::2") && trace.contains("2  2001:db8:2::2"),
            "{trace}"
        );
        let table = cli
            .execute(&mut project, r1, "show ipv6 route")
            .unwrap()
            .output;
        assert!(table.contains("2001:db8:2::/64"));
        let text = super::super::export_config(&project, r1, false).unwrap();
        let snapshot = project.clone();
        super::super::preflight_config(&project, r1, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, snapshot);
        project.set_running_port(end(r2, 1), false).unwrap();
        assert!(
            cli.execute(&mut project, r1, "ping 2001:db8:2::2")
                .unwrap()
                .output
                .contains("0 percent (0/5)")
        );
    }
}
