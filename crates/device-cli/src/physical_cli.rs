//! Operational diagnostics and validated interface configuration.
//! The virtual Project and observed packets are the only sources of truth.
use super::{
    Error, ErrorKind, Mode, Op, Reply, RuntimeView, Session, Token, device_interface_name,
    interfaces, parse_ipv4, resolve_interface,
};
use crate::settings::SettingEditor as _;
use netlab_packet_core::{Action, Entry, device_diagnostics};
use netlab_topology::{
    Duplex, Endpoint, LinkState, Medium, NodeId, Profile, Project, SerialRole, vlan::Port,
};
use std::fmt::Write as _;

impl Op {
    pub(super) fn is_physical_command(self) -> bool {
        matches!(
            self,
            Self::ShowInterfaceStatus
                | Self::ShowInterfaceSwitchport
                | Self::ShowInterfaceCounters
                | Self::ShowControllers
                | Self::ShowVersion
                | Self::ShowRunningInterface
                | Self::Speed(_)
                | Self::Duplex(_)
                | Self::Mtu(_)
                | Self::Mdix(_)
                | Self::ClockRate(_)
        )
    }
}
fn speed(value: u16) -> String {
    if value == 0 {
        "auto".into()
    } else {
        format!("{value} Mbps")
    }
}
fn duplex(value: Duplex) -> &'static str {
    match value {
        Duplex::Auto => "auto",
        Duplex::Half => "half",
        Duplex::Full => "full",
    }
}

fn counters(trace: &[Entry], endpoint: Endpoint) -> (usize, usize, usize) {
    let mut values = (0, 0, 0);
    for row in trace {
        match row.action {
            Action::Sent { from, .. } if from == endpoint => values.0 += 1,
            Action::Received { at, .. } if at == endpoint => values.1 += 1,
            Action::Dropped { at, .. } if at == endpoint => values.2 += 1,
            _ => {}
        }
    }
    values
}
pub(super) fn write_details(
    out: &mut String,
    project: &Project,
    endpoint: Endpoint,
    trace: Option<&[Entry]>,
) {
    if let Some(ip) = project.interface_ipv4(endpoint, false) {
        let _ = writeln!(out, "  IPv4: {}/{}", ip.address(), ip.prefix());
    }
    if let Some(cfg) = project.interface_ipv6(endpoint, false) {
        for ip in cfg.addresses() {
            let _ = writeln!(out, "  IPv6: {}/{}", ip.address(), ip.network().prefix());
        }
    }
    if let Some(cfg) = project.copper_settings(endpoint, false) {
        let _ = writeln!(
            out,
            "  Configured speed {}, duplex {}, MTU {}, auto-MDIX {}",
            speed(cfg.speed_mbps),
            duplex(cfg.duplex),
            cfg.mtu,
            !cfg.fixed_mdi
        );
    }
    if let Some((_, link)) = project
        .links()
        .find(|(_, link)| link.ends.contains(&endpoint))
    {
        let peer = link.ends.iter().copied().find(|e| *e != endpoint);
        if let Some(peer) = peer {
            let peer_name = project
                .node(peer.node)
                .map(|n| n.name.as_str())
                .unwrap_or("?");
            let iface = project
                .node(peer.node)
                .and_then(|n| n.port(peer.port))
                .map(|desc| desc.name)
                .unwrap_or("?");
            let _ = writeln!(out, "  Peer: {peer_name} {iface}");
            if link.medium == Medium::Copper
                && project.link_state(endpoint) == Some(LinkState::Up)
                && let Some(Ok((rate, mode))) =
                    project.negotiate_copper(endpoint, peer, link.copper_wiring)
            {
                let _ = writeln!(
                    out,
                    "  Negotiated link: {rate} Mbps, {} duplex",
                    duplex(mode)
                );
            }
        }
    }
    if let Some(serial) = project.serial_status(endpoint) {
        let _ = writeln!(
            out,
            "  Serial role {:?}, clock: {:?} bps",
            serial.role, serial.clock_bps
        );
    }
    if let Some(trace) = trace.filter(|t| !t.is_empty()) {
        let (tx, rx, drop) = counters(trace, endpoint);
        let _ = writeln!(
            out,
            "  Latest observed frames: TX {tx}, RX {rx}, dropped {drop}"
        );
    }
}

impl Session {
    pub(super) fn execute_physical(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        view: RuntimeView<'_>,
    ) -> Result<Reply, Error> {
        let col = args.first().map_or(1, |arg| arg.column);
        let reject = || Error::new(ErrorKind::ConfigurationRejected, col);
        let node = project.node(device).ok_or_else(reject)?;
        let ports = node.ports();
        let mut output = String::new();
        match op {
            Op::Speed(set) | Op::Duplex(set) | Op::Mtu(set) | Op::Mdix(set) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(reject());
                };
                let endpoint = Endpoint { node: device, port };
                let mut cfg = project
                    .copper_settings(endpoint, false)
                    .ok_or(Error::new(ErrorKind::UnsupportedInterface, col))?;
                match op {
                    Op::Speed(_) => {
                        cfg.speed_mbps = if !set || args[0].text.eq_ignore_ascii_case("auto") {
                            0
                        } else {
                            args[0].text.parse().map_err(|_| reject())?
                        }
                    }
                    Op::Duplex(_) => {
                        cfg.duplex = if !set {
                            Duplex::Auto
                        } else {
                            match args[0].text.to_ascii_lowercase().as_str() {
                                "auto" => Duplex::Auto,
                                "half" => Duplex::Half,
                                "full" => Duplex::Full,
                                _ => return Err(reject()),
                            }
                        }
                    }
                    Op::Mtu(_) => {
                        cfg.mtu = if set {
                            args[0].text.parse().map_err(|_| reject())?
                        } else {
                            1500
                        }
                    }
                    Op::Mdix(_) => cfg.fixed_mdi = !set,
                    _ => unreachable!(),
                }
                project
                    .cli_set_running_copper(endpoint, cfg)
                    .map_err(|_| reject())?;
            }
            Op::ClockRate(set) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(reject());
                };
                let endpoint = Endpoint { node: device, port };
                let rate = if set {
                    Some(args[0].text.parse().map_err(|_| reject())?)
                } else {
                    None
                };
                if ports
                    .get(port)
                    .is_none_or(|desc| desc.medium != Medium::Serial)
                {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, col));
                }
                // Preserve an already configured (but physically disconnected)
                // DCE clock. Setting a new clock still requires a DCE cable.
                if project.port_clock(endpoint, false) != rate {
                    project
                        .cli_set_running_clock(endpoint, rate)
                        .map_err(|_| reject())?;
                }
            }
            Op::ShowVersion => {
                let _ = writeln!(
                    output,
                    "CardBoard NetLab {} — offline virtual device interpreter",
                    env!("CARGO_PKG_VERSION")
                );
                let _ = writeln!(
                    output,
                    "Device: {}\nProfile: {:?}\nEquipment: {}",
                    node.name,
                    node.profile,
                    node.model.map_or("Generic NetLab", |model| model.name())
                );
                let _ = writeln!(
                    output,
                    "Interfaces: {} configured physical ports\nThis is an educational simulator, not Cisco IOS.",
                    interfaces(ports).count()
                );
            }
            Op::ShowRunningInterface => {
                let port = resolve_interface(ports, args[0].text)
                    .ok_or(Error::new(ErrorKind::InvalidInterface, col))?;
                let name = ports.get(port).ok_or_else(reject)?.name;
                let text = super::config_text(project, device, false);
                let section = format!("interface {name}");
                let mut reading = false;
                for line in text.lines() {
                    if line == section {
                        reading = true;
                    } else if reading && line.starts_with("interface ") {
                        break;
                    }
                    if reading {
                        let _ = writeln!(output, "{line}");
                        if line.trim() == "exit" {
                            break;
                        }
                    }
                }
            }
            Op::ShowInterfaceStatus => {
                let _ = writeln!(
                    output,
                    "{:<21} {:<17} {:<10} {:<7} MTU",
                    "Port", "Link state", "Speed cfg", "Duplex"
                );
                for (port, desc) in interfaces(ports) {
                    let end = Endpoint { node: device, port };
                    let state = project
                        .link_state(end)
                        .map_or_else(|| "Unknown".into(), |state| format!("{state:?}"));
                    if let Some(cfg) = project.copper_settings(end, false) {
                        let _ = writeln!(
                            output,
                            "{:<21} {:<17} {:<10} {:<7} {}",
                            desc.name,
                            state,
                            speed(cfg.speed_mbps),
                            duplex(cfg.duplex),
                            cfg.mtu
                        );
                    } else {
                        let _ = writeln!(output, "{:<21} {state:<17} {:?}", desc.name, desc.medium);
                    }
                }
            }
            Op::ShowInterfaceSwitchport => {
                if node.profile != Profile::Switch {
                    return Err(Error::new(ErrorKind::DeviceNotSupported, col));
                }
                let selected = args
                    .first()
                    .map(|arg| {
                        resolve_interface(ports, arg.text)
                            .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))
                    })
                    .transpose()?;
                let config = project
                    .switch_vlan(device, false)
                    .cloned()
                    .unwrap_or_default();
                output.push_str("Port                         Administrative mode / VLAN\n");
                for (port, desc) in interfaces(ports).filter(|(id, desc)| {
                    selected.is_none_or(|p| *id == p)
                        && matches!(desc.medium, Medium::Copper | Medium::Fiber)
                }) {
                    let policy = config.port(port);
                    match policy {
                        Port::Access { id } => {
                            let _ = writeln!(
                                output,
                                "{:<28} access, VLAN {}",
                                desc.name,
                                u16::from(id)
                            );
                        }
                        Port::Trunk { native, allowed } => {
                            let _ = writeln!(
                                output,
                                "{:<28} trunk, native VLAN {}, allowed {allowed:?}",
                                desc.name,
                                u16::from(native)
                            );
                        }
                    }
                    let _ = writeln!(
                        output,
                        "  Operational link: {:?}",
                        project.link_state(Endpoint { node: device, port })
                    );
                }
            }
            Op::ShowInterfaceCounters => {
                let selected = args
                    .first()
                    .map(|arg| {
                        resolve_interface(ports, arg.text)
                            .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))
                    })
                    .transpose()?;
                let trace = view
                    .packet_trace
                    .filter(|t| !t.is_empty())
                    .unwrap_or(&self.diagnostic_trace);
                if trace.is_empty() {
                    return Ok(Reply {
                        output: "No observed packet trace available; send a probe first.\n".into(),
                    });
                }
                output.push_str("Port                         TX frames     RX frames     Drops\n");
                for (port, desc) in
                    interfaces(ports).filter(|(id, _)| selected.is_none_or(|p| p == *id))
                {
                    let (tx, rx, drop) = counters(trace, Endpoint { node: device, port });
                    let _ = writeln!(output, "{:<28} {tx:<13} {rx:<13} {drop}", desc.name);
                }
                output.push_str("Counters reflect the available virtual packet trace; not lifetime hardware counters.\n");
            }
            Op::ShowControllers => {
                let selected = args
                    .first()
                    .map(|arg| {
                        resolve_interface(ports, arg.text)
                            .or_else(|| resolve_interface(ports, &format!("Serial{}", arg.text)))
                            .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))
                    })
                    .transpose()?;
                if selected.is_some_and(|p| {
                    ports
                        .get(p)
                        .is_none_or(|desc| desc.medium != Medium::Serial)
                }) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, col));
                }
                for (port, desc) in interfaces(ports).filter(|(id, desc)| {
                    desc.medium == Medium::Serial && selected.is_none_or(|p| p == *id)
                }) {
                    let endpoint = Endpoint { node: device, port };
                    if let Some(serial) = project.serial_status(endpoint) {
                        let _ = writeln!(
                            output,
                            "{}: {:?}, {:?}, clock {:?} bps",
                            desc.name, serial.role, serial.state, serial.clock_bps
                        );
                        if serial.role == SerialRole::Dce && serial.clock_bps.is_none() {
                            output.push_str("  Configure clock rate on the DCE endpoint.\n");
                        }
                    } else {
                        let _ = writeln!(output, "{}: no serial cable", desc.name);
                    }
                }
            }
            _ => return Err(reject()),
        }
        Ok(Reply { output })
    }
}

pub(super) fn write_port(out: &mut String, project: &Project, endpoint: Endpoint, startup: bool) {
    if let Some(cfg) = project.copper_settings(endpoint, startup) {
        if cfg.speed_mbps != 0 {
            let _ = writeln!(out, " speed {}", cfg.speed_mbps);
        }
        if cfg.duplex != Duplex::Auto {
            let _ = writeln!(out, " duplex {}", duplex(cfg.duplex));
        }
        if cfg.mtu != 1500 {
            let _ = writeln!(out, " mtu {}", cfg.mtu);
        }
        if cfg.fixed_mdi {
            let _ = writeln!(out, " no mdix auto");
        }
    }
    if let Some(clock) = project.port_clock(endpoint, startup) {
        let _ = writeln!(out, " clock rate {clock}");
    }
}

pub(super) fn route_lookup(
    project: &Project,
    device: NodeId,
    arg: Token<'_>,
    view: RuntimeView<'_>,
) -> Result<Reply, Error> {
    let destination = parse_ipv4(arg)?;
    let routes = device_diagnostics::Routes {
        rip: view.diagnostics_rip,
        ospf: match view.ospfv2 {
            super::OspfView::Ready(s) => Some(s),
            _ => None,
        },
        eigrp: match view.eigrp {
            super::EigrpView::Ready(s) => Some(s),
            _ => None,
        },
    };
    let snapshot = view.diagnostics_project.unwrap_or(project);
    if let Some((endpoint, _)) = snapshot
        .active_routed_links(device)
        .into_iter()
        .find(|(_, ip)| ip.address() == destination)
    {
        return Ok(Reply {
            output: format!(
                "Local IPv4 destination {destination} on {}\n",
                device_interface_name(project, device, endpoint.port).unwrap_or("?")
            ),
        });
    }
    let output = match device_diagnostics::lookup_route(snapshot, device, destination, routes) {
        Ok(Some(path)) => {
            let interface = match (path.interface, path.vlan) {
                (Some(end), Some(vlan)) => format!(
                    "{}.{}",
                    device_interface_name(project, device, end.port).unwrap_or("?"),
                    u16::from(vlan)
                ),
                (Some(end), None) => device_interface_name(project, device, end.port)
                    .unwrap_or("?")
                    .into(),
                (None, Some(vlan)) => format!("Vlan{}", u16::from(vlan)),
                _ => "?".into(),
            };
            format!(
                "Forwarding lookup for {destination}\nNext hop {} via {interface}\nSelected source {}\n",
                path.next_hop, path.source
            )
        }
        Ok(None) => format!("No active forwarding path for {destination}.\n"),
        Err(error) => format!("Forwarding lookup unavailable: {error:?}\n"),
    };
    Ok(Reply { output })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position};
    fn add(project: &mut Project, name: &str, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        id
    }
    fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }
    #[test]
    fn physical_commands_change_real_link_negotiation_and_export() {
        let mut project = Project::default();
        let router = add(&mut project, "R1", Profile::Router);
        let peer = add(&mut project, "R2", Profile::Router);
        project
            .apply(Command::Connect {
                a: end(router, 0),
                b: end(peer, 0),
                cable: Some(Medium::Copper),
            })
            .unwrap();
        project
            .apply(Command::Connect {
                a: end(router, 2),
                b: end(peer, 2),
                cable: Some(Medium::Serial),
            })
            .unwrap();
        let mut cli = Session::default();
        for line in [
            "enable",
            "conf t",
            "interface g0/0",
            "ip address 192.0.2.1 255.255.255.0",
            "speed 100",
            "duplex full",
            "mtu 1280",
            "no mdix auto",
            "exit",
            "interface s0/0",
            "clock rate 64000",
            "end",
        ] {
            cli.execute(&mut project, router, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        assert_eq!(
            project.copper_settings(end(router, 0), false).unwrap().mtu,
            1280
        );
        assert_eq!(
            project.serial_status(end(router, 2)).unwrap().clock_bps,
            Some(64000)
        );
        assert_eq!(project.link_state(end(router, 2)), Some(LinkState::Up));
        let details = cli
            .execute(&mut project, router, "show interfaces g0/0")
            .unwrap()
            .output;
        assert!(details.contains("Negotiated link: 100 Mbps"), "{details}");
        let controllers = cli
            .execute(&mut project, router, "show controllers serial 0/0")
            .unwrap()
            .output;
        assert!(
            controllers.contains("Dce") && controllers.contains("64000"),
            "{controllers}"
        );
        let config = cli
            .execute(&mut project, router, "show running-config interface g0/0")
            .unwrap()
            .output;
        assert!(
            config.contains("speed 100")
                && config.contains("mtu 1280")
                && !config.contains("Serial0/0")
        );
        let saved = project.clone();
        let text = super::super::export_config(&project, router, false).unwrap();
        super::super::preflight_config(&project, router, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, saved);
        let mut other = Session::default();
        for line in ["enable", "conf t", "int g0/0", "speed 1000", "end"] {
            other.execute(&mut project, peer, line).unwrap();
        }
        assert_eq!(
            project.link_state(end(router, 0)),
            Some(LinkState::SpeedMismatch)
        );
        let status = cli
            .execute(&mut project, router, "show interfaces status")
            .unwrap()
            .output;
        assert!(status.contains("SpeedMismatch"));
        assert!(!status.contains("Some("));
        assert!(status.lines().all(|line| line.chars().count() <= 67));
        assert!(
            cli.execute(&mut project, router, "show version")
                .unwrap()
                .output
                .contains("not Cisco IOS")
        );
    }

    #[test]
    fn lookup_uses_actual_source_route_and_packet_counters() {
        let mut p = Project::default();
        let router = add(&mut p, "R", Profile::Router);
        let host = add(&mut p, "PC", Profile::Computer);
        p.apply(Command::Connect {
            a: end(router, 1),
            b: end(host, 0),
            cable: None,
        })
        .unwrap();
        p.set_running_interface_ipv4(
            end(router, 1),
            Some(HostIpv4::new("10.0.0.1".parse().unwrap(), 24).unwrap()),
        )
        .unwrap();
        p.set_running_host_ipv4(
            host,
            Some(HostIpv4::new("10.0.0.2".parse().unwrap(), 24).unwrap()),
        )
        .unwrap();
        let mut cli = Session::default();
        let path = cli
            .execute(&mut p, router, "show ip route 10.0.0.2")
            .unwrap()
            .output;
        assert!(path.contains("GigabitEthernet0/1") && path.contains("Selected source 10.0.0.1"));
        assert!(
            cli.execute(&mut p, router, "show interfaces counters")
                .unwrap()
                .output
                .contains("No observed")
        );
        let ping = cli
            .execute(&mut p, router, "ping 10.0.0.2 repeat 3 size 64 source g0/1")
            .unwrap()
            .output;
        assert!(
            ping.contains("100 percent (3/3)") && ping.contains("64-byte"),
            "{ping}"
        );
        assert!(cli.diagnostic_trace.iter().any(|row|matches!(row.action,Action::Sent{from,protocol:netlab_packet_core::Protocol::EchoRequest,headers,..} if from==end(router,1)&&headers.ipv4().is_some_and(|(_,len)|len==92))));
        let counts = cli
            .execute(&mut p, router, "show interfaces counters g0/1")
            .unwrap()
            .output;
        assert!(counts.contains("GigabitEthernet0/1") && counts.contains("TX frames"));
        let trace = cli
            .execute(
                &mut p,
                router,
                "tracert 10.0.0.2 max-hops 1 source 10.0.0.1",
            )
            .unwrap()
            .output;
        assert!(
            trace.contains("maximum 1 hops") && trace.contains("1  10.0.0.2"),
            "{trace}"
        );
        assert!(
            cli.execute(&mut p, router, "ping 10.0.0.2 repeat 999")
                .is_err()
        );
        for cmd in ["enable", "conf t"] {
            cli.execute(&mut p, router, cmd).unwrap();
        }
        let reply = cli
            .execute(&mut p, router, "DO SHOW IP INTERFACE BRIEF")
            .unwrap()
            .output;
        assert!(reply.contains("10.0.0.1"));
        let reply = cli.execute(&mut p, router, "DO SHOW ?").unwrap().output;
        assert!(reply.contains("interfaces") && !reply.contains("reload"));
        assert_eq!(cli.mode, Mode::Global);
        let invalid = cli.execute(&mut p, router, "do reload");
        assert!(invalid.is_err());
    }
}
