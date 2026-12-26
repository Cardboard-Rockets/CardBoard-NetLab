//! Offline Cisco-style diagnostics. Results reflect virtual packets only.
use super::{Error, ErrorKind, Op, Reply, RuntimeView, Session, Token, interfaces, parse_ipv4};
use netlab_packet_core::{Action, Entry, Protocol, TraceOutcome, device_diagnostics};
use netlab_topology::{Endpoint, LinkState, NodeId, Profile, Project, vlan};
use std::{collections::BTreeMap, fmt::Write as _, num::NonZeroU16};

impl Op {
    pub(super) fn is_diagnostic(self) -> bool {
        matches!(
            self,
            Self::Ping
                | Self::PingV6
                | Self::Traceroute
                | Self::TracerouteV6
                | Self::ShowIpBrief
                | Self::ShowIpv6Brief
                | Self::ShowIpv6Routes
                | Self::ShowArp
                | Self::ShowMacTable
                | Self::ShowProtocols
                | Self::ShowNeighbors(_)
        )
    }
}

fn status(project: &Project, end: Endpoint) -> (&'static str, &'static str) {
    match project.link_state(end) {
        Some(LinkState::Up) => ("up", "up"),
        Some(LinkState::AdminDown) => ("administratively down", "down"),
        _ => ("down", "down"),
    }
}

fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn rtt_ms(tick: u64) -> f64 {
    tick as f64 * 0.1
}

impl Session {
    pub(super) fn execute_diagnostics(
        &mut self,
        project: &Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        view: RuntimeView<'_>,
    ) -> Result<Reply, Error> {
        let mut output = String::new();
        let node = project
            .node(device)
            .ok_or(Error::new(ErrorKind::DeviceNotSupported, 1))?;
        let ports = node.ports();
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
        let forced_v6 = matches!(op, Op::PingV6 | Op::TracerouteV6);
        let op = match op {
            Op::PingV6 => Op::Ping,
            Op::TracerouteV6 => Op::Traceroute,
            other => other,
        };
        let options = if matches!(op, Op::Ping | Op::Traceroute) {
            if forced_v6 && !args[0].text.contains(':') {
                return Err(Error::new(ErrorKind::ConfigurationRejected, args[0].column));
            }
            Some(ProbeOptions::parse(op, &args[1..])?)
        } else {
            None
        };
        match op {
            Op::ShowIpv6Routes => return super::ipv6_cli::show_routes(project, device, view),
            Op::Ping | Op::Traceroute if args[0].text.contains(':') => {
                let text = args[0].text;
                let (addr, zone) = text
                    .split_once('%')
                    .map_or((text, None), |(addr, zone)| (addr, Some(zone)));
                let address = addr
                    .parse()
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, args[0].column))?;
                self.diagnostic_trace.clear();
                return super::ipv6_cli::probe(
                    project,
                    device,
                    address,
                    op,
                    view,
                    options.unwrap(),
                    zone,
                );
            }
            Op::Ping => {
                let address = parse_ipv4(args[0])?;
                let snapshot = view.diagnostics_project.unwrap_or(project);
                let options = options.unwrap();
                let source = options.ipv4_source(project, device)?;
                let _ = writeln!(
                    output,
                    "Sending {}, {}-byte ICMP Echos to {address} (virtual packet snapshot):",
                    options.repeat, options.size
                );
                self.diagnostic_trace.clear();
                let mut received = 0;
                let mut times = Vec::new();
                let mut attempted = 0;
                for _ in 0..options.repeat {
                    attempted += 1;
                    match device_diagnostics::ping_from(
                        snapshot,
                        device,
                        address,
                        options.size,
                        source,
                        routes,
                    ) {
                        Ok(report) => {
                            if let Some(rtt) = report.rtt {
                                received += 1;
                                times.push(rtt_ms(rtt.0));
                                output.push('!');
                            } else {
                                output.push('.');
                            }
                            self.diagnostic_trace = report.trace;
                        }
                        Err(error) => {
                            let _ = writeln!(output, "\nProbe rejected: {error:?}");
                            break;
                        }
                    }
                }
                let _ = writeln!(
                    output,
                    "\nSuccess rate is {} percent ({received}/{attempted})",
                    received * 100 / attempted
                );
                if !times.is_empty() {
                    let min = times.iter().copied().fold(f64::INFINITY, f64::min);
                    let max = times.iter().copied().fold(0.0, f64::max);
                    let avg = times.iter().sum::<f64>() / times.len() as f64;
                    let _ = writeln!(
                        output,
                        "round-trip min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms"
                    );
                }
                if received == 0
                    && let Some(reason) =
                        self.diagnostic_trace.iter().find_map(|e| match e.action {
                            Action::Dropped { reason, .. } => Some(reason),
                            _ => None,
                        })
                {
                    let _ = writeln!(output, "Virtual packet drop: {reason:?}");
                }
            }
            Op::Traceroute => {
                self.diagnostic_trace.clear();
                let address = parse_ipv4(args[0])?;
                let options = options.unwrap();
                let source = options.ipv4_source(project, device)?;
                let _ = writeln!(
                    output,
                    "Tracing route to {address} (maximum {} hops)",
                    options.hops
                );
                match device_diagnostics::trace_from(
                    view.diagnostics_project.unwrap_or(project),
                    device,
                    address,
                    NonZeroU16::new(u16::from(options.hops)).unwrap(),
                    source,
                    routes,
                ) {
                    Ok(hops) => {
                        for hop in hops {
                            match hop.outcome {
                                TraceOutcome::Reached { address, rtt } => {
                                    let _ = writeln!(
                                        output,
                                        "{:2}  {address}  {:.1} ms",
                                        hop.ttl,
                                        rtt_ms(rtt.0)
                                    );
                                }
                                TraceOutcome::ExpiredAt(address) => {
                                    if let Some(rtt) = hop.response_rtt {
                                        let _ = writeln!(
                                            output,
                                            "{:2}  {address}  {:.1} ms",
                                            hop.ttl,
                                            rtt_ms(rtt.0)
                                        );
                                    } else {
                                        let _ = writeln!(output, "{:2}  {address}", hop.ttl);
                                    }
                                }
                                TraceOutcome::NoResponse => {
                                    let _ = writeln!(output, "{:2}  *", hop.ttl);
                                }
                            }
                        }
                    }
                    Err(error) => {
                        let _ = writeln!(output, "Probe rejected: {error:?}");
                    }
                }
            }
            Op::ShowIpBrief | Op::ShowIpv6Brief => {
                let ipv6 = op == Op::ShowIpv6Brief;
                let address_width = if ipv6 { 39 } else { 16 };
                let _ = writeln!(
                    output,
                    "Interface                  {:<address_width$} Status                  Protocol",
                    if ipv6 { "IPv6-Address" } else { "IP-Address" }
                );
                for (port, descriptor) in interfaces(ports) {
                    let end = Endpoint { node: device, port };
                    let (admin, oper) = status(project, end);
                    let ip = if ipv6 {
                        project.interface_ipv6(end, false).map(|cfg| {
                            cfg.addresses()
                                .map(|a| a.address().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                    } else {
                        project
                            .interface_ipv4(end, false)
                            .map(|ip| ip.address().to_string())
                    }
                    .unwrap_or_else(|| "unassigned".into());
                    let _ = writeln!(
                        output,
                        "{:<26} {:<address_width$} {:<23} {oper}",
                        descriptor.name, ip, admin
                    );
                }
                if !ipv6 {
                    if let Some(config) = project.subinterfaces(device, false) {
                        for entry in config.interfaces() {
                            if let Some(desc) = ports.get(entry.id.parent) {
                                let name = format!("{}.{}", desc.name, u16::from(entry.id.vlan));
                                let (admin, oper) = status(
                                    project,
                                    Endpoint {
                                        node: device,
                                        port: entry.id.parent,
                                    },
                                );
                                let _ = writeln!(
                                    output,
                                    "{name:<26} {:<address_width$} {admin:<23} {oper}",
                                    entry.ipv4.address()
                                );
                            }
                        }
                    }
                    if let Some(config) = project.switch_interfaces(device, false) {
                        for entry in config.interfaces() {
                            let _ = writeln!(
                                output,
                                "Vlan{:<22} {:<address_width$} {}",
                                u16::from(entry.vlan),
                                entry.ipv4.address(),
                                if entry.enabled {
                                    "enabled (configured)"
                                } else {
                                    "administratively down"
                                }
                            );
                        }
                    }
                }
            }
            Op::ShowArp => {
                let trace = view.packet_trace.unwrap_or(&self.diagnostic_trace);
                let mut entries = BTreeMap::new();
                for entry in trace {
                    if let Action::Received {
                        at,
                        protocol: Protocol::ArpReply,
                        headers,
                    } = entry.action
                        && at.node == device
                        && let Some((mac, _)) = headers.macs()
                        && project.link_state(at) == Some(LinkState::Up)
                    {
                        let (ip, _) = headers.addresses();
                        entries.insert((ip, at.port), (mac, entry.time.0));
                    }
                }
                output.push_str(
                    "Protocol Address          Hardware Addr   Interface            Seen tick\n",
                );
                for ((ip, port), (mac, tick)) in entries {
                    let iface = super::device_interface_name(project, device, port).unwrap_or("?");
                    let _ = writeln!(
                        output,
                        "Internet {ip:<16} {:<15} {iface:<20} {tick}",
                        format_mac(mac)
                    );
                }
                output.push_str(
                    "Observed ARP replies from the latest virtual probe; not a persistent cache.\n",
                );
            }
            Op::ShowMacTable => {
                if node.profile != Profile::Switch {
                    return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
                }
                let trace = view.packet_trace.unwrap_or(&self.diagnostic_trace);
                let mut entries = BTreeMap::new();
                let config = project
                    .switch_vlan(device, false)
                    .cloned()
                    .unwrap_or_default();
                let mut previous: Option<Entry> = None;
                for entry in trace {
                    if let Action::Learned { at } = entry.action
                        && at.node == device
                        && let Some(Entry {
                            action:
                                Action::Received {
                                    at: arrival,
                                    headers,
                                    ..
                                },
                            ..
                        }) = previous
                        && at == arrival
                        && let Some((mac, _)) = headers.macs()
                        && let Some(id) = config.ingress(
                            at.port,
                            headers.vlan().map_or(vlan::Tag::Untagged, vlan::Tag::Dot1q),
                        )
                        && project.link_state(at) == Some(LinkState::Up)
                    {
                        entries.insert((u16::from(id), mac), at.port);
                    }
                    previous = Some(*entry);
                }
                output.push_str("Vlan    Mac Address     Type       Ports\n");
                for ((vlan, mac), port) in entries {
                    let iface = super::device_interface_name(project, device, port).unwrap_or("?");
                    let _ = writeln!(
                        output,
                        "{vlan:<7} {:<15} DYNAMIC    {iface}",
                        format_mac(mac)
                    );
                }
                output.push_str("Observed MAC-learning events from the latest virtual probe; not a persistent table.\n");
            }
            Op::ShowProtocols => {
                if let Some(config) = project.rip_config(device, false) {
                    let _ = writeln!(output, "Routing Protocol is RIP {:?}", config.version());
                    for net in config.networks() {
                        let _ = writeln!(output, "  network {}/{}", net.address(), net.prefix());
                    }
                }
                for (port, descriptor) in interfaces(ports) {
                    let at = Endpoint { node: device, port };
                    let _ = writeln!(output, "{}: {:?}", descriptor.name, project.link_state(at));
                    for version in [
                        netlab_topology::ospf::Version::V2,
                        netlab_topology::ospf::Version::V3,
                    ] {
                        if let Some(config) = project.ospf_interface(at, version, false) {
                            let _ = writeln!(output, "  OSPF {version:?}: {config:?}");
                        }
                    }
                    if let Some(config) = project.eigrp_interface(at, false) {
                        let _ = writeln!(output, "  EIGRP: {config:?}");
                    }
                }
            }
            Op::ShowNeighbors(protocol) => {
                let mut runtime = netlab_packet_core::discovery::Session::new(project)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, 1))?;
                let mut now = runtime.time();
                now.0 += 65 * 10_000; // a virtual advertisement cycle, no wall clock
                runtime
                    .advance(now)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, 1))?;
                let _ = writeln!(
                    output,
                    "{protocol:?} neighbors (virtual discovery snapshot)\nDevice ID                  Local Intf          Port ID"
                );
                let mut count = 0;
                for neighbor in runtime
                    .neighbors()
                    .filter(|n| n.local.node == device && n.protocol == protocol)
                {
                    count += 1;
                    let iface = super::device_interface_name(project, device, neighbor.local.port)
                        .unwrap_or("?");
                    let _ = writeln!(
                        output,
                        "{:<26} {iface:<19} {}",
                        neighbor.peer_name, neighbor.peer_port
                    );
                }
                let _ = writeln!(output, "Total neighbors: {count}");
            }
            _ => return Err(Error::new(ErrorKind::UnknownCommand, 1)),
        }
        Ok(Reply { output })
    }
}

pub(super) fn parse_interface_range(
    ports: netlab_topology::Ports,
    args: &[Token<'_>],
) -> Result<Vec<u16>, Error> {
    let invalid = || Error::new(ErrorKind::InvalidInterface, args[0].column);
    let spec = args.iter().map(|t| t.text).collect::<String>();
    let (first, last) = spec.split_once('-').ok_or_else(invalid)?;
    let start = super::resolve_interface(ports, first).ok_or_else(invalid)?;
    let last = if last.chars().all(|c| c.is_ascii_digit()) {
        let (prefix, _) = first.rsplit_once('/').ok_or_else(invalid)?;
        format!("{prefix}/{last}")
    } else {
        last.to_owned()
    };
    let end = super::resolve_interface(ports, &last).ok_or_else(invalid)?;
    if start > end {
        return Err(invalid());
    }
    let selected: Vec<_> = (start..=end).collect();
    let first = ports.get(start).ok_or_else(invalid)?;
    if selected.iter().any(|&port| {
        ports
            .get(port)
            .is_none_or(|p| p.medium != first.medium || p.short.is_none())
    }) {
        return Err(invalid());
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, EquipmentModel, HostIpv4, Position};

    fn add(project: &mut Project, profile: Profile, name: &str) -> NodeId {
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
    fn at(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }

    #[test]
    fn router_terminal_ping_traces_actual_routed_packets_and_fails_on_link_down() {
        let mut project = Project::default();
        // A lower-ID disconnected station has the exact destination IP.
        // Router diagnostics must follow the configured route, not a global lookup.
        let disconnected = add(&mut project, Profile::Computer, "Isolated duplicate");
        project
            .set_running_host_ipv4(
                disconnected,
                Some(HostIpv4::new("20.0.0.10".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        let left = add(&mut project, Profile::Router, "R1");
        let right = add(&mut project, Profile::Router, "R2");
        let host = add(&mut project, Profile::Computer, "PC");
        project
            .apply(Command::Connect {
                a: at(left, 1),
                b: at(right, 0),
                cable: None,
            })
            .unwrap();
        project
            .apply(Command::Connect {
                a: at(right, 1),
                b: at(host, 0),
                cable: None,
            })
            .unwrap();
        for (node, commands) in [
            (
                left,
                vec![
                    "enable",
                    "conf t",
                    "int g0/1",
                    "ip address 10.0.0.1 255.255.255.0",
                    "no shut",
                    "exit",
                    "ip route 20.0.0.0 255.255.255.0 10.0.0.2",
                    "end",
                ],
            ),
            (
                right,
                vec![
                    "enable",
                    "conf t",
                    "int g0/0",
                    "ip address 10.0.0.2 255.255.255.0",
                    "no shut",
                    "exit",
                    "int g0/1",
                    "ip address 20.0.0.1 255.255.255.0",
                    "no shut",
                    "end",
                ],
            ),
        ] {
            let mut cli = Session::default();
            for cmd in commands {
                cli.execute(&mut project, node, cmd).unwrap();
            }
        }
        project
            .set_running_host_ipv4(
                host,
                Some(HostIpv4::new("20.0.0.10".parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
        project
            .set_running_host_gateway(host, Some("20.0.0.1".parse().unwrap()))
            .unwrap();
        let mut cli = Session::default();
        let before = project.clone();
        let ping = cli.execute(&mut project, left, "ping 20.0.0.10").unwrap();
        assert!(ping.output.contains("100 percent (5/5)"), "{}", ping.output);
        assert!(cli.diagnostic_trace.iter().any(|entry|matches!(entry.action,Action::Sent{from,protocol:Protocol::EchoRequest,headers,..} if from == at(left,1) && headers.addresses().0 == "10.0.0.1".parse::<std::net::Ipv4Addr>().unwrap())));
        assert!(!cli.diagnostic_trace.iter().any(|entry| matches!(
            entry.action,
            Action::Sent { to, .. } | Action::Received { at: to, .. } if to.node == disconnected
        )));
        let arp = cli
            .execute(&mut project, left, "show ip arp")
            .unwrap()
            .output;
        assert!(arp.contains("10.0.0.2"));
        let trace = cli
            .execute(&mut project, left, "tracert 20.0.0.10")
            .unwrap()
            .output;
        assert!(
            trace.contains("1  10.0.0.2") && trace.contains("2  20.0.0.10"),
            "{trace}"
        );
        let trace_ios = cli
            .execute(&mut project, left, "traceroute 20.0.0.10")
            .unwrap()
            .output;
        assert_eq!(trace, trace_ios);
        assert_eq!(project, before);
        let local =
            netlab_packet_core::project_echo(&project, host, "20.0.0.1".parse().unwrap()).unwrap();
        assert!(
            local.rtt.is_some(),
            "host cannot reach its real router interface"
        );
        cli.execute(&mut project, left, "enable").unwrap();
        cli.execute(&mut project, left, "conf t").unwrap();
        let brief = cli
            .execute(&mut project, left, "do show ip interface brief")
            .unwrap()
            .output;
        assert!(brief.contains("10.0.0.1"));
        assert_eq!(cli.mode(), super::super::Mode::Global);
        project.set_running_port(at(right, 1), false).unwrap();
        let failure = cli
            .execute(&mut project, left, "do ping 20.0.0.10")
            .unwrap()
            .output;
        assert!(failure.contains("0 percent (0/5)"), "{failure}");
    }

    #[test]
    fn vlan_interface_range_and_allowed_vlan_replace_then_add_are_atomic() {
        let mut project = Project::default();
        let Applied::NodeAdded(sw) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: "SW".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        let mut cli = Session::default();
        for command in [
            "enable",
            "conf t",
            "vlan 2",
            "name two",
            "exit",
            "vlan 3",
            "name three",
            "exit",
            "interface range fa0/2 - 3",
            "switchport mode access",
            "switchport access vlan 2",
            "exit",
            "interface fa0/1",
            "switchport mode trunk",
            "switchport trunk allowed vlan 2",
            "switchport trunk allowed vlan add 3",
            "end",
        ] {
            cli.execute(&mut project, sw, command)
                .unwrap_or_else(|e| panic!("{command}: {e:?}"));
        }
        let cfg = project.switch_vlan(sw, false).unwrap();
        for port in 1..=2 {
            assert_eq!(
                cfg.port(port),
                vlan::Port::Access {
                    id: vlan::Id::new(2).unwrap()
                }
            );
        }
        let vlan::Port::Trunk { allowed, .. } = cfg.port(0) else {
            panic!()
        };
        assert!(allowed.contains(vlan::Id::new(2).unwrap()));
        assert!(allowed.contains(vlan::Id::new(3).unwrap()));
        assert!(!allowed.contains(vlan::Id::DEFAULT));
    }
}

#[derive(Clone, Copy)]
pub(super) struct ProbeOptions<'a> {
    pub repeat: usize,
    pub size: usize,
    pub hops: u8,
    pub source: Option<Token<'a>>,
}
impl<'a> ProbeOptions<'a> {
    fn parse(op: Op, args: &[Token<'a>]) -> Result<Self, Error> {
        let mut result = Self {
            repeat: 5,
            size: 32,
            hops: 30,
            source: None,
        };
        let mut seen = std::collections::BTreeSet::new();
        for pair in args.chunks(2) {
            let option = pair[0];
            let [_, value] = pair else {
                return Err(Error::new(ErrorKind::IncompleteCommand, option.column));
            };
            let name = option.text.to_ascii_lowercase();
            if !seen.insert(name.clone()) {
                return Err(Error::new(ErrorKind::UnexpectedArgument, option.column));
            }
            let invalid = || Error::new(ErrorKind::ConfigurationRejected, value.column);
            match name.as_str() {
                "repeat" if op == Op::Ping => {
                    result.repeat = value
                        .text
                        .parse()
                        .ok()
                        .filter(|count| (1..=20).contains(count))
                        .ok_or_else(invalid)?
                }
                "size" if op == Op::Ping => {
                    result.size = value
                        .text
                        .parse()
                        .ok()
                        .filter(|size| *size <= 1472)
                        .ok_or_else(invalid)?
                }
                "max-hops" if op == Op::Traceroute => {
                    result.hops = value
                        .text
                        .parse()
                        .ok()
                        .filter(|hops| (1..=30).contains(hops))
                        .ok_or_else(invalid)?
                }
                "source" => result.source = Some(*value),
                _ => return Err(Error::new(ErrorKind::UnexpectedArgument, option.column)),
            }
        }
        Ok(result)
    }
    fn ipv4_source(
        self,
        project: &Project,
        device: NodeId,
    ) -> Result<Option<std::net::Ipv4Addr>, Error> {
        let Some(token) = self.source else {
            return Ok(None);
        };
        if let Ok(ip) = token.text.parse() {
            return Ok(Some(ip));
        }
        let invalid = || Error::new(ErrorKind::InvalidInterface, token.column);
        let ports = project.node(device).ok_or_else(invalid)?.ports();
        let port = super::resolve_interface(ports, token.text).ok_or_else(invalid)?;
        project
            .interface_ipv4(Endpoint { node: device, port }, false)
            .map(|ip| Some(ip.address()))
            .ok_or_else(invalid)
    }
}
