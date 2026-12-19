//! IPv4 forwarding over the same virtual Ethernet event queue as end hosts.
use super::*;

pub(super) const ROUTED_NEIGHBOR: u32 = 3;
const MAX_NEIGHBORS: usize = 64;
const MAX_FRAMES_PER_NEIGHBOR: usize = 4;
type Key = (Endpoint, Ipv4Addr);

#[derive(Default)]
pub(super) struct NeighborQueue {
    waiting: BTreeMap<Key, Resolution>,
    timers: BTreeMap<EventId, Key>,
}

struct Resolution {
    sender: Ipv4Addr,
    mac: Mac,
    timer: EventId,
    attempts: u8,
    frames: Vec<Frame>,
}

impl Lab<'_> {
    pub(super) fn host_next_hop(&self, host: &Host, destination: Ipv4Addr) -> Option<Ipv4Addr> {
        if same_network(host.address, destination, host.prefix) {
            return Some(destination);
        }
        let gateway = self
            .lease_gateways
            .get(&host.port)
            .copied()
            .or_else(|| self.project.host_gateway(host.port.node, false))?;
        let subnet = netlab_topology::routing::Network::containing(host.address, host.prefix)?;
        (gateway != host.address && subnet.contains_host(gateway)).then_some(gateway)
    }

    pub(super) fn route_for(
        &self,
        node: NodeId,
        destination: Ipv4Addr,
    ) -> Option<netlab_topology::routing::Choice> {
        use netlab_topology::routing::{Choice, Network};
        let configured = self.project.select_route(node, destination);
        let Some(routes) = self.rip_forwarding.get(&node) else {
            return configured;
        };
        let links = self.project.active_routed_links(node);
        if !HostIpv4::valid_address(destination)
            || links.iter().any(|(_, ip)| {
                ip.address() == destination
                    || Network::containing(ip.address(), ip.prefix())
                        .is_some_and(|n| n.contains(destination) && !n.contains_host(destination))
            })
        {
            return None;
        }
        let learned = routes
            .iter()
            .filter(|(network, route)| {
                network.contains_host(destination)
                    && route.metric < rip::UNREACHABLE
                    && links.iter().any(|(endpoint, ip)| {
                        *endpoint == route.learned_from.via
                            && ip.address() != route.next_hop
                            && Network::containing(ip.address(), ip.prefix())
                                .is_some_and(|n| n.contains_host(route.next_hop))
                    })
            })
            .max_by_key(|(network, _)| network.prefix())
            .map(|(network, route)| Choice {
                destination: *network,
                interface: route.learned_from.via,
                next_hop: route.next_hop,
                connected: false,
            });
        match (configured, learned) {
            (Some(base), Some(rip)) if rip.destination.prefix() > base.destination.prefix() => {
                Some(rip)
            }
            (Some(base), _) => Some(base),
            (None, rip) => rip,
        }
    }

    pub(super) fn route_input(&mut self, at: Endpoint, mut frame: Frame, headers: FrameHeaders) {
        if frame.target == rip::GROUP {
            self.receive_rip(at, &frame);
            return;
        }
        let Some(ip) = self.project.interface_ipv4(at, false) else {
            return;
        };
        // One deterministic station identity per simulated router across its
        // Ethernet interfaces, matching the DHCP service on this router.
        let Ok(mac) = Mac::for_node(at.node) else {
            return;
        };
        match frame.kind {
            Protocol::ArpRequest => {
                if frame.target == ip.address() && frame.to == Mac::BROADCAST {
                    self.emit(
                        at,
                        Frame::new(
                            mac,
                            frame.from,
                            ip.address(),
                            frame.source,
                            Protocol::ArpReply,
                        ),
                    );
                }
            }
            Protocol::ArpReply => {
                if frame.target == ip.address() && frame.to == mac {
                    self.accept_neighbor(at, frame);
                }
            }
            _ if frame.to == Mac::BROADCAST => {}
            _ if frame.to != mac => self.frame_drop(at, Drop::WrongDestinationMac),
            _ => {
                if frame.ttl <= 1 {
                    self.drop(at, Drop::TtlExpired);
                    if frame.kind == Protocol::EchoRequest {
                        self.send_time_exceeded(at.node, mac, frame.source, headers);
                    }
                    return;
                }
                let Some(route) = self.route_for(at.node, frame.target) else {
                    self.drop(at, Drop::NoRoute);
                    return;
                };
                let out = route.interface;
                // Serial links have independent framing and cannot be emitted
                // through the Copper pipeline.
                if !self.neighbors.contains_key(&out) {
                    self.drop(out, Drop::UnsupportedDevice);
                    return;
                }
                let Some(sender) = self.project.interface_ipv4(out, false) else {
                    return;
                };
                frame.ttl -= 1;
                frame.router_ingress = Some(at.port);
                self.send_via(out, sender.address(), mac, route.next_hop, frame);
            }
        }
    }

    fn send_time_exceeded(
        &mut self,
        node: NodeId,
        mac: Mac,
        target: Ipv4Addr,
        headers: FrameHeaders,
    ) {
        let Some(back) = self.route_for(node, target) else {
            return;
        };
        let out = back.interface;
        let Some(ip) = self
            .project
            .interface_ipv4(out, false)
            .filter(|_| self.neighbors.contains_key(&out))
        else {
            return;
        };
        let mut reply = Frame::new(
            mac,
            Mac::BROADCAST,
            ip.address(),
            target,
            Protocol::TimeExceeded,
        );
        reply.data = wire::icmp_quote(headers);
        self.send_via(out, ip.address(), mac, back.next_hop, reply);
    }

    pub(super) fn send_via(
        &mut self,
        egress: Endpoint,
        sender: Ipv4Addr,
        mac: Mac,
        next_hop: Ipv4Addr,
        mut frame: Frame,
    ) {
        let key = (egress, next_hop);
        frame.from = mac;
        if let Some(neighbor) = self
            .arp_cache
            .get(&key)
            .and_then(|entry| entry.fresh(self.engine.snapshot().now, ARP_LIFETIME))
        {
            frame.to = neighbor;
            self.emit(egress, frame);
            return;
        }
        self.arp_cache.remove(&key);
        if let Some(wait) = self.routed_arp.waiting.get_mut(&key) {
            if wait.frames.len() < MAX_FRAMES_PER_NEIGHBOR {
                wait.frames.push(frame);
            } else {
                self.drop(egress, Drop::QueueBudget);
            }
            return;
        }
        if self.routed_arp.waiting.len() >= MAX_NEIGHBORS {
            self.drop(egress, Drop::QueueBudget);
            return;
        }
        self.ask_neighbor(key, sender, mac, 1, vec![frame]);
    }

    fn ask_neighbor(
        &mut self,
        key: Key,
        sender: Ipv4Addr,
        mac: Mac,
        attempts: u8,
        frames: Vec<Frame>,
    ) {
        let (at, address) = key;
        let Some(target) = self.devices.get(&at.node).copied() else {
            return;
        };
        let Ok(Applied::Timer(timer)) = self.engine.apply(Command::Schedule {
            target,
            delay: ARP_RETRY,
            tag: ROUTED_NEIGHBOR,
        }) else {
            self.drop(at, Drop::QueueBudget);
            return;
        };
        self.routed_arp.waiting.insert(
            key,
            Resolution {
                sender,
                mac,
                timer,
                attempts,
                frames,
            },
        );
        self.routed_arp.timers.insert(timer, key);
        if attempts > 1 {
            self.log(Action::ArpRetry {
                at,
                attempt: attempts,
            });
        }
        self.emit(
            at,
            Frame::new(mac, Mac::BROADCAST, sender, address, Protocol::ArpRequest),
        );
    }

    pub(super) fn retry_neighbor(&mut self, timer: EventId) {
        let Some(key) = self.routed_arp.timers.remove(&timer) else {
            return;
        };
        let Some(wait) = self.routed_arp.waiting.remove(&key) else {
            return;
        };
        if wait.attempts < ARP_ATTEMPTS {
            self.ask_neighbor(key, wait.sender, wait.mac, wait.attempts + 1, wait.frames);
        } else {
            self.drop(key.0, Drop::NoArpReply);
        }
    }

    pub(super) fn accept_neighbor(&mut self, at: Endpoint, reply: Frame) {
        let key = (at, reply.source);
        if !self
            .routed_arp
            .waiting
            .get(&key)
            .is_some_and(|wait| reply.target == wait.sender && reply.to == wait.mac)
            || reply.from.0[0] & 1 != 0
        {
            return;
        }
        let Some(wait) = self.routed_arp.waiting.remove(&key) else {
            return;
        };
        self.routed_arp.timers.remove(&wait.timer);
        let _ = self.engine.apply(Command::Cancel(wait.timer));
        self.arp_cache.insert(
            key,
            Timed {
                value: reply.from,
                seen: self.engine.snapshot().now,
            },
        );
        for mut frame in wait.frames {
            frame.to = reply.from;
            self.emit(at, frame);
        }
    }
}

/// One virtual echo probe in the route trace. A silent router is not inferred
/// from the topology: a hop only appears after a real virtual ICMP response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceHop {
    pub ttl: u8,
    pub outcome: TraceOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceOutcome {
    ExpiredAt(Ipv4Addr),
    Reached { address: Ipv4Addr, rtt: Tick },
    NoResponse,
}

/// One ICMP Echo per TTL, capped at 30. Uses only the immutable project;
/// no external sockets, host DNS, or system traceroute.
pub fn project_trace_route(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    max_hops: NonZeroU16,
) -> Result<Vec<TraceHop>, Error> {
    trace_route(
        project,
        &project_hosts(project),
        host_port(source),
        destination,
        max_hops,
        &BTreeMap::new(),
        &Default::default(),
    )
}

pub(super) fn trace_route(
    project: &Project,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    max_hops: NonZeroU16,
    gateways: &BTreeMap<Endpoint, Ipv4Addr>,
    rip_forwarding: &std::sync::Arc<RipForwarding>,
) -> Result<Vec<TraceHop>, Error> {
    let mut result = Vec::new();
    for ttl in 1..=max_hops.get().min(30) as u8 {
        let mut lab = start_probe_with_gateways(
            Cow::Borrowed(project),
            hosts,
            source,
            destination,
            Probe::Echo(32),
            gateways.clone(),
        )?;
        lab.rip_forwarding = rip_forwarding.clone();
        lab.echo_ttl = ttl; // No Echo is sent before initial ARP resolution.
        while lab.step() {}
        let outcome = if let Some(rtt) = lab.rtt {
            TraceOutcome::Reached {
                address: destination,
                rtt,
            }
        } else if let Some(hop) = lab.expired_at {
            TraceOutcome::ExpiredAt(hop)
        } else {
            TraceOutcome::NoResponse
        };
        result.push(TraceHop { ttl, outcome });
        if matches!(outcome, TraceOutcome::Reached { .. }) {
            break;
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied as Edit, Command as Change, Position,
        routing::{Network, Static, Table},
    };

    const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 10);
    const LEFT: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const RIGHT: Ipv4Addr = Ipv4Addr::new(192, 168, 2, 1);
    const TRANSIT_LEFT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const TRANSIT_RIGHT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn lab05a() -> (Project, [Endpoint; 6]) {
        let mut p = Project::default();
        let mut add = |name: &str, profile, x| {
            let Edit::NodeAdded(node) = p
                .apply(Change::Add {
                    profile,
                    name: name.into(),
                    position: Position { x, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual node");
            };
            host_port(node)
        };
        let client = add("PC0", Profile::Computer, 0);
        let r0 = add("R0", Profile::Router, 160);
        let r1 = add("R1", Profile::Router, 320);
        let server = add("PC1", Profile::Computer, 480);
        let r0_transit = Endpoint { port: 1, ..r0 };
        let r1_lan = Endpoint { port: 1, ..r1 };
        for (a, b) in [(client, r0), (r0_transit, r1), (r1_lan, server)] {
            p.apply(Change::Connect { a, b, cable: None }).unwrap();
        }
        for (host, address, gateway) in [(client, CLIENT, LEFT), (server, SERVER, RIGHT)] {
            p.set_running_host_ipv4(host.node, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
            p.set_running_host_gateway(host.node, Some(gateway))
                .unwrap();
        }
        for (port, address, prefix) in [
            (r0, LEFT, 24),
            (r0_transit, TRANSIT_LEFT, 30),
            (r1, TRANSIT_RIGHT, 30),
            (r1_lan, RIGHT, 24),
        ] {
            p.set_running_interface_ipv4(port, Some(HostIpv4::new(address, prefix).unwrap()))
                .unwrap();
        }
        for (router, target, next_hop) in [(r0, SERVER, TRANSIT_RIGHT), (r1, CLIENT, TRANSIT_LEFT)]
        {
            let mut table = Table::default();
            table
                .put(Static {
                    destination: Network::containing(target, 24).unwrap(),
                    next_hop,
                })
                .unwrap();
            p.set_running_static_routes(router.node, table).unwrap();
        }
        (p, [client, r0, r0_transit, r1, r1_lan, server])
    }

    #[test]
    fn bounded_tcp_exchange_uses_routed_ethernet_in_both_directions() {
        let (mut project, [client, r0, transit, _, _, server]) = lab05a();
        let http = NonZeroU16::new(80).unwrap();
        let connection = |project: &Project| {
            tcp::exchange(
                project,
                &project_hosts(project),
                Some(tcp::Listener {
                    socket: tcp::Socket {
                        host: server,
                        port: http,
                    },
                    respond: &|bytes| [b"ok:".as_slice(), bytes].concat(),
                }),
                tcp::Send {
                    from: tcp::Socket {
                        host: client,
                        port: NonZeroU16::new(5000).unwrap(),
                    },
                    destination: SERVER,
                    port: http,
                    data: b"hello",
                },
            )
            .unwrap()
        };
        let report = connection(&project);
        assert_eq!(report.outcome, tcp::Outcome::Received(b"ok:hello".to_vec()));
        assert!(report.trace.iter().any(|e| matches!(e.action,
            Action::Sent { from, protocol: Protocol::Tcp(header), headers, .. }
            if from == transit && header.flags == TcpFlags::Syn
                && headers.macs().0 == Mac::for_node(r0.node).unwrap().0)));
        assert!(report.trace.iter().any(|e| matches!(e.action,
            Action::Sent { from, protocol: Protocol::Tcp(header), .. }
            if from == r0 && header.flags == TcpFlags::SynAck)));
        project.set_running_host_gateway(server.node, None).unwrap();
        let no_return = connection(&project);
        assert_eq!(
            no_return.outcome,
            tcp::Outcome::Failed(Drop::ReplyOffSubnet)
        );
    }

    #[test]
    fn inspection_permits_only_a_response_to_an_admitted_inside_echo() {
        use netlab_topology::{
            acl::{Address, Config, Direction, Kind, List, Port, Rule, Verdict},
            inspect::{Config as Inspection, Protocols},
        };
        let (mut project, [client, r0, transit, _, _, server]) = lab05a();
        let mut acl = Config::default();
        let mut inbound = List::new(Kind::Extended);
        inbound
            .append(Rule {
                verdict: Verdict::Deny,
                source: Address::ANY,
                destination: Address::host(CLIENT),
                protocol: netlab_topology::acl::Protocol::Ip,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        acl.set_list("OUTSIDE_IN".into(), inbound).unwrap();
        acl.assign(transit.port, Direction::In, Some("OUTSIDE_IN"))
            .unwrap();
        project.set_running_acl(r0.node, acl).unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_none()
        );
        let mut inspection = Inspection::default();
        inspection
            .set_policy(
                "traffic".into(),
                Protocols {
                    icmp: true,
                    tcp: false,
                },
            )
            .unwrap();
        inspection
            .bind(r0.port, Direction::In, Some("traffic"))
            .unwrap();
        project.set_running_inspection(r0.node, inspection).unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_some()
        );
        let incoming = project_echo(&project, server.node, CLIENT).unwrap();
        assert!(incoming.rtt.is_none());
        assert!(incoming.trace.iter().any(|e| matches!(e.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: Some(1) } } if at == transit)));
        project
            .set_running_inspection(r0.node, Inspection::default())
            .unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_none()
        );
    }

    #[test]
    fn inspection_tracks_a_routed_virtual_tcp_exchange_and_closes() {
        use netlab_topology::{
            acl::{Address, Config, Direction, Kind, List, Port, Rule, Verdict},
            inspect::{Config as Inspection, Protocols},
        };
        let (mut project, [client, r0, transit, _, _, server]) = lab05a();
        let mut acl = Config::default();
        let mut inbound = List::new(Kind::Extended);
        inbound
            .append(Rule {
                verdict: Verdict::Deny,
                source: Address::ANY,
                destination: Address::host(CLIENT),
                protocol: netlab_topology::acl::Protocol::Tcp,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        acl.set_list("OUTSIDE_IN".into(), inbound).unwrap();
        acl.assign(transit.port, Direction::In, Some("OUTSIDE_IN"))
            .unwrap();
        project.set_running_acl(r0.node, acl).unwrap();
        let http = NonZeroU16::new(80).unwrap();
        let exchange = |p: &Project, from, to, destination, listener: bool| {
            tcp::exchange(
                p,
                &project_hosts(p),
                listener.then_some(tcp::Listener {
                    socket: tcp::Socket {
                        host: to,
                        port: http,
                    },
                    respond: &|body| [b"ok:".as_slice(), body].concat(),
                }),
                tcp::Send {
                    from: tcp::Socket {
                        host: from,
                        port: NonZeroU16::new(5000).unwrap(),
                    },
                    destination,
                    port: http,
                    data: b"network lab",
                },
            )
            .unwrap()
        };
        let denied = |report: &tcp::Report| {
            assert!(matches!(report.outcome, tcp::Outcome::Failed(_)));
            assert!(report.trace.iter().any(|e| matches!(e.action,
                Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: Some(1) } } if at == transit)));
        };
        denied(&exchange(&project, client, server, SERVER, true));
        let mut inspection = Inspection::default();
        inspection
            .set_policy(
                "traffic".into(),
                Protocols {
                    icmp: false,
                    tcp: true,
                },
            )
            .unwrap();
        inspection
            .bind(transit.port, Direction::Out, Some("traffic"))
            .unwrap();
        project.set_running_inspection(r0.node, inspection).unwrap();
        let report = exchange(&project, client, server, SERVER, true);
        assert_eq!(
            report.outcome,
            tcp::Outcome::Received(b"ok:network lab".to_vec())
        );
        assert_eq!(
            report
                .trace
                .iter()
                .filter(|e| matches!(e.action,
            Action::TcpAccepted { header, .. } if header.flags == TcpFlags::FinAck))
                .count(),
            2
        );
        assert_eq!(
            exchange(&project, client, server, SERVER, false).outcome,
            tcp::Outcome::Refused
        );
        denied(&exchange(&project, server, client, CLIENT, true));
        project
            .set_running_inspection(r0.node, Inspection::default())
            .unwrap();
        denied(&exchange(&project, client, server, SERVER, true));
    }

    #[test]
    fn router_enforces_ingress_and_egress_acl_on_live_virtual_frames() {
        use netlab_topology::acl::{Address, Config, Direction, Kind, List, Port, Rule, Verdict};
        let (mut project, [client, r0, transit, _, _, _]) = lab05a();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_some()
        );
        let mut policy = Config::default();
        let mut outside = List::new(Kind::Extended);
        outside
            .append(Rule {
                verdict: Verdict::Deny,
                source: Address::host(SERVER),
                destination: Address::host(CLIENT),
                protocol: netlab_topology::acl::Protocol::Icmp,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        outside
            .append(Rule {
                verdict: Verdict::Permit,
                source: Address::ANY,
                destination: Address::ANY,
                protocol: netlab_topology::acl::Protocol::Ip,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        policy.set_list("OUTSIDE_IN".into(), outside).unwrap();
        policy
            .assign(transit.port, Direction::In, Some("OUTSIDE_IN"))
            .unwrap();
        project.set_running_acl(r0.node, policy.clone()).unwrap();
        let incoming = project_echo(&project, client.node, SERVER).unwrap();
        assert!(incoming.rtt.is_none());
        assert!(incoming.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: Some(1) } } if at == transit)));
        assert!(incoming.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Sent {
                protocol: Protocol::ArpRequest,
                ..
            }
        )));
        policy.assign(transit.port, Direction::In, None).unwrap();
        policy
            .set_list("NO_OUT".into(), List::new(Kind::Extended))
            .unwrap();
        policy
            .assign(transit.port, Direction::Out, Some("NO_OUT"))
            .unwrap();
        project.set_running_acl(r0.node, policy).unwrap();
        let outgoing = project_echo(&project, client.node, SERVER).unwrap();
        assert!(outgoing.rtt.is_none());
        assert!(outgoing.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::Out, rule: None } } if at == transit)));
        assert!(!outgoing.trace.iter().any(|entry| matches!(entry.action, Action::Sent { from, protocol: Protocol::EchoRequest, .. } if from == transit)));
        project.set_running_acl(r0.node, Config::default()).unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_some()
        );
    }

    #[test]
    fn rip_exchanges_virtual_frames_and_forwarding_converges_after_a_port_flap() {
        let (mut project, [client, r0, transit, r1, lan, server]) = lab05a();
        for (router, passive) in [(r0, r0.port), (r1, lan.port)] {
            project
                .set_running_static_routes(router.node, Table::default())
                .unwrap();
            project
                .set_running_rip_config(
                    router.node,
                    netlab_topology::rip::Config::new(
                        vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                        vec![passive],
                    ),
                )
                .unwrap();
        }
        let unchanged = project.clone();
        let mut session = rip::Session::new(&project).unwrap();
        let destination_network = Network::containing(SERVER, 24).unwrap();
        let find_route = |session: &rip::Session| {
            session
                .routes(r0.node)
                .find(|(network, _)| *network == destination_network)
                .map(|(_, route)| route)
        };
        assert!(find_route(&session).is_none());
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_none());
        session.advance(Tick(10)).unwrap();
        assert_eq!(find_route(&session).unwrap().next_hop, TRANSIT_RIGHT);
        assert!(session.trace().iter().any(|entry| matches!(entry.action,
            Action::Sent { from, protocol: Protocol::Udp { source, destination }, headers, .. }
            if source.get() == 520 && destination.get() == 520 && from == transit && headers.addresses() == (TRANSIT_LEFT, rip::GROUP))));
        assert!(!session.trace().iter().any(|entry| matches!(entry.action,
            Action::Sent { from, protocol: Protocol::Udp { destination, .. }, .. } if destination.get() == 520 && (from == r0 || from == lan))));
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_some());
        assert!(session.echo(server.node, CLIENT).unwrap().rtt.is_some());
        let trace = session
            .trace_route(client.node, SERVER, NonZeroU16::new(4).unwrap())
            .unwrap();
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[0].outcome, TraceOutcome::ExpiredAt(LEFT));
        assert_eq!(trace[1].outcome, TraceOutcome::ExpiredAt(TRANSIT_RIGHT));
        assert!(matches!(
            trace[2].outcome,
            TraceOutcome::Reached {
                address: SERVER,
                ..
            }
        ));
        session.set_port(transit, false).unwrap();
        assert_eq!(find_route(&session).unwrap().metric, rip::UNREACHABLE);
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_none());
        session.advance(Tick(4 * TICKS_PER_SECOND)).unwrap();
        session.set_port(transit, true).unwrap();
        session.advance(Tick(7 * TICKS_PER_SECOND)).unwrap();
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_some());
        assert_eq!(project, unchanged);
    }

    #[test]
    fn passive_transit_learns_without_advertising_or_using_static_fallback() {
        let (mut project, [client, r0, transit, r1, lan, _]) = lab05a();
        for (router, passive) in [(r0, vec![r0.port, transit.port]), (r1, vec![lan.port])] {
            project
                .set_running_static_routes(router.node, Table::default())
                .unwrap();
            project
                .set_running_rip_config(
                    router.node,
                    netlab_topology::rip::Config::new(
                        vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                        passive,
                    ),
                )
                .unwrap();
        }
        let mut session = rip::Session::new(&project).unwrap();
        session.advance(Tick(70 * TICKS_PER_SECOND)).unwrap();
        let server_lan = Network::containing(SERVER, 24).unwrap();
        let client_lan = Network::containing(CLIENT, 24).unwrap();
        assert!(session.routes(r0.node).any(|(prefix, route)| {
            prefix == server_lan && route.next_hop == TRANSIT_RIGHT && route.metric == 2
        }));
        assert!(
            !session
                .routes(r1.node)
                .any(|(prefix, _)| prefix == client_lan)
        );
        assert!(session.trace().iter().any(|entry| matches!(entry.action,
            Action::DatagramDelivered { at, port, .. } if at == transit && port.get() == 520)));
        assert!(!session.trace().iter().any(|entry| matches!(entry.action,
            Action::Sent { from, protocol: Protocol::Udp { destination, .. }, .. }
            if from == transit && destination.get() == 520)));
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_none());
    }

    #[test]
    fn rip_probe_combines_dhcp_gateway_and_port_changes_without_resetting_clock() {
        let (mut project, [pc, r0, transit, r1, _, _]) = lab05a();
        for router in [r0, r1] {
            project
                .set_running_static_routes(router.node, Table::default())
                .unwrap();
            project
                .set_running_rip_config(
                    router.node,
                    netlab_topology::rip::Config::new(
                        vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                        vec![],
                    ),
                )
                .unwrap();
        }
        project.set_running_dhcp_client(pc.node, true).unwrap();
        let pool = dhcp::Pool::new(CLIENT, 24, 1, Some(LEFT), None, &[]).unwrap();
        let mut dhcp = DhcpSession::new(&project, r0, pool).unwrap();
        let lease = dhcp.acquire(pc, 7).unwrap().address.unwrap();
        assert_eq!(lease.router, Some(LEFT));
        let mut rip = rip::Session::new(&project).unwrap();
        let t = Tick(TICKS_PER_SECOND);
        rip.advance(t).unwrap();
        assert_eq!(rip.echo(pc.node, SERVER), Err(Error::UnknownSource));
        assert!(
            rip.echo_with_dhcp(pc.node, SERVER, Some(&dhcp))
                .unwrap()
                .rtt
                .is_some()
        );
        assert_eq!(
            rip.trace_with_dhcp(pc.node, SERVER, NonZeroU16::new(4).unwrap(), Some(&dhcp))
                .unwrap()
                .len(),
            3
        );
        let mut changed = project.clone();
        changed.set_running_port(transit, false).unwrap();
        assert!(rip.sync_port_states(&changed));
        assert_eq!(rip.time(), t);
        assert!(
            rip.echo_with_dhcp(pc.node, SERVER, Some(&dhcp))
                .unwrap()
                .rtt
                .is_none()
        );
        changed.set_running_rip_config(r0.node, None).unwrap();
        assert!(!rip.sync_port_states(&changed));
        assert_eq!(project.host_gateway(pc.node, false), None);
    }

    #[test]
    fn trace_requires_icmp_return_path_and_stops_at_the_destination() {
        let (mut p, [pc, r0, _, r1, _, _]) = lab05a();
        let limit = NonZeroU16::new(4).unwrap();
        let trace = project_trace_route(&p, pc.node, SERVER, limit).unwrap();
        assert_eq!(trace.len(), 3);
        assert_eq!(
            trace[0],
            TraceHop {
                ttl: 1,
                outcome: TraceOutcome::ExpiredAt(LEFT)
            }
        );
        assert_eq!(
            trace[1],
            TraceHop {
                ttl: 2,
                outcome: TraceOutcome::ExpiredAt(TRANSIT_RIGHT)
            }
        );
        assert!(matches!(
            trace[2],
            TraceHop {
                ttl: 3,
                outcome: TraceOutcome::Reached {
                    address: SERVER,
                    ..
                }
            }
        ));
        p.set_running_static_routes(r1.node, Table::default())
            .unwrap();
        let trace = project_trace_route(&p, pc.node, SERVER, limit).unwrap();
        assert_eq!(trace.len(), 4);
        assert_eq!(trace[0].outcome, TraceOutcome::ExpiredAt(LEFT));
        assert!(
            trace[1..]
                .iter()
                .all(|hop| hop.outcome == TraceOutcome::NoResponse)
        );
        assert!(p.static_routes(r0.node, false).is_some());
    }

    #[test]
    fn echo_crosses_two_routers_and_preserves_ipv4_addresses() {
        let (p, [client, r0, r0_transit, _, r1_lan, server]) = lab05a();
        let report = project_echo(&p, client.node, SERVER).unwrap();
        assert!(report.rtt.is_some(), "{:#?}", report.trace);
        assert_eq!(
            report.neighbor,
            Some((LEFT, Mac::for_node(r0.node).unwrap().0))
        );
        let sent: Vec<_> = report
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent {
                    from,
                    protocol: Protocol::EchoRequest,
                    headers,
                    ..
                } => {
                    assert_eq!(headers.addresses(), (CLIENT, SERVER));
                    Some((from, headers.ipv4().unwrap().0, headers.macs()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            sent.iter()
                .map(|&(from, ttl, _)| (from, ttl))
                .collect::<Vec<_>>(),
            [(client, 64), (r0_transit, 63), (r1_lan, 62)]
        );
        assert_eq!(sent[2].2.1, Mac::for_node(server.node).unwrap().0);
        assert_ne!(sent[0].2.0, sent[1].2.0);
        assert_ne!(sent[1].2.0, sent[2].2.0);
        assert!(project_echo(&p, server.node, CLIENT).unwrap().rtt.is_some());
    }

    #[test]
    fn routes_echo_and_trace_with_gateway_from_a_real_dhcp_ack() {
        let (mut p, [pc, r0, _, _, _, server]) = lab05a();
        p.set_running_dhcp_client(pc.node, true).unwrap();
        assert_eq!(p.host_ipv4(pc.node, false), None);
        assert_eq!(p.host_gateway(pc.node, false), None);
        let pool = dhcp::Pool::new(CLIENT, 24, 1, Some(LEFT), None, &[]).unwrap();
        let mut dhcp = DhcpSession::new(&p, r0, pool).unwrap();
        assert_eq!(dhcp.echo(pc, SERVER), Err(Error::UnknownSource));
        let lease = dhcp.acquire(pc, 7).unwrap().address.unwrap();
        assert_eq!(lease.lease.address, CLIENT);
        assert_eq!(lease.router, Some(LEFT));
        assert!(dhcp.echo(pc, SERVER).unwrap().rtt.is_some());
        assert!(dhcp.echo(server, CLIENT).unwrap().rtt.is_some());
        let hops = dhcp
            .trace_route(pc, SERVER, NonZeroU16::new(4).unwrap())
            .unwrap();
        assert_eq!(hops.len(), 3);
        assert!(matches!(
            hops[2].outcome,
            TraceOutcome::Reached {
                address: SERVER,
                ..
            }
        ));
        assert_eq!(p.host_ipv4(pc.node, false), None);
        assert_eq!(p.host_gateway(pc.node, false), None);
    }

    #[test]
    fn missing_return_route_or_host_gateway_does_not_fake_success() {
        let (mut p, [client, _, _, _, r1_lan, server]) = lab05a();
        let routes = p.static_routes(r1_lan.node, false).unwrap().clone();
        p.set_running_static_routes(r1_lan.node, Table::default())
            .unwrap();
        let report = project_echo(&p, client.node, SERVER).unwrap();
        assert!(report.rtt.is_none());
        assert!(report.trace.iter().any(|e| matches!(e.action, Action::Received { at, protocol: Protocol::EchoRequest, .. } if at == server)));
        assert!(report.trace.iter().any(|e| e.action
            == Action::Dropped {
                at: r1_lan,
                reason: Drop::NoRoute
            }));
        p.set_running_static_routes(r1_lan.node, routes).unwrap();
        assert!(project_echo(&p, client.node, SERVER).unwrap().rtt.is_some());
        p.set_running_host_gateway(server.node, None).unwrap();
        let report = project_echo(&p, client.node, SERVER).unwrap();
        assert!(report.rtt.is_none());
        assert!(report.trace.iter().any(|e| e.action
            == Action::Dropped {
                at: server,
                reason: Drop::ReplyOffSubnet
            }));
        assert!(
            project_echo(&p, server.node, CLIENT)
                .unwrap()
                .trace
                .iter()
                .any(|e| e.action
                    == Action::Dropped {
                        at: server,
                        reason: Drop::OffSubnet
                    })
        );
    }

    #[test]
    fn unresolved_router_neighbor_retries_only_on_selected_interface() {
        let (mut p, [client, _, _, _, r1_lan, _]) = lab05a();
        let unused = Ipv4Addr::new(192, 168, 2, 222);
        let report = project_echo(&p, client.node, unused).unwrap();
        assert!(report.rtt.is_none());
        let requests: Vec<_> = report
            .trace
            .iter()
            .filter_map(|e| match e.action {
                Action::Sent {
                    from,
                    protocol: Protocol::ArpRequest,
                    headers,
                    ..
                } if headers.addresses().1 == unused => Some(from),
                _ => None,
            })
            .collect();
        assert_eq!(requests, vec![r1_lan; usize::from(ARP_ATTEMPTS)]);
        assert!(report.trace.iter().any(|e| e.action
            == Action::Dropped {
                at: r1_lan,
                reason: Drop::NoArpReply
            }));
        // Recover independently using the tested project without stale ARP state.
        p.set_running_host_gateway(client.node, Some(LEFT)).unwrap();
        assert!(project_echo(&p, client.node, SERVER).unwrap().rtt.is_some());
    }
}
