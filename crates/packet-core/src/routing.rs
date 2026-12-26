//! IPv4 forwarding over the same virtual Ethernet event queue as end hosts.
use super::*;

pub(super) const ROUTED_NEIGHBOR: u32 = 3;
const MAX_NEIGHBORS: usize = 64;
const MAX_FRAMES_PER_NEIGHBOR: usize = 4;
/// Link-local forwarding and neighbor identity. A tagged lane never shares
/// reachability or queued frames with the untagged parent or another VLAN.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Lane {
    Physical {
        endpoint: Endpoint,
        vlan: Option<VlanId>,
    },
    Switch(svi::InterfaceId),
}

impl Lane {
    pub(super) fn untagged(endpoint: Endpoint) -> Self {
        Self::Physical {
            endpoint,
            vlan: None,
        }
    }

    pub(super) fn physical(self) -> Option<Endpoint> {
        match self {
            Self::Physical { endpoint, .. } => Some(endpoint),
            Self::Switch(_) => None,
        }
    }

    pub(super) fn active(self, lab: &Lab<'_>) -> bool {
        match self {
            Self::Physical { endpoint, .. } => {
                lab.neighbors.contains_key(&endpoint)
                    || lab.serial_peers.contains_key(&endpoint)
                    || lab.fiber_peers.contains_key(&endpoint)
            }
            Self::Switch(id) => lab.switch_interface_state(id) == Some(svi::State::Up),
        }
    }

    pub(super) fn emit(self, lab: &mut Lab<'_>, mut frame: Frame) {
        match self {
            Self::Physical { endpoint, vlan } => {
                frame.vlan = vlan;
                lab.emit(endpoint, frame);
            }
            Self::Switch(id) if self.active(lab) => lab.forward_switch_vlan(id, None, frame),
            Self::Switch(_) => {}
        }
    }
}

pub(super) type Key = (Lane, Ipv4Addr);

#[derive(Default)]
pub(super) struct NeighborQueue {
    waiting: BTreeMap<Key, Resolution>,
    timers: BTreeMap<EventId, Key>,
}

struct Resolution {
    at: Endpoint,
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

    fn physical_route_for(
        &self,
        node: NodeId,
        destination: Ipv4Addr,
    ) -> Option<netlab_topology::routing::Choice> {
        use netlab_topology::routing::{Choice, Network};
        let configured = self.project.select_route(node, destination);
        let rip = self.rip_forwarding.get(&node);
        let ospf = self.ospf_forwarding.get(&node);
        let eigrp = self.eigrp_forwarding.get(&node);
        if rip.is_none() && ospf.is_none() && eigrp.is_none() {
            return configured;
        }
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
        let rip_choice = rip
            .into_iter()
            .flatten()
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
        let ospf_choice = ospf
            .into_iter()
            .flatten()
            .filter_map(|route| {
                let (ospf::NetworkPrefix::V4(network), std::net::IpAddr::V4(next_hop)) =
                    (route.prefix, route.next_hop)
                else {
                    return None;
                };
                (network.contains_host(destination)
                    && links.iter().any(|(port, ip)| {
                        *port == route.interface
                            && ip.address() != next_hop
                            && Network::containing(ip.address(), ip.prefix())
                                .is_some_and(|attached| attached.contains_host(next_hop))
                    }))
                .then_some(Choice {
                    destination: network,
                    interface: route.interface,
                    next_hop,
                    connected: false,
                })
            })
            .max_by_key(|route| route.destination.prefix());
        let eigrp_choice = eigrp
            .into_iter()
            .flatten()
            .filter(|route| {
                route.network.contains_host(destination)
                    && links.iter().any(|(port, ip)| {
                        *port == route.interface
                            && ip.address() != route.next_hop
                            && Network::containing(ip.address(), ip.prefix())
                                .is_some_and(|attached| attached.contains_host(route.next_hop))
                    })
            })
            .max_by_key(|route| route.network.prefix())
            .map(|route| Choice {
                destination: route.network,
                interface: route.interface,
                next_hop: route.next_hop,
                connected: false,
            });
        // Longest prefix, then configured > internal EIGRP > OSPF > RIP.
        [
            (configured, 3),
            (eigrp_choice, 2),
            (ospf_choice, 1),
            (rip_choice, 0),
        ]
        .into_iter()
        .filter_map(|(choice, priority)| Some((choice?, priority)))
        .max_by_key(|(choice, priority)| (choice.destination.prefix(), *priority))
        .map(|(choice, _)| choice)
    }

    pub(super) fn tagged_parent(&self, at: Endpoint) -> bool {
        self.project
            .subinterfaces(at.node, false)
            .is_some_and(|cfg| cfg.uses_parent(at.port))
    }

    fn tagged_ip(&self, at: Endpoint, vlan: VlanId) -> Option<HostIpv4> {
        self.project
            .subinterfaces(at.node, false)?
            .get(netlab_topology::subinterface::Id {
                parent: at.port,
                vlan,
            })
            .map(|entry| entry.ipv4)
    }

    pub(super) fn router_accepts_vlan(&self, at: Endpoint, vlan: Option<VlanId>) -> bool {
        match vlan {
            Some(id) => self.tagged_ip(at, id).is_some(),
            None => !self.tagged_parent(at),
        }
    }

    pub(super) fn route_for(
        &self,
        node: NodeId,
        destination: Ipv4Addr,
    ) -> Option<(Lane, HostIpv4, Ipv4Addr)> {
        if !HostIpv4::valid_address(destination) {
            return None;
        }
        if let Some(config) = self.project.subinterfaces(node, false) {
            for entry in config.interfaces() {
                let Some(network) = entry.network().filter(|n| n.contains(destination)) else {
                    continue;
                };
                let endpoint = Endpoint {
                    node,
                    port: entry.id.parent,
                };
                // A configured local prefix must never fall back to a
                // physical default route, even with its trunk unavailable.
                return (destination != entry.ipv4.address()
                    && network.contains_host(destination)
                    && self.project.link_state(endpoint) == Some(netlab_topology::LinkState::Up))
                .then_some((
                    Lane::Physical {
                        endpoint,
                        vlan: Some(entry.id.vlan),
                    },
                    entry.ipv4,
                    destination,
                ));
            }
        }
        let route = self.physical_route_for(node, destination)?;
        let ip = self.project.interface_ipv4(route.interface, false)?;
        Some((Lane::untagged(route.interface), ip, route.next_hop))
    }

    pub(super) fn route_input(&mut self, at: Endpoint, mut frame: Frame, headers: FrameHeaders) {
        if Self::is_rip_frame(&frame) {
            if frame.vlan.is_none() {
                self.receive_rip(at, &frame);
            }
            return;
        }
        let lane = Lane::Physical {
            endpoint: at,
            vlan: frame.vlan,
        };
        let ip = match frame.vlan {
            Some(id) => self.tagged_ip(at, id),
            None => self.project.interface_ipv4(at, false),
        };
        let Some(ip) = ip else { return };
        // One deterministic station identity per simulated router across its
        // Ethernet interfaces, matching the DHCP service on this router.
        let Ok(mac) = Mac::for_node(at.node) else {
            return;
        };
        let virtual_gateway = self
            .virtual_gateways
            .get(&at)
            .copied()
            .filter(|_| frame.vlan.is_none());
        let virtual_destination = virtual_gateway.is_some_and(|(_, addr)| frame.to == addr);
        match frame.kind {
            Protocol::ArpRequest => {
                if frame.to != Mac::BROADCAST {
                    return;
                }
                let identity = if frame.target == ip.address() {
                    Some((ip.address(), mac))
                } else {
                    virtual_gateway.filter(|(address, _)| frame.target == *address)
                };
                if let Some((address, source_mac)) = identity {
                    lane.emit(
                        self,
                        Frame::new(
                            source_mac,
                            frame.from,
                            address,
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
            _ if frame.to != mac && !virtual_destination => {
                self.frame_drop(at, Drop::WrongDestinationMac)
            }
            _ if self.device_local_ipv4(at.node, frame.target) => {
                // Locally addressed traffic is delivered before applying transit TTL.
                if self.accept_device_echo(at, &frame) {
                    return;
                }
                if matches!(frame.kind, Protocol::Tcp(_)) {
                    let endpoint = self.project.node(at.node).and_then(|node| {
                        node.ports().iter().find_map(|(port, _)| {
                            let endpoint = Endpoint {
                                node: at.node,
                                port,
                            };
                            self.project
                                .interface_ipv4(endpoint, false)
                                .filter(|ip| ip.address() == frame.target)
                                .map(|_| endpoint)
                        })
                    });
                    if let Some(endpoint) = endpoint
                        && self.receive_management_tcp(endpoint, frame.clone())
                    {
                        return;
                    }
                }
                if frame.kind == Protocol::EchoRequest
                    && let Some((out, sender, next_hop)) = self.route_for(at.node, frame.source)
                {
                    let mut reply = Frame::new(
                        mac,
                        Mac::BROADCAST,
                        frame.target,
                        frame.source,
                        Protocol::EchoReply,
                    );
                    reply.data = frame.data;
                    reply.echo_id_sequence = frame.echo_id_sequence;
                    self.send_on(out, at, sender.address(), mac, next_hop, reply);
                }
            }
            // This model uses the virtual IP only as a next hop, not a local ICMP service.
            _ if virtual_gateway.is_some_and(|(address, _)| frame.target == address) => {}
            _ => {
                if frame.ttl <= 1 {
                    self.drop(at, Drop::TtlExpired);
                    if frame.kind == Protocol::EchoRequest {
                        self.send_time_exceeded(at.node, mac, frame.source, headers);
                    }
                    return;
                }
                let Ok(reversed) = self.reverse_nat(at, &mut frame) else {
                    self.frame_drop(at, Drop::NatUnavailable);
                    return;
                };
                let Some((out, sender, next_hop)) = self.route_for(at.node, frame.target) else {
                    self.drop(at, Drop::NoRoute);
                    return;
                };
                if reversed && !self.nat_is_inside_lane(at.node, out) {
                    self.frame_drop(at, Drop::NatUnavailable);
                    return;
                }
                let ingress_tagged = frame.vlan.is_some();
                let tagged = ingress_tagged || !matches!(out, Lane::Physical { vlan: None, .. });
                if !self.zones_allow(at, out.physical(), tagged, &frame) {
                    self.frame_drop(at, Drop::FirewallDenied);
                    return;
                }
                frame.ttl -= 1;
                frame.router_ingress = Some(at.port);
                frame.router_ingress_tagged = ingress_tagged;
                self.send_on(out, at, sender.address(), mac, next_hop, frame);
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
        let Some((out, ip, next_hop)) = self.route_for(node, target) else {
            return;
        };
        let Some(at) = out.physical().filter(|_| out.active(self)) else {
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
        self.send_on(out, at, ip.address(), mac, next_hop, reply);
    }

    pub(super) fn send_via(
        &mut self,
        egress: Endpoint,
        sender: Ipv4Addr,
        mac: Mac,
        next_hop: Ipv4Addr,
        frame: Frame,
    ) {
        self.send_on(Lane::untagged(egress), egress, sender, mac, next_hop, frame);
    }

    pub(super) fn send_on(
        &mut self,
        lane: Lane,
        context: Endpoint,
        sender: Ipv4Addr,
        mac: Mac,
        next_hop: Ipv4Addr,
        mut frame: Frame,
    ) {
        let egress = lane.physical().unwrap_or(context);
        let key = (lane, next_hop);
        frame.from = mac;
        if let Some(physical) = lane.physical()
            && let Some(&(peer, _)) = self.serial_peers.get(&physical)
        {
            if self
                .project
                .interface_ipv4(peer, false)
                .map(|ip| ip.address())
                != Some(next_hop)
            {
                self.drop(egress, Drop::SerialNextHop);
                return;
            }
            // In-memory peer identity for existing router checks, not a MAC
            // transmitted on the point-to-point link.
            if let Ok(identity) = Mac::for_node(peer.node) {
                frame.to = identity;
                lane.emit(self, frame);
            }
            return;
        }
        if !lane.active(self) {
            self.drop(egress, Drop::UnsupportedDevice);
            return;
        }
        if let Some(neighbor) = self
            .arp_cache
            .get(&key)
            .and_then(|entry| entry.fresh(self.engine.snapshot().now, ARP_LIFETIME))
        {
            frame.to = neighbor;
            lane.emit(self, frame);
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
        self.ask_neighbor(key, egress, sender, mac, 1, vec![frame]);
    }

    fn ask_neighbor(
        &mut self,
        key: Key,
        at: Endpoint,
        sender: Ipv4Addr,
        mac: Mac,
        attempts: u8,
        frames: Vec<Frame>,
    ) {
        let (lane, address) = key;
        if !lane.active(self) {
            self.drop(at, Drop::NoArpReply);
            return;
        }
        let owner = match lane {
            Lane::Physical { endpoint, .. } => endpoint.node,
            Lane::Switch(id) => id.switch,
        };
        let Some(target) = self.devices.get(&owner).copied() else {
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
                at,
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
        lane.emit(
            self,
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
            self.ask_neighbor(
                key,
                wait.at,
                wait.sender,
                wait.mac,
                wait.attempts + 1,
                wait.frames,
            );
        } else {
            self.drop(wait.at, Drop::NoArpReply);
        }
    }

    pub(super) fn accept_neighbor(&mut self, at: Endpoint, reply: Frame) {
        let lane = Lane::Physical {
            endpoint: at,
            vlan: reply.vlan,
        };
        self.accept_neighbor_on(lane, &reply);
    }

    pub(super) fn accept_neighbor_on(&mut self, lane: Lane, reply: &Frame) {
        let key = (lane, reply.source);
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
            lane.emit(self, frame);
        }
    }
}

/// One virtual echo probe in the route trace. A silent router is not inferred
/// from the topology: a hop only appears after a real virtual ICMP response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TraceHop {
    pub ttl: u8,
    pub outcome: TraceOutcome,
    /// Round trip from the actual Echo transmission to the accepted ICMP reply
    /// (Echo Reply or Time Exceeded); absent for silent hops.
    pub response_rtt: Option<Tick>,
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
        &Default::default(),
        &Default::default(),
    )
}

#[derive(Default)]
pub(super) struct DynamicSnapshots {
    pub rip: std::sync::Arc<RipForwarding>,
    pub ospf: std::sync::Arc<OspfForwarding>,
    pub eigrp: std::sync::Arc<EigrpForwarding>,
}

pub(super) fn trace_route(
    project: &Project,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    max_hops: NonZeroU16,
    network: &LeaseNetwork,
    tables: &DynamicSnapshots,
) -> Result<Vec<TraceHop>, Error> {
    let mut result = Vec::new();
    for ttl in 1..=max_hops.get().min(30) as u8 {
        let mut lab = start_leased_probe(
            Cow::Borrowed(project),
            hosts,
            source,
            destination,
            Probe::Echo(32),
            network.clone(),
        )?;
        lab.rip_forwarding = tables.rip.clone();
        lab.ospf_forwarding = tables.ospf.clone();
        lab.eigrp_forwarding = tables.eigrp.clone();
        lab.echo_ttl = ttl; // No Echo is sent before initial ARP resolution.
        while lab.step() {}
        let outcome = if let Some(rtt) = lab.rtt {
            TraceOutcome::Reached {
                address: destination,
                rtt,
            }
        } else if let Some((hop, _)) = lab.expired_at {
            TraceOutcome::ExpiredAt(hop)
        } else {
            TraceOutcome::NoResponse
        };
        result.push(TraceHop {
            ttl,
            outcome,
            response_rtt: lab.rtt.or_else(|| lab.expired_at.map(|(_, rtt)| rtt)),
        });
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
        lab05a_with_server(Profile::Computer)
    }

    fn lab05a_with_server(server_profile: Profile) -> (Project, [Endpoint; 6]) {
        routed_lab(server_profile, false)
    }

    fn routed_lab(server_profile: Profile, three_copper_ports: bool) -> (Project, [Endpoint; 6]) {
        let mut p = Project::default();
        let mut add = |name: &str, profile, x| {
            let position = Position { x, y: 0 };
            let change = if three_copper_ports && name == "R0" {
                Change::AddCustom {
                    profile,
                    layout: netlab_topology::CustomLayout {
                        copper: 3,
                        fast_ethernet: 0,
                        uplink: 0,
                    },
                    name: name.into(),
                    position,
                }
            } else {
                Change::Add {
                    profile,
                    name: name.into(),
                    position,
                }
            };
            let Edit::NodeAdded(node) = p.apply(change).unwrap() else {
                panic!("expected virtual node");
            };
            host_port(node)
        };
        let client = add("PC0", Profile::Computer, 0);
        let r0 = add("R0", Profile::Router, 160);
        let r1 = add("R1", Profile::Router, 320);
        let server = add("PC1", server_profile, 480);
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

    const NAT_ALIAS: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 42);

    fn udp_nat_lab(dynamic: Option<netlab_topology::nat::Dynamic>) -> (Project, [Endpoint; 6]) {
        use netlab_topology::nat::{Config, Mapping};
        let (mut project, ports @ [_, r0, r0_transit, r1, _, _]) =
            lab05a_with_server(Profile::Server);
        let static_maps = if dynamic.is_none() {
            vec![Mapping {
                inside: CLIENT,
                translated: NAT_ALIAS,
            }]
        } else {
            vec![]
        };
        let policy =
            Config::new(vec![r0.port], vec![r0_transit.port], static_maps, dynamic).unwrap();
        project.set_running_nat(r0.node, Some(policy)).unwrap();
        let mut routes = Table::default();
        routes
            .put(Static {
                destination: Network::new(NAT_ALIAS, 32).unwrap(),
                next_hop: TRANSIT_LEFT,
            })
            .unwrap();
        project.set_running_static_routes(r1.node, routes).unwrap();
        (project, ports)
    }

    fn pat_policy() -> netlab_topology::nat::Dynamic {
        netlab_topology::nat::Dynamic::Pat {
            source: Network::containing(CLIENT, 24).unwrap(),
            address: NAT_ALIAS,
            first_port: NonZeroU16::new(4000).unwrap(),
            last_port: NonZeroU16::new(4001).unwrap(),
        }
    }

    fn nat_datagram(
        from: Endpoint,
        to: Ipv4Addr,
        source: u16,
        destination: u16,
    ) -> UdpSend<'static> {
        UdpSend {
            from: UdpBinding {
                host: from,
                port: NonZeroU16::new(source).unwrap(),
            },
            destination: to,
            port: NonZeroU16::new(destination).unwrap(),
            data: b"netlab",
        }
    }

    fn zone_policy(
        action: Option<netlab_topology::firewall::Action>,
        protocol: netlab_topology::firewall::Protocol,
        reverse: bool,
    ) -> netlab_topology::firewall::Config {
        use netlab_topology::firewall::{Config, Member, Rule, Zone};
        let inside = Zone::try_from(1).unwrap();
        let outside = Zone::try_from(2).unwrap();
        let (from, to) = if reverse {
            (outside, inside)
        } else {
            (inside, outside)
        };
        Config::new(
            vec![
                Member {
                    port: 0,
                    zone: inside,
                },
                Member {
                    port: 1,
                    zone: outside,
                },
            ],
            action
                .map(|action| Rule {
                    from,
                    to,
                    protocol,
                    action,
                })
                .into_iter()
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn zone_rule_pass_is_directional_and_never_granted_by_static_nat() {
        use netlab_topology::firewall::{Action as Rule, Protocol as Class};
        let (mut project, [client, router, transit, _, _, server]) = udp_nat_lab(None);
        let request = nat_datagram(client, SERVER, 12000, 7000);
        let reply = nat_datagram(server, NAT_ALIAS, 7000, 12000);
        let hosts = project_hosts(&project);
        let bindings = [request.from, reply.from];
        for selection in [
            None,
            Some(Rule::Drop),
            Some(Rule::Inspect),
            Some(Rule::Pass),
        ] {
            project
                .set_running_firewall(router.node, Some(zone_policy(selection, Class::Udp, false)))
                .unwrap();
            let report = run_udp(&project, &hosts, &bindings, request).unwrap();
            if matches!(selection, Some(Rule::Pass | Rule::Inspect)) {
                assert_eq!(report.received.unwrap().from.0, NAT_ALIAS);
                assert_eq!(report.nat_hits[&router.node].outbound, 1);
            } else {
                assert!(report.received.is_none() && !report.nat_hits.contains_key(&router.node));
                assert!(report.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == router)));
                // Policy failed before neighbor resolution could send toward the outside.
                assert!(!report.trace.iter().any(|event| matches!(event.action, Action::Sent { from, protocol: Protocol::ArpRequest, .. } if from == transit)));
            }
            let report = run_udp(&project, &hosts, &bindings, reply).unwrap();
            assert!(report.received.is_none() && !report.nat_hits.contains_key(&router.node));
            assert!(report.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
        }
        project
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Pass), Class::Udp, true)),
            )
            .unwrap();
        let report = run_udp(&project, &hosts, &bindings, reply).unwrap();
        assert_eq!(report.received.unwrap().to, request.from);
        assert_eq!(report.nat_hits[&router.node].inbound, 1);
    }

    #[test]
    fn unassigned_and_tagged_lanes_do_not_inherit_a_zone() {
        use netlab_topology::firewall::{Action as Rule, Protocol as Class};
        let (mut project, [client, router, transit, _, _, _]) = udp_nat_lab(None);
        project
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Pass), Class::Udp, false)),
            )
            .unwrap();
        let hosts = project_hosts(&project);
        let registration = nat_datagram(client, SERVER, 12000, 7000);
        let lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            client,
            SERVER,
            Probe::Udp {
                send: registration,
                bindings: Default::default(),
            },
        )
        .unwrap();
        let frame = Frame::new(
            Mac::for_node(router.node).unwrap(),
            Mac::BROADCAST,
            CLIENT,
            SERVER,
            Protocol::Udp {
                source: registration.from.port,
                destination: registration.port,
            },
        );
        assert!(lab.zones_allow(router, Some(transit), false, &frame));
        assert!(!lab.zones_allow(router, Some(transit), true, &frame));
        assert!(!lab.zones_allow(router, Some(Endpoint { port: 2, ..transit }), false, &frame));
        assert!(!lab.zones_allow(router, None, false, &frame));
        let echo = Frame::new(
            Mac::for_node(router.node).unwrap(),
            Mac::BROADCAST,
            CLIENT,
            SERVER,
            Protocol::EchoRequest,
        );
        assert!(!lab.zones_allow(router, Some(transit), false, &echo));
    }

    #[test]
    fn queued_frame_rechecks_zone_policy_after_router_change() {
        use netlab_topology::firewall::{Action as Rule, Protocol as Class};
        let (mut project, [client, router, transit, _, _, server]) =
            udp_nat_lab(Some(pat_policy()));
        project
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Pass), Class::Udp, false)),
            )
            .unwrap();
        let hosts = project_hosts(&project);
        let registration = nat_datagram(client, SERVER, 12000, 7000);
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            client,
            SERVER,
            Probe::Udp {
                send: registration,
                bindings: [
                    registration.from,
                    UdpBinding {
                        host: server,
                        port: registration.port,
                    },
                ]
                .into(),
            },
        )
        .unwrap();
        let pending = (Lane::untagged(transit), TRANSIT_RIGHT);
        while !lab.routed_arp.waiting.contains_key(&pending) {
            assert!(lab.step(), "the admitted frame must wait for upstream ARP");
        }
        assert!(!lab.nat_hits.contains_key(&router.node));
        let mut changed = project.clone();
        changed
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Drop), Class::Udp, false)),
            )
            .unwrap();
        lab.replace_control_project(changed).unwrap();
        while lab.step() {}
        assert!(lab.datagram.is_none());
        assert!(!lab.nat_hits.contains_key(&router.node));
        assert!(lab.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
    }

    #[test]
    fn traffic_between_members_of_the_same_zone_remains_routable() {
        use netlab_topology::firewall::{Config, Member, Zone};
        let (mut project, [client, router, transit, _, _, server]) =
            routed_lab(Profile::Server, true);
        let alternate = Endpoint { port: 2, ..router };
        project
            .set_running_interface_ipv4(
                alternate,
                netlab_topology::HostIpv4::new([203, 0, 113, 65].into(), 26).ok(),
            )
            .unwrap();
        let same = Zone::try_from(1).unwrap();
        let different = Zone::try_from(2).unwrap();
        project
            .set_running_firewall(
                router.node,
                Some(
                    Config::new(
                        vec![
                            Member {
                                port: router.port,
                                zone: same,
                            },
                            Member {
                                port: transit.port,
                                zone: same,
                            },
                            Member {
                                port: alternate.port,
                                zone: different,
                            },
                        ],
                        vec![],
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
        let send = nat_datagram(client, SERVER, 12000, 7000);
        let hosts = project_hosts(&project);
        let report = run_udp(
            &project,
            &hosts,
            &[
                send.from,
                UdpBinding {
                    host: server,
                    port: send.port,
                },
            ],
            send,
        )
        .unwrap();
        assert_eq!(report.received.unwrap().from.0, CLIENT);
    }

    #[test]
    fn static_nat_routes_udp_in_both_directions_using_real_packet_codec() {
        let (project, [client, _, _, _, _, server]) = udp_nat_lab(None);
        let outbound = nat_datagram(client, SERVER, 12000, 7000);
        let inbound = nat_datagram(server, NAT_ALIAS, 7000, 12000);
        let hosts = project_hosts(&project);
        let bindings = [outbound.from, inbound.from];
        let got = run_udp(&project, &hosts, &bindings, outbound)
            .unwrap()
            .received
            .unwrap();
        assert_eq!(got.from, (NAT_ALIAS, outbound.from.port));
        assert_eq!(got.to, inbound.from);
        assert_eq!(got.data, b"netlab");
        let got = run_udp(&project, &hosts, &bindings, inbound)
            .unwrap()
            .received
            .unwrap();
        assert_eq!(got.from, (SERVER, inbound.from.port));
        assert_eq!(got.to, outbound.from);
        assert_eq!(got.data, b"netlab");
    }

    #[test]
    fn pat_reverses_a_routed_udp_reply_in_the_same_lab() {
        let (project, [client, router, transit, _, gateway, server]) =
            udp_nat_lab(Some(pat_policy()));
        let outbound = nat_datagram(client, SERVER, 12000, 7000);
        let inbound = nat_datagram(server, NAT_ALIAS, 7000, 4000);
        let hosts = project_hosts(&project);
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            client,
            SERVER,
            Probe::Udp {
                send: outbound,
                bindings: [outbound.from, inbound.from].into_iter().collect(),
            },
        )
        .unwrap();
        while lab.step() {}
        let got = lab.datagram.take().unwrap();
        assert_eq!(got.from, (NAT_ALIAS, inbound.port));
        assert_eq!(got.to, inbound.from);

        lab.complete = false;
        let mut frame = Frame::new(
            Mac::for_node(server.node).unwrap(),
            Mac::for_node(gateway.node).unwrap(),
            SERVER,
            NAT_ALIAS,
            Protocol::Udp {
                source: inbound.from.port,
                destination: inbound.port,
            },
        );
        frame.data = b"reply via virtual routers".to_vec();
        lab.emit(server, frame);
        while lab.step() {}
        let got = lab.datagram.take().unwrap();
        assert_eq!(got.from, (SERVER, inbound.from.port));
        assert_eq!(got.to, outbound.from);
        assert_eq!(got.data, b"reply via virtual routers");
        use crate::observations::{NatCounts, NatDirection};
        assert_eq!(
            lab.nat_hits[&router.node],
            NatCounts {
                outbound: 1,
                inbound: 1,
                unavailable: 0
            }
        );
        let translations: Vec<_> = lab
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::NatTranslated { at, translation } => Some((at, translation)),
                _ => None,
            })
            .collect();
        assert_eq!(translations.len(), 2);
        let [(sent, outbound), (received, inbound)] = &translations[..] else {
            unreachable!()
        };
        assert_eq!((*sent, *received), (transit, router));
        assert_eq!(outbound.direction, NatDirection::Outbound);
        assert_eq!(inbound.direction, NatDirection::Inbound);
        assert_eq!(outbound.before, inbound.after);
        assert_eq!(outbound.after, inbound.before);
        assert_eq!(outbound.after.address, NAT_ALIAS);
        assert_eq!(outbound.after.port.get(), 4000);
    }

    #[test]
    fn nat_checks_egress_acl_against_translated_header_before_opening_a_lease() {
        use netlab_topology::acl::{
            self, Address, Config, Direction, Kind, List, Port, Rule, Verdict,
        };
        let (mut project, [client, router, transit, _, _, server]) =
            udp_nat_lab(Some(pat_policy()));
        let mut rules = List::new(Kind::Extended);
        rules
            .append(Rule {
                verdict: Verdict::Deny,
                source: Address::host(NAT_ALIAS),
                destination: Address::host(SERVER),
                protocol: acl::Protocol::Udp,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        let mut policy = Config::default();
        policy.set_list("NAT_OUT".into(), rules).unwrap();
        policy
            .assign(transit.port, Direction::Out, Some("NAT_OUT"))
            .unwrap();
        project.set_running_acl(router.node, policy).unwrap();
        let outbound = nat_datagram(client, SERVER, 12000, 7000);
        let inbound = nat_datagram(server, NAT_ALIAS, 7000, 4000);
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &project_hosts(&project),
            client,
            SERVER,
            Probe::Udp {
                send: outbound,
                bindings: [outbound.from, inbound.from].into_iter().collect(),
            },
        )
        .unwrap();
        while lab.step() {}
        assert!(lab.datagram.is_none());
        assert!(lab.nat_hits.is_empty());
        assert!(
            !lab.trace
                .iter()
                .any(|entry| matches!(entry.action, Action::NatTranslated { .. }))
        );
        assert!(lab.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::Out, rule: Some(1) } }
                if at == transit)));
        let now = lab.engine.snapshot().now;
        assert_eq!(
            lab.nat_tables.get_mut(&router.node).unwrap().inbound(
                now,
                transit.port,
                nat::Flow {
                    transport: nat::Transport::Udp,
                    local: nat::Socket {
                        address: NAT_ALIAS,
                        port: inbound.port
                    },
                    remote: nat::Socket {
                        address: SERVER,
                        port: inbound.from.port
                    },
                }
            ),
            nat::Decision::Unavailable
        );
    }

    #[test]
    fn unavailable_nat_translation_has_a_counter_but_no_success_event() {
        let (project, [client, router, _, _, _, server]) = udp_nat_lab(Some(pat_policy()));
        let outbound = nat_datagram(client, SERVER, 12000, 7000);
        let unsolicited = nat_datagram(server, NAT_ALIAS, 7000, 4000);
        let result = run_udp(
            &project,
            &project_hosts(&project),
            &[outbound.from, unsolicited.from],
            unsolicited,
        )
        .unwrap();
        assert!(result.received.is_none());
        assert_eq!(
            result.nat_hits[&router.node],
            crate::observations::NatCounts {
                outbound: 0,
                inbound: 0,
                unavailable: 1,
            }
        );
        assert!(
            !result
                .trace
                .iter()
                .any(|entry| matches!(entry.action, Action::NatTranslated { .. }))
        );
    }

    #[test]
    fn nat_does_not_bypass_ingress_acl_on_a_routed_static_alias() {
        use netlab_topology::acl::{
            self, Address, Config, Direction, Kind, List, Port, Rule, Verdict,
        };
        let (mut project, [client, router, transit, _, _, server]) = udp_nat_lab(None);
        let mut rules = List::new(Kind::Extended);
        rules
            .append(Rule {
                verdict: Verdict::Deny,
                source: Address::host(SERVER),
                destination: Address::host(NAT_ALIAS),
                protocol: acl::Protocol::Udp,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        rules
            .append(Rule {
                verdict: Verdict::Permit,
                source: Address::ANY,
                destination: Address::ANY,
                protocol: acl::Protocol::Ip,
                source_port: Port::Any,
                destination_port: Port::Any,
            })
            .unwrap();
        let mut policy = Config::default();
        policy.set_list("NAT_IN".into(), rules).unwrap();
        policy
            .assign(transit.port, Direction::In, Some("NAT_IN"))
            .unwrap();
        project.set_running_acl(router.node, policy).unwrap();
        let outbound = nat_datagram(client, SERVER, 12000, 7000);
        let inbound = nat_datagram(server, NAT_ALIAS, 7000, 12000);
        let result = run_udp(
            &project,
            &project_hosts(&project),
            &[outbound.from, inbound.from],
            inbound,
        )
        .unwrap();
        assert!(result.received.is_none());
        assert!(result.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: Some(1) } }
                if at == transit)));
    }

    fn tcp_nat_exchange(
        project: &Project,
        source: Endpoint,
        listener: Endpoint,
        destination: Ipv4Addr,
    ) -> tcp::Report {
        let port = NonZeroU16::new(80).unwrap();
        tcp::exchange(
            project,
            &project_hosts(project),
            Some(tcp::Listener {
                socket: tcp::Socket {
                    host: listener,
                    port,
                },
                respond: &|request| {
                    assert_eq!(request, b"GET / HTTP/1.0\r\n\r\n");
                    b"HTTP/1.0 200 OK\r\n\r\nNetLab".to_vec()
                },
            }),
            tcp::Send {
                from: tcp::Socket {
                    host: source,
                    port: NonZeroU16::new(12000).unwrap(),
                },
                destination,
                port,
                data: b"GET / HTTP/1.0\r\n\r\n",
            },
        )
        .unwrap()
    }

    #[test]
    fn zone_tcp_inspection_allows_an_http_exchange_through_pat_and_honors_reverse_drop() {
        use netlab_topology::firewall::{
            Action as Rule, Config as Zones, Protocol as Class, Rule as ZoneRule,
        };
        use netlab_topology::http::{Config as Web, Path};
        let (mut project, [client, router, transit, _, _, server]) =
            udp_nat_lab(Some(pat_policy()));
        let original = zone_policy(Some(Rule::Inspect), Class::Tcp, false);
        project
            .set_running_firewall(router.node, Some(original.clone()))
            .unwrap();
        let mut web = Web {
            enabled: true,
            ..Default::default()
        };
        web.files
            .put(
                Path::parse("/index.html").unwrap(),
                "<h1>Zone demo</h1>".into(),
            )
            .unwrap();
        project
            .set_running_http_config(server.node, Some(web))
            .unwrap();
        let url = http::Url::parse(&format!("http://{SERVER}/")).unwrap();
        let visit = http::browse(&project, client, &url);
        assert_eq!(visit.result.unwrap().body, "<h1>Zone demo</h1>");
        let trace = visit.tcp.unwrap();
        assert!(trace.nat_hits[&router.node].inbound > 0);
        assert!(trace.nat_hits[&router.node].outbound > 0);
        assert!(!trace.trace.iter().any(|event| matches!(
            event.action,
            Action::Dropped {
                reason: Drop::FirewallDenied,
                ..
            }
        )));
        let rule = original.rules()[0];
        let denied = Zones::new(
            original.members().to_vec(),
            vec![
                rule,
                ZoneRule {
                    from: rule.to,
                    to: rule.from,
                    protocol: Class::Tcp,
                    action: Rule::Drop,
                },
            ],
        )
        .unwrap();
        project
            .set_running_firewall(router.node, Some(denied))
            .unwrap();
        let denied = http::browse(&project, client, &url);
        assert!(denied.result.is_err());
        assert!(denied.tcp.unwrap().trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
    }

    #[test]
    fn zone_udp_dns_through_pat_and_reverse_drop() {
        use netlab_topology::firewall::{Action as Rule, Config, Protocol as Class};
        let (mut project, [client, router, transit, _, _, server]) =
            udp_nat_lab(Some(pat_policy()));
        let hosts = project_hosts(&project);
        let endpoint = *hosts.iter().find(|host| host.port == server).unwrap();
        let source = UdpBinding {
            host: client,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let name = dns::Name::parse("zone.example").unwrap();
        let record = dns::Record {
            address: SERVER,
            ttl: 90,
        };
        let mut zone = dns::Zone::default();
        assert!(zone.put(name.clone(), record));
        let forward = zone_policy(Some(Rule::Inspect), Class::Udp, false);
        for (reverse, permitted) in [
            (None, true),
            (Some(Rule::Inspect), true),
            (Some(Rule::Drop), false),
        ] {
            let mut rules = forward.rules().to_vec();
            rules.extend_from_slice(zone_policy(reverse, Class::Udp, true).rules());
            let policy = Config::new(forward.members().to_vec(), rules).unwrap();
            project
                .set_running_firewall(router.node, Some(policy))
                .unwrap();
            let r = dns::query(&project, &hosts, source, endpoint, Some(&zone), &name, 19).unwrap();
            assert_eq!(
                r.query.received.unwrap().from,
                (NAT_ALIAS, NonZeroU16::new(4000).unwrap())
            );
            let reply = r.reply.unwrap();
            if permitted {
                assert_eq!(r.outcome, dns::Outcome::Address(record));
                assert_eq!(reply.received.unwrap().to, source);
                assert_eq!(reply.nat_hits[&router.node].inbound, 1);
            } else {
                assert!(reply.received.is_none());
                assert!(reply.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
            }
        }
    }

    #[test]
    fn zone_echo_allows_a_reply_but_not_outside_initiation() {
        use netlab_topology::firewall::{Action as Rule, Config, Protocol as Class};
        let (mut project, [client, router, transit, _, _, server]) = lab05a();
        let original = zone_policy(Some(Rule::Inspect), Class::Echo, false);
        project
            .set_running_firewall(router.node, Some(original.clone()))
            .unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_some()
        );
        let denied = project_echo(&project, server.node, CLIENT).unwrap();
        assert!(denied.rtt.is_none());
        assert!(denied.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
        let mut rules = original.rules().to_vec();
        rules.extend_from_slice(zone_policy(Some(Rule::Drop), Class::Echo, true).rules());
        project
            .set_running_firewall(
                router.node,
                Some(Config::new(original.members().to_vec(), rules).unwrap()),
            )
            .unwrap();
        assert!(
            project_echo(&project, client.node, SERVER)
                .unwrap()
                .rtt
                .is_none()
        );
    }

    #[test]
    fn live_zone_sessions_are_read_only_and_separate_from_cbac() {
        use crate::observations::ZoneSessionKind;
        use netlab_topology::firewall::{Action as Rule, Protocol as Class};
        let (mut project, [client, router, transit, _, _, _]) = lab05a();
        project
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Inspect), Class::Echo, false)),
            )
            .unwrap();
        let mut probe = crate::start_project_echo(&project, client.node, SERVER).unwrap();
        let mut observed = false;
        while probe.step() {
            assert_eq!(probe.inspection_sessions().count(), 0);
            if let Some(session) = probe.zone_sessions().next() {
                observed = true;
                assert_eq!((session.ingress, session.egress), (router, transit));
                assert_eq!((session.source, session.destination), (CLIENT, SERVER));
                assert!(matches!(session.kind, ZoneSessionKind::Echo { .. }));
                assert!(session.expires_at > probe.now());
                assert_eq!(probe.zone_sessions().next(), Some(session));
            }
        }
        assert!(observed);
        assert!(probe.view().rtt.is_some());
        assert_eq!(probe.zone_sessions().count(), 0);
    }

    #[test]
    fn outside_client_cannot_open_a_new_connection_merely_because_static_nat_exists() {
        use netlab_topology::firewall::{Action as Rule, Protocol as Class};
        let (mut project, [client, router, transit, _, _, server]) = udp_nat_lab(None);
        project
            .set_running_firewall(
                router.node,
                Some(zone_policy(Some(Rule::Inspect), Class::Tcp, false)),
            )
            .unwrap();
        let report = tcp_nat_exchange(&project, server, client, NAT_ALIAS);
        assert!(!matches!(report.outcome, tcp::Outcome::Received(_)));
        assert!(!report.nat_hits.contains_key(&router.node));
        assert!(report.trace.iter().any(|event| matches!(event.action, Action::Dropped { at, reason: Drop::FirewallDenied } if at == transit)));
    }

    #[test]
    fn static_and_pat_tcp_forward_real_request_and_response_bytes() {
        for (policy, translated_port) in [(None, 12000), (Some(pat_policy()), 4000)] {
            let (project, [client, left, transit, _, _, server]) = udp_nat_lab(policy);
            let report = tcp_nat_exchange(&project, client, server, SERVER);
            assert_eq!(
                report.outcome,
                tcp::Outcome::Received(b"HTTP/1.0 200 OK\r\n\r\nNetLab".to_vec())
            );
            assert!(report.trace.iter().any(|entry| matches!(entry.action,
                Action::Sent { from, protocol: Protocol::Tcp(header), .. }
                    if from == transit && header.flags == TcpFlags::Syn && header.source.get() == translated_port
            )));
            assert!(report.trace.iter().any(|entry| matches!(entry.action,
                Action::Sent { from, protocol: Protocol::Tcp(header), .. }
                    if from == left && header.flags == TcpFlags::SynAck && header.destination.get() == 12000
            )));
        }
    }

    #[test]
    fn routed_dns_uses_the_wire_source_and_retains_nat_until_the_response() {
        let pool = netlab_topology::nat::Dynamic::Pool {
            source: Network::containing(CLIENT, 24).unwrap(),
            addresses: vec![NAT_ALIAS],
        };
        for (policy, expected_port) in [
            (None, 53000),
            (Some(pool), 53000),
            (Some(pat_policy()), 4000),
        ] {
            let (mut project, [client, router, _, outside_router, _, server]) = udp_nat_lab(policy);
            let endpoint = project_hosts(&project)
                .into_iter()
                .find(|host| host.port == server)
                .unwrap();
            let source = UdpBinding {
                host: client,
                port: NonZeroU16::new(53000).unwrap(),
            };
            let name = dns::Name::parse("inside.example").unwrap();
            let record = dns::Record {
                address: SERVER,
                ttl: 90,
            };
            let mut zone = dns::Zone::default();
            assert!(zone.put(name.clone(), record));
            let ask = |project: &Project, zone| {
                dns::query(
                    project,
                    &project_hosts(project),
                    source,
                    endpoint,
                    zone,
                    &name,
                    19,
                )
                .unwrap()
            };

            let result = ask(&project, Some(&zone));
            assert_eq!(result.outcome, dns::Outcome::Address(record));
            let request = result.query.received.unwrap();
            let reply = result.reply.unwrap();
            let response = reply.received.unwrap();
            assert_eq!(
                request.from,
                (NAT_ALIAS, NonZeroU16::new(expected_port).unwrap())
            );
            assert_eq!(response.to, source);
            assert_eq!(response.from.0, SERVER);
            assert!(response.time > request.time);
            assert_eq!(result.query.nat_hits[&router.node].outbound, 1);
            assert_eq!(reply.nat_hits[&router.node].inbound, 1);
            assert_eq!(reply.nat_hits[&router.node].outbound, 0);

            let empty_zone = dns::Zone::default();
            assert_eq!(
                ask(&project, Some(&empty_zone)).outcome,
                dns::Outcome::NxDomain
            );
            let disabled = ask(&project, None);
            assert_eq!(disabled.outcome, dns::Outcome::Timeout);
            assert!(disabled.reply.is_none());

            project
                .set_running_static_routes(outside_router.node, Table::default())
                .unwrap();
            let no_return = ask(&project, Some(&zone));
            assert_eq!(no_return.outcome, dns::Outcome::Timeout);
            assert!(no_return.query.received.is_some());
            let reply = no_return.reply.unwrap();
            assert!(reply.received.is_none());
            assert!(reply.trace.iter().any(|entry| matches!(entry.action,
                Action::Dropped { at, reason: Drop::NoRoute } if at.node == outside_router.node
            )));
            assert!(!reply.nat_hits.contains_key(&router.node));
        }
    }

    #[test]
    fn virtual_browser_loads_html_through_tcp_pat() {
        use netlab_topology::http::{Config, Path, Vfs};
        let (mut project, [client, _, _, _, _, server]) = udp_nat_lab(Some(pat_policy()));
        let mut files = Vfs::default();
        files
            .put(
                Path::parse("/index.html").unwrap(),
                "<h1>Virtual NetLab</h1>".into(),
            )
            .unwrap();
        project
            .set_running_http_config(
                server.node,
                Some(Config {
                    enabled: true,
                    files,
                }),
            )
            .unwrap();
        let url = http::Url::parse(&format!("http://{SERVER}/")).unwrap();
        let visit = http::browse(&project, client, &url);
        assert_eq!(
            visit.result.unwrap(),
            http::Page {
                status: 200,
                html: true,
                body: "<h1>Virtual NetLab</h1>".into(),
            }
        );
        assert!(visit.dns.is_none());
    }

    #[test]
    fn nat_and_inspection_require_a_valid_return_and_respect_the_egress_acl() {
        use netlab_topology::{
            acl::{self, Address, Config, Direction, Kind, List, Port, Rule, Verdict},
            inspect::{Config as Inspection, Protocols},
        };
        for policy in [None, Some(pat_policy())] {
            let (mut project, [client, left, transit, _, _, server]) = udp_nat_lab(policy);
            let mut acl = Config::default();
            let mut inbound = List::new(Kind::Extended);
            inbound
                .append(Rule {
                    verdict: Verdict::Deny,
                    source: Address::host(SERVER),
                    destination: Address::host(NAT_ALIAS),
                    protocol: acl::Protocol::Tcp,
                    source_port: Port::Any,
                    destination_port: Port::Any,
                })
                .unwrap();
            acl.set_list("OUTSIDE_IN".into(), inbound).unwrap();
            acl.assign(transit.port, Direction::In, Some("OUTSIDE_IN"))
                .unwrap();
            project.set_running_acl(left.node, acl.clone()).unwrap();
            let denied = tcp_nat_exchange(&project, client, server, SERVER);
            assert!(matches!(denied.outcome, tcp::Outcome::Failed(_)));
            assert!(denied.acl_hits[&(transit, Direction::In, Some(1))].denied > 0);
            let mut inspection = Inspection::default();
            inspection
                .set_policy(
                    "return-traffic".into(),
                    Protocols {
                        icmp: false,
                        tcp: true,
                    },
                )
                .unwrap();
            inspection
                .bind(transit.port, Direction::Out, Some("return-traffic"))
                .unwrap();
            project
                .set_running_inspection(left.node, inspection)
                .unwrap();
            let admitted = tcp_nat_exchange(&project, client, server, SERVER);
            assert!(matches!(admitted.outcome, tcp::Outcome::Received(_)));
            assert!(admitted.acl_hits[&(transit, Direction::In, Some(1))].inspection_returns > 0);
            let unrelated = tcp_nat_exchange(&project, server, client, NAT_ALIAS);
            assert!(matches!(unrelated.outcome, tcp::Outcome::Failed(_)));
            assert!(unrelated.acl_hits[&(transit, Direction::In, Some(1))].denied > 0);
            let mut outbound = List::new(Kind::Extended);
            outbound
                .append(Rule {
                    verdict: Verdict::Deny,
                    source: Address::host(NAT_ALIAS),
                    destination: Address::host(SERVER),
                    protocol: acl::Protocol::Tcp,
                    source_port: Port::Any,
                    destination_port: Port::Any,
                })
                .unwrap();
            acl.set_list("OUTSIDE_OUT".into(), outbound).unwrap();
            acl.assign(transit.port, Direction::Out, Some("OUTSIDE_OUT"))
                .unwrap();
            project.set_running_acl(left.node, acl).unwrap();
            let blocked = tcp_nat_exchange(&project, client, server, SERVER);
            assert!(matches!(blocked.outcome, tcp::Outcome::Failed(_)));
            assert!(blocked.acl_hits[&(transit, Direction::Out, Some(1))].denied > 0);
            assert!(
                !blocked
                    .acl_hits
                    .contains_key(&(transit, Direction::In, Some(1)))
            );
        }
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
                && headers.macs().is_some_and(|(src, _)| src == Mac::for_node(r0.node).unwrap().0))));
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
        let mut paused = crate::start_project_echo(&project, client.node, SERVER).unwrap();
        assert!(paused.matches_project(&project));
        let mut edited = project.clone();
        edited
            .set_running_inspection(r0.node, Inspection::default())
            .unwrap();
        assert!(!paused.matches_project(&edited));
        assert_eq!(paused.inspection_sessions().count(), 0);
        let mut observed = false;
        while paused.step() {
            if let Some(session) = paused.inspection_sessions().next() {
                observed = true;
                assert_eq!((session.ingress, session.egress), (r0, transit));
                assert_eq!((session.source, session.destination), (CLIENT, SERVER));
                assert_eq!(session.kind, crate::observations::SessionKind::Icmp);
                assert!(session.expires_at > paused.now());
            }
        }
        assert!(observed);
        assert_eq!(paused.inspection_sessions().count(), 0);
        assert_eq!(
            paused.view().acl_hits[&(transit, Direction::In, Some(1))],
            crate::observations::RuleHits {
                inspection_returns: 1,
                ..Default::default()
            },
        );
        let incoming = project_echo(&project, server.node, CLIENT).unwrap();
        assert!(incoming.rtt.is_none());
        assert_eq!(
            incoming.acl_hits[&(transit, Direction::In, Some(1))],
            crate::observations::RuleHits {
                denied: 1,
                ..Default::default()
            },
        );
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
    fn one_router_trunk_routes_two_tagged_networks_and_enforces_parent_policy() {
        use netlab_topology::{
            Position, acl, subinterface,
            vlan::{Allowed, Port, SwitchConfig},
        };
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Edit::NodeAdded(node) = project
                .apply(Change::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual device");
            };
            Endpoint { node, port: 0 }
        };
        let trunk = add(Profile::Router, "R1");
        let switch = add(Profile::Switch, "SW1");
        let a = add(Profile::Computer, "PC10");
        let b = add(Profile::Computer, "PC20");
        let vids = [10, 20].map(|id| VlanId::new(id).unwrap());
        let clients = [
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 20),
        ];
        let gateways = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 1)];
        let mut lanes = subinterface::Config::default();
        let mut switching = SwitchConfig::default();
        for (i, host) in [a, b].into_iter().enumerate() {
            let port = 1 + i as u16;
            project
                .apply(Change::Connect {
                    a: host,
                    b: Endpoint { port, ..switch },
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(host.node, Some(HostIpv4::new(clients[i], 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(host.node, Some(gateways[i]))
                .unwrap();
            switching
                .registry_mut()
                .configure(vids[i], format!("LAN-{i}"))
                .unwrap();
            switching.set_port(port, Port::Access { id: vids[i] });
            lanes
                .set(subinterface::Interface {
                    id: subinterface::Id {
                        parent: trunk.port,
                        vlan: vids[i],
                    },
                    ipv4: HostIpv4::new(gateways[i], 24).unwrap(),
                })
                .unwrap();
        }
        project
            .apply(Change::Connect {
                a: switch,
                b: trunk,
                cable: None,
            })
            .unwrap();
        switching.set_port(
            switch.port,
            Port::Trunk {
                native: VlanId::DEFAULT,
                allowed: Allowed::default(),
            },
        );
        project
            .set_running_switch_vlan(switch.node, switching.clone())
            .unwrap();
        let ping = |p: &Project, from: Endpoint, target: Ipv4Addr| {
            project_echo(p, from.node, target).unwrap()
        };
        assert!(ping(&project, a, clients[1]).rtt.is_none());
        project
            .set_running_subinterfaces(trunk.node, lanes)
            .unwrap();
        for (i, from) in [a, b].into_iter().enumerate() {
            let report = ping(&project, from, clients[1 - i]);
            assert!(report.rtt.is_some());
            for (kind, tag) in [
                (Protocol::ArpReply, vids[i]),
                (Protocol::ArpRequest, vids[1 - i]),
            ] {
                assert!(report.trace.iter().any(|e| matches!(e.action,
                    Action::Sent { from, protocol, headers, .. }
                    if from == trunk && protocol == kind && headers.vlan() == Some(tag)
                )));
            }
            assert!(report.trace.iter().any(|e| matches!(e.action,
                Action::Sent { from, protocol: Protocol::EchoRequest, headers, .. }
                if from == trunk && headers.vlan() == Some(vids[1 - i])
                    && headers.ipv4().is_some_and(|(ttl, _)| ttl == 63)
            )));
        }
        let mut policy = acl::Config::default();
        let mut list = acl::List::new(acl::Kind::Extended);
        list.append(acl::Rule {
            verdict: acl::Verdict::Deny,
            source: acl::Address::host(clients[0]),
            destination: acl::Address::host(clients[1]),
            protocol: acl::Protocol::Icmp,
            source_port: acl::Port::Any,
            destination_port: acl::Port::Any,
        })
        .unwrap();
        policy.set_list("VLAN_IN".into(), list).unwrap();
        policy
            .assign(trunk.port, acl::Direction::In, Some("VLAN_IN"))
            .unwrap();
        project.set_running_acl(trunk.node, policy).unwrap();
        let filtered = ping(&project, a, clients[1]);
        assert!(filtered.rtt.is_none());
        assert!(filtered.trace.iter().any(|e| matches!(e.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: acl::Direction::In, rule: Some(1) } } if at == trunk
        )));
        project
            .set_running_acl(trunk.node, acl::Config::default())
            .unwrap();
        let mut allowed = Allowed::default();
        allowed.set(vids[1], false);
        switching.set_port(
            switch.port,
            Port::Trunk {
                native: VlanId::DEFAULT,
                allowed,
            },
        );
        project
            .set_running_switch_vlan(switch.node, switching)
            .unwrap();
        assert!(ping(&project, a, clients[1]).rtt.is_none());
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
    fn ripv1_delivers_classful_broadcasts_and_does_not_mix_with_v2() {
        use netlab_topology::rip::{Config, Version};
        let (mut project, [client, r0, transit, r1, lan, server]) = lab05a();
        let config = |version, port| {
            Config::with_version(
                version,
                vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                vec![port],
            )
        };
        for (router, passive) in [(r0, r0.port), (r1, lan.port)] {
            project
                .set_running_static_routes(router.node, Table::default())
                .unwrap();
            project
                .set_running_rip_config(router.node, config(Version::V1, passive))
                .unwrap();
        }
        let unchanged = project.clone();
        let mut session = rip::Session::new(&project).unwrap();
        session.advance(Tick(10)).unwrap();
        for (router, target) in [(r0, SERVER), (r1, CLIENT)] {
            let subnet = Network::containing(target, 24).unwrap();
            assert!(
                session
                    .routes(router.node)
                    .any(|(net, route)| net == subnet && route.metric == 2)
            );
        }
        assert!(session.trace().iter().any(|entry| matches!(entry.action,
            Action::Sent { from, protocol: Protocol::Udp { source, destination }, headers, .. }
            if from == transit && source.get() == rip::PORT && destination.get() == rip::PORT
               && headers.addresses() == (TRANSIT_LEFT, Ipv4Addr::BROADCAST))));
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_some());
        assert!(session.echo(server.node, CLIENT).unwrap().rtt.is_some());
        session.set_port(transit, false).unwrap();
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_none());
        session.advance(Tick(4 * TICKS_PER_SECOND)).unwrap();
        session.set_port(transit, true).unwrap();
        session.advance(Tick(7 * TICKS_PER_SECOND)).unwrap();
        assert!(session.echo(client.node, SERVER).unwrap().rtt.is_some());
        assert_eq!(project, unchanged);
        project
            .set_running_rip_config(r1.node, config(Version::V2, lan.port))
            .unwrap();
        let mut mixed = rip::Session::new(&project).unwrap();
        mixed.advance(Tick(10)).unwrap();
        assert!(mixed.routes(r0.node).next().is_none());
        assert!(mixed.routes(r1.node).next().is_none());
        assert!(mixed.echo(client.node, SERVER).unwrap().rtt.is_none());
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
    fn static_ipv4_crosses_serial_with_a_clock_and_no_ethernet_headers() {
        let (mut p, [pc, r0, copper, r1, _, server]) = lab05a();
        let link = p
            .links()
            .find(|(_, cable)| cable.ends.contains(&copper))
            .unwrap()
            .0;
        p.apply(Change::Disconnect(link)).unwrap();
        p.set_running_interface_ipv4(copper, None).unwrap();
        p.set_running_interface_ipv4(r1, None).unwrap();
        let a = Endpoint { port: 2, ..r0 };
        let b = Endpoint { port: 2, ..r1 };
        p.apply(Change::Connect {
            a,
            b,
            cable: Some(netlab_topology::Medium::Serial),
        })
        .unwrap();
        for (port, address) in [(a, TRANSIT_LEFT), (b, TRANSIT_RIGHT)] {
            p.set_running_interface_ipv4(port, Some(HostIpv4::new(address, 28).unwrap()))
                .unwrap();
        }
        let echo = |p: &Project| project_echo(p, pc.node, SERVER).unwrap();
        assert_eq!(echo(&p).rtt, None);
        p.set_running_clock(a, Some(2_000_000)).unwrap();
        let report = echo(&p);
        let fast = report.rtt.expect("echo must cross the virtual serial link");
        let sent: Vec<_> = report
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent {
                    from,
                    to,
                    protocol,
                    headers,
                } if from == a || from == b => {
                    assert!(headers.is_serial());
                    assert_eq!(headers.ethernet_type(), None);
                    assert_eq!(headers.macs(), None);
                    assert_eq!(headers.vlan(), None);
                    assert_eq!(headers.bytes()[0], 0x45);
                    assert_eq!(headers.ipv4(), Some((63, 60)));
                    Some((from, to, protocol))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            sent,
            [(a, b, Protocol::EchoRequest), (b, a, Protocol::EchoReply)]
        );
        assert!(project_echo(&p, server.node, CLIENT).unwrap().rtt.is_some());
        let hops = project_trace_route(&p, pc.node, SERVER, NonZeroU16::new(4).unwrap()).unwrap();
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].outcome, TraceOutcome::ExpiredAt(LEFT));
        assert_eq!(hops[1].outcome, TraceOutcome::ExpiredAt(TRANSIT_RIGHT));
        assert!(matches!(
            hops[2].outcome,
            TraceOutcome::Reached {
                address: SERVER,
                ..
            }
        ));
        p.set_running_clock(a, Some(9_600)).unwrap();
        assert!(echo(&p).rtt.unwrap() > fast);
        p.set_running_static_routes(r1.node, Table::default())
            .unwrap();
        assert_eq!(echo(&p).rtt, None);
        let mut wrong = Table::default();
        wrong
            .put(Static {
                destination: Network::containing(SERVER, 24).unwrap(),
                next_hop: Ipv4Addr::new(10, 0, 0, 3),
            })
            .unwrap();
        p.set_running_static_routes(r0.node, wrong).unwrap();
        let report = echo(&p);
        assert_eq!(report.rtt, None);
        assert!(report.trace.iter().any(|e| matches!(e.action,
            Action::Dropped { at, reason: Drop::SerialNextHop } if at == a)));
    }

    #[test]
    fn trace_requires_icmp_return_path_and_stops_at_the_destination() {
        let (mut p, [pc, r0, _, r1, _, _]) = lab05a();
        let limit = NonZeroU16::new(4).unwrap();
        let trace = project_trace_route(&p, pc.node, SERVER, limit).unwrap();
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[0].ttl, 1);
        assert_eq!(trace[0].outcome, TraceOutcome::ExpiredAt(LEFT));
        assert!(trace[0].response_rtt.is_some_and(|rtt| rtt.0 > 0));
        assert_eq!(trace[1].ttl, 2);
        assert_eq!(trace[1].outcome, TraceOutcome::ExpiredAt(TRANSIT_RIGHT));
        assert!(trace[1].response_rtt.is_some_and(|rtt| rtt.0 > 0));
        assert!(
            matches!(trace[2], TraceHop { ttl: 3, outcome: TraceOutcome::Reached { address: SERVER, rtt }, response_rtt: Some(measured) } if rtt == measured)
        );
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
                    Some((from, headers.ipv4().unwrap().0, headers.macs().unwrap()))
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
