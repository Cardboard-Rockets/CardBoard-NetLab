//! Single scoped IPv6 Echo transaction over the virtual Ethernet scheduler.
use super::ripng::RipngSession;
use super::transport::{HostDelivery, Wire};
use super::{
    CheckedAddress, DirectError, DirectReport, ExchangeKind, IDENTIFIER, MAX_ECHO_DATA, Packet,
    SEQUENCE, SlaacSnapshot, address, decode, host_port, mac, multicast_link_address,
    solicited_node,
};
use crate::Mac;
use crate::ipv6::{
    ECHO_HEADER, HEADER, IcmpError, MAX_ERROR_QUOTE, MIN_IPV6_MTU, Message,
    fragment::{SourcePacket, source_echo},
    reassembly::{Progress, Reassembler},
};
use netlab_simulation_core::Tick;
use netlab_topology::{
    Endpoint, LinkState, NodeId, Profile, Project,
    ipv6::{Address, Choice, Discovery, Network, is_unicast},
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
    num::NonZeroU8,
};

/// Send one virtual Echo and receive the reply using running IPv6 routes.
/// Link-local probes stay on the selected interface and never route.
pub fn routed_echo(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
) -> Result<DirectReport, DirectError> {
    routed_echo_with_limit(
        project,
        from,
        destination,
        size,
        std::num::NonZeroU8::new(64).unwrap(),
    )
}

/// Send one otherwise ordinary Echo with a caller-selected nonzero Hop Limit.
pub fn routed_echo_with_limit(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: std::num::NonZeroU8,
) -> Result<DirectReport, DirectError> {
    routed_echo_with_slaac(project, from, destination, size, hop_limit, Tick(0), &[])
}

/// Send one IPv6 Echo using explicit, transient per-port host observations.
/// Pass fresh snapshots from the same topology and its current virtual time.
pub fn routed_echo_with_slaac(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    now: Tick,
    snapshots: &[SlaacSnapshot],
) -> Result<DirectReport, DirectError> {
    routed_echo_with_observations(
        project,
        from,
        destination,
        size,
        hop_limit,
        HostObservations {
            now,
            slaac: snapshots,
            dhcp: &[],
        },
    )
}

/// Transient observations from the same topology revision and IPv6 clock.
/// A DHCP address is only an identity; it carries no prefix or gateway.
pub struct HostObservations<'a> {
    pub now: Tick,
    pub slaac: &'a [SlaacSnapshot],
    pub dhcp: &'a [CheckedAddress],
}

pub fn routed_echo_with_observations(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    observations: HostObservations<'_>,
) -> Result<DirectReport, DirectError> {
    echo_transaction(
        project,
        from,
        destination,
        size,
        hop_limit,
        observations,
        RoutingOptions::default(),
    )
}

/// Known IPv6 path MTUs per direction. These are source inputs, not discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EchoPathMtus {
    pub request: usize,
    pub reply: usize,
}

/// Route a normal Echo with explicit source MTUs; no host networking is used.
pub fn routed_echo_with_path_mtus(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    observations: HostObservations<'_>,
    path: EchoPathMtus,
) -> Result<DirectReport, DirectError> {
    echo_transaction(
        project,
        from,
        destination,
        size,
        hop_limit,
        observations,
        RoutingOptions {
            path: Some(path),
            ..RoutingOptions::default()
        },
    )
}

#[derive(Default)]
struct RoutingOptions<'a> {
    path: Option<EchoPathMtus>,
    ripng: Option<&'a RipngSession>,
    ospf: Option<&'a crate::OspfForwarding>,
}

pub(super) fn routed_echo_via_ripng(
    ripng: &RipngSession,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    observations: HostObservations<'_>,
    path: Option<EchoPathMtus>,
) -> Result<DirectReport, DirectError> {
    echo_transaction(
        ripng.project(),
        from,
        destination,
        size,
        hop_limit,
        observations,
        RoutingOptions {
            path,
            ripng: Some(ripng),
            ..RoutingOptions::default()
        },
    )
}

pub(super) fn routed_echo_via_ospf(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    observations: HostObservations<'_>,
    (path, forwarding, ripng): (
        Option<EchoPathMtus>,
        &crate::OspfForwarding,
        Option<&RipngSession>,
    ),
) -> Result<DirectReport, DirectError> {
    echo_transaction(
        project,
        from,
        destination,
        size,
        hop_limit,
        observations,
        RoutingOptions {
            path,
            ospf: Some(forwarding),
            ripng,
        },
    )
}

fn echo_transaction(
    project: &Project,
    from: Endpoint,
    destination: Ipv6Addr,
    size: usize,
    hop_limit: NonZeroU8,
    observations: HostObservations<'_>,
    routes: RoutingOptions<'_>,
) -> Result<DirectReport, DirectError> {
    let RoutingOptions { path, ripng, ospf } = routes;
    if path.is_some_and(|path| {
        [path.request, path.reply]
            .into_iter()
            .any(|mtu| !(MIN_IPV6_MTU..=crate::wire::MTU).contains(&mtu))
    }) {
        return Err(DirectError::MtuExceeded);
    }
    let HostObservations {
        now,
        slaac: snapshots,
        dhcp,
    } = observations;
    let mut overlays = BTreeMap::new();
    if snapshots.len() > 64 || dhcp.len() > 64 {
        return Err(DirectError::UnsupportedEndpoint);
    }
    for snapshot in snapshots {
        if overlays.insert(snapshot.host(), snapshot).is_some() {
            return Err(DirectError::UnsupportedEndpoint);
        }
    }
    let mut leases = BTreeMap::new();
    for lease in dhcp {
        if !host_port(project, lease.endpoint())
            || leases.insert(lease.endpoint(), *lease).is_some()
        {
            return Err(DirectError::UnsupportedEndpoint);
        }
    }
    let overlay_ports = overlays.keys().chain(leases.keys()).copied().collect();
    if !is_unicast(destination) {
        return Err(DirectError::InvalidAddress);
    }
    if !(host_port(project, from)
        || (project
            .node(from.node)
            .is_some_and(|node| node.profile == Profile::Router)
            && project.permits_interface_ipv6(from)))
    {
        return Err(DirectError::UnsupportedEndpoint);
    }
    let state = project
        .link_state(from)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if state != LinkState::Up {
        return Err(DirectError::Link(state));
    }
    let mut session = Session {
        project,
        wire: Wire::new(project)?,
        neighbors: BTreeMap::new(),
        overlays,
        leases,
        overlay_ports,
        base_time: now,
        ripng,
        ospf,
    };
    let local = session
        .address(from, destination)
        .ok_or(DirectError::InvalidAddress)?;
    let source = local.address();
    if destination == source {
        return Err(DirectError::OffLink);
    }
    if size > MAX_ECHO_DATA {
        return Err(DirectError::MtuExceeded);
    }
    let initial = session
        .select_route(
            from.node,
            destination,
            destination.is_unicast_link_local().then_some(from),
        )
        .filter(|choice| choice.interface == from)
        .ok_or(DirectError::OffLink)?;
    let neighbor = session.neighbor(initial)?;
    if !session.owns(from, source) {
        return Err(DirectError::InvalidAddress);
    }
    let started = session.wire.now();
    let data = vec![0x4e; size];
    let request = Packet {
        source,
        destination,
        hop_limit: hop_limit.get(),
        message: Message::Echo {
            reply: false,
            identifier: IDENTIFIER,
            sequence: SEQUENCE,
            data: &data,
        },
    };
    let at = session.deliver_echo(
        initial,
        request,
        ExchangeKind::EchoRequest,
        Some(from),
        path.map(|mtus| mtus.request),
    )?;
    let back = session
        .select_route(
            at.node,
            source,
            source.is_unicast_link_local().then_some(at),
        )
        .ok_or(DirectError::NoEchoReply)?;
    let reply = Packet {
        source: destination,
        destination: source,
        hop_limit: 64,
        message: Message::Echo {
            reply: true,
            identifier: IDENTIFIER,
            sequence: SEQUENCE,
            data: &data,
        },
    };
    let returned = session.deliver_echo(
        back,
        reply,
        ExchangeKind::EchoReply,
        None,
        path.map(|mtus| mtus.reply),
    )?;
    if returned != from {
        return Err(DirectError::NoEchoReply);
    }
    Ok(DirectReport {
        neighbor: neighbor.0,
        echo_rtt: Tick(session.wire.now().0 - started.0),
        exchanges: session.wire.exchanges,
    })
}

struct Session<'a> {
    project: &'a Project,
    wire: Wire<'a>,
    overlays: BTreeMap<Endpoint, &'a SlaacSnapshot>,
    leases: BTreeMap<Endpoint, CheckedAddress>,
    overlay_ports: BTreeSet<Endpoint>,
    base_time: Tick,
    ripng: Option<&'a RipngSession>,
    ospf: Option<&'a crate::OspfForwarding>,
    // Bounded by the two Echo hop limits. Never persists into the project.
    neighbors: BTreeMap<(Endpoint, Ipv6Addr), Mac>,
}

impl Session<'_> {
    fn now(&self) -> Tick {
        Tick(self.base_time.0.saturating_add(self.wire.now().0))
    }

    fn overlay(&self, port: Endpoint) -> Option<&SlaacSnapshot> {
        let snapshot = *self.overlays.get(&port)?;
        (self.now() >= snapshot.completed()
            && self.project.link_state(port) == Some(LinkState::Up)
            && self.project.ipv6_discovery(port, false) == Some(Discovery::Automatic {}))
        .then_some(snapshot)
    }

    fn leased(&self, port: Endpoint) -> Option<(Address, bool)> {
        let now = self.now();
        let lease = *self.leases.get(&port)?;
        if self.project.link_state(port) != Some(LinkState::Up) {
            return None;
        }
        let address = Address::new(lease.address_at(now)?, 128)?;
        Some((address, lease.is_preferred_at(now)))
    }

    fn address(&self, port: Endpoint, target: Ipv6Addr) -> Option<Address> {
        address(self.project, port, target).or_else(|| {
            let snapshot = self.overlay(port);
            if target.is_unicast_link_local() {
                return snapshot.map(SlaacSnapshot::link_local);
            }
            let now = self.now();
            let lease = self.leased(port);
            let candidates = snapshot.map(SlaacSnapshot::candidates).unwrap_or_default();
            lease
                .filter(|(_, preferred)| *preferred)
                .map(|(address, _)| address)
                .or_else(|| {
                    candidates
                        .iter()
                        .find(|row| row.preferred_at(now))
                        .map(|row| row.address)
                })
                .or(lease.map(|(address, _)| address))
                .or_else(|| {
                    candidates
                        .iter()
                        .find(|row| row.usable_at(now))
                        .map(|row| row.address)
                })
        })
    }

    fn owns(&self, port: Endpoint, target: Ipv6Addr) -> bool {
        if let Some(manual) = address(self.project, port, target) {
            return manual.address() == target;
        }
        if target.is_unicast_link_local() {
            return self
                .overlay(port)
                .is_some_and(|row| row.link_local().address() == target);
        }
        self.leased(port)
            .is_some_and(|(address, _)| address.address() == target)
            || self.overlay(port).is_some_and(|snapshot| {
                snapshot
                    .candidates()
                    .iter()
                    .any(|entry| entry.address.address() == target && entry.usable_at(self.now()))
            })
    }

    fn select_route(
        &self,
        node: NodeId,
        target: Ipv6Addr,
        scope: Option<Endpoint>,
    ) -> Option<Choice> {
        let static_choice = self.project.select_ipv6_route(node, target, scope);
        let dynamic = self
            .overlay_ports
            .iter()
            .copied()
            .filter_map(|port| {
                if port.node != node
                    || scope.is_some_and(|scope| scope != port)
                    || self.owns(port, target)
                {
                    return None;
                }
                let snapshot = self.overlay(port);
                if snapshot.is_none() && self.leased(port).is_none() {
                    return None;
                }
                let source = self.address(port, target)?;
                let connected = if target.is_unicast_link_local() {
                    scope
                        .is_some_and(|end| end == port)
                        .then_some(source.network())
                        .filter(|net| net.contains(target))
                } else {
                    snapshot
                        .into_iter()
                        .flat_map(|row| row.on_link_at(self.now()))
                        .filter(|net| net.contains(target))
                        .max_by_key(|net| net.prefix())
                };
                if let Some(destination) = connected {
                    return Some(Choice {
                        destination,
                        interface: port,
                        next_hop: target,
                        connected: true,
                    });
                }
                if target.is_unicast_link_local() {
                    return None;
                }
                let live_manual = self.project.ipv6_gateway(node, false);
                let next_hop = match live_manual {
                    Some(gateway) if gateway.port == port.port => gateway.next_hop,
                    // A configured default on another connector stays authoritative.
                    Some(_) => return None,
                    None => snapshot?.learned_router_at(self.now())?,
                };
                let reachable = if next_hop.is_unicast_link_local() {
                    self.address(port, next_hop)
                        .is_some_and(|local| local.network().contains(next_hop))
                } else {
                    address(self.project, port, next_hop)
                        .is_some_and(|local| local.network().contains(next_hop))
                        || snapshot
                            .into_iter()
                            .flat_map(|row| row.on_link_at(self.now()))
                            .any(|net| net.contains(next_hop))
                };
                if !reachable || self.owns(port, next_hop) {
                    return None;
                }
                Some(Choice {
                    destination: Network::new(Ipv6Addr::UNSPECIFIED, 0).expect("canonical default"),
                    interface: port,
                    next_hop,
                    connected: false,
                })
            })
            .map(|choice| (choice, 0));
        static_choice
            .map(|choice| (choice, 2))
            .into_iter()
            .chain(dynamic)
            .chain(
                self.ripng
                    .and_then(|ripng| ripng.forwarding_choice(node, target, scope))
                    .map(|choice| (choice, 0)),
            )
            .chain(
                self.ospf_choice(node, target, scope)
                    .map(|choice| (choice, 1)),
            )
            .max_by_key(|(route, priority)| {
                (
                    route.destination.prefix(),
                    route.connected,
                    *priority,
                    Reverse(route.interface),
                    Reverse(route.next_hop),
                )
            })
            .map(|(choice, _)| choice)
    }

    fn ospf_choice(
        &self,
        node: NodeId,
        target: Ipv6Addr,
        scope: Option<Endpoint>,
    ) -> Option<Choice> {
        use crate::ospf::NetworkPrefix;
        use std::net::IpAddr;
        let routes = self.ospf?.get(&node)?;
        if !is_unicast(target)
            || target.is_unicast_link_local()
            || self
                .project
                .active_ipv6_addresses(node)
                .iter()
                .any(|(_, ip)| ip.address() == target)
        {
            return None;
        }
        routes
            .iter()
            .filter_map(|route| {
                let (NetworkPrefix::V6(destination), IpAddr::V6(next_hop)) =
                    (route.prefix, route.next_hop)
                else {
                    return None;
                };
                (destination.contains(target)
                    && next_hop.is_unicast_link_local()
                    && scope.is_none_or(|port| port == route.interface)
                    && self
                        .project
                        .select_ipv6_route(node, next_hop, Some(route.interface))
                        .is_some_and(|choice| {
                            choice.connected && choice.interface == route.interface
                        }))
                .then_some(Choice {
                    destination,
                    interface: route.interface,
                    next_hop,
                    connected: false,
                })
            })
            .max_by_key(|choice| choice.destination.prefix())
    }

    // At most one outstanding solicitation. Only a solicited advertisement
    // addressed back to that exact interface can complete this resolution.
    fn neighbor(&mut self, choice: Choice) -> Result<Mac, DirectError> {
        let from = choice.interface;
        let target = choice.next_hop;
        if let Some(&known) = self.neighbors.get(&(from, target)) {
            return Ok(known);
        }
        let source = self
            .address(from, target)
            .filter(|local| local.network().contains(target) && local.address() != target)
            .or_else(|| {
                self.overlay(from).and_then(|snapshot| {
                    (choice.connected
                        && snapshot
                            .on_link_at(self.now())
                            .any(|net| net.contains(target)))
                    .then(|| {
                        self.address(from, snapshot.link_local().address())
                            .unwrap_or(snapshot.link_local())
                    })
                })
            })
            .ok_or(DirectError::OffLink)?
            .address();
        let client = mac(from)?;
        let group = solicited_node(target);
        let group_mac = Mac(multicast_link_address(group).ok_or(DirectError::Frame)?);
        self.wire.send(
            from,
            group_mac,
            ExchangeKind::NeighborSolicitation,
            Packet {
                source,
                destination: group,
                hop_limit: 255,
                message: Message::NeighborSolicitation {
                    target,
                    link_address: client.0,
                },
            },
        )?;
        while let Some(HostDelivery {
            at,
            header,
            payload,
            kind,
        }) = self.wire.next_receiver(true)?
        {
            let packet = decode(&payload).map_err(|_| DirectError::Frame)?;
            let sender = mac(at)?;
            match (kind, packet.message) {
                (
                    ExchangeKind::NeighborSolicitation,
                    Message::NeighborSolicitation {
                        target: requested,
                        link_address,
                    },
                ) if at != from
                    && requested == target
                    && packet.source == source
                    && packet.destination == group
                    && header.to == group_mac
                    && header.from == client
                    && link_address == client.0
                    && self.owns(at, target)
                    && (self
                        .address(at, target)
                        .is_some_and(|local| local.network().contains(source))
                        // The sender's chosen route and the actual L2 delivery
                        // establish scope. The receiver's leased /128 cannot
                        // prove (or disprove) the sender's on-link prefix.
                        || self.leased(at).is_some_and(|(lease, _)| lease.address() == target)
                        || (source.is_unicast_link_local()
                            && (self.overlay(at).is_some() || self.overlay(from).is_some()
                                || self.leased(from).is_some()))) =>
                {
                    // This validated solicitation identifies its sender on this
                    // interface. A reply still performs its own route lookup.
                    self.neighbors.insert((at, source), header.from);
                    self.wire.send(
                        at,
                        client,
                        ExchangeKind::NeighborAdvertisement,
                        Packet {
                            source: target,
                            destination: source,
                            hop_limit: 255,
                            message: Message::NeighborAdvertisement {
                                target,
                                link_address: sender.0,
                                router: self
                                    .project
                                    .node(at.node)
                                    .is_some_and(|n| n.profile == Profile::Router),
                            },
                        },
                    )?;
                }
                (
                    ExchangeKind::NeighborAdvertisement,
                    Message::NeighborAdvertisement {
                        target: advertised,
                        link_address,
                        ..
                    },
                ) if at == from
                    && advertised == target
                    && packet.source == target
                    && packet.destination == source
                    && header.to == client
                    && header.from == Mac(link_address) =>
                {
                    self.neighbors.insert((from, target), header.from);
                    return Ok(header.from);
                }
                _ => {}
            }
        }
        Err(self
            .wire
            .initial_loss
            .map_or(DirectError::NoNeighbor, DirectError::LinkLoss))
    }

    fn one_hop(
        &mut self,
        choice: Choice,
        kind: ExchangeKind,
        bytes: &[u8],
    ) -> Result<HostDelivery, DirectError> {
        let next = self.neighbor(choice)?;
        let previous = mac(choice.interface)?;
        self.wire
            .send_payload(choice.interface, next, kind, bytes)?;
        while let Some(delivery) = self.wire.next_receiver(true)? {
            if delivery.kind == kind
                && delivery.header.from == previous
                && delivery.header.to == next
                && delivery.header.to == mac(delivery.at)?
                && delivery.payload == bytes
            {
                return Ok(delivery);
            }
        }
        Err(self
            .wire
            .initial_loss
            .map_or(DirectError::NoEchoReply, DirectError::LinkLoss))
    }

    fn destination_state(
        &self,
        at: Endpoint,
        destination: Ipv6Addr,
    ) -> Result<(Profile, bool), DirectError> {
        let profile = self
            .project
            .node(at.node)
            .ok_or(DirectError::UnsupportedEndpoint)?
            .profile;
        // A router may be the destination, but doesn't reassemble transit traffic.
        let assigned = if profile == Profile::Router && !destination.is_unicast_link_local() {
            self.project
                .active_ipv6_addresses(at.node)
                .into_iter()
                .any(|(_, local)| local.address() == destination)
        } else {
            self.owns(at, destination)
        };
        Ok((profile, assigned))
    }

    fn deliver_echo(
        &mut self,
        initial: Choice,
        packet: Packet<'_>,
        kind: ExchangeKind,
        observer: Option<Endpoint>,
        mtu: Option<usize>,
    ) -> Result<Endpoint, DirectError> {
        let Some(mtu) = mtu else {
            return self
                .deliver(initial, packet, kind, observer)
                .map(|(at, _)| at);
        };
        let id = u32::from(matches!(kind, ExchangeKind::EchoReply));
        let SourcePacket::Fragments(frames) =
            source_echo(packet, mtu, id).map_err(|_| DirectError::Frame)?
        else {
            return self
                .deliver(initial, packet, kind, observer)
                .map(|(at, _)| at);
        };
        let mut destination = None;
        let mut receiver = Reassembler::default();
        for mut frame in frames {
            let at = self.forward_fragment(initial, kind, &mut frame)?;
            if destination
                .replace(at)
                .is_some_and(|previous| previous != at)
            {
                return Err(DirectError::NoEchoReply);
            }
            if let Progress::Complete(bytes) = receiver
                .receive(&frame, self.now())
                .map_err(|_| DirectError::Frame)?
            {
                let restored = decode(&bytes).map_err(|_| DirectError::Frame)?;
                if restored
                    != (Packet {
                        hop_limit: frame[7],
                        ..packet
                    })
                {
                    return Err(DirectError::Frame);
                }
                return Ok(at);
            }
        }
        Err(DirectError::NoEchoReply)
    }

    fn forward_fragment(
        &mut self,
        mut choice: Choice,
        kind: ExchangeKind,
        bytes: &mut Vec<u8>,
    ) -> Result<Endpoint, DirectError> {
        loop {
            let HostDelivery { at, payload, .. } = self.one_hop(choice, kind, bytes)?;
            let part = crate::ipv6::fragment::decode(&payload).map_err(|_| DirectError::Frame)?;
            let (profile, assigned) = self.destination_state(at, part.destination)?;
            if assigned {
                *bytes = payload;
                return Ok(at);
            }
            if profile != Profile::Router
                || part.source.is_unicast_link_local()
                || part.destination.is_unicast_link_local()
                || part.hop_limit <= 1
            {
                return Err(DirectError::NoEchoReply);
            }
            choice = self
                .select_route(at.node, part.destination, None)
                .ok_or(DirectError::NoEchoReply)?;
            let mut forwarded = payload;
            forwarded[7] -= 1;
            *bytes = forwarded;
        }
    }

    fn deliver(
        &mut self,
        mut choice: Choice,
        mut packet: Packet<'_>,
        kind: ExchangeKind,
        observer: Option<Endpoint>,
    ) -> Result<(Endpoint, u8), DirectError> {
        loop {
            let bytes = packet.encode().map_err(|_| DirectError::Frame)?;
            let HostDelivery { at, payload, .. } = self.one_hop(choice, kind, &bytes)?;
            if decode(&payload).map_err(|_| DirectError::Frame)? != packet {
                return Err(DirectError::Frame);
            }
            let (profile, assigned) = self.destination_state(at, packet.destination)?;
            if assigned {
                return Ok((at, packet.hop_limit));
            }
            if profile != Profile::Router
                || packet.source.is_unicast_link_local()
                || packet.destination.is_unicast_link_local()
            {
                return Err(DirectError::NoEchoReply);
            }
            if packet.hop_limit <= 1 {
                return Err(self.notify(at, packet, IcmpError::HopLimitExceeded, observer));
            }
            choice = self
                .select_route(at.node, packet.destination, None)
                .ok_or(DirectError::NoEchoReply)?;
            let mtu = self
                .wire
                .link_mtu(choice.interface)
                .ok_or(DirectError::UnsupportedEndpoint)?;
            if mtu < MIN_IPV6_MTU {
                return Err(DirectError::MtuExceeded);
            }
            let size = match packet.message {
                Message::Echo { data, .. } => HEADER + ECHO_HEADER + data.len(),
                Message::Error { invoking, .. } => HEADER + ECHO_HEADER + invoking.len(),
                _ => return Err(DirectError::Frame),
            };
            if size > mtu {
                return Err(self.notify(
                    at,
                    packet,
                    IcmpError::PacketTooBig {
                        mtu: mtu.try_into().map_err(|_| DirectError::Frame)?,
                    },
                    observer,
                ));
            }
            packet.hop_limit -= 1;
        }
    }

    fn notify(
        &mut self,
        at: Endpoint,
        invoking: Packet<'_>,
        reason: IcmpError,
        observer: Option<Endpoint>,
    ) -> DirectError {
        // ICMP errors never generate further ICMP errors. At most one
        // notification is generated in this single-probe session.
        if !matches!(invoking.message, Message::Echo { .. }) {
            return DirectError::NoEchoReply;
        }
        let Some(back) = self.select_route(at.node, invoking.source, None) else {
            return DirectError::NoEchoReply;
        };
        let Some(local) = self.address(back.interface, invoking.source) else {
            return DirectError::NoEchoReply;
        };
        let Ok(bytes) = invoking.encode() else {
            return DirectError::Frame;
        };
        let packet = Packet {
            source: local.address(),
            destination: invoking.source,
            hop_limit: 64,
            message: Message::Error {
                reason,
                invoking: &bytes[..bytes.len().min(MAX_ERROR_QUOTE)],
            },
        };
        match self.deliver(back, packet, ExchangeKind::IcmpError, None) {
            Ok((received, _)) if Some(received) == observer => DirectError::Icmp {
                from: packet.source,
                reason,
                rtt: self
                    .wire
                    .exchanges
                    .iter()
                    .find(|exchange| exchange.kind == ExchangeKind::EchoRequest)
                    .map(|exchange| Tick(self.wire.now().0.saturating_sub(exchange.sent.0))),
            },
            _ => DirectError::NoEchoReply,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position,
        ipv6::{Address, HostGateway, Interface},
    };

    fn add(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device");
        };
        Endpoint { node, port: 0 }
    }

    fn fixture() -> (Project, Endpoint, Endpoint, Endpoint, Endpoint) {
        let mut project = Project::default();
        let a = add(&mut project, Profile::Computer, "PC");
        let b = add(&mut project, Profile::Server, "Server");
        let r0 = add(&mut project, Profile::Router, "Router");
        let r1 = Endpoint { port: 1, ..r0 };
        for (port, ip, local) in [
            (a, "2001:db8:1::a", "fe80::a"),
            (r0, "2001:db8:1::1", "fe80::1"),
            (r1, "2001:db8:2::1", "fe80::1"),
            (b, "2001:db8:2::b", "fe80::b"),
        ] {
            let address = |text: &str| Address::new(text.parse().unwrap(), 64).unwrap();
            let config = Interface::new(Some(address(ip)), Some(address(local))).unwrap();
            project
                .set_running_interface_ipv6(port, Some(config))
                .unwrap();
        }
        for (v, r) in [(a, r0), (b, r1)] {
            project
                .apply(Command::Connect {
                    a: v,
                    b: r,
                    cable: None,
                })
                .unwrap();
            let gateway = HostGateway {
                port: v.port,
                next_hop: "fe80::1".parse().unwrap(),
            };
            project
                .set_running_ipv6_gateway(v.node, Some(gateway))
                .unwrap();
        }
        (project, a, b, r0, r1)
    }

    fn dhcp_fixture(
        gateway: bool,
        autonomous: bool,
    ) -> (Project, Endpoint, Endpoint, Endpoint, Endpoint) {
        use netlab_topology::ipv6::{AdvertisedPrefix, DhcpPool};
        let (mut project, host, peer, router, _) = fixture();
        let link = project
            .links()
            .find(|(_, link)| link.ends.contains(&host))
            .unwrap()
            .0;
        project.apply(Command::Disconnect(link)).unwrap();
        let switch = add(&mut project, Profile::Switch, "LAN");
        let server = add(&mut project, Profile::Server, "DHCPv6");
        for (port, end) in (0u16..).zip([host, router, server]) {
            project
                .apply(Command::Connect {
                    a: end,
                    b: Endpoint { port, ..switch },
                    cable: None,
                })
                .unwrap();
        }
        let ip = |text: &str| text.parse().unwrap();
        project
            .set_running_interface_ipv6(host, Interface::new(None, Address::new(ip("fe80::a"), 64)))
            .unwrap();
        project
            .set_running_interface_ipv6(
                server,
                Interface::new(None, Address::new(ip("fe80::d"), 64)),
            )
            .unwrap();
        if !gateway {
            project.set_running_ipv6_gateway(host.node, None).unwrap();
        }
        let network = Network::new(ip("2001:db8:1::"), 64).unwrap();
        project
            .set_running_dhcpv6_pool(
                server,
                Some(DhcpPool::new(network, ip("2001:db8:1::d"), 1, 5, 15).unwrap()),
            )
            .unwrap();
        if autonomous {
            project
                .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
                .unwrap();
            project
                .set_running_ipv6_discovery(
                    router,
                    Some(Discovery::Advertise {
                        router_lifetime_seconds: 10,
                        prefix: Some(AdvertisedPrefix {
                            network,
                            on_link: true,
                            autonomous: false,
                            valid_seconds: 30,
                            preferred_seconds: 20,
                        }),
                    }),
                )
                .unwrap();
        }
        (project, host, peer, router, server)
    }

    fn checked_lease(project: &Project, host: Endpoint, server: Endpoint) -> CheckedAddress {
        use super::super::{AddressActivation, AddressSession};
        let mut service = AddressSession::new(project, server).unwrap();
        let report = service
            .request_checked(host, 0, [0, 0, 1], [0, 0, 2])
            .unwrap();
        let AddressActivation::Ready(lease) = report.activation else {
            panic!("{report:?}")
        };
        lease
    }

    #[test]
    fn leased_host_routes_in_both_directions_via_an_explicit_link_local_gateway() {
        let (project, host, peer, router, server) = dhcp_fixture(true, false);
        let before = project.clone();
        let lease = checked_lease(&project, host, server);
        let now = lease.verified_at();
        let address = lease.address_at(now).unwrap();
        let remote = "2001:db8:2::b".parse().unwrap();
        let limit = NonZeroU8::new(64).unwrap();
        let good = [lease];
        let duplicate = [lease, lease];
        let run = |from, destination, now, dhcp| {
            routed_echo_with_observations(
                &project,
                from,
                destination,
                4,
                limit,
                HostObservations {
                    now,
                    slaac: &[],
                    dhcp,
                },
            )
        };
        let report = run(host, remote, now, &good).unwrap();
        assert_eq!(report.neighbor, mac(router).unwrap().0);
        let inverse = run(peer, address, now, &good).unwrap();
        assert!(
            inverse
                .exchanges
                .iter()
                .any(|exchange| exchange.to == host && exchange.kind == ExchangeKind::EchoRequest)
        );
        assert_eq!(
            run(host, remote, lease.valid_until(), &good),
            Err(DirectError::InvalidAddress)
        );
        assert_eq!(
            run(host, remote, now, &duplicate),
            Err(DirectError::UnsupportedEndpoint)
        );
        assert_eq!(project, before);
    }

    #[test]
    fn dhcp_never_invents_an_on_link_prefix_or_router() {
        let remote = "2001:db8:2::b".parse().unwrap();
        let r_ip = "2001:db8:1::1".parse().unwrap();
        let (project, host, _, _, server) = dhcp_fixture(false, false);
        let lease = checked_lease(&project, host, server);
        for destination in [remote, r_ip] {
            assert_eq!(
                routed_echo_with_observations(
                    &project,
                    host,
                    destination,
                    0,
                    NonZeroU8::new(64).unwrap(),
                    HostObservations {
                        now: lease.verified_at(),
                        slaac: &[],
                        dhcp: &[lease]
                    }
                ),
                Err(DirectError::OffLink)
            );
        }
    }

    #[test]
    fn router_advertisement_is_independent_of_the_dhcp_lease() {
        let (project, host, peer, _, server) = dhcp_fixture(false, true);
        let discovery = crate::ipv6::bootstrap_slaac(&project, host, Tick(0)).unwrap();
        let lease = checked_lease(&project, host, server);
        let now = lease.verified_at().max(discovery.completed());
        let target = "2001:db8:2::b".parse().unwrap();
        assert!(discovery.address_at(now).is_none());
        let run = |from, to, at| {
            routed_echo_with_observations(
                &project,
                from,
                to,
                0,
                NonZeroU8::new(64).unwrap(),
                HostObservations {
                    now: at,
                    slaac: std::slice::from_ref(&discovery),
                    dhcp: std::slice::from_ref(&lease),
                },
            )
        };
        assert!(run(host, target, now).is_ok());
        assert!(run(peer, lease.address_at(now).unwrap(), now).is_ok());
        let after_router =
            Tick(lease.preferred_until().0 + 7_000_000 / netlab_simulation_core::MICROS_PER_TICK);
        assert!(lease.address_at(after_router).is_some());
        assert_eq!(run(host, target, after_router), Err(DirectError::OffLink));
    }

    fn configure_slaac(
        project: &mut Project,
        host: Endpoint,
        router: Endpoint,
        on_link: bool,
        gateway_seconds: u16,
    ) -> SlaacSnapshot {
        use netlab_topology::ipv6::AdvertisedPrefix;
        project.set_running_interface_ipv6(host, None).unwrap();
        project.set_running_ipv6_gateway(host.node, None).unwrap();
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        project
            .set_running_ipv6_discovery(
                router,
                Some(Discovery::Advertise {
                    router_lifetime_seconds: gateway_seconds,
                    prefix: Some(AdvertisedPrefix {
                        network: Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
                        on_link,
                        autonomous: true,
                        valid_seconds: 30,
                        preferred_seconds: 20,
                    }),
                }),
            )
            .unwrap();
        crate::ipv6::bootstrap_slaac(project, host, Tick(0)).unwrap()
    }

    #[test]
    fn echo_uses_learned_source_and_live_next_hop_in_both_directions() {
        let (mut project, host, peer, router, other_port) = fixture();
        let lease = configure_slaac(&mut project, host, router, true, 10);
        let remote = "2001:db8:2::b".parse().unwrap();
        let learned = lease.address_at(lease.completed()).unwrap().address();
        let limit = NonZeroU8::new(64).unwrap();
        let lab = &project.clone();
        let out = routed_echo_with_slaac(
            &project,
            host,
            remote,
            4,
            limit,
            lease.completed(),
            std::slice::from_ref(&lease),
        )
        .unwrap();
        assert_eq!(out.neighbor, mac(router).unwrap().0);
        assert!(
            out.exchanges
                .iter()
                .any(|e| (e.from, e.to, e.kind) == (other_port, peer, ExchangeKind::EchoRequest))
        );
        let reversed = routed_echo_with_slaac(
            &project,
            peer,
            learned,
            4,
            limit,
            lease.completed(),
            std::slice::from_ref(&lease),
        )
        .unwrap();
        assert!(
            reversed
                .exchanges
                .iter()
                .any(|e| (e.from, e.to, e.kind) == (host, router, ExchangeKind::EchoReply))
        );
        assert_eq!(&project, lab);
        assert_eq!(project.interface_ipv6(host, false), None);
        let expired_gateway = Tick(lease.completed().0 + 10 * crate::TICKS_PER_SECOND);
        assert_eq!(
            routed_echo_with_slaac(
                &project,
                host,
                remote,
                4,
                limit,
                expired_gateway,
                std::slice::from_ref(&lease)
            ),
            Err(DirectError::OffLink)
        );
        let expired_address = Tick(lease.completed().0 + 30 * crate::TICKS_PER_SECOND);
        assert_eq!(
            routed_echo_with_slaac(
                &project,
                host,
                remote,
                4,
                limit,
                expired_address,
                std::slice::from_ref(&lease)
            ),
            Err(DirectError::InvalidAddress)
        );
        project.set_running_ipv6_discovery(host, None).unwrap();
        assert_eq!(
            routed_echo_with_slaac(
                &project,
                host,
                remote,
                4,
                limit,
                lease.completed(),
                std::slice::from_ref(&lease)
            ),
            Err(DirectError::InvalidAddress)
        );
    }

    #[test]
    fn automatic_address_alone_does_not_create_an_on_link_route() {
        let (mut project, host, _peer, router, _) = fixture();
        let router_global = "2001:db8:1::1".parse().unwrap();
        let limit = NonZeroU8::new(64).unwrap();
        let autonomous_only = configure_slaac(&mut project, host, router, false, 0);
        assert!(
            autonomous_only
                .address_at(autonomous_only.completed())
                .is_some()
        );
        assert_eq!(
            routed_echo_with_slaac(
                &project,
                host,
                router_global,
                4,
                limit,
                autonomous_only.completed(),
                std::slice::from_ref(&autonomous_only)
            ),
            Err(DirectError::OffLink)
        );
        let on_link = configure_slaac(&mut project, host, router, true, 0);
        assert!(
            routed_echo_with_slaac(
                &project,
                host,
                router_global,
                4,
                limit,
                on_link.completed(),
                std::slice::from_ref(&on_link)
            )
            .is_ok()
        );
    }

    #[test]
    fn echo_crosses_connected_router_with_scoped_next_hops_both_directions() {
        let (project, a, b, r0, r1) = fixture();
        let before = project.clone();
        for (from, to, ingress, egress, ip) in [
            (a, b, r0, r1, "2001:db8:2::b"),
            (b, a, r1, r0, "2001:db8:1::a"),
        ] {
            let report = routed_echo(&project, from, ip.parse().unwrap(), 13).unwrap();
            assert_eq!(report.neighbor, mac(ingress).unwrap().0);
            let echo: Vec<_> = report
                .exchanges
                .iter()
                .filter_map(|exchange| {
                    matches!(
                        exchange.kind,
                        ExchangeKind::EchoRequest | ExchangeKind::EchoReply
                    )
                    .then_some((exchange.from, exchange.to, exchange.kind))
                })
                .collect();
            assert_eq!(
                echo,
                [
                    (from, ingress, ExchangeKind::EchoRequest),
                    (egress, to, ExchangeKind::EchoRequest),
                    (to, egress, ExchangeKind::EchoReply),
                    (ingress, from, ExchangeKind::EchoReply),
                ]
            );
            assert_eq!(report.exchanges.len(), 12);
            assert_eq!(report.echo_rtt, Tick(10));
        }
        assert_eq!(project, before);
    }

    #[test]
    fn forwarding_does_not_infer_return_route_or_extend_link_local_scope() {
        let (mut project, a, b, _, r1) = fixture();
        let dest = "2001:db8:2::b".parse().unwrap();
        let saved = project.ipv6_gateway(b.node, false);
        project.set_running_ipv6_gateway(b.node, None).unwrap();
        assert_eq!(
            routed_echo(&project, a, dest, 13),
            Err(DirectError::NoEchoReply)
        );
        project.set_running_ipv6_gateway(b.node, saved).unwrap();
        project.set_running_port(r1, false).unwrap();
        assert_eq!(
            routed_echo(&project, a, dest, 13),
            Err(DirectError::NoEchoReply)
        );
        project.set_running_port(r1, true).unwrap();
        assert!(routed_echo(&project, a, dest, 13).is_ok());
        let local = routed_echo(&project, a, "fe80::1".parse().unwrap(), 13).unwrap();
        assert_eq!(local.echo_rtt, Tick(2));
        assert!(
            local
                .exchanges
                .iter()
                .all(|edge| edge.from != r1 && edge.to != r1)
        );
        assert_eq!(
            routed_echo(&project, a, "fe80::b".parse().unwrap(), 13),
            Err(DirectError::NoNeighbor)
        );
    }

    #[test]
    fn router_decrements_hop_limit_and_does_not_forward_at_one() {
        let (project, a, b, r0, r1) = fixture();
        let destination = "2001:db8:2::b".parse().unwrap();
        let initial = project
            .select_ipv6_route(a.node, destination, None)
            .unwrap();
        let request = Packet {
            source: "2001:db8:1::a".parse().unwrap(),
            destination,
            hop_limit: 2,
            message: Message::Echo {
                reply: false,
                identifier: IDENTIFIER,
                sequence: SEQUENCE,
                data: &[0x4e],
            },
        };
        let session = || Session {
            project: &project,
            wire: Wire::new(&project).unwrap(),
            neighbors: BTreeMap::new(),
            overlays: BTreeMap::new(),
            leases: BTreeMap::new(),
            overlay_ports: BTreeSet::new(),
            base_time: Tick(0),
            ripng: None,
            ospf: None,
        };
        let mut hop_two = session();
        assert_eq!(
            hop_two.deliver(initial, request, ExchangeKind::EchoRequest, Some(a)),
            Ok((b, 1))
        );
        let mut hop_one = session();
        let short = Packet {
            hop_limit: 1,
            ..request
        };
        assert!(matches!(
            hop_one.deliver(initial, short, ExchangeKind::EchoRequest, Some(a)),
            Err(DirectError::Icmp { from, reason: IcmpError::HopLimitExceeded, rtt: Some(rtt) })
            if from == "2001:db8:1::1".parse::<Ipv6Addr>().unwrap() && rtt.0 > 0
        ));
        let actual: Vec<_> = hop_one
            .wire
            .exchanges
            .iter()
            .filter(|edge| edge.kind == ExchangeKind::IcmpError)
            .map(|edge| (edge.from, edge.to, edge.wire_bytes))
            .collect();
        assert_eq!(actual, [(r0, a, 115)]);
        assert!(
            !hop_one
                .wire
                .exchanges
                .iter()
                .any(|edge| edge.from == r1 || edge.to == r1)
        );
    }

    #[test]
    fn known_mtu_delivers_two_fragments_per_direction_through_a_router() {
        let (mut project, a, b, _, egress) = fixture();
        let original = project.copper_settings(egress, false).unwrap();
        project
            .set_running_copper(
                egress,
                netlab_topology::CopperSettings {
                    mtu: 1280,
                    ..original
                },
            )
            .unwrap();
        let destination = "2001:db8:2::b".parse().unwrap();
        let run = |size| {
            routed_echo_with_path_mtus(
                &project,
                a,
                destination,
                size,
                NonZeroU8::new(64).unwrap(),
                HostObservations {
                    now: Tick(0),
                    slaac: &[],
                    dhcp: &[],
                },
                EchoPathMtus {
                    request: 1280,
                    reply: 1280,
                },
            )
        };
        let report = run(1300).unwrap();
        for (kind, from, to) in [
            (ExchangeKind::EchoRequest, a, b),
            (ExchangeKind::EchoReply, b, a),
        ] {
            let lengths = |port, sending| {
                report
                    .exchanges
                    .iter()
                    .filter(|edge| {
                        edge.kind == kind
                            && if sending {
                                edge.from == port
                            } else {
                                edge.to == port
                            }
                    })
                    .map(|edge| edge.wire_bytes)
                    .collect::<Vec<_>>()
            };
            assert_eq!(lengths(from, true), vec![1298, 142]);
            assert_eq!(lengths(to, false), vec![1298, 142]);
        }
        let small = run(32).unwrap();
        assert_eq!(small, routed_echo(&project, a, destination, 32).unwrap());
        assert!(matches!(
            routed_echo(&project, a, destination, 1300),
            Err(DirectError::Icmp {
                reason: IcmpError::PacketTooBig { mtu: 1280 },
                ..
            })
        ));
    }

    #[test]
    fn router_returns_mtu_error_only_if_the_notification_can_route_back() {
        let (mut project, a, _b, first_hop, egress) = fixture();
        let original = project.copper_settings(egress, false).unwrap();
        project
            .set_running_copper(
                egress,
                netlab_topology::CopperSettings {
                    mtu: 1280,
                    ..original
                },
            )
            .unwrap();
        let destination = "2001:db8:2::b".parse().unwrap();
        let at_limit = MIN_IPV6_MTU - HEADER - ECHO_HEADER;
        assert!(routed_echo(&project, a, destination, at_limit).is_ok());
        assert!(matches!(
            routed_echo(&project, a, destination, at_limit + 1),
            Err(DirectError::Icmp { from, reason: IcmpError::PacketTooBig { mtu: 1280 }, rtt: Some(rtt) })
                if from == "2001:db8:1::1".parse::<Ipv6Addr>().unwrap() && rtt.0 > 0
        ));
        // Preserve the link-local gateway and the entire forward route while
        // making the address used by the sender unroutable on the return path.
        project
            .set_running_interface_ipv6(
                first_hop,
                Interface::new(
                    Some(Address::new("2001:db8:9::1".parse().unwrap(), 64).unwrap()),
                    Some(Address::new("fe80::1".parse().unwrap(), 64).unwrap()),
                ),
            )
            .unwrap();
        assert_eq!(
            routed_echo(&project, a, destination, at_limit + 1),
            Err(DirectError::NoEchoReply)
        );
    }

    #[test]
    fn two_static_routers_forward_ethernet_in_both_directions_until_route_withdrawal() {
        use netlab_topology::ipv6::{ConfiguredRoute, Network, RouteTable};

        let mut project = Project::default();
        let a = add(&mut project, Profile::Computer, "PC");
        let b = add(&mut project, Profile::Server, "Server");
        let left = add(&mut project, Profile::Router, "Left");
        let right = add(&mut project, Profile::Router, "Right");
        let left_transit = Endpoint { port: 1, ..left };
        let right_transit = Endpoint { port: 1, ..right };
        for (port, ip, local) in [
            (a, "2001:db8:1::a", "fe80::a"),
            (left, "2001:db8:1::1", "fe80::1"),
            (left_transit, "2001:db8:100::1", "fe80::1"),
            (right_transit, "2001:db8:100::2", "fe80::2"),
            (right, "2001:db8:2::1", "fe80::1"),
            (b, "2001:db8:2::b", "fe80::b"),
        ] {
            let addr = |text: &str| Address::new(text.parse().unwrap(), 64).unwrap();
            let config = Interface::new(Some(addr(ip)), Some(addr(local))).unwrap();
            project
                .set_running_interface_ipv6(port, Some(config))
                .unwrap();
        }
        for (start, end) in [(a, left), (left_transit, right_transit), (right, b)] {
            project
                .apply(Command::Connect {
                    a: start,
                    b: end,
                    cable: None,
                })
                .unwrap();
        }
        for host in [a, b] {
            project
                .set_running_ipv6_gateway(
                    host.node,
                    Some(HostGateway {
                        port: host.port,
                        next_hop: "fe80::1".parse().unwrap(),
                    }),
                )
                .unwrap();
        }
        for (router, network, gateway) in [
            (left_transit, "2001:db8:2::", "fe80::2"),
            (right_transit, "2001:db8:1::", "fe80::1"),
        ] {
            let mut routes = RouteTable::default();
            routes
                .put(ConfiguredRoute {
                    destination: Network::new(network.parse().unwrap(), 64).unwrap(),
                    next_hop: gateway.parse().unwrap(),
                    port: Some(router.port),
                })
                .unwrap();
            project
                .set_running_ipv6_routes(router.node, routes)
                .unwrap();
        }
        for (from, to, access, uplink, downlink, output, ip) in [
            (
                a,
                b,
                left,
                left_transit,
                right_transit,
                right,
                "2001:db8:2::b",
            ),
            (
                b,
                a,
                right,
                right_transit,
                left_transit,
                left,
                "2001:db8:1::a",
            ),
        ] {
            let report = routed_echo(&project, from, ip.parse().unwrap(), 13).unwrap();
            let wire: Vec<_> = report
                .exchanges
                .iter()
                .filter_map(|exchange| {
                    matches!(
                        exchange.kind,
                        ExchangeKind::EchoRequest | ExchangeKind::EchoReply
                    )
                    .then_some((exchange.from, exchange.to, exchange.kind))
                })
                .collect();
            assert_eq!(
                wire,
                [
                    (from, access, ExchangeKind::EchoRequest),
                    (uplink, downlink, ExchangeKind::EchoRequest),
                    (output, to, ExchangeKind::EchoRequest),
                    (to, output, ExchangeKind::EchoReply),
                    (downlink, uplink, ExchangeKind::EchoReply),
                    (access, from, ExchangeKind::EchoReply),
                ]
            );
        }
        let target = "2001:db8:2::b".parse().unwrap();
        let saved = project.ipv6_routes(right.node, false).unwrap().clone();
        project
            .set_running_ipv6_routes(right.node, RouteTable::default())
            .unwrap();
        assert_eq!(
            routed_echo(&project, a, target, 13),
            Err(DirectError::NoEchoReply)
        );
        project.set_running_ipv6_routes(right.node, saved).unwrap();
        assert!(routed_echo(&project, a, target, 13).is_ok());
    }
}
