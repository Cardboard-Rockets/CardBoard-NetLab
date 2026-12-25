//! ICMP diagnostics originated by virtual routers and management SVIs.
//! Each probe uses a bounded packet-engine snapshot, never host sockets.
use super::*;
use netlab_topology::{LinkState, routing::Network};
use routing::Lane;

#[derive(Clone, Copy, Default)]
pub struct Routes<'a> {
    pub rip: Option<&'a rip::Session>,
    pub ospf: Option<&'a ospf::Session>,
    pub eigrp: Option<&'a eigrp::Session>,
}

impl Routes<'_> {
    fn snapshots(self, project: &Project) -> routing::DynamicSnapshots {
        let ospf = self.ospf.map_or_else(BTreeMap::new, |session| {
            project
                .nodes()
                .map(|(id, _)| (id, session.routes(id)))
                .collect()
        });
        let eigrp = self.eigrp.map_or_else(BTreeMap::new, |session| {
            project
                .nodes()
                .map(|(id, _)| (id, session.routes(id)))
                .collect()
        });
        routing::DynamicSnapshots {
            rip: self
                .rip
                .map_or_else(Default::default, rip::Session::forwarding_snapshot),
            ospf: ospf.into(),
            eigrp: eigrp.into(),
        }
    }
}

/// The receiving device must actually own the target address on an active
/// routed interface. A router does not forward its own Echo traffic.
impl Lab<'_> {
    pub(super) fn device_local_ipv4(&self, node: NodeId, target: Ipv4Addr) -> bool {
        self.project
            .active_routed_links(node)
            .iter()
            .any(|(_, ip)| ip.address() == target)
            || self.project.subinterfaces(node, false).is_some_and(|cfg| {
                cfg.interfaces().iter().any(|entry| {
                    entry.ipv4.address() == target
                        && self.project.link_state(Endpoint {
                            node,
                            port: entry.id.parent,
                        }) == Some(LinkState::Up)
                })
            })
    }

    fn local_source_ipv4(&self, node: NodeId, target: Ipv4Addr) -> bool {
        self.device_local_ipv4(node, target)
            || self
                .project
                .switch_interfaces(node, false)
                .is_some_and(|cfg| {
                    cfg.interfaces().iter().any(|entry| {
                        entry.ipv4.address() == target
                            && self.switch_interface_state(svi::InterfaceId {
                                switch: node,
                                vlan: entry.vlan,
                            }) == Some(svi::State::Up)
                    })
                })
    }

    pub(super) fn accept_device_echo(&mut self, arrival: Endpoint, frame: &Frame) -> bool {
        let Some((_, address)) = self.device_probe else {
            return false;
        };
        if arrival.node != self.source.node || frame.target != address {
            return false;
        }
        let (Probe::Echo(size), Some((sent, sequence))) = (&self.probe, self.echo_sent_at) else {
            return false;
        };
        match frame.kind {
            Protocol::EchoReply
                if frame.source == self.destination
                    && frame.echo_id_sequence == sequence
                    && frame.data.len() == *size
                    && frame.data.iter().all(|&byte| byte == 0xa5) =>
            {
                let rtt = Tick(self.engine.snapshot().now.0 - sent.0);
                self.rtt = Some(rtt);
                self.log(Action::Complete { at: arrival, rtt });
                true
            }
            Protocol::TimeExceeded
                if wire::quote_matches_echo(
                    &frame.data,
                    address,
                    self.destination,
                    *size,
                    sequence,
                ) =>
            {
                self.expired_at = Some((frame.source, Tick(self.engine.snapshot().now.0 - sent.0)));
                true
            }
            _ => false,
        }
    }

    fn device_path(&self, source: NodeId, target: Ipv4Addr) -> Option<(Lane, HostIpv4, Ipv4Addr)> {
        match self.project.node(source)?.profile {
            Profile::Router => self.route_for(source, target),
            Profile::Switch => self
                .project
                .switch_interfaces(source, false)?
                .interfaces()
                .iter()
                .filter_map(|entry| {
                    let lane = Lane::Switch(svi::InterfaceId {
                        switch: source,
                        vlan: entry.vlan,
                    });
                    (lane.active(self)
                        && entry.ipv4.address() != target
                        && Network::containing(entry.ipv4.address(), entry.ipv4.prefix())
                            .is_some_and(|net| net.contains_host(target)))
                    .then_some((lane, entry.ipv4, target))
                })
                .max_by_key(|(_, address, _)| address.prefix()),
            _ => None,
        }
    }
}

/// Diagnostics snapshot with real ICMP transmission, ARP, applicable ACLs and
/// dynamic-route observations. The source is chosen by virtual forwarding.
fn probe<'a>(
    project: &'a Project,
    source: NodeId,
    destination: Ipv4Addr,
    size: usize,
    ttl: u8,
    selected_source: Option<Ipv4Addr>,
    tables: &routing::DynamicSnapshots,
) -> Result<Lab<'a>, Error> {
    if !HostIpv4::valid_address(destination)
        || !matches!(
            project.node(source).map(|n| n.profile),
            Some(Profile::Router | Profile::Switch)
        )
    {
        return Err(Error::InvalidDestination);
    }
    let mut lab = empty_lab(
        Cow::Borrowed(project),
        host_port(source),
        destination,
        Probe::Echo(size),
    )?;
    lab.rip_forwarding = tables.rip.clone();
    lab.ospf_forwarding = tables.ospf.clone();
    lab.eigrp_forwarding = tables.eigrp.clone();
    for host in project_hosts(project) {
        let mac = Mac::for_node(host.port.node)?;
        lab.hosts.insert(host.port, HostState { host, mac });
    }
    if selected_source.is_some_and(|ip| !lab.local_source_ipv4(source, ip)) {
        return Err(Error::UnknownSource);
    }
    if lab.local_source_ipv4(source, destination) {
        // Loopback delivery has no wire RTT, unlike a remote packet.
        let rtt = Tick(0);
        lab.rtt = Some(rtt);
        lab.log(Action::Complete {
            at: lab.source,
            rtt,
        });
        lab.complete = true;
        return Ok(lab);
    }
    let Some((lane, ip, hop)) = lab.device_path(source, destination) else {
        lab.drop(lab.source, Drop::NoRoute);
        lab.complete = true;
        return Ok(lab);
    };
    let at = lane.physical().unwrap_or(host_port(source));
    lab.source = at;
    lab.first_hop = hop;
    let sender = selected_source.unwrap_or(ip.address());
    lab.device_probe = Some((lane, sender));
    if size > wire::MAX_TRANSPORT_DATA {
        lab.frame_drop(at, Drop::MtuExceeded);
        lab.complete = true;
        return Ok(lab);
    }
    let mac = Mac::for_node(source)?;
    let mut frame = Frame::new(
        mac,
        Mac::BROADCAST,
        sender,
        destination,
        Protocol::EchoRequest,
    );
    frame.data = vec![0xa5; size];
    frame.ttl = ttl;
    frame.echo_id_sequence = [0xc1, 0x10, 0, ttl];
    lab.echo_sent_at = Some((lab.engine.snapshot().now, frame.echo_id_sequence));
    lab.send_on(lane, at, ip.address(), mac, hop, frame);
    lab.settle(false);
    Ok(lab)
}

pub fn ping(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    size: usize,
    routes: Routes<'_>,
) -> Result<EchoReport, Error> {
    ping_from(project, source, destination, size, None, routes)
}

/// Echo with an optional explicitly configured, operational source address.
/// Egress routing still uses the destination; ARP uses the outgoing lane IP.
pub fn ping_from(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    size: usize,
    selected_source: Option<Ipv4Addr>,
    routes: Routes<'_>,
) -> Result<EchoReport, Error> {
    let mut lab = probe(
        project,
        source,
        destination,
        size,
        64,
        selected_source,
        &routes.snapshots(project),
    )?;
    while lab.step() {}
    let neighbor = lab
        .device_probe
        .and_then(|(lane, _)| lab.arp_cache.get(&(lane, lab.first_hop)))
        .map(|entry| (lab.first_hop, entry.value.0));
    let mut report = finish_probe(lab).echo;
    report.neighbor = neighbor;
    Ok(report)
}

pub fn traceroute(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    max_hops: NonZeroU16,
    routes: Routes<'_>,
) -> Result<Vec<TraceHop>, Error> {
    trace_from(project, source, destination, max_hops, None, routes)
}

pub fn trace_from(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    max_hops: NonZeroU16,
    selected_source: Option<Ipv4Addr>,
    routes: Routes<'_>,
) -> Result<Vec<TraceHop>, Error> {
    let tables = routes.snapshots(project);
    let mut hops = Vec::new();
    for ttl in 1..=max_hops.get().min(30) as u8 {
        let mut lab = probe(
            project,
            source,
            destination,
            32,
            ttl,
            selected_source,
            &tables,
        )?;
        while lab.step() {}
        let outcome = if let Some(rtt) = lab.rtt {
            TraceOutcome::Reached {
                address: destination,
                rtt,
            }
        } else if let Some((addr, _)) = lab.expired_at {
            TraceOutcome::ExpiredAt(addr)
        } else {
            TraceOutcome::NoResponse
        };
        hops.push(TraceHop {
            ttl,
            outcome,
            response_rtt: lab.rtt.or_else(|| lab.expired_at.map(|(_, rtt)| rtt)),
        });
        if matches!(outcome, TraceOutcome::Reached { .. }) {
            break;
        }
    }
    Ok(hops)
}

/// Read the actual outgoing lane chosen by IPv4 forwarding, not a host route table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForwardingPath {
    pub interface: Option<Endpoint>,
    pub vlan: Option<VlanId>,
    pub source: Ipv4Addr,
    pub next_hop: Ipv4Addr,
}

pub fn lookup_route(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    routes: Routes<'_>,
) -> Result<Option<ForwardingPath>, Error> {
    let mut lab = empty_lab(
        Cow::Borrowed(project),
        host_port(source),
        destination,
        Probe::Echo(32),
    )?;
    let tables = routes.snapshots(project);
    lab.rip_forwarding = tables.rip;
    lab.ospf_forwarding = tables.ospf;
    lab.eigrp_forwarding = tables.eigrp;
    Ok(lab
        .device_path(source, destination)
        .map(|(lane, ip, next_hop)| {
            let (interface, vlan) = match lane {
                Lane::Physical { endpoint, vlan } => (Some(endpoint), vlan),
                Lane::Switch(id) => (None, Some(id.vlan)),
            };
            ForwardingPath {
                interface,
                vlan,
                source: ip.address(),
                next_hop,
            }
        }))
}
