//! One isolated RIPv2 runtime on the ordinary virtual Ethernet event queue.
use super::{Candidate, Entry, GROUP, Learned, MAX_ENTRIES, Neighbor, PORT, UNREACHABLE};
use crate::{
    Action, Applied, Command, DhcpSession, EchoReport, Endpoint, Error, EventId, Frame, HostIpv4,
    Lab, Mac, NodeId, Probe, Project, Protocol, TICKS_PER_SECOND, Tick, empty_lab, finish_probe,
    host_port, project_hosts, start_probe_with_gateways,
};
use netlab_simulation_core::Timer;
use netlab_topology::routing::Network;
use std::{borrow::Cow, collections::BTreeMap, net::Ipv4Addr};

pub(in crate::rip) const RIP_MAC: Mac = Mac([1, 0, 0x5e, 0, 0, 9]);
const UDP_PORT: std::num::NonZeroU16 = std::num::NonZeroU16::new(PORT).unwrap();
const RIP_UDP: Protocol = Protocol::Udp {
    source: UDP_PORT,
    destination: UDP_PORT,
};
pub(in crate::rip) const TRANSIENT_AGE_SECONDS: u64 = 120;
pub(crate) const PERIODIC: u32 = 4;
pub(crate) const TRIGGERED: u32 = 5;
const MAX_EVENTS_PER_ADVANCE: usize = 32768;

#[derive(Default)]
struct Router {
    learned: Learned,
    periodic: Option<EventId>,
    triggered: Option<EventId>,
    generation: u64,
    connected: BTreeMap<Network, Option<Tick>>,
}

#[derive(Default)]
pub(crate) struct Runtime {
    routers: BTreeMap<NodeId, Router>,
    timers: BTreeMap<EventId, NodeId>,
}

/// An independent virtual session. Running RIP and testing it does not change
/// saved configuration, the system clock, or the real network.
pub struct Session(Lab<'static>);

impl Session {
    pub fn new(project: &Project) -> Result<Self, Error> {
        let routers: BTreeMap<_, _> = project
            .nodes()
            .filter_map(|(node, _)| {
                project
                    .rip_config(node, false)
                    .map(|_| (node, Router::default()))
            })
            .collect();
        let source = routers.keys().next().copied().ok_or(Error::UnknownSource)?;
        let mut lab = empty_lab(
            Cow::Owned(project.clone()),
            host_port(source),
            GROUP,
            Probe::Echo(0),
        )?;
        let nodes: Vec<_> = routers.keys().copied().collect();
        lab.rip_live = Some(Runtime {
            routers,
            timers: BTreeMap::new(),
        });
        for node in nodes {
            lab.refresh_rip_node(node);
            lab.schedule_rip(node, PERIODIC, Tick(1))?;
        }
        Ok(Self(lab))
    }

    pub fn time(&self) -> Tick {
        self.0.engine.snapshot().now
    }

    /// Process due events in order. On a budget stop the remaining events are
    /// preserved; the caller can continue requesting the same deadline.
    pub fn advance(&mut self, to: Tick) -> Result<(), Error> {
        if to < self.time() {
            return Err(Error::Scheduler);
        }
        self.0.budget = MAX_EVENTS_PER_ADVANCE;
        self.0.complete = false;
        for _ in 0..MAX_EVENTS_PER_ADVANCE {
            if self.0.engine.next_due().is_none_or(|at| at > to) {
                if !self.0.engine.advance_idle(to) {
                    return Err(Error::Scheduler);
                }
                self.0.refresh_rip();
                return Ok(());
            }
            if !self.0.step() {
                break;
            }
        }
        Err(Error::Scheduler)
    }

    /// Disable/enable an interface inside this session only.
    pub fn set_port(&mut self, endpoint: Endpoint, enabled: bool) -> Result<(), Error> {
        self.0
            .project
            .to_mut()
            .set_running_port(endpoint, enabled)
            .map_err(|_| Error::InvalidHost)?;
        self.0.refresh_rip();
        Ok(())
    }

    /// Reconcile a workspace edit without discarding convergence when only
    /// administrative port states changed. All other edits need a new session.
    pub fn sync_port_states(&mut self, project: &Project) -> bool {
        let mut next = self.0.project.as_ref().clone();
        for (node, device) in project.nodes() {
            for port in 0..device.profile.ports().len() as u16 {
                let endpoint = Endpoint { node, port };
                let (Some(new), Some(old)) = (
                    project.enabled(endpoint, false),
                    next.enabled(endpoint, false),
                ) else {
                    continue;
                };
                if new != old && next.set_running_port(endpoint, new).is_err() {
                    return false;
                }
            }
        }
        if &next != project {
            return false;
        }
        self.0.project = Cow::Owned(next);
        self.0.refresh_rip();
        true
    }

    pub fn routes(&self, node: NodeId) -> impl Iterator<Item = (Network, Candidate)> + '_ {
        self.0
            .rip_live
            .iter()
            .filter_map(move |live| live.routers.get(&node))
            .flat_map(|router| router.learned.iter())
    }

    pub fn trace(&self) -> &[crate::Entry] {
        &self.0.trace
    }

    pub fn echo(&self, source: NodeId, destination: Ipv4Addr) -> Result<EchoReport, Error> {
        self.echo_with_dhcp(source, destination, None)
    }

    pub fn echo_with_dhcp(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        dhcp: Option<&DhcpSession<'_>>,
    ) -> Result<EchoReport, Error> {
        let hosts = dhcp.map_or_else(|| project_hosts(&self.0.project), DhcpSession::leased_hosts);
        let mut probe = start_probe_with_gateways(
            Cow::Borrowed(self.0.project.as_ref()),
            &hosts,
            host_port(source),
            destination,
            Probe::Echo(32),
            dhcp.map_or_else(BTreeMap::new, DhcpSession::lease_gateways),
        )?;
        probe.rip_forwarding = self.forwarding_snapshot();
        Ok(finish_probe(probe).echo)
    }

    pub fn trace_route(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        max_hops: std::num::NonZeroU16,
    ) -> Result<Vec<crate::routing::TraceHop>, Error> {
        self.trace_with_dhcp(source, destination, max_hops, None)
    }

    pub fn trace_with_dhcp(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        max_hops: std::num::NonZeroU16,
        dhcp: Option<&DhcpSession<'_>>,
    ) -> Result<Vec<crate::routing::TraceHop>, Error> {
        let hosts = dhcp.map_or_else(|| project_hosts(&self.0.project), DhcpSession::leased_hosts);
        crate::routing::trace_route(
            self.0.project.as_ref(),
            &hosts,
            host_port(source),
            destination,
            max_hops,
            &dhcp.map_or_else(BTreeMap::new, DhcpSession::lease_gateways),
            &self.forwarding_snapshot(),
        )
    }

    fn forwarding_snapshot(&self) -> std::sync::Arc<crate::RipForwarding> {
        self.0
            .rip_live
            .as_ref()
            .map_or_else(Default::default, |live| {
                std::sync::Arc::new(
                    live.routers
                        .iter()
                        .map(|(&node, router)| (node, router.learned.iter().collect()))
                        .collect(),
                )
            })
    }
}

impl Lab<'_> {
    fn rip_links(&self, node: NodeId) -> Vec<(Endpoint, HostIpv4)> {
        self.project
            .rip_config(node, false)
            .map_or_else(Vec::new, |config| {
                self.project
                    .active_routed_links(node)
                    .into_iter()
                    .filter(|(port, ip)| {
                        self.neighbors.contains_key(port) && config.matches(ip.address())
                    })
                    .collect()
            })
    }

    fn schedule_rip(&mut self, node: NodeId, tag: u32, delay: Tick) -> Result<(), Error> {
        let target = *self.devices.get(&node).ok_or(Error::Scheduler)?;
        let live = self.rip_live.as_mut().ok_or(Error::Scheduler)?;
        let router = live.routers.get_mut(&node).ok_or(Error::Scheduler)?;
        let slot = if tag == PERIODIC {
            &mut router.periodic
        } else {
            &mut router.triggered
        };
        if slot.is_some() {
            return Ok(());
        }
        let Applied::Timer(id) = self
            .engine
            .apply(Command::Schedule { target, delay, tag })
            .map_err(|_| Error::Scheduler)?
        else {
            return Err(Error::Scheduler);
        };
        *slot = Some(id);
        live.timers.insert(id, node);
        Ok(())
    }

    fn refresh_rip(&mut self) {
        let Some(live) = &self.rip_live else {
            return;
        };
        let nodes: Vec<_> = live.routers.keys().copied().collect();
        for node in nodes {
            self.refresh_rip_node(node);
        }
    }

    fn refresh_rip_node(&mut self, node: NodeId) {
        let now = self.engine.snapshot().now;
        let links = self.rip_links(node);
        let Some(router) = self
            .rip_live
            .as_mut()
            .and_then(|live| live.routers.get_mut(&node))
        else {
            return;
        };
        let networks: std::collections::BTreeSet<_> = links
            .iter()
            .filter_map(|(_, ip)| Network::containing(ip.address(), ip.prefix()))
            .collect();
        let mut changed = router.learned.advance(now);
        let stale_ports: Vec<_> = router
            .learned
            .iter()
            .map(|(_, r)| r.learned_from.via)
            .filter(|candidate| !links.iter().any(|(port, _)| port == candidate))
            .collect();
        for port in stale_ports {
            changed |= router.learned.withdraw_interface(port);
        }
        router
            .connected
            .retain(|_, deadline| deadline.is_none_or(|expires| expires > now));
        for (&network, deadline) in &mut router.connected {
            if deadline.is_none() && !networks.contains(&network) {
                *deadline = Some(Tick(
                    now.0
                        .saturating_add(TRANSIENT_AGE_SECONDS * TICKS_PER_SECOND),
                ));
                changed = true;
            }
        }
        for network in networks {
            changed |= router.connected.insert(network, None) != Some(None);
        }
        if changed {
            let _ = self.schedule_rip(node, TRIGGERED, Tick(2 * TICKS_PER_SECOND));
        }
    }

    pub(crate) fn on_rip_timer(&mut self, timer: Timer) {
        let Some(live) = self.rip_live.as_mut() else {
            return;
        };
        let Some(node) = live.timers.remove(&timer.id) else {
            return;
        };
        let router = live
            .routers
            .get_mut(&node)
            .expect("timer belongs to virtual router");
        let period = if timer.tag == PERIODIC {
            router.periodic = None;
            let jitter = [0, 3, 5, 1, 4, 2][(router.generation % 6) as usize];
            router.generation = router.generation.wrapping_add(1);
            // The imminent full update supersedes a pending triggered update.
            if let Some(id) = router.triggered.take() {
                live.timers.remove(&id);
                let _ = self.engine.apply(Command::Cancel(id));
            }
            Some(Tick((28 + jitter) * TICKS_PER_SECOND))
        } else {
            router.triggered = None;
            None
        };
        self.refresh_rip_node(node);
        let links = self.rip_links(node);
        let mut updates = Vec::new();
        if let (Some(config), Some(router), Ok(mac)) = (
            self.project.rip_config(node, false),
            self.rip_live
                .as_ref()
                .and_then(|live| live.routers.get(&node)),
            Mac::for_node(node),
        ) {
            for (endpoint, ip) in links {
                if config.is_passive(endpoint.port) {
                    continue;
                }
                let mut entries: BTreeMap<_, _> = router
                    .learned
                    .advertisement(endpoint)
                    .map(|entry| (entry.network, entry))
                    .collect();
                for (&network, deadline) in &router.connected {
                    entries.insert(
                        network,
                        Entry {
                            network,
                            route_tag: 0,
                            next_hop: None,
                            metric: if deadline.is_some() { UNREACHABLE } else { 1 },
                        },
                    );
                }
                let entries: Vec<_> = entries.into_values().collect();
                for chunk in entries.chunks(MAX_ENTRIES) {
                    let Ok(data) = super::encode_response(chunk) else {
                        continue;
                    };
                    let mut frame = Frame::new(mac, RIP_MAC, ip.address(), GROUP, RIP_UDP);
                    frame.ttl = 1;
                    frame.data = data;
                    updates.push((endpoint, frame));
                }
            }
        }
        if let Some(delay) = period {
            let _ = self.schedule_rip(node, PERIODIC, delay);
        }
        for (port, frame) in updates {
            self.emit(port, frame);
        }
    }

    pub(crate) fn receive_rip(&mut self, at: Endpoint, frame: &Frame) {
        if self.rip_live.is_none() || frame.to != RIP_MAC || frame.kind != RIP_UDP || frame.ttl != 1
        {
            return;
        }
        let Some((_, ip)) = self
            .rip_links(at.node)
            .into_iter()
            .find(|(port, _)| *port == at)
        else {
            return;
        };
        let Some(subnet) = Network::containing(ip.address(), ip.prefix()) else {
            return;
        };
        let is_other_local = self
            .project
            .active_routed_links(at.node)
            .iter()
            .any(|(_, candidate)| frame.source == candidate.address());
        if is_other_local || !subnet.contains_host(frame.source) {
            return;
        }
        let Ok(entries) = super::decode_response(&frame.data) else {
            return;
        };
        let now = self.engine.snapshot().now;
        let Some(router) = self
            .rip_live
            .as_mut()
            .and_then(|live| live.routers.get_mut(&at.node))
        else {
            return;
        };
        let mut changed = router.learned.advance(now);
        let from = Neighbor {
            via: at,
            address: frame.source,
        };
        for entry in entries {
            if router.connected.get(&entry.network) == Some(&None) {
                continue;
            }
            let hop = entry
                .next_hop
                .filter(|&hop| hop != ip.address() && subnet.contains_host(hop))
                .unwrap_or(frame.source);
            changed |= router.learned.receive(from, entry, hop);
        }
        if changed {
            let _ = self.schedule_rip(at.node, TRIGGERED, Tick(2 * TICKS_PER_SECOND));
        }
        self.log(Action::DatagramDelivered {
            at,
            port: UDP_PORT,
            bytes: frame.data.len(),
        });
    }
}
