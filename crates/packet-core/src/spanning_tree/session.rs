//! Schedules one-hop bridge control messages on the virtual links.

use super::{Advertisement, Attachment, Bridge, BridgeId, HELLO_TICKS, PortView, Rapid};
use crate::aggregation;
use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, EventId, Limits, MICROS_PER_TICK, Step, Tick,
};
use netlab_topology::{
    Duplex, Endpoint, Link, LinkId, MAX_LINKS, Medium, NodeId, Profile, Project,
    spanning_tree::{Mode, PathCost},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroUsize,
};

const HELLO: u32 = 0;
const CONTROL: u32 = 1;
const CONTROL_BYTES: u64 = 64;
const MAX_STEPS_PER_ADVANCE: usize = 131_072;
const TRACE_LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TimeReversal,
    Scheduler,
    Budget,
    UnknownLink,
    InvalidPort,
    Aggregation(aggregation::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Sent {
        from: Endpoint,
        to: Endpoint,
    },
    Arrived {
        from: Endpoint,
        to: Endpoint,
        accepted: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub at: Tick,
    pub event: Event,
}

pub struct Session {
    project: Project,
    bridges: BTreeMap<NodeId, Bridge>,
    engine: Engine,
    device: DeviceId,
    link_by_port: BTreeMap<Endpoint, LinkId>,
    links: BTreeMap<LinkId, Link>,
    included: BTreeSet<LinkId>,
    aggregation: Option<aggregation::Session>,
    bundles: aggregation::Forwarding,
    active: BTreeMap<Endpoint, (Endpoint, Tick, bool)>,
    pending: BTreeMap<EventId, Delivery>,
    pending_from: BTreeMap<Endpoint, EventId>,
    trace: VecDeque<Entry>,
}

#[derive(Clone, Copy)]
struct Delivery {
    from: Endpoint,
    to: Endpoint,
    advertisement: Advertisement,
    rapid: Rapid,
}

/// A conservative proof on the initial physical workspace, not a model
/// of the IEEE synchronization procedure. Include administratively down
/// links: a session may bring them back, but cannot add a new cable.
fn rapid_forest(project: &Project, bridges: &BTreeMap<NodeId, Bridge>) -> BTreeSet<NodeId> {
    let mut edges = BTreeMap::<NodeId, Vec<NodeId>>::new();
    let mut opaque = BTreeSet::new();
    for (_, link) in project.links() {
        let [a, b] = link.ends.map(|end| end.node);
        match (bridges.contains_key(&a), bridges.contains_key(&b)) {
            (true, true) => {
                edges.entry(a).or_default().push(b);
                edges.entry(b).or_default().push(a);
                if link.medium != Medium::Copper {
                    opaque.extend([a, b]);
                }
            }
            (true, false) | (false, true) => {
                let (managed, peer) = if bridges.contains_key(&a) {
                    (a, b)
                } else {
                    (b, a)
                };
                if !project.node(peer).is_some_and(|node| {
                    matches!(
                        node.profile,
                        Profile::Computer | Profile::Server | Profile::Router
                    )
                }) {
                    opaque.insert(managed);
                }
            }
            _ => {}
        }
    }
    let mut seen = BTreeSet::new();
    let mut safe = BTreeSet::new();
    for &root in bridges.keys() {
        if !seen.insert(root) {
            continue;
        }
        let mut group = vec![root];
        let mut cursor = 0;
        let mut degree = 0;
        let mut uncertain = false;
        while let Some(&node) = group.get(cursor) {
            cursor += 1;
            uncertain |= opaque.contains(&node);
            for &next in edges.get(&node).into_iter().flatten() {
                degree += 1;
                if seen.insert(next) {
                    group.push(next);
                }
            }
        }
        if !uncertain && degree == 2 * (group.len() - 1) {
            safe.extend(group);
        }
    }
    safe
}

impl Session {
    pub fn new(project: &Project) -> Result<Self, Error> {
        let mut bridges: BTreeMap<_, _> = project
            .nodes()
            .filter_map(|(id, _)| {
                Some((
                    id,
                    Bridge::new(id, project.spanning_tree(id, false)?, Tick(0)),
                ))
            })
            .collect();
        for id in rapid_forest(project, &bridges) {
            bridges.get_mut(&id).expect("known bridge").known_forest = true;
        }
        let links: BTreeMap<_, _> = project
            .links()
            .filter(|(_, link)| {
                link.medium == Medium::Copper
                    && link.ends.iter().any(|end| bridges.contains_key(&end.node))
            })
            .map(|(id, link)| (id, *link))
            .collect();
        let link_by_port = links
            .iter()
            .flat_map(|(&id, link)| link.ends.map(|end| (end, id)))
            .collect();
        let aggregation = project
            .has_aggregation()
            .then(|| aggregation::Session::new(project))
            .transpose()
            .map_err(Error::Aggregation)?;
        let capacity = NonZeroUsize::new(2 * MAX_LINKS + 1).unwrap();
        let mut engine = Engine::new(Limits {
            queue: capacity,
            per_tick: capacity,
        });
        let Ok(Applied::Device(device)) = engine.apply(Command::AddDevice) else {
            return Err(Error::Scheduler);
        };
        let mut session = Self {
            project: project.clone(),
            bridges,
            engine,
            device,
            link_by_port,
            links,
            included: BTreeSet::new(),
            aggregation,
            bundles: aggregation::Forwarding::default(),
            active: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_from: BTreeMap::new(),
            trace: VecDeque::new(),
        };
        session.refresh_edges()?;
        if !session.bridges.is_empty() {
            session.schedule(Tick(0), HELLO)?;
        }
        Ok(session)
    }

    pub fn time(&self) -> Tick {
        self.engine.snapshot().now
    }

    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn trace(&self) -> impl Iterator<Item = &Entry> {
        self.trace.iter()
    }

    pub fn root(&self, node: NodeId) -> Option<(BridgeId, u64)> {
        Some(self.bridges.get(&node)?.root())
    }

    pub fn port(&self, endpoint: Endpoint) -> Option<PortView> {
        let control = match self.bundles.ingress(endpoint)? {
            aggregation::Attachment::Port(port) => port,
            aggregation::Attachment::Bundle(group) => self.bundles.representative(group)?,
        };
        self.bridges.get(&control.node)?.port(control.port)
    }

    fn includes_edge(&self, link: Link) -> bool {
        let [a, b] = link.ends;
        match (self.bundles.ingress(a), self.bundles.ingress(b)) {
            (Some(aggregation::Attachment::Port(_)), Some(aggregation::Attachment::Port(_))) => {
                true
            }
            (
                Some(aggregation::Attachment::Bundle(left)),
                Some(aggregation::Attachment::Bundle(right)),
            ) => {
                a.node != b.node
                    && self.bridges.contains_key(&a.node)
                    && self.bridges.contains_key(&b.node)
                    && self.bundles.representative(left) == Some(a)
                    && self.bundles.representative(right) == Some(b)
            }
            _ => false,
        }
    }

    fn refresh_edges(&mut self) -> Result<(), Error> {
        if let Some(session) = &self.aggregation {
            self.bundles = session.forwarding();
        }
        let wanted: BTreeSet<_> = self
            .links
            .iter()
            .filter_map(|(&id, &link)| self.includes_edge(link).then_some(id))
            .collect();
        let now = self.time();
        for bridge in self.bridges.values_mut() {
            bridge.advance(now);
        }
        for id in self
            .included
            .difference(&wanted)
            .copied()
            .collect::<Vec<_>>()
        {
            self.detach(self.links[&id])?;
        }
        for id in wanted
            .difference(&self.included)
            .copied()
            .collect::<Vec<_>>()
        {
            self.update_link(self.links[&id]);
        }
        self.included = wanted;
        Ok(())
    }

    fn sync_aggregation(&mut self) -> Result<(), Error> {
        let now = self.time();
        if let Some(session) = &mut self.aggregation
            && session.next_due().is_some_and(|due| due <= now)
        {
            session.advance(now).map_err(Error::Aggregation)?;
            self.refresh_edges()?;
        }
        Ok(())
    }

    pub(crate) fn forwarding(&self) -> aggregation::Forwarding {
        self.bundles.clone()
    }

    pub(crate) fn phases(&self) -> BTreeMap<Endpoint, super::Phase> {
        self.link_by_port
            .keys()
            .filter_map(|&end| self.port(end).map(|view| (end, view.phase)))
            .collect()
    }

    /// Probe the current tree, without advancing this control session or
    /// pretending a listening or learning port can carry ordinary traffic.
    pub fn echo(
        &self,
        source: NodeId,
        destination: std::net::Ipv4Addr,
    ) -> Result<crate::EchoReport, crate::Error> {
        crate::start_probe_at_control(
            std::borrow::Cow::Borrowed(self.project()),
            &crate::project_hosts(self.project()),
            crate::host_port(source),
            destination,
            crate::Probe::Echo(32),
            BTreeMap::new(),
            crate::ControlView::Combined {
                tree: self.phases(),
                bundles: self.forwarding(),
            },
        )
        .map(|lab| crate::finish_probe(lab).echo)
    }

    pub fn set_port(&mut self, port: Endpoint, enabled: bool) -> Result<(), Error> {
        let previous = self
            .project
            .enabled(port, false)
            .ok_or(Error::InvalidPort)?;
        if previous != enabled {
            self.project
                .set_running_port(port, enabled)
                .map_err(|_| Error::InvalidPort)?;
            if let Some(session) = &mut self.aggregation {
                let now = self.engine.snapshot().now;
                session.advance(now).map_err(Error::Aggregation)?;
                session
                    .set_port(port, enabled)
                    .map_err(Error::Aggregation)?;
                self.refresh_edges()?;
            }
            if let Some(&link) = self.link_by_port.get(&port)
                && self.included.contains(&link)
            {
                let link = self.links[&link];
                self.cancel_link(link)?;
                self.update_link(link);
            }
        }
        Ok(())
    }

    pub fn disconnect(&mut self, id: LinkId) -> Result<(), Error> {
        self.project
            .apply(netlab_topology::Command::Disconnect(id))
            .map_err(|_| Error::UnknownLink)?;
        if let Some(cable) = self.links.remove(&id) {
            self.included.remove(&id);
            self.detach(cable)?;
            for end in cable.ends {
                self.link_by_port.remove(&end);
            }
        }
        if let Some(session) = &mut self.aggregation {
            let now = self.engine.snapshot().now;
            session.advance(now).map_err(Error::Aggregation)?;
            session.disconnect(id).map_err(Error::Aggregation)?;
            self.refresh_edges()?;
        }
        Ok(())
    }

    fn detach(&mut self, link: Link) -> Result<(), Error> {
        self.cancel_link(link)?;
        for end in link.ends {
            if let Some(bridge) = self.bridges.get_mut(&end.node) {
                bridge.set_link(end.port, None);
            }
        }
        Ok(())
    }

    fn cancel_link(&mut self, link: Link) -> Result<(), Error> {
        for end in link.ends {
            self.active.remove(&end);
            if let Some(id) = self.pending_from.remove(&end) {
                self.engine
                    .apply(Command::Cancel(id))
                    .map_err(|_| Error::Scheduler)?;
                self.pending.remove(&id);
            }
        }
        Ok(())
    }

    fn update_link(&mut self, link: Link) {
        use netlab_topology::LinkState;
        let [a, b] = link.ends;
        let speed = (self.project.connected_state(&link, a) == Some(LinkState::Up))
            .then(|| {
                self.project
                    .negotiate_copper(a, b, link.copper_wiring)?
                    .ok()
            })
            .flatten();
        for (port, peer) in [(a, b), (b, a)] {
            if !self.bridges.contains_key(&port.node) {
                continue;
            }
            let attachment = speed.and_then(|(mbps, duplex)| {
                if self.bridges.contains_key(&peer.node) {
                    let rate = u64::from(mbps) * 1_000;
                    let rate =
                        rate.min(u64::from(link.copper_effects.rate_kbps.unwrap_or(u32::MAX)));
                    let latency = (CONTROL_BYTES * 8_000).div_ceil(rate * MICROS_PER_TICK)
                        + (u64::from(link.copper_effects.delay_ms) * 1_000)
                            .div_ceil(MICROS_PER_TICK);
                    let cost = self
                        .project
                        .spanning_tree(port.node, false)?
                        .path_cost(port.port)
                        .or_else(|| PathCost::new(20_000_000 / u32::from(mbps)))?;
                    let rapid = duplex == Duplex::Full
                        && self.bridges[&port.node].mode() == Mode::Rstp
                        && self.bridges[&peer.node].mode() == Mode::Rstp;
                    self.active.insert(port, (peer, Tick(latency), rapid));
                    Some(Attachment::Peer {
                        endpoint: peer,
                        cost,
                    })
                } else {
                    Some(match self.project.node(peer.node)?.profile {
                        Profile::Computer | Profile::Server | Profile::Router => {
                            Attachment::HostEdge
                        }
                        Profile::Switch | Profile::Hub | Profile::Repeater | Profile::Bridge => {
                            Attachment::UnmanagedBridge
                        }
                    })
                }
            });
            if let Some(bridge) = self.bridges.get_mut(&port.node) {
                bridge.set_link(port.port, attachment);
            }
        }
    }

    fn schedule(&mut self, delay: Tick, tag: u32) -> Result<EventId, Error> {
        match self.engine.apply(Command::Schedule {
            target: self.device,
            delay,
            tag,
        }) {
            Ok(Applied::Timer(id)) => Ok(id),
            _ => Err(Error::Scheduler),
        }
    }

    fn log(&mut self, event: Event) {
        if self.trace.len() == TRACE_LIMIT {
            self.trace.pop_front();
        }
        self.trace.push_back(Entry {
            at: self.time(),
            event,
        });
    }

    fn advertise(&mut self) -> Result<(), Error> {
        let now = self.time();
        for bridge in self.bridges.values_mut() {
            bridge.advance(now);
        }
        let messages: Vec<_> = self
            .active
            .iter()
            .filter_map(|(&from, &(to, delay, rapid))| {
                if self.pending_from.contains_key(&from) {
                    return None;
                }
                let bridge = self.bridges.get(&from.node)?;
                let advertisement = bridge.advertisement(from.port)?;
                let rapid = if rapid {
                    bridge.rapid_message(from.port)
                } else {
                    Rapid::None
                };
                Some((
                    delay,
                    Delivery {
                        from,
                        to,
                        advertisement,
                        rapid,
                    },
                ))
            })
            .collect();
        for (delay, delivery) in messages {
            let id = self.schedule(delay, CONTROL)?;
            self.pending.insert(id, delivery);
            self.pending_from.insert(delivery.from, id);
            self.log(Event::Sent {
                from: delivery.from,
                to: delivery.to,
            });
        }
        self.schedule(Tick(HELLO_TICKS), HELLO)?;
        Ok(())
    }

    /// Move virtual time without skipping queued control messages.
    pub fn advance(&mut self, to: Tick) -> Result<(), Error> {
        if to < self.time() {
            return Err(Error::TimeReversal);
        }
        for _ in 0..MAX_STEPS_PER_ADVANCE {
            if self.engine.next_due().is_none_or(|at| at > to) {
                if !self.engine.advance_idle(to) {
                    return Err(Error::Scheduler);
                }
                self.sync_aggregation()?;
                for bridge in self.bridges.values_mut() {
                    bridge.advance(to);
                }
                return Ok(());
            }
            let Step::Event(timer) = self.engine.step() else {
                return Err(Error::Scheduler);
            };
            if timer.tag == HELLO {
                self.sync_aggregation()?;
                self.advertise()?;
            } else if let Some(message) = self.pending.remove(&timer.id) {
                self.pending_from.remove(&message.from);
                let now = self.time();
                let accepted = self
                    .bridges
                    .get_mut(&message.to.node)
                    .is_some_and(|bridge| {
                        bridge.advance(now);
                        let accepted = bridge.observe(message.to.port, message.advertisement);
                        if accepted {
                            bridge.receive_rapid(
                                message.to.port,
                                message.advertisement,
                                message.rapid,
                            );
                        }
                        accepted
                    });
                self.log(Event::Arrived {
                    from: message.from,
                    to: message.to,
                    accepted,
                });
            } else {
                return Err(Error::Scheduler);
            }
        }
        // Keep port views coherent even when a caller must resume a large step.
        self.sync_aggregation()?;
        let now = self.time();
        for bridge in self.bridges.values_mut() {
            bridge.advance(now);
        }
        Err(Error::Budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        TICKS_PER_SECOND,
        spanning_tree::{Phase, Role},
    };
    use netlab_topology::{Applied as Edit, Command as Change, Position, spanning_tree::Config};

    fn triangle() -> (Project, [NodeId; 3], [LinkId; 3]) {
        let mut p = Project::default();
        let nodes: [NodeId; 3] = std::array::from_fn(|i| {
            let Edit::NodeAdded(node) = p
                .apply(Change::Add {
                    profile: Profile::Switch,
                    name: format!("S{i}"),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual switch");
            };
            p.set_running_spanning_tree(node, Some(Config::new(Mode::Stp)))
                .unwrap();
            node
        });
        let links = [(0, 0, 1, 0), (0, 1, 2, 0), (1, 1, 2, 1)].map(|(x, xp, y, yp)| {
            let Edit::LinkAdded(id) = p
                .apply(Change::Connect {
                    a: Endpoint {
                        node: nodes[x],
                        port: xp,
                    },
                    b: Endpoint {
                        node: nodes[y],
                        port: yp,
                    },
                    cable: Some(Medium::Copper),
                })
                .unwrap()
            else {
                panic!("expected virtual link");
            };
            id
        });
        (p, nodes, links)
    }

    fn bundle_triangle() -> (Project, [NodeId; 3], [LinkId; 2]) {
        use netlab_topology::aggregation::{Config as BundleConfig, Group, Id, Mode as BundleMode};
        let (mut p, [a, b, c], [first, _, _]) = triangle();
        let endpoint = |node, port| Endpoint { node, port };
        let Edit::LinkAdded(second) = p
            .apply(Change::Connect {
                a: endpoint(a, 3),
                b: endpoint(b, 3),
                cable: Some(Medium::Copper),
            })
            .unwrap()
        else {
            panic!("expected virtual link");
        };
        for (index, node, mode) in [
            (1, a, BundleMode::LacpActive),
            (2, b, BundleMode::LacpPassive),
        ] {
            let mut cfg = BundleConfig::default();
            cfg.set(Group::new(Id::new(index).unwrap(), mode, vec![0, 3]).unwrap())
                .unwrap();
            p.set_running_aggregation(node, cfg).unwrap();
        }
        (p, [a, b, c], [first, second])
    }

    #[test]
    fn tree_sends_one_control_stream_for_a_negotiated_bundle() {
        let (p, [a, b, c], [first, second]) = bundle_triangle();
        let endpoint = |node, port| Endpoint { node, port };
        let seconds = |value| Tick(TICKS_PER_SECOND * value);
        let mut session = Session::new(&p).unwrap();
        session.advance(Tick(0)).unwrap();
        assert_eq!(session.port(endpoint(a, 0)), None);
        assert_eq!(session.port(endpoint(b, 3)), None);
        session.advance(seconds(40)).unwrap();
        for port in [0, 3] {
            assert_eq!(
                session.port(endpoint(b, port)),
                Some(PortView {
                    role: Role::Root,
                    phase: Phase::Forwarding
                })
            );
        }
        assert_eq!(session.port(endpoint(c, 1)).unwrap().role, Role::Alternate);
        let ab_senders = |entry: &Entry| match entry.event {
            Event::Sent { from, to }
                if [a, b].contains(&from.node) && [a, b].contains(&to.node) =>
            {
                Some(from.port)
            }
            _ => None,
        };
        let before: BTreeSet<_> = session.trace().filter_map(ab_senders).collect();
        assert_eq!(before, BTreeSet::from([0]));
        session.disconnect(first).unwrap();
        assert_eq!(session.port(endpoint(b, 0)), None);
        assert_ne!(
            session.port(endpoint(b, 3)).unwrap().phase,
            Phase::Forwarding
        );
        session.advance(seconds(80)).unwrap();
        assert_eq!(
            session.port(endpoint(b, 3)).unwrap().phase,
            Phase::Forwarding
        );
        assert_eq!(session.root(b).unwrap().0.node, a);
        let after: BTreeSet<_> = session
            .trace()
            .filter(|entry| entry.at > seconds(40))
            .filter_map(ab_senders)
            .collect();
        assert_eq!(after, BTreeSet::from([3]));
        session.disconnect(second).unwrap();
        session.advance(seconds(120)).unwrap();
        assert_eq!(session.port(endpoint(b, 3)), None);
        assert_eq!(session.root(b).unwrap().0.node, a);
        assert_eq!(
            session.port(endpoint(b, 1)).unwrap().phase,
            Phase::Forwarding
        );
    }

    #[test]
    fn tagged_frames_follow_joint_tree_and_bundle_after_link_failures() {
        use crate::{Action, EchoReport, Protocol as FrameProtocol};
        use netlab_topology::{
            HostIpv4,
            vlan::{Allowed, Id, Port, SwitchConfig},
        };
        use std::net::Ipv4Addr;

        let (mut p, [a, b, c], [first, second]) = bundle_triangle();
        let domain = Id::new(8).unwrap();
        let endpoint = |node, port| Endpoint { node, port };
        for switch in [a, b, c] {
            let mut cfg = SwitchConfig::default();
            cfg.registry_mut()
                .configure(domain, "Example".into())
                .unwrap();
            let trunk = Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::default(),
            };
            for port in [0, 1, 3] {
                cfg.set_port(port, trunk.clone());
            }
            cfg.set_port(2, Port::Access { id: domain });
            p.set_running_switch_vlan(switch, cfg).unwrap();
        }
        let addresses = [Ipv4Addr::new(192, 0, 2, 20), Ipv4Addr::new(192, 0, 2, 21)];
        let [pc_a, pc_b] = [a, b].map(|switch| {
            let index = usize::from(switch == b);
            let Edit::NodeAdded(node) = p
                .apply(Change::Add {
                    profile: Profile::Computer,
                    name: format!("PC{index}"),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual PC")
            };
            p.set_running_host_ipv4(node, Some(HostIpv4::new(addresses[index], 24).unwrap()))
                .unwrap();
            p.apply(Change::Connect {
                a: endpoint(node, 0),
                b: endpoint(switch, 2),
                cable: Some(Medium::Copper),
            })
            .unwrap();
            node
        });
        let tagged_ports = |report: &EchoReport, source, target| {
            report
                .trace
                .iter()
                .filter_map(|entry| match entry.action {
                    Action::Sent {
                        from,
                        to,
                        protocol: FrameProtocol::ArpRequest,
                        headers,
                    } if from.node == source && to.node == target => {
                        assert_eq!(headers.vlan(), Some(domain));
                        Some(from.port)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        let seconds = |value| Tick(TICKS_PER_SECOND * value);
        let mut session = Session::new(&p).unwrap();
        assert!(session.echo(pc_a, addresses[1]).unwrap().rtt.is_none());
        session.advance(seconds(2)).unwrap();
        let negotiating_tree = session.echo(pc_a, addresses[1]).unwrap();
        assert!(negotiating_tree.rtt.is_none());
        assert!(tagged_ports(&negotiating_tree, a, b).is_empty());
        session.advance(seconds(40)).unwrap();
        assert_eq!(session.port(endpoint(c, 1)).unwrap().role, Role::Alternate);
        let direct = session.echo(pc_a, addresses[1]).unwrap();
        assert!(direct.rtt.is_some());
        assert_eq!(tagged_ports(&direct, a, b).len(), 1);
        assert!(tagged_ports(&direct, c, b).is_empty());
        assert!(
            crate::project_echo(&p, pc_b, addresses[0])
                .unwrap()
                .rtt
                .is_some()
        );

        let mut bundle_only = crate::aggregation::Session::new(&p).unwrap();
        bundle_only.advance(seconds(40)).unwrap();
        let unsynced = bundle_only.echo(pc_a, addresses[1]).unwrap();
        assert!(tagged_ports(&unsynced, a, b).is_empty());

        session.disconnect(first).unwrap();
        session.advance(seconds(80)).unwrap();
        let surviving = session.echo(pc_a, addresses[1]).unwrap();
        assert!(surviving.rtt.is_some());
        assert_eq!(tagged_ports(&surviving, a, b), [3]);

        session.disconnect(second).unwrap();
        session.advance(seconds(120)).unwrap();
        let around = session.echo(pc_a, addresses[1]).unwrap();
        assert!(around.rtt.is_some());
        assert!(tagged_ports(&around, a, b).is_empty());
        assert_eq!(tagged_ports(&around, a, c), [1]);
        assert_eq!(tagged_ports(&around, c, b), [1]);
    }

    #[test]
    fn scheduled_advertisements_form_a_tree_then_reconverge() {
        let (p, [a, b, c], [_, ac, _]) = triangle();
        let alternate = Endpoint { node: c, port: 1 };
        let sec = |seconds| Tick(TICKS_PER_SECOND * seconds);
        let mut session = Session::new(&p).unwrap();
        session.advance(Tick(0)).unwrap();
        assert_eq!(session.root(c).unwrap().0.node, c);
        assert!(
            session
                .trace()
                .all(|e| matches!(e.event, Event::Sent { .. }))
        );
        session.advance(sec(1)).unwrap();
        assert!(session.trace().any(|e| {
            e.at > Tick(0) && matches!(e.event, Event::Arrived { accepted: true, .. })
        }));
        assert_eq!(session.root(c).unwrap().0.node, a);
        assert_eq!(
            session.port(Endpoint { node: c, port: 0 }).unwrap().phase,
            Phase::Listening
        );
        session.advance(sec(40)).unwrap();
        assert_eq!(
            session.port(alternate),
            Some(PortView {
                role: Role::Alternate,
                phase: Phase::Discarding
            })
        );
        assert_eq!(session.root(b).unwrap().0.node, a);
        session.disconnect(ac).unwrap();
        assert_eq!(session.port(Endpoint { node: c, port: 0 }), None);
        assert_ne!(session.port(alternate).unwrap().phase, Phase::Forwarding);
        session.advance(sec(75)).unwrap();
        assert_eq!(session.root(c).unwrap().0.node, a);
        assert_eq!(
            session.port(alternate),
            Some(PortView {
                role: Role::Root,
                phase: Phase::Forwarding
            })
        );
        assert_eq!(p.links().count(), 3);
        assert_eq!(session.project().links().count(), 2);
    }

    #[test]
    fn tree_gates_real_tagged_packets_during_convergence_and_failover() {
        use crate::{Action, Drop, Protocol, project_echo};
        use netlab_topology::{
            HostIpv4,
            vlan::{Allowed, Id, Port, SwitchConfig},
        };
        let (mut p, [a, b, c], [_, ac, _]) = triangle();
        let vid = Id::new(7).unwrap();
        for switch in [a, b, c] {
            let mut cfg = SwitchConfig::default();
            cfg.registry_mut().configure(vid, "lab".into()).unwrap();
            for port in 0..=1 {
                cfg.set_port(
                    port,
                    Port::Trunk {
                        native: Id::DEFAULT,
                        allowed: Allowed::Only([Id::DEFAULT, vid].into()),
                    },
                );
            }
            cfg.set_port(2, Port::Access { id: vid });
            p.set_running_switch_vlan(switch, cfg).unwrap();
        }
        let mut endpoints = Vec::new();
        for (i, switch) in [b, c].into_iter().enumerate() {
            let Edit::NodeAdded(node) = p
                .apply(Change::Add {
                    profile: Profile::Computer,
                    name: format!("PC{i}"),
                    position: Position { x: 0, y: 1 },
                })
                .unwrap()
            else {
                panic!("expected virtual host");
            };
            let address = std::net::Ipv4Addr::new(192, 0, 2, i as u8 + 1);
            p.set_running_host_ipv4(node, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
            p.apply(Change::Connect {
                a: Endpoint { node, port: 0 },
                b: Endpoint {
                    node: switch,
                    port: 2,
                },
                cable: Some(Medium::Copper),
            })
            .unwrap();
            endpoints.push((node, address));
        }
        let client = endpoints[0].0;
        let target = endpoints[1].1;
        let alternate = Endpoint { node: c, port: 1 };
        let normal = project_echo(&p, client, target).unwrap();
        assert!(normal.rtt.is_some());
        assert!(normal.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::EchoRequest, headers }
            if from.node == a && to.node == c && headers.vlan() == Some(vid))));
        assert!(normal.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::SpanningTreeBlocked } if at == alternate)));
        assert!(normal.trace.iter().all(|entry| !matches!(entry.action,
            Action::Sent { from, .. } if from == alternate)));
        assert!(
            normal
                .trace
                .iter()
                .filter(|entry| matches!(
                    entry.action,
                    Action::Sent {
                        protocol: Protocol::ArpRequest,
                        ..
                    }
                ))
                .count()
                <= 6
        );

        let sec = |seconds| Tick(TICKS_PER_SECOND * seconds);
        let mut session = Session::new(&p).unwrap();
        assert_eq!(session.echo(client, target).unwrap().rtt, None);
        session.advance(sec(20)).unwrap();
        assert_eq!(
            session.port(Endpoint { node: c, port: 0 }).unwrap().phase,
            Phase::Learning
        );
        assert_eq!(session.echo(client, target).unwrap().rtt, None);
        session.advance(sec(40)).unwrap();
        assert!(session.echo(client, target).unwrap().rtt.is_some());
        session.disconnect(ac).unwrap();
        assert_eq!(session.echo(client, target).unwrap().rtt, None);
        session.advance(sec(75)).unwrap();
        let recovered = session.echo(client, target).unwrap();
        assert!(recovered.rtt.is_some());
        assert!(recovered.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { to, protocol: Protocol::EchoRequest, headers, .. }
            if to == alternate && headers.vlan() == Some(vid))));

        let mut pruned = session.project().clone();
        let mut cfg = pruned.switch_vlan(c, false).unwrap().clone();
        cfg.set_port(
            1,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::Only([Id::DEFAULT].into()),
            },
        );
        pruned.set_running_switch_vlan(c, cfg).unwrap();
        assert_eq!(project_echo(&pruned, client, target).unwrap().rtt, None);
    }

    #[test]
    fn rapid_leaf_agrees_over_operational_link_and_restores_real_traffic() {
        let (mut p, [a, b, _], [_, ac, bc]) = triangle();
        p.apply(Change::Disconnect(ac)).unwrap();
        p.apply(Change::Disconnect(bc)).unwrap();
        let ap = Endpoint { node: a, port: 0 };
        let bp = Endpoint { node: b, port: 0 };
        let mut hosts = Vec::new();
        for (i, switch) in [a, b].into_iter().enumerate() {
            p.set_running_spanning_tree(switch, Some(Config::new(Mode::Rstp)))
                .unwrap();
            let Edit::NodeAdded(node) = p
                .apply(Change::Add {
                    profile: Profile::Computer,
                    name: format!("PC{i}"),
                    position: Position { x: 0, y: 1 },
                })
                .unwrap()
            else {
                panic!("expected virtual host")
            };
            let ip = std::net::Ipv4Addr::new(192, 0, 2, i as u8 + 1);
            p.set_running_host_ipv4(node, Some(netlab_topology::HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            p.apply(Change::Connect {
                a: Endpoint { node, port: 0 },
                b: Endpoint {
                    node: switch,
                    port: 2,
                },
                cable: Some(Medium::Copper),
            })
            .unwrap();
            hosts.push((node, ip));
        }
        let mut session = Session::new(&p).unwrap();
        let ping = |s: &Session| s.echo(hosts[0].0, hosts[1].1).unwrap().rtt.is_some();
        session.advance(Tick(HELLO_TICKS)).unwrap();
        assert_eq!(session.port(bp).unwrap().phase, Phase::Forwarding);
        assert_eq!(session.port(ap).unwrap().phase, Phase::Listening);
        assert!(!ping(&session));
        // Take the cable down while the first agreement is in flight.
        session.set_port(ap, false).unwrap();
        session.set_port(ap, true).unwrap();
        session.advance(Tick(HELLO_TICKS + 1)).unwrap();
        assert!(!ping(&session));
        assert_eq!(session.port(ap).unwrap().phase, Phase::Discarding);
        session.advance(Tick(HELLO_TICKS * 4)).unwrap();
        assert_eq!(session.port(ap).unwrap().phase, Phase::Forwarding);
        assert!(ping(&session));

        for half in [false, true] {
            let mut fallback = p.clone();
            if half {
                let setting = netlab_topology::CopperSettings {
                    speed_mbps: 100,
                    duplex: Duplex::Half,
                    ..Default::default()
                };
                fallback.set_running_copper(ap, setting).unwrap();
                fallback.set_running_copper(bp, setting).unwrap();
            } else {
                fallback
                    .set_running_spanning_tree(b, Some(Config::new(Mode::Stp)))
                    .unwrap();
            }
            let mut session = Session::new(&fallback).unwrap();
            session.advance(Tick(HELLO_TICKS * 4)).unwrap();
            assert!(!ping(&session));
            assert_eq!(session.port(bp).unwrap().phase, Phase::Listening);
            session.advance(Tick(TICKS_PER_SECOND * 40)).unwrap();
            assert!(ping(&session));
        }
    }

    #[test]
    fn rapid_agreement_crosses_a_proven_acyclic_switch_chain() {
        let (mut p, [a, b, c], [_, ac, _]) = triangle();
        p.apply(Change::Disconnect(ac)).unwrap();
        for node in [a, b, c] {
            p.set_running_spanning_tree(node, Some(Config::new(Mode::Rstp)))
                .unwrap();
        }
        let mut session = Session::new(&p).unwrap();
        assert_eq!(
            session
                .bridges
                .values()
                .filter(|bridge| bridge.known_forest)
                .count(),
            3
        );
        session.advance(Tick(8 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(session.root(c).unwrap().0.node, a);
        assert_eq!(
            session
                .phases()
                .values()
                .filter(|&&phase| phase == Phase::Forwarding)
                .count(),
            4
        );

        let Edit::NodeAdded(hub) = p
            .apply(Change::Add {
                profile: Profile::Hub,
                name: "Unmanaged".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("hub")
        };
        p.apply(Change::Connect {
            a: Endpoint { node: b, port: 2 },
            b: Endpoint { node: hub, port: 0 },
            cable: None,
        })
        .unwrap();
        let mut uncertain = Session::new(&p).unwrap();
        assert!(!uncertain.bridges.values().any(|bridge| bridge.known_forest));
        uncertain.advance(Tick(8 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(
            uncertain.port(Endpoint { node: a, port: 0 }).unwrap().phase,
            Phase::Listening
        );
    }

    #[test]
    fn rapid_mode_does_not_skip_synchronization_in_a_triangle() {
        let (mut p, [a, b, c], [_, ac, _]) = triangle();
        for node in [a, b, c] {
            p.set_running_spanning_tree(node, Some(Config::new(Mode::Rstp)))
                .unwrap();
        }
        let mut with_disabled_edge = p.clone();
        let dormant = Endpoint { node: a, port: 1 };
        with_disabled_edge.set_running_port(dormant, false).unwrap();
        let mut restored = Session::new(&with_disabled_edge).unwrap();
        assert!(!restored.bridges.values().any(|bridge| bridge.known_forest));
        restored.set_port(dormant, true).unwrap();
        restored.advance(Tick(8 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(
            restored
                .phases()
                .values()
                .filter(|&&phase| phase == Phase::Forwarding)
                .count(),
            0
        );

        let mut session = Session::new(&p).unwrap();
        let alternate = Endpoint { node: c, port: 1 };
        session.advance(Tick(8 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(session.port(alternate).unwrap().role, Role::Alternate);
        assert_eq!(
            session
                .phases()
                .values()
                .filter(|&&phase| phase == Phase::Forwarding)
                .count(),
            0
        );
        session.advance(Tick(40 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(session.port(alternate).unwrap().phase, Phase::Discarding);
        session.disconnect(ac).unwrap();
        session.advance(Tick(48 * TICKS_PER_SECOND)).unwrap();
        assert_eq!(
            session.port(alternate),
            Some(PortView {
                role: Role::Root,
                phase: Phase::Forwarding
            })
        );
    }

    #[test]
    fn disabling_a_port_cancels_both_inflight_control_messages() {
        let (p, [a, _, c], _) = triangle();
        let ap = Endpoint { node: a, port: 1 };
        let cp = Endpoint { node: c, port: 0 };
        let mut session = Session::new(&p).unwrap();
        session.advance(Tick(0)).unwrap();
        assert!(
            session
                .trace()
                .any(|e| e.event == Event::Sent { from: ap, to: cp })
        );
        session.set_port(ap, false).unwrap();
        session.advance(Tick(HELLO_TICKS)).unwrap();
        assert!(session.trace().all(|e| !matches!(e.event,
            Event::Arrived { from, to, .. } if [from, to].contains(&ap))));
        assert_eq!(session.port(cp), None);
        assert_eq!(p.enabled(ap, false), Some(true));
        session.set_port(ap, true).unwrap();
        session.advance(Tick(HELLO_TICKS * 3)).unwrap();
        assert!(session.trace().any(|e| e.event
            == Event::Arrived {
                from: ap,
                to: cp,
                accepted: true
            }));
    }
}
