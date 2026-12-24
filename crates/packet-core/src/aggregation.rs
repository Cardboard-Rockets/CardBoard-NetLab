//! Candidate selection for in-process, virtual switch bundles.
//! A candidate describes admissible peers; it is not negotiated membership.
use netlab_topology::{
    Duplex, Endpoint, Link, LinkId, LinkState, Medium, NodeId, Project,
    aggregation::{Id, Mode},
    vlan::Port,
};
use std::collections::{BTreeMap, BTreeSet};

mod forwarding;
pub use forwarding::{Attachment, Flow, Forwarding};

mod session;
pub use session::{Entry, Error, Kind, Session};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GroupKey {
    pub node: NodeId,
    pub group: Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Static,
    Lacp,
    Pagp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocked {
    NoLink,
    LinkDown,
    MissingPeerGroup,
    SplitPartners,
    ModeMismatch,
    NoInitiator,
    HalfDuplex,
    VlanMismatch,
    LinkProfileMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub link: LinkId,
    pub ports: [Endpoint; 2],
    pub groups: [GroupKey; 2],
    pub protocol: Protocol,
    pub initiates: [bool; 2],
    pub speed_mbps: u16,
    pub mtu: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortState {
    Candidate(LinkId),
    Blocked(Blocked),
}

#[derive(Default)]
pub struct Plan {
    ports: BTreeMap<Endpoint, PortState>,
    members: BTreeMap<LinkId, Candidate>,
}

#[derive(Clone, Copy)]
struct Side {
    key: GroupKey,
    mode: Mode,
}

fn match_modes(a: Mode, b: Mode) -> Result<(Protocol, [bool; 2]), Blocked> {
    use Mode::*;
    match (a, b) {
        (On, On) => Ok((Protocol::Static, [false, false])),
        (LacpActive | LacpPassive, LacpActive | LacpPassive) => {
            let init = [a == LacpActive, b == LacpActive];
            if init == [false, false] {
                Err(Blocked::NoInitiator)
            } else {
                Ok((Protocol::Lacp, init))
            }
        }
        (PagpAuto | PagpDesirable, PagpAuto | PagpDesirable) => {
            let init = [a == PagpDesirable, b == PagpDesirable];
            if init == [false, false] {
                Err(Blocked::NoInitiator)
            } else {
                Ok((Protocol::Pagp, init))
            }
        }
        _ => Err(Blocked::ModeMismatch),
    }
}

fn vlan(project: &Project, port: Endpoint) -> Port {
    project
        .switch_vlan(port.node, false)
        .map_or_else(Port::default, |table| table.port(port.port))
}

fn check_link(
    project: &Project,
    id: LinkId,
    link: &Link,
    sides: [Side; 2],
    neighbors: &BTreeMap<GroupKey, BTreeSet<GroupKey>>,
    uniform_vlan: &BTreeMap<GroupKey, Option<Port>>,
) -> Result<Candidate, Blocked> {
    let [a, b] = link.ends;
    let [left, right] = sides;
    if [left.key, right.key]
        .into_iter()
        .any(|key| neighbors[&key].len() != 1)
    {
        return Err(Blocked::SplitPartners);
    }
    if project.connected_state(link, a) != Some(LinkState::Up) {
        return Err(Blocked::LinkDown);
    }
    let Some(Ok((speed_mbps, duplex))) = project.negotiate_copper(a, b, link.copper_wiring) else {
        return Err(Blocked::LinkDown);
    };
    if duplex != Duplex::Full {
        return Err(Blocked::HalfDuplex);
    }
    if uniform_vlan[&left.key].is_none() || uniform_vlan[&left.key] != uniform_vlan[&right.key] {
        return Err(Blocked::VlanMismatch);
    }
    let mtu = project
        .copper_settings(a, false)
        .ok_or(Blocked::LinkDown)?
        .mtu;
    if project
        .copper_settings(b, false)
        .is_none_or(|cfg| cfg.mtu != mtu)
    {
        return Err(Blocked::LinkProfileMismatch);
    }
    let (protocol, initiates) = match_modes(left.mode, right.mode)?;
    Ok(Candidate {
        link: id,
        ports: link.ends,
        groups: [left.key, right.key],
        protocol,
        initiates,
        speed_mbps,
        mtu,
    })
}

impl Plan {
    pub fn from_project(project: &Project) -> Self {
        let mut plan = Self::default();
        let mut configured = BTreeMap::new();
        let mut uniform_vlan = BTreeMap::new();
        for (node, _) in project.nodes() {
            if let Some(config) = project.aggregation(node, false) {
                for group in config.groups() {
                    let key = GroupKey {
                        node,
                        group: group.id(),
                    };
                    let mode = group.mode();
                    let mut first: Option<Port> = None;
                    let mut equal = true;
                    for &port in group.members() {
                        let endpoint = Endpoint { node, port };
                        let policy = vlan(project, endpoint);
                        if first.as_ref().is_some_and(|first| first != &policy) {
                            equal = false;
                        }
                        first.get_or_insert(policy);
                        configured.insert(endpoint, Side { key, mode });
                        plan.ports
                            .insert(endpoint, PortState::Blocked(Blocked::NoLink));
                    }
                    uniform_vlan.insert(key, first.filter(|_| equal));
                }
            }
        }
        if configured.is_empty() {
            return plan;
        }

        let mut neighbors: BTreeMap<GroupKey, BTreeSet<GroupKey>> = BTreeMap::new();
        let mut linked = Vec::new();
        for (id, link) in project.links().filter(|(_, l)| l.medium == Medium::Copper) {
            let [a, b] = link.ends.map(|endpoint| configured.get(&endpoint).copied());
            match (a, b) {
                (Some(a), Some(b)) => {
                    neighbors.entry(a.key).or_default().insert(b.key);
                    neighbors.entry(b.key).or_default().insert(a.key);
                    linked.push((id, link, [a, b]));
                }
                (Some(_), None) | (None, Some(_)) => {
                    for port in link.ends {
                        plan.ports
                            .insert(port, PortState::Blocked(Blocked::MissingPeerGroup));
                    }
                }
                (None, None) => {}
            }
        }

        let mut link_profiles = BTreeMap::new();
        let mut mixed = BTreeSet::new();
        for (id, link, sides) in linked {
            match check_link(project, id, link, sides, &neighbors, &uniform_vlan) {
                Ok(candidate) => {
                    let profile = (candidate.speed_mbps, candidate.mtu);
                    for group in candidate.groups {
                        if link_profiles
                            .insert(group, profile)
                            .is_some_and(|prev| prev != profile)
                        {
                            mixed.insert(group);
                        }
                    }
                    plan.members.insert(id, candidate);
                }
                Err(reason) => {
                    for port in link.ends {
                        plan.ports.insert(port, PortState::Blocked(reason));
                    }
                }
            }
        }
        plan.members.retain(|&id, candidate| {
            let conflict = candidate.groups.iter().any(|group| mixed.contains(group));
            for port in candidate.ports {
                let state = if conflict {
                    PortState::Blocked(Blocked::LinkProfileMismatch)
                } else {
                    PortState::Candidate(id)
                };
                plan.ports.insert(port, state);
            }
            !conflict
        });
        plan
    }

    pub fn port(&self, port: Endpoint) -> Option<PortState> {
        self.ports.get(&port).copied()
    }

    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.members.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, CopperSettings, Position, Profile,
        aggregation::{Config, Group},
        vlan::{self, SwitchConfig},
    };

    fn add(project: &mut Project, profile: Profile, name: &str) -> NodeId {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device")
        };
        node
    }

    fn set(project: &mut Project, node: NodeId, id: u8, mode: Mode, ports: &[u16]) {
        let mut cfg = Config::default();
        cfg.set(Group::new(Id::new(id).unwrap(), mode, ports.to_vec()).unwrap())
            .unwrap();
        project.set_running_aggregation(node, cfg).unwrap();
    }

    fn connect(project: &mut Project, a: Endpoint, b: Endpoint) -> LinkId {
        let Applied::LinkAdded(id) = project
            .apply(Command::Connect {
                a,
                b,
                cable: Some(Medium::Copper),
            })
            .unwrap()
        else {
            panic!("expected virtual cable")
        };
        id
    }

    fn paired() -> (Project, NodeId, NodeId, [LinkId; 2]) {
        let mut p = Project::default();
        let a = add(&mut p, Profile::Switch, "A");
        let b = add(&mut p, Profile::Switch, "B");
        let links = [0, 1].map(|port| {
            connect(
                &mut p,
                Endpoint { node: a, port },
                Endpoint { node: b, port },
            )
        });
        (p, a, b, links)
    }

    #[test]
    fn compatible_candidates_use_peer_identity_not_matching_numbers() {
        let (mut p, a, b, _) = paired();
        let endpoint = |node, port| Endpoint { node, port };
        assert_eq!(Plan::from_project(&p).port(endpoint(a, 0)), None);
        set(&mut p, a, 1, Mode::LacpActive, &[0, 1, 2]);
        let missing = Plan::from_project(&p);
        assert_eq!(
            missing.port(endpoint(a, 2)),
            Some(PortState::Blocked(Blocked::NoLink))
        );
        assert_eq!(
            missing.port(endpoint(b, 0)),
            Some(PortState::Blocked(Blocked::MissingPeerGroup))
        );
        for (lhs, rhs, expect, initial) in [
            (Mode::On, Mode::On, Protocol::Static, [false, false]),
            (
                Mode::LacpActive,
                Mode::LacpPassive,
                Protocol::Lacp,
                [true, false],
            ),
            (
                Mode::LacpActive,
                Mode::LacpActive,
                Protocol::Lacp,
                [true, true],
            ),
            (
                Mode::PagpAuto,
                Mode::PagpDesirable,
                Protocol::Pagp,
                [false, true],
            ),
        ] {
            set(&mut p, a, 1, lhs, &[0, 1]);
            set(&mut p, b, 7, rhs, &[0, 1]);
            let plan = Plan::from_project(&p);
            let candidates: Vec<_> = plan.candidates().copied().collect();
            assert_eq!(candidates.len(), 2);
            for candidate in candidates {
                assert_eq!(candidate.protocol, expect);
                assert_eq!(candidate.initiates, initial);
                assert_eq!(candidate.groups.map(|key| u8::from(key.group)), [1, 7]);
                assert_eq!(
                    plan.port(candidate.ports[0]),
                    Some(PortState::Candidate(candidate.link))
                );
            }
        }
        p.set_running_port(endpoint(b, 1), false).unwrap();
        let plan = Plan::from_project(&p);
        assert_eq!(plan.candidates().count(), 1);
        assert_eq!(
            plan.port(endpoint(a, 1)),
            Some(PortState::Blocked(Blocked::LinkDown))
        );
    }

    #[test]
    fn incompatible_modes_vlans_and_mixed_copper_profiles_never_select_a_bundle_member() {
        let (mut p, a, b, _) = paired();
        let endpoint = |node, port| Endpoint { node, port };
        for (lhs, rhs, reason) in [
            (Mode::On, Mode::LacpActive, Blocked::ModeMismatch),
            (Mode::LacpActive, Mode::PagpDesirable, Blocked::ModeMismatch),
            (Mode::LacpPassive, Mode::LacpPassive, Blocked::NoInitiator),
            (Mode::PagpAuto, Mode::PagpAuto, Blocked::NoInitiator),
        ] {
            set(&mut p, a, 1, lhs, &[0, 1]);
            set(&mut p, b, 1, rhs, &[0, 1]);
            let plan = Plan::from_project(&p);
            assert_eq!(plan.candidates().count(), 0);
            assert_eq!(plan.port(endpoint(a, 0)), Some(PortState::Blocked(reason)));
        }
        set(&mut p, a, 1, Mode::LacpActive, &[0, 1]);
        set(&mut p, b, 1, Mode::LacpPassive, &[0, 1]);
        let v = vlan::Id::new(8).unwrap();
        let mut vlan = SwitchConfig::default();
        vlan.registry_mut().configure(v, "Example".into()).unwrap();
        vlan.set_port(0, Port::Access { id: v });
        p.set_running_switch_vlan(a, vlan).unwrap();
        let plan = Plan::from_project(&p);
        assert_eq!(plan.candidates().count(), 0);
        assert_eq!(
            plan.port(endpoint(b, 0)),
            Some(PortState::Blocked(Blocked::VlanMismatch))
        );
        p.set_running_switch_vlan(a, SwitchConfig::default())
            .unwrap();

        for node in [a, b] {
            p.set_running_copper(
                endpoint(node, 0),
                CopperSettings {
                    duplex: Duplex::Half,
                    speed_mbps: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let half = Plan::from_project(&p);
        assert_eq!(
            half.port(endpoint(b, 0)),
            Some(PortState::Blocked(Blocked::HalfDuplex))
        );
        assert_eq!(half.candidates().count(), 1);
        for node in [a, b] {
            p.set_running_copper(
                endpoint(node, 0),
                CopperSettings {
                    duplex: Duplex::Full,
                    speed_mbps: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let mixed = Plan::from_project(&p);
        assert_eq!(mixed.candidates().count(), 0);
        for port in [0, 1] {
            assert_eq!(
                mixed.port(endpoint(a, port)),
                Some(PortState::Blocked(Blocked::LinkProfileMismatch))
            );
        }
    }

    #[test]
    fn dynamic_exchange_activates_only_after_peer_confirmation() {
        use netlab_simulation_core::Tick;
        for (lhs, rhs, protocol, origin_is_left) in [
            (Mode::LacpActive, Mode::LacpPassive, Protocol::Lacp, true),
            (Mode::PagpAuto, Mode::PagpDesirable, Protocol::Pagp, false),
        ] {
            let (mut p, a, b, [link, _]) = paired();
            set(&mut p, a, 1, lhs, &[0]);
            set(&mut p, b, 2, rhs, &[0]);
            p.apply(Command::SetLinkEffects {
                link,
                effects: netlab_topology::LinkEffects {
                    delay_ms: 25,
                    rate_kbps: Some(1_000),
                    ..Default::default()
                },
            })
            .unwrap();
            let ports = [a, b].map(|node| Endpoint { node, port: 0 });
            let mut session = Session::new(&p).unwrap();
            let first = *session.trace().next().unwrap();
            assert_eq!(first.protocol, protocol);
            assert_eq!(first.from, ports[usize::from(!origin_is_left)]);
            assert_eq!(first.kind, Kind::Hello);
            assert!(!first.arrived);
            session.advance(Tick(255)).unwrap();
            assert_eq!(session.trace().count(), 1);
            session.advance(Tick(256)).unwrap();
            assert_eq!(session.trace().count(), 3);
            session.advance(Tick(511)).unwrap();
            assert!(ports.into_iter().all(|port| session.active(port).is_none()));
            session.advance(Tick(512)).unwrap();
            assert!(ports.into_iter().all(|port| session.active(port).is_some()));
            let last = session.trace().last().unwrap();
            assert_eq!(last.kind, Kind::Confirm);
            assert_eq!(last.from, first.to);
            assert_eq!(last.to, first.from);
            assert!(last.arrived);
            assert_eq!(session.advance(Tick(511)), Err(Error::TimeReversal));
        }
    }

    #[test]
    fn flap_retires_old_exchange_and_leaves_other_member_active() {
        use netlab_simulation_core::Tick;
        let (mut p, a, b, [slow, fast]) = paired();
        set(&mut p, a, 1, Mode::LacpActive, &[0, 1]);
        set(&mut p, b, 1, Mode::LacpActive, &[0, 1]);
        p.apply(Command::SetLinkEffects {
            link: slow,
            effects: netlab_topology::LinkEffects {
                delay_ms: 10,
                ..Default::default()
            },
        })
        .unwrap();
        let [left, right, survivor] =
            [(a, 0), (b, 0), (a, 1)].map(|(node, port)| Endpoint { node, port });
        let mut session = Session::new(&p).unwrap();
        session.advance(Tick(120)).unwrap();
        assert!(session.active(left).is_none());
        assert_eq!(session.active(survivor).unwrap().link, fast);
        session.set_port(right, false).unwrap();
        assert_eq!(
            session.port(left),
            Some(PortState::Blocked(Blocked::LinkDown))
        );
        session.set_port(right, true).unwrap();
        session.advance(Tick(202)).unwrap();
        assert!(session.active(left).is_none());
        assert!(session.active(survivor).is_some());
        assert!(
            !session
                .trace()
                .any(|e| e.link == slow && e.kind == Kind::Confirm && e.arrived)
        );
        session.advance(Tick(322)).unwrap();
        assert!(session.active(left).is_some());
        session.disconnect(slow).unwrap();
        assert_eq!(
            session.port(right),
            Some(PortState::Blocked(Blocked::NoLink))
        );
        assert!(session.active(survivor).is_some());
    }

    #[test]
    fn static_members_are_immediate_and_unmatched_dynamic_stays_inactive() {
        use netlab_simulation_core::Tick;
        let (mut p, a, b, _) = paired();
        let port = Endpoint { node: a, port: 0 };
        set(&mut p, a, 1, Mode::On, &[0]);
        set(&mut p, b, 2, Mode::On, &[0]);
        let static_session = Session::new(&p).unwrap();
        assert_eq!(
            static_session.active(port).unwrap().protocol,
            Protocol::Static
        );
        assert_eq!(static_session.trace().count(), 0);
        set(&mut p, a, 1, Mode::PagpAuto, &[0]);
        set(&mut p, b, 2, Mode::PagpAuto, &[0]);
        let mut unmatched = Session::new(&p).unwrap();
        unmatched.advance(Tick(1_000)).unwrap();
        assert_eq!(
            unmatched.port(port),
            Some(PortState::Blocked(Blocked::NoInitiator))
        );
        assert!(unmatched.active(port).is_none());
        assert_eq!(unmatched.trace().count(), 0);
    }

    #[test]
    fn logical_bundles_keep_affinity_and_control_identity() {
        use netlab_simulation_core::Tick;
        let (mut p, a, b, [first, _]) = paired();
        let [a0, a1, b0, b1] =
            [(a, 0), (a, 1), (b, 0), (b, 1)].map(|(node, port)| Endpoint { node, port });
        let ungrouped = Endpoint { node: a, port: 2 };
        set(&mut p, a, 1, Mode::LacpActive, &[0, 1]);
        let unmatched = Session::new(&p).unwrap().forwarding();
        assert_eq!(unmatched.ingress(b0), None);
        assert_eq!(
            unmatched.ingress(ungrouped),
            Some(Attachment::Port(ungrouped))
        );
        set(&mut p, b, 5, Mode::LacpPassive, &[0, 1]);
        let mut session = Session::new(&p).unwrap();
        assert_eq!(session.forwarding().ingress(a1), None);
        session.advance(Tick(20)).unwrap();
        let before = session.forwarding();
        let a_bundle = before.ingress(a0).unwrap();
        let b_bundle = before.ingress(b0).unwrap();
        let (Attachment::Bundle(a_group), Attachment::Bundle(b_group)) = (a_bundle, b_bundle)
        else {
            panic!("expected active logical attachments");
        };
        assert_eq!(before.ingress(a1), Some(a_bundle));
        assert_eq!(before.ingress(b1), Some(b_bundle));
        assert_eq!(before.representative(a_group), Some(a0));
        assert_eq!(before.representative(b_group), Some(b0));
        let flows = (0..64).map(|id| Flow {
            source: [2, 0, 0, 0, 0, id],
            destination: [2, 0, 0, 0, 1, 0],
            vlan: vlan::Id::DEFAULT,
        });
        let ports: BTreeSet<_> = flows
            .clone()
            .map(|flow| before.select(a_bundle, flow, |_| true).unwrap())
            .collect();
        assert_eq!(ports, BTreeSet::from([a0, a1]));
        session.disconnect(first).unwrap();
        let after = session.forwarding();
        assert_eq!(after.representative(a_group), Some(a1));
        assert_eq!(after.representative(b_group), Some(b1));
        assert_eq!(after.ingress(a0), None);
        assert_eq!(after.ingress(a1), Some(a_bundle));
        for flow in flows {
            let previous = before.select(a_bundle, flow, |_| true);
            assert_eq!(before.select(a_bundle, flow, |_| true), previous);
            assert_eq!(after.select(a_bundle, flow, |_| true), Some(a1));
            assert_eq!(after.select(a_bundle, flow, |_| false), None);
            assert_eq!(after.select(Attachment::Port(a1), flow, |_| true), None);
        }
    }

    #[test]
    fn tagged_echo_crosses_one_negotiated_member_and_fails_over() {
        use crate::{Action, Drop, Protocol as FrameProtocol};
        use netlab_simulation_core::Tick;
        use netlab_topology::{
            HostIpv4,
            vlan::{Allowed, Port},
        };
        use std::net::Ipv4Addr;

        let (mut p, a, b, links) = paired();
        let endpoints = [a, b].map(|node| Endpoint { node, port: 2 });
        let pcs = ["PC A", "PC B"].map(|name| add(&mut p, Profile::Computer, name));
        let domains = [vlan::Id::new(8).unwrap(), vlan::Id::new(9).unwrap()];
        let addresses = [Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 12)];
        for index in 0..2 {
            let switch = endpoints[index];
            p.set_running_host_ipv4(
                pcs[index],
                Some(HostIpv4::new(addresses[index], 24).unwrap()),
            )
            .unwrap();
            connect(
                &mut p,
                switch,
                Endpoint {
                    node: pcs[index],
                    port: 0,
                },
            );
            let mut cfg = SwitchConfig::default();
            for id in domains {
                cfg.registry_mut()
                    .configure(id, format!("VLAN{}", u16::from(id)))
                    .unwrap();
            }
            for port in [0, 1] {
                cfg.set_port(
                    port,
                    Port::Trunk {
                        native: vlan::Id::DEFAULT,
                        allowed: Allowed::default(),
                    },
                );
            }
            cfg.set_port(2, Port::Access { id: domains[0] });
            p.set_running_switch_vlan(switch.node, cfg).unwrap();
        }
        set(&mut p, a, 1, Mode::LacpActive, &[0, 1]);
        set(&mut p, b, 5, Mode::LacpPassive, &[0, 1]);
        let mut session = Session::new(&p).unwrap();
        let cold = session.echo(pcs[0], addresses[1]).unwrap();
        assert!(cold.rtt.is_none());
        assert!(!cold.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, .. } if from.node == a && to.node == b)));
        session.advance(Tick(20)).unwrap();
        let first = session.echo(pcs[0], addresses[1]).unwrap();
        assert!(first.rtt.is_some());
        let arp_members = |report: &crate::EchoReport| -> Vec<u16> {
            report
                .trace
                .iter()
                .filter_map(|entry| match entry.action {
                    Action::Sent {
                        from,
                        to,
                        protocol: FrameProtocol::ArpRequest,
                        headers,
                    } if from.node == a && to.node == b => {
                        assert_eq!(headers.vlan(), Some(domains[0]));
                        Some(from.port)
                    }
                    _ => None,
                })
                .collect()
        };
        let observed = arp_members(&first);
        assert_eq!(observed.len(), 1);
        assert!(!first.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: FrameProtocol::ArpRequest, .. }
                if from.node == b && to.node == a)));
        let chosen = usize::from(observed[0]);
        session.disconnect(links[chosen]).unwrap();
        let saved = session.echo(pcs[0], addresses[1]).unwrap();
        assert!(saved.rtt.is_some());
        assert_eq!(arp_members(&saved), [u16::try_from(1 - chosen).unwrap()]);
        assert!(
            crate::project_echo(session.project(), pcs[1], addresses[0])
                .unwrap()
                .rtt
                .is_some()
        );

        let mut isolated = p.clone();
        let mut switch_cfg = isolated.switch_vlan(b, false).unwrap().clone();
        switch_cfg.set_port(2, Port::Access { id: domains[1] });
        isolated.set_running_switch_vlan(b, switch_cfg).unwrap();
        assert!(
            crate::project_echo(&isolated, pcs[0], addresses[1])
                .unwrap()
                .rtt
                .is_none()
        );
        let mut mixed = p.clone();
        mixed
            .set_running_spanning_tree(
                a,
                Some(netlab_topology::spanning_tree::Config::new(
                    netlab_topology::spanning_tree::Mode::Stp,
                )),
            )
            .unwrap();
        let mixed_report = crate::project_echo(&mixed, pcs[0], addresses[1]).unwrap();
        assert!(mixed_report.rtt.is_none());
        assert!(
            !mixed_report.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, .. } if from.node == a && to.node == b))
        );
        set(&mut p, b, 5, Mode::PagpDesirable, &[0, 1]);
        let mut mismatch = Session::new(&p).unwrap();
        mismatch.advance(Tick(20)).unwrap();
        assert_eq!(
            mismatch.port(Endpoint { node: a, port: 0 }),
            Some(PortState::Blocked(Blocked::ModeMismatch))
        );
        assert!(mismatch.echo(pcs[0], addresses[1]).unwrap().rtt.is_none());
        // A host-facing member with no partner cannot use the cable as a
        // normal access port, even when the host has no bundle configuration.
        set(&mut p, a, 1, Mode::On, &[2]);
        let blocked = crate::project_echo(&p, pcs[0], addresses[1]).unwrap();
        assert!(blocked.rtt.is_none());
        assert!(blocked.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AggregationBlocked } if at.node == pcs[0])));
    }

    #[test]
    fn same_group_cannot_split_between_two_partner_switches() {
        let (mut p, a, b, [_, ab]) = paired();
        let c = add(&mut p, Profile::Switch, "C");
        let endpoint = |node, port| Endpoint { node, port };
        p.apply(Command::Disconnect(ab)).unwrap();
        connect(&mut p, endpoint(a, 1), endpoint(c, 0));
        set(&mut p, a, 1, Mode::On, &[0, 1]);
        set(&mut p, b, 1, Mode::On, &[0]);
        set(&mut p, c, 1, Mode::On, &[0]);
        let plan = Plan::from_project(&p);
        assert_eq!(plan.candidates().count(), 0);
        assert_eq!(
            plan.port(endpoint(a, 0)),
            Some(PortState::Blocked(Blocked::SplitPartners))
        );
        assert_eq!(
            plan.port(endpoint(a, 1)),
            Some(PortState::Blocked(Blocked::SplitPartners))
        );
    }
}
