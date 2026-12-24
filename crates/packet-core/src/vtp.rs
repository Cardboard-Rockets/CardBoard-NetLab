//! Read-only VLAN distribution for bounded virtual switch domains.
//! This is an instructional control-plane view, not an external packet codec.
use super::{
    ControlView, Error, TreePhases, aggregation, dtp, resolve_control, spanning_tree, warm_dtp,
};
use netlab_topology::{
    Endpoint, Link, LinkId, LinkState, Medium, NodeId, Project,
    vlan::{Id, Port, Registry},
    vtp::Mode,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Off,
    NoServer,
    Origin,
    Relays {
        server: NodeId,
    },
    Learns {
        server: NodeId,
    },
    MultipleServers,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    states: BTreeMap<NodeId, State>,
    registries: BTreeMap<NodeId, Registry>,
    links: BTreeMap<LinkId, [Endpoint; 2]>,
}

impl Preview {
    /// Sample the warmed virtual topology without changing its configuration.
    pub fn new(project: &Project) -> Result<Self, Error> {
        if !project.has_vtp() {
            return Ok(Self::default());
        }
        let trunks = warm_dtp(project)?;
        let (phases, bundles, joint) = resolve_control(project, ControlView::Warm)?;
        Ok(Self::from_control(
            project, &trunks, &phases, &bundles, joint,
        ))
    }

    pub(crate) fn from_control(
        project: &Project,
        trunks: &dtp::Forwarding,
        phases: &TreePhases,
        bundles: &aggregation::Forwarding,
        joint: bool,
    ) -> Self {
        let mut view = Self::default();
        let participants = project
            .nodes()
            .filter_map(|(id, _)| {
                let config = project.vtp(id, false)?;
                (project.powered(id) == Some(true) && config.mode() != Mode::Off)
                    .then_some((id, config))
            })
            .collect::<BTreeMap<_, _>>();
        if participants.is_empty() {
            return view;
        }
        let mut adjacent = BTreeMap::<NodeId, BTreeSet<NodeId>>::new();
        for (link_id, link) in project.links() {
            let [a, b] = link.ends;
            let (Some(left), Some(right)) = (participants.get(&a.node), participants.get(&b.node))
            else {
                continue;
            };
            if left.domain() != right.domain()
                || !eligible(project, trunks, phases, bundles, joint, link)
            {
                continue;
            }
            adjacent.entry(a.node).or_default().insert(b.node);
            adjacent.entry(b.node).or_default().insert(a.node);
            view.links.insert(link_id, link.ends);
        }
        let mut visited = BTreeSet::new();
        for &root in participants.keys() {
            if !visited.insert(root) {
                continue;
            }
            let mut queue = vec![root];
            let mut cursor = 0;
            let mut authority = None;
            let mut conflict = false;
            while let Some(&node) = queue.get(cursor) {
                cursor += 1;
                if participants[&node].mode() == Mode::Server && authority.replace(node).is_some() {
                    conflict = true;
                }
                for &neighbor in adjacent.get(&node).into_iter().flatten() {
                    if visited.insert(neighbor) {
                        queue.push(neighbor);
                    }
                }
            }
            if let Some(server) = authority.filter(|_| !conflict) {
                let registry = project
                    .switch_vlan(server, false)
                    .map(|config| config.registry().clone())
                    .unwrap_or_default();
                view.registries.insert(server, registry);
            }
            for node in queue {
                let state = match (authority, conflict, participants[&node].mode()) {
                    (_, true, _) => State::MultipleServers,
                    (None, false, _) => State::NoServer,
                    (Some(_), false, Mode::Server) => State::Origin,
                    (Some(server), false, Mode::Client) => State::Learns { server },
                    (Some(server), false, Mode::Transparent) => State::Relays { server },
                    (_, _, Mode::Off) => State::Off,
                };
                view.states.insert(node, state);
            }
        }
        view
    }

    pub fn state(&self, node: NodeId) -> State {
        self.states.get(&node).copied().unwrap_or_default()
    }

    /// The source directory for a client with exactly one reachable server.
    /// No source is returned for a transparent switch or for a conflict.
    pub fn learned(&self, node: NodeId) -> Option<&Registry> {
        let State::Learns { server } = self.state(node) else {
            return None;
        };
        self.registries.get(&server)
    }

    /// Physical connections eligible for this read-only control exchange.
    /// These are not individual VLAN forwarding paths or Cisco frames.
    pub fn eligible_links(&self) -> impl Iterator<Item = (LinkId, [Endpoint; 2])> + '_ {
        self.links.iter().map(|(&id, &ends)| (id, ends))
    }
}

fn eligible(
    project: &Project,
    trunks: &dtp::Forwarding,
    phases: &TreePhases,
    bundles: &aggregation::Forwarding,
    joint: bool,
    link: &Link,
) -> bool {
    if link.medium != Medium::Copper
        || link.copper_effects.loss_per_mille == 1000
        || project.connected_state(link, link.ends[0]) != Some(LinkState::Up)
    {
        return false;
    }
    // Treat an active negotiated trunk channel as one control lane. Both
    // endpoints must agree on the same representative physical member.
    // Never use a blocked/mismatched member or an asymmetrically managed pair.
    use aggregation::Attachment;
    let [a, b] = link.ends;
    match (bundles.ingress(a), bundles.ingress(b)) {
        (Some(Attachment::Port(_)), Some(Attachment::Port(_))) => {}
        (Some(Attachment::Bundle(left)), Some(Attachment::Bundle(right))) => {
            let managed = [a.node, b.node].map(|node| project.spanning_tree(node, false).is_some());
            if (managed != [false, false] && (!joint || managed != [true, true]))
                || bundles.representative(left) != Some(a)
                || bundles.representative(right) != Some(b)
            {
                return false;
            }
        }
        _ => return false,
    }
    let native = |port: Endpoint| -> Option<Id> {
        if project.spanning_tree(port.node, false).is_some()
            && phases.get(&port) != Some(&spanning_tree::Phase::Forwarding)
        {
            return None;
        }
        match trunks.port(port) {
            Some(Port::Trunk { native, .. }) => Some(*native),
            _ => match project.switch_vlan(port.node, false)?.port(port.port) {
                Port::Trunk { native, .. } => Some(native),
                _ => None,
            },
        }
    };
    let [a, b] = link.ends.map(native);
    a.is_some() && a == b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Protocol, project_echo};
    use netlab_topology::{
        Applied, Command, HostIpv4, Position, Profile, aggregation as cfg_agg, dtp as cfg_dtp,
        vlan::{Allowed, SwitchConfig},
    };
    use std::net::Ipv4Addr;

    fn node(p: &mut Project, name: &str, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = p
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
    fn ep(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }
    fn connect(p: &mut Project, a: Endpoint, b: Endpoint) -> LinkId {
        let Applied::LinkAdded(link) = p.apply(Command::Connect { a, b, cable: None }).unwrap()
        else {
            panic!()
        };
        link
    }
    fn fixture() -> (Project, NodeId, NodeId, NodeId, Ipv4Addr, LinkId, Id) {
        let mut p = Project::default();
        let server = node(&mut p, "VTP-Server", Profile::Switch);
        let client = node(&mut p, "VTP-Client", Profile::Switch);
        let left = node(&mut p, "PC-left", Profile::Computer);
        let right = node(&mut p, "PC-right", Profile::Computer);
        let vlan = Id::new(10).unwrap();
        for (switch, mode) in [(server, Mode::Server), (client, Mode::Client)] {
            let mut cfg = SwitchConfig::default();
            if switch == server {
                cfg.registry_mut()
                    .configure(vlan, "Campus10".into())
                    .unwrap();
            }
            cfg.set_port(2, Port::Access { id: vlan });
            p.set_running_switch_vlan(switch, cfg).unwrap();
            p.set_running_vtp(
                switch,
                netlab_topology::vtp::Config::new("Campus".into(), mode),
            )
            .unwrap();
        }
        let link = connect(&mut p, ep(server, 0), ep(client, 0));
        connect(&mut p, ep(left, 0), ep(server, 2));
        connect(&mut p, ep(right, 0), ep(client, 2));
        let target = Ipv4Addr::new(192, 0, 2, 20);
        for (pc, ip) in [(left, Ipv4Addr::new(192, 0, 2, 10)), (right, target)] {
            p.set_running_host_ipv4(pc, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
        }
        (p, server, client, left, target, link, vlan)
    }
    fn assert_echo(p: &Project, source: NodeId, target: Ipv4Addr, vlan: Id, expected: bool) {
        let report = project_echo(p, source, target).unwrap();
        assert_eq!(report.rtt.is_some(), expected, "{:?}", report.trace);
        if expected {
            assert!(report.trace.iter().any(|row|matches!(row.action,Action::Sent{protocol:Protocol::EchoRequest,headers,..} if headers.vlan()==Some(vlan))));
        }
    }
    #[test]
    fn negotiated_dtp_carries_vtp_learned_vlan_and_auto_auto_cannot() {
        let (mut p, server, client, source, target, _, vlan) = fixture();
        for (node, mode) in [
            (server, cfg_dtp::Mode::Desirable),
            (client, cfg_dtp::Mode::Auto),
        ] {
            let mut cfg = cfg_dtp::Config::default();
            cfg.set_port(
                0,
                Some(cfg_dtp::Port::Dynamic {
                    mode,
                    native: Id::DEFAULT,
                    allowed: Allowed::default(),
                }),
            );
            p.set_running_dtp(node, cfg).unwrap();
        }
        let before = p.clone();
        let control = dtp::Session::preview(&p).unwrap();
        assert!(
            control.negotiated(ep(server, 0)).is_some()
                && control.negotiated(ep(client, 0)).is_some()
        );
        let view = Preview::new(&p).unwrap();
        assert_eq!(view.state(client), State::Learns { server });
        assert!(view.learned(client).unwrap().contains(vlan));
        assert!(
            !p.switch_vlan(client, false)
                .unwrap()
                .registry()
                .contains(vlan)
        );
        assert_echo(&p, source, target, vlan, true);
        assert_eq!(p, before);
        let mut cfg = p.dtp(server, false).unwrap().clone();
        cfg.set_port(
            0,
            Some(cfg_dtp::Port::Dynamic {
                mode: cfg_dtp::Mode::Auto,
                native: Id::DEFAULT,
                allowed: Allowed::default(),
            }),
        );
        p.set_running_dtp(server, cfg).unwrap();
        assert!(
            dtp::Session::preview(&p)
                .unwrap()
                .negotiated(ep(server, 0))
                .is_none()
        );
        assert_eq!(Preview::new(&p).unwrap().state(client), State::NoServer);
        assert_echo(&p, source, target, vlan, false);
    }

    #[test]
    fn vtp_uses_active_lacp_representative_under_stp_and_fails_over() {
        let (mut p, server, client, source, target, first, vlan) = fixture();
        let second = connect(&mut p, ep(server, 1), ep(client, 1));
        for (node, mode) in [
            (server, cfg_agg::Mode::LacpActive),
            (client, cfg_agg::Mode::LacpPassive),
        ] {
            let mut cfg = p.switch_vlan(node, false).unwrap().clone();
            for port in 0..=1 {
                cfg.set_port(
                    port,
                    Port::Trunk {
                        native: Id::DEFAULT,
                        allowed: Allowed::default(),
                    },
                );
            }
            p.set_running_switch_vlan(node, cfg).unwrap();
            let mut bundles = cfg_agg::Config::default();
            bundles
                .set(cfg_agg::Group::new(cfg_agg::Id::new(1).unwrap(), mode, vec![0, 1]).unwrap())
                .unwrap();
            p.set_running_aggregation(node, bundles).unwrap();
            p.set_running_spanning_tree(
                node,
                Some(netlab_topology::spanning_tree::Config::new(
                    netlab_topology::spanning_tree::Mode::Stp,
                )),
            )
            .unwrap();
        }
        let view = Preview::new(&p).unwrap();
        assert_eq!(view.state(client), State::Learns { server });
        assert_eq!(
            view.eligible_links().map(|(id, _)| id).collect::<Vec<_>>(),
            vec![first]
        );
        assert_echo(&p, source, target, vlan, true);
        // Live tree state must also retain VTP on the surviving static trunk.
        let mut tree = spanning_tree::Session::new(&p).unwrap();
        tree.advance(crate::Tick(100 * crate::TICKS_PER_SECOND))
            .unwrap();
        assert!(tree.echo(source, target).unwrap().rtt.is_some());
        p.apply(Command::Disconnect(first)).unwrap();
        tree.disconnect(first).unwrap();
        tree.advance(crate::Tick(200 * crate::TICKS_PER_SECOND))
            .unwrap();
        let view = Preview::new(&p).unwrap();
        assert_eq!(view.state(client), State::Learns { server });
        assert_eq!(
            view.eligible_links().map(|(id, _)| id).collect::<Vec<_>>(),
            vec![second]
        );
        assert_echo(&p, source, target, vlan, true);
        assert!(tree.echo(source, target).unwrap().rtt.is_some());
        p.apply(Command::Disconnect(second)).unwrap();
        tree.disconnect(second).unwrap();
        assert_eq!(Preview::new(&p).unwrap().state(client), State::NoServer);
        assert_echo(&p, source, target, vlan, false);
        assert!(tree.echo(source, target).unwrap().rtt.is_none());
    }
}
