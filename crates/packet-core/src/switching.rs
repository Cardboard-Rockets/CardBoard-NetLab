//! EtherType-independent decisions for managed virtual Ethernet switches.
use super::{
    ControlView, CopperWiring, DEFAULT_SWITCH_VLAN, Drop, Endpoint, Error, LinkEffects, Mac,
    Medium, NodeId, Project, SwitchConfig, Tick, TreePhases, VlanId, VlanPort, VlanRegistry,
    VlanTag, aggregation, dtp, learning, port_security, resolve_control, spanning_tree, svi, vtp,
    warm_dtp,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

pub(super) type CopperPeers = BTreeMap<Endpoint, (Endpoint, CopperWiring, LinkEffects)>;

#[derive(Clone, Copy)]
pub(super) struct Links<'a> {
    pub project: &'a Project,
    pub copper: &'a CopperPeers,
    pub fiber: &'a BTreeMap<Endpoint, Endpoint>,
}

pub(super) struct Runtime {
    tree_phases: TreePhases,
    joint_control: bool,
    bundles: aggregation::Forwarding,
    dynamic_trunks: dtp::Forwarding,
    vlan_distribution: vtp::Preview,
    pub arp_leases: LeaseSnapshot,
    pub security: port_security::Runtime,
    pub learned: learning::Table<aggregation::Attachment>,
}

pub(super) struct Admission {
    pub learned: bool,
    pub result: Result<(VlanId, aggregation::Attachment), Option<Drop>>,
}

pub(super) struct Ingress {
    pub at: Endpoint,
    pub source: Mac,
    pub tag: VlanTag,
    pub now: Tick,
    pub dhcp_server_reply: bool,
    pub arp_sender: Option<Ipv4Addr>,
}

/// Copied from the originating DHCP session; a probe's scheduler starts at zero.
#[derive(Clone, Default)]
pub(super) struct LeaseSnapshot {
    pub rows: Vec<netlab_topology::dhcp_snooping::ArpObservation>,
}

impl LeaseSnapshot {
    fn matches_observed(
        &self,
        project: &Project,
        now: Tick,
        at: Endpoint,
        vlan: VlanId,
        source: Mac,
        sender: Ipv4Addr,
    ) -> bool {
        self.rows
            .iter()
            .chain(project.probe_arp())
            .filter(|row| {
                row.client_port.node == at.node
                    && row.vlan == vlan
                    && (row.client_port == at || row.mac == source.0 || row.address == sender)
            })
            .all(|row| {
                row.client_port == at
                    && row.mac == source.0
                    && row.address == sender
                    && now.0 < row.remaining_ticks
            })
    }
}

pub(super) struct Egress {
    pub id: svi::InterfaceId,
    pub ingress: Option<aggregation::Attachment>,
    pub source: Mac,
    pub destination: Mac,
    pub now: Tick,
}

impl Runtime {
    pub(super) fn new(project: &Project, control: ControlView) -> Result<Self, Error> {
        let warm = matches!(&control, ControlView::Warm);
        // Specialized probes only know the tree/channel state sampled at their own time.
        let dynamic_trunks = if warm {
            warm_dtp(project)?
        } else {
            dtp::Forwarding::default()
        };
        let (tree_phases, bundles, joint_control) = resolve_control(project, control)?;
        let vlan_distribution = if (warm || joint_control) && project.has_vtp() {
            vtp::Preview::from_control(
                project,
                &dynamic_trunks,
                &tree_phases,
                &bundles,
                joint_control,
            )
        } else {
            vtp::Preview::default()
        };
        Ok(Self {
            tree_phases,
            joint_control,
            bundles,
            dynamic_trunks,
            vlan_distribution,
            arp_leases: LeaseSnapshot::default(),
            security: Default::default(),
            learned: Default::default(),
        })
    }

    pub(super) fn replace_control(
        &mut self,
        previous: &Project,
        next: &Project,
    ) -> Result<(), Error> {
        let Self {
            tree_phases,
            joint_control,
            bundles,
            dynamic_trunks,
            vlan_distribution,
            ..
        } = Self::new(next, ControlView::Warm)?;
        self.tree_phases = tree_phases;
        self.joint_control = joint_control;
        self.bundles = bundles;
        self.dynamic_trunks = dynamic_trunks;
        self.vlan_distribution = vlan_distribution;
        self.arp_leases = LeaseSnapshot::default();
        self.security.retain_unchanged(previous, next);
        Ok(())
    }

    pub(super) fn admit(&mut self, links: Links<'_>, input: Ingress) -> Admission {
        use port_security::Decision;
        let Ingress {
            at,
            source,
            tag,
            now,
            dhcp_server_reply,
            arp_sender,
        } = input;
        let reject = |reason| Admission {
            learned: false,
            result: Err(reason),
        };
        if self.security.disabled(at) {
            return reject(Some(Drop::PortSecurityDisabled));
        }
        let Some(attachment) = self.attachment(links, at) else {
            return reject(Some(Drop::AggregationBlocked));
        };
        let phase = self.tree_phase(links.project, at);
        if matches!(
            phase,
            spanning_tree::Phase::Discarding | spanning_tree::Phase::Listening
        ) {
            return reject(Some(Drop::SpanningTreeBlocked));
        }
        let vlan = if let Some(voice) = self.dedicated_voice_vlan(links.project, at)
            && tag == VlanTag::Dot1q(voice)
        {
            self.registry(links.project, at.node)
                .contains(voice)
                .then_some(voice)
        } else {
            self.port_policy(links.project, at)
                .ingress(tag, self.registry(links.project, at.node))
        };
        let Some(vlan) = vlan else {
            return reject(Some(Drop::VlanFiltered));
        };
        if let Some(policy) = links
            .project
            .dhcp_snooping(at.node, false)
            .and_then(|policy| policy.vlan(vlan))
            && policy.trusted.binary_search(&at.port).is_err()
        {
            if dhcp_server_reply {
                return reject(Some(Drop::DhcpUntrustedServerPort));
            }
            if let Some(sender) = arp_sender
                && policy.check_arp
                && attachment == aggregation::Attachment::Port(at)
                && matches!(self.port_policy(links.project, at), VlanPort::Access { .. })
                && !self
                    .arp_leases
                    .matches_observed(links.project, now, at, vlan, source, sender)
            {
                return reject(Some(Drop::DhcpArpBindingMismatch));
            }
        }
        if let Some(policy) = links
            .project
            .port_security(at.node, false)
            .and_then(|c| c.port(at.port))
        {
            match self.security.admit(at, policy, source.0) {
                Decision::Forward => {}
                Decision::SilentDrop => return reject(None),
                Decision::Violation => {
                    if self.security.disabled(at) {
                        self.learned.forget_path(aggregation::Attachment::Port(at));
                    }
                    return reject(Some(Drop::PortSecurityViolation));
                }
                Decision::Disabled => return reject(Some(Drop::PortSecurityDisabled)),
            }
        }
        let learned = self.learned.learn((at.node, vlan, source), attachment, now);
        let result = if phase == spanning_tree::Phase::Forwarding {
            Ok((vlan, attachment))
        } else {
            Err(Some(Drop::SpanningTreeBlocked))
        };
        Admission { learned, result }
    }

    pub(super) fn forward(&mut self, links: Links<'_>, flow: Egress) -> Vec<(Endpoint, VlanTag)> {
        let Egress {
            id,
            ingress,
            source,
            destination,
            now,
        } = flow;
        let key = (id.switch, id.vlan, destination);
        let flow = aggregation::Flow {
            source: source.0,
            destination: destination.0,
            vlan: id.vlan,
        };
        if let Some(path) = self.learned.lookup(key, now) {
            if Some(path) == ingress {
                return Vec::new();
            }
            if let Some(egress) = self.logical_egress(links, path, flow) {
                return vec![egress];
            }
        }
        self.learned.forget(key);
        let Some(node) = links.project.node(id.switch) else {
            return Vec::new();
        };
        let mut visited = BTreeSet::new();
        node.ports()
            .iter()
            .filter_map(|(port, descriptor)| {
                if !matches!(descriptor.medium, Medium::Copper | Medium::Fiber) {
                    return None;
                }
                let path = self.attachment(
                    links,
                    Endpoint {
                        node: id.switch,
                        port,
                    },
                )?;
                if Some(path) == ingress || !visited.insert(path) {
                    return None;
                }
                self.logical_egress(links, path, flow)
            })
            .collect()
    }

    pub(super) fn attachment(
        &self,
        links: Links<'_>,
        port: Endpoint,
    ) -> Option<aggregation::Attachment> {
        let path = self.bundles.ingress(port)?;
        if matches!(path, aggregation::Attachment::Bundle(_)) {
            let (peer, _, _) = links.copper.get(&port)?;
            let managed = [port.node, peer.node]
                .map(|node| links.project.spanning_tree(node, false).is_some());
            // A one-sided managed edge lacks coherent phases. A pure
            // aggregation snapshot cannot supply combined control either.
            if managed != [false, false] && (!self.joint_control || managed != [true, true]) {
                return None;
            }
        }
        Some(path)
    }

    fn tree_phase(&self, project: &Project, port: Endpoint) -> spanning_tree::Phase {
        if project.spanning_tree(port.node, false).is_none() {
            return spanning_tree::Phase::Forwarding;
        }
        self.tree_phases
            .get(&port)
            .copied()
            .unwrap_or(spanning_tree::Phase::Discarding)
    }

    fn local_vlan_config(project: &Project, node: NodeId) -> &SwitchConfig {
        project
            .switch_vlan(node, false)
            .unwrap_or(&DEFAULT_SWITCH_VLAN)
    }

    pub(super) fn registry<'a>(&'a self, project: &'a Project, node: NodeId) -> &'a VlanRegistry {
        self.vlan_distribution
            .learned(node)
            .unwrap_or_else(|| Self::local_vlan_config(project, node).registry())
    }

    fn port_policy<'a>(&'a self, project: &'a Project, port: Endpoint) -> &'a VlanPort {
        self.dynamic_trunks
            .port(port)
            .unwrap_or_else(|| Self::local_vlan_config(project, port.node).port_policy(port.port))
    }

    // A phone uplink carries ordinary untagged data plus its tagged voice lane.
    fn dedicated_voice_vlan(&self, project: &Project, port: Endpoint) -> Option<VlanId> {
        let VlanPort::Access { id } = self.port_policy(project, port) else {
            return None;
        };
        let voice = Self::local_vlan_config(project, port.node).voice_vlan(port.port)?;
        let (_, cable) = project.link_at(port)?;
        let remote = cable.ends.iter().find(|other| **other != port)?;
        (remote.port == 0
            && voice != *id
            && project.node(remote.node)?.model == Some(netlab_topology::EquipmentModel::IpPhone))
        .then_some(voice)
    }

    pub(super) fn egress(&self, project: &Project, port: Endpoint, id: VlanId) -> Option<VlanTag> {
        if self.security.disabled(port)
            || self.tree_phase(project, port) != spanning_tree::Phase::Forwarding
        {
            return None;
        }
        if let Some(voice) = self.dedicated_voice_vlan(project, port)
            && id == voice
        {
            return self
                .registry(project, port.node)
                .contains(id)
                .then_some(VlanTag::Dot1q(id));
        }
        self.port_policy(project, port)
            .egress(id, self.registry(project, port.node))
    }

    pub(super) fn logical_egress(
        &self,
        links: Links<'_>,
        path: aggregation::Attachment,
        flow: aggregation::Flow,
    ) -> Option<(Endpoint, VlanTag)> {
        let port = self.bundles.select(path, flow, |port| {
            (links.copper.contains_key(&port) || links.fiber.contains_key(&port))
                && self.attachment(links, port) == Some(path)
                && self.egress(links.project, port, flow.vlan).is_some()
        })?;
        Some((port, self.egress(links.project, port, flow.vlan)?))
    }
}
