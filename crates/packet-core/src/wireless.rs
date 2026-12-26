//! Bounded, explicit associations for the offline wireless lesson.
use super::{Frame, FrameHeaders, Mac, Protocol, wire};
use netlab_topology::{
    HostIpv4, NodeId, Project,
    wireless::{Config, Ipv4, Lesson, Role},
};
use std::{collections::BTreeMap, net::Ipv4Addr};

pub const MAX_PER_AP: usize = 8;
pub const MAX_ASSOCIATIONS: usize = 32;

/// A classroom choice, not a credential or a wireless handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExampleProof {
    NotNeeded,
    Matching,
    Incorrect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinError {
    ClientUnavailable,
    AccessPointUnavailable,
    NetworkMismatch,
    LessonMismatch,
    ExampleRejected,
    AlreadyAssociated,
    AccessPointFull,
    WorkspaceFull,
}

#[derive(Clone, Debug)]
struct Association {
    access_point: NodeId,
    session: u64,
    client_config: Config,
    ap_config: Config,
}

impl Association {
    fn is_current(&self, project: &Project, client: NodeId) -> bool {
        ready(project, client, Role::Client) == Some(&self.client_config)
            && (!project.node(client).is_some_and(|n| {
                n.model
                    .is_some_and(netlab_topology::EquipmentModel::is_mobile_client)
            }) || project.wireless_client_available(client))
            && ready(project, self.access_point, Role::AccessPoint) == Some(&self.ap_config)
    }
}

/// One live topology's volatile state. Drop on workspace replacement or reopen.
/// Reconcile after each committed topology change, including power changes.
#[derive(Default)]
pub struct Associations {
    by_client: BTreeMap<NodeId, Association>,
    revision: u64,
}

impl Associations {
    /// Changes whenever association membership changes.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn bump_revision(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }

    pub fn join(
        &mut self,
        project: &Project,
        client: NodeId,
        access_point: NodeId,
        proof: ExampleProof,
    ) -> Result<(), JoinError> {
        self.reconcile(project);
        if project.node(client).is_some_and(|n| {
            n.model
                .is_some_and(netlab_topology::EquipmentModel::is_mobile_client)
        }) && !project.wireless_client_available(client)
        {
            return Err(JoinError::ClientUnavailable);
        }
        let client_config =
            ready(project, client, Role::Client).ok_or(JoinError::ClientUnavailable)?;
        let ap_config = ready(project, access_point, Role::AccessPoint)
            .ok_or(JoinError::AccessPointUnavailable)?;
        if client_config.network != ap_config.network {
            return Err(JoinError::NetworkMismatch);
        }
        if client_config.lesson != ap_config.lesson {
            return Err(JoinError::LessonMismatch);
        }
        let dedicated_ap = project.node(access_point).is_some_and(|node| {
            node.model == Some(netlab_topology::EquipmentModel::WirelessAccessPoint)
        });
        let credentials_match = match ap_config.lesson {
            Lesson::Open => proof == ExampleProof::NotNeeded,
            _ if dedicated_ap
                || ap_config.passphrase.is_some()
                || client_config.passphrase.is_some() =>
            {
                ap_config.passphrase.is_some() && ap_config.passphrase == client_config.passphrase
            }
            _ => proof == ExampleProof::Matching,
        };
        if !credentials_match {
            return Err(JoinError::ExampleRejected);
        }
        if self.by_client.contains_key(&client) {
            return Err(JoinError::AlreadyAssociated);
        }
        if self.by_client.len() >= MAX_ASSOCIATIONS {
            return Err(JoinError::WorkspaceFull);
        }
        if self
            .by_client
            .values()
            .filter(|association| association.access_point == access_point)
            .count()
            >= MAX_PER_AP
        {
            return Err(JoinError::AccessPointFull);
        }
        self.by_client.insert(
            client,
            Association {
                access_point,
                session: self.revision.wrapping_add(1),
                client_config: client_config.clone(),
                ap_config: ap_config.clone(),
            },
        );
        self.bump_revision();
        Ok(())
    }

    pub fn access_point(&self, project: &Project, client: NodeId) -> Option<NodeId> {
        let association = self.by_client.get(&client)?;
        association
            .is_current(project, client)
            .then_some(association.access_point)
    }

    pub fn disconnect(&mut self, client: NodeId) -> bool {
        if self.by_client.remove(&client).is_none() {
            return false;
        }
        self.bump_revision();
        true
    }

    pub fn reconcile(&mut self, project: &Project) {
        let before = self.by_client.len();
        self.by_client
            .retain(|&client, association| association.is_current(project, client));
        if self.by_client.len() != before {
            self.bump_revision();
        }
    }
}

/// A temporary packet-core representation of one associated radio cell.
/// The synthetic switch represents only the AP's shared radio medium. It is
/// never saved, never appears as a wire/device on the editable project, and
/// cannot attach an unassociated or dual-homed client. A router must have an
/// unused copper adapter to back its radio link in the current packet engine.
/// This supports static radio IPv4 and routed ICMP; not a PHY, DHCP or WLC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutedError {
    NotAssociated,
    MissingRadioAddress,
    NoRadioAdapter,
    WiredClient,
    OverlappingRouterNetwork,
    InvalidTopology,
}

pub struct RoutedCell {
    project: Project,
    client: NodeId,
}

impl RoutedCell {
    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn echo(&self, target: Ipv4Addr) -> Result<super::EchoReport, super::Error> {
        super::project_echo(&self.project, self.client, target)
    }

    pub fn trace(
        &self,
        target: Ipv4Addr,
        maximum: std::num::NonZeroU16,
    ) -> Result<Vec<super::TraceHop>, super::Error> {
        super::project_trace_route(&self.project, self.client, target, maximum)
    }
}

impl Associations {
    /// Materialize only currently authenticated clients in dedicated layer-2
    /// AP cells. The editable project never receives synthetic cables/devices.
    /// The uplink is included only when the original physical link is up.
    pub fn bridge_snapshot(&self, project: &Project) -> Result<Project, RoutedError> {
        use netlab_topology::{Applied, Command, Endpoint, EquipmentModel, LinkState, Position};
        let mut snapshot = project.clone();
        let endpoint = |node, port| Endpoint { node, port };
        let mut cells = BTreeMap::new();
        for (ap, _) in project
            .nodes()
            .filter(|(_, n)| n.model == Some(EquipmentModel::WirelessAccessPoint))
        {
            let members = self
                .by_client
                .keys()
                .copied()
                .filter(|&client| {
                    self.access_point(project, client) == Some(ap)
                        && project.wireless_client_available(client)
                })
                .collect::<Vec<_>>();
            if members.is_empty() {
                continue;
            }
            let Applied::NodeAdded(cell) = snapshot
                .apply(Command::AddModel {
                    model: EquipmentModel::Switch2960,
                    name: format!("Virtual AP radio {}", ap.get()),
                    position: Position { x: 0, y: 0 },
                })
                .map_err(|_| RoutedError::InvalidTopology)?
            else {
                return Err(RoutedError::InvalidTopology);
            };
            cells.insert(ap, cell);
            if let Some(settings) = project.copper_settings(endpoint(ap, 0), false) {
                snapshot
                    .set_running_copper(endpoint(cell, 0), settings)
                    .map_err(|_| RoutedError::InvalidTopology)?;
            }
            let uplink = (project.link_state(endpoint(ap, 0)) == Some(LinkState::Up))
                .then(|| project.link_at(endpoint(ap, 0)).map(|(id, _)| id))
                .flatten();
            for (index, client) in members.into_iter().enumerate() {
                let association = self
                    .by_client
                    .get(&client)
                    .ok_or(RoutedError::InvalidTopology)?;
                snapshot.note_probe_radio_attachment(
                    client,
                    netlab_topology::wireless::PacketAttachment {
                        ap,
                        session: association.session,
                        uplink,
                    },
                );
                snapshot
                    .wireless_packet_host(client)
                    .map_err(|_| RoutedError::InvalidTopology)?;
                if !project.dhcp_client(client, false)
                    && project.host_ipv4(client, false).is_none()
                    && let Some(ip) = ready(project, client, Role::Client).and_then(|c| c.ipv4)
                {
                    let host = HostIpv4::new(ip.address(), ip.prefix())
                        .map_err(|_| RoutedError::InvalidTopology)?;
                    snapshot
                        .set_running_host_ipv4(client, Some(host))
                        .map_err(|_| RoutedError::InvalidTopology)?;
                }
                snapshot
                    .apply(Command::Connect {
                        a: endpoint(client, 0),
                        b: endpoint(cell, index as u16 + 1),
                        cable: None,
                    })
                    .map_err(|_| RoutedError::InvalidTopology)?;
            }
        }
        // Replace each up physical AP uplink with the corresponding cell port,
        // once even when two APs are wired directly to each other.
        for (link_id, link) in project.links() {
            if !link.ends.iter().any(|e| cells.contains_key(&e.node)) {
                continue;
            }
            if project.link_state(link.ends[0]) != Some(LinkState::Up) {
                continue;
            }
            let [a, b] = link
                .ends
                .map(|e| cells.get(&e.node).map_or(e, |&cell| endpoint(cell, 0)));
            snapshot
                .apply(Command::Disconnect(link_id))
                .map_err(|_| RoutedError::InvalidTopology)?;
            let Applied::LinkAdded(id) = snapshot
                .apply(Command::Connect {
                    a,
                    b,
                    cable: Some(link.medium),
                })
                .map_err(|_| RoutedError::InvalidTopology)?
            else {
                return Err(RoutedError::InvalidTopology);
            };
            snapshot
                .apply(Command::SetCopperWiring {
                    link: id,
                    wiring: link.copper_wiring,
                })
                .map_err(|_| RoutedError::InvalidTopology)?;
            snapshot
                .apply(Command::SetLinkEffects {
                    link: id,
                    effects: link.copper_effects,
                })
                .map_err(|_| RoutedError::InvalidTopology)?;
        }
        Ok(snapshot)
    }

    pub fn routed_cell(
        &self,
        project: &Project,
        client: NodeId,
    ) -> Result<RoutedCell, RoutedError> {
        use netlab_topology::{Applied, Command, Endpoint, EquipmentModel, Medium, Position};
        let ap = self
            .access_point(project, client)
            .ok_or(RoutedError::NotAssociated)?;
        if project
            .node(ap)
            .is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint))
        {
            if !project.wireless_client_available(client) {
                return Err(RoutedError::WiredClient);
            }
            let snapshot = self.bridge_snapshot(project)?;
            if snapshot.host_ipv4(client, false).is_none() {
                return Err(RoutedError::MissingRadioAddress);
            }
            return Ok(RoutedCell {
                project: snapshot,
                client,
            });
        }
        let radio = ready(project, ap, Role::AccessPoint)
            .and_then(|c| c.ipv4)
            .ok_or(RoutedError::MissingRadioAddress)?;
        let client_radio = ready(project, client, Role::Client)
            .and_then(|c| c.ipv4)
            .ok_or(RoutedError::MissingRadioAddress)?;
        let endpoint = |node, port| Endpoint { node, port };
        if !project.wireless_client_available(client) {
            return Err(RoutedError::WiredClient);
        }
        let router = project.node(ap).ok_or(RoutedError::InvalidTopology)?;
        let port = router
            .ports()
            .iter()
            .find_map(|(port, descriptor)| {
                let e = endpoint(ap, port);
                (descriptor.medium == Medium::Copper
                    && project.is_port_free(e)
                    && project.enabled(e, false) == Some(true)
                    && project.interface_ipv4(e, false).is_none()
                    && project.interface_ipv6(e, false).is_none())
                .then_some(e)
            })
            .ok_or(RoutedError::NoRadioAdapter)?;
        if router
            .ports()
            .iter()
            .filter_map(|(port, _)| project.interface_ipv4(endpoint(ap, port), false))
            .any(|wired| {
                let wired_mask = u32::MAX
                    .checked_shl(32 - u32::from(wired.prefix()))
                    .unwrap_or(0);
                let radio_mask = u32::MAX
                    .checked_shl(32 - u32::from(radio.prefix()))
                    .unwrap_or(0);
                let common = wired_mask & radio_mask;
                u32::from(wired.address()) & common == u32::from(radio.address()) & common
            })
        {
            return Err(RoutedError::OverlappingRouterNetwork);
        }
        if !radio.contains(client_radio.address()) || !client_radio.contains(radio.address()) {
            return Err(RoutedError::MissingRadioAddress);
        }
        let mut snapshot = project.clone();
        let as_host = |ip: Ipv4| {
            HostIpv4::new(ip.address(), ip.prefix()).map_err(|_| RoutedError::InvalidTopology)
        };
        snapshot
            .set_running_interface_ipv4(port, Some(as_host(radio)?))
            .map_err(|_| RoutedError::InvalidTopology)?;
        let Applied::NodeAdded(cell) = snapshot
            .apply(Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: format!("Virtual radio cell {}", ap.get()),
                position: Position { x: 0, y: 0 },
            })
            .map_err(|_| RoutedError::InvalidTopology)?
        else {
            return Err(RoutedError::InvalidTopology);
        };
        snapshot
            .apply(Command::Connect {
                a: port,
                b: endpoint(cell, 0),
                cable: None,
            })
            .map_err(|_| RoutedError::InvalidTopology)?;
        let mut n = 1;
        for &member in self.by_client.keys() {
            if self.access_point(project, member) != Some(ap)
                || !project.wireless_client_available(member)
            {
                continue;
            }
            let Some(ip) = ready(project, member, Role::Client).and_then(|c| c.ipv4) else {
                continue;
            };
            if !radio.contains(ip.address()) || !ip.contains(radio.address()) {
                continue;
            }
            snapshot
                .wireless_packet_host(member)
                .map_err(|_| RoutedError::InvalidTopology)?;
            snapshot
                .set_running_host_ipv4(member, Some(as_host(ip)?))
                .map_err(|_| RoutedError::InvalidTopology)?;
            snapshot
                .set_running_host_gateway(member, Some(radio.address()))
                .map_err(|_| RoutedError::InvalidTopology)?;
            snapshot
                .apply(Command::Connect {
                    a: endpoint(member, 0),
                    b: endpoint(cell, n),
                    cable: None,
                })
                .map_err(|_| RoutedError::InvalidTopology)?;
            n += 1;
        }
        Ok(RoutedCell {
            project: snapshot,
            client,
        })
    }
}

/// Identifies the independent wireless interface of a virtual node.
/// This is deliberately not a numbered port, a saved link, or a host address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interface(NodeId);

impl Interface {
    pub fn node(self) -> NodeId {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    Unicast(Interface),
    Broadcast,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryError {
    SourceDisconnected,
    DestinationUnreachable,
    SameInterface,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EchoError {
    SourceDisconnected,
    SourceUnconfigured,
    InvalidTarget,
    OffSubnet,
    ReplyOffSubnet,
    NoArpReply,
    DuplicateAddress,
    InvalidFrame,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EchoFrame {
    pub protocol: Protocol,
    pub sender: Interface,
    pub recipients: Vec<Interface>,
    pub headers: FrameHeaders,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EchoReport {
    pub responder: Interface,
    pub frames: [EchoFrame; 4],
}

/// A borrowed view of current settings and associations. No stored edges or
/// packet bytes. A transmission can only reach other members of one AP cell.
pub struct Medium<'a> {
    project: &'a Project,
    associations: &'a Associations,
}

impl<'a> Medium<'a> {
    pub fn new(project: &'a Project, associations: &'a Associations) -> Self {
        Self {
            project,
            associations,
        }
    }

    /// Returns the virtual interface of a configured node, even when it is
    /// turned off or disconnected. Delivery always checks live membership.
    pub fn interface(&self, node: NodeId) -> Option<Interface> {
        self.project.wireless(node, false).map(|_| Interface(node))
    }

    fn cell(&self, interface: Interface) -> Option<NodeId> {
        if ready(self.project, interface.node(), Role::AccessPoint).is_some() {
            return Some(interface.node());
        }
        self.associations
            .access_point(self.project, interface.node())
    }

    pub fn recipients(
        &self,
        source: Interface,
        destination: Destination,
    ) -> Result<Vec<Interface>, DeliveryError> {
        let cell = self.cell(source).ok_or(DeliveryError::SourceDisconnected)?;
        match destination {
            Destination::Unicast(target) => {
                if target == source {
                    return Err(DeliveryError::SameInterface);
                }
                if self.cell(target) != Some(cell) {
                    return Err(DeliveryError::DestinationUnreachable);
                }
                Ok(vec![target])
            }
            Destination::Broadcast => {
                let ap = Interface(cell);
                let mut recipients = Vec::with_capacity(MAX_PER_AP + 1);
                if source != ap {
                    recipients.push(ap);
                }
                recipients.extend(self.associations.by_client.keys().filter_map(|&client| {
                    let target = Interface(client);
                    (source != target && self.cell(target) == Some(cell)).then_some(target)
                }));
                Ok(recipients)
            }
        }
    }
}

impl Medium<'_> {
    fn ipv4(&self, interface: Interface) -> Option<Ipv4> {
        self.project.wireless(interface.node(), false)?.ipv4
    }

    /// One offline same-cell exchange. There is no simulated gateway, queue,
    /// cache, real interface or fallback to an Ethernet port or host socket.
    pub fn echo(&self, source: Interface, target: Ipv4Addr) -> Result<EchoReport, EchoError> {
        let peers = self
            .recipients(source, Destination::Broadcast)
            .map_err(|_| EchoError::SourceDisconnected)?;
        let local = self.ipv4(source).ok_or(EchoError::SourceUnconfigured)?;
        if !HostIpv4::valid_address(target) || target == local.address() {
            return Err(EchoError::InvalidTarget);
        }
        if !local.contains(target) {
            return Err(EchoError::OffSubnet);
        }
        let from = Mac::for_node(source.node()).map_err(|_| EchoError::InvalidFrame)?;
        let request = Frame::new(
            from,
            Mac::BROADCAST,
            local.address(),
            target,
            Protocol::ArpRequest,
        );
        let arp_request = observe(source, peers, &request)?;
        let mut matched = None;
        for &peer in &arp_request.recipients {
            if let Some(ip) = self.ipv4(peer) {
                if ip.address() == local.address() {
                    return Err(EchoError::DuplicateAddress);
                }
                if ip.address() == target && matched.replace((peer, ip)).is_some() {
                    return Err(EchoError::DuplicateAddress);
                }
            }
        }
        let (remote, remote_ip) = matched.ok_or(EchoError::NoArpReply)?;
        if !remote_ip.contains(local.address()) {
            return Err(EchoError::ReplyOffSubnet);
        }
        let to = Mac::for_node(remote.node()).map_err(|_| EchoError::InvalidFrame)?;
        let back = self
            .recipients(remote, Destination::Unicast(source))
            .map_err(|_| EchoError::NoArpReply)?;
        let forward = self
            .recipients(source, Destination::Unicast(remote))
            .map_err(|_| EchoError::NoArpReply)?;
        let arp_reply = observe(
            remote,
            back.clone(),
            &Frame::new(to, from, target, local.address(), Protocol::ArpReply),
        )?;
        let mut request = Frame::new(from, to, local.address(), target, Protocol::EchoRequest);
        request.echo_id_sequence = [0, 1, 0, 1];
        request.data.extend_from_slice(b"CardBoard NetLab");
        let mut reply = Frame::new(to, from, target, local.address(), Protocol::EchoReply);
        reply.echo_id_sequence = request.echo_id_sequence;
        reply.data.clone_from(&request.data);
        Ok(EchoReport {
            responder: remote,
            frames: [
                arp_request,
                arp_reply,
                observe(source, forward, &request)?,
                observe(remote, back, &reply)?,
            ],
        })
    }
}

fn observe(
    sender: Interface,
    recipients: Vec<Interface>,
    frame: &Frame,
) -> Result<EchoFrame, EchoError> {
    let bytes = wire::encode(frame).map_err(|_| EchoError::InvalidFrame)?;
    let parsed = wire::decode(&bytes, frame.remaining).map_err(|_| EchoError::InvalidFrame)?;
    if &parsed != frame {
        return Err(EchoError::InvalidFrame);
    }
    Ok(EchoFrame {
        protocol: parsed.kind,
        sender,
        recipients,
        headers: wire::headers(&bytes).ok_or(EchoError::InvalidFrame)?,
    })
}

fn ready(project: &Project, node: NodeId, role: Role) -> Option<&Config> {
    if project.powered(node) != Some(true) {
        return None;
    }
    project
        .wireless(node, false)
        .filter(|config| config.role == role)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Topology, wireless::NetworkName};

    fn configure(project: &mut Project, id: NodeId, role: Role, name: &str, lesson: Lesson) {
        project
            .set_running_wireless(
                id,
                Some(Config {
                    role,
                    network: NetworkName::new(name).unwrap(),
                    lesson,
                    passphrase: None,
                    ipv4: None,
                }),
            )
            .unwrap();
    }

    fn add(project: &mut Project, role: Role, name: &str, lesson: Lesson) -> NodeId {
        let index = project.nodes().count();
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                name: format!("Node {index}"),
                profile: match role {
                    Role::Client => Profile::Computer,
                    Role::AccessPoint => Profile::Router,
                },
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        configure(project, id, role, name, lesson);
        id
    }

    #[test]
    fn dedicated_cells_require_association_and_actual_wired_uplink() {
        use netlab_topology::{Endpoint, EquipmentModel};
        let mut project = Project::default();
        let ap = |project: &mut Project, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::AddModel {
                    model: EquipmentModel::WirelessAccessPoint,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!()
            };
            configure(project, id, Role::AccessPoint, name, Lesson::Open);
            id
        };
        let first = ap(&mut project, "First");
        let second = ap(&mut project, "Second");
        let a = add(&mut project, Role::Client, "First", Lesson::Open);
        let b = add(&mut project, Role::Client, "Second", Lesson::Open);
        radio_address(&mut project, a, "192.0.2.10", 24);
        radio_address(&mut project, b, "192.0.2.11", 24);
        let mut associations = Associations::default();
        associations
            .join(&project, a, first, ExampleProof::NotNeeded)
            .unwrap();
        associations
            .join(&project, b, second, ExampleProof::NotNeeded)
            .unwrap();
        assert_eq!(
            associations
                .routed_cell(&project, a)
                .unwrap()
                .echo("192.0.2.11".parse().unwrap())
                .unwrap()
                .rtt,
            None
        );
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect {
                a: Endpoint {
                    node: first,
                    port: 0,
                },
                b: Endpoint {
                    node: second,
                    port: 0,
                },
                cable: None,
            })
            .unwrap()
        else {
            panic!()
        };
        assert!(
            associations
                .routed_cell(&project, a)
                .unwrap()
                .echo("192.0.2.11".parse().unwrap())
                .unwrap()
                .rtt
                .is_some()
        );
        // SSIDs isolate the radio cells, but their wired uplinks can deliberately
        // put both access points into the same Ethernet broadcast domain.
        project.apply(Command::Disconnect(link)).unwrap();
        assert_eq!(
            associations
                .routed_cell(&project, a)
                .unwrap()
                .echo("192.0.2.11".parse().unwrap())
                .unwrap()
                .rtt,
            None
        );
        assert!(project.links().next().is_none());
    }

    #[test]
    fn routed_radio_uses_packet_forwarding_and_never_persists_projection() {
        use netlab_topology::Endpoint;
        let mut project = Project::default();
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Wpa2);
        let client = add(&mut project, Role::Client, "Lab", Lesson::Wpa2);
        let other = add(&mut project, Role::Client, "Lab", Lesson::Wpa2);
        for (node, address) in [
            (ap, "192.168.30.1"),
            (client, "192.168.30.10"),
            (other, "192.168.30.11"),
        ] {
            let mut cfg = project.wireless(node, false).unwrap().clone();
            cfg.ipv4 = Some(Ipv4::new(address.parse().unwrap(), 24).unwrap());
            project.set_running_wireless(node, Some(cfg)).unwrap();
        }
        let Applied::NodeAdded(server) = project
            .apply(Command::Add {
                profile: Profile::Server,
                name: "Server".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        let end = |node, port| Endpoint { node, port };
        let target: Ipv4Addr = "10.0.0.2".parse().unwrap();
        let wan: Ipv4Addr = "10.0.0.1".parse().unwrap();
        project
            .set_running_interface_ipv4(end(ap, 0), Some(HostIpv4::new(wan, 24).unwrap()))
            .unwrap();
        project
            .set_running_host_ipv4(server, Some(HostIpv4::new(target, 24).unwrap()))
            .unwrap();
        project.set_running_host_gateway(server, Some(wan)).unwrap();
        project
            .apply(Command::Connect {
                a: end(ap, 0),
                b: end(server, 0),
                cable: None,
            })
            .unwrap();
        let mut associations = Associations::default();
        assert!(matches!(
            associations.routed_cell(&project, client),
            Err(RoutedError::NotAssociated)
        ));
        associations
            .join(&project, client, ap, ExampleProof::Matching)
            .unwrap();
        let before = project.clone();
        let radio = associations.routed_cell(&project, client).unwrap();
        let report = radio.echo(target).unwrap();
        assert!(report.rtt.is_some(), "{:?}", report.trace);
        assert!(report.trace.iter().any(|entry| matches!(entry.action, super::super::Action::Received{at, ..} if at.node == server)));
        assert_eq!(project, before);
        assert!(project.is_port_free(end(client, 0)));
        assert!(radio.project().is_port_free(end(other, 0)));
        assert!(radio.project().host_ipv4(other, false).is_none());
        project.set_running_port(end(ap, 0), false).unwrap();
        assert!(
            associations
                .routed_cell(&project, client)
                .unwrap()
                .echo(target)
                .unwrap()
                .rtt
                .is_none()
        );
        associations.disconnect(client);
        assert!(matches!(
            associations.routed_cell(&project, client),
            Err(RoutedError::NotAssociated)
        ));
    }

    #[test]
    fn exact_ap_and_lesson_choices_are_required_without_touching_existing_association() {
        let mut project = Project::from_topology(Topology::default());
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Wpa2);
        let other = add(&mut project, Role::AccessPoint, "Lab", Lesson::Wpa2);
        let client = add(&mut project, Role::Client, "Lab", Lesson::Wpa2);
        let mut active = Associations::default();

        for proof in [ExampleProof::NotNeeded, ExampleProof::Incorrect] {
            assert_eq!(
                active.join(&project, client, ap, proof),
                Err(JoinError::ExampleRejected)
            );
        }
        assert_eq!(
            active.join(&project, ap, client, ExampleProof::Matching),
            Err(JoinError::ClientUnavailable)
        );
        assert_eq!(
            active.join(&project, client, client, ExampleProof::Matching),
            Err(JoinError::AccessPointUnavailable)
        );
        configure(&mut project, other, Role::AccessPoint, "lab", Lesson::Wpa2);
        assert_eq!(
            active.join(&project, client, other, ExampleProof::Matching),
            Err(JoinError::NetworkMismatch)
        );
        configure(&mut project, other, Role::AccessPoint, "Lab", Lesson::Wpa3);
        assert_eq!(
            active.join(&project, client, other, ExampleProof::Matching),
            Err(JoinError::LessonMismatch)
        );
        assert_eq!(active.access_point(&project, client), None);
        active
            .join(&project, client, ap, ExampleProof::Matching)
            .unwrap();
        configure(&mut project, other, Role::AccessPoint, "Lab", Lesson::Wpa2);
        assert_eq!(
            active.join(&project, client, other, ExampleProof::Matching),
            Err(JoinError::AlreadyAssociated)
        );
        assert_eq!(active.access_point(&project, client), Some(ap));
        assert!(active.disconnect(client));
        assert!(!active.disconnect(client));
        active
            .join(&project, client, other, ExampleProof::Matching)
            .unwrap();
        assert_eq!(active.access_point(&project, client), Some(other));
    }

    #[test]
    fn power_and_committed_changes_drop_state_without_automatic_rejoin() {
        let mut project = Project::from_topology(Topology::default());
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let client = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let mut active = Associations::default();
        assert_eq!(
            active.join(&project, client, ap, ExampleProof::Matching),
            Err(JoinError::ExampleRejected)
        );
        active
            .join(&project, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        project.set_power(ap, false).unwrap();
        assert_eq!(active.access_point(&project, client), None);
        assert_eq!(
            active.join(&project, client, ap, ExampleProof::NotNeeded),
            Err(JoinError::AccessPointUnavailable)
        );
        project.set_power(ap, true).unwrap();
        assert_eq!(active.access_point(&project, client), None);
        project.set_power(client, false).unwrap();
        assert_eq!(
            active.join(&project, client, ap, ExampleProof::NotNeeded),
            Err(JoinError::ClientUnavailable)
        );
        project.set_power(client, true).unwrap();
        active
            .join(&project, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        project.set_running_wireless(client, None).unwrap();
        active.reconcile(&project);
        configure(&mut project, client, Role::Client, "Lab", Lesson::Open);
        assert_eq!(active.access_point(&project, client), None);
        assert!(!active.disconnect(client));
        active
            .join(&project, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        let reopened_settings = project.clone();
        assert_eq!(
            Associations::default().access_point(&reopened_settings, client),
            None
        );
    }

    #[test]
    fn ap_and_workspace_caps_are_independent_and_slots_can_be_released() {
        let mut project = Project::from_topology(Topology::default());
        let mut active = Associations::default();
        let mut first = None;
        for _ in 0..MAX_ASSOCIATIONS / MAX_PER_AP {
            let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
            for _ in 0..MAX_PER_AP {
                let client = add(&mut project, Role::Client, "Lab", Lesson::Open);
                first.get_or_insert((ap, client));
                active
                    .join(&project, client, ap, ExampleProof::NotNeeded)
                    .unwrap();
            }
            if active.by_client.len() < MAX_ASSOCIATIONS {
                let excess = add(&mut project, Role::Client, "Lab", Lesson::Open);
                assert_eq!(
                    active.join(&project, excess, ap, ExampleProof::NotNeeded),
                    Err(JoinError::AccessPointFull)
                );
            }
        }
        let extra_ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let extra = add(&mut project, Role::Client, "Lab", Lesson::Open);
        assert_eq!(
            active.join(&project, extra, extra_ap, ExampleProof::NotNeeded),
            Err(JoinError::WorkspaceFull)
        );
        let (first_ap, first_client) = first.unwrap();
        assert_eq!(active.access_point(&project, first_client), Some(first_ap));
        assert!(active.disconnect(first_client));
        active
            .join(&project, extra, extra_ap, ExampleProof::NotNeeded)
            .unwrap();
        assert_eq!(active.access_point(&project, extra), Some(extra_ap));
    }

    #[test]
    fn virtual_cells_deliver_unicast_and_broadcast_only_to_live_members() {
        let mut project = Project::from_topology(Topology::default());
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let client = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let peer = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let idle = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let other_ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let other_client = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let mut active = Associations::default();
        for (station, point) in [(client, ap), (peer, ap), (other_client, other_ap)] {
            active
                .join(&project, station, point, ExampleProof::NotNeeded)
                .unwrap();
        }
        let media = Medium::new(&project, &active);
        let [ap_radio, client_radio, peer_radio, idle_radio, other_radio] =
            [ap, client, peer, idle, other_client].map(|n| media.interface(n).unwrap());
        assert_eq!(ap_radio.node(), ap);
        assert_eq!(
            media.recipients(ap_radio, Destination::Broadcast),
            Ok(vec![client_radio, peer_radio])
        );
        assert_eq!(
            media.recipients(client_radio, Destination::Broadcast),
            Ok(vec![ap_radio, peer_radio])
        );
        for (from, to) in [
            (ap_radio, client_radio),
            (client_radio, ap_radio),
            (client_radio, peer_radio),
            (peer_radio, client_radio),
        ] {
            assert_eq!(
                media.recipients(from, Destination::Unicast(to)),
                Ok(vec![to])
            );
        }
        assert_eq!(
            media.recipients(client_radio, Destination::Unicast(client_radio)),
            Err(DeliveryError::SameInterface)
        );
        for unassociated in [idle_radio, other_radio] {
            assert_eq!(
                media.recipients(client_radio, Destination::Unicast(unassociated)),
                Err(DeliveryError::DestinationUnreachable)
            );
        }
        assert_eq!(
            media.recipients(idle_radio, Destination::Broadcast),
            Err(DeliveryError::SourceDisconnected)
        );

        project.set_power(peer, false).unwrap();
        let media = Medium::new(&project, &active);
        assert_eq!(
            media.recipients(client_radio, Destination::Broadcast),
            Ok(vec![ap_radio])
        );
        assert_eq!(
            media.recipients(peer_radio, Destination::Unicast(client_radio)),
            Err(DeliveryError::SourceDisconnected)
        );
        assert_eq!(
            media.recipients(client_radio, Destination::Unicast(peer_radio)),
            Err(DeliveryError::DestinationUnreachable)
        );

        active.disconnect(client);
        let media = Medium::new(&project, &active);
        assert_eq!(
            media.recipients(ap_radio, Destination::Broadcast),
            Ok(vec![])
        );
        assert_eq!(
            media.recipients(client_radio, Destination::Unicast(ap_radio)),
            Err(DeliveryError::SourceDisconnected)
        );
    }

    fn radio_address(project: &mut Project, id: NodeId, ip: &str, prefix: u8) {
        let mut settings = project.wireless(id, false).unwrap().clone();
        settings.ipv4 = Some(Ipv4::new(ip.parse().unwrap(), prefix).unwrap());
        project.set_running_wireless(id, Some(settings)).unwrap();
    }

    #[test]
    fn echo_exchanges_arp_and_icmp_inside_a_live_cell() {
        let mut project = Project::from_topology(Topology::default());
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let first = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let second = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let witness = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let other_ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let other = add(&mut project, Role::Client, "Lab", Lesson::Open);
        for (device, ip) in [
            (ap, "192.0.2.1"),
            (first, "192.0.2.11"),
            (second, "192.0.2.12"),
            (other, "192.0.2.13"),
        ] {
            radio_address(&mut project, device, ip, 24);
        }
        let mut active = Associations::default();
        for (station, point) in [(first, ap), (second, ap), (witness, ap), (other, other_ap)] {
            active
                .join(&project, station, point, ExampleProof::NotNeeded)
                .unwrap();
        }
        let medium = Medium::new(&project, &active);
        let iface = |id| medium.interface(id).unwrap();
        for (from, to) in [(ap, first), (first, ap), (first, second), (second, first)] {
            let ip = medium.ipv4(iface(to)).unwrap().address();
            let report = medium.echo(iface(from), ip).unwrap();
            assert_eq!(report.responder, iface(to));
            assert_eq!(
                report.frames.each_ref().map(|frame| frame.protocol),
                [
                    Protocol::ArpRequest,
                    Protocol::ArpReply,
                    Protocol::EchoRequest,
                    Protocol::EchoReply
                ]
            );
            assert!(report.frames[0].recipients.contains(&iface(witness)));
            assert!(!report.frames[0].recipients.contains(&iface(other)));
            assert_eq!(report.frames[2].recipients, vec![iface(to)]);
            assert_eq!(report.frames[3].recipients, vec![iface(from)]);
            assert_eq!(report.frames[0].headers.ethernet_type(), Some(0x0806));
            assert_eq!(report.frames[2].headers.ethernet_type(), Some(0x0800));
            assert_eq!(
                report.frames[2].headers.addresses(),
                (medium.ipv4(iface(from)).unwrap().address(), ip)
            );
        }
        assert_eq!(
            medium.echo(iface(first), "192.0.2.13".parse().unwrap()),
            Err(EchoError::NoArpReply)
        );
        assert_eq!(
            medium.echo(iface(first), "198.51.100.1".parse().unwrap()),
            Err(EchoError::OffSubnet)
        );
        assert_eq!(
            medium.echo(iface(first), "0.0.0.0".parse().unwrap()),
            Err(EchoError::InvalidTarget)
        );
        assert_eq!(
            medium.echo(iface(witness), "192.0.2.1".parse().unwrap()),
            Err(EchoError::SourceUnconfigured)
        );
        project.set_power(second, false).unwrap();
        let medium = Medium::new(&project, &active);
        assert_eq!(
            medium.echo(Interface(first), "192.0.2.12".parse().unwrap()),
            Err(EchoError::NoArpReply)
        );
        assert_eq!(
            medium.echo(Interface(second), "192.0.2.1".parse().unwrap()),
            Err(EchoError::SourceDisconnected)
        );
    }

    #[test]
    fn echo_rejects_duplicate_addresses_and_requires_a_return_subnet() {
        let mut project = Project::from_topology(Topology::default());
        let ap = add(&mut project, Role::AccessPoint, "Lab", Lesson::Open);
        let first = add(&mut project, Role::Client, "Lab", Lesson::Open);
        let second = add(&mut project, Role::Client, "Lab", Lesson::Open);
        radio_address(&mut project, ap, "192.0.2.15", 24);
        radio_address(&mut project, first, "192.0.2.25", 24);
        radio_address(&mut project, second, "192.0.2.25", 24);
        let mut active = Associations::default();
        for station in [first, second] {
            active
                .join(&project, station, ap, ExampleProof::NotNeeded)
                .unwrap();
        }
        assert_eq!(
            Medium::new(&project, &active).echo(Interface(ap), "192.0.2.25".parse().unwrap()),
            Err(EchoError::DuplicateAddress)
        );
        assert_eq!(
            Medium::new(&project, &active).echo(Interface(first), "192.0.2.15".parse().unwrap()),
            Err(EchoError::DuplicateAddress)
        );
        radio_address(&mut project, second, "192.0.2.129", 25);
        active
            .join(&project, second, ap, ExampleProof::NotNeeded)
            .unwrap();
        assert_eq!(
            Medium::new(&project, &active).echo(Interface(ap), "192.0.2.129".parse().unwrap()),
            Err(EchoError::ReplyOffSubnet)
        );
        active.disconnect(first);
        assert_eq!(
            Medium::new(&project, &active).echo(Interface(first), "192.0.2.15".parse().unwrap()),
            Err(EchoError::SourceDisconnected)
        );
    }
}
