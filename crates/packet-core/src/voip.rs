//! Bounded registration and call exercises over virtual Ethernet.
//! Lesson labels do not imply SIP, SCCP or RTP interoperability.
use crate::{
    Action, DhcpAddress, DhcpSession, Endpoint, Host, Mac, Protocol, project_hosts, run_echo,
    same_network,
};
use netlab_topology::{
    HostIpv4, Medium, NodeId, Profile, Project,
    voip::{Config, ControllerAddress, Extension, Lesson},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

mod calls;
mod provisioning;
pub use calls::{
    Call, CallError, CallId, EndReason, Event, MAX_RECENT_EVENTS, Phase, RING_SECONDS,
};
pub use provisioning::{PROVISIONING_FILE, ProvisionedPhone, ProvisioningError};

pub const MAX_PHONES_PER_CONTROLLER: usize = 8;
pub const MAX_REGISTERED: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    PhoneUnavailable,
    PhoneAddressMissing,
    ControllerMissing,
    ControllerAmbiguous,
    ControllerUnavailable,
    LessonMismatch,
    AddressConflict,
    Unreachable,
    ExtensionInUse,
    ControllerFull,
    WorkspaceFull,
    NoDirectoryNumber,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionedRegistrationError {
    StaleSession,
    ManuallyRegistered,
    Fetch(ProvisioningError),
    Register(RegistrationError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Registration {
    pub phone: NodeId,
    pub controller: Endpoint,
    pub phone_address: Ipv4Addr,
    pub controller_address: Ipv4Addr,
    pub extension: Extension,
    pub lesson: Lesson,
}

/// Owns the simulator snapshot used by all registration decisions. Replacing
/// it invalidates the directory, without automatically re-registering phones.
pub struct Directory {
    project: Project,
    by_phone: BTreeMap<NodeId, Registration>,
    provisioned: BTreeMap<NodeId, DhcpAddress>,
    calls: calls::State,
}

impl Directory {
    pub fn new(project: Project) -> Self {
        Self {
            project,
            by_phone: BTreeMap::new(),
            provisioned: BTreeMap::new(),
            calls: calls::State::default(),
        }
    }

    pub fn replace_project(&mut self, project: &Project) -> bool {
        if &self.project == project {
            return false;
        }
        self.project = project.clone();
        self.calls.end_all(EndReason::TopologyChanged);
        self.by_phone.clear();
        self.provisioned.clear();
        true
    }

    pub fn registration(&self, phone: NodeId) -> Option<&Registration> {
        self.by_phone.get(&phone)
    }

    pub fn resolve(&self, controller: NodeId, extension: &Extension) -> Option<NodeId> {
        self.by_phone
            .values()
            .find(|r| r.controller.node == controller && &r.extension == extension)
            .map(|r| r.phone)
    }

    // Local numbers take precedence. Remote calls require a matching configured
    // dial-peer aimed at an actual enabled router interface, not a global number search.
    fn resolve_target(&self, controller: NodeId, extension: &Extension) -> Option<NodeId> {
        if let Some(local) = self.resolve(controller, extension) {
            return Some(local);
        }
        let Config::Cme { settings } = self.project.voip(controller, false)? else {
            return None;
        };
        let target = settings.peer_for(extension)?;
        let remote = self.controller_at(controller, target.get()).ok()?;
        if remote.node == controller
            || self.project.powered(remote.node) != Some(true)
            || self.project.enabled(remote, false) != Some(true)
            || self.project.link_state(remote) != Some(netlab_topology::LinkState::Up)
            || !matches!(
                self.project.voip(remote.node, false),
                Some(Config::Cme { .. })
            )
        {
            return None;
        }
        self.resolve(remote.node, extension)
    }

    /// Build a deterministic virtual phone bootstrap profile from the active
    /// CME at the lease option-150 address. Actual reachability is verified by
    /// registration's packet probe. Non-CME servers still use the TFTP transfer.
    fn cme_bootstrap(
        &self,
        phone: NodeId,
        destination: Ipv4Addr,
    ) -> Option<Result<ProvisionedPhone, RegistrationError>> {
        let endpoint = self.controller_at(phone, destination).ok()?;
        let Config::Cme { settings } = self.project.voip(endpoint.node, false)? else {
            return None;
        };
        let Some(controller) = settings.source.filter(|source| source.get() == destination) else {
            return Some(Err(RegistrationError::ControllerUnavailable));
        };
        let extension = settings
            .available_numbers()
            .find(|number| {
                self.resolve(endpoint.node, number)
                    .is_none_or(|assigned| assigned == phone)
            })
            .cloned();
        Some(
            extension
                .map(|extension| ProvisionedPhone {
                    controller,
                    extension,
                    lesson: Lesson::Sccp,
                })
                .ok_or(RegistrationError::NoDirectoryNumber),
        )
    }

    pub fn unregister(&mut self, phone: NodeId) -> bool {
        self.provisioned.remove(&phone);
        if self.by_phone.remove(&phone).is_none() {
            return false;
        }
        if let Some(call) = self.calls.for_phone(phone) {
            self.calls.finish(call.id, EndReason::Unregistered);
        }
        true
    }

    pub fn register(&mut self, phone: NodeId) -> Result<Registration, RegistrationError> {
        if let Some(existing) = self.registration(phone) {
            return Ok(existing.clone());
        }
        if self.project.powered(phone) != Some(true) {
            return Err(RegistrationError::PhoneUnavailable);
        }
        let Some(Config::Phone {
            controller,
            extension,
            lesson,
        }) = self.project.voip(phone, false)
        else {
            return Err(RegistrationError::PhoneUnavailable);
        };
        let Some(phone_ip) = self.project.host_ipv4(phone, false) else {
            return Err(RegistrationError::PhoneAddressMissing);
        };
        let settings = ProvisionedPhone {
            controller: *controller,
            extension: extension.clone(),
            lesson: *lesson,
        };
        let mut hosts = project_hosts(&self.project);
        for (&node, lease) in &self.provisioned {
            hosts.push(Host {
                port: Endpoint { node, port: 0 },
                address: lease.lease.address,
                prefix: lease.prefix,
            });
        }
        self.register_settings(phone, phone_ip, &settings, &hosts)
    }

    /// Fetch current lesson settings through the supplied virtual DHCP session;
    /// never read a raw user-supplied lease or set static addresses.
    pub fn register_provisioned(
        &mut self,
        phone: NodeId,
        session: &DhcpSession<'_>,
    ) -> Result<Registration, ProvisionedRegistrationError> {
        use ProvisionedRegistrationError::*;
        if !session.project.same_network_configuration(&self.project) {
            return Err(StaleSession);
        }
        self.reconcile_provisioning(Some(session));
        if self.registration(phone).is_some() && !self.provisioned.contains_key(&phone) {
            return Err(ManuallyRegistered);
        }
        let port = Endpoint {
            node: phone,
            port: 0,
        };
        let lease = session
            .address(port)
            .ok_or(Fetch(ProvisioningError::NoActiveLease))?;
        let destination = lease
            .tftp_server
            .ok_or(Fetch(ProvisioningError::NoServerOption))?;
        let settings = if let Some(profile) = self.cme_bootstrap(phone, destination) {
            if !self
                .project
                .phone_power_status(phone)
                .is_some_and(|status| status.is_powered())
            {
                return Err(Fetch(ProvisioningError::PhoneUnavailable));
            }
            profile.map_err(Register)?
        } else {
            session.provision_phone(port).map_err(Fetch)?
        };
        let ip = HostIpv4::new(lease.lease.address, lease.prefix)
            .map_err(|_| Register(RegistrationError::PhoneAddressMissing))?;
        if let Some(current) = self.registration(phone)
            && current.phone_address == ip.address()
            && current.controller_address == settings.controller.get()
            && current.extension == settings.extension
            && current.lesson == settings.lesson
        {
            return Ok(current.clone());
        }
        self.unregister(phone);
        let registration = self
            .register_settings(phone, ip, &settings, &session.leased_hosts())
            .map_err(Register)?;
        self.provisioned.insert(phone, lease);
        Ok(registration)
    }

    /// Call after any DHCP change/reset, before exposing calls or registrations.
    pub fn reconcile_provisioning(&mut self, session: Option<&DhcpSession<'_>>) {
        let session =
            session.filter(|runtime| runtime.project.same_network_configuration(&self.project));
        let stale: Vec<_> = self
            .provisioned
            .iter()
            .filter_map(|(&phone, before)| {
                let current = session.and_then(|runtime| {
                    runtime
                        .address(Endpoint {
                            node: phone,
                            port: 0,
                        })
                        .filter(|address| address.lease.expires > runtime.time())
                });
                (!current.is_some_and(|now| {
                    now.lease.address == before.lease.address
                        && now.prefix == before.prefix
                        && now.router == before.router
                        && now.tftp_server == before.tftp_server
                }))
                .then_some(phone)
            })
            .collect();
        for phone in stale {
            self.unregister(phone);
        }
    }

    fn phone_ipv4(&self, phone: NodeId) -> Option<HostIpv4> {
        if let Some(lease) = self.provisioned.get(&phone) {
            return HostIpv4::new(lease.lease.address, lease.prefix).ok();
        }
        self.project.host_ipv4(phone, false)
    }

    fn register_settings(
        &mut self,
        phone: NodeId,
        phone_ip: HostIpv4,
        settings: &ProvisionedPhone,
        hosts: &[Host],
    ) -> Result<Registration, RegistrationError> {
        let ProvisionedPhone {
            controller,
            extension,
            lesson,
        } = settings;
        let phone_address = phone_ip.address();
        let controller_address = controller.get();
        let island = physical_island(&self.project, phone);
        if phone_address == controller_address
            || hosts.iter().any(|host| {
                host.port.node != phone
                    && island.contains(&host.port.node)
                    && (host.address == phone_address || host.address == controller_address)
            })
        {
            return Err(RegistrationError::AddressConflict);
        }
        let endpoint = self.controller_at(phone, controller_address)?;
        if self.project.powered(endpoint.node) != Some(true)
            || self.project.enabled(endpoint, false) != Some(true)
        {
            return Err(RegistrationError::ControllerUnavailable);
        }
        let (expected, limit) = match self.project.voip(endpoint.node, false) {
            Some(Config::Controller { lesson }) => (*lesson, MAX_PHONES_PER_CONTROLLER),
            Some(Config::Cme { settings }) => {
                if settings.source.map(ControllerAddress::get) != Some(controller_address) {
                    return Err(RegistrationError::ControllerUnavailable);
                }
                if !settings
                    .numbers
                    .iter()
                    .any(|(&id, number)| id <= settings.max_dn && number == extension)
                {
                    return Err(RegistrationError::NoDirectoryNumber);
                }
                (Lesson::Sccp, usize::from(settings.max_ephones))
            }
            _ => return Err(RegistrationError::ControllerUnavailable),
        };
        if *lesson != expected {
            return Err(RegistrationError::LessonMismatch);
        }
        if self.resolve(endpoint.node, extension).is_some() {
            return Err(RegistrationError::ExtensionInUse);
        }
        if self.by_phone.len() >= MAX_REGISTERED {
            return Err(RegistrationError::WorkspaceFull);
        }
        if self
            .by_phone
            .values()
            .filter(|r| r.controller.node == endpoint.node)
            .count()
            >= limit
        {
            return Err(RegistrationError::ControllerFull);
        }

        let Some(controller_ip) = self.project.interface_ipv4(endpoint, false) else {
            return Err(RegistrationError::ControllerUnavailable);
        };
        if !same_network(phone_address, controller_address, phone_ip.prefix())
            || !same_network(phone_address, controller_address, controller_ip.prefix())
        {
            return Err(RegistrationError::Unreachable);
        }
        let controller_mac =
            Mac::for_node(endpoint.node).map_err(|_| RegistrationError::Unreachable)?;
        // The isolated probe learns the ARP neighbor. A routed echo reply is
        // not required or treated as evidence of a telephony service.
        let echo = run_echo(
            &self.project,
            hosts,
            Endpoint {
                node: phone,
                port: 0,
            },
            controller_address,
        )
        .map_err(|_| RegistrationError::Unreachable)?;
        if echo.neighbor != Some((controller_address, controller_mac.0))
            || !echo.trace.iter().any(|entry| matches!(
                entry.action,
                Action::Sent { from, protocol: Protocol::ArpReply, headers, .. }
                    if from == endpoint && headers.addresses() == (controller_address, phone_address)
            ))
        {
            return Err(RegistrationError::Unreachable);
        }
        let registration = Registration {
            phone,
            controller: endpoint,
            phone_address,
            controller_address,
            extension: extension.clone(),
            lesson: *lesson,
        };
        self.by_phone.insert(phone, registration.clone());
        Ok(registration)
    }

    fn controller_at(
        &self,
        origin: NodeId,
        address: Ipv4Addr,
    ) -> Result<Endpoint, RegistrationError> {
        // Only a candidate namespace filter: actual registration still requires
        // the ARP reply over the packet engine, and calls require UDP delivery.
        // Separate disconnected worksheet diagrams may reuse IPv4 addresses.
        let island = physical_island(&self.project, origin);
        if self.project.nodes().any(|(id, _)| {
            island.contains(&id)
                && self
                    .project
                    .host_ipv4(id, false)
                    .is_some_and(|other| other.address() == address)
        }) {
            return Err(RegistrationError::AddressConflict);
        }
        let mut selected = None;
        let mut found_elsewhere = false;
        for (id, router) in self
            .project
            .nodes()
            .filter(|(_, node)| node.profile == Profile::Router)
        {
            for (port, descriptor) in router.ports().iter() {
                let endpoint = Endpoint { node: id, port };
                if descriptor.medium == Medium::Copper
                    && self
                        .project
                        .interface_ipv4(endpoint, false)
                        .is_some_and(|ip| ip.address() == address)
                {
                    if island.contains(&id) {
                        if selected.replace(endpoint).is_some() {
                            return Err(RegistrationError::ControllerAmbiguous);
                        }
                    } else {
                        found_elsewhere = true;
                    }
                }
            }
        }
        selected.ok_or(if found_elsewhere {
            RegistrationError::Unreachable
        } else {
            RegistrationError::ControllerMissing
        })
    }
}

/// Partition address namespaces by physical data connectivity; do not infer
/// packet success from this graph (VLANs, shutdown, MTU and routes are evaluated
/// separately by the simulator).
fn physical_island(project: &Project, origin: NodeId) -> BTreeSet<NodeId> {
    let mut found = BTreeSet::from([origin]);
    let mut pending = vec![origin];
    while let Some(node) = pending.pop() {
        for (_, link) in project.links().filter(|(_, l)| l.medium != Medium::Console) {
            let [a, b] = link.ends;
            let neighbor = if a.node == node {
                Some(b.node)
            } else if b.node == node {
                Some(a.node)
            } else {
                None
            };
            if let Some(neighbor) = neighbor
                && found.insert(neighbor)
            {
                pending.push(neighbor);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position, voip::ControllerAddress};

    pub(super) fn add(project: &mut Project, label: &str, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: label.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        id
    }

    pub(super) fn phone(
        project: &mut Project,
        id: NodeId,
        extension: &str,
        controller: &str,
        lesson: Lesson,
    ) {
        project
            .set_running_voip(
                id,
                Some(Config::Phone {
                    controller: ControllerAddress::new(controller.parse().unwrap()).unwrap(),
                    extension: Extension::new(extension).unwrap(),
                    lesson,
                }),
            )
            .unwrap();
    }

    pub(super) fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }

    #[test]
    fn register_requires_the_exact_reachable_controller_and_unique_local_extension() {
        let mut p = Project::default();
        let router = add(&mut p, "router", Profile::Router);
        let switch = add(&mut p, "switch", Profile::Switch);
        let first = add(&mut p, "phone-1", Profile::Computer);
        let second = add(&mut p, "phone-2", Profile::Computer);
        for (a, b) in [
            (end(router, 0), end(switch, 0)),
            (end(first, 0), end(switch, 1)),
            (end(second, 0), end(switch, 2)),
        ] {
            p.apply(Command::Connect { a, b, cable: None }).unwrap();
        }
        p.set_running_interface_ipv4(
            end(router, 0),
            Some(HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap()),
        )
        .unwrap();
        p.set_running_voip(
            router,
            Some(Config::Controller {
                lesson: Lesson::Sip,
            }),
        )
        .unwrap();
        for (id, address) in [(first, "192.0.2.11"), (second, "192.0.2.12")] {
            p.set_running_host_ipv4(
                id,
                Some(HostIpv4::new(address.parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
            phone(&mut p, id, "0020", "192.0.2.1", Lesson::Sip);
        }
        let mut directory = Directory::new(p.clone());
        let registration = directory.register(first).unwrap();
        assert_eq!(registration.extension.as_str(), "0020");
        assert_eq!(registration.controller, end(router, 0));
        assert_eq!(directory.register(first), Ok(registration));
        assert_eq!(
            directory.register(second),
            Err(RegistrationError::ExtensionInUse)
        );
        assert!(directory.unregister(first));
        assert!(directory.register(second).is_ok());
        assert!(!directory.replace_project(&p));
        assert!(directory.registration(second).is_some());

        phone(&mut p, first, "0020", "192.0.2.1", Lesson::Sccp);
        assert!(directory.replace_project(&p));
        assert!(directory.registration(second).is_none());
        assert_eq!(
            directory.register(first),
            Err(RegistrationError::LessonMismatch)
        );
        phone(&mut p, first, "0020", "192.0.2.2", Lesson::Sip);
        directory.replace_project(&p);
        assert_eq!(
            directory.register(first),
            Err(RegistrationError::ControllerMissing)
        );
        p.set_power(router, false).unwrap();
        directory.replace_project(&p);
        assert_eq!(
            directory.register(second),
            Err(RegistrationError::ControllerUnavailable)
        );
        p.set_power(router, true).unwrap();

        let (link, _) = p
            .links()
            .find(|(_, tether)| tether.ends.iter().any(|end| end.node == second))
            .unwrap();
        p.apply(Command::Disconnect(link)).unwrap();
        directory.replace_project(&p);
        assert_eq!(
            directory.register(second),
            Err(RegistrationError::Unreachable)
        );
        p.set_power(second, false).unwrap();
        directory.replace_project(&p);
        assert_eq!(
            directory.register(second),
            Err(RegistrationError::PhoneUnavailable)
        );
    }

    #[test]
    fn controller_capacity_can_be_released_without_reusing_an_active_extension() {
        let mut p = Project::default();
        let router = add(&mut p, "controller", Profile::Router);
        let Applied::NodeAdded(switch) = p
            .apply(Command::AddModel {
                model: netlab_topology::EquipmentModel::Switch2960,
                name: "switch".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        p.apply(Command::Connect {
            a: end(router, 0),
            b: end(switch, 0),
            cable: None,
        })
        .unwrap();
        p.set_running_interface_ipv4(
            end(router, 0),
            Some(HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap()),
        )
        .unwrap();
        p.set_running_voip(
            router,
            Some(Config::Controller {
                lesson: Lesson::Sccp,
            }),
        )
        .unwrap();
        let phones: Vec<_> = (1..=MAX_PHONES_PER_CONTROLLER + 1)
            .map(|index| {
                let id = add(&mut p, &format!("phone-{index}"), Profile::Computer);
                p.apply(Command::Connect {
                    a: end(id, 0),
                    b: end(switch, index as u16),
                    cable: None,
                })
                .unwrap();
                p.set_running_host_ipv4(
                    id,
                    Some(HostIpv4::new(Ipv4Addr::new(192, 0, 2, 20 + index as u8), 24).unwrap()),
                )
                .unwrap();
                phone(&mut p, id, &format!("02{index}"), "192.0.2.1", Lesson::Sccp);
                id
            })
            .collect();
        let mut directory = Directory::new(p);
        for &phone in &phones[..MAX_PHONES_PER_CONTROLLER] {
            directory.register(phone).unwrap();
        }
        let extra = phones[MAX_PHONES_PER_CONTROLLER];
        assert_eq!(
            directory.register(extra),
            Err(RegistrationError::ControllerFull)
        );
        assert!(directory.unregister(phones[0]));
        let registration = directory.register(extra).unwrap();
        assert_eq!(
            directory.resolve(router, &registration.extension),
            Some(extra)
        );
        let call = directory.dial(phones[1], &registration.extension).unwrap();
        assert_eq!(call.callee, extra);
        assert_eq!(
            directory.answer(extra, call.id).unwrap().phase,
            Phase::Connected
        );
        directory.hangup(phones[1], call.id).unwrap();
        assert_eq!(directory.active_call(extra), None);
    }
}
