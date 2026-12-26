use crate::{ConfigDraft, Endpoint, Locale, NodeId, Profile, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{Action, DhcpAddress, DhcpReport, DhcpSession, Drop, UdpBinding, dns};
use netlab_topology::{DhcpPool, DnsConfig, DnsName, DnsRecord, HostIpv4, ipv6::DhcpDns};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
};

mod aaa_server;
mod dhcp_reservation;
mod dns_alias;
mod dns_extra;
mod dns_v6;
mod ntp_server;
mod remote_console_server;
#[cfg(test)]
pub(crate) mod service_lab;
mod snmp_server;
mod syslog_server;

const MAX_INTERACTIVE_NODES: usize = 64;

pub(crate) fn label(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if matches!(locale, Locale::Ru) { ru } else { en }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DhcpProblem {
    NoLease,
    NoService,
    InvalidService,
    InvalidRelay,
    ReleaseNotDelivered,
    TooLarge,
    NotDelivered(Drop),
    RenewalNotDelivered(Drop),
}

impl DhcpProblem {
    pub(crate) fn message(self, locale: Locale) -> String {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::NoLease => tr("No active DHCP lease.", "Нет действующей аренды DHCP.").into(),
            Self::NoService => {
                tr("No DHCP service configured.", "Служба DHCP не настроена.").into()
            }
            Self::InvalidService => tr(
                "Check the service address, prefix and client mode.",
                "Проверьте адрес службы, префикс и режим ПК.",
            )
            .into(),
            Self::InvalidRelay => tr(
                "Check relay interface, unique server address, and DHCP pool for the client subnet.",
                "Проверьте интерфейс ретранслятора, уникальность адреса сервера и пул для подсети клиента.",
            )
            .into(),
            Self::ReleaseNotDelivered => tr(
                "Local address cleared. The DHCP server did not receive RELEASE.",
                "Локальный адрес очищен. Сервер DHCP не получил RELEASE.",
            )
            .into(),
            Self::TooLarge => tr(
                "Interactive DHCP supports up to 64 devices for now.",
                "Интерактивный DHCP пока поддерживает до 64 устройств.",
            )
            .into(),
            Self::NotDelivered(reason) => format!(
                "{} · {reason:?}",
                tr("No DHCP address received", "Не удалось получить адрес DHCP")
            ),
            Self::RenewalNotDelivered(reason) => format!(
                "{} · {reason:?}",
                tr("No DHCP renewal confirmed", "Сервер не подтвердил продление аренды DHCP")
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsQueryProblem {
    NoIpv4,
    NoServerOption,
    UnknownServer,
    TooLarge,
    Unavailable,
}

impl DnsQueryProblem {
    pub(crate) fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::NoIpv4 => tr(
                "Set IPv4 or acquire a DHCP lease first.",
                "Сначала настройте IPv4 или получите адрес по DHCP.",
            ),
            Self::NoServerOption => tr(
                "Configure a DNS server in IP Configuration or enter its IPv4 explicitly.",
                "Настройте DNS-сервер в настройках IP или укажите его IPv4 явно.",
            ),
            Self::UnknownServer => tr(
                "That IPv4 does not belong to a Server in this project.",
                "Этот IPv4 не принадлежит серверу в проекте.",
            ),
            Self::TooLarge => tr(
                "Interactive DNS supports up to 64 devices.",
                "Интерактивный DNS поддерживает до 64 устройств.",
            ),
            Self::Unavailable => tr("Virtual DNS is unavailable.", "Виртуальный DNS недоступен."),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsClientNetwork {
    address: HostIpv4,
    gateway: Option<Ipv4Addr>,
    lease: Option<DhcpAddress>,
}

pub(crate) struct DnsClientContext {
    pub(crate) network: DnsClientNetwork,
    pub(crate) server: Ipv4Addr,
}

// A service worker may complete after the saved topology or live leases/routes
// change. Reject such obsolete results instead of committing stale transfers.
// A lease is never part of the persisted configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ServiceStamp {
    revision: u64,
    wireless_revision: u64,
    transaction: u32,
    dhcp: Option<crate::Tick>,
    rip: (u64, Option<u64>),
    ospf: (bool, Option<crate::Tick>),
    eigrp: (bool, Option<crate::Tick>),
}

/// Completed results and admitted lessons have narrower dependencies
/// than pending workers. Advance on every relevant edit (including undo)
/// so reverting a policy cannot resurrect a previously revoked session.
#[derive(Default)]
pub(crate) struct ServiceVersions {
    ftp: u64,
    console: u64,
    pub(crate) rip_reset: u64,
}

impl Workspace {
    pub(crate) fn reconcile_service_versions(
        &mut self,
        previous: &netlab_topology::Project,
        service_only: bool,
    ) {
        let current = &self.topology;
        if !service_only
            || current
                .nodes()
                .any(|(id, _)| previous.ftp_config(id, false) != current.ftp_config(id, false))
        {
            self.service_versions.ftp = self.service_versions.ftp.wrapping_add(1);
        }
        if !service_only
            || current.nodes().any(|(id, _)| {
                previous.aaa_config(id, false) != current.aaa_config(id, false)
                    || previous.remote_console(id, false) != current.remote_console(id, false)
            })
        {
            self.service_versions.console = self.service_versions.console.wrapping_add(1);
            self.remote_console = Default::default();
        }
    }

    pub(crate) fn ftp_result_stamp(&self) -> ServiceStamp {
        ServiceStamp {
            revision: self.service_versions.ftp,
            ..self.service_stamp()
        }
    }

    pub(crate) fn console_stamp(&self) -> ServiceStamp {
        ServiceStamp {
            revision: self.service_versions.console,
            ..self.service_stamp()
        }
    }

    pub(crate) fn service_stamp(&self) -> ServiceStamp {
        use netlab_device_cli::{EigrpView, OspfView};
        ServiceStamp {
            revision: self.revision,
            wireless_revision: self.wireless.revision(),
            transaction: self.transaction,
            dhcp: self
                .dhcp
                .as_ref()
                .filter(|(revision, _)| *revision == self.revision)
                .map(|(_, runtime)| runtime.time()),
            rip: (
                self.service_versions.rip_reset,
                self.rip.as_ref().map(|runtime| runtime.route_revision()),
            ),
            ospf: match self
                .ospf
                .view(netlab_topology::ospf::Version::V2, self.revision)
            {
                OspfView::Idle => (false, None),
                OspfView::Advancing => (true, None),
                OspfView::Ready(session) => (false, Some(session.now())),
            },
            eigrp: match self.eigrp.view(self.revision) {
                EigrpView::Idle => (false, None),
                EigrpView::Advancing => (true, None),
                EigrpView::Ready(session) => (false, Some(session.now())),
            },
        }
    }

    pub(crate) fn service_host_ipv4(&self, id: NodeId) -> Option<HostIpv4> {
        if self.topology.dhcp_client(id, false) {
            let lease = self.dhcp_address(id)?;
            HostIpv4::new(lease.lease.address, lease.prefix).ok()
        } else {
            self.topology.host_ipv4(id, false).or_else(|| {
                self.wireless.access_point(&self.topology, id)?;
                let cfg = self.topology.wireless(id, false)?.ipv4?;
                HostIpv4::new(cfg.address(), cfg.prefix()).ok()
            })
        }
    }

    /// Read-only service forwarding snapshot. Existing bounded TCP/UDP
    /// exchanges consume a Project, so represent only eligible learned IPv4
    /// routes in its disposable route tables. Never publish this clone.
    pub(crate) fn service_project(&self) -> netlab_topology::Project {
        use netlab_device_cli::{EigrpView, OspfView};
        use netlab_packet_core::ospf::NetworkPrefix;
        use netlab_topology::routing::{Network, Static, resolve_next_hop};
        use std::{collections::BTreeMap, net::IpAddr};
        let mut project = self.bridged_project();
        let ospf = self
            .ospf
            .view(netlab_topology::ospf::Version::V2, self.revision);
        let eigrp = self.eigrp.view(self.revision);
        for (node, device) in self.topology.nodes() {
            if device.profile != Profile::Router {
                continue;
            }
            let links = self.topology.active_routed_links(node);
            let mut routes = BTreeMap::<Network, Static>::new();
            let mut consider = |destination: Network, interface: Endpoint, next_hop: Ipv4Addr| {
                // Ensure the static-table representation selects exactly the
                // learned outgoing interface, including unusual overlapping
                // address plans. Do not invent an alternative next hop.
                if resolve_next_hop(&links, next_hop) == Some(interface) {
                    routes.insert(
                        destination,
                        Static {
                            destination,
                            next_hop,
                        },
                    );
                }
            };
            if let Some(session) = &self.rip {
                for (network, route) in session.routes(node) {
                    if route.metric < netlab_packet_core::rip::UNREACHABLE {
                        consider(network, route.learned_from.via, route.next_hop);
                    }
                }
            }
            if let OspfView::Ready(session) = ospf {
                for route in session.routes(node) {
                    if let (NetworkPrefix::V4(network), IpAddr::V4(next_hop)) =
                        (route.prefix, route.next_hop)
                    {
                        consider(network, route.interface, next_hop);
                    }
                }
            }
            if let EigrpView::Ready(session) = eigrp {
                for route in session.routes(node) {
                    consider(route.network, route.interface, route.next_hop);
                }
            }
            // Preserve valid configured routes over any learned route with
            // the same prefix; EIGRP > OSPF > RIP matches ICMP's ranking.
            if let Some(table) = self.topology.static_routes(node, false) {
                for existing in table.iter() {
                    if resolve_next_hop(&links, existing.next_hop).is_some() {
                        routes.remove(&existing.destination);
                    }
                }
            }
            if !routes.is_empty() {
                let mut table = project
                    .static_routes(node, false)
                    .cloned()
                    .unwrap_or_default();
                for route in routes.into_values() {
                    let _ = table.put(route);
                }
                let _ = project.set_running_static_routes(node, table);
            }
        }
        project
    }
}

impl Workspace {
    pub(crate) fn reconcile_phone_leases(&mut self) {
        let session = self
            .dhcp
            .as_ref()
            .filter(|(rev, _)| *rev == self.revision)
            .map(|(_, runtime)| runtime);
        if let Some(voice) = &mut self.voice {
            voice.reconcile_provisioning(session);
        }
    }

    pub(crate) fn lease_hints(&self) -> netlab_topology::lease_hints::LeaseHints {
        let ipv4 = self
            .dhcp
            .as_ref()
            .filter(|(rev, _)| *rev == self.revision)
            .map_or_else(Vec::new, |(_, rt)| rt.lease_hints());
        let ipv6 = self.dhcpv6_leases.lease_hints(self.ipv6_host.now());
        netlab_topology::lease_hints::LeaseHints { ipv4, ipv6 }
    }

    /// Restore saved dynamic address preferences through actual packet
    /// exchanges. Old CNL files did not contain preferences; for those only,
    /// run a normal first acquisition on configured, connected DHCP clients.
    pub(crate) fn restore_lease_hints(
        &mut self,
        hints: Option<&netlab_topology::lease_hints::LeaseHints>,
    ) {
        if self.topology.nodes().count() <= MAX_INTERACTIVE_NODES
            && let Ok(mut runtime) = self.dhcp_runtime()
        {
            if let Some(hints) = hints {
                for &hint in &hints.ipv4 {
                    self.transaction = self.transaction.wrapping_add(1);
                    let _ = runtime.reacquire_hint(hint, self.transaction);
                }
            } else {
                let clients: Vec<_> = self
                    .topology
                    .nodes()
                    .filter_map(|(node, _)| {
                        let endpoint = Endpoint { node, port: 0 };
                        (self.topology.dhcp_client(node, false)
                            && self.topology.link_state(endpoint)
                                == Some(netlab_topology::LinkState::Up))
                        .then_some(endpoint)
                    })
                    .collect();
                for client in clients {
                    self.transaction = self.transaction.wrapping_add(1);
                    let _ = runtime.acquire(client, self.transaction);
                }
            }
            if !runtime.lease_hints().is_empty() {
                self.dhcp = Some((self.revision, runtime));
            }
        }
        if let Some(hints) = hints {
            self.dhcpv6_leases
                .restore_hints(&self.topology, &hints.ipv6, &mut self.ipv6_host);
        }
        self.reconcile_phone_leases();
    }

    pub(crate) fn dhcp_address(&self, id: NodeId) -> Option<DhcpAddress> {
        let (revision, runtime) = self.dhcp.as_ref()?;
        (*revision == self.revision).then(|| runtime.address(Endpoint { node: id, port: 0 }))?
    }

    pub(crate) fn lookup_dns(
        &self,
        id: NodeId,
        name: &DnsName,
    ) -> Result<dns::Outcome, dns::Error> {
        self.lookup_dns_a(id, name).map(|report| report.outcome)
    }

    pub(crate) fn lookup_dns_a(
        &self,
        id: NodeId,
        name: &DnsName,
    ) -> Result<dns::Report, dns::Error> {
        self.query_virtual_dns(id, None, |project, hosts, client, server| {
            dns::query_project(project, hosts, client, server, name, 1)
        })
        .map_err(|why| match why {
            DnsQueryProblem::NoIpv4 => dns::Error::NoLease,
            DnsQueryProblem::NoServerOption => dns::Error::NoDnsOption,
            DnsQueryProblem::UnknownServer => dns::Error::UnknownDnsServer,
            _ => dns::Error::InvalidEndpoints,
        })
    }

    pub(crate) fn lookup_dns_aaaa(
        &self,
        id: NodeId,
        name: &DnsName,
        explicit_server: Option<Ipv4Addr>,
    ) -> Result<dns::Report<Vec<dns::RecordV6>>, DnsQueryProblem> {
        self.query_virtual_dns(id, explicit_server, |project, hosts, client, server| {
            dns::query_ipv6_project(project, hosts, client, server, name, 1)
        })
    }

    pub(crate) fn lookup_dns_cname(
        &self,
        id: NodeId,
        name: &DnsName,
        explicit_server: Option<Ipv4Addr>,
    ) -> Result<dns::CnameReport, DnsQueryProblem> {
        self.query_virtual_dns(id, explicit_server, |project, hosts, client, server| {
            dns::query_cname_project(project, hosts, client, server, name, 1)
        })
    }

    pub(crate) fn lookup_dns_extra(
        &self,
        id: NodeId,
        name: &DnsName,
        explicit_server: Option<Ipv4Addr>,
        kind: dns::ExtraKind,
    ) -> Result<dns::ExtraReport, DnsQueryProblem> {
        self.query_virtual_dns(id, explicit_server, |project, hosts, client, server| {
            dns::query_extra_project(project, hosts, client, server, name, 1, kind)
        })
    }

    pub(crate) fn dns_client_context(
        &self,
        id: NodeId,
        explicit_server: Option<Ipv4Addr>,
    ) -> Result<DnsClientContext, DnsQueryProblem> {
        if self
            .topology
            .nodes()
            .take(MAX_INTERACTIVE_NODES + 1)
            .count()
            > MAX_INTERACTIVE_NODES
        {
            return Err(DnsQueryProblem::TooLarge);
        }
        let lease = self
            .topology
            .dhcp_client(id, false)
            .then(|| self.dhcp_address(id))
            .flatten();
        let (address, gateway) = if self.topology.dhcp_client(id, false) {
            let lease = lease.ok_or(DnsQueryProblem::NoIpv4)?;
            (
                HostIpv4::new(lease.lease.address, lease.prefix)
                    .map_err(|_| DnsQueryProblem::Unavailable)?,
                lease.router,
            )
        } else {
            (
                self.service_host_ipv4(id).ok_or(DnsQueryProblem::NoIpv4)?,
                self.topology.host_gateway(id, false),
            )
        };
        let server = explicit_server
            .or_else(|| lease.and_then(|lease| lease.dns))
            .or_else(|| self.topology.host_dns(id, false))
            .ok_or(DnsQueryProblem::NoServerOption)?;
        Ok(DnsClientContext {
            network: DnsClientNetwork {
                address,
                gateway,
                lease,
            },
            server,
        })
    }

    fn query_virtual_dns<O>(
        &self,
        id: NodeId,
        explicit_server: Option<Ipv4Addr>,
        query: impl FnOnce(
            &netlab_topology::Project,
            &[netlab_packet_core::Host],
            UdpBinding,
            Ipv4Addr,
        ) -> Result<dns::ExchangeReport<O>, dns::Error>,
    ) -> Result<dns::ExchangeReport<O>, DnsQueryProblem> {
        use netlab_packet_core::Host;
        let client = self.dns_client_context(id, explicit_server)?;
        // All virtual service clients share the same read-only network snapshot.
        let project = self.service_project();
        let hosts: Vec<_> = project
            .nodes()
            .filter_map(|(node, _)| {
                let ip = project.host_ipv4(node, false)?;
                Some(Host {
                    port: Endpoint { node, port: 0 },
                    address: ip.address(),
                    prefix: ip.prefix(),
                })
            })
            .collect();
        query(
            &project,
            &hosts,
            UdpBinding {
                host: Endpoint { node: id, port: 0 },
                port: NonZeroU16::new(53000).unwrap(),
            },
            client.server,
        )
        .map_err(|reason| match reason {
            dns::Error::UnknownDnsServer => DnsQueryProblem::UnknownServer,
            _ => DnsQueryProblem::Unavailable,
        })
    }

    fn set_dns(&mut self, id: NodeId, config: DnsConfig) -> bool {
        let previous = self.topology.clone();
        if self
            .gui_console()
            .cli_set_running_dns_config(id, Some(config.clone()))
            .is_err()
        {
            return false;
        }
        if previous != self.topology {
            self.record_history(previous);
            if let Some((revision, runtime)) = &mut self.dhcp {
                if runtime.refresh_dns_config(id, Some(config)).is_ok() {
                    *revision = self.revision;
                } else {
                    self.dhcp = None;
                }
            }
        }
        true
    }

    pub(crate) fn auto_ipv4(&mut self, id: NodeId, enabled: bool) -> bool {
        let previous = self.topology.clone();
        if self
            .gui_console()
            .cli_set_running_dhcp_client(id, enabled)
            .is_err()
        {
            return false;
        }
        self.record_if_changed(previous);
        true
    }

    pub(crate) fn acquire_ipv4(&mut self, id: NodeId) -> Result<DhcpReport, DhcpProblem> {
        self.request_ipv4(id, false)
    }

    pub(crate) fn renew_ipv4(&mut self, id: NodeId) -> Result<DhcpReport, DhcpProblem> {
        self.request_ipv4(id, true)
    }

    pub(crate) fn release_ipv4(&mut self, id: NodeId) -> Result<bool, DhcpProblem> {
        if self.dhcp_address(id).is_none() {
            return Err(DhcpProblem::NoLease);
        }
        let (_, runtime) = self.dhcp.as_mut().ok_or(DhcpProblem::NoLease)?;
        self.transaction = self.transaction.wrapping_add(1);
        let result = runtime
            .release(Endpoint { node: id, port: 0 }, self.transaction)
            .map(|report| report.released)
            .map_err(|_| DhcpProblem::InvalidService);
        self.reconcile_phone_leases();
        self.update_lease_dirty();
        result
    }

    fn request_ipv4(&mut self, id: NodeId, renew: bool) -> Result<DhcpReport, DhcpProblem> {
        if self.topology.nodes().count() > MAX_INTERACTIVE_NODES {
            return Err(DhcpProblem::TooLarge);
        }
        if self
            .dhcp
            .as_ref()
            .is_none_or(|(revision, _)| *revision != self.revision)
        {
            if let Some(voice) = &mut self.voice {
                voice.reconcile_provisioning(None);
            }
            self.dhcp = Some((self.revision, self.dhcp_runtime()?));
        }
        let (_, runtime) = self.dhcp.as_mut().ok_or(DhcpProblem::InvalidService)?;
        let client = Endpoint { node: id, port: 0 };
        let renewing = renew && runtime.address(client).is_some();
        self.transaction = self.transaction.wrapping_add(1);
        let result = runtime
            .request_with_retry(client, self.transaction, renew)
            .map_err(|_| DhcpProblem::InvalidService);
        self.reconcile_phone_leases();
        self.update_lease_dirty();
        let report = result?;
        if report.address.is_none() {
            let cause = report
                .trace
                .iter()
                .rev()
                .find_map(|entry| match entry.action {
                    Action::Dropped { reason, .. } if reason != Drop::NoDhcpDelivery => {
                        Some(reason)
                    }
                    _ => None,
                })
                .unwrap_or(Drop::NoDhcpDelivery);
            return Err(if renewing {
                DhcpProblem::RenewalNotDelivered(cause)
            } else {
                DhcpProblem::NotDelivered(cause)
            });
        }
        Ok(report)
    }

    /// Packet/diagnostic snapshot; never changes the saved configuration.
    pub(crate) fn leased_project(&self) -> netlab_topology::Project {
        let mut project = self
            .dhcp
            .as_ref()
            .filter(|(revision, _)| *revision == self.revision)
            .map_or_else(
                || self.topology.clone(),
                |(_, runtime)| runtime.project_for_probes(&self.topology),
            );
        // AP radio links exist only in the packet snapshot, not saved topology;
        // the runtime's normal link identity check therefore cannot overlay
        // these specific leases on the editable graph.
        for (client, _) in self.topology.nodes() {
            if self
                .wireless
                .access_point(&self.topology, client)
                .is_some_and(|ap| {
                    self.topology.node(ap).is_some_and(|n| {
                        n.model == Some(netlab_topology::EquipmentModel::WirelessAccessPoint)
                    })
                })
                && let Some(lease) = self.dhcp_address(client)
                && let Ok(ip) = netlab_topology::HostIpv4::new(lease.lease.address, lease.prefix)
                && project.set_running_host_ipv4(client, Some(ip)).is_ok()
            {
                let _ = project.set_running_host_gateway(client, lease.router);
            }
        }
        project
    }

    pub(crate) fn bridged_project(&self) -> netlab_topology::Project {
        let project = self.leased_project();
        self.wireless.bridge_snapshot(&project).unwrap_or(project)
    }

    pub(crate) fn refresh_dhcp_runtime(&mut self) {
        if let Some((_, previous)) = self.dhcp.take()
            && let Ok(mut current) = self.dhcp_runtime()
            && current.inherit_leases(&previous).is_ok()
        {
            self.dhcp = Some((self.revision, current));
        }
        self.reconcile_phone_leases();
    }

    fn dhcp_runtime(&self) -> Result<DhcpSession<'static>, DhcpProblem> {
        let projected = self
            .wireless
            .bridge_snapshot(&self.topology)
            .map_err(|_| DhcpProblem::InvalidService)?;
        let project = &projected;
        let endpoints = || {
            project.nodes().flat_map(|(node, device)| {
                device
                    .ports()
                    .iter()
                    .map(move |(port, _)| Endpoint { node, port })
            })
        };
        let mut scopes = Vec::new();
        let mut invalid_relay = false;
        let mut invalid_service = false;
        for ingress in endpoints() {
            let Some(config) = project.dhcp_relay(ingress, false) else {
                continue;
            };
            let island = project.data_island(ingress.node);
            let mut servers = endpoints().filter(|&end| {
                island.contains(&end.node)
                    && project.interface_ipv4(end, false).map(|ip| ip.address())
                        == Some(config.server())
            });
            let Some(server) = servers.next() else {
                invalid_relay = true;
                continue;
            };
            if servers.next().is_some() {
                invalid_relay = true;
                continue;
            }
            match DhcpSession::configured_relay_snapshot(project.clone(), ingress, server) {
                Ok(session) => scopes.push(session),
                Err(_) => invalid_relay = true,
            }
        }
        for end in endpoints().filter(|&end| project.effective_dhcp_pool(end, false).is_some()) {
            match DhcpSession::configured_snapshot(project.clone(), end) {
                Ok(session) => scopes.push(session),
                Err(_) => invalid_service = true,
            }
        }
        DhcpSession::combine(scopes).ok_or(if invalid_relay {
            DhcpProblem::InvalidRelay
        } else if invalid_service {
            DhcpProblem::InvalidService
        } else {
            DhcpProblem::NoService
        })
    }
}

#[derive(Default, Eq, PartialEq)]
enum ServerTab {
    #[default]
    Dhcp,
    Dns,
    Http,
    Tftp,
    Ftp,
    Ntp,
    Syslog,
    Mail,
    Snmp,
    Aaa,
    Files,
}

#[derive(Default)]
struct Dhcpv6DnsDraft {
    source: Option<DhcpDns>,
    enabled: bool,
    resolvers: String,
}

impl Dhcpv6DnsDraft {
    fn load(&mut self, source: Option<DhcpDns>) {
        self.enabled = source.is_some();
        self.resolvers = source
            .as_ref()
            .map(|config| {
                config
                    .resolvers()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        self.source = source;
    }

    fn parsed(&self) -> Result<Option<DhcpDns>, ()> {
        if !self.enabled {
            return Ok(None);
        }
        let resolvers = self
            .resolvers
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|value| !value.is_empty())
            .take(DhcpDns::MAX_RESOLVERS + 1)
            .map(str::parse::<Ipv6Addr>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ())?;
        DhcpDns::new(resolvers).map(Some).map_err(|_| ())
    }

    fn apply(&mut self, workspace: &mut Workspace, end: Endpoint) -> bool {
        let Ok(next) = self.parsed() else {
            return false;
        };
        if next == self.source {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_dhcpv6_dns(end, next.clone())
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(next);
        true
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        end: Endpoint,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let current = workspace.topology.dhcpv6_dns(end, false);
        if self.source.as_ref() != current {
            self.load(current.cloned());
        }
        ui.push_id(("dhcpv6-dns", end.node.get(), end.port), |ui| {
            ui.collapsing(tr("DHCPv6 · DNS only", "DHCPv6 · только DNS"), |ui| {
                ui.label(tr(
                    "The server needs an IPv6 link-local address on this port. Clients keep their own IPv6 address and gateway.",
                    "Серверу нужен локальный IPv6-адрес (link-local) на этом порту. Адрес и шлюз клиентов не меняются.",
                ));
                ui.checkbox(&mut self.enabled, tr("Send IPv6 DNS servers", "Передавать адреса DNS по IPv6"));
                let field_label = tr("DNS server addresses", "Адреса DNS-серверов");
                if self.enabled {
                    let caption = ui.label(field_label);
                    ui.add(egui::TextEdit::singleline(&mut self.resolvers)
                        .char_limit(192)
                        .desired_width(220.0)
                        .hint_text("2001:db8::53, 2001:db8::54"))
                        .labelled_by(caption.id);
                }
                let parsed = self.parsed();
                if parsed.is_err() {
                    ui.colored_label(ui.visuals().error_fg_color, tr(
                        "Enter 1–4 different unicast IPv6 addresses, separated by commas or spaces.",
                        "Введите от 1 до 4 разных одноадресных IPv6-адресов через запятую или пробел.",
                    ));
                }
                ui.horizontal_wrapped(|ui| {
                    let changed = parsed.as_ref().is_ok_and(|value| *value != self.source);
                    if ui.add_enabled(changed, egui::Button::new(tr("Apply", "Применить"))).clicked() {
                        self.apply(workspace, end);
                    }
                    if ui.add_enabled(changed || parsed.is_err(), egui::Button::new(tr("Discard", "Отменить правки"))).clicked() {
                        self.load(self.source.clone());
                    }
                });
            });
        });
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DhcpPoolFormError {
    Changed,
    InvalidPool,
    InvalidReservation,
    InvalidTftpServer,
}

impl DhcpPoolFormError {
    fn message(self, locale: Locale) -> &'static str {
        match self {
            Self::Changed => label(
                locale,
                "The DHCP pool changed. Review it and try again.",
                "Пул DHCP изменился. Проверьте его и повторите.",
            ),
            Self::InvalidPool => label(
                locale,
                "Invalid pool. Configure the server IPv4 and use a range inside that subnet.",
                "Пул не принят. Настройте IPv4 сервера и укажите диапазон в той же подсети.",
            ),
            Self::InvalidTftpServer => label(
                locale,
                "Enter a unicast IPv4 address for the virtual TFTP server.",
                "Введите IPv4-адрес виртуального TFTP-сервера.",
            ),
            Self::InvalidReservation => label(
                locale,
                "This change would make a reserved address unavailable. Adjust the range, exclusions, gateway or DNS.",
                "Изменение заблокирует зарезервированный адрес. Проверьте диапазон, исключения, шлюз и DNS.",
            ),
        }
    }
}

#[derive(Default)]
pub(crate) struct ServerDesktop {
    ipv4: ConfigDraft,
    gateway: ConfigDraft,
    host_dns: ConfigDraft,
    ipv6: crate::pc::Ipv6Draft,
    dhcpv6_dns: Dhcpv6DnsDraft,
    dhcpv6_pool: crate::dhcpv6_pool_ui::PoolDraft,
    source: Option<DhcpPool>,
    start: String,
    prefix: String,
    slots: String,
    router: String,
    dns: String,
    tftp_server: String,
    exclusions: String,
    pool_error: Option<DhcpPoolFormError>,
    reservations: dhcp_reservation::Editor,
    confirm_disable_pool: Option<u64>,
    tab: ServerTab,
    site: crate::web::SiteEditor,
    tftp: crate::tftp_ui::ServerEditor,
    ftp: crate::ftp_server_ui::Editor,
    ntp: ntp_server::Editor,
    snmp: snmp_server::Editor,
    aaa: aaa_server::Editor,
    files: crate::device_files_ui::Editor,
    syslog: syslog_server::Editor,
    mail: crate::mail_server_ui::Editor,
    dns_view: DnsView,
    dns_aliases: dns_alias::Editor,
    dns_extra: dns_extra::Editor,
    dns_ipv6: dns_v6::Editor,
    dns_name: String,
    dns_address: String,
    dns_ttl: String,
    dns_error: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum DnsView {
    #[default]
    A,
    Aaaa,
    Cname,
    Extra,
}

impl ServerDesktop {
    pub(super) fn show_network(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        ui.heading(label(locale, "IP Configuration", "Настройка IP"));
        crate::pc::show_ip_config(ui, workspace, id, &mut self.ipv4, &mut self.gateway, locale);
        crate::pc::show_dns_config(ui, workspace, id, &mut self.host_dns, locale);
        self.ipv6.show(ui, workspace, id, locale);
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        debug_assert!(
            workspace
                .topology
                .node(id)
                .is_some_and(|node| node.profile == Profile::Server)
        );
        let end = Endpoint { node: id, port: 0 };
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.tab, ServerTab::Dhcp, "DHCP");
            ui.selectable_value(&mut self.tab, ServerTab::Dns, "DNS");
            ui.selectable_value(&mut self.tab, ServerTab::Http, "HTTP");
            ui.selectable_value(&mut self.tab, ServerTab::Tftp, "TFTP");
            ui.selectable_value(&mut self.tab, ServerTab::Ftp, "FTP");
            ui.selectable_value(&mut self.tab, ServerTab::Ntp, "NTP");
            ui.selectable_value(&mut self.tab, ServerTab::Syslog, "Syslog");
            ui.selectable_value(&mut self.tab, ServerTab::Snmp, "SNMP");
            ui.selectable_value(&mut self.tab, ServerTab::Aaa, "AAA");
            ui.selectable_value(&mut self.tab, ServerTab::Mail, tr("Mail", "Почта"));
            ui.selectable_value(&mut self.tab, ServerTab::Files, tr("Files", "Файлы"));
        });
        if self.tab == ServerTab::Files {
            egui::ScrollArea::vertical()
                .id_salt(("server-device-files", id.get()))
                .show(ui, |ui| self.files.show(ui, workspace, id, locale));
            return;
        }
        if self.tab == ServerTab::Aaa {
            self.aaa.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Snmp {
            self.snmp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Mail {
            self.mail.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Syslog {
            self.syslog.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Ntp {
            self.ntp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Ftp {
            self.ftp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Tftp {
            self.tftp.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Http {
            self.site.show(ui, workspace, id, locale);
            return;
        }
        if self.tab == ServerTab::Dns {
            self.show_dns(ui, workspace, id, locale);
            return;
        }
        self.dhcpv6_dns.show(ui, workspace, end, locale);
        self.dhcpv6_pool.show(ui, workspace, end, locale);
        ui.separator();
        let current = workspace.topology.dhcp_pool(end, false);
        if self.source.as_ref() != current {
            self.load(current.cloned());
        }
        ui.heading(tr("DHCP service", "Служба DHCP"));
        ui.label(if current.is_some() {
            tr("Service configured", "Служба настроена")
        } else {
            tr("Service disabled", "Служба выключена")
        });
        let narrow = ui.available_width() < 410.0;
        let fields = [
            (tr("Start address", "Начальный адрес"), &mut self.start, 15),
            (
                tr("Subnet prefix (e.g. 24)", "Префикс подсети (например, 24)"),
                &mut self.prefix,
                2,
            ),
            (tr("Maximum users", "Максимум клиентов"), &mut self.slots, 4),
            (
                tr("Router (optional)", "Шлюз (необязательно)"),
                &mut self.router,
                15,
            ),
            (
                tr("DNS (optional)", "DNS (необязательно)"),
                &mut self.dns,
                15,
            ),
            (
                tr("TFTP server (option 150)", "Сервер TFTP (опция 150)"),
                &mut self.tftp_server,
                15,
            ),
            (
                tr("Excluded ranges (optional)", "Исключённые диапазоны"),
                &mut self.exclusions,
                1024,
            ),
        ];
        let mut row = |ui: &mut egui::Ui, (name, value, limit): (&str, &mut String, usize)| {
            let caption = ui.label(name);
            let width = if narrow {
                ui.available_width().min(240.0)
            } else {
                196.0
            };
            if ui
                .add(
                    egui::TextEdit::singleline(value)
                        .desired_width(width)
                        .char_limit(limit),
                )
                .labelled_by(caption.id)
                .changed()
            {
                self.pool_error = None;
            }
        };
        if narrow {
            for field in fields {
                row(ui, field);
            }
        } else {
            egui::Grid::new(("dhcp-settings", id.get(), matches!(locale, Locale::Ru)))
                .num_columns(2)
                .min_col_width(168.0)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    for field in fields {
                        row(ui, field);
                        ui.end_row();
                    }
                });
        }
        if let Some((requested, effective)) = self.pool_slots()
            && requested != effective
        {
            ui.label(format!(
                "{}: {effective}",
                tr(
                    "Subnet broadcast excluded; usable slots",
                    "Broadcast исключён; доступных адресов"
                )
            ));
        }
        ui.weak(tr(
            "Separate excluded addresses or IP-IP ranges with commas.",
            "Исключения: отдельные адреса или диапазоны IP-IP через запятую.",
        ));
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr("Enable / apply pool", "Включить / применить пул"))
                .clicked()
            {
                self.pool_error = self.apply_pool(workspace, end).err();
                if self.pool_error.is_none() {
                    self.load(workspace.topology.dhcp_pool(end, false).cloned());
                }
            }
            if ui
                .add_enabled(
                    self.source.is_some(),
                    egui::Button::new(tr("Disable DHCP", "Выключить DHCP")),
                )
                .clicked()
            {
                if self
                    .source
                    .as_ref()
                    .is_some_and(|pool| !pool.reservations().is_empty())
                {
                    self.confirm_disable_pool = Some(workspace.revision);
                } else {
                    Self::remove_pool(workspace, end);
                }
            }
        });
        if let Some(revision) = self.confirm_disable_pool {
            if revision != workspace.revision {
                self.confirm_disable_pool = None;
            } else {
                ui.label(tr(
                    "Disabling DHCP removes this running pool and its reservations.",
                    "Отключение DHCP удалит текущий пул и его резервы.",
                ));
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(tr("Disable and remove", "Отключить и удалить"))
                        .clicked()
                    {
                        Self::remove_pool(workspace, end);
                        self.confirm_disable_pool = None;
                    }
                    if ui.button(tr("Cancel", "Отмена")).clicked() {
                        self.confirm_disable_pool = None;
                    }
                });
            }
        }
        if let Some(error) = self.pool_error {
            ui.colored_label(ui.visuals().error_fg_color, error.message(locale));
        }
        self.reservations.show(ui, workspace, end, locale);
    }

    fn show_dns(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        id: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let mut config = workspace
            .topology
            .dns_config(id, false)
            .cloned()
            .unwrap_or_default();
        let server_configured = workspace.topology.host_ipv4(id, false).is_some();
        let mut enabled = config.enabled;
        if ui
            .add_enabled(
                server_configured || enabled,
                egui::Checkbox::new(&mut enabled, tr("Enable DNS", "Включить DNS")),
            )
            .changed()
        {
            config.enabled = enabled;
            self.dns_error = !workspace.set_dns(id, config.clone());
        }
        if !server_configured {
            ui.weak(tr(
                "Set the server IPv4 before enabling DNS.",
                "Настройте IPv4 сервера перед включением DNS.",
            ));
        }
        ui.weak(tr(
            "These names are available only in the virtual network.",
            "Эти имена доступны только в виртуальной сети.",
        ));
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.dns_view, DnsView::A, "A · IPv4");
            ui.selectable_value(&mut self.dns_view, DnsView::Aaaa, "AAAA · IPv6");
            ui.selectable_value(&mut self.dns_view, DnsView::Cname, "CNAME");
            ui.selectable_value(
                &mut self.dns_view,
                DnsView::Extra,
                tr("Other records", "Другие записи"),
            );
        });
        ui.separator();
        match self.dns_view {
            DnsView::A => {}
            DnsView::Aaaa => return self.dns_ipv6.show(ui, workspace, id, locale),
            DnsView::Cname => return self.dns_aliases.show(ui, workspace, id, locale),
            DnsView::Extra => return self.dns_extra.show(ui, workspace, id, locale),
        }
        for (name, value, limit) in [
            (tr("Hostname", "Имя узла"), &mut self.dns_name, 254),
            ("IPv4", &mut self.dns_address, 15),
            (
                tr(
                    "TTL in seconds (default: 60)",
                    "TTL в секундах (по умолчанию: 60)",
                ),
                &mut self.dns_ttl,
                10,
            ),
        ] {
            let caption = ui.label(name);
            if ui
                .add(
                    egui::TextEdit::singleline(value)
                        .desired_width(ui.available_width())
                        .char_limit(limit),
                )
                .labelled_by(caption.id)
                .changed()
            {
                self.dns_error = false;
            }
        }
        if ui
            .button(tr("Save A record", "Сохранить запись A"))
            .clicked()
        {
            self.dns_error = !self.dns_input().is_some_and(|(name, record)| {
                config.zone.put(name, record) && workspace.set_dns(id, config.clone())
            });
        }
        if self.dns_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr(
                    "Record not saved. Check the hostname, IPv4, TTL and 256-record limit.",
                    "Запись не сохранена. Проверьте имя, IPv4, TTL и предел в 256 записей.",
                ),
            );
        }
        if config.zone.iter().next().is_none() {
            ui.weak(tr("No records yet.", "Записей пока нет."));
        }
        let mut remove = None;
        for (name, record) in config.zone.iter() {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "{} · A · {} · TTL {}",
                    name.as_str(),
                    record.address,
                    record.ttl
                ));
                if ui.small_button(tr("Edit", "Изменить")).clicked() {
                    self.dns_name = name.as_str().into();
                    self.dns_address = record.address.to_string();
                    self.dns_ttl = record.ttl.to_string();
                    self.dns_error = false;
                }
                if ui.small_button(tr("Remove", "Удалить")).clicked() {
                    remove = Some(name.clone());
                }
            });
        }
        if let Some(name) = remove {
            config.zone.remove(&name);
            self.dns_error = !workspace.set_dns(id, config);
        }
    }

    fn dns_input(&self) -> Option<(DnsName, DnsRecord)> {
        let name = DnsName::parse(self.dns_name.trim())?;
        let address = self.dns_address.trim().parse().ok()?;
        let ttl = if self.dns_ttl.trim().is_empty() {
            60
        } else {
            self.dns_ttl.trim().parse().ok()?
        };
        Some((name, DnsRecord { address, ttl }))
    }

    fn load(&mut self, pool: Option<DhcpPool>) {
        if let Some(pool) = &pool {
            self.start = pool.start().to_string();
            self.prefix = pool.prefix().to_string();
            self.slots = pool.slots().to_string();
            self.router = pool.gateway().map_or_else(String::new, |ip| ip.to_string());
            self.dns = pool.dns().map_or_else(String::new, |ip| ip.to_string());
            self.tftp_server = pool
                .tftp_server()
                .map_or_else(String::new, |ip| ip.to_string());
            self.exclusions = pool
                .exclusions()
                .map(|range| {
                    if range.start() == range.end() {
                        range.start().to_string()
                    } else {
                        format!("{}-{}", range.start(), range.end())
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
        } else {
            self.tftp_server.clear();
        }
        self.source = pool;
        self.pool_error = None;
    }

    fn remove_pool(workspace: &mut Workspace, end: Endpoint) {
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_dhcp_pool(end, None)
            .is_ok()
        {
            workspace.record_if_changed(previous);
        }
    }

    fn apply_pool(
        &self,
        workspace: &mut Workspace,
        end: Endpoint,
    ) -> Result<(), DhcpPoolFormError> {
        use DhcpPoolFormError::{Changed, InvalidPool};
        if workspace.topology.dhcp_pool(end, false) != self.source.as_ref() {
            return Err(Changed);
        }
        let pool = self.parse()?;
        let server = workspace
            .topology
            .host_ipv4(end.node, false)
            .ok_or(InvalidPool)?;
        if !pool.matches_interface(server.address(), server.prefix()) {
            return Err(InvalidPool);
        }
        let previous = workspace.topology.clone();
        workspace
            .gui_console()
            .cli_set_running_dhcp_pool(end, Some(pool))
            .map_err(|_| InvalidPool)?;
        workspace.record_if_changed(previous);
        Ok(())
    }

    /// Cisco-style maximum-users input sometimes includes the final subnet
    /// broadcast position. Exclude exactly that one invalid address; reject
    /// ranges that cross the subnet, or start on network/broadcast.
    fn pool_slots(&self) -> Option<(u32, u32)> {
        let start = u32::from(self.start.trim().parse::<Ipv4Addr>().ok()?);
        let prefix: u8 = self.prefix.trim().parse().ok()?;
        let requested: u32 = self.slots.trim().parse().ok()?;
        if !(1..=30).contains(&prefix) || requested == 0 {
            return None;
        }
        let mask = u32::MAX << (32 - prefix);
        let network = start & mask;
        let broadcast = network | !mask;
        let last = start.checked_add(requested - 1)?;
        if start <= network || start >= broadcast || last > broadcast {
            return None;
        }
        let effective = if last == broadcast {
            requested - 1
        } else {
            requested
        };
        (effective > 0).then_some((requested, effective))
    }

    fn parse(&self) -> Result<DhcpPool, DhcpPoolFormError> {
        use DhcpPoolFormError::{InvalidPool, InvalidReservation};
        fn ip(text: &str) -> Result<Ipv4Addr, DhcpPoolFormError> {
            text.trim().parse().map_err(|_| InvalidPool)
        }
        fn optional(text: &str) -> Result<Option<Ipv4Addr>, DhcpPoolFormError> {
            if text.trim().is_empty() {
                Ok(None)
            } else {
                ip(text).map(Some)
            }
        }
        let mut exclusions = Vec::new();
        if !self.exclusions.trim().is_empty() {
            for entry in self.exclusions.split(',') {
                let (a, b) = entry.split_once('-').unwrap_or((entry, entry));
                exclusions.push(ip(a)?..=ip(b)?);
            }
        }
        DhcpPool::new(
            ip(&self.start)?,
            self.prefix.trim().parse().map_err(|_| InvalidPool)?,
            self.pool_slots().ok_or(InvalidPool)?.1,
            optional(&self.router)?,
            optional(&self.dns)?,
            &exclusions,
        )
        .map_err(|_| InvalidPool)?
        .with_tftp_server(
            optional(&self.tftp_server).map_err(|_| DhcpPoolFormError::InvalidTftpServer)?,
        )
        .map_err(|_| DhcpPoolFormError::InvalidTftpServer)?
        .with_reservations(
            self.source
                .as_ref()
                .map(DhcpPool::reservations)
                .unwrap_or_default(),
        )
        .map_err(|_| InvalidReservation)
    }
}

#[cfg(test)]
#[path = "../examples/support/stage12_relay_lab.rs"]
mod relay_lab;

#[cfg(test)]
mod tests {
    #[test]
    fn dhcpv6_dns_draft_rejects_bad_lists_and_accepts_explicit_off() {
        let mut draft = super::Dhcpv6DnsDraft {
            enabled: true,
            ..Default::default()
        };
        for bad in [
            "",
            "ff02::1",
            "::ffff:192.0.2.1",
            "2001:db8::53, 2001:db8:0::53",
            "2001:db8::1 ::2 2001:db8::2 2001:db8::3 2001:db8::4",
        ] {
            draft.resolvers = bad.into();
            assert!(draft.parsed().is_err(), "{bad}");
        }
        draft.resolvers = "2001:db8::53, 2001:db8::54".into();
        let config = draft.parsed().unwrap().unwrap();
        assert_eq!(config.resolvers().len(), 2);
        draft.load(Some(config.clone()));
        assert_eq!(draft.parsed().unwrap(), Some(config));
        draft.enabled = false;
        assert_eq!(draft.parsed().unwrap(), None);
    }
    use super::*;
    use crate::{Change, Kind};
    use netlab_topology::{HostIpv4, Medium};

    #[test]
    fn bob_lab_maximum_users_excludes_only_subnet_broadcast() {
        let mut form = ServerDesktop {
            start: "192.168.44.6".into(),
            prefix: "24".into(),
            slots: "250".into(),
            router: "192.168.44.5".into(),
            dns: "192.168.44.2".into(),
            ..Default::default()
        };
        assert_eq!(form.pool_slots(), Some((250, 249)));
        let pool = form.parse().unwrap();
        assert_eq!(pool.slots(), 249);
        assert_eq!(pool.offers().last(), Some(Ipv4Addr::new(192, 168, 44, 254)));
        form.slots = "251".into();
        assert!(form.parse().is_err());
        form.start = "192.168.44.255".into();
        form.slots = "1".into();
        assert!(form.parse().is_err());
    }

    #[test]
    fn window_input_preflight_accepts_ranges_and_rejects_bad_tokens() {
        let mut window = ServerDesktop {
            start: "192.168.10.10".into(),
            prefix: "24".into(),
            slots: "5".into(),
            exclusions: "192.168.10.11-192.168.10.12,192.168.10.14".into(),
            ..Default::default()
        };
        let pool = window.parse().unwrap();
        assert_eq!(pool.offers().count(), 2);
        window.exclusions.push_str(",oops");
        assert!(window.parse().is_err());
    }

    #[test]
    fn applying_direct_pool_settings_preserves_reservations_or_rejects_the_change() {
        use netlab_topology::{Applied, Command, DhcpReservation, Position};
        let address = |n| Ipv4Addr::new(192, 0, 2, n);
        let mut ws = Workspace::new();
        let Applied::NodeAdded(id) = ws
            .topology
            .apply(Command::Add {
                profile: Profile::Server,
                name: "DHCP".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("server missing")
        };
        let end = Endpoint { node: id, port: 0 };
        ws.topology
            .set_running_host_ipv4(id, HostIpv4::new(address(2), 24).ok())
            .unwrap();
        let binding = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 14],
            address: address(20),
        };
        let pool = DhcpPool::new(address(19), 24, 10, Some(address(1)), None, &[])
            .unwrap()
            .with_reservations(&[binding])
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(end, Some(pool.clone()))
            .unwrap();
        ws.topology.copy_running_to_startup(id).unwrap();
        let mut form = ServerDesktop::default();
        form.load(Some(pool.clone()));
        form.slots = "9".into();
        form.apply_pool(&mut ws, end).unwrap();
        let live = ws.topology.dhcp_pool(end, false).unwrap().clone();
        assert_eq!(
            form.apply_pool(&mut ws, end),
            Err(DhcpPoolFormError::Changed)
        );
        assert_eq!(live.slots(), 9);
        assert_eq!(live.reservations(), &[binding]);
        assert_eq!(ws.topology.dhcp_pool(end, true), Some(&pool));
        let before = ws.topology.clone();
        let revision = ws.revision;
        for (start, gateway, dns, excluded) in [
            ("192.0.2.21", "192.0.2.1", "", ""),
            ("192.0.2.19", "192.0.2.20", "", ""),
            ("192.0.2.19", "192.0.2.1", "192.0.2.20", ""),
            ("192.0.2.19", "192.0.2.1", "", "192.0.2.19-192.0.2.22"),
        ] {
            form.load(Some(live.clone()));
            form.start = start.into();
            form.router = gateway.into();
            form.dns = dns.into();
            form.exclusions = excluded.into();
            assert_eq!(
                form.apply_pool(&mut ws, end),
                Err(DhcpPoolFormError::InvalidReservation)
            );
            assert_eq!(ws.topology, before);
            assert_eq!(ws.revision, revision);
        }
        for locale in [Locale::Ru, Locale::En] {
            assert_ne!(
                DhcpPoolFormError::InvalidPool.message(locale),
                DhcpPoolFormError::InvalidReservation.message(locale)
            );
        }
    }

    #[test]
    fn desktop_relay_shares_one_pool_and_requires_a_real_return_path() {
        use netlab_topology::dhcp_relay::Relay;
        use std::io::Cursor;
        let (project, [a, b], [_, server]) = relay_lab::build(false);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut ws = Workspace::new();
        ws.topology = netlab_project_format::read_from(archive).unwrap().project;
        let (first, second) = (a.node, b.node);
        let clients = relay_lab::clients;
        assert!(matches!(
            ws.acquire_ipv4(first),
            Err(DhcpProblem::NotDelivered(_))
        ));
        assert_eq!(ws.dhcp_address(first), None);

        let previous = ws.topology.clone();
        relay_lab::return_route(&mut ws.topology, server);
        ws.record_if_changed(previous);
        let revision = ws.revision;
        ws.acquire_ipv4(first).unwrap();
        let mut pc = crate::pc::ComputerDesktop::default();
        assert_eq!(
            pc.command(&mut ws, second, "ipconfig /renew", Locale::En),
            ["IPv4: 192.0.2.21/24 (DHCP)"]
        );
        assert!(
            pc.command(&mut ws, second, "ping 192.0.2.20", Locale::En)[0]
                .starts_with("Reply from 192.0.2.20")
        );
        let lease = ws.dhcp_address(first).unwrap();
        assert_eq!(lease.lease.address, clients(20));
        assert_eq!(lease.router, Some(clients(1)));
        assert_eq!(ws.dhcp_address(second).unwrap().lease.address, clients(21));
        assert_eq!(ws.revision, revision);
        assert_eq!(
            pc.command(&mut ws, first, "ipconfig /renew", Locale::En),
            ["IPv4: 192.0.2.20/24 (DHCP)"]
        );
        let renewed = ws.dhcp_address(first).unwrap();
        assert_eq!(renewed.lease.address, lease.lease.address);
        assert!(renewed.lease.expires > lease.lease.expires);
        assert_eq!(
            pc.command(&mut ws, first, "ipconfig /release", Locale::En),
            ["DHCP lease released."]
        );
        assert_eq!(ws.dhcp_address(first), None);
        assert_eq!(ws.dhcp_address(second).unwrap().lease.address, clients(21));
        assert_eq!(
            ws.dhcp
                .as_ref()
                .unwrap()
                .1
                .bindings()
                .map(|(_, lease)| lease.address)
                .collect::<Vec<_>>(),
            [clients(21)]
        );
        assert_eq!(
            ws.acquire_ipv4(first)
                .unwrap()
                .address
                .unwrap()
                .lease
                .address,
            clients(20)
        );
        assert_eq!(ws.revision, revision);

        let previous = ws.topology.clone();
        ws.topology
            .set_running_dhcp_relay(server, Relay::new(clients(90)))
            .unwrap();
        ws.record_if_changed(previous);
        // An unrelated malformed relay must not disable a valid relay scope.
        assert!(ws.acquire_ipv4(first).is_ok());
        assert_eq!(ws.dhcp_address(first).unwrap().lease.address, clients(20));
    }

    #[test]
    fn active_relay_lease_is_revoked_when_its_return_route_disappears() {
        let (project, [a, b], [_, server]) = relay_lab::build(true);
        let mut ws = Workspace::with_topology(project).unwrap();
        ws.acquire_ipv4(a.node).unwrap();
        ws.acquire_ipv4(b.node).unwrap();
        assert_eq!(ws.lease_hints().ipv4.len(), 2);
        let before = ws.topology.clone();
        ws.topology
            .set_running_static_routes(server.node, netlab_topology::routing::Table::default())
            .unwrap();
        ws.record_if_changed(before);
        assert_eq!(ws.dhcp_address(a.node), None);
        assert_eq!(ws.dhcp_address(b.node), None);
        assert!(ws.lease_hints().ipv4.is_empty());
    }

    #[test]
    fn named_reservation_survives_reopen_and_relay_uses_the_client_mac() {
        use netlab_packet_core::dhcp::Message;
        use std::io::Cursor;
        let (mut project, [a, b], [_, server]) = relay_lab::build(true);
        relay_lab::reserve_first_client(&mut project, a, server);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let mut ws = Workspace::new();
        ws.topology = netlab_project_format::read_from(archive).unwrap().project;
        let clients = relay_lab::clients;
        let check_dora = |report: DhcpReport, client, address| {
            assert_eq!(report.address.unwrap().lease.address, address);
            assert!(!report.trace_truncated);
            let observations: Vec<_> = report
                .trace
                .iter()
                .filter_map(|row| match row.action {
                    Action::DhcpMessage { at, message } => Some((at, message)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                observations,
                [
                    (server, Message::Discover),
                    (client, Message::Offer),
                    (server, Message::Request),
                    (client, Message::Ack),
                ]
            );
        };
        check_dora(ws.acquire_ipv4(b.node).unwrap(), b, clients(21));
        let other = ws.dhcp_address(b.node);
        check_dora(ws.acquire_ipv4(a.node).unwrap(), a, clients(20));
        let before = ws.dhcp_address(a.node).unwrap();
        let mut pc = crate::pc::ComputerDesktop::default();
        assert_eq!(
            pc.command(&mut ws, a.node, "ipconfig /renew", Locale::En),
            ["IPv4: 192.0.2.20/24 (DHCP)"]
        );
        assert!(ws.dhcp_address(a.node).unwrap().lease.expires > before.lease.expires);
        assert_eq!(
            pc.command(&mut ws, a.node, "ipconfig /release", Locale::En),
            ["DHCP lease released."]
        );
        assert_eq!(ws.dhcp_address(a.node), None);
        check_dora(ws.acquire_ipv4(a.node).unwrap(), a, clients(20));
        assert_eq!(ws.dhcp_address(b.node), other);
        assert_eq!(ws.topology, project);
    }

    #[test]
    fn desktop_reports_lost_relay_ack_and_undelivered_release_separately() {
        let (mut project, [a, _], [_, server]) = relay_lab::build(false);
        relay_lab::return_only_to_relay(&mut project, server);
        let mut ws = Workspace::new();
        ws.topology = project;
        ws.acquire_ipv4(a.node).unwrap();
        let original = ws.dhcp_address(a.node);
        assert!(matches!(
            ws.renew_ipv4(a.node),
            Err(DhcpProblem::RenewalNotDelivered(_))
        ));
        assert_eq!(ws.dhcp_address(a.node), original);
        assert_eq!(ws.release_ipv4(a.node), Ok(true));

        let (mut project, [a, _], [_, server]) = relay_lab::build(true);
        let mut pools = project.router_dhcp(server.node, false).unwrap().clone();
        pools
            .set_pool(
                "clients",
                netlab_topology::RouterSubnet {
                    network: relay_lab::clients(0),
                    prefix: 24,
                    gateway: None,
                    dns: None,
                    tftp_server: None,
                },
            )
            .unwrap();
        project.set_running_router_dhcp(server.node, pools).unwrap();
        let mut ws = Workspace::new();
        ws.topology = project;
        ws.acquire_ipv4(a.node).unwrap();
        let mut pc = crate::pc::ComputerDesktop::default();
        assert_eq!(
            pc.command(&mut ws, a.node, "ipconfig /release", Locale::Ru),
            [DhcpProblem::ReleaseNotDelivered.message(Locale::Ru)]
        );
        assert_eq!(ws.dhcp_address(a.node), None);
        assert!(
            ws.dhcp
                .as_ref()
                .unwrap()
                .1
                .bindings()
                .any(|(_, lease)| lease.address == relay_lab::clients(20))
        );
    }

    #[test]
    fn archived_dhcp_preferences_restore_exact_addresses_and_isolated_duplicate_lans() {
        use crate::pc::ComputerDesktop;
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let switches = [add(Kind::Switch), add(Kind::Switch)];
        let servers = [add(Kind::Server), add(Kind::Server)];
        let clients = [
            [add(Kind::Pc), add(Kind::Pc)],
            [add(Kind::Pc), add(Kind::Pc)],
        ];
        let end = |node, port| Endpoint { node, port };
        let ip = |host| Ipv4Addr::new(192, 168, 50, host);
        for lane in 0..2 {
            for (port, node) in [servers[lane], clients[lane][0], clients[lane][1]]
                .into_iter()
                .enumerate()
            {
                assert!(ws.change(Change::Connect {
                    a: end(node, 0),
                    b: end(switches[lane], port as u16),
                    cable: None
                }));
            }
            ws.topology
                .set_running_host_ipv4(servers[lane], Some(HostIpv4::new(ip(2), 24).unwrap()))
                .unwrap();
            ws.topology
                .set_running_dhcp_pool(
                    end(servers[lane], 0),
                    Some(DhcpPool::new(ip(10), 24, 2, None, None, &[]).unwrap()),
                )
                .unwrap();
            for node in clients[lane] {
                assert!(ws.auto_ipv4(node, true));
            }
        }
        for lane_clients in clients {
            for (slot, node) in lane_clients.into_iter().enumerate() {
                assert_eq!(
                    ws.acquire_ipv4(node)
                        .unwrap()
                        .address
                        .unwrap()
                        .lease
                        .address,
                    ip(10 + slot as u8)
                );
            }
        }
        // Keep a gap in the first pool: replaying only allocation order would
        // change the second host from .11 to .10 after reopen.
        assert_eq!(ws.release_ipv4(clients[0][0]), Ok(true));
        let hints = ws.lease_hints();
        assert_eq!(hints.ipv4.len(), 3);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("two-islands.cnl");
        netlab_project_format::save_with_lease_hints(&path, &ws.topology, &hints).unwrap();
        let opened = netlab_project_format::open(&path).unwrap();
        assert_eq!(opened.lease_hints.as_ref(), Some(&hints));
        let mut reopened = Workspace::with_opened(opened).unwrap();
        assert!(!reopened.dirty);
        assert!(
            reopened.dhcp_address(clients[0][0]).is_none(),
            "released client must stay released"
        );
        assert_eq!(
            reopened.dhcp_address(clients[0][1]).unwrap().lease.address,
            ip(11)
        );
        assert_eq!(
            reopened.dhcp_address(clients[1][0]).unwrap().lease.address,
            ip(10)
        );
        assert_eq!(
            reopened.dhcp_address(clients[1][1]).unwrap().lease.address,
            ip(11)
        );
        for node in clients.into_iter().flatten() {
            assert!(reopened.topology.dhcp_client(node, false));
            assert!(reopened.topology.host_ipv4(node, false).is_none());
        }
        let mut pc = ComputerDesktop::default();
        for lane_clients in clients {
            assert!(
                pc.command(
                    &mut reopened,
                    lane_clients[1],
                    &format!("ping {}", ip(2)),
                    Locale::En
                )[0]
                .starts_with("Reply from")
            );
        }

        // Reopening preferences must not restore a client changed to static,
        // a disconnected path, or a now incompatible pool.
        let mut modified = reopened.topology.clone();
        modified
            .set_running_host_ipv4(clients[0][1], Some(HostIpv4::new(ip(99), 24).unwrap()))
            .unwrap();
        let cable = modified.link_at(end(clients[1][0], 0)).unwrap().0;
        modified
            .apply(netlab_topology::Command::Disconnect(cable))
            .unwrap();
        let archive = netlab_project_format::write_with_lease_hints(
            std::io::Cursor::new(Vec::new()),
            &modified,
            &hints,
        )
        .unwrap();
        let reopened_changed =
            Workspace::with_opened(netlab_project_format::read_from(archive).unwrap()).unwrap();
        assert_eq!(
            reopened_changed
                .topology
                .host_ipv4(clients[0][1], false)
                .unwrap()
                .address(),
            ip(99)
        );
        assert!(reopened_changed.dhcp_address(clients[0][1]).is_none());
        assert!(reopened_changed.dhcp_address(clients[1][0]).is_none());
        assert_eq!(
            reopened_changed
                .dhcp_address(clients[1][1])
                .unwrap()
                .lease
                .address,
            ip(11)
        );

        // Joining separate address namespaces with identical leases must
        // invalidate the duplicate active client IPs, not silently keep both.
        assert!(reopened.change(Change::Connect {
            a: end(switches[0], 3),
            b: end(switches[1], 3),
            cable: None
        }));
        assert!(
            reopened.dhcp_address(clients[0][1]).is_none()
                || reopened.dhcp_address(clients[1][1]).is_none()
        );
    }

    #[test]
    fn saved_empty_snapshot_does_not_invent_leases_but_legacy_project_attempts_dhcp() {
        let mut ws = Workspace::new();
        ws.add(Kind::Server);
        let server = ws.selected.unwrap();
        ws.add(Kind::Pc);
        let client = ws.selected.unwrap();
        let end = |node| Endpoint { node, port: 0 };
        let ip = |host| Ipv4Addr::new(10, 4, 0, host);
        assert!(ws.change(Change::Connect {
            a: end(server),
            b: end(client),
            cable: None
        }));
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new(ip(10), 24, 1, None, None, &[]).unwrap()),
            )
            .unwrap();
        assert!(ws.auto_ipv4(client, true));
        ws.acquire_ipv4(client).unwrap();
        ws.mark_saved();
        assert!(!ws.dirty);
        assert_eq!(ws.release_ipv4(client), Ok(true));
        assert!(ws.dirty, "release changes persisted hints");
        let archive = netlab_project_format::write_with_lease_hints(
            std::io::Cursor::new(Vec::new()),
            &ws.topology,
            &ws.lease_hints(),
        )
        .unwrap();
        let reopened =
            Workspace::with_opened(netlab_project_format::read_from(archive).unwrap()).unwrap();
        assert!(reopened.dhcp_address(client).is_none());
        let old_archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let legacy =
            Workspace::with_opened(netlab_project_format::read_from(old_archive).unwrap()).unwrap();
        assert_eq!(legacy.dhcp_address(client).unwrap().lease.address, ip(10));
    }

    #[test]
    fn two_routed_lans_have_independent_dhcp_scopes_and_one_probe_view() {
        use crate::pc::ComputerDesktop;
        use netlab_topology::Position;
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let router = add(Kind::Router);
        let switches = [add(Kind::Switch), add(Kind::Switch)];
        let servers = [add(Kind::Server), add(Kind::Server)];
        let clients = [
            [add(Kind::Pc), add(Kind::Pc)],
            [add(Kind::Pc), add(Kind::Pc)],
        ];
        let end = |node, port| Endpoint { node, port };
        let ip = |lan: usize, host| Ipv4Addr::new(10, lan as u8, 0, host);
        for lan in 0..2 {
            for (port, device) in [servers[lan], clients[lan][0], clients[lan][1]]
                .into_iter()
                .enumerate()
            {
                assert!(ws.change(Change::Connect {
                    a: end(device, 0),
                    b: end(switches[lan], port as u16),
                    cable: None,
                }));
            }
            assert!(ws.change(Change::Connect {
                a: end(router, lan as u16),
                b: end(switches[lan], 3),
                cable: None,
            }));
            ws.topology
                .set_running_interface_ipv4(
                    end(router, lan as u16),
                    Some(HostIpv4::new(ip(lan, 1), 24).unwrap()),
                )
                .unwrap();
            ws.topology
                .set_running_host_ipv4(servers[lan], Some(HostIpv4::new(ip(lan, 2), 24).unwrap()))
                .unwrap();
            ws.topology
                .set_running_host_gateway(servers[lan], Some(ip(lan, 1)))
                .unwrap();
            ws.topology
                .set_running_dhcp_pool(
                    end(servers[lan], 0),
                    Some(DhcpPool::new(ip(lan, 10), 24, 2, Some(ip(lan, 1)), None, &[]).unwrap()),
                )
                .unwrap();
            for client in clients[lan] {
                assert!(ws.auto_ipv4(client, true));
            }
        }
        // Intentionally acquire the second service first, then interleave
        // allocations; globally selecting the first pool would fail this.
        for (lan, client) in [(1, 0), (0, 0), (1, 1), (0, 1)] {
            let report = ws.acquire_ipv4(clients[lan][client]).unwrap();
            let lease = report.address.unwrap();
            assert_eq!(lease.lease.address, ip(lan, 10 + client as u8));
            assert_eq!(lease.router, Some(ip(lan, 1)));
            assert!(report.trace.iter().any(|entry| matches!(entry.action, Action::DhcpMessage { at, message: netlab_packet_core::dhcp::Message::Ack } if at == end(clients[lan][client], 0))));
        }
        let mut pc = ComputerDesktop::default();
        let check_ping = |pc: &mut ComputerDesktop, ws: &mut Workspace, source, destination| {
            let output = pc.command(ws, source, &format!("ping {destination}"), Locale::En);
            assert!(output[0].starts_with("Reply from"), "{output:?}");
        };
        check_ping(&mut pc, &mut ws, clients[0][0], ip(1, 10));
        check_ping(&mut pc, &mut ws, clients[1][1], ip(0, 11));
        let original = ws.dhcp_address(clients[1][0]).unwrap();
        let revision = ws.revision;
        assert!(ws.change(Change::Move {
            node: switches[0],
            position: Position { x: 50, y: 80 }
        }));
        assert!(ws.change(Change::Rename {
            node: switches[0],
            name: "LAN switch".into()
        }));
        assert_eq!(ws.revision, revision);
        assert_eq!(ws.dhcp_address(clients[1][0]), Some(original));
        assert!(ws.history(false));
        assert_eq!(ws.dhcp_address(clients[1][0]), Some(original));

        // Powering off one DHCP service does not invalidate the other scope.
        let previous = ws.topology.clone();
        ws.topology.set_power(servers[0], false).unwrap();
        ws.record_if_changed(previous);
        assert!(ws.dhcp_address(clients[0][0]).is_none());
        assert_eq!(ws.dhcp_address(clients[1][0]), Some(original));
        assert!(ws.acquire_ipv4(clients[0][0]).is_err());
        let renewed = ws.renew_ipv4(clients[1][0]).unwrap().address.unwrap();
        assert_eq!(renewed.lease.address, original.lease.address);
        assert!(renewed.lease.expires > original.lease.expires);
        let previous = ws.topology.clone();
        ws.topology.set_power(servers[0], true).unwrap();
        ws.record_if_changed(previous);
        ws.acquire_ipv4(clients[0][0]).unwrap();
        check_ping(&mut pc, &mut ws, clients[0][0], ip(1, 10));
        assert_eq!(ws.topology.host_ipv4(clients[1][0], false), None);
        assert_eq!(
            ws.leased_project()
                .host_ipv4(clients[1][0], false)
                .unwrap()
                .address(),
            ip(1, 10)
        );
        assert_eq!(ws.release_ipv4(clients[1][0]), Ok(true));
        assert!(ws.dhcp_address(clients[1][0]).is_none());
        assert_eq!(
            ws.dhcp_address(clients[1][1]).unwrap().lease.address,
            ip(1, 11)
        );

        // Runtime leases are intentionally not stored in the CNL archive;
        // service configs survive and can construct both scopes again.
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        let mut reopened = Workspace::with_topology(reopened).unwrap();
        assert!(reopened.dhcp_address(clients[0][0]).is_none());
        reopened.acquire_ipv4(clients[1][0]).unwrap();
        reopened.acquire_ipv4(clients[0][0]).unwrap();
        check_ping(&mut pc, &mut reopened, clients[0][0], ip(1, 10));
    }

    #[test]
    fn one_router_can_serve_two_named_pools_via_two_relays() {
        use netlab_topology::{
            RouterDhcp, RouterSubnet,
            dhcp_relay::Relay,
            routing::{Network, Static, Table},
        };
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let server = add(Kind::Router);
        let transit = add(Kind::Switch);
        let relays = [add(Kind::Router), add(Kind::Router)];
        let clients = [add(Kind::Pc), add(Kind::Pc)];
        let end = |node, port| Endpoint { node, port };
        let ip = |lan: usize, host| Ipv4Addr::new(10, lan as u8, 0, host);
        let backbone = |host| Ipv4Addr::new(192, 0, 2, host);
        assert!(ws.change(Change::Connect {
            a: end(server, 0),
            b: end(transit, 0),
            cable: None,
        }));
        ws.topology
            .set_running_interface_ipv4(
                end(server, 0),
                Some(HostIpv4::new(backbone(1), 24).unwrap()),
            )
            .unwrap();
        let mut routes = Table::default();
        let mut pools = RouterDhcp::default();
        for lan in 0..2 {
            assert!(ws.change(Change::Connect {
                a: end(relays[lan], 0),
                b: end(clients[lan], 0),
                cable: None,
            }));
            assert!(ws.change(Change::Connect {
                a: end(relays[lan], 1),
                b: end(transit, lan as u16 + 1),
                cable: None,
            }));
            ws.topology
                .set_running_interface_ipv4(
                    end(relays[lan], 0),
                    Some(HostIpv4::new(ip(lan, 1), 24).unwrap()),
                )
                .unwrap();
            let next = backbone(2 + lan as u8);
            ws.topology
                .set_running_interface_ipv4(
                    end(relays[lan], 1),
                    Some(HostIpv4::new(next, 24).unwrap()),
                )
                .unwrap();
            ws.topology
                .set_running_dhcp_relay(end(relays[lan], 0), Relay::new(backbone(1)))
                .unwrap();
            pools
                .set_pool(
                    &format!("lan{lan}"),
                    RouterSubnet {
                        network: ip(lan, 0),
                        prefix: 24,
                        gateway: Some(ip(lan, 1)),
                        dns: None,
                        tftp_server: None,
                    },
                )
                .unwrap();
            pools.exclude(ip(lan, 1), ip(lan, 9)).unwrap();
            routes
                .put(Static {
                    destination: Network::containing(ip(lan, 0), 24).unwrap(),
                    next_hop: next,
                })
                .unwrap();
            assert!(ws.auto_ipv4(clients[lan], true));
        }
        ws.topology.set_running_router_dhcp(server, pools).unwrap();
        ws.topology
            .set_running_static_routes(server, routes)
            .unwrap();
        for lan in [1, 0] {
            assert_eq!(
                ws.acquire_ipv4(clients[lan])
                    .unwrap()
                    .address
                    .unwrap()
                    .lease
                    .address,
                ip(lan, 10)
            );
        }
        let (_, runtime) = ws.dhcp.as_ref().unwrap();
        assert_eq!(runtime.bindings_for(server).count(), 2);
        assert_eq!(runtime.bindings_for(relays[0]).count(), 0);
        assert_eq!(ws.release_ipv4(clients[1]), Ok(true));
        assert_eq!(
            ws.dhcp_address(clients[0]).unwrap().lease.address,
            ip(0, 10)
        );
        assert_eq!(
            ws.acquire_ipv4(clients[1])
                .unwrap()
                .address
                .unwrap()
                .lease
                .address,
            ip(1, 10)
        );
    }

    #[test]
    fn window_runtime_shares_leases_but_discards_them_after_workspace_change() {
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let server = add(Kind::Server);
        let switch = add(Kind::Switch);
        let a = add(Kind::Pc);
        let b = add(Kind::Pc);
        let end = |node| Endpoint { node, port: 0 };
        for (port, id) in [server, a, b].into_iter().enumerate() {
            assert!(ws.change(Change::Connect {
                a: end(id),
                b: Endpoint {
                    node: switch,
                    port: port as u16
                },
                cable: Some(Medium::Copper),
            }));
        }
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        assert!(ws.auto_ipv4(a, true));
        assert!(ws.auto_ipv4(b, true));
        assert_eq!(ws.acquire_ipv4(a), Err(DhcpProblem::NoService));
        let before = ws.topology.clone();
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new(ip(10), 24, 2, None, None, &[]).unwrap()),
            )
            .unwrap();
        ws.record_if_changed(before);
        let revision = ws.revision;
        ws.acquire_ipv4(a).unwrap();
        ws.acquire_ipv4(b).unwrap();
        assert_eq!(ws.revision, revision);
        assert_eq!(ws.dhcp_address(a).unwrap().lease.address, ip(10));
        assert_eq!(ws.dhcp_address(b).unwrap().lease.address, ip(11));
        assert_eq!(ws.topology.host_ipv4(a, false), None);
        let before = ws.topology.clone();
        ws.topology.set_power(server, false).unwrap();
        ws.record_if_changed(before);
        assert_eq!(ws.dhcp_address(a), None);
        assert_eq!(
            ws.acquire_ipv4(a),
            Err(DhcpProblem::NotDelivered(Drop::DeviceUnpowered))
        );
    }
}

#[cfg(test)]
mod router_binding_tests {
    use super::*;
    use crate::{Change, DeviceTerminal, Kind};
    use netlab_simulation_core::Tick;

    #[test]
    fn router_console_shows_only_its_active_runtime_bindings() {
        let mut ws = Workspace::new();
        ws.add(Kind::Router);
        let id = ws.selected.unwrap();
        ws.add(Kind::Router);
        let unrelated = ws.selected.unwrap();
        ws.add(Kind::Pc);
        let client = ws.selected.unwrap();
        let endpoints = |node| Endpoint { node, port: 0 };
        assert!(ws.change(Change::Connect {
            a: endpoints(id),
            b: endpoints(client),
            cable: None
        }));
        assert!(ws.auto_ipv4(client, true));
        let mut term = DeviceTerminal::default();
        for line in [
            "enable",
            "configure terminal",
            "interface g0/0",
            "ip address 10.10.0.1 255.255.255.0",
            "exit",
            "ip dhcp excluded-address 10.10.0.1 10.10.0.9",
            "ip dhcp pool student",
            "network 10.10.0.0 255.255.255.0",
            "default-router 10.10.0.1",
            "end",
        ] {
            term.input = line.into();
            term.execute(&mut ws, id, Locale::En, None);
        }

        let report = ws.acquire_ipv4(client).unwrap();
        let address = report.address.unwrap().lease;
        assert_eq!(address.address, Ipv4Addr::new(10, 10, 0, 10));
        let before = ws.revision;
        let mut show = |ws: &mut Workspace, node| {
            term.input = "show ip dhcp binding".into();
            let start = term.transcript.len();
            term.execute(ws, node, Locale::En, None);
            term.transcript
                .iter()
                .skip(start)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let output = show(&mut ws, id);
        assert!(output.contains("10.10.0.10"));
        assert!(output.contains(&address.expires.0.to_string()));
        assert!(!show(&mut ws, unrelated).contains("10.10.0.10"));
        ws.dhcp
            .as_mut()
            .unwrap()
            .1
            .advance(Tick(address.expires.0))
            .unwrap();
        assert!(!show(&mut ws, id).contains("10.10.0.10"));
        assert_eq!(ws.revision, before);
    }
}

#[cfg(test)]
mod device_files_tests {
    use super::*;
    use crate::Kind;
    use netlab_topology::vfs::{FileName, Role, Write};

    #[test]
    fn server_file_tab_reads_its_own_store_without_touching_services_or_pc() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Pc));
        assert!(workspace.add(Kind::Server));
        let pc = workspace
            .topology
            .nodes()
            .find(|(_, node)| node.profile == Profile::Computer)
            .unwrap()
            .0;
        let server = workspace
            .topology
            .nodes()
            .find(|(_, node)| node.profile == Profile::Server)
            .unwrap()
            .0;
        let name = FileName::parse("lab.txt").unwrap();
        for (id, data) in [(pc, b"PC".as_slice()), (server, b"Server".as_slice())] {
            workspace
                .topology
                .write_device_file(id, Role::Editor, name, Write::Create, data.to_vec())
                .unwrap();
        }
        let before = workspace.topology.clone();
        let mut desktop = ServerDesktop {
            tab: ServerTab::Files,
            ..Default::default()
        };
        for locale in [Locale::Ru, Locale::En] {
            let frame = egui::Context::default().run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(300.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        desktop.show(ui, &mut workspace, server, locale);
                        assert!(ui.min_rect().right() <= 300.0);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            let close_caption = label(locale, "Close", "Закрыть");
            assert!(!frame.shapes.iter().any(|shape|matches!(&shape.shape,egui::Shape::Text(t) if t.galley.text()==close_caption)),
                "device shell owns the single Close action");
        }
        assert_eq!(before, workspace.topology);
        assert_eq!(
            workspace
                .topology
                .read_device_file(server, Role::Reader, name)
                .unwrap(),
            b"Server"
        );
        assert_eq!(
            workspace
                .topology
                .read_device_file(pc, Role::Reader, name)
                .unwrap(),
            b"PC"
        );
        assert!(workspace.topology.ftp_config(server, false).is_none());
        assert!(workspace.topology.tftp_config(server, false).is_none());
    }
}
