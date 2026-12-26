use crate::vlan::SwitchConfig;
use crate::vtp;
use crate::{
    Applied, Command, CopperWiring, DhcpPool, DnsConfig, Endpoint, Error, Medium, NodeId, Profile,
    RouterDhcp, Topology,
};
use crate::{
    aaa, acl, aggregation, dhcp_snooping, discovery, dtp, firewall, ftp, http, inspect, ipv6, mail,
    nat, ntp, port_security, remote_console, rip, routing, snmp, spanning_tree, subinterface, svi,
    syslog, tftp, vfs, voip, wireless,
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

/// Operational state derived from cabling and running configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkState {
    Up,
    Disconnected,
    AdminDown,
    PeerAdminDown,
    PowerOff,
    PeerPowerOff,
    SerialNeedsClock,
    SpeedMismatch,
    DuplexMismatch,
    WiringMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SerialRole {
    Dce,
    Dte,
}

pub const SERIAL_CLOCK_RATES: [u32; 6] = [9_600, 19_200, 38_400, 64_000, 128_000, 2_000_000];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SerialStatus {
    pub peer: Endpoint,
    pub role: SerialRole,
    pub clock_bps: Option<u32>,
    pub state: LinkState,
}

pub const COPPER_SPEEDS: [u16; 4] = [0, 10, 100, 1000];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Duplex {
    #[default]
    Auto,
    Half,
    Full,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopperSettings {
    pub speed_mbps: u16,
    pub duplex: Duplex,
    pub mtu: u16,
    /// When true, use the fixed pinout of the device profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fixed_mdi: bool,
}

impl Default for CopperSettings {
    fn default() -> Self {
        Self {
            speed_mbps: 0,
            duplex: Duplex::Auto,
            mtu: 1500,
            fixed_mdi: false,
        }
    }
}

impl CopperSettings {
    pub fn valid(self) -> bool {
        COPPER_SPEEDS.contains(&self.speed_mbps)
            && (68..=1500).contains(&self.mtu)
            && (self.speed_mbps != 1000 || self.duplex != Duplex::Half)
    }

    /// Simplified teaching profiles: Auto follows one configured peer.
    pub fn negotiate(self, other: Self) -> Result<(u16, Duplex), LinkState> {
        let half = self.duplex == Duplex::Half || other.duplex == Duplex::Half;
        let speed = match (self.speed_mbps, other.speed_mbps) {
            (0, 0) => {
                if half {
                    100
                } else {
                    1000
                }
            }
            (0, b) => b,
            (a, 0) => a,
            (a, b) if a == b => a,
            _ => return Err(LinkState::SpeedMismatch),
        };
        if (half && speed == 1000)
            || matches!(
                (self.duplex, other.duplex),
                (Duplex::Half, Duplex::Full) | (Duplex::Full, Duplex::Half)
            )
        {
            return Err(LinkState::DuplexMismatch);
        }
        Ok((speed, if half { Duplex::Half } else { Duplex::Full }))
    }
}

fn unique_port_settings<'de, D, T>(deserializer: D) -> Result<BTreeMap<u16, T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Unique<T> {
        type Value = BTreeMap<u16, T>;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("one setting per port")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut values = BTreeMap::new();
            while let Some((port, config)) = map.next_entry()? {
                if values.insert(port, config).is_some() {
                    return Err(serde::de::Error::custom("duplicate configuration port"));
                }
            }
            Ok(values)
        }
    }
    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

mod clipboard;
pub use clipboard::SchematicClipboard;

/// Persisted configuration only. No socket, timer, or learning-table state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    disabled_ports: BTreeSet<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_ipv4: Option<HostIpv4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_dns: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dhcp_client: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dhcp_pools: BTreeMap<u16, DhcpPool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    router_dhcp: Option<RouterDhcp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dns: Option<DnsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http: Option<http::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tftp: Option<tftp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ftp: Option<ftp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ntp: Option<ntp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snmp: Option<snmp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aaa: Option<aaa::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remote_console: Option<remote_console::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    management: Option<crate::management::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    voip: Option<voip::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wireless: Option<wireless::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    syslog: Option<syslog::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mail: Option<mail::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    interface_ipv4: BTreeMap<u16, HostIpv4>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    interface_descriptions: BTreeMap<u16, String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    svi_descriptions: BTreeMap<u16, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    interface_ipv6: BTreeMap<u16, ipv6::Interface>,
    #[serde(default, skip_serializing_if = "ipv6::RouteTable::is_empty")]
    ipv6_routes: ipv6::RouteTable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ipv6_gateway: Option<ipv6::HostGateway>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    ipv6_discovery: BTreeMap<u16, ipv6::Discovery>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    dhcpv6_dns: BTreeMap<u16, ipv6::DhcpDns>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    dhcpv6_pools: BTreeMap<u16, ipv6::DhcpPool>,
    #[serde(default, skip_serializing_if = "routing::Table::is_empty")]
    static_routes: routing::Table,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rip: Option<rip::Config>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    ripng: BTreeMap<u16, crate::ripng::Mode>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    ospfv2: BTreeMap<u16, crate::ospf::Interface>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    ospfv3: BTreeMap<u16, crate::ospf::Interface>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    eigrp: BTreeMap<u16, crate::eigrp::Interface>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "unique_port_settings"
    )]
    hsrp: BTreeMap<u16, crate::hsrp::Interface>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    dhcp_relay: BTreeMap<u16, crate::dhcp_relay::Relay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_gateway: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    serial_clocks: BTreeMap<u16, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    copper: BTreeMap<u16, CopperSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    switch_vlan: Option<SwitchConfig>,
    #[serde(default, skip_serializing_if = "dtp::Config::is_empty")]
    dtp: dtp::Config,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vtp: Option<vtp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acl: Option<acl::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inspect: Option<inspect::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nat: Option<nat::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    firewall: Option<firewall::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dhcp_snooping: Option<dhcp_snooping::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spanning_tree: Option<spanning_tree::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aggregation: Option<aggregation::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discovery: Option<discovery::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port_security: Option<port_security::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subinterfaces: Option<subinterface::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    switch_interfaces: Option<svi::Config>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIpv4 {
    address: Ipv4Addr,
    prefix: u8,
}

impl HostIpv4 {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Result<Self, Error> {
        if prefix > 32 || !Self::valid_address(address) {
            return Err(Error::InvalidIpv4);
        }
        Ok(Self { address, prefix })
    }

    pub fn valid_address(address: Ipv4Addr) -> bool {
        !address.is_unspecified()
            && !address.is_broadcast()
            && !address.is_multicast()
            && !address.is_loopback()
    }

    pub fn address(self) -> Ipv4Addr {
        self.address
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceConfig {
    running: PortConfig,
    startup: PortConfig,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    power_off: bool,
    #[serde(default, skip_serializing_if = "voip::PowerSource::is_local")]
    phone_power: voip::PowerSource,
    #[serde(default, skip_serializing_if = "vfs::Store::is_empty")]
    device_files: vfs::Store,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Project {
    topology: Topology,
    configs: BTreeMap<NodeId, DeviceConfig>,
    // Outside Topology and ConfigurationSnapshot, the two archive inputs.
    probe_arp: Vec<dhcp_snooping::ArpObservation>,
    probe_radio: BTreeMap<NodeId, wireless::PacketAttachment>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigurationSnapshot(Vec<(NodeId, DeviceConfig)>);

impl std::ops::Deref for Project {
    type Target = Topology;

    fn deref(&self) -> &Topology {
        &self.topology
    }
}

impl Project {
    /// Attach additional restrictions to a disposable probe without modifying
    /// running/startup configuration or replacing existing observations.
    pub fn with_probe_arp(
        mut self,
        rows: impl IntoIterator<Item = dhcp_snooping::ArpObservation>,
    ) -> Self {
        self.probe_arp.extend(rows);
        self
    }

    pub fn probe_arp(&self) -> &[dhcp_snooping::ArpObservation] {
        &self.probe_arp
    }

    /// Transient identity supplied only by the authenticated packet-radio
    /// projection; not part of CNL topology or running/startup configuration.
    pub fn note_probe_radio_attachment(
        &mut self,
        client: NodeId,
        attachment: wireless::PacketAttachment,
    ) {
        self.probe_radio.insert(client, attachment);
    }

    pub fn probe_radio_attachment(&self, client: NodeId) -> Option<wireless::PacketAttachment> {
        self.probe_radio.get(&client).copied()
    }

    /// Compare forwarding-relevant configuration exactly while ignoring only
    /// explicitly identified host application services. DHCP, interface/port
    /// state, device power, routing and packet security remain significant.
    pub fn same_except_application_services(&self, other: &Self) -> bool {
        self.same_live_inputs(other, false)
    }

    /// RIP exchanges use router interfaces, not host addressing or DHCP
    /// assignments. Still compare links, power, port, policy and routing state.
    pub fn same_rip_inputs(&self, other: &Self) -> bool {
        self.same_live_inputs(other, true)
    }

    fn same_live_inputs(&self, other: &Self, rip_only: bool) -> bool {
        if !self.same_network_graph(other) || self.probe_radio != other.probe_radio {
            return false;
        }
        let normalized = |project: &Self| {
            let mut configs = project.configs.clone();
            for config in configs.values_mut() {
                config.startup = PortConfig::default();
                config.device_files = vfs::Store::default();
                let state = &mut config.running;
                if rip_only {
                    state.host_ipv4 = None;
                    state.host_gateway = None;
                    state.dhcp_client = false;
                    state.dhcp_pools.clear();
                    state.router_dhcp = None;
                    state.dhcp_relay.clear();
                    state.device_hostname = None;
                    state.discovery = None;
                }
                state.voip = None;
                state.host_dns = None;
                state.dns = None;
                state.http = None;
                state.tftp = None;
                state.ftp = None;
                state.mail = None;
                state.ntp = None;
                state.syslog = None;
                state.snmp = None;
                state.aaa = None;
                state.remote_console = None;
            }
            configs.retain(|_, config| *config != DeviceConfig::default());
            configs
        };
        normalized(self) == normalized(other)
    }

    pub fn from_topology(topology: Topology) -> Self {
        Self {
            topology,
            configs: BTreeMap::new(),
            probe_arp: Vec::new(),
            probe_radio: BTreeMap::new(),
        }
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        let deleted = if let Command::Remove(id) = &command {
            Some(*id)
        } else {
            None
        };
        let mobile =
            matches!(&command, Command::AddModel { model, .. } if model.is_mobile_client());
        let result = self.topology.apply(command)?;
        if mobile && let Applied::NodeAdded(id) = result {
            // Wi-Fi hardware is ready from placement. Association is still
            // explicit, and the saved project has no synthetic cable.
            let initial = self.configs.entry(id).or_default();
            initial.running.wireless = Some(wireless::Config {
                role: wireless::Role::Client,
                network: wireless::NetworkName::new("NetLab").expect("valid default SSID"),
                lesson: wireless::Lesson::Open,
                passphrase: None,
                ipv4: None,
            });
            initial.running.dhcp_client = true;
        }
        if let Some(id) = deleted {
            self.configs.remove(&id);
        }
        Ok(result)
    }

    pub fn copy_device(
        &mut self,
        source: NodeId,
        name: String,
        position: crate::Position,
    ) -> Result<NodeId, Error> {
        let source_node = self.node(source).ok_or(Error::UnknownNode)?;
        let command = match (source_node.model, source_node.custom_layout) {
            (_, Some(layout)) => Command::AddCustom {
                profile: source_node.profile,
                layout,
                name,
                position,
            },
            (Some(model), None) => Command::AddModel {
                model,
                name,
                position,
            },
            (None, None) => Command::Add {
                profile: source_node.profile,
                name,
                position,
            },
        };
        let modules = source_node.modules;
        let config = self.configs.get(&source).cloned();
        if self.total_http_bytes()
            + config.as_ref().map_or(0, |config| {
                Self::http_bytes(config.running.http.as_ref())
                    + Self::http_bytes(config.startup.http.as_ref())
            })
            > http::MAX_PROJECT_HTTP_BYTES
        {
            return Err(Error::HttpProjectStorageFull);
        }
        let Applied::NodeAdded(id) = self.apply(command)? else {
            return Err(Error::InvalidSnapshot);
        };
        if !crate::nim_modules_empty(&modules) {
            // The new node has the same model and no cables of its own.
            self.topology.nodes.get_mut(&id).unwrap().modules = modules;
        }
        if let Some(mut config) = config {
            config.device_files = vfs::Store::default();
            self.configs.insert(id, config);
            self.prune(id);
        } else {
            // A disabled, unconfigured mobile clone must remain disabled.
            self.configs.remove(&id);
        }
        Ok(id)
    }

    pub fn historical(mut self, current: &Self) -> Self {
        self.topology = self.topology.historical(&current.topology);
        self
    }

    /// Partition independent address namespaces by physical data connectivity.
    /// This is deliberately not a forwarding/reachability predicate: the
    /// packet engine still evaluates VLANs, ACLs, routes and link operation.
    pub fn data_island(&self, origin: NodeId) -> std::collections::BTreeSet<NodeId> {
        let mut found = std::collections::BTreeSet::from([origin]);
        let mut pending = vec![origin];
        while let Some(node) = pending.pop() {
            for (_, link) in self.links().filter(|(_, l)| l.medium != Medium::Console) {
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

    /// Diagnostic comparison only; archive equality also includes identifier counters.
    pub fn same_content_except_id_counters(&self, other: &Self) -> bool {
        self.configs == other.configs && self.topology.same_graph(&other.topology)
    }

    /// Network state excludes display-only names and positions and allocator counters.
    /// Physical connectors, links and all actual device configuration must match.
    pub fn same_network_configuration(&self, other: &Self) -> bool {
        self.configuration_snapshot() == other.configuration_snapshot()
            && self.same_network_graph(other)
    }

    fn same_network_graph(&self, other: &Self) -> bool {
        self.links().eq(other.links())
            && self
                .nodes()
                .map(|(id, node)| {
                    let mut node = node.clone();
                    node.name.clear();
                    node.position = crate::Position { x: 0, y: 0 };
                    (id, node)
                })
                .eq(other.nodes().map(|(id, node)| {
                    let mut node = node.clone();
                    node.name.clear();
                    node.position = crate::Position { x: 0, y: 0 };
                    (id, node)
                }))
    }

    fn configurable(&self, endpoint: Endpoint) -> bool {
        self.node(endpoint.node)
            .and_then(|node| node.port(endpoint.port).map(|p| p.medium))
            .is_some_and(|medium| medium != Medium::Console)
    }

    pub fn enabled(&self, endpoint: Endpoint, startup: bool) -> Option<bool> {
        self.configurable(endpoint).then(|| {
            !self.configs.get(&endpoint.node).is_some_and(|config| {
                let mode = if startup {
                    &config.startup
                } else {
                    &config.running
                };
                mode.disabled_ports.contains(&endpoint.port)
            })
        })
    }

    fn physical_switch_on(&self, node: NodeId) -> bool {
        !self.configs.get(&node).is_some_and(|cfg| cfg.power_off)
    }

    pub fn phone_power_source(&self, node: NodeId) -> Option<voip::PowerSource> {
        (self.node(node)?.model == Some(crate::EquipmentModel::IpPhone)).then(|| {
            self.configs
                .get(&node)
                .map_or(voip::PowerSource::Local, |c| c.phone_power)
        })
    }

    pub fn set_phone_power_source(
        &mut self,
        node: NodeId,
        source: voip::PowerSource,
    ) -> Result<(), Error> {
        if self.phone_power_source(node).is_none() {
            return Err(Error::InvalidPhonePower);
        }
        self.configs.entry(node).or_default().phone_power = source;
        self.prune(node);
        Ok(())
    }

    pub fn phone_power_status(&self, node: NodeId) -> Option<voip::PowerStatus> {
        use voip::PowerStatus;
        let source = self.phone_power_source(node)?;
        if !self.physical_switch_on(node) {
            return Some(PowerStatus::Off);
        }
        if source == voip::PowerSource::Local {
            return Some(PowerStatus::Local);
        }
        let phone = Endpoint { node, port: 0 };
        let Some((_, cable)) = self
            .link_at(phone)
            .filter(|(_, wire)| wire.medium == Medium::Copper)
        else {
            return Some(PowerStatus::NoCable);
        };
        let supplier = if cable.ends[0] == phone {
            cable.ends[1]
        } else {
            cable.ends[0]
        };
        if !self
            .node(supplier.node)
            .and_then(|n| n.model)
            .is_some_and(|m| m.supplies_poe(supplier.port))
        {
            return Some(PowerStatus::NotPoePort);
        }
        if !self.physical_switch_on(supplier.node) || self.enabled(supplier, false) != Some(true) {
            return Some(PowerStatus::SupplyOff);
        }
        Some(PowerStatus::Poe { supplier })
    }

    pub fn powered(&self, node: NodeId) -> Option<bool> {
        self.node(node)?;
        Some(self.phone_power_status(node).map_or_else(
            || self.physical_switch_on(node),
            voip::PowerStatus::is_powered,
        ))
    }

    pub fn has_phone_power_settings(&self) -> bool {
        self.configs.values().any(|c| !c.phone_power.is_local())
    }

    /// Physical power is independent of running and startup configuration.
    pub fn set_power(&mut self, node: NodeId, powered: bool) -> Result<(), Error> {
        self.node(node).ok_or(Error::UnknownNode)?;
        self.configs.entry(node).or_default().power_off = !powered;
        self.prune(node);
        Ok(())
    }

    /// Reconfigure a virtual chassis while powered off. Referenced connectors cannot disappear.
    pub fn set_nim_module(
        &mut self,
        node: NodeId,
        slot: crate::NimSlot,
        module: Option<crate::NimModule>,
    ) -> Result<(), Error> {
        let device = self.node(node).ok_or(Error::UnknownNode)?;
        if device.model != Some(crate::EquipmentModel::Router4331) {
            return Err(Error::UnsupportedNimSlot);
        }
        if device.nim_module(slot) == module {
            return Ok(());
        }
        if self.powered(node) != Some(false) {
            return Err(Error::NimRequiresPowerOff);
        }
        let mut candidate = self.topology.clone();
        candidate.set_nim_module(node, slot, module)?;
        if module.is_none() {
            *self = Self::from_topology(candidate)
                .with_configuration(self.configuration_snapshot())
                .map_err(|_| Error::NimPortConfigured)?;
        } else {
            self.topology = candidate;
        }
        Ok(())
    }

    /// Resize a custom virtual chassis without silently disconnecting or clearing ports.
    pub fn set_custom_layout(
        &mut self,
        node: NodeId,
        layout: crate::CustomLayout,
    ) -> Result<(), Error> {
        let device = self.node(node).ok_or(Error::UnknownNode)?;
        let current = device.custom_layout.ok_or(Error::InvalidCustomLayout)?;
        if !layout.valid_for(device.profile) {
            return Err(Error::InvalidCustomLayout);
        }
        if current == layout {
            return Ok(());
        }
        if self.powered(node) != Some(false) {
            return Err(Error::CustomLayoutRequiresPowerOff);
        }
        let mut candidate = self.topology.clone();
        let device = candidate.nodes.get_mut(&node).ok_or(Error::UnknownNode)?;
        device.custom_layout = Some(layout);
        if candidate.occupied.keys().any(|end| {
            end.node == node
                && candidate
                    .node(node)
                    .and_then(|n| n.port(end.port))
                    .is_none()
        }) {
            return Err(Error::CustomPortInUse);
        }
        *self = Self::from_topology(candidate)
            .with_configuration(self.configuration_snapshot())
            .map_err(|_| Error::CustomPortInUse)?;
        Ok(())
    }

    pub fn has_power_overrides(&self) -> bool {
        self.configs.values().any(|config| config.power_off)
    }

    pub fn link_state(&self, endpoint: Endpoint) -> Option<LinkState> {
        let local_enabled = self.enabled(endpoint, false)?;
        if !self.powered(endpoint.node)? {
            return Some(LinkState::PowerOff);
        }
        if !local_enabled {
            return Some(LinkState::AdminDown);
        }
        let Some((_, cable)) = self.link_at(endpoint) else {
            return Some(LinkState::Disconnected);
        };
        self.connected_state(cable, endpoint)
    }

    // Callers drawing every real cable already have the link and need no scan.
    pub fn connected_state(&self, cable: &crate::Link, endpoint: Endpoint) -> Option<LinkState> {
        let [a, b] = cable.ends;
        let other = if endpoint == a {
            b
        } else if endpoint == b {
            a
        } else {
            return None;
        };
        if !self.powered(endpoint.node)? {
            return Some(LinkState::PowerOff);
        }
        if self.enabled(endpoint, false) == Some(false) {
            return Some(LinkState::AdminDown);
        }
        if !self.powered(other.node)? {
            return Some(LinkState::PeerPowerOff);
        }
        if self.enabled(other, false) == Some(false) {
            return Some(LinkState::PeerAdminDown);
        }
        Some(match cable.medium {
            Medium::Serial if self.port_clock(a, false).is_none() => LinkState::SerialNeedsClock,
            Medium::Copper => self
                .negotiate_copper(endpoint, other, cable.copper_wiring)?
                .err()
                .unwrap_or(LinkState::Up),
            _ => LinkState::Up,
        })
    }

    /// Deliberately simplified pinout: switch, bridge and repeater-family ports are MDIX, other ports MDI.
    /// Auto wiring selects the equivalent matching cable; a port with Auto-MDIX
    /// enabled can adapt to either explicit cable. This is not a PHY waveform model.
    pub fn negotiate_copper(
        &self,
        from: Endpoint,
        to: Endpoint,
        wiring: CopperWiring,
    ) -> Option<Result<(u16, Duplex), LinkState>> {
        let a = self.copper_settings(from, false)?;
        let b = self.copper_settings(to, false)?;
        if a.fixed_mdi && b.fixed_mdi && wiring != CopperWiring::Auto {
            let mdix = |end: Endpoint| {
                self.node(end.node).is_some_and(|node| {
                    matches!(
                        node.profile,
                        Profile::Switch | Profile::Hub | Profile::Repeater | Profile::Bridge
                    ) || (node.model == Some(crate::EquipmentModel::IpPhone) && end.port == 1)
                })
            };
            let from_mdix = mdix(from);
            let to_mdix = mdix(to);
            if (from_mdix == to_mdix) != (wiring == CopperWiring::Crossover) {
                return Some(Err(LinkState::WiringMismatch));
            }
        }
        let max_speed = self
            .node(from.node)?
            .max_copper_speed(from.port)?
            .min(self.node(to.node)?.max_copper_speed(to.port)?);
        if a.speed_mbps > max_speed || b.speed_mbps > max_speed {
            return Some(Err(LinkState::SpeedMismatch));
        }
        Some(
            a.negotiate(b)
                .map(|(speed, duplex)| (speed.min(max_speed), duplex)),
        )
    }

    pub fn has_link_effects(&self) -> bool {
        self.links()
            .any(|(_, link)| !link.copper_effects.is_disabled())
    }

    pub fn has_copper_wiring(&self) -> bool {
        self.links()
            .any(|(_, link)| link.copper_wiring != CopperWiring::Auto)
            || self.configs.values().any(|config| {
                [&config.running, &config.startup]
                    .into_iter()
                    .any(|ports| ports.copper.values().any(|value| value.fixed_mdi))
            })
    }

    fn copper_port(&self, endpoint: Endpoint) -> bool {
        self.node(endpoint.node)
            .and_then(|node| node.port(endpoint.port).map(|p| p.medium))
            == Some(Medium::Copper)
    }

    pub fn copper_settings(&self, endpoint: Endpoint, startup: bool) -> Option<CopperSettings> {
        if !self.copper_port(endpoint) {
            return None;
        }
        Some(
            self.configs
                .get(&endpoint.node)
                .and_then(|config| {
                    let config = if startup {
                        &config.startup
                    } else {
                        &config.running
                    };
                    config.copper.get(&endpoint.port).copied()
                })
                .unwrap_or_else(|| self.copper_defaults(endpoint)),
        )
    }

    fn copper_defaults(&self, endpoint: Endpoint) -> CopperSettings {
        if self
            .node(endpoint.node)
            .is_some_and(|node| node.profile.repeats_copper())
        {
            CopperSettings {
                speed_mbps: 10,
                duplex: Duplex::Half,
                fixed_mdi: true,
                ..Default::default()
            }
        } else {
            CopperSettings::default()
        }
    }

    fn valid_copper(&self, endpoint: Endpoint, config: CopperSettings) -> bool {
        if self
            .node(endpoint.node)
            .is_some_and(|node| node.profile.repeats_copper())
            && config != self.copper_defaults(endpoint)
        {
            return false;
        }
        config.valid()
            && self
                .node(endpoint.node)
                .and_then(|node| node.max_copper_speed(endpoint.port))
                .is_some_and(|limit| config.speed_mbps <= limit)
    }

    pub fn set_running_copper(
        &mut self,
        endpoint: Endpoint,
        config: CopperSettings,
    ) -> Result<(), Error> {
        if !self.valid_copper(endpoint, config) {
            return Err(Error::InvalidCopperSettings);
        }
        let default = self.copper_defaults(endpoint);
        let ports = &mut self
            .configs
            .entry(endpoint.node)
            .or_default()
            .running
            .copper;
        if config == default {
            ports.remove(&endpoint.port);
        } else {
            ports.insert(endpoint.port, config);
        }
        self.prune(endpoint.node);
        Ok(())
    }

    pub fn has_copper_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| !config.running.copper.is_empty() || !config.startup.copper.is_empty())
    }

    fn serial_port(&self, endpoint: Endpoint) -> bool {
        self.node(endpoint.node)
            .and_then(|node| node.port(endpoint.port).map(|p| p.medium))
            == Some(Medium::Serial)
    }

    /// The lower endpoint on an automatically selected serial cable is DCE.
    /// The orientation is canonical, so opening a saved project never swaps roles.
    pub fn serial_status(&self, endpoint: Endpoint) -> Option<SerialStatus> {
        let (_, cable) = self
            .links()
            .find(|(_, cable)| cable.medium == Medium::Serial && cable.ends.contains(&endpoint))?;
        let [dce, dte] = cable.ends;
        let (role, peer) = if dce == endpoint {
            (SerialRole::Dce, dte)
        } else {
            (SerialRole::Dte, dce)
        };
        Some(SerialStatus {
            role,
            peer,
            clock_bps: self.port_clock(dce, false),
            state: self.link_state(endpoint)?,
        })
    }

    pub fn port_clock(&self, endpoint: Endpoint, startup: bool) -> Option<u32> {
        let config = self.configs.get(&endpoint.node)?;
        let config = if startup {
            &config.startup
        } else {
            &config.running
        };
        config.serial_clocks.get(&endpoint.port).copied()
    }

    pub fn set_running_clock(
        &mut self,
        endpoint: Endpoint,
        clock_bps: Option<u32>,
    ) -> Result<(), Error> {
        let connected_dce = self
            .serial_status(endpoint)
            .is_some_and(|port| port.role == SerialRole::Dce);
        if !self.serial_port(endpoint)
            || (clock_bps.is_some() && !connected_dce)
            || clock_bps.is_some_and(|bps| !SERIAL_CLOCK_RATES.contains(&bps))
        {
            return Err(Error::InvalidSerialClock);
        }
        let clocks = &mut self
            .configs
            .entry(endpoint.node)
            .or_default()
            .running
            .serial_clocks;
        if let Some(bps) = clock_bps {
            clocks.insert(endpoint.port, bps);
        } else {
            clocks.remove(&endpoint.port);
        }
        self.prune(endpoint.node);
        Ok(())
    }

    pub fn has_serial_clock(&self) -> bool {
        self.configs.values().any(|config| {
            !config.running.serial_clocks.is_empty() || !config.startup.serial_clocks.is_empty()
        })
    }

    pub fn set_running_port(&mut self, endpoint: Endpoint, enabled: bool) -> Result<(), Error> {
        if !self.configurable(endpoint) {
            return Err(Error::UnknownPort);
        }
        if enabled {
            if let Some(config) = self.configs.get_mut(&endpoint.node) {
                config.running.disabled_ports.remove(&endpoint.port);
            }
            self.prune(endpoint.node);
        } else {
            self.configs
                .entry(endpoint.node)
                .or_default()
                .running
                .disabled_ports
                .insert(endpoint.port);
        }
        Ok(())
    }

    fn accepts_host_ipv4(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|node| matches!(node.profile, Profile::Computer | Profile::Server))
    }

    pub fn host_ipv4(&self, node: NodeId, startup: bool) -> Option<HostIpv4> {
        let config = self.configs.get(&node)?;
        if startup {
            config.startup.host_ipv4
        } else {
            config.running.host_ipv4
        }
    }

    pub fn set_running_host_ipv4(
        &mut self,
        node: NodeId,
        value: Option<HostIpv4>,
    ) -> Result<(), Error> {
        if !self.accepts_host_ipv4(node) {
            return Err(Error::InvalidIpv4);
        }
        if let Some(value) = value {
            HostIpv4::new(value.address, value.prefix)?;
        }
        let running = &mut self.configs.entry(node).or_default().running;
        running.host_ipv4 = value;
        if let Some(gateway) = running.host_gateway
            && !value.is_some_and(|interface| routing::valid_gateway(interface, gateway))
        {
            running.host_gateway = None;
        }
        running.dhcp_client = false;
        self.prune(node);
        Ok(())
    }

    fn permits_dhcp_client(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|node| node.profile == Profile::Computer)
    }

    fn permits_dhcp_service(&self, end: Endpoint) -> bool {
        self.node(end.node).is_some_and(|node| {
            matches!(node.profile, Profile::Server | Profile::Router)
                && node.port(end.port).map(|p| p.medium) == Some(Medium::Copper)
        })
    }

    pub fn dhcp_client(&self, node: NodeId, startup: bool) -> bool {
        self.config_for(node, startup)
            .is_some_and(|state| state.dhcp_client)
    }

    pub fn set_running_dhcp_client(&mut self, node: NodeId, enabled: bool) -> Result<(), Error> {
        if !self.permits_dhcp_client(node) {
            return Err(Error::InvalidDhcpEndpoint);
        }
        let running = &mut self.configs.entry(node).or_default().running;
        if enabled {
            running.host_ipv4 = None;
            running.host_gateway = None;
            running.host_dns = None;
        }
        running.dhcp_client = enabled;
        self.prune(node);
        Ok(())
    }

    pub fn dhcp_pool(&self, end: Endpoint, startup: bool) -> Option<&DhcpPool> {
        self.config_for(end.node, startup)?
            .dhcp_pools
            .get(&end.port)
    }

    pub fn set_running_dhcp_pool(
        &mut self,
        end: Endpoint,
        pool: Option<DhcpPool>,
    ) -> Result<(), Error> {
        if !self.permits_dhcp_service(end) {
            return Err(Error::InvalidDhcpEndpoint);
        }
        let running = &mut self.configs.entry(end.node).or_default().running;
        if pool.is_some() && running.router_dhcp.is_some() {
            return Err(Error::InvalidDhcpEndpoint);
        }
        let pools = &mut running.dhcp_pools;
        if let Some(pool) = pool {
            pools.insert(end.port, pool);
        } else {
            pools.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn has_dhcp_settings(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| ports.dhcp_client || !ports.dhcp_pools.is_empty())
        })
    }

    pub fn has_dhcp_reservations(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup].into_iter().any(|ports| {
                ports
                    .dhcp_pools
                    .values()
                    .any(|pool| !pool.reservations().is_empty())
                    || ports
                        .router_dhcp
                        .as_ref()
                        .is_some_and(RouterDhcp::has_reservations)
            })
        })
    }

    pub fn has_dhcp_option_150(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup].into_iter().any(|ports| {
                ports
                    .dhcp_pools
                    .values()
                    .any(|pool| pool.tftp_server().is_some())
                    || ports.router_dhcp.as_ref().is_some_and(|model| {
                        model
                            .pools()
                            .any(|(_, subnet)| subnet.tftp_server.is_some())
                    })
            })
        })
    }

    pub fn router_dhcp(&self, node: NodeId, startup: bool) -> Option<&RouterDhcp> {
        self.config_for(node, startup)?.router_dhcp.as_ref()
    }

    pub fn set_running_router_dhcp(
        &mut self,
        node: NodeId,
        model: RouterDhcp,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Router)
        {
            return Err(Error::InvalidDhcpEndpoint);
        }
        let running = &mut self.configs.entry(node).or_default().running;
        if !model.is_empty() && !running.dhcp_pools.is_empty() {
            return Err(Error::InvalidDhcpEndpoint);
        }
        running.router_dhcp = (!model.is_empty()).then_some(model);
        self.prune(node);
        Ok(())
    }

    pub fn has_router_dhcp_settings(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.router_dhcp.is_some() || config.startup.router_dhcp.is_some()
        })
    }

    pub fn effective_dhcp_pool(&self, end: Endpoint, startup: bool) -> Option<Cow<'_, DhcpPool>> {
        if !self.permits_dhcp_service(end) {
            return None;
        }
        if let Some(router) = self.router_dhcp(end.node, startup) {
            let ip = self.interface_ipv4(end, startup)?;
            return router.pool_for(ip).map(Cow::Owned);
        }
        self.dhcp_pool(end, startup).map(Cow::Borrowed)
    }

    fn permits_server_services(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Server)
    }

    pub fn dns_config(&self, node: NodeId, startup: bool) -> Option<&DnsConfig> {
        self.config_for(node, startup)?.dns.as_ref()
    }

    pub fn set_running_dns_config(
        &mut self,
        node: NodeId,
        config: Option<DnsConfig>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidDnsEndpoint);
        }
        self.configs.entry(node).or_default().running.dns = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_dns_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.dns.is_some() || config.startup.dns.is_some())
    }

    pub fn has_dns_ipv6_records(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| ports.dns.as_ref().is_some_and(|dns| dns.zone.has_ipv6()))
        })
    }

    pub fn has_dns_alias_records(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| ports.dns.as_ref().is_some_and(|dns| dns.zone.has_aliases()))
        })
    }

    pub fn has_dns_extra_records(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup].into_iter().any(|ports| {
                ports
                    .dns
                    .as_ref()
                    .is_some_and(|dns| dns.zone.has_extra_records())
            })
        })
    }

    pub fn http_config(&self, node: NodeId, startup: bool) -> Option<&http::Config> {
        self.config_for(node, startup)?.http.as_ref()
    }

    fn http_bytes(config: Option<&http::Config>) -> usize {
        config.map_or(0, |config| config.files.total_bytes())
    }

    fn total_http_bytes(&self) -> usize {
        self.configs
            .values()
            .map(|config| {
                Self::http_bytes(config.running.http.as_ref())
                    + Self::http_bytes(config.startup.http.as_ref())
            })
            .sum()
    }

    pub fn available_http_bytes(&self) -> usize {
        http::MAX_PROJECT_HTTP_BYTES.saturating_sub(self.total_http_bytes())
    }

    pub fn set_running_http_config(
        &mut self,
        node: NodeId,
        config: Option<http::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidHttpEndpoint);
        }
        if self
            .total_http_bytes()
            .saturating_sub(Self::http_bytes(self.http_config(node, false)))
            + Self::http_bytes(config.as_ref())
            > http::MAX_PROJECT_HTTP_BYTES
        {
            return Err(Error::HttpProjectStorageFull);
        }
        self.configs.entry(node).or_default().running.http = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_http_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.http.is_some() || config.startup.http.is_some())
    }

    pub fn has_http_assets(&self) -> bool {
        self.configs.values().any(|config| {
            [config.running.http.as_ref(), config.startup.http.as_ref()]
                .into_iter()
                .flatten()
                .any(|http| http.files.requires_assets_feature())
        })
    }

    pub fn tftp_config(&self, node: NodeId, startup: bool) -> Option<&tftp::Config> {
        self.config_for(node, startup)?.tftp.as_ref()
    }

    /// Settings for an offline reference clock; no clock samples are stored.
    pub fn ntp_config(&self, node: NodeId, startup: bool) -> Option<ntp::Config> {
        self.config_for(node, startup)?.ntp
    }

    pub fn set_running_ntp_config(
        &mut self,
        node: NodeId,
        config: Option<ntp::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidNtpEndpoint);
        }
        self.configs.entry(node).or_default().running.ntp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_ntp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.ntp.is_some() || config.startup.ntp.is_some())
    }

    /// Settings for the offline, read-only virtual Server agent.
    pub fn snmp_config(&self, node: NodeId, startup: bool) -> Option<snmp::Config> {
        self.config_for(node, startup)?.snmp
    }

    pub fn set_running_snmp_config(
        &mut self,
        node: NodeId,
        config: Option<snmp::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidSnmpEndpoint);
        }
        self.configs.entry(node).or_default().running.snmp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_snmp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.snmp.is_some() || config.startup.snmp.is_some())
    }

    /// Settings for the offline virtual authentication exercises.
    pub fn aaa_config(&self, node: NodeId, startup: bool) -> Option<aaa::Config> {
        self.config_for(node, startup)?.aaa
    }

    pub fn set_running_aaa_config(
        &mut self,
        node: NodeId,
        config: Option<aaa::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidAaaEndpoint);
        }
        self.configs.entry(node).or_default().running.aaa = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_aaa_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.aaa.is_some() || config.startup.aaa.is_some())
    }

    pub fn management(&self, node: NodeId, startup: bool) -> Option<&crate::management::Config> {
        self.config_for(node, startup)?.management.as_ref()
    }

    pub fn set_running_management(
        &mut self,
        node: NodeId,
        config: crate::management::Config,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| matches!(device.profile, Profile::Router | Profile::Switch))
            || !config.valid()
            || (config.aux != crate::management::Line::default()
                && self
                    .node(node)
                    .is_none_or(|device| device.profile != Profile::Router))
        {
            return Err(Error::InvalidRemoteConsoleEndpoint);
        }
        self.configs.entry(node).or_default().running.management =
            (config != crate::management::Config::default()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_management(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.management.is_some() || config.startup.management.is_some()
        })
    }

    pub fn has_extended_management_lines(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup].into_iter().any(|ports| {
                ports
                    .management
                    .as_ref()
                    .is_some_and(crate::management::Config::has_extended_lines)
            })
        })
    }

    fn permits_remote_console(&self, at: Endpoint) -> bool {
        self.node(at.node).is_some_and(|node| match node.profile {
            Profile::Router => self.copper_port(at),
            Profile::Server => at.port == 0 && self.copper_port(at),
            _ => false,
        })
    }

    pub fn remote_console(&self, node: NodeId, startup: bool) -> Option<remote_console::Config> {
        self.config_for(node, startup)?.remote_console
    }

    pub fn set_running_remote_console(
        &mut self,
        node: NodeId,
        config: Option<remote_console::Config>,
    ) -> Result<(), Error> {
        if self
            .node(node)
            .is_none_or(|node| !matches!(node.profile, Profile::Router | Profile::Server))
            || config.is_some_and(|cfg| {
                !self.permits_remote_console(Endpoint {
                    node,
                    port: cfg.interface(),
                })
            })
        {
            return Err(Error::InvalidRemoteConsoleEndpoint);
        }
        self.configs.entry(node).or_default().running.remote_console = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_remote_console(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.remote_console.is_some() || config.startup.remote_console.is_some()
        })
    }

    fn permits_voice(&self, id: NodeId, config: &voip::Config) -> bool {
        self.node(id).is_some_and(|device| {
            matches!(
                (device.profile, config),
                (Profile::Router, voip::Config::Controller { .. })
                    | (Profile::Router, voip::Config::Cme { .. })
                    | (Profile::Computer, voip::Config::Phone { .. })
            ) && match config {
                voip::Config::Cme { settings } => settings.valid(),
                _ => true,
            }
        })
    }

    pub fn voip(&self, node: NodeId, startup: bool) -> Option<&voip::Config> {
        self.config_for(node, startup)?.voip.as_ref()
    }

    /// Stores an intended setup; registration and call state are never saved.
    pub fn set_running_voip(
        &mut self,
        node: NodeId,
        config: Option<voip::Config>,
    ) -> Result<(), Error> {
        if self.node(node).is_none_or(|device| {
            !matches!(device.profile, Profile::Router | Profile::Computer)
                && device.model != Some(crate::EquipmentModel::WirelessAccessPoint)
        }) || config
            .as_ref()
            .is_some_and(|voice| !self.permits_voice(node, voice))
        {
            return Err(Error::InvalidVoiceRole);
        }
        self.configs.entry(node).or_default().running.voip = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_voip(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.voip.is_some() || config.startup.voip.is_some())
    }

    /// A client may use its virtual radio when it has no wired Ethernet
    /// attachment. Smartphones have no physical Ethernet connector.
    pub fn wireless_client_available(&self, node: NodeId) -> bool {
        self.permits_wireless(node, wireless::Role::Client)
            && (self
                .node(node)
                .is_some_and(|n| n.model == Some(crate::EquipmentModel::Smartphone))
                || self.is_port_free(Endpoint { node, port: 0 }))
    }

    /// Prepare a disposable packet-engine snapshot. Radio-only smartphones
    /// have no Ethernet jack; the shared Ethernet packet engine needs a
    /// synthetic adapter, so only a cloned snapshot gets the generic host
    /// manifest. Callers must never persist this projection.
    pub fn wireless_packet_host(&mut self, node: NodeId) -> Result<(), Error> {
        if !self.wireless_client_available(node) {
            return Err(Error::InvalidWirelessRole);
        }
        if let Some(device) = self.topology.nodes.get_mut(&node)
            && device.model == Some(crate::EquipmentModel::Smartphone)
        {
            device.model = None;
        }
        // Ethernet administrative state does not disable the independent radio.
        self.set_running_port(Endpoint { node, port: 0 }, true)?;
        Ok(())
    }

    fn permits_wireless(&self, node: NodeId, role: wireless::Role) -> bool {
        self.node(node).is_some_and(|device| {
            device.model != Some(crate::EquipmentModel::IpPhone)
                && (matches!(
                    (device.profile, role),
                    (Profile::Router, wireless::Role::AccessPoint)
                        | (Profile::Computer, wireless::Role::Client)
                ) || (device.model == Some(crate::EquipmentModel::WirelessAccessPoint)
                    && role == wireless::Role::AccessPoint))
        })
    }

    /// Only settings for a schematic; no association is stored here.
    pub fn wireless(&self, node: NodeId, startup: bool) -> Option<&wireless::Config> {
        self.config_for(node, startup)?.wireless.as_ref()
    }

    pub fn set_running_wireless(
        &mut self,
        node: NodeId,
        config: Option<wireless::Config>,
    ) -> Result<(), Error> {
        if self.node(node).is_none_or(|device| {
            !matches!(device.profile, Profile::Router | Profile::Computer)
                && device.model != Some(crate::EquipmentModel::WirelessAccessPoint)
        }) || config
            .as_ref()
            .is_some_and(|cfg| !self.permits_wireless(node, cfg.role))
        {
            return Err(Error::InvalidWirelessRole);
        }
        self.configs.entry(node).or_default().running.wireless = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_wireless(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.wireless.is_some() || config.startup.wireless.is_some())
    }

    pub fn has_wireless_ipv4(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|snapshot| {
                    snapshot
                        .wireless
                        .as_ref()
                        .is_some_and(|radio| radio.ipv4.is_some())
                })
        })
    }

    /// Server collector settings only; journal rows are not part of a project.
    pub fn syslog_config(&self, node: NodeId, startup: bool) -> Option<syslog::Config> {
        self.config_for(node, startup)?.syslog
    }

    pub fn set_running_syslog_config(
        &mut self,
        node: NodeId,
        config: Option<syslog::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidSyslogEndpoint);
        }
        self.configs.entry(node).or_default().running.syslog = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_syslog_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.syslog.is_some() || config.startup.syslog.is_some())
    }

    pub fn mail_config(&self, node: NodeId, startup: bool) -> Option<&mail::Config> {
        self.config_for(node, startup)?.mail.as_ref()
    }

    pub fn set_running_mail_config(
        &mut self,
        node: NodeId,
        config: Option<mail::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidMailEndpoint);
        }
        self.configs.entry(node).or_default().running.mail = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_mail_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.mail.is_some() || config.startup.mail.is_some())
    }

    fn tftp_bytes(config: Option<&tftp::Config>) -> usize {
        config.map_or(0, |service| service.files.total_bytes())
    }

    fn total_tftp_bytes(&self) -> usize {
        self.configs
            .values()
            .map(|config| {
                Self::tftp_bytes(config.running.tftp.as_ref())
                    + Self::tftp_bytes(config.startup.tftp.as_ref())
            })
            .sum()
    }

    pub fn available_tftp_bytes(&self) -> usize {
        tftp::MAX_PROJECT_TFTP_BYTES.saturating_sub(self.total_tftp_bytes())
    }

    pub fn set_running_tftp_config(
        &mut self,
        node: NodeId,
        config: Option<tftp::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidTftpEndpoint);
        }
        if self.total_tftp_bytes() - Self::tftp_bytes(self.tftp_config(node, false))
            + Self::tftp_bytes(config.as_ref())
            > tftp::MAX_PROJECT_TFTP_BYTES
        {
            return Err(Error::TftpProjectStorageFull);
        }
        self.configs.entry(node).or_default().running.tftp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_tftp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.tftp.is_some() || config.startup.tftp.is_some())
    }

    /// Server-only offline FTP root, independent from virtual TFTP.
    pub fn ftp_config(&self, node: NodeId, startup: bool) -> Option<&ftp::Config> {
        self.config_for(node, startup)?.ftp.as_ref()
    }

    fn ftp_bytes(config: Option<&ftp::Config>) -> usize {
        config.map_or(0, |service| service.files.total_bytes())
    }

    fn total_ftp_bytes(&self) -> usize {
        self.configs
            .values()
            .map(|config| {
                Self::ftp_bytes(config.running.ftp.as_ref())
                    + Self::ftp_bytes(config.startup.ftp.as_ref())
            })
            .sum()
    }

    pub fn available_ftp_bytes(&self) -> usize {
        ftp::MAX_PROJECT_FTP_BYTES.saturating_sub(self.total_ftp_bytes())
    }

    pub fn set_running_ftp_config(
        &mut self,
        node: NodeId,
        config: Option<ftp::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidFtpEndpoint);
        }
        if self.total_ftp_bytes() - Self::ftp_bytes(self.ftp_config(node, false))
            + Self::ftp_bytes(config.as_ref())
            > ftp::MAX_PROJECT_FTP_BYTES
        {
            return Err(Error::FtpProjectStorageFull);
        }
        self.configs.entry(node).or_default().running.ftp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_ftp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.ftp.is_some() || config.startup.ftp.is_some())
    }

    pub fn has_host_ipv4(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.host_ipv4.is_some() || config.startup.host_ipv4.is_some())
    }

    fn config_for(&self, node: NodeId, startup: bool) -> Option<&PortConfig> {
        self.configs.get(&node).map(|config| {
            if startup {
                &config.startup
            } else {
                &config.running
            }
        })
    }

    fn accepts_switch_vlan(&self, node: NodeId, config: &SwitchConfig) -> bool {
        self.node(node)
            .is_some_and(|node| node.profile == Profile::Switch)
            && config.valid(|port| self.copper_port(Endpoint { node, port }))
    }

    /// VLAN 1 / untagged access is implicit when no override is present.
    pub fn switch_vlan(&self, node: NodeId, startup: bool) -> Option<&SwitchConfig> {
        self.config_for(node, startup)?.switch_vlan.as_ref()
    }

    pub fn set_running_switch_vlan(
        &mut self,
        node: NodeId,
        config: SwitchConfig,
    ) -> Result<(), Error> {
        if !self.accepts_switch_vlan(node, &config)
            || self
                .dtp(node, false)
                .is_some_and(|dtp| !Self::dtp_matches_vlan(dtp, Some(&config)))
            || self.port_security(node, false).is_some_and(|security| {
                security
                    .ports()
                    .any(|(port, _)| !matches!(config.port(port), crate::vlan::Port::Access { .. }))
            })
            || self.dhcp_snooping(node, false).is_some_and(|policy| {
                self.config_for(node, false).is_none_or(|running| {
                    !self.accepts_dhcp_snooping(
                        node,
                        policy,
                        Some(&config),
                        &running.dtp,
                        running.aggregation.as_ref(),
                    )
                })
            })
        {
            return Err(Error::InvalidSwitchVlan);
        }
        let override_config = (config != SwitchConfig::default()).then_some(config);
        self.configs.entry(node).or_default().running.switch_vlan = override_config;
        self.prune(node);
        Ok(())
    }

    pub fn has_switch_vlan(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.switch_vlan.is_some() || config.startup.switch_vlan.is_some()
        })
    }

    pub fn vtp(&self, node: NodeId, startup: bool) -> Option<&vtp::Config> {
        self.config_for(node, startup)?.vtp.as_ref()
    }

    pub fn set_running_vtp(
        &mut self,
        node: NodeId,
        config: Option<vtp::Config>,
    ) -> Result<(), Error> {
        if !self.accepts_vtp(node) {
            return Err(Error::InvalidVtp);
        }
        self.configs.entry(node).or_default().running.vtp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_vtp(&self) -> bool {
        self.configs
            .values()
            .any(|entry| entry.running.vtp.is_some() || entry.startup.vtp.is_some())
    }

    fn accepts_vtp(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|node| node.profile == Profile::Switch)
    }

    fn dtp_matches_vlan(dtp: &dtp::Config, vlan: Option<&SwitchConfig>) -> bool {
        dtp.ports().all(|(port, setting)| {
            let vlan = vlan.map(|vlan| vlan.port(port)).unwrap_or_default();
            matches!(
                (setting, vlan),
                (dtp::Port::Dynamic { .. }, crate::vlan::Port::Access { .. })
                    | (dtp::Port::OfferTrunk, crate::vlan::Port::Trunk { .. })
            )
        })
    }

    fn accepts_dtp(
        &self,
        node: NodeId,
        config: &dtp::Config,
        vlan: Option<&SwitchConfig>,
        aggregation: Option<&aggregation::Config>,
        security: Option<&port_security::Config>,
    ) -> bool {
        self.node(node)
            .is_some_and(|node| node.profile == Profile::Switch)
            && Self::dtp_matches_vlan(config, vlan)
            && config.ports().all(|(port, _)| {
                self.copper_port(Endpoint { node, port })
                    && aggregation.is_none_or(|cfg| cfg.member(port).is_none())
                    && security.is_none_or(|cfg| cfg.port(port).is_none())
            })
    }

    pub fn dtp(&self, node: NodeId, startup: bool) -> Option<&dtp::Config> {
        let config = &self.config_for(node, startup)?.dtp;
        (!config.is_empty()).then_some(config)
    }

    pub fn set_running_dtp(&mut self, node: NodeId, config: dtp::Config) -> Result<(), Error> {
        if !self.accepts_dtp(
            node,
            &config,
            self.switch_vlan(node, false),
            self.aggregation(node, false),
            self.port_security(node, false),
        ) || self.dhcp_snooping(node, false).is_some_and(|policy| {
            !self.accepts_dhcp_snooping(
                node,
                policy,
                self.switch_vlan(node, false),
                &config,
                self.aggregation(node, false),
            )
        }) {
            return Err(Error::InvalidDtp);
        }
        self.configs.entry(node).or_default().running.dtp = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_dtp(&self) -> bool {
        self.configs
            .values()
            .any(|config| !config.running.dtp.is_empty() || !config.startup.dtp.is_empty())
    }

    fn accepts_spanning_tree(&self, node: NodeId, config: &spanning_tree::Config) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Switch)
            && config
                .path_costs()
                .all(|(port, _)| self.copper_port(Endpoint { node, port }))
    }

    /// No configured spanning tree means compatibility mode for legacy projects.
    pub fn spanning_tree(&self, node: NodeId, startup: bool) -> Option<&spanning_tree::Config> {
        self.config_for(node, startup)?.spanning_tree.as_ref()
    }

    pub fn set_running_spanning_tree(
        &mut self,
        node: NodeId,
        config: Option<spanning_tree::Config>,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Switch)
            || config
                .as_ref()
                .is_some_and(|config| !self.accepts_spanning_tree(node, config))
        {
            return Err(Error::InvalidSpanningTree);
        }
        self.configs.entry(node).or_default().running.spanning_tree = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_spanning_tree(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.spanning_tree.is_some() || config.startup.spanning_tree.is_some()
        })
    }

    fn accepts_aggregation(&self, node: NodeId, config: &aggregation::Config) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Switch)
            && config
                .groups()
                .iter()
                .flat_map(|group| group.members())
                .all(|&port| self.copper_port(Endpoint { node, port }))
    }

    pub fn aggregation(&self, node: NodeId, startup: bool) -> Option<&aggregation::Config> {
        self.config_for(node, startup)?.aggregation.as_ref()
    }

    pub fn set_running_aggregation(
        &mut self,
        node: NodeId,
        config: aggregation::Config,
    ) -> Result<(), Error> {
        if !self.accepts_aggregation(node, &config)
            || self
                .dtp(node, false)
                .is_some_and(|dtp| dtp.ports().any(|(port, _)| config.member(port).is_some()))
            || self.port_security(node, false).is_some_and(|security| {
                security
                    .ports()
                    .any(|(port, _)| config.member(port).is_some())
            })
            || self.dhcp_snooping(node, false).is_some_and(|policy| {
                self.config_for(node, false).is_none_or(|running| {
                    !self.accepts_dhcp_snooping(
                        node,
                        policy,
                        running.switch_vlan.as_ref(),
                        &running.dtp,
                        Some(&config),
                    )
                })
            })
        {
            return Err(Error::InvalidAggregation);
        }
        self.configs.entry(node).or_default().running.aggregation =
            (!config.is_empty()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_aggregation(&self) -> bool {
        self.configs.values().any(|config| {
            config.running.aggregation.is_some() || config.startup.aggregation.is_some()
        })
    }

    fn accepts_port_security(
        &self,
        node: NodeId,
        config: &port_security::Config,
        vlan: Option<&SwitchConfig>,
        aggregation: Option<&aggregation::Config>,
    ) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Switch)
            && config.ports().all(|(port, _)| {
                self.copper_port(Endpoint { node, port })
                    && vlan.is_none_or(|vlan| {
                        matches!(vlan.port(port), crate::vlan::Port::Access { .. })
                    })
                    && aggregation.is_none_or(|aggregation| aggregation.member(port).is_none())
            })
    }

    pub fn port_security(&self, node: NodeId, startup: bool) -> Option<&port_security::Config> {
        self.config_for(node, startup)?.port_security.as_ref()
    }

    pub fn set_running_port_security(
        &mut self,
        node: NodeId,
        config: port_security::Config,
    ) -> Result<(), Error> {
        if !self.accepts_port_security(
            node,
            &config,
            self.switch_vlan(node, false),
            self.aggregation(node, false),
        ) || self
            .dtp(node, false)
            .is_some_and(|dtp| config.ports().any(|(port, _)| dtp.port(port).is_some()))
        {
            return Err(Error::InvalidPortSecurity);
        }
        self.configs.entry(node).or_default().running.port_security =
            (!config.is_empty()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_port_security(&self) -> bool {
        self.configs
            .values()
            .any(|cfg| cfg.running.port_security.is_some() || cfg.startup.port_security.is_some())
    }

    fn accepts_discovery(&self, node: NodeId, config: &discovery::Config) -> bool {
        self.node(node)
            .is_some_and(|device| matches!(device.profile, Profile::Router | Profile::Switch))
            && config.ports().all(|(port, policy)| {
                self.copper_port(Endpoint { node, port }) && policy != discovery::Port::default()
            })
    }

    pub fn discovery(&self, node: NodeId, startup: bool) -> Option<&discovery::Config> {
        self.config_for(node, startup)?.discovery.as_ref()
    }

    pub fn set_running_discovery(
        &mut self,
        node: NodeId,
        config: discovery::Config,
    ) -> Result<(), Error> {
        if !self.accepts_discovery(node, &config) {
            return Err(Error::InvalidDiscovery);
        }
        self.configs.entry(node).or_default().running.discovery =
            (!config.is_empty()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_discovery(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.discovery.is_some() || config.startup.discovery.is_some())
    }

    fn accepts_acl(&self, node: NodeId, config: &acl::Config) -> bool {
        self.node(node)
            .is_some_and(|device| matches!(device.profile, Profile::Router | Profile::Switch))
            && config
                .ports()
                .all(|port| self.permits_interface_ipv4(Endpoint { node, port }))
    }

    pub fn acl(&self, node: NodeId, startup: bool) -> Option<&acl::Config> {
        self.config_for(node, startup)?.acl.as_ref()
    }

    pub fn set_running_acl(&mut self, node: NodeId, config: acl::Config) -> Result<(), Error> {
        if !self.accepts_acl(node, &config) {
            return Err(Error::InvalidAcl);
        }
        let override_config = (config != acl::Config::default()).then_some(config);
        self.configs.entry(node).or_default().running.acl = override_config;
        self.prune(node);
        Ok(())
    }

    pub fn has_acl(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.acl.is_some() || config.startup.acl.is_some())
    }

    pub fn nat(&self, node: NodeId, startup: bool) -> Option<&nat::Config> {
        self.config_for(node, startup)?.nat.as_ref()
    }

    fn accepts_nat(
        &self,
        node: NodeId,
        config: &nat::Config,
        addresses: &BTreeMap<u16, HostIpv4>,
        subinterfaces: Option<&subinterface::Config>,
    ) -> bool {
        self.node(node).is_some_and(|device| {
            device.profile == Profile::Router
                && config.ports().all(|(port, _)| {
                    device.port(port).is_some_and(|descriptor| {
                        matches!(descriptor.medium, Medium::Copper | Medium::Fiber)
                    }) && addresses.contains_key(&port)
                        && !subinterfaces.is_some_and(|items| items.uses_parent(port))
                })
                && addresses
                    .values()
                    .all(|ip| !config.translates_address(ip.address()))
                && !subinterfaces.is_some_and(|items| {
                    items
                        .interfaces()
                        .iter()
                        .any(|item| config.translates_address(item.ipv4.address()))
                })
        })
    }

    pub fn set_running_nat(
        &mut self,
        node: NodeId,
        config: Option<nat::Config>,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            || config.as_ref().is_some_and(|nat| {
                self.config_for(node, false).is_none_or(|ports| {
                    !self.accepts_nat(
                        node,
                        nat,
                        &ports.interface_ipv4,
                        ports.subinterfaces.as_ref(),
                    )
                })
            })
        {
            return Err(Error::InvalidNat);
        }
        self.configs.entry(node).or_default().running.nat = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_nat(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.nat.is_some() || config.startup.nat.is_some())
    }

    fn accepts_dhcp_snooping(
        &self,
        node: NodeId,
        config: &dhcp_snooping::Config,
        vlans: Option<&SwitchConfig>,
        dynamic: &dtp::Config,
        aggregation: Option<&aggregation::Config>,
    ) -> bool {
        let defaults = SwitchConfig::default();
        let vlans = vlans.unwrap_or(&defaults);
        self.node(node).is_some_and(|device| device.profile == Profile::Switch)
            && config.vlans().iter().all(|entry| {
                vlans.registry().contains(entry.vlan) && entry.trusted.iter().all(|&port| {
                    self.copper_port(Endpoint { node, port })
                        && matches!(vlans.port_policy(port), crate::vlan::Port::Access { id } if *id == entry.vlan)
                        && dynamic.port(port).is_none()
                        && aggregation.is_none_or(|config| config.member(port).is_none())
                })
            })
    }

    pub fn dhcp_snooping(&self, node: NodeId, startup: bool) -> Option<&dhcp_snooping::Config> {
        self.config_for(node, startup)?.dhcp_snooping.as_ref()
    }

    pub fn set_running_dhcp_snooping(
        &mut self,
        node: NodeId,
        config: Option<dhcp_snooping::Config>,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Switch)
            || config.as_ref().is_some_and(|config| {
                let defaults = dtp::Config::default();
                !self.accepts_dhcp_snooping(
                    node,
                    config,
                    self.switch_vlan(node, false),
                    self.dtp(node, false).unwrap_or(&defaults),
                    self.aggregation(node, false),
                )
            })
        {
            return Err(Error::InvalidDhcpSnooping);
        }
        self.configs.entry(node).or_default().running.dhcp_snooping = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_dhcp_snooping(&self) -> bool {
        self.configs
            .values()
            .any(|cfg| cfg.running.dhcp_snooping.is_some() || cfg.startup.dhcp_snooping.is_some())
    }

    pub fn firewall(&self, node: NodeId, startup: bool) -> Option<&firewall::Config> {
        self.config_for(node, startup)?.firewall.as_ref()
    }

    fn accepts_firewall(
        &self,
        node: NodeId,
        config: &firewall::Config,
        addresses: &BTreeMap<u16, HostIpv4>,
        subinterfaces: Option<&subinterface::Config>,
    ) -> bool {
        self.node(node).is_some_and(|device| {
            device.profile == Profile::Router
                && config.members().iter().all(|member| {
                    let port = member.port;
                    device
                        .port(port)
                        .is_some_and(|descriptor| descriptor.medium == Medium::Copper)
                        && addresses.contains_key(&port)
                        && !subinterfaces.is_some_and(|items| items.uses_parent(port))
                })
        })
    }

    pub fn set_running_firewall(
        &mut self,
        node: NodeId,
        config: Option<firewall::Config>,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            || config.as_ref().is_some_and(|firewall| {
                self.config_for(node, false).is_none_or(|ports| {
                    !self.accepts_firewall(
                        node,
                        firewall,
                        &ports.interface_ipv4,
                        ports.subinterfaces.as_ref(),
                    )
                })
            })
        {
            return Err(Error::InvalidFirewall);
        }
        self.configs.entry(node).or_default().running.firewall = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_firewall(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.firewall.is_some() || config.startup.firewall.is_some())
    }

    fn accepts_inspection(&self, node: NodeId, config: &inspect::Config) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            && config
                .ports()
                .all(|port| self.permits_interface_ipv4(Endpoint { node, port }))
    }

    pub fn inspection(&self, node: NodeId, startup: bool) -> Option<&inspect::Config> {
        self.config_for(node, startup)?.inspect.as_ref()
    }

    pub fn set_running_inspection(
        &mut self,
        node: NodeId,
        config: inspect::Config,
    ) -> Result<(), Error> {
        if !self.accepts_inspection(node, &config) {
            return Err(Error::InvalidInspection);
        }
        self.configs.entry(node).or_default().running.inspect =
            (config != inspect::Config::default()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_inspection(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.inspect.is_some() || config.startup.inspect.is_some())
    }

    fn accepts_hostname(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|node| matches!(node.profile, Profile::Router | Profile::Switch))
    }

    pub fn valid_device_hostname(value: &str) -> bool {
        (1..=63).contains(&value.len())
            && value.as_bytes()[0].is_ascii_alphanumeric()
            && value.as_bytes()[value.len() - 1].is_ascii_alphanumeric()
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    }

    pub fn device_hostname(&self, node: NodeId, startup: bool) -> Option<&str> {
        self.config_for(node, startup)?.device_hostname.as_deref()
    }

    pub fn set_running_hostname(
        &mut self,
        node: NodeId,
        value: Option<String>,
    ) -> Result<(), Error> {
        if !self.accepts_hostname(node)
            || value
                .as_deref()
                .is_some_and(|name| !Self::valid_device_hostname(name))
        {
            return Err(Error::InvalidHostname);
        }
        self.configs
            .entry(node)
            .or_default()
            .running
            .device_hostname = value;
        self.prune(node);
        Ok(())
    }

    pub fn valid_interface_description(value: &str) -> bool {
        !value.trim().is_empty() && value.len() <= 80 && !value.chars().any(char::is_control)
    }
    fn permits_interface_description(&self, end: Endpoint) -> bool {
        self.node(end.node).is_some_and(|node| {
            matches!(node.profile, Profile::Router | Profile::Switch)
                && node.port(end.port).is_some_and(|port| port.short.is_some())
        })
    }
    pub fn interface_description(&self, end: Endpoint, startup: bool) -> Option<&str> {
        self.config_for(end.node, startup)?
            .interface_descriptions
            .get(&end.port)
            .map(String::as_str)
    }
    pub fn set_running_interface_description(
        &mut self,
        end: Endpoint,
        value: Option<String>,
    ) -> Result<(), Error> {
        if !self.permits_interface_description(end)
            || value
                .as_deref()
                .is_some_and(|value| !Self::valid_interface_description(value))
        {
            return Err(Error::InvalidName);
        }
        let map = &mut self
            .configs
            .entry(end.node)
            .or_default()
            .running
            .interface_descriptions;
        if let Some(value) = value {
            map.insert(end.port, value);
        } else {
            map.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }
    pub fn svi_description(
        &self,
        node: NodeId,
        vlan: crate::vlan::Id,
        startup: bool,
    ) -> Option<&str> {
        self.config_for(node, startup)?
            .svi_descriptions
            .get(&u16::from(vlan))
            .map(String::as_str)
    }
    pub fn svi_descriptions(
        &self,
        node: NodeId,
        startup: bool,
    ) -> impl Iterator<Item = (crate::vlan::Id, &str)> {
        self.config_for(node, startup)
            .into_iter()
            .flat_map(|ports| ports.svi_descriptions.iter())
            .filter_map(|(&vlan, description)| {
                Some((crate::vlan::Id::new(vlan)?, description.as_str()))
            })
    }
    pub fn set_running_svi_description(
        &mut self,
        node: NodeId,
        vlan: crate::vlan::Id,
        value: Option<String>,
    ) -> Result<(), Error> {
        if self
            .node(node)
            .is_none_or(|device| !device.supports_management_svi())
            || value
                .as_deref()
                .is_some_and(|value| !Self::valid_interface_description(value))
        {
            return Err(Error::InvalidName);
        }
        let map = &mut self
            .configs
            .entry(node)
            .or_default()
            .running
            .svi_descriptions;
        if let Some(value) = value {
            map.insert(u16::from(vlan), value);
        } else {
            map.remove(&u16::from(vlan));
        }
        self.prune(node);
        Ok(())
    }
    pub fn has_interface_descriptions(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup].into_iter().any(|ports| {
                !ports.interface_descriptions.is_empty() || !ports.svi_descriptions.is_empty()
            })
        })
    }

    pub fn permits_interface_ipv4(&self, end: Endpoint) -> bool {
        self.node(end.node)
            .is_some_and(|node| node.profile == Profile::Router)
            && self.configurable(end)
    }

    pub fn interface_ipv4(&self, end: Endpoint, startup: bool) -> Option<HostIpv4> {
        self.config_for(end.node, startup)?
            .interface_ipv4
            .get(&end.port)
            .copied()
    }

    pub fn set_running_interface_ipv4(
        &mut self,
        end: Endpoint,
        value: Option<HostIpv4>,
    ) -> Result<(), Error> {
        if !self.permits_interface_ipv4(end) {
            return Err(Error::InvalidIpv4);
        }
        if value.is_none()
            && self
                .firewall(end.node, false)
                .is_some_and(|config| config.zone(end.port).is_some())
        {
            return Err(Error::InvalidFirewall);
        }
        if self.nat(end.node, false).is_some_and(|config| match value {
            Some(ip) => config.translates_address(ip.address()),
            None => config.side(end.port).is_some(),
        }) {
            return Err(Error::InvalidNat);
        }
        if let (Some(ip), Some(subinterfaces)) = (value, self.subinterfaces(end.node, false)) {
            let net = routing::Network::containing(ip.address(), ip.prefix())
                .ok_or(Error::InvalidIpv4)?;
            if subinterfaces.uses_parent(end.port)
                || subinterfaces.interfaces().iter().any(|item| {
                    item.network()
                        .is_some_and(|other| subinterface::overlap(net, other))
                })
            {
                return Err(Error::InvalidSubinterface);
            }
        }
        let addresses = &mut self
            .configs
            .entry(end.node)
            .or_default()
            .running
            .interface_ipv4;
        if let Some(ip) = value {
            HostIpv4::new(ip.address(), ip.prefix())?;
            addresses.insert(end.port, ip);
        } else {
            addresses.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn permits_interface_ipv6(&self, end: Endpoint) -> bool {
        self.node(end.node).is_some_and(|node| {
            (node.model != Some(crate::EquipmentModel::IpPhone) || end.port == 0)
                && matches!(
                    node.profile,
                    Profile::Computer | Profile::Server | Profile::Router
                )
                && node
                    .port(end.port)
                    .is_some_and(|port| port.medium == Medium::Copper)
        })
    }

    pub fn interface_ipv6(&self, end: Endpoint, startup: bool) -> Option<ipv6::Interface> {
        self.config_for(end.node, startup)?
            .interface_ipv6
            .get(&end.port)
            .copied()
    }

    pub fn set_running_interface_ipv6(
        &mut self,
        end: Endpoint,
        config: Option<ipv6::Interface>,
    ) -> Result<(), Error> {
        if !self.permits_interface_ipv6(end) {
            return Err(Error::InvalidIpv6);
        }
        let mut candidate = self
            .config_for(end.node, false)
            .map(|config| config.interface_ipv6.clone())
            .unwrap_or_default();
        if let Some(config) = config {
            candidate.insert(end.port, config);
        } else {
            candidate.remove(&end.port);
        }
        if !self.accepts_ipv6_interfaces(end.node, &candidate) {
            return Err(Error::InvalidIpv6);
        }
        self.configs
            .entry(end.node)
            .or_default()
            .running
            .interface_ipv6 = candidate;
        self.prune(end.node);
        Ok(())
    }

    fn accepts_ipv6_interfaces(
        &self,
        node: NodeId,
        values: &BTreeMap<u16, ipv6::Interface>,
    ) -> bool {
        let mut unicast = BTreeSet::new();
        values.iter().all(|(&port, value)| {
            self.permits_interface_ipv6(Endpoint { node, port })
                && value
                    .unicast()
                    .is_none_or(|address| unicast.insert(address.address()))
        })
    }

    pub fn ipv6_discovery(&self, end: Endpoint, startup: bool) -> Option<ipv6::Discovery> {
        self.config_for(end.node, startup)?
            .ipv6_discovery
            .get(&end.port)
            .copied()
    }

    pub fn set_running_ipv6_discovery(
        &mut self,
        end: Endpoint,
        config: Option<ipv6::Discovery>,
    ) -> Result<(), Error> {
        if !self.permits_interface_ipv6(end)
            || config.is_some_and(|value| !self.accepts_ipv6_discovery(end, value))
        {
            return Err(Error::InvalidIpv6);
        }
        let ports = &mut self
            .configs
            .entry(end.node)
            .or_default()
            .running
            .ipv6_discovery;
        if let Some(config) = config {
            ports.insert(end.port, config);
        } else {
            ports.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    fn accepts_ipv6_discovery(&self, end: Endpoint, config: ipv6::Discovery) -> bool {
        self.permits_interface_ipv6(end)
            && config.is_valid()
            && self.node(end.node).is_some_and(|node| match config {
                ipv6::Discovery::Automatic {} => {
                    matches!(node.profile, Profile::Computer | Profile::Server)
                }
                ipv6::Discovery::Advertise { .. } => node.profile == Profile::Router,
            })
    }

    pub fn has_ipv6_discovery(&self) -> bool {
        self.configs.values().any(|config| {
            !config.running.ipv6_discovery.is_empty() || !config.startup.ipv6_discovery.is_empty()
        })
    }

    pub fn dhcpv6_dns(&self, end: Endpoint, startup: bool) -> Option<&ipv6::DhcpDns> {
        self.config_for(end.node, startup)?
            .dhcpv6_dns
            .get(&end.port)
    }

    pub fn active_dhcpv6_dns(&self) -> impl Iterator<Item = (Endpoint, &ipv6::DhcpDns)> {
        self.configs.iter().flat_map(|(&node, config)| {
            config
                .running
                .dhcpv6_dns
                .iter()
                .map(move |(&port, dns)| (Endpoint { node, port }, dns))
        })
    }

    pub fn set_running_dhcpv6_dns(
        &mut self,
        end: Endpoint,
        config: Option<ipv6::DhcpDns>,
    ) -> Result<(), Error> {
        if !self.accepts_dhcpv6_service(end) {
            return Err(Error::InvalidIpv6);
        }
        let ports = &mut self.configs.entry(end.node).or_default().running.dhcpv6_dns;
        if let Some(value) = config {
            ports.insert(end.port, value);
        } else {
            ports.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    fn accepts_dhcpv6_service(&self, end: Endpoint) -> bool {
        self.permits_interface_ipv6(end)
            && self
                .node(end.node)
                .is_some_and(|node| node.profile == Profile::Server)
    }

    pub fn has_dhcpv6_dns(&self) -> bool {
        self.configs.values().any(|config| {
            !config.running.dhcpv6_dns.is_empty() || !config.startup.dhcpv6_dns.is_empty()
        })
    }

    pub fn dhcpv6_pool(&self, end: Endpoint, startup: bool) -> Option<ipv6::DhcpPool> {
        self.config_for(end.node, startup)?
            .dhcpv6_pools
            .get(&end.port)
            .copied()
    }

    pub fn active_dhcpv6_pools(&self) -> impl Iterator<Item = (Endpoint, ipv6::DhcpPool)> {
        self.configs.iter().flat_map(|(&node, config)| {
            config
                .running
                .dhcpv6_pools
                .iter()
                .map(move |(&port, &pool)| (Endpoint { node, port }, pool))
        })
    }

    pub fn set_running_dhcpv6_pool(
        &mut self,
        end: Endpoint,
        config: Option<ipv6::DhcpPool>,
    ) -> Result<(), Error> {
        if !self.accepts_dhcpv6_service(end) {
            return Err(Error::InvalidIpv6);
        }
        let ports = &mut self
            .configs
            .entry(end.node)
            .or_default()
            .running
            .dhcpv6_pools;
        if let Some(value) = config {
            ports.insert(end.port, value);
        } else {
            ports.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn has_dhcpv6_pools(&self) -> bool {
        self.configs.values().any(|config| {
            !config.running.dhcpv6_pools.is_empty() || !config.startup.dhcpv6_pools.is_empty()
        })
    }

    pub fn active_ipv6_addresses(&self, node: NodeId) -> Vec<(Endpoint, ipv6::Address)> {
        self.config_for(node, false)
            .into_iter()
            .flat_map(|config| &config.interface_ipv6)
            .flat_map(|(&port, config)| {
                let end = Endpoint { node, port };
                config.addresses().filter_map(move |address| {
                    (self.link_state(end) == Some(LinkState::Up)).then_some((end, address))
                })
            })
            .collect()
    }

    pub fn has_interface_ipv6(&self) -> bool {
        self.configs.values().any(|config| {
            !config.running.interface_ipv6.is_empty() || !config.startup.interface_ipv6.is_empty()
        })
    }

    pub fn ipv6_routes(&self, node: NodeId, startup: bool) -> Option<&ipv6::RouteTable> {
        let routes = &self.config_for(node, startup)?.ipv6_routes;
        (!routes.is_empty()).then_some(routes)
    }

    pub fn set_running_ipv6_routes(
        &mut self,
        node: NodeId,
        routes: ipv6::RouteTable,
    ) -> Result<(), Error> {
        if !self.permits_ipv6_routes(node) || !self.accepts_ipv6_routes(node, &routes) {
            return Err(Error::InvalidRoute);
        }
        self.configs.entry(node).or_default().running.ipv6_routes = routes;
        self.prune(node);
        Ok(())
    }

    fn permits_ipv6_routes(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Router)
    }

    fn accepts_ipv6_routes(&self, node: NodeId, routes: &ipv6::RouteTable) -> bool {
        routes.is_empty()
            || (self.permits_ipv6_routes(node)
                && routes.routes().iter().all(|route| {
                    route
                        .port
                        .is_none_or(|port| self.permits_interface_ipv6(Endpoint { node, port }))
                }))
    }

    pub fn ipv6_gateway(&self, node: NodeId, startup: bool) -> Option<ipv6::HostGateway> {
        self.config_for(node, startup)?.ipv6_gateway
    }

    pub fn set_running_ipv6_gateway(
        &mut self,
        node: NodeId,
        gateway: Option<ipv6::HostGateway>,
    ) -> Result<(), Error> {
        if !self.permits_ipv6_gateway(node)
            || gateway.is_some_and(|value| !self.accepts_ipv6_gateway(node, value))
        {
            return Err(Error::InvalidRoute);
        }
        self.configs.entry(node).or_default().running.ipv6_gateway = gateway;
        self.prune(node);
        Ok(())
    }

    fn permits_ipv6_gateway(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|device| matches!(device.profile, Profile::Computer | Profile::Server))
    }

    fn accepts_ipv6_gateway(&self, node: NodeId, gateway: ipv6::HostGateway) -> bool {
        self.permits_ipv6_gateway(node)
            && gateway.valid()
            && self.permits_interface_ipv6(Endpoint {
                node,
                port: gateway.port,
            })
    }

    pub fn has_ipv6_routing(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| !ports.ipv6_routes.is_empty() || ports.ipv6_gateway.is_some())
        })
    }

    /// The saved table is independent of operational state. A disconnected
    /// connector or out-of-subnet next hop cannot install a route at runtime.
    pub fn select_ipv6_route(
        &self,
        node: NodeId,
        destination: std::net::Ipv6Addr,
        scope: Option<Endpoint>,
    ) -> Option<ipv6::Choice> {
        if scope.is_some_and(|port| port.node != node) {
            return None;
        }
        let mut routes: Vec<_> = self
            .ipv6_routes(node, false)
            .into_iter()
            .flat_map(ipv6::RouteTable::routes)
            .map(|route| route.scoped(node))
            .collect();
        if let Some(gateway) = self.ipv6_gateway(node, false) {
            routes.push(gateway.scoped(node));
        }
        ipv6::select(
            destination,
            scope,
            &self.active_ipv6_addresses(node),
            &routes,
        )
    }

    fn accepts_subinterfaces(
        &self,
        node: NodeId,
        subinterfaces: &subinterface::Config,
        addresses: Option<&BTreeMap<u16, HostIpv4>>,
    ) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            && subinterfaces.interfaces().iter().all(|interface| {
                self.copper_port(Endpoint {
                    node,
                    port: interface.id.parent,
                }) && interface.network().is_some_and(|network| {
                    addresses.is_none_or(|addresses| {
                        addresses.iter().all(|(&port, ip)| {
                            port != interface.id.parent
                                && routing::Network::containing(ip.address(), ip.prefix())
                                    .is_some_and(|physical| {
                                        !subinterface::overlap(network, physical)
                                    })
                        })
                    })
                })
            })
    }

    pub fn subinterfaces(&self, node: NodeId, startup: bool) -> Option<&subinterface::Config> {
        self.config_for(node, startup)?.subinterfaces.as_ref()
    }

    pub fn set_running_subinterfaces(
        &mut self,
        node: NodeId,
        config: subinterface::Config,
    ) -> Result<(), Error> {
        let addresses = self.config_for(node, false).map(|p| &p.interface_ipv4);
        if !self.accepts_subinterfaces(node, &config, addresses) {
            return Err(Error::InvalidSubinterface);
        }
        if self.firewall(node, false).is_some_and(|firewall| {
            addresses.is_none_or(|addresses| {
                !self.accepts_firewall(node, firewall, addresses, Some(&config))
            })
        }) {
            return Err(Error::InvalidFirewall);
        }
        if self.nat(node, false).is_some_and(|nat| {
            addresses.is_none_or(|addresses| !self.accepts_nat(node, nat, addresses, Some(&config)))
        }) {
            return Err(Error::InvalidNat);
        }
        self.configs.entry(node).or_default().running.subinterfaces =
            (!config.is_empty()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_subinterfaces(&self) -> bool {
        self.configs
            .values()
            .any(|cfg| cfg.running.subinterfaces.is_some() || cfg.startup.subinterfaces.is_some())
    }

    pub fn switch_interfaces(&self, node: NodeId, startup: bool) -> Option<&svi::Config> {
        self.config_for(node, startup)?.switch_interfaces.as_ref()
    }

    pub fn set_running_switch_interfaces(
        &mut self,
        node: NodeId,
        config: svi::Config,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.supports_management_svi())
        {
            return Err(Error::InvalidSwitchInterface);
        }
        self.configs
            .entry(node)
            .or_default()
            .running
            .switch_interfaces = (!config.is_empty()).then_some(config);
        self.prune(node);
        Ok(())
    }

    pub fn has_switch_interfaces(&self) -> bool {
        self.configs.values().any(|cfg| {
            cfg.running.switch_interfaces.is_some() || cfg.startup.switch_interfaces.is_some()
        })
    }

    /// Manually configured IPv4 resolver. DHCP resolver options are runtime
    /// lease state and deliberately not stored here.
    pub fn host_dns(&self, node: NodeId, startup: bool) -> Option<Ipv4Addr> {
        self.config_for(node, startup)?.host_dns
    }

    pub fn set_running_host_dns(
        &mut self,
        node: NodeId,
        resolver: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        if !self.accepts_host_ipv4(node)
            || resolver.is_some_and(|address| {
                !HostIpv4::valid_address(address) || self.dhcp_client(node, false)
            })
        {
            return Err(Error::InvalidIpv4);
        }
        self.configs.entry(node).or_default().running.host_dns = resolver;
        self.prune(node);
        Ok(())
    }

    pub fn has_host_dns(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.host_dns.is_some() || config.startup.host_dns.is_some())
    }

    pub fn host_gateway(&self, node: NodeId, startup: bool) -> Option<Ipv4Addr> {
        self.config_for(node, startup)?.host_gateway
    }

    pub fn set_running_host_gateway(
        &mut self,
        node: NodeId,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        if !self.accepts_host_ipv4(node)
            || gateway.is_some_and(|gateway| {
                !self
                    .host_ipv4(node, false)
                    .is_some_and(|interface| routing::valid_gateway(interface, gateway))
            })
        {
            return Err(Error::InvalidRoute);
        }
        self.configs.entry(node).or_default().running.host_gateway = gateway;
        self.prune(node);
        Ok(())
    }

    pub fn static_routes(&self, node: NodeId, startup: bool) -> Option<&routing::Table> {
        let routes = &self.config_for(node, startup)?.static_routes;
        (!routes.is_empty()).then_some(routes)
    }

    pub fn set_running_static_routes(
        &mut self,
        node: NodeId,
        routes: routing::Table,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Router)
        {
            return Err(Error::InvalidRoute);
        }
        self.configs.entry(node).or_default().running.static_routes = routes;
        self.prune(node);
        Ok(())
    }

    pub fn rip_config(&self, node: NodeId, startup: bool) -> Option<&rip::Config> {
        self.config_for(node, startup)?.rip.as_ref()
    }

    fn accepts_rip_config(&self, node: NodeId, config: &rip::Config) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            && config
                .passive_ports()
                .iter()
                .all(|&port| self.permits_interface_ipv4(Endpoint { node, port }))
    }

    pub fn set_running_rip_config(
        &mut self,
        node: NodeId,
        config: Option<rip::Config>,
    ) -> Result<(), Error> {
        if !self
            .node(node)
            .is_some_and(|device| device.profile == Profile::Router)
            || config
                .as_ref()
                .is_some_and(|config| !self.accepts_rip_config(node, config))
        {
            return Err(Error::InvalidRoute);
        }
        self.configs.entry(node).or_default().running.rip = config;
        self.prune(node);
        Ok(())
    }

    pub fn has_rip_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.rip.is_some() || config.startup.rip.is_some())
    }

    pub fn has_ripv1_settings(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running.rip, &config.startup.rip]
                .into_iter()
                .flatten()
                .any(|rip| rip.version() == rip::Version::V1)
        })
    }

    pub fn ripng_mode(&self, end: Endpoint, startup: bool) -> Option<crate::ripng::Mode> {
        self.config_for(end.node, startup)?
            .ripng
            .get(&end.port)
            .copied()
    }

    pub fn permits_ripng(&self, end: Endpoint) -> bool {
        self.node(end.node)
            .is_some_and(|node| node.profile == Profile::Router)
            && self.permits_interface_ipv6(end)
    }

    pub fn set_running_ripng_mode(
        &mut self,
        end: Endpoint,
        mode: Option<crate::ripng::Mode>,
    ) -> Result<(), Error> {
        if !self.permits_ripng(end) {
            return Err(Error::InvalidRoute);
        }
        let ports = &mut self.configs.entry(end.node).or_default().running.ripng;
        match mode {
            Some(mode) => {
                ports.insert(end.port, mode);
            }
            None => {
                ports.remove(&end.port);
            }
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn has_ripng_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| !config.running.ripng.is_empty() || !config.startup.ripng.is_empty())
    }

    /// The initial teaching model uses a stable, checked ID for both families.
    /// No address, labels, or runtime neighbor state are involved.
    pub fn ospf_router_id(&self, node: NodeId) -> Option<std::num::NonZeroU32> {
        if self.node(node)?.profile != Profile::Router {
            return None;
        }
        std::num::NonZeroU32::new(u32::try_from(node.get()).ok()?)
    }

    pub fn permits_ospf(&self, end: Endpoint) -> bool {
        self.ospf_router_id(end.node).is_some() && self.permits_interface_ipv6(end)
    }

    pub fn ospf_interface(
        &self,
        end: Endpoint,
        version: crate::ospf::Version,
        startup: bool,
    ) -> Option<crate::ospf::Interface> {
        let config = self.config_for(end.node, startup)?;
        let ports = match version {
            crate::ospf::Version::V2 => &config.ospfv2,
            crate::ospf::Version::V3 => &config.ospfv3,
        };
        ports.get(&end.port).copied()
    }

    pub fn set_running_ospf_interface(
        &mut self,
        end: Endpoint,
        version: crate::ospf::Version,
        value: Option<crate::ospf::Interface>,
    ) -> Result<(), Error> {
        if !self.permits_ospf(end) {
            return Err(Error::InvalidRoute);
        }
        let config = &mut self.configs.entry(end.node).or_default().running;
        let ports = match version {
            crate::ospf::Version::V2 => &mut config.ospfv2,
            crate::ospf::Version::V3 => &mut config.ospfv3,
        };
        match value {
            Some(value) => {
                ports.insert(end.port, value);
            }
            None => {
                ports.remove(&end.port);
            }
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn has_ospf_settings(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|lane| !lane.ospfv2.is_empty() || !lane.ospfv3.is_empty())
        })
    }

    pub fn permits_eigrp(&self, end: Endpoint) -> bool {
        self.node(end.node).is_some_and(|node| {
            node.profile == Profile::Router
                && node
                    .port(end.port)
                    .is_some_and(|port| port.medium == Medium::Copper)
        })
    }

    pub fn eigrp_interface(&self, end: Endpoint, startup: bool) -> Option<crate::eigrp::Interface> {
        self.config_for(end.node, startup)?
            .eigrp
            .get(&end.port)
            .copied()
    }

    pub fn set_running_eigrp_interface(
        &mut self,
        end: Endpoint,
        value: Option<crate::eigrp::Interface>,
    ) -> Result<(), Error> {
        if !self.permits_eigrp(end)
            || value.is_some_and(|candidate| {
                self.config_for(end.node, false).is_some_and(|config| {
                    config
                        .eigrp
                        .iter()
                        .any(|(&port, current)| port != end.port && candidate.asn != current.asn)
                })
            })
        {
            return Err(Error::InvalidRoute);
        }
        let ports = &mut self.configs.entry(end.node).or_default().running.eigrp;
        if let Some(value) = value {
            ports.insert(end.port, value);
        } else {
            ports.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    pub fn has_eigrp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|config| !config.running.eigrp.is_empty() || !config.startup.eigrp.is_empty())
    }

    pub fn permits_hsrp(&self, end: Endpoint) -> bool {
        self.permits_interface_ipv4(end)
            && self
                .node(end.node)
                .and_then(|node| node.port(end.port))
                .is_some_and(|port| port.medium == Medium::Copper)
    }

    pub fn hsrp_interface(&self, end: Endpoint, startup: bool) -> Option<crate::hsrp::Interface> {
        self.config_for(end.node, startup)?
            .hsrp
            .get(&end.port)
            .copied()
    }

    pub fn set_running_hsrp_interface(
        &mut self,
        end: Endpoint,
        value: Option<crate::hsrp::Interface>,
    ) -> Result<(), Error> {
        if !self.permits_hsrp(end)
            || value.is_some_and(|group| {
                !self
                    .interface_ipv4(end, false)
                    .is_some_and(|physical| group.matches(physical))
            })
        {
            return Err(Error::InvalidRoute);
        }
        let ports = &mut self.configs.entry(end.node).or_default().running.hsrp;
        if let Some(value) = value {
            ports.insert(end.port, value);
        } else {
            ports.remove(&end.port);
        }
        self.prune(end.node);
        Ok(())
    }

    /// A physical address edit or unavailable LAN suspends the group without
    /// erasing its saved settings. This does not elect a router or create an IP.
    pub fn active_hsrp_interface(
        &self,
        end: Endpoint,
    ) -> Option<(HostIpv4, crate::hsrp::Interface)> {
        if self.link_state(end) != Some(LinkState::Up) {
            return None;
        }
        let local = self.interface_ipv4(end, false)?;
        let group = self.hsrp_interface(end, false)?;
        group.matches(local).then_some((local, group))
    }

    pub fn has_hsrp_settings(&self) -> bool {
        self.configs
            .values()
            .any(|device| !device.running.hsrp.is_empty() || !device.startup.hsrp.is_empty())
    }

    pub fn permits_dhcp_relay(&self, ingress: Endpoint) -> bool {
        self.permits_interface_ipv4(ingress)
            && self
                .node(ingress.node)
                .and_then(|node| node.port(ingress.port))
                .is_some_and(|port| port.medium == Medium::Copper)
    }

    pub fn dhcp_relay(&self, ingress: Endpoint, startup: bool) -> Option<crate::dhcp_relay::Relay> {
        self.config_for(ingress.node, startup)?
            .dhcp_relay
            .get(&ingress.port)
            .copied()
    }

    pub fn set_running_dhcp_relay(
        &mut self,
        ingress: Endpoint,
        value: Option<crate::dhcp_relay::Relay>,
    ) -> Result<(), Error> {
        if !self.permits_dhcp_relay(ingress)
            || value.is_some_and(|relay| {
                self.interface_ipv4(ingress, false)
                    .is_some_and(|physical| !relay.matches(physical))
            })
        {
            return Err(Error::InvalidRoute);
        }
        let ports = &mut self
            .configs
            .entry(ingress.node)
            .or_default()
            .running
            .dhcp_relay;
        if let Some(value) = value {
            ports.insert(ingress.port, value);
        } else {
            ports.remove(&ingress.port);
        }
        self.prune(ingress.node);
        Ok(())
    }

    pub fn active_dhcp_relay(
        &self,
        ingress: Endpoint,
    ) -> Option<(HostIpv4, crate::dhcp_relay::Relay)> {
        if self.link_state(ingress) != Some(LinkState::Up) {
            return None;
        }
        let local = self.interface_ipv4(ingress, false)?;
        let relay = self.dhcp_relay(ingress, false)?;
        let local_target = self.node(ingress.node)?.ports().iter().any(|(port, _)| {
            self.interface_ipv4(Endpoint { port, ..ingress }, false)
                .is_some_and(|address| address.address() == relay.server())
        });
        (relay.matches(local) && !local_target).then_some((local, relay))
    }

    pub fn has_dhcp_relay(&self) -> bool {
        self.configs.values().any(|device| {
            !device.running.dhcp_relay.is_empty() || !device.startup.dhcp_relay.is_empty()
        })
    }

    /// The connected table is derived from the running, operational ports.
    pub fn active_routed_links(&self, node: NodeId) -> Vec<(Endpoint, HostIpv4)> {
        let Some(device) = self
            .node(node)
            .filter(|device| device.profile == Profile::Router)
        else {
            return Vec::new();
        };
        device
            .ports()
            .iter()
            .filter_map(|(port, descriptor)| {
                if !matches!(descriptor.medium, Medium::Copper | Medium::Serial) {
                    return None;
                }
                let end = Endpoint { node, port };
                (self.link_state(end) == Some(LinkState::Up))
                    .then(|| self.interface_ipv4(end, false).map(|ip| (end, ip)))?
            })
            .collect()
    }

    pub fn select_route(&self, node: NodeId, destination: Ipv4Addr) -> Option<routing::Choice> {
        routing::select(
            destination,
            &self.active_routed_links(node),
            self.static_routes(node, false),
        )
    }

    pub fn has_routing_settings(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| ports.host_gateway.is_some() || !ports.static_routes.is_empty())
        })
    }

    pub fn has_device_cli_configuration(&self) -> bool {
        self.configs.values().any(|config| {
            [&config.running, &config.startup]
                .into_iter()
                .any(|ports| ports.device_hostname.is_some() || !ports.interface_ipv4.is_empty())
        })
    }

    pub fn copy_running_to_startup(&mut self, node: NodeId) -> Result<(), Error> {
        if self.node(node).is_none() {
            return Err(Error::UnknownNode);
        }
        if self.total_tftp_bytes() - Self::tftp_bytes(self.tftp_config(node, true))
            + Self::tftp_bytes(self.tftp_config(node, false))
            > tftp::MAX_PROJECT_TFTP_BYTES
        {
            return Err(Error::TftpProjectStorageFull);
        }
        if self.total_ftp_bytes() - Self::ftp_bytes(self.ftp_config(node, true))
            + Self::ftp_bytes(self.ftp_config(node, false))
            > ftp::MAX_PROJECT_FTP_BYTES
        {
            return Err(Error::FtpProjectStorageFull);
        }
        if self
            .total_http_bytes()
            .saturating_sub(Self::http_bytes(self.http_config(node, true)))
            + Self::http_bytes(self.http_config(node, false))
            > http::MAX_PROJECT_HTTP_BYTES
        {
            return Err(Error::HttpProjectStorageFull);
        }
        if let Some(config) = self.configs.get_mut(&node) {
            config.startup = config.running.clone();
        }
        self.prune(node);
        Ok(())
    }

    pub fn restore_startup(&mut self, node: NodeId) -> Result<(), Error> {
        if self.node(node).is_none() {
            return Err(Error::UnknownNode);
        }
        if self.total_tftp_bytes() - Self::tftp_bytes(self.tftp_config(node, false))
            + Self::tftp_bytes(self.tftp_config(node, true))
            > tftp::MAX_PROJECT_TFTP_BYTES
        {
            return Err(Error::TftpProjectStorageFull);
        }
        if self.total_ftp_bytes() - Self::ftp_bytes(self.ftp_config(node, false))
            + Self::ftp_bytes(self.ftp_config(node, true))
            > ftp::MAX_PROJECT_FTP_BYTES
        {
            return Err(Error::FtpProjectStorageFull);
        }
        if self
            .total_http_bytes()
            .saturating_sub(Self::http_bytes(self.http_config(node, false)))
            + Self::http_bytes(self.http_config(node, true))
            > http::MAX_PROJECT_HTTP_BYTES
        {
            return Err(Error::HttpProjectStorageFull);
        }
        if let Some(config) = self.configs.get_mut(&node) {
            config.running = config.startup.clone();
        }
        self.prune(node);
        Ok(())
    }

    fn prune(&mut self, node: NodeId) {
        if self
            .configs
            .get(&node)
            .is_some_and(|cfg| *cfg == DeviceConfig::default())
        {
            self.configs.remove(&node);
        }
    }

    pub fn supports_device_files(&self, node: NodeId) -> bool {
        self.node(node)
            .is_some_and(|node| matches!(node.profile, Profile::Computer | Profile::Server))
    }

    fn device_file_store(&self, node: NodeId) -> Result<&vfs::Store, vfs::Error> {
        if !self.supports_device_files(node) {
            return Err(vfs::Error::UnsupportedDevice);
        }
        Ok(self
            .configs
            .get(&node)
            .map_or(&vfs::EMPTY, |c| &c.device_files))
    }

    pub fn device_files(
        &self,
        node: NodeId,
        role: vfs::Role,
    ) -> Result<impl ExactSizeIterator<Item = (&str, usize)>, vfs::Error> {
        self.device_file_store(node)?.files(role)
    }

    pub fn read_device_file(
        &self,
        node: NodeId,
        role: vfs::Role,
        name: vfs::FileName<'_>,
    ) -> Result<&[u8], vfs::Error> {
        self.device_file_store(node)?.read(role, name)
    }

    pub fn write_device_file(
        &mut self,
        node: NodeId,
        role: vfs::Role,
        name: vfs::FileName<'_>,
        operation: vfs::Write,
        bytes: Vec<u8>,
    ) -> Result<(), vfs::Error> {
        let old = self.device_file_store(node)?;
        let mut updated = old.clone();
        updated.write(role, name, operation, bytes)?;
        let total = self
            .configs
            .values()
            .map(|c| c.device_files.storage_cost())
            .sum::<usize>();
        if total - old.storage_cost() + updated.storage_cost() > vfs::MAX_PROJECT_STORAGE_COST {
            return Err(vfs::Error::ProjectQuota);
        }
        self.configs.entry(node).or_default().device_files = updated;
        Ok(())
    }

    pub fn remove_device_file(
        &mut self,
        node: NodeId,
        role: vfs::Role,
        name: vfs::FileName<'_>,
    ) -> Result<(), vfs::Error> {
        self.device_file_store(node)?;
        if role != vfs::Role::Editor {
            return Err(vfs::Error::Permission);
        }
        self.configs
            .get_mut(&node)
            .ok_or(vfs::Error::NotFound)?
            .device_files
            .remove(role, name)?;
        self.prune(node);
        Ok(())
    }

    pub fn has_device_files(&self) -> bool {
        self.configs
            .values()
            .any(|config| !config.device_files.is_empty())
    }

    pub fn configuration_snapshot(&self) -> ConfigurationSnapshot {
        ConfigurationSnapshot(
            self.configs
                .iter()
                .map(|(&id, cfg)| (id, cfg.clone()))
                .collect(),
        )
    }

    pub fn with_configuration(mut self, snapshot: ConfigurationSnapshot) -> Result<Self, Error> {
        self.configs.clear();
        let mut tftp_bytes = 0;
        let mut ftp_bytes = 0;
        let mut http_bytes = 0;
        let mut device_file_cost = 0;
        for (node, config) in snapshot.0 {
            if !config.device_files.is_empty() && !self.supports_device_files(node) {
                return Err(Error::InvalidSnapshot);
            }
            device_file_cost += config.device_files.storage_cost();
            if device_file_cost > vfs::MAX_PROJECT_STORAGE_COST {
                return Err(Error::InvalidSnapshot);
            }
            tftp_bytes += Self::tftp_bytes(config.running.tftp.as_ref())
                + Self::tftp_bytes(config.startup.tftp.as_ref());
            if tftp_bytes > tftp::MAX_PROJECT_TFTP_BYTES {
                return Err(Error::TftpProjectStorageFull);
            }
            http_bytes += Self::http_bytes(config.running.http.as_ref())
                + Self::http_bytes(config.startup.http.as_ref());
            if http_bytes > http::MAX_PROJECT_HTTP_BYTES {
                return Err(Error::HttpProjectStorageFull);
            }
            ftp_bytes += Self::ftp_bytes(config.running.ftp.as_ref())
                + Self::ftp_bytes(config.startup.ftp.as_ref());
            if ftp_bytes > ftp::MAX_PROJECT_FTP_BYTES {
                return Err(Error::FtpProjectStorageFull);
            }
            if self.node(node).is_none()
                || config == DeviceConfig::default()
                || config
                    .running
                    .disabled_ports
                    .iter()
                    .chain(&config.startup.disabled_ports)
                    .any(|&port| !self.configurable(Endpoint { node, port }))
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    ports
                        .interface_descriptions
                        .iter()
                        .any(|(&port, description)| {
                            !self.permits_interface_description(Endpoint { node, port })
                                || !Self::valid_interface_description(description)
                        })
                        || ports.svi_descriptions.iter().any(|(&vlan, description)| {
                            crate::vlan::Id::new(vlan).is_none()
                                || self
                                    .node(node)
                                    .is_none_or(|device| !device.supports_management_svi())
                                || !Self::valid_interface_description(description)
                        })
                })
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    !self.accepts_ipv6_interfaces(node, &ports.interface_ipv6)
                        || !self.accepts_ipv6_routes(node, &ports.ipv6_routes)
                        || ports
                            .ripng
                            .keys()
                            .any(|&port| !self.permits_ripng(Endpoint { node, port }))
                        || ports
                            .ospfv2
                            .keys()
                            .chain(ports.ospfv3.keys())
                            .any(|&port| !self.permits_ospf(Endpoint { node, port }))
                        || !crate::eigrp::same_as(ports.eigrp.values())
                        || ports
                            .eigrp
                            .keys()
                            .any(|&port| !self.permits_eigrp(Endpoint { node, port }))
                        || ports
                            .hsrp
                            .keys()
                            .any(|&port| !self.permits_hsrp(Endpoint { node, port }))
                        || ports
                            .dhcp_relay
                            .keys()
                            .any(|&port| !self.permits_dhcp_relay(Endpoint { node, port }))
                        || ports.ipv6_discovery.iter().any(|(&port, &value)| {
                            !self.accepts_ipv6_discovery(Endpoint { node, port }, value)
                        })
                        || ports
                            .dhcpv6_dns
                            .keys()
                            .chain(ports.dhcpv6_pools.keys())
                            .any(|&port| !self.accepts_dhcpv6_service(Endpoint { node, port }))
                        || ports
                            .ipv6_gateway
                            .is_some_and(|value| !self.accepts_ipv6_gateway(node, value))
                })
                || [config.running.host_ipv4, config.startup.host_ipv4]
                    .into_iter()
                    .flatten()
                    .any(|ip| {
                        !self.accepts_host_ipv4(node)
                            || HostIpv4::new(ip.address, ip.prefix).is_err()
                    })
                || config
                    .running
                    .serial_clocks
                    .iter()
                    .chain(&config.startup.serial_clocks)
                    .any(|(&port, bps)| {
                        !self.serial_port(Endpoint { node, port })
                            || !SERIAL_CLOCK_RATES.contains(bps)
                    })
                || config
                    .running
                    .copper
                    .iter()
                    .chain(&config.startup.copper)
                    .any(|(&port, settings)| {
                        !self.valid_copper(Endpoint { node, port }, *settings)
                            || *settings == CopperSettings::default()
                    })
                || ((config.running.dns.is_some()
                    || config.startup.dns.is_some()
                    || config.running.http.is_some()
                    || config.startup.http.is_some()
                    || config.running.tftp.is_some()
                    || config.startup.tftp.is_some()
                    || config.running.ftp.is_some()
                    || config.startup.ftp.is_some()
                    || config.running.ntp.is_some()
                    || config.startup.ntp.is_some()
                    || config.running.snmp.is_some()
                    || config.startup.snmp.is_some()
                    || config.running.aaa.is_some()
                    || config.startup.aaa.is_some()
                    || config.running.syslog.is_some()
                    || config.startup.syslog.is_some()
                    || config.running.mail.is_some()
                    || config.startup.mail.is_some())
                    && !self.permits_server_services(node))
                || (!config.phone_power.is_local() && self.phone_power_source(node).is_none())
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    ports
                        .voip
                        .as_ref()
                        .is_some_and(|voice| !self.permits_voice(node, voice))
                })
                || [&config.running.wireless, &config.startup.wireless]
                    .into_iter()
                    .flatten()
                    .any(|cfg| !self.permits_wireless(node, cfg.role))
                || [&config.running, &config.startup].into_iter().any(|port| {
                    port.management.as_ref().is_some_and(|management| {
                        !management.valid()
                            || self.node(node).is_none_or(|device| {
                                !matches!(device.profile, Profile::Router | Profile::Switch)
                                    || (management.aux != crate::management::Line::default()
                                        && device.profile != Profile::Router)
                            })
                    })
                })
                || [config.running.remote_console, config.startup.remote_console]
                    .into_iter()
                    .flatten()
                    .any(|cfg| {
                        !self.permits_remote_console(Endpoint {
                            node,
                            port: cfg.interface(),
                        })
                    })
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    ports.router_dhcp.as_ref().is_some_and(|model| {
                        model.is_empty()
                            || self
                                .node(node)
                                .is_none_or(|device| device.profile != Profile::Router)
                            || !ports.dhcp_pools.is_empty()
                    }) || (ports.dhcp_client
                        && (!self.permits_dhcp_client(node) || ports.host_ipv4.is_some()))
                        || ports
                            .dhcp_pools
                            .keys()
                            .any(|&port| !self.permits_dhcp_service(Endpoint { node, port }))
                })
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    ports.device_hostname.as_deref().is_some_and(|name| {
                        !self.accepts_hostname(node) || !Self::valid_device_hostname(name)
                    }) || ports.interface_ipv4.iter().any(|(&port, ip)| {
                        !self.permits_interface_ipv4(Endpoint { node, port })
                            || HostIpv4::new(ip.address(), ip.prefix()).is_err()
                    })
                })
                || [&config.running, &config.startup].into_iter().any(|ports| {
                    (!ports.static_routes.is_empty()
                        && !self
                            .node(node)
                            .is_some_and(|device| device.profile == Profile::Router))
                        || ports
                            .rip
                            .as_ref()
                            .is_some_and(|config| !self.accepts_rip_config(node, config))
                        || ports.host_dns.is_some_and(|resolver| {
                            !self.accepts_host_ipv4(node)
                                || ports.dhcp_client
                                || !HostIpv4::valid_address(resolver)
                        })
                        || ports.host_gateway.is_some_and(|gateway| {
                            !self.accepts_host_ipv4(node)
                                || !ports.host_ipv4.is_some_and(|interface| {
                                    routing::valid_gateway(interface, gateway)
                                })
                        })
                        || ports.switch_vlan.as_ref().is_some_and(|cfg| {
                            *cfg == SwitchConfig::default() || !self.accepts_switch_vlan(node, cfg)
                        })
                        || (ports.vtp.is_some() && !self.accepts_vtp(node))
                        || (!ports.dtp.is_empty()
                            && !self.accepts_dtp(
                                node,
                                &ports.dtp,
                                ports.switch_vlan.as_ref(),
                                ports.aggregation.as_ref(),
                                ports.port_security.as_ref(),
                            ))
                        || ports
                            .spanning_tree
                            .as_ref()
                            .is_some_and(|cfg| !self.accepts_spanning_tree(node, cfg))
                        || ports.aggregation.as_ref().is_some_and(|cfg| {
                            cfg.is_empty() || !self.accepts_aggregation(node, cfg)
                        })
                        || ports
                            .discovery
                            .as_ref()
                            .is_some_and(|cfg| cfg.is_empty() || !self.accepts_discovery(node, cfg))
                        || ports.port_security.as_ref().is_some_and(|cfg| {
                            cfg.is_empty()
                                || !self.accepts_port_security(
                                    node,
                                    cfg,
                                    ports.switch_vlan.as_ref(),
                                    ports.aggregation.as_ref(),
                                )
                        })
                        || ports.subinterfaces.as_ref().is_some_and(|cfg| {
                            cfg.is_empty()
                                || !self.accepts_subinterfaces(
                                    node,
                                    cfg,
                                    Some(&ports.interface_ipv4),
                                )
                        })
                        || ports.switch_interfaces.as_ref().is_some_and(|cfg| {
                            cfg.is_empty()
                                || !self
                                    .node(node)
                                    .is_some_and(|device| device.supports_management_svi())
                        })
                        || ports.acl.as_ref().is_some_and(|cfg| {
                            *cfg == acl::Config::default() || !self.accepts_acl(node, cfg)
                        })
                        || ports.nat.as_ref().is_some_and(|cfg| {
                            !self.accepts_nat(
                                node,
                                cfg,
                                &ports.interface_ipv4,
                                ports.subinterfaces.as_ref(),
                            )
                        })
                        || ports.dhcp_snooping.as_ref().is_some_and(|cfg| {
                            !self.accepts_dhcp_snooping(
                                node,
                                cfg,
                                ports.switch_vlan.as_ref(),
                                &ports.dtp,
                                ports.aggregation.as_ref(),
                            )
                        })
                        || ports.firewall.as_ref().is_some_and(|cfg| {
                            !self.accepts_firewall(
                                node,
                                cfg,
                                &ports.interface_ipv4,
                                ports.subinterfaces.as_ref(),
                            )
                        })
                        || ports.inspect.as_ref().is_some_and(|cfg| {
                            *cfg == inspect::Config::default()
                                || !self.accepts_inspection(node, cfg)
                        })
                })
                || self.configs.insert(node, config).is_some()
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        Ok(self)
    }
}
