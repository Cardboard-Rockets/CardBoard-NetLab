use crate::vlan::SwitchConfig;
use crate::{
    Applied, Command, CopperWiring, DhcpPool, DnsConfig, Endpoint, Error, Medium, NodeId, Profile,
    RouterDhcp, Topology,
};
use crate::{acl, http, inspect, rip, routing};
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

/// Persisted configuration only. No socket, timer, or learning-table state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    disabled_ports: BTreeSet<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_ipv4: Option<HostIpv4>,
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
    device_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    interface_ipv4: BTreeMap<u16, HostIpv4>,
    #[serde(default, skip_serializing_if = "routing::Table::is_empty")]
    static_routes: routing::Table,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rip: Option<rip::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_gateway: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    serial_clocks: BTreeMap<u16, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    copper: BTreeMap<u16, CopperSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    switch_vlan: Option<SwitchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    acl: Option<acl::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inspect: Option<inspect::Config>,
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Project {
    topology: Topology,
    configs: BTreeMap<NodeId, DeviceConfig>,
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
    pub fn from_topology(topology: Topology) -> Self {
        Self {
            topology,
            configs: BTreeMap::new(),
        }
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        let deleted = if let Command::Remove(id) = &command {
            Some(*id)
        } else {
            None
        };
        let result = self.topology.apply(command)?;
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
        let profile = self.node(source).ok_or(Error::UnknownNode)?.profile;
        let config = self.configs.get(&source).cloned();
        let Applied::NodeAdded(id) = self.apply(Command::Add {
            profile,
            name,
            position,
        })?
        else {
            return Err(Error::InvalidSnapshot);
        };
        if let Some(config) = config {
            self.configs.insert(id, config);
        }
        Ok(id)
    }

    pub fn historical(mut self, current: &Self) -> Self {
        self.topology = self.topology.historical(&current.topology);
        self
    }

    fn configurable(&self, endpoint: Endpoint) -> bool {
        self.node(endpoint.node)
            .and_then(|node| node.profile.ports().get(usize::from(endpoint.port)))
            .is_some_and(|medium| *medium != Medium::Console)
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

    pub fn powered(&self, node: NodeId) -> Option<bool> {
        self.node(node)?;
        Some(!self.configs.get(&node).is_some_and(|cfg| cfg.power_off))
    }

    /// Physical power is independent of running and startup configuration.
    pub fn set_power(&mut self, node: NodeId, powered: bool) -> Result<(), Error> {
        self.node(node).ok_or(Error::UnknownNode)?;
        self.configs.entry(node).or_default().power_off = !powered;
        self.prune(node);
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
        let Some((_, cable)) = self
            .links()
            .find(|(_, cable)| cable.ends.contains(&endpoint))
        else {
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

    /// Deliberately simplified pinout: switch ports are MDIX, other ports MDI.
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
            let from_mdix = self.node(from.node)?.profile == Profile::Switch;
            let to_mdix = self.node(to.node)?.profile == Profile::Switch;
            if (from_mdix == to_mdix) != (wiring == CopperWiring::Crossover) {
                return Some(Err(LinkState::WiringMismatch));
            }
        }
        Some(a.negotiate(b))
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
            .and_then(|node| node.profile.ports().get(usize::from(endpoint.port)))
            == Some(&Medium::Copper)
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
                .unwrap_or_default(),
        )
    }

    pub fn set_running_copper(
        &mut self,
        endpoint: Endpoint,
        config: CopperSettings,
    ) -> Result<(), Error> {
        if !self.copper_port(endpoint) || !config.valid() {
            return Err(Error::InvalidCopperSettings);
        }
        let ports = &mut self
            .configs
            .entry(endpoint.node)
            .or_default()
            .running
            .copper;
        if config == CopperSettings::default() {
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
            .and_then(|node| node.profile.ports().get(usize::from(endpoint.port)))
            == Some(&Medium::Serial)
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
                && node.profile.ports().get(usize::from(end.port)) == Some(&Medium::Copper)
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

    pub fn http_config(&self, node: NodeId, startup: bool) -> Option<&http::Config> {
        self.config_for(node, startup)?.http.as_ref()
    }

    pub fn set_running_http_config(
        &mut self,
        node: NodeId,
        config: Option<http::Config>,
    ) -> Result<(), Error> {
        if !self.permits_server_services(node) {
            return Err(Error::InvalidHttpEndpoint);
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
        if !self.accepts_switch_vlan(node, &config) {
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

    fn accepts_acl(&self, node: NodeId, config: &acl::Config) -> bool {
        self.node(node)
            .is_some_and(|device| device.profile == Profile::Router)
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

    /// The connected table is derived from the running, operational ports.
    pub fn active_routed_links(&self, node: NodeId) -> Vec<(Endpoint, HostIpv4)> {
        let Some(device) = self
            .node(node)
            .filter(|device| device.profile == Profile::Router)
        else {
            return Vec::new();
        };
        device
            .profile
            .ports()
            .iter()
            .enumerate()
            .filter_map(|(port, medium)| {
                if !matches!(medium, Medium::Copper | Medium::Serial) {
                    return None;
                }
                let end = Endpoint {
                    node,
                    port: port as u16,
                };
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
        for (node, config) in snapshot.0 {
            if self.node(node).is_none()
                || config == DeviceConfig::default()
                || config
                    .running
                    .disabled_ports
                    .iter()
                    .chain(&config.startup.disabled_ports)
                    .any(|&port| !self.configurable(Endpoint { node, port }))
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
                        !self.copper_port(Endpoint { node, port })
                            || !settings.valid()
                            || *settings == CopperSettings::default()
                    })
                || ((config.running.dns.is_some()
                    || config.startup.dns.is_some()
                    || config.running.http.is_some()
                    || config.startup.http.is_some())
                    && !self.permits_server_services(node))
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
                        || ports.host_gateway.is_some_and(|gateway| {
                            !self.accepts_host_ipv4(node)
                                || !ports.host_ipv4.is_some_and(|interface| {
                                    routing::valid_gateway(interface, gateway)
                                })
                        })
                        || ports.switch_vlan.as_ref().is_some_and(|cfg| {
                            *cfg == SwitchConfig::default() || !self.accepts_switch_vlan(node, cfg)
                        })
                        || ports.acl.as_ref().is_some_and(|cfg| {
                            *cfg == acl::Config::default() || !self.accepts_acl(node, cfg)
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
