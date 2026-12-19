use crate::{Applied, Command, Endpoint, Error, Medium, NodeId, Profile, Topology};
use serde::{Deserialize, Serialize};
use std::{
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
    SerialNeedsClock,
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

/// Persisted configuration only. No socket, timer, or learning-table state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortConfig {
    disabled_ports: BTreeSet<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_ipv4: Option<HostIpv4>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    serial_clocks: BTreeMap<u16, u32>,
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

    pub fn link_state(&self, endpoint: Endpoint) -> Option<LinkState> {
        if !self.enabled(endpoint, false)? {
            return Some(LinkState::AdminDown);
        }
        let cable = self
            .links()
            .find(|(_, cable)| cable.ends.contains(&endpoint));
        let Some((_, cable)) = cable else {
            return Some(LinkState::Disconnected);
        };
        let other = if cable.ends[0] == endpoint {
            cable.ends[1]
        } else {
            cable.ends[0]
        };
        if !self.enabled(other, false)? {
            return Some(LinkState::PeerAdminDown);
        }
        Some(
            if cable.medium == Medium::Serial && self.port_clock(cable.ends[0], false).is_none() {
                LinkState::SerialNeedsClock
            } else {
                LinkState::Up
            },
        )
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
        self.configs.entry(node).or_default().running.host_ipv4 = value;
        self.prune(node);
        Ok(())
    }

    pub fn has_host_ipv4(&self) -> bool {
        self.configs
            .values()
            .any(|config| config.running.host_ipv4.is_some() || config.startup.host_ipv4.is_some())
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
                || self.configs.insert(node, config).is_some()
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        Ok(self)
    }
}
