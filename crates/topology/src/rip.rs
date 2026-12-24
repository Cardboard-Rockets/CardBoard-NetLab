//! Persistent settings for an offline RIPv1 or RIPv2 process.
use crate::routing::Network;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

const MAX_NETWORKS: usize = 64;
const MAX_PASSIVE_PORTS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V1,
    #[default]
    V2,
}

impl Version {
    fn is_default(value: &Self) -> bool {
        *value == Self::V2
    }
}

/// Only configuration is saved. Learned routes and timers belong to the simulation.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    #[serde(skip_serializing_if = "Version::is_default")]
    version: Version,
    networks: Vec<Network>,
    passive_ports: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    #[serde(default)]
    version: Version,
    networks: Vec<Network>,
    passive_ports: Vec<u16>,
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        Self::with_version(data.version, data.networks, data.passive_ports)
            .ok_or("invalid RIP selectors")
    }
}

impl Config {
    pub fn new(networks: Vec<Network>, passive_ports: Vec<u16>) -> Option<Self> {
        Self::with_version(Version::V2, networks, passive_ports)
    }

    pub fn with_version(
        version: Version,
        mut networks: Vec<Network>,
        mut passive_ports: Vec<u16>,
    ) -> Option<Self> {
        if networks.len() > MAX_NETWORKS || passive_ports.len() > MAX_PASSIVE_PORTS {
            return None;
        }
        networks.sort_unstable();
        passive_ports.sort_unstable();
        if networks.windows(2).any(|pair| pair[0] == pair[1])
            || passive_ports.windows(2).any(|pair| pair[0] == pair[1])
        {
            return None;
        }
        Some(Self {
            version,
            networks,
            passive_ports,
        })
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn networks(&self) -> &[Network] {
        &self.networks
    }

    pub fn passive_ports(&self) -> &[u16] {
        &self.passive_ports
    }

    pub fn matches(&self, address: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|network| network.contains(address))
    }

    pub fn is_passive(&self, port: u16) -> bool {
        self.passive_ports.binary_search(&port).is_ok()
    }
}
