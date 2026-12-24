//! Data-only policy for defensive IPv4 lease validation inside a virtual switch.
use crate::vlan::Id;
use serde::{Deserialize, Serialize};

/// Read-only restriction for one disposable forwarding projection. Lifetime
/// is relative to the probe start. Never part of the saved switch config.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpObservation {
    pub client_port: crate::Endpoint,
    pub vlan: Id,
    pub mac: [u8; 6],
    pub address: std::net::Ipv4Addr,
    pub remaining_ticks: u64,
}

pub const MAX_VLANS: usize = 16;
pub const MAX_TRUSTED: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlanPolicy {
    pub vlan: Id,
    pub trusted: Vec<u16>,
    pub check_arp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Vlans,
    TrustedPorts,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Vlans => "select 1 to 16 distinct virtual VLANs",
            Self::TrustedPorts => "select 1 to 8 distinct trusted ports per virtual VLAN",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    vlans: Vec<VlanPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    vlans: Vec<VlanPolicy>,
}

impl TryFrom<ConfigData> for Config {
    type Error = Error;
    fn try_from(value: ConfigData) -> Result<Self, Error> {
        Self::new(value.vlans)
    }
}

impl Config {
    pub fn new(mut vlans: Vec<VlanPolicy>) -> Result<Self, Error> {
        if vlans.is_empty() || vlans.len() > MAX_VLANS {
            return Err(Error::Vlans);
        }
        vlans.sort_unstable_by_key(|row| row.vlan);
        if vlans.windows(2).any(|rows| rows[0].vlan == rows[1].vlan) {
            return Err(Error::Vlans);
        }
        for row in &mut vlans {
            if row.trusted.is_empty() || row.trusted.len() > MAX_TRUSTED {
                return Err(Error::TrustedPorts);
            }
            row.trusted.sort_unstable();
            if row.trusted.windows(2).any(|ports| ports[0] == ports[1]) {
                return Err(Error::TrustedPorts);
            }
        }
        Ok(Self { vlans })
    }

    pub fn vlans(&self) -> &[VlanPolicy] {
        &self.vlans
    }

    pub fn vlan(&self, vlan: Id) -> Option<&VlanPolicy> {
        self.vlans
            .binary_search_by_key(&vlan, |row| row.vlan)
            .ok()
            .map(|i| &self.vlans[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_vlan_and_trusted_ports_and_rejects_ambiguous_rows() {
        let ten = Id::new(10).unwrap();
        let default = VlanPolicy {
            vlan: Id::DEFAULT,
            trusted: vec![1],
            check_arp: false,
        };
        let other = VlanPolicy {
            vlan: ten,
            trusted: vec![4, 3],
            check_arp: true,
        };
        let config = Config::new(vec![other.clone(), default.clone()]).unwrap();
        assert_eq!(config.vlans()[0], default);
        assert_eq!(config.vlan(ten).unwrap().trusted, [3, 4]);
        assert!(config.vlan(Id::new(3).unwrap()).is_none());
        assert_eq!(Config::new(vec![]), Err(Error::Vlans));
        assert_eq!(
            Config::new(vec![other.clone(), other.clone()]),
            Err(Error::Vlans)
        );
        for trusted in [vec![], vec![1, 1], (0..9).collect()] {
            assert_eq!(
                Config::new(vec![VlanPolicy {
                    trusted,
                    ..other.clone()
                }]),
                Err(Error::TrustedPorts)
            );
        }
    }
}
