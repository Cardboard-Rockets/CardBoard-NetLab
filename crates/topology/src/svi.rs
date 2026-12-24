//! Addressed virtual VLAN interfaces, independent of physical switch ports.
use crate::{HostIpv4, routing::Network, subinterface::overlap, vlan};
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_INTERFACES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub vlan: vlan::Id,
    pub ipv4: HostIpv4,
    pub enabled: bool,
}

impl Interface {
    pub fn network(self) -> Option<Network> {
        let address = self.ipv4.address();
        let prefix = self.ipv4.prefix();
        Network::containing(address, prefix)
            .filter(|net| (1..=31).contains(&prefix) && net.contains_host(address))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Config(Vec<Interface>);

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(Vec::<Interface>::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

impl TryFrom<Vec<Interface>> for Config {
    type Error = &'static str;

    fn try_from(entries: Vec<Interface>) -> Result<Self, Self::Error> {
        if entries.len() > MAX_INTERFACES {
            return Err("too many switch VLAN interfaces");
        }
        let mut config = Self::default();
        for entry in entries {
            if config.get(entry.vlan).is_some() {
                return Err("duplicate switch VLAN interface");
            }
            config.set(entry)?;
        }
        Ok(config)
    }
}

impl Config {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn interfaces(&self) -> &[Interface] {
        &self.0
    }

    pub fn get(&self, vlan: vlan::Id) -> Option<Interface> {
        self.0
            .binary_search_by_key(&vlan, |entry| entry.vlan)
            .ok()
            .map(|idx| self.0[idx])
    }

    pub fn set(&mut self, entry: Interface) -> Result<(), &'static str> {
        let net = entry.network().ok_or("invalid switch VLAN IPv4 address")?;
        if self.0.iter().any(|other| {
            other.vlan != entry.vlan && other.network().is_some_and(|n| overlap(n, net))
        }) {
            return Err("overlapping switch VLAN subnets");
        }
        match self.0.binary_search_by_key(&entry.vlan, |other| other.vlan) {
            Ok(idx) => self.0[idx] = entry,
            Err(idx) if self.0.len() < MAX_INTERFACES => self.0.insert(idx, entry),
            Err(_) => return Err("too many switch VLAN interfaces"),
        }
        Ok(())
    }

    pub fn remove(&mut self, vlan: vlan::Id) -> Option<Interface> {
        self.0
            .binary_search_by_key(&vlan, |entry| entry.vlan)
            .ok()
            .map(|idx| self.0.remove(idx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn interface(vid: u16, subnet: u8, host: u8, prefix: u8) -> Interface {
        Interface {
            vlan: vlan::Id::new(vid).unwrap(),
            ipv4: HostIpv4::new(Ipv4Addr::new(10, 0, subnet, host), prefix).unwrap(),
            enabled: false,
        }
    }

    #[test]
    fn entries_are_sorted_and_invalid_replacements_are_atomic() {
        let first = interface(1, 0, 1, 24);
        let last = interface(20, 1, 1, 24);
        let mut config = Config::try_from(vec![last, first]).unwrap();
        assert_eq!(config.interfaces(), &[first, last]);
        assert!(Config::try_from(vec![first, first]).is_err());
        assert!(config.set(interface(20, 0, 2, 25)).is_err());
        assert!(config.set(interface(20, 1, 255, 24)).is_err());
        assert!(config.set(interface(20, 1, 0, 24)).is_err());
        assert!(config.set(interface(20, 1, 1, 32)).is_err());
        assert_eq!(config.get(last.vlan), Some(last));
        let enabled = Interface {
            enabled: true,
            ..last
        };
        config.set(enabled).unwrap();
        assert_eq!(config.remove(last.vlan), Some(enabled));
    }

    #[test]
    fn capacity_does_not_prevent_editing_an_existing_interface() {
        let entries: Vec<_> = (1..=33).map(|id| interface(id, id as u8, 1, 24)).collect();
        assert!(Config::try_from(entries.clone()).is_err());
        let mut config = Config::try_from(entries[..MAX_INTERFACES].to_vec()).unwrap();
        assert!(config.set(entries[MAX_INTERFACES]).is_err());
        let enabled = Interface {
            enabled: true,
            ..entries[0]
        };
        config.set(enabled).unwrap();
        assert_eq!(config.get(enabled.vlan), Some(enabled));
    }
}
