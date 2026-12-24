//! Typed IPv4 interfaces that terminate one tagged VLAN on a virtual router.
use crate::{HostIpv4, routing::Network, vlan};
use serde::{Deserialize, Deserializer, Serialize};

pub const MAX_SUBINTERFACES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Id {
    pub parent: u16,
    pub vlan: vlan::Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub id: Id,
    pub ipv4: HostIpv4,
}

impl Interface {
    pub fn network(self) -> Option<Network> {
        let address = self.ipv4.address();
        let prefix = self.ipv4.prefix();
        Network::containing(address, prefix)
            .filter(|net| (1..=31).contains(&prefix) && net.contains_host(address))
    }
}

pub(crate) fn overlap(a: Network, b: Network) -> bool {
    a.contains(b.address()) || b.contains(a.address())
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
        if entries.len() > MAX_SUBINTERFACES {
            return Err("too many VLAN subinterfaces");
        }
        let mut config = Self::default();
        for entry in entries {
            if config.get(entry.id).is_some() {
                return Err("duplicate VLAN subinterface");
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

    pub fn get(&self, id: Id) -> Option<Interface> {
        self.0
            .binary_search_by_key(&id, |value| value.id)
            .ok()
            .map(|idx| self.0[idx])
    }

    pub fn uses_parent(&self, parent: u16) -> bool {
        self.0.iter().any(|entry| entry.id.parent == parent)
    }

    pub fn set(&mut self, entry: Interface) -> Result<(), &'static str> {
        let net = entry.network().ok_or("invalid VLAN gateway address")?;
        if self
            .0
            .iter()
            .any(|other| other.id != entry.id && other.network().is_some_and(|n| overlap(n, net)))
        {
            return Err("overlapping VLAN subnets");
        }
        match self.0.binary_search_by_key(&entry.id, |value| value.id) {
            Ok(idx) => self.0[idx] = entry,
            Err(idx) if self.0.len() < MAX_SUBINTERFACES => self.0.insert(idx, entry),
            Err(_) => return Err("too many VLAN subinterfaces"),
        }
        Ok(())
    }

    pub fn remove(&mut self, id: Id) -> Option<Interface> {
        self.0
            .binary_search_by_key(&id, |value| value.id)
            .ok()
            .map(|idx| self.0.remove(idx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rejects_duplicate_invalid_and_overlapping_vlan_gateway_addresses() {
        let make = |vid, last, prefix| Interface {
            id: Id {
                parent: 0,
                vlan: vlan::Id::new(vid).unwrap(),
            },
            ipv4: HostIpv4::new(Ipv4Addr::new(192, 0, 2, last), prefix).unwrap(),
        };
        let first = make(10, 1, 25);
        let mut cfg = Config::try_from(vec![first]).unwrap();
        assert!(Config::try_from(vec![first, first]).is_err());
        assert!(cfg.set(make(20, 2, 24)).is_err());
        assert!(cfg.set(make(20, 255, 24)).is_err());
        assert!(cfg.set(make(20, 1, 32)).is_err());
        cfg.set(make(20, 129, 25)).unwrap();
        assert_eq!(cfg.interfaces().len(), 2);
        assert!(cfg.uses_parent(0));
        assert_eq!(cfg.remove(first.id), Some(first));
    }
}
