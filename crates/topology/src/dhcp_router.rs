//! Router DHCP configuration independent of interfaces and virtual leases.
use crate::{DhcpPool, DhcpPoolError, HostIpv4};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr, ops::RangeInclusive};

const MAX_POOLS: usize = 16;
const MAX_EXCLUSIONS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterDhcpError {
    InvalidName,
    InvalidPool(DhcpPoolError),
    OverlappingPools,
    TooManyPools,
    InvalidExclusion,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouterSubnet {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

impl RouterSubnet {
    fn pool(self, exclusions: &[RangeInclusive<Ipv4Addr>]) -> Result<DhcpPool, RouterDhcpError> {
        DhcpPool::for_subnet(
            self.network,
            self.prefix,
            self.gateway,
            self.dns,
            exclusions,
        )
        .map_err(RouterDhcpError::InvalidPool)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Settings", into = "Settings")]
pub struct RouterDhcp {
    pools: BTreeMap<String, RouterSubnet>,
    exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
}

impl RouterDhcp {
    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    }

    pub fn pools(&self) -> impl Iterator<Item = (&str, RouterSubnet)> {
        self.pools.iter().map(|(name, spec)| (name.as_str(), *spec))
    }

    pub fn subnet(&self, name: &str) -> Option<RouterSubnet> {
        self.pools.get(&name.to_ascii_lowercase()).copied()
    }

    pub fn exclusions(&self) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        self.exclusions.iter().map(|&(from, to)| from..=to)
    }

    pub fn is_empty(&self) -> bool {
        self.pools.is_empty() && self.exclusions.is_empty()
    }

    pub fn set_pool(&mut self, name: &str, subnet: RouterSubnet) -> Result<(), RouterDhcpError> {
        if !Self::valid_name(name) {
            return Err(RouterDhcpError::InvalidName);
        }
        let name = name.to_ascii_lowercase();
        if self.pools.len() >= MAX_POOLS && !self.pools.contains_key(&name) {
            return Err(RouterDhcpError::TooManyPools);
        }
        subnet.pool(&[])?;
        if self.pools.iter().any(|(key, current)| {
            let mask = u32::MAX << (32 - current.prefix.min(subnet.prefix));
            key != &name && u32::from(current.network) & mask == u32::from(subnet.network) & mask
        }) {
            return Err(RouterDhcpError::OverlappingPools);
        }
        self.pools.insert(name, subnet);
        Ok(())
    }

    pub fn remove_pool(&mut self, name: &str) -> bool {
        self.pools.remove(&name.to_ascii_lowercase()).is_some()
    }

    pub fn exclude(&mut self, from: Ipv4Addr, to: Ipv4Addr) -> Result<(), RouterDhcpError> {
        if from > to || !HostIpv4::valid_address(from) || !HostIpv4::valid_address(to) {
            return Err(RouterDhcpError::InvalidExclusion);
        }
        match self.exclusions.binary_search(&(from, to)) {
            Ok(_) => Ok(()),
            Err(idx) if self.exclusions.len() < MAX_EXCLUSIONS => {
                self.exclusions.insert(idx, (from, to));
                Ok(())
            }
            Err(_) => Err(RouterDhcpError::InvalidExclusion),
        }
    }

    pub fn unexclude(&mut self, from: Ipv4Addr, to: Ipv4Addr) -> bool {
        if let Ok(idx) = self.exclusions.binary_search(&(from, to)) {
            self.exclusions.remove(idx);
            return true;
        }
        false
    }

    /// Effective pool for a directly connected interface. Each global
    /// exclusion is clipped to this subnet's usable positions.
    pub fn pool_for(&self, ip: HostIpv4) -> Option<DhcpPool> {
        let prefix = ip.prefix();
        let subnet = self.pools.values().find(|spec| {
            spec.prefix == prefix
                && u32::from(spec.network) == u32::from(ip.address()) & (u32::MAX << (32 - prefix))
        })?;
        let low = Ipv4Addr::from(u32::from(subnet.network) + 1);
        let high = Ipv4Addr::from(u32::from(subnet.network) + (u32::MAX >> prefix) - 1);
        let exclusions: Vec<_> = self
            .exclusions()
            .filter_map(|r| {
                let from = (*r.start()).max(low);
                let to = (*r.end()).min(high);
                (from <= to).then_some(from..=to)
            })
            .collect();
        subnet.pool(&exclusions).ok()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    pools: Vec<(String, RouterSubnet)>,
    exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
}

impl TryFrom<Settings> for RouterDhcp {
    type Error = String;

    fn try_from(value: Settings) -> Result<Self, Self::Error> {
        if value.pools.len() > MAX_POOLS || value.exclusions.len() > MAX_EXCLUSIONS {
            return Err("Too many router DHCP entries".into());
        }
        let mut router = Self::default();
        for (name, spec) in value.pools {
            if router.subnet(&name).is_some() {
                return Err("Duplicate router DHCP pool".into());
            }
            router
                .set_pool(&name, spec)
                .map_err(|why| format!("Invalid router DHCP pool: {why:?}"))?;
        }
        for (from, to) in value.exclusions {
            if router.exclusions.binary_search(&(from, to)).is_ok() {
                return Err("Duplicate router DHCP exclusion".into());
            }
            router
                .exclude(from, to)
                .map_err(|why| format!("Invalid router DHCP exclusion: {why:?}"))?;
        }
        Ok(router)
    }
}

impl From<RouterDhcp> for Settings {
    fn from(router: RouterDhcp) -> Self {
        Self {
            pools: router.pools.into_iter().collect(),
            exclusions: router.exclusions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_exclusions_clip_and_overlapping_pools_are_rejected_atomically() {
        let ip = |last| Ipv4Addr::new(10, 10, 0, last);
        let subnet = RouterSubnet {
            network: ip(0),
            prefix: 24,
            gateway: Some(ip(1)),
            dns: Some(ip(2)),
        };
        let mut dhcp = RouterDhcp::default();
        dhcp.exclude(Ipv4Addr::new(10, 9, 255, 254), ip(9)).unwrap();
        dhcp.set_pool("Student", subnet).unwrap();
        let before = dhcp.clone();
        let overlapping = RouterSubnet {
            network: ip(128),
            prefix: 25,
            gateway: None,
            dns: None,
        };
        assert_eq!(
            dhcp.set_pool("other", overlapping),
            Err(RouterDhcpError::OverlappingPools)
        );
        assert_eq!(dhcp, before);
        assert_eq!(dhcp.subnet("STUDENT"), Some(subnet));
        let pool = dhcp.pool_for(HostIpv4::new(ip(1), 24).unwrap()).unwrap();
        assert_eq!(
            pool.offers().take(5).collect::<Vec<_>>(),
            [ip(10), ip(11), ip(12), ip(13), ip(14)]
        );
        assert!(dhcp.pool_for(HostIpv4::new(ip(1), 25).unwrap()).is_none());
    }
}
