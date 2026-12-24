//! Router DHCP configuration independent of interfaces and virtual leases.
use crate::{DhcpPool, DhcpPoolError, DhcpReservation, HostIpv4};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr, ops::RangeInclusive};

const MAX_POOLS: usize = 16;
const MAX_EXCLUSIONS: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouterDhcpError {
    InvalidName,
    UnknownPool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tftp_server: Option<Ipv4Addr>,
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
        .and_then(|pool| pool.with_tftp_server(self.tftp_server))
        .map_err(RouterDhcpError::InvalidPool)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Settings", into = "Settings")]
pub struct RouterDhcp {
    pools: BTreeMap<String, RouterSubnet>,
    exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
    reservations: BTreeMap<String, Vec<DhcpReservation>>,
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
        if let Some(bindings) = self.reservations.get(&name) {
            self.effective_pool(subnet, bindings)?;
        }
        self.pools.insert(name, subnet);
        Ok(())
    }

    pub fn remove_pool(&mut self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.reservations.remove(&name);
        self.pools.remove(&name).is_some()
    }

    pub fn has_reservations(&self) -> bool {
        !self.reservations.is_empty()
    }

    pub fn reservations(&self, name: &str) -> Option<&[DhcpReservation]> {
        let name = name.to_ascii_lowercase();
        self.pools.get(&name)?;
        Some(self.reservations.get(&name).map_or(&[], Vec::as_slice))
    }

    /// Replace the virtual client bindings of one existing named pool.
    pub fn set_reservations(
        &mut self,
        name: &str,
        bindings: &[DhcpReservation],
    ) -> Result<(), RouterDhcpError> {
        if !Self::valid_name(name) {
            return Err(RouterDhcpError::InvalidName);
        }
        let name = name.to_ascii_lowercase();
        let subnet = *self.pools.get(&name).ok_or(RouterDhcpError::UnknownPool)?;
        if bindings.is_empty() {
            self.reservations.remove(&name);
        } else {
            let pool = self.effective_pool(subnet, bindings)?;
            self.reservations.insert(name, pool.reservations().to_vec());
        }
        Ok(())
    }

    pub fn exclude(&mut self, from: Ipv4Addr, to: Ipv4Addr) -> Result<(), RouterDhcpError> {
        if from > to || !HostIpv4::valid_address(from) || !HostIpv4::valid_address(to) {
            return Err(RouterDhcpError::InvalidExclusion);
        }
        if self
            .reservations
            .values()
            .flatten()
            .any(|binding| (from..=to).contains(&binding.address))
        {
            return Err(RouterDhcpError::InvalidPool(
                DhcpPoolError::InvalidReservationAddress,
            ));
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
        let (name, subnet) = self.pools.iter().find(|(_, spec)| {
            spec.prefix == prefix
                && u32::from(spec.network) == u32::from(ip.address()) & (u32::MAX << (32 - prefix))
        })?;
        self.effective_pool(
            *subnet,
            self.reservations.get(name).map_or(&[], Vec::as_slice),
        )
        .ok()
    }

    fn effective_pool(
        &self,
        subnet: RouterSubnet,
        bindings: &[DhcpReservation],
    ) -> Result<DhcpPool, RouterDhcpError> {
        let prefix = subnet.prefix;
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
        subnet
            .pool(&exclusions)?
            .with_reservations(bindings)
            .map_err(RouterDhcpError::InvalidPool)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    pools: Vec<(String, RouterSubnet)>,
    exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reservations: Vec<(String, Vec<DhcpReservation>)>,
}

impl TryFrom<Settings> for RouterDhcp {
    type Error = String;

    fn try_from(value: Settings) -> Result<Self, Self::Error> {
        if value.pools.len() > MAX_POOLS
            || value.exclusions.len() > MAX_EXCLUSIONS
            || value.reservations.len() > MAX_POOLS
        {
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
        for (name, bindings) in value.reservations {
            if bindings.is_empty() || router.reservations.contains_key(&name.to_ascii_lowercase()) {
                return Err("Empty or duplicate router DHCP reservations".into());
            }
            router
                .set_reservations(&name, &bindings)
                .map_err(|why| format!("Invalid router DHCP reservations: {why:?}"))?;
        }
        Ok(router)
    }
}

impl From<RouterDhcp> for Settings {
    fn from(router: RouterDhcp) -> Self {
        Self {
            pools: router.pools.into_iter().collect(),
            exclusions: router.exclusions,
            reservations: router.reservations.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_reservations_follow_exact_subnets_and_reject_invalid_edits() {
        let ip = |last| Ipv4Addr::new(192, 0, 2, last);
        let subnet = RouterSubnet {
            network: ip(0),
            prefix: 25,
            gateway: Some(ip(1)),
            dns: Some(ip(2)),
            tftp_server: None,
        };
        let other = RouterSubnet {
            network: ip(128),
            gateway: None,
            dns: None,
            ..subnet
        };
        let mut router = RouterDhcp::default();
        router.set_pool("Lab", subnet).unwrap();
        router.set_pool("Other", other).unwrap();
        router.exclude(ip(3), ip(9)).unwrap();
        let a = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 1],
            address: ip(10),
        };
        let b = DhcpReservation {
            client_mac: [2, 0, 0, 0, 0, 2],
            address: ip(11),
        };
        assert_eq!(
            router.set_reservations("missing", &[a]),
            Err(RouterDhcpError::UnknownPool)
        );
        router.set_reservations("LAB", &[b, a]).unwrap();
        let pool = router.pool_for(HostIpv4::new(ip(1), 25).unwrap()).unwrap();
        assert_eq!(pool.reservations(), &[a, b]);
        assert_eq!(pool.offers().next(), Some(ip(12)));
        let adjacent = router
            .pool_for(HostIpv4::new(ip(129), 25).unwrap())
            .unwrap();
        assert!(adjacent.reservations().is_empty());
        assert!(router.pool_for(HostIpv4::new(ip(1), 24).unwrap()).is_none());
        let before = router.clone();
        let invalid = Err(RouterDhcpError::InvalidPool(
            DhcpPoolError::InvalidReservationAddress,
        ));
        assert_eq!(router.exclude(ip(9), ip(11)), invalid);
        assert_eq!(
            router.set_pool(
                "Lab",
                RouterSubnet {
                    dns: Some(ip(10)),
                    ..subnet
                }
            ),
            invalid
        );
        assert_eq!(
            router.set_reservations(
                "Lab",
                &[DhcpReservation {
                    address: ip(5),
                    ..a
                }]
            ),
            invalid
        );
        assert_eq!(router, before);
        router
            .set_reservations(
                "Other",
                &[DhcpReservation {
                    address: ip(130),
                    ..a
                }],
            )
            .unwrap();
        assert!(router.remove_pool("Lab"));
        assert!(router.reservations("Lab").is_none());
        assert_eq!(router.reservations("Other").unwrap()[0].address, ip(130));
        router.set_reservations("Other", &[]).unwrap();
        assert!(!router.has_reservations());
    }

    #[test]
    fn router_exclusions_clip_and_overlapping_pools_are_rejected_atomically() {
        let ip = |last| Ipv4Addr::new(10, 10, 0, last);
        let subnet = RouterSubnet {
            network: ip(0),
            prefix: 24,
            gateway: Some(ip(1)),
            dns: Some(ip(2)),
            tftp_server: None,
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
            tftp_server: None,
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
