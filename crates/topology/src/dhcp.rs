//! Validated, serialized IPv4 DHCP settings. No runtime leases or host I/O.
use serde::{Deserialize, Serialize};
use std::{net::Ipv4Addr, ops::RangeInclusive};

const MAX_SLOTS: u32 = 4096;
const MAX_EXCLUSIONS: usize = 256;

fn ordinary_unicast(ip: Ipv4Addr) -> bool {
    matches!(ip.octets()[0], 1..=126 | 128..=223)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolError {
    InvalidPrefix,
    InvalidSize,
    InvalidStart,
    InvalidEnd,
    InvalidExclusion,
    InvalidGateway,
    InvalidDns,
}

/// A validated, bounded IPv4 range for one virtual DHCP service.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "PoolSettings", into = "PoolSettings")]
pub struct Pool {
    first: u32,
    last: u32,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    dns: Option<Ipv4Addr>,
    exclusions: Vec<RangeInclusive<u32>>,
}

impl Pool {
    /// The configured slot count includes excluded positions. Exclusions
    /// never expand the configured window into an adjacent range.
    pub fn new(
        start: Ipv4Addr,
        prefix: u8,
        slots: u32,
        gateway: Option<Ipv4Addr>,
        dns: Option<Ipv4Addr>,
        exclusions: &[RangeInclusive<Ipv4Addr>],
    ) -> Result<Self, PoolError> {
        if !(1..=30).contains(&prefix) {
            return Err(PoolError::InvalidPrefix);
        }
        if !(1..=MAX_SLOTS).contains(&slots) {
            return Err(PoolError::InvalidSize);
        }
        let first = u32::from(start);
        let mask = u32::MAX << (32 - prefix);
        let network = first & mask;
        let broadcast = network | !mask;
        let usable = |ip| network < ip && ip < broadcast;
        if !usable(first) || !ordinary_unicast(start) {
            return Err(PoolError::InvalidStart);
        }
        let last = first
            .checked_add(slots - 1)
            .filter(|&ip| usable(ip) && ordinary_unicast(Ipv4Addr::from(ip)))
            .ok_or(PoolError::InvalidEnd)?;
        if gateway.is_some_and(|ip| !usable(u32::from(ip)) || !ordinary_unicast(ip)) {
            return Err(PoolError::InvalidGateway);
        }
        if dns.is_some_and(|ip| !ordinary_unicast(ip)) {
            return Err(PoolError::InvalidDns);
        }
        if exclusions.len() > MAX_EXCLUSIONS {
            return Err(PoolError::InvalidExclusion);
        }
        let mut excluded = Vec::with_capacity(exclusions.len());
        for range in exclusions {
            let from = u32::from(*range.start());
            let to = u32::from(*range.end());
            if from > to || !usable(from) || !usable(to) {
                return Err(PoolError::InvalidExclusion);
            }
            excluded.push(from..=to);
        }
        excluded.sort_unstable_by_key(|range| (*range.start(), *range.end()));
        Ok(Self {
            first,
            last,
            prefix,
            gateway,
            dns,
            exclusions: excluded,
        })
    }

    /// Convert a router's exact subnet to a pool of all its usable host
    /// positions. Subnets over the existing slot cap are rejected, not
    /// silently truncated. Runtime will still honor exclusions/reservations.
    pub fn for_subnet(
        network: Ipv4Addr,
        prefix: u8,
        gateway: Option<Ipv4Addr>,
        dns: Option<Ipv4Addr>,
        exclusions: &[RangeInclusive<Ipv4Addr>],
    ) -> Result<Self, PoolError> {
        if !(1..=30).contains(&prefix) {
            return Err(PoolError::InvalidPrefix);
        }
        let host_bits = u32::MAX >> prefix;
        let base = u32::from(network);
        if base & host_bits != 0 {
            return Err(PoolError::InvalidStart);
        }
        Self::new(
            Ipv4Addr::from(base + 1),
            prefix,
            host_bits - 1,
            gateway,
            dns,
            exclusions,
        )
    }

    pub fn network(&self) -> Ipv4Addr {
        let mask = u32::MAX << (32 - self.prefix);
        Ipv4Addr::from(self.first & mask)
    }

    pub fn start(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.first)
    }

    pub fn slots(&self) -> u32 {
        self.last - self.first + 1
    }

    pub fn exclusions(&self) -> impl Iterator<Item = RangeInclusive<Ipv4Addr>> + '_ {
        self.exclusions
            .iter()
            .map(|range| Ipv4Addr::from(*range.start())..=Ipv4Addr::from(*range.end()))
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    pub fn dns(&self) -> Option<Ipv4Addr> {
        self.dns
    }

    pub fn matches_interface(&self, address: Ipv4Addr, prefix: u8) -> bool {
        if self.prefix != prefix {
            return false;
        }
        let mask = u32::MAX << (32 - prefix);
        u32::from(address) & mask == self.first & mask
    }

    pub fn offers(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        (self.first..=self.last)
            .map(Ipv4Addr::from)
            .filter(|&candidate| self.can_offer(candidate))
    }

    pub fn can_offer(&self, candidate: Ipv4Addr) -> bool {
        let ip = u32::from(candidate);
        self.gateway != Some(candidate)
            && self.dns != Some(candidate)
            && (self.first..=self.last).contains(&ip)
            && !self.exclusions.iter().any(|range| range.contains(&ip))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PoolSettings {
    start: Ipv4Addr,
    slots: u32,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
    dns: Option<Ipv4Addr>,
    exclusions: Vec<(Ipv4Addr, Ipv4Addr)>,
}

impl TryFrom<PoolSettings> for Pool {
    type Error = String;

    fn try_from(settings: PoolSettings) -> Result<Self, Self::Error> {
        if settings.exclusions.len() > MAX_EXCLUSIONS {
            return Err("Too many DHCP exclusions".into());
        }
        let exclusions: Vec<_> = settings
            .exclusions
            .into_iter()
            .map(|(from, to)| from..=to)
            .collect();
        Self::new(
            settings.start,
            settings.prefix,
            settings.slots,
            settings.gateway,
            settings.dns,
            &exclusions,
        )
        .map_err(|error| format!("Invalid DHCP pool: {error:?}"))
    }
}

impl From<Pool> for PoolSettings {
    fn from(pool: Pool) -> Self {
        Self {
            start: pool.start(),
            slots: pool.slots(),
            prefix: pool.prefix(),
            gateway: pool.gateway(),
            dns: pool.dns(),
            exclusions: pool
                .exclusions()
                .map(|range| (*range.start(), *range.end()))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_subnet_uses_all_usable_positions_without_truncating() {
        let ip = |last| Ipv4Addr::new(10, 10, 0, last);
        let excluded = ip(1)..=ip(9);
        let pool = Pool::for_subnet(
            ip(0),
            24,
            Some(ip(1)),
            Some(ip(2)),
            std::slice::from_ref(&excluded),
        )
        .unwrap();
        assert_eq!(pool.network(), ip(0));
        assert_eq!(pool.slots(), 254);
        assert_eq!(
            pool.offers().take(5).collect::<Vec<_>>(),
            [ip(10), ip(11), ip(12), ip(13), ip(14)]
        );
        assert_eq!(pool.offers().last(), Some(ip(254)));
        assert_eq!(
            Pool::for_subnet(ip(1), 24, None, None, &[]),
            Err(PoolError::InvalidStart)
        );
        assert_eq!(
            Pool::for_subnet(ip(0), 19, None, None, &[]),
            Err(PoolError::InvalidSize)
        );
        assert_eq!(
            Pool::for_subnet(ip(0), 20, None, None, &[])
                .unwrap()
                .slots(),
            4094
        );
    }
}
