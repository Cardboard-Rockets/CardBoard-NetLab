//! Validated DHCPv4 pool boundaries for simulated services.
//!
//! This file does not send packets, allocate a host address, or touch the OS.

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

#[derive(Clone, Debug, Eq, PartialEq)]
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

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    pub fn dns(&self) -> Option<Ipv4Addr> {
        self.dns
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 10, last)
    }

    #[test]
    fn bounded_pool_never_extends_past_slots_or_offers_reserved_ips() {
        let pool = Pool::new(
            ip(10),
            24,
            6,
            Some(ip(10)),
            Some(ip(15)),
            std::slice::from_ref(&(ip(12)..=ip(13))),
        )
        .unwrap();
        assert_eq!(pool.offers().collect::<Vec<_>>(), [ip(11), ip(14)]);
        assert!(!pool.can_offer(ip(16)));
        assert_eq!(
            (pool.prefix(), pool.gateway(), pool.dns()),
            (24, Some(ip(10)), Some(ip(15)))
        );
    }

    #[test]
    fn exclusions_before_start_are_accepted_but_do_not_expand_pool() {
        let pool = Pool::new(
            ip(10),
            24,
            2,
            Some(ip(1)),
            None,
            std::slice::from_ref(&(ip(1)..=ip(9))),
        )
        .unwrap();
        assert_eq!(pool.offers().collect::<Vec<_>>(), [ip(10), ip(11)]);
    }

    #[test]
    fn rejects_network_broadcast_cross_subnet_and_invalid_ranges() {
        assert_eq!(
            Pool::new(ip(0), 24, 1, None, None, &[]),
            Err(PoolError::InvalidStart)
        );
        assert_eq!(
            Pool::new(ip(255), 24, 1, None, None, &[]),
            Err(PoolError::InvalidStart)
        );
        assert_eq!(
            Pool::new(ip(254), 24, 2, None, None, &[]),
            Err(PoolError::InvalidEnd)
        );
        assert_eq!(
            Pool::new(ip(10), 31, 1, None, None, &[]),
            Err(PoolError::InvalidPrefix)
        );
        assert_eq!(
            Pool::new(ip(10), 24, 0, None, None, &[]),
            Err(PoolError::InvalidSize)
        );
        assert_eq!(
            Pool::new(ip(10), 24, 1, Some(ip(255)), None, &[]),
            Err(PoolError::InvalidGateway)
        );
        assert_eq!(
            Pool::new(
                ip(10),
                24,
                1,
                None,
                None,
                std::slice::from_ref(&(ip(20)..=ip(19)))
            ),
            Err(PoolError::InvalidExclusion)
        );
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;

    #[test]
    fn rejects_non_unicast_range_and_nameserver() {
        let start = Ipv4Addr::new(223, 255, 255, 254);
        assert_eq!(
            Pool::new(start, 1, 4, None, None, &[]),
            Err(PoolError::InvalidEnd)
        );
        assert_eq!(
            Pool::new(start, 24, 1, None, Some(Ipv4Addr::LOCALHOST), &[]),
            Err(PoolError::InvalidDns)
        );
    }
}
