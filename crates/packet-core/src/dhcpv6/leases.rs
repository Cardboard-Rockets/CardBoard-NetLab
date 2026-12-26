//! One virtual DHCPv6 server port. Offers and leases are transient, use only
//! simulation ticks, and cannot change the project's addresses or routes.
use super::{EthernetDuid, LeaseAddress};
use crate::{TICKS_PER_SECOND, Tick};
use netlab_topology::ipv6::DhcpPool;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
};

const OFFER_TIMEOUT: u64 = 30 * TICKS_PER_SECOND;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ClientBinding {
    pub duid: EthernetDuid,
    pub iaid: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Offer {
    pub client: ClientBinding,
    pub solicit_xid: [u8; 3],
    pub address: LeaseAddress,
    pub expires_at: Tick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub client: ClientBinding,
    pub address: LeaseAddress,
    pub request_xid: [u8; 3],
    pub issued_at: Tick,
    pub preferred_until: Tick,
    pub valid_until: Tick,
}

impl Lease {
    pub fn is_valid_at(self, now: Tick) -> bool {
        (self.issued_at..self.valid_until).contains(&now)
    }

    pub fn is_preferred_at(self, now: Tick) -> bool {
        (self.issued_at..self.preferred_until).contains(&now)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseError {
    Exhausted,
    OfferMismatch,
    NoBinding,
    TransactionConflict,
    ClockWentBack,
    ClockOverflow,
}

#[derive(Clone, Copy, Debug)]
struct Active {
    offer: Offer,
    lease: Lease,
    renew_xid: Option<[u8; 3]>,
}

#[derive(Clone, Debug)]
pub struct LeaseBook {
    pool: DhcpPool,
    reserved: BTreeSet<Ipv6Addr>,
    offers: BTreeMap<ClientBinding, Offer>,
    active: BTreeMap<ClientBinding, Active>,
    now: Tick,
}

impl LeaseBook {
    /// Build a per-port lease book. Only exclusions inside this pool are kept.
    /// Populate exclusions from the immutable lab configuration before use.
    pub fn new(pool: DhcpPool, reserved: impl IntoIterator<Item = Ipv6Addr>) -> Self {
        let start = u128::from(pool.first());
        let count = u128::from(pool.slots());
        let reserved = reserved
            .into_iter()
            .filter(|&address| {
                u128::from(address)
                    .checked_sub(start)
                    .is_some_and(|offset| offset < count)
            })
            .collect();
        Self {
            pool,
            reserved,
            offers: BTreeMap::new(),
            active: BTreeMap::new(),
            now: Tick(0),
        }
    }

    pub fn lease(&self, client: ClientBinding, now: Tick) -> Option<Lease> {
        self.active
            .get(&client)
            .map(|active| active.lease)
            .filter(|lease| lease.is_valid_at(now))
    }

    pub fn advance(&mut self, now: Tick) -> Result<(), LeaseError> {
        if now < self.now {
            return Err(LeaseError::ClockWentBack);
        }
        self.now = now;
        self.offers.retain(|_, offer| offer.expires_at > now);
        self.active
            .retain(|_, active| active.lease.is_valid_at(now));
        Ok(())
    }

    pub fn offer(
        &mut self,
        client: ClientBinding,
        solicit_xid: [u8; 3],
        now: Tick,
    ) -> Result<Offer, LeaseError> {
        self.offer_preferred(client, solicit_xid, now, None)
    }

    pub(crate) fn offer_preferred(
        &mut self,
        client: ClientBinding,
        solicit_xid: [u8; 3],
        now: Tick,
        preferred: Option<Ipv6Addr>,
    ) -> Result<Offer, LeaseError> {
        self.advance(now)?;
        if let Some(&offer) = self.offers.get(&client)
            && offer.solicit_xid == solicit_xid
            && preferred.is_none_or(|address| address == offer.address.address)
        {
            return Ok(offer);
        }
        let current = self
            .active
            .get(&client)
            .map(|active| active.lease.address.address)
            .or_else(|| self.offers.get(&client).map(|offer| offer.address.address));
        let used: BTreeSet<_> = self
            .active
            .iter()
            .filter(|(binding, _)| **binding != client)
            .map(|(_, active)| active.lease.address.address)
            .chain(
                self.offers
                    .iter()
                    .filter(|(binding, _)| **binding != client)
                    .map(|(_, offer)| offer.address.address),
            )
            .collect();
        let available =
            |address: &Ipv6Addr| !used.contains(address) && !self.reserved.contains(address);
        let address = if let Some(wanted) = preferred {
            if current.is_some_and(|address| address != wanted) {
                return Err(LeaseError::Exhausted);
            }
            (self.pool.addresses().any(|address| address == wanted) && available(&wanted))
                .then_some(wanted)
        } else {
            current.or_else(|| self.pool.addresses().find(available))
        }
        .ok_or(LeaseError::Exhausted)?;
        let expires_at = Tick(
            now.0
                .checked_add(OFFER_TIMEOUT)
                .ok_or(LeaseError::ClockOverflow)?,
        );
        let offer = Offer {
            client,
            solicit_xid,
            expires_at,
            address: LeaseAddress {
                address,
                preferred: self.pool.preferred_seconds(),
                valid: self.pool.valid_seconds(),
            },
        };
        self.offers.insert(client, offer);
        Ok(offer)
    }

    /// Accept the selected, unexpired offer only after the actual Request is
    /// received. A repeat Request returns the same lease without extending it.
    pub fn bind(
        &mut self,
        offer: Offer,
        request_xid: [u8; 3],
        now: Tick,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        if request_xid == offer.solicit_xid {
            return Err(LeaseError::OfferMismatch);
        }
        if let Some(active) = self.active.get(&offer.client)
            && active.lease.request_xid == request_xid
            && active.offer == offer
        {
            return Ok(active.lease);
        }
        if self.offers.get(&offer.client) != Some(&offer) {
            return Err(LeaseError::OfferMismatch);
        }
        let lease = Lease::issue(offer.client, offer.address, request_xid, now)?;
        self.offers.remove(&offer.client);
        self.active.insert(
            offer.client,
            Active {
                offer,
                lease,
                renew_xid: None,
            },
        );
        Ok(lease)
    }

    /// Extend only a live exact client/IA/address binding after a delivered
    /// Renew. A repeated transaction does not extend it again or reserve
    /// another address; this single-server model remembers the latest Renew.
    pub fn renew(
        &mut self,
        client: ClientBinding,
        address: Ipv6Addr,
        xid: [u8; 3],
        now: Tick,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        let active = self.active.get_mut(&client).ok_or(LeaseError::NoBinding)?;
        if active.lease.address.address != address {
            return Err(LeaseError::NoBinding);
        }
        if xid == active.lease.request_xid || xid == active.offer.solicit_xid {
            return Err(LeaseError::TransactionConflict);
        }
        if active.renew_xid == Some(xid) {
            return Ok(active.lease);
        }
        let lease = Lease::issue(client, active.lease.address, active.lease.request_xid, now)?;
        active.lease = lease;
        active.renew_xid = Some(xid);
        Ok(lease)
    }
}

impl Lease {
    fn issue(
        client: ClientBinding,
        address: LeaseAddress,
        request_xid: [u8; 3],
        now: Tick,
    ) -> Result<Self, LeaseError> {
        let deadline = |seconds: u32| {
            now.0
                .checked_add(u64::from(seconds) * TICKS_PER_SECOND)
                .map(Tick)
                .ok_or(LeaseError::ClockOverflow)
        };
        Ok(Self {
            client,
            address,
            request_xid,
            issued_at: now,
            preferred_until: deadline(address.preferred)?,
            valid_until: deadline(address.valid)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::ipv6::Network;

    const SOLICIT: [u8; 3] = [1, 0, 0];
    const REQUEST: [u8; 3] = [2, 0, 0];

    fn client(n: u8, iaid: u32) -> ClientBinding {
        ClientBinding {
            duid: EthernetDuid([2, 0, 0, 0, 0, n]),
            iaid,
        }
    }

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn pool() -> DhcpPool {
        DhcpPool::new(
            Network::new(ip("2001:db8:1::"), 64).unwrap(),
            ip("2001:db8:1::10"),
            3,
            5,
            10,
        )
        .unwrap()
    }

    #[test]
    fn exclusions_and_pending_offers_reserve_addresses_until_expiry() {
        let mut book = LeaseBook::new(pool(), [ip("2001:db8:1::10"), ip("2001:db8:2::10")]);
        let a = client(1, 0);
        let b = client(1, 1);
        let c = client(2, 0);
        let first = book.offer(a, SOLICIT, Tick(0)).unwrap();
        assert_eq!(first.address.address, ip("2001:db8:1::11"));
        assert_eq!(book.offer(a, SOLICIT, Tick(1)).unwrap(), first);
        let second = book.offer(b, SOLICIT, Tick(1)).unwrap();
        assert_eq!(second.address.address, ip("2001:db8:1::12"));
        assert_eq!(book.offer(c, SOLICIT, Tick(2)), Err(LeaseError::Exhausted));
        assert!(book.lease(a, Tick(2)).is_none());
        let third = book.offer(c, SOLICIT, first.expires_at).unwrap();
        assert_eq!(third.address.address, first.address.address);
        assert_eq!(
            book.bind(first, REQUEST, first.expires_at),
            Err(LeaseError::OfferMismatch)
        );
    }

    #[test]
    fn bind_requires_the_matching_offer_and_tracks_preferred_and_valid_lifetimes() {
        let mut book = LeaseBook::new(pool(), []);
        let offer = book.offer(client(1, 0), SOLICIT, Tick(0)).unwrap();
        assert_eq!(
            book.bind(offer, SOLICIT, Tick(3)),
            Err(LeaseError::OfferMismatch)
        );
        let wrong = Offer {
            client: client(2, 0),
            ..offer
        };
        assert_eq!(
            book.bind(wrong, REQUEST, Tick(3)),
            Err(LeaseError::OfferMismatch)
        );
        let mut other = LeaseBook::new(pool(), []);
        assert_eq!(
            other.bind(offer, REQUEST, Tick(3)),
            Err(LeaseError::OfferMismatch)
        );
        let lease = book.bind(offer, REQUEST, Tick(4)).unwrap();
        assert!(lease.is_preferred_at(Tick(4)));
        assert!(!lease.is_preferred_at(lease.preferred_until));
        assert!(lease.is_valid_at(lease.preferred_until));
        assert!(!lease.is_valid_at(lease.valid_until));
        assert_eq!(book.bind(offer, REQUEST, Tick(5)).unwrap(), lease);
        let forged = Offer {
            expires_at: Tick(20),
            ..offer
        };
        assert_eq!(
            book.bind(forged, REQUEST, Tick(5)),
            Err(LeaseError::OfferMismatch)
        );
        assert_eq!(book.lease(offer.client, Tick(5)), Some(lease));
        assert_eq!(book.lease(offer.client, lease.valid_until), None);
        let replacement = book
            .offer(client(2, 0), SOLICIT, lease.valid_until)
            .unwrap();
        assert_eq!(replacement.address.address, lease.address.address);
        assert_eq!(book.advance(Tick(0)), Err(LeaseError::ClockWentBack));
    }

    #[test]
    fn renew_extends_only_a_live_exact_binding_and_only_once_per_latest_xid() {
        let mut book = LeaseBook::new(pool(), []);
        let a = client(1, 0);
        let b = client(1, 1);
        let xid = [3, 0, 0];
        let offer = book.offer(a, SOLICIT, Tick(0)).unwrap();
        let address = offer.address.address;
        assert_eq!(
            book.renew(a, address, xid, Tick(1)),
            Err(LeaseError::NoBinding)
        );
        let lease = book.bind(offer, REQUEST, Tick(2)).unwrap();
        for (binding, target) in [
            (b, address),
            (client(2, 0), address),
            (a, ip("2001:db8:1::11")),
        ] {
            assert_eq!(
                book.renew(binding, target, xid, Tick(3)),
                Err(LeaseError::NoBinding)
            );
        }
        assert_eq!(
            book.renew(a, address, REQUEST, Tick(3)),
            Err(LeaseError::TransactionConflict)
        );
        assert_eq!(book.lease(a, Tick(3)), Some(lease));
        let renewed = book.renew(a, address, xid, Tick(10)).unwrap();
        assert_eq!(renewed.address, lease.address);
        assert!(renewed.preferred_until > lease.preferred_until);
        assert!(renewed.valid_until > lease.valid_until);
        assert_eq!(book.renew(a, address, xid, Tick(11)), Ok(renewed));
        assert_eq!(book.bind(offer, REQUEST, Tick(12)), Ok(renewed));
        assert_eq!(book.lease(b, Tick(12)), None);
        assert_eq!(
            book.renew(a, address, [4, 0, 0], renewed.valid_until),
            Err(LeaseError::NoBinding)
        );
        assert_eq!(
            book.offer(b, SOLICIT, renewed.valid_until)
                .unwrap()
                .address
                .address,
            address
        );
    }

    #[test]
    fn overflowing_offer_deadline_does_not_create_a_reservation() {
        let mut book = LeaseBook::new(pool(), []);
        assert_eq!(
            book.offer(client(1, 0), SOLICIT, Tick(u64::MAX)),
            Err(LeaseError::ClockOverflow)
        );
        assert!(book.offers.is_empty());
    }
}
