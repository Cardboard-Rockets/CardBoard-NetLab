//! DHCPv4 lease state for simulated services. Pool settings live in topology.
//!
//! This file does not send packets, allocate a host address, or touch the OS.

use netlab_simulation_core::Tick;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    num::NonZeroU64,
};

pub use netlab_topology::{DhcpPool as Pool, DhcpPoolError as PoolError};

/// Identity derived from the simulated Ethernet hardware address.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ClientId(pub [u8; 6]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub expires: Tick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    transaction: u32,
    offer: Lease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Active {
    transaction: u32,
    lease: Lease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseError {
    Exhausted,
    NoMatchingOffer,
    NoMatchingLease,
    InvalidTime,
}

/// One pool on one virtual service interface. Runtime-only: no file, network,
/// random-number generator or wall clock. Each client owns at most one address.
pub struct LeaseBook {
    pool: Pool,
    now: Tick,
    offer_ticks: NonZeroU64,
    lease_ticks: NonZeroU64,
    pending: BTreeMap<ClientId, Pending>,
    active: BTreeMap<ClientId, Active>,
}

impl LeaseBook {
    pub fn new(pool: Pool, offer_ticks: NonZeroU64, lease_ticks: NonZeroU64) -> Self {
        Self {
            pool,
            now: Tick(0),
            offer_ticks,
            lease_ticks,
            pending: BTreeMap::new(),
            active: BTreeMap::new(),
        }
    }

    pub fn advance(&mut self, now: Tick) -> Result<(), LeaseError> {
        if now < self.now {
            return Err(LeaseError::InvalidTime);
        }
        self.now = now;
        self.pending.retain(|_, entry| entry.offer.expires > now);
        self.active.retain(|_, entry| entry.lease.expires > now);
        Ok(())
    }

    pub fn lease(&self, client: ClientId) -> Option<Lease> {
        self.active.get(&client).map(|entry| entry.lease)
    }

    pub fn bindings(&self) -> impl Iterator<Item = (ClientId, Lease)> + '_ {
        self.active
            .iter()
            .map(|(&client, active)| (client, active.lease))
    }

    /// The caller reserves addresses already in use by configured virtual
    /// interfaces. This is not a substitute for later conflict detection.
    pub fn offer(
        &mut self,
        client: ClientId,
        transaction: u32,
        now: Tick,
        in_use: &BTreeSet<Ipv4Addr>,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        if let Some(pending) = self.pending.get(&client)
            && pending.transaction == transaction
            && !in_use.contains(&pending.offer.address)
        {
            return Ok(pending.offer);
        }
        let expires = deadline(now, self.offer_ticks)?;
        let address = if let Some(active) = self.active.get(&client) {
            let address = active.lease.address;
            if in_use.contains(&address) {
                return Err(LeaseError::Exhausted);
            }
            address
        } else {
            // Reserve candidates held by other clients as well as static
            // interface addresses. A repeated Discover keeps this client's
            // original candidate when it is still usable.
            let occupied: BTreeSet<_> = self
                .pending
                .iter()
                .filter(|&(&id, _)| id != client)
                .map(|(_, entry)| entry.offer.address)
                .chain(self.active.values().map(|entry| entry.lease.address))
                .collect();
            let available =
                |address: &Ipv4Addr| !in_use.contains(address) && !occupied.contains(address);
            self.pending
                .get(&client)
                .map(|entry| entry.offer.address)
                .filter(available)
                .or_else(|| self.pool.offers().find(available))
                .ok_or(LeaseError::Exhausted)?
        };
        let offer = Lease { address, expires };
        self.pending.insert(client, Pending { transaction, offer });
        Ok(offer)
    }

    pub fn accept(
        &mut self,
        client: ClientId,
        transaction: u32,
        address: Ipv4Addr,
        now: Tick,
        in_use: &BTreeSet<Ipv4Addr>,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        if in_use.contains(&address) {
            return Err(LeaseError::NoMatchingOffer);
        }
        if let Some(active) = self.active.get(&client)
            && active.transaction == transaction
            && active.lease.address == address
        {
            return Ok(active.lease);
        }
        if !self.pending.get(&client).is_some_and(|pending| {
            pending.transaction == transaction && pending.offer.address == address
        }) {
            return Err(LeaseError::NoMatchingOffer);
        }
        let lease = Lease {
            address,
            expires: deadline(now, self.lease_ticks)?,
        };
        self.pending.remove(&client);
        self.active.insert(client, Active { transaction, lease });
        Ok(lease)
    }

    pub fn renew(
        &mut self,
        client: ClientId,
        transaction: u32,
        address: Ipv4Addr,
        now: Tick,
        in_use: &BTreeSet<Ipv4Addr>,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        let active = self
            .active
            .get_mut(&client)
            .filter(|entry| entry.lease.address == address)
            .ok_or(LeaseError::NoMatchingLease)?;
        if in_use.contains(&address) {
            return Err(LeaseError::NoMatchingLease);
        }
        if active.transaction != transaction {
            active.lease.expires = deadline(now, self.lease_ticks)?;
            active.transaction = transaction;
            self.pending.remove(&client);
        }
        Ok(active.lease)
    }

    pub fn release(
        &mut self,
        client: ClientId,
        address: Ipv4Addr,
        now: Tick,
    ) -> Result<(), LeaseError> {
        self.advance(now)?;
        if !self
            .lease(client)
            .is_some_and(|lease| lease.address == address)
        {
            return Err(LeaseError::NoMatchingLease);
        }
        self.active.remove(&client);
        self.pending.remove(&client);
        Ok(())
    }
}

fn deadline(now: Tick, duration: NonZeroU64) -> Result<Tick, LeaseError> {
    now.0
        .checked_add(duration.get())
        .map(Tick)
        .ok_or(LeaseError::InvalidTime)
}

// BOOTP fixed header and DHCP option layout; selected subset only.
// RFC 2131 §2, RFC 2132 §9.6. No relay, optional client hints or arbitrary input.
pub(crate) const DISCOVER_LEN: usize = 300;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

pub(crate) fn discover_payload(client: ClientId, transaction: u32) -> [u8; DISCOVER_LEN] {
    let mut payload = [0; DISCOVER_LEN];
    payload[..4].copy_from_slice(&[1, 1, 6, 0]); // BOOTREQUEST, Ethernet, 6 octets, hops
    payload[4..8].copy_from_slice(&transaction.to_be_bytes());
    payload[10] = 0x80; // broadcast flag
    payload[28..34].copy_from_slice(&client.0);
    payload[236..240].copy_from_slice(&COOKIE);
    payload[240..244].copy_from_slice(&[53, 1, 1, 255]); // DHCPDISCOVER, END
    payload
}

/// Recognize only the canonical DISCOVER profile we produce. No options or
/// payload leave the simulator. The round-trip check also rejects relay fields.
pub(crate) fn read_discover(payload: &[u8]) -> Option<(ClientId, u32)> {
    if payload.len() != DISCOVER_LEN {
        return None;
    }
    let client = ClientId(payload[28..34].try_into().ok()?);
    let transaction = u32::from_be_bytes(payload[4..8].try_into().ok()?);
    (payload == discover_payload(client, transaction)).then_some((client, transaction))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message {
    Discover,
    Offer,
    Request,
    Ack,
    Renew,
    Release,
}

#[derive(Clone, Copy)]
pub(crate) struct Options {
    pub server: Ipv4Addr,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

pub(crate) const LEASE_SECONDS: u32 = 3600;

pub(crate) fn exchange_payload(
    message: Message,
    client: ClientId,
    transaction: u32,
    options: Options,
) -> [u8; DISCOVER_LEN] {
    let mut payload = discover_payload(client, transaction);
    let kind = match message {
        Message::Discover => return payload,
        Message::Offer => 2,
        Message::Request | Message::Renew => 3,
        Message::Ack => 5,
        Message::Release => 7,
    };
    if matches!(message, Message::Renew | Message::Release) {
        payload[10] = 0;
        payload[12..16].copy_from_slice(&options.address.octets());
    }
    payload[242] = kind;
    let mut cursor = 243;
    let mut option = |code, bytes: &[u8]| {
        payload[cursor] = code;
        payload[cursor + 1] = bytes.len() as u8;
        payload[cursor + 2..cursor + 2 + bytes.len()].copy_from_slice(bytes);
        cursor += bytes.len() + 2;
    };
    if message == Message::Request {
        option(50, &options.address.octets());
        option(54, &options.server.octets());
    } else if message == Message::Release {
        option(54, &options.server.octets());
    } else if message != Message::Renew {
        let mask = u32::MAX << (32 - options.prefix);
        option(1, &mask.to_be_bytes());
        if let Some(router) = options.router {
            option(3, &router.octets());
        }
        if let Some(dns) = options.dns {
            option(6, &dns.octets());
        }
        option(51, &LEASE_SECONDS.to_be_bytes());
        option(54, &options.server.octets());
        payload[0] = 2; // BOOTREPLY
        payload[16..20].copy_from_slice(&options.address.octets());
    }
    payload[cursor] = 255;
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 10, last)
    }

    #[test]
    fn wire_maintenance_sets_ciaddr_and_uses_the_right_options() {
        let address = ip(10);
        let server = ip(2);
        let options = Options {
            address,
            server,
            prefix: 24,
            router: None,
            dns: None,
        };
        let client = ClientId([2, 0, 0, 0, 0, 1]);
        for message in [Message::Renew, Message::Release] {
            let payload = exchange_payload(message, client, 17, options);
            assert_eq!(payload[0], 1);
            assert_eq!(&payload[4..8], &17u32.to_be_bytes());
            assert_eq!(&payload[10..12], &[0, 0]);
            assert_eq!(&payload[12..16], &address.octets());
            assert_eq!(&payload[16..20], &[0; 4]);
            assert_eq!(&payload[28..34], &client.0);
            if message == Message::Renew {
                assert_eq!(&payload[240..244], &[53, 1, 3, 255]);
            } else {
                assert_eq!(&payload[240..250], &[53, 1, 7, 54, 4, 192, 168, 10, 2, 255]);
            }
        }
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

#[cfg(test)]
mod lease_tests {
    use super::*;

    const A: ClientId = ClientId([2, 0, 0, 0, 0, 1]);
    const B: ClientId = ClientId([2, 0, 0, 0, 0, 2]);
    const C: ClientId = ClientId([2, 0, 0, 0, 0, 3]);

    fn book() -> LeaseBook {
        let pool = Pool::new(Ipv4Addr::new(192, 168, 10, 10), 24, 2, None, None, &[]).unwrap();
        LeaseBook::new(
            pool,
            NonZeroU64::new(5).unwrap(),
            NonZeroU64::new(20).unwrap(),
        )
    }

    #[test]
    fn reservations_do_not_duplicate_and_release_frees_an_address() {
        let mut book = book();
        let static_ips = BTreeSet::new();
        let a = book.offer(A, 50, Tick(0), &static_ips).unwrap();
        assert_eq!(book.offer(A, 50, Tick(1), &static_ips), Ok(a));
        let b = book.offer(B, 60, Tick(1), &static_ips).unwrap();
        assert_ne!(a.address, b.address);
        assert_eq!(
            book.offer(C, 70, Tick(2), &static_ips),
            Err(LeaseError::Exhausted)
        );
        assert_eq!(
            book.release(A, a.address, Tick(2)),
            Err(LeaseError::NoMatchingLease)
        );
        let a = book.accept(A, 50, a.address, Tick(3), &static_ips).unwrap();
        assert_eq!(book.accept(A, 50, a.address, Tick(4), &static_ips), Ok(a));
        assert_eq!(
            book.release(B, a.address, Tick(4)),
            Err(LeaseError::NoMatchingLease)
        );
        assert_eq!(book.release(A, a.address, Tick(4)), Ok(()));
        assert_eq!(
            book.offer(C, 70, Tick(4), &static_ips).unwrap().address,
            a.address
        );
    }

    #[test]
    fn expiration_and_renewal_follow_only_simulation_ticks() {
        let mut book = book();
        let static_ips = BTreeSet::new();
        let offer = book.offer(A, 1, Tick(0), &static_ips).unwrap();
        assert_eq!(
            book.accept(A, 1, offer.address, Tick(5), &static_ips),
            Err(LeaseError::NoMatchingOffer)
        );
        let offer = book.offer(A, 2, Tick(5), &static_ips).unwrap();
        assert_eq!(
            book.accept(A, 1, offer.address, Tick(6), &static_ips),
            Err(LeaseError::NoMatchingOffer)
        );
        let lease = book
            .accept(A, 2, offer.address, Tick(6), &static_ips)
            .unwrap();
        assert_eq!(lease.expires, Tick(26));
        let renewed = book
            .renew(A, 3, lease.address, Tick(16), &static_ips)
            .unwrap();
        assert_eq!(renewed.expires, Tick(36));
        assert_eq!(
            book.renew(A, 3, lease.address, Tick(25), &static_ips),
            Ok(renewed)
        );
        assert_eq!(book.advance(Tick(24)), Err(LeaseError::InvalidTime));
        assert_eq!(
            book.renew(A, 4, lease.address, Tick(36), &static_ips),
            Err(LeaseError::NoMatchingLease)
        );
        assert_eq!(book.lease(A), None);
    }

    #[test]
    fn separate_books_can_use_the_same_addresses_and_reject_local_conflicts() {
        let mut first = book();
        let mut other = book();
        let empty = BTreeSet::new();
        let a = first.offer(A, 1, Tick(0), &empty).unwrap();
        assert_eq!(other.offer(A, 1, Tick(0), &empty), Ok(a));
        let in_use = BTreeSet::from([a.address]);
        assert_eq!(
            first.accept(A, 1, a.address, Tick(1), &in_use),
            Err(LeaseError::NoMatchingOffer)
        );
        let replacement = first.offer(A, 2, Tick(1), &in_use).unwrap();
        assert_ne!(a.address, replacement.address);
        assert_eq!(
            other
                .accept(A, 1, a.address, Tick(1), &empty)
                .unwrap()
                .address,
            a.address
        );
    }
}
