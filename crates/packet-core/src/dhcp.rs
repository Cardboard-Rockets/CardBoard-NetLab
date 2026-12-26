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
#[derive(Clone)]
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

    pub(crate) fn forget_conflicting(&mut self, client: ClientId, address: Ipv4Addr) {
        if self
            .active
            .get(&client)
            .is_some_and(|active| active.lease.address == address)
        {
            self.active.remove(&client);
            self.pending.remove(&client);
        }
    }

    fn eligible(&self, client: ClientId, address: Ipv4Addr) -> bool {
        self.pool.reserved_address(client.0).map_or_else(
            || self.pool.can_offer(address),
            |reserved| reserved == address,
        )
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
        self.offer_preferred(client, transaction, now, in_use, None)
    }

    /// Reopen preference is accepted only if the real server allocator can
    /// still offer this exact address. Never overwrite another binding.
    pub(crate) fn offer_preferred(
        &mut self,
        client: ClientId,
        transaction: u32,
        now: Tick,
        in_use: &BTreeSet<Ipv4Addr>,
        preferred: Option<Ipv4Addr>,
    ) -> Result<Lease, LeaseError> {
        self.advance(now)?;
        if let Some(pending) = self.pending.get(&client)
            && pending.transaction == transaction
            && preferred.is_none_or(|address| address == pending.offer.address)
            && !in_use.contains(&pending.offer.address)
            && self.eligible(client, pending.offer.address)
        {
            return Ok(pending.offer);
        }
        let expires = deadline(now, self.offer_ticks)?;
        let address = if let Some(active) = self.active.get(&client) {
            let address = active.lease.address;
            if preferred.is_some_and(|wanted| wanted != address)
                || in_use.contains(&address)
                || !self.eligible(client, address)
            {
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
            if let Some(wanted) = preferred {
                (self.eligible(client, wanted) && available(&wanted))
                    .then_some(wanted)
                    .ok_or(LeaseError::Exhausted)?
            } else if let Some(reserved) = self.pool.reserved_address(client.0) {
                // A known client gets its reservation or no offer. A conflict
                // is not grounds to lease a different address to that client.
                available(&reserved)
                    .then_some(reserved)
                    .ok_or(LeaseError::Exhausted)?
            } else {
                self.pending
                    .get(&client)
                    .map(|entry| entry.offer.address)
                    .filter(|&address| self.eligible(client, address))
                    .filter(available)
                    .or_else(|| self.pool.offers().find(available))
                    .ok_or(LeaseError::Exhausted)?
            }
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
        if in_use.contains(&address) || !self.eligible(client, address) {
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
        if in_use.contains(&address) || !self.eligible(client, address) {
            return Err(LeaseError::NoMatchingLease);
        }
        let active = self
            .active
            .get_mut(&client)
            .filter(|entry| entry.lease.address == address)
            .ok_or(LeaseError::NoMatchingLease)?;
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
// RFC 2131 §2, RFC 2132 §9.6. Direct profile excludes relay metadata.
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
    pub tftp_server: Option<Ipv4Addr>,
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
        if let Some(server) = options.tftp_server {
            option(150, &server.octets());
        }
        payload[0] = 2; // BOOTREPLY
        payload[16..20].copy_from_slice(&options.address.octets());
    }
    payload[cursor] = 255;
    payload
}

/// Inspect option 150 only in the fixed virtual BOOTP profile. Relay
/// metadata does not change the options; callers also validate the envelope
/// and the exact current transaction. None is malformed; Some(None) is absent.
pub(crate) fn read_tftp_server(payload: &[u8]) -> Option<Option<Ipv4Addr>> {
    if payload.len() != DISCOVER_LEN || payload[236..240] != COOKIE || payload[240..242] != [53, 1]
    {
        return None;
    }
    let reply = payload[0] == 2 && matches!(payload[242], 2 | 5);
    let mut options = &payload[243..];
    let mut server = None;
    while let Some((&code, rest)) = options.split_first() {
        options = rest;
        match code {
            0 => continue,
            255 => return options.iter().all(|&byte| byte == 0).then_some(server),
            _ => {}
        }
        let (&size, body) = options.split_first()?;
        let (value, following) = body.split_at_checked(usize::from(size))?;
        options = following;
        if code == 150 {
            if !reply || server.is_some() {
                return None;
            }
            let octets: [u8; 4] = value.try_into().ok()?;
            if !matches!(octets[0], 1..=126 | 128..=223) {
                return None;
            }
            server = Some(Ipv4Addr::from(octets));
        }
    }
    None
}

/// First-hop BOOTP metadata for an isolated virtual DHCP transaction.
/// An already-relayed request, maintenance message, or reply of the wrong
/// kind cannot be used to originate a forwarding step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayHop {
    ingress: Ipv4Addr,
}

impl RelayHop {
    pub fn new(ingress: netlab_topology::HostIpv4) -> Option<Self> {
        let address = ingress.address();
        (!address.is_link_local()
            && ingress.prefix() <= 30
            && netlab_topology::routing::Network::containing(address, ingress.prefix())
                .is_some_and(|network| network.contains_host(address)))
        .then_some(Self { ingress: address })
    }

    pub fn address(self) -> Ipv4Addr {
        self.ingress
    }

    /// Convert one canonical, client-originated DISCOVER or selecting REQUEST.
    pub fn request(self, frame: &[u8]) -> Option<[u8; DISCOVER_LEN]> {
        self.with_metadata(frame, true)
    }

    /// Build a canonical server-to-relay OFFER or ACK from a local template.
    pub fn reply(self, frame: &[u8]) -> Option<[u8; DISCOVER_LEN]> {
        self.with_metadata(frame, false)
    }

    fn with_metadata(self, frame: &[u8], request: bool) -> Option<[u8; DISCOVER_LEN]> {
        let mut bytes: [u8; DISCOVER_LEN] = frame.try_into().ok()?;
        let (client, transaction) = (
            ClientId(bytes[28..34].try_into().ok()?),
            u32::from_be_bytes(bytes[4..8].try_into().ok()?),
        );
        let at = |offset: usize| {
            Ipv4Addr::new(
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            )
        };
        let valid_ip = |ip: Ipv4Addr| netlab_topology::HostIpv4::valid_address(ip);
        let tftp_server = read_tftp_server(&bytes)?;
        let canonical = match (request, bytes[242]) {
            (true, 1) => discover_payload(client, transaction),
            (true, 3) => {
                let address = at(245);
                let server = at(251);
                if !valid_ip(address) || !valid_ip(server) {
                    return None;
                }
                exchange_payload(
                    Message::Request,
                    client,
                    transaction,
                    Options {
                        address,
                        server,
                        prefix: 24,
                        router: None,
                        dns: None,
                        tftp_server: None,
                    },
                )
            }
            (false, kind @ (2 | 5)) => {
                let address = at(16);
                let prefix = netlab_topology::routing::Network::prefix_from_mask(at(245))?;
                if !valid_ip(address) || !(1..=30).contains(&prefix) {
                    return None;
                }
                let mut cursor = 249;
                let mut read_option = |code| {
                    if bytes[cursor..cursor + 2] != [code, 4] {
                        return None;
                    }
                    let value = at(cursor + 2);
                    cursor += 6;
                    Some(value)
                };
                let router = read_option(3);
                let dns = read_option(6);
                let lease = read_option(51)?;
                let server = read_option(54)?;
                if u32::from(lease) != LEASE_SECONDS
                    || !valid_ip(server)
                    || router.is_some_and(|ip| !valid_ip(ip))
                    || dns.is_some_and(|ip| !valid_ip(ip))
                {
                    return None;
                }
                let message = if kind == 2 {
                    Message::Offer
                } else {
                    Message::Ack
                };
                exchange_payload(
                    message,
                    client,
                    transaction,
                    Options {
                        address,
                        server,
                        prefix,
                        router,
                        dns,
                        tftp_server,
                    },
                )
            }
            _ => return None,
        };
        if bytes != canonical {
            return None;
        }
        // RFC 1542 §4.1.1: only the client-facing virtual interface is giaddr.
        // RFC 2131 Table 3: replies copy giaddr, but server sets hops to zero.
        bytes[3] = u8::from(request);
        bytes[24..28].copy_from_slice(&self.ingress.octets());
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 10, last)
    }

    #[test]
    fn relay_preserves_canonical_transaction_and_rejects_non_first_hop_inputs() {
        let hop = RelayHop::new(netlab_topology::HostIpv4::new(ip(1), 24).unwrap()).unwrap();
        assert_eq!(hop.address(), ip(1));
        for (addr, prefix) in [(ip(0), 24), (ip(255), 24), (ip(2), 31)] {
            assert!(RelayHop::new(netlab_topology::HostIpv4::new(addr, prefix).unwrap()).is_none());
        }
        let client = ClientId([2, 0, 0, 0, 0, 1]);
        let transaction = 0x1234_5678;
        let server = Ipv4Addr::new(198, 51, 100, 19);
        for (router, dns) in [
            (None, None),
            (Some(ip(4)), None),
            (None, Some(server)),
            (Some(ip(4)), Some(server)),
        ] {
            let options = Options {
                server,
                address: ip(20),
                prefix: 24,
                router,
                dns,
                tftp_server: Some(server),
            };
            for message in [
                Message::Discover,
                Message::Request,
                Message::Offer,
                Message::Ack,
            ] {
                let request = matches!(message, Message::Discover | Message::Request);
                let bytes = exchange_payload(message, client, transaction, options);
                let apply = if request {
                    RelayHop::request
                } else {
                    RelayHop::reply
                };
                let mut relayed = apply(hop, &bytes).unwrap();
                assert_eq!(relayed[3], u8::from(request));
                assert_eq!(&relayed[24..28], &ip(1).octets());
                assert!(apply(hop, &relayed).is_none());
                assert!(apply(hop, &bytes[..299]).is_none());
                for offset in [0, 16 + if request { 0 } else { 4 }, 235, 239, 240, 299] {
                    let mut malformed = bytes;
                    malformed[offset] ^= 0x80;
                    assert!(
                        apply(hop, &malformed).is_none(),
                        "{message:?} byte {offset}"
                    );
                }
                relayed[3] = 0;
                relayed[24..28].fill(0);
                assert_eq!(relayed, bytes);
                assert!(
                    if request {
                        hop.reply(&bytes)
                    } else {
                        hop.request(&bytes)
                    }
                    .is_none()
                );
            }
            for message in [Message::Renew, Message::Release] {
                let bytes = exchange_payload(message, client, transaction, options);
                assert!(hop.request(&bytes).is_none());
                assert!(hop.reply(&bytes).is_none());
            }
        }
        let discover = discover_payload(client, transaction);
        assert!(read_discover(&hop.request(&discover).unwrap()).is_none());
        assert_eq!(read_discover(&discover), Some((client, transaction)));
    }

    #[test]
    fn option_150_is_reply_only_single_ipv4_and_keeps_legacy_client_bytes() {
        let client = ClientId([2, 0, 0, 0, 0, 1]);
        let server = ip(2);
        let legacy = Options {
            server,
            address: ip(10),
            prefix: 24,
            router: None,
            dns: None,
            tftp_server: None,
        };
        let configured = Options {
            tftp_server: Some(server),
            ..legacy
        };
        for message in [
            Message::Discover,
            Message::Request,
            Message::Renew,
            Message::Release,
        ] {
            let mut packet = exchange_payload(message, client, 17, configured);
            assert_eq!(packet, exchange_payload(message, client, 17, legacy));
            assert_eq!(read_tftp_server(&packet), Some(None));
            let end = packet[243..].iter().rposition(|&byte| byte == 255).unwrap() + 243;
            packet[end..end + 7].copy_from_slice(&[150, 4, 192, 168, 10, 2, 255]);
            assert_eq!(read_tftp_server(&packet), None);
        }
        for message in [Message::Offer, Message::Ack] {
            let legacy_packet = exchange_payload(message, client, 17, legacy);
            assert_eq!(read_tftp_server(&legacy_packet), Some(None));
            let packet = exchange_payload(message, client, 17, configured);
            let pos = 261;
            assert_eq!(&legacy_packet[pos..pos + 7], &[255, 0, 0, 0, 0, 0, 0]);
            assert_eq!(&packet[pos..pos + 7], &[150, 4, 192, 168, 10, 2, 255]);
            assert_eq!(read_tftp_server(&packet), Some(Some(server)));
            assert_eq!(read_tftp_server(&packet[..pos + 5]), None);
            let mut invalid = packet;
            invalid[pos + 1] = 8;
            assert_eq!(read_tftp_server(&invalid), None);
            invalid = packet;
            invalid[pos + 2] = 224;
            assert_eq!(read_tftp_server(&invalid), None);
            invalid = packet;
            invalid[pos + 6..pos + 13].copy_from_slice(&packet[pos..pos + 7]);
            assert_eq!(read_tftp_server(&invalid), None);
            invalid = packet;
            invalid[pos + 6] = 0;
            assert_eq!(read_tftp_server(&invalid), None);
        }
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
            tftp_server: Some(server),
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
    fn protected_reservation_survives_conflict_release_and_expiry() {
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        let pool = Pool::new(ip(10), 24, 2, None, None, &[])
            .unwrap()
            .with_reservations(&[netlab_topology::DhcpReservation {
                client_mac: A.0,
                address: ip(10),
            }])
            .unwrap();
        let mut book = LeaseBook::new(pool, NonZeroU64::MIN, NonZeroU64::new(20).unwrap());
        let empty = BTreeSet::new();
        let occupied = BTreeSet::from([ip(10)]);
        assert_eq!(
            book.offer(A, 1, Tick(0), &occupied),
            Err(LeaseError::Exhausted)
        );
        let ordinary = book.offer(B, 2, Tick(0), &empty).unwrap();
        assert_eq!(ordinary.address, ip(11));
        assert_eq!(
            book.accept(B, 2, ip(10), Tick(0), &empty),
            Err(LeaseError::NoMatchingOffer)
        );
        let dynamic = book.accept(B, 2, ip(11), Tick(0), &empty).unwrap();
        let offer = book.offer(A, 3, Tick(1), &empty).unwrap();
        assert_eq!(offer.address, ip(10));
        assert_eq!(book.offer(A, 3, Tick(1), &empty), Ok(offer));
        assert_eq!(
            book.accept(A, 3, ip(10), Tick(1), &occupied),
            Err(LeaseError::NoMatchingOffer)
        );
        let lease = book.accept(A, 3, ip(10), Tick(1), &empty).unwrap();
        assert_eq!(
            book.renew(A, 4, ip(10), Tick(2), &occupied),
            Err(LeaseError::NoMatchingLease)
        );
        let renewed = book.renew(A, 4, ip(10), Tick(2), &empty).unwrap();
        assert!(renewed.expires > lease.expires);
        assert_eq!(book.renew(A, 4, ip(10), Tick(3), &empty), Ok(renewed));
        assert_eq!(book.release(A, ip(10), Tick(4)), Ok(()));
        assert_eq!(
            book.offer(C, 5, Tick(4), &empty),
            Err(LeaseError::Exhausted)
        );
        assert_eq!(book.offer(A, 6, Tick(4), &empty).unwrap().address, ip(10));
        let reacquired = book.accept(A, 6, ip(10), Tick(4), &empty).unwrap();
        book.advance(reacquired.expires).unwrap();
        assert!(book.lease(A).is_none());
        assert_eq!(
            book.offer(C, 7, reacquired.expires, &empty)
                .unwrap()
                .address,
            dynamic.address
        );
        assert_eq!(
            book.offer(A, 8, reacquired.expires, &empty)
                .unwrap()
                .address,
            ip(10)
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
