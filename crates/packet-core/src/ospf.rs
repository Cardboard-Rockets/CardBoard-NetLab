//! Bounded OSPF payloads for NetLab's offline point-to-point model.
//! RFC 2328 A.3.2 and RFC 5340 A.3.1–2. No host networking.
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr},
    num::{NonZeroU16, NonZeroU32},
};

pub use crate::ipv6::direct::ospf::{
    AreaDatabase, HelloExchange, LinkAdvertisement, LsaPayload, Lsdb, LsdbError, LsdbRecord,
    Neighbor, NeighborState, NetworkPrefix, PrefixAdvertisement, Receipt, Route,
    RouterAdvertisement, Session, V2UpdateExchange, V2UpdateReceipt, V3UpdateExchange,
    V3UpdateReceipt, exchange_initial_hellos,
};

mod lsa;
pub mod lsa_v2;
pub mod lsa_v3;

pub const PROTOCOL: u8 = 89;
pub const ALL_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const ALL_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
pub const MAX_NEIGHBORS: usize = 64;
const V2_BYTES: usize = 44;
const V3_BYTES: usize = 36;
const V2_OPTIONS: u8 = 0x02; // Ordinary area.
const V3_OPTIONS: u8 = 0x13; // IPv6, ordinary area, active router.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hello {
    pub router: NonZeroU32,
    pub area: u32,
    pub seconds_between_hellos: NonZeroU16,
    pub dead_after_seconds: NonZeroU32,
    pub neighbors: Vec<NonZeroU32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Length,
    Header,
    Checksum,
    Unsupported,
    Prefix,
    Source,
    Timers,
    Router,
    Neighbor,
}

fn valid(hello: &Hello) -> Result<(), WireError> {
    if hello.neighbors.len() > MAX_NEIGHBORS {
        return Err(WireError::Length);
    }
    if hello.dead_after_seconds.get() <= u32::from(hello.seconds_between_hellos.get()) {
        return Err(WireError::Timers);
    }
    let mut seen = BTreeSet::new();
    if hello
        .neighbors
        .iter()
        .any(|id| *id == hello.router || !seen.insert(*id))
    {
        return Err(WireError::Neighbor);
    }
    Ok(())
}

fn write_base(hello: &Hello, version: u8, base: usize) -> Result<Vec<u8>, WireError> {
    valid(hello)?;
    let len = base + hello.neighbors.len() * 4;
    let mut body = vec![0; len];
    body[..2].copy_from_slice(&[version, 1]);
    body[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    body[4..8].copy_from_slice(&hello.router.get().to_be_bytes());
    body[8..12].copy_from_slice(&hello.area.to_be_bytes());
    for (field, id) in body[base..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(&hello.neighbors)
    {
        field.copy_from_slice(&id.get().to_be_bytes());
    }
    Ok(body)
}

fn u16_at(body: &[u8], at: usize) -> u16 {
    u16::from_be_bytes(body[at..at + 2].try_into().unwrap())
}

fn u32_at(body: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(body[at..at + 4].try_into().unwrap())
}

fn validate_header(body: &[u8], version: u8, base: usize) -> Result<(), WireError> {
    if body.len() < base
        || body.len() > base + MAX_NEIGHBORS * 4
        || !(body.len() - base).is_multiple_of(4)
        || usize::from(u16_at(body, 2)) != body.len()
    {
        return Err(WireError::Length);
    }
    if body[..2] != [version, 1] {
        return Err(WireError::Header);
    }
    Ok(())
}

fn read_base(body: &[u8], base: usize, interval: u16, dead: u32) -> Result<Hello, WireError> {
    let hello = Hello {
        router: NonZeroU32::new(u32_at(body, 4)).ok_or(WireError::Router)?,
        area: u32_at(body, 8),
        seconds_between_hellos: NonZeroU16::new(interval).ok_or(WireError::Timers)?,
        dead_after_seconds: NonZeroU32::new(dead).ok_or(WireError::Timers)?,
        neighbors: body[base..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|field| NonZeroU32::new(u32::from_be_bytes(*field)).ok_or(WireError::Neighbor))
            .collect::<Result<_, _>>()?,
    };
    valid(&hello)?;
    Ok(hello)
}

pub fn encode_v2(hello: &Hello, prefix: u8) -> Result<Vec<u8>, WireError> {
    if prefix > 32 {
        return Err(WireError::Prefix);
    }
    let mut body = write_base(hello, 2, V2_BYTES)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    body[24..28].copy_from_slice(&mask.to_be_bytes());
    body[28..30].copy_from_slice(&hello.seconds_between_hellos.get().to_be_bytes());
    body[30] = V2_OPTIONS;
    body[32..36].copy_from_slice(&hello.dead_after_seconds.get().to_be_bytes());
    let checksum = super::wire::internet_checksum(&body);
    body[12..14].copy_from_slice(&checksum.to_be_bytes());
    Ok(body)
}

pub fn decode_v2(body: &[u8]) -> Result<(Hello, u8), WireError> {
    validate_header(body, 2, V2_BYTES)?;
    // The local model only participates in an ordinary point-to-point area.
    if body[14..24] != [0; 10] || body[30..32] != [V2_OPTIONS, 0] || body[36..44] != [0; 8] {
        return Err(WireError::Unsupported);
    }
    if super::wire::internet_checksum(body) != 0 {
        return Err(WireError::Checksum);
    }
    let mask = u32_at(body, 24);
    let prefix = mask.leading_ones();
    if mask != u32::MAX.checked_shl(32 - prefix).unwrap_or(0) {
        return Err(WireError::Prefix);
    }
    Ok((
        read_base(body, V2_BYTES, u16_at(body, 28), u32_at(body, 32))?,
        prefix as u8,
    ))
}

fn v3_checksum(source: Ipv6Addr, body: &[u8]) -> Result<u16, WireError> {
    if !source.is_unicast_link_local() {
        return Err(WireError::Source);
    }
    Ok(super::ipv6::upper_layer_checksum(
        source,
        ALL_ROUTERS_V6,
        PROTOCOL,
        body,
    ))
}

pub fn encode_v3(
    hello: &Hello,
    interface: NonZeroU32,
    source: Ipv6Addr,
) -> Result<Vec<u8>, WireError> {
    let mut body = write_base(hello, 3, V3_BYTES)?;
    let dead = u16::try_from(hello.dead_after_seconds.get()).map_err(|_| WireError::Timers)?;
    body[16..20].copy_from_slice(&interface.get().to_be_bytes());
    body[23] = V3_OPTIONS;
    body[24..26].copy_from_slice(&hello.seconds_between_hellos.get().to_be_bytes());
    body[26..28].copy_from_slice(&dead.to_be_bytes());
    let checksum = v3_checksum(source, &body)?;
    body[12..14].copy_from_slice(&checksum.to_be_bytes());
    Ok(body)
}

pub fn decode_v3(body: &[u8], source: Ipv6Addr) -> Result<(Hello, NonZeroU32), WireError> {
    validate_header(body, 3, V3_BYTES)?;
    // One instance, no DR/BDR. The reserved header byte is ignored on receive.
    if body[14] != 0 || body[20..24] != [0, 0, 0, V3_OPTIONS] || body[28..36] != [0; 8] {
        return Err(WireError::Unsupported);
    }
    if v3_checksum(source, body)? != 0 {
        return Err(WireError::Checksum);
    }
    let interface = NonZeroU32::new(u32_at(body, 16)).ok_or(WireError::Header)?;
    Ok((
        read_base(
            body,
            V3_BYTES,
            u16_at(body, 24),
            u32::from(u16_at(body, 26)),
        )?,
        interface,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Hello {
        Hello {
            router: NonZeroU32::new(0x0102_0304).unwrap(),
            area: 7,
            seconds_between_hellos: 10.try_into().unwrap(),
            dead_after_seconds: 40.try_into().unwrap(),
            neighbors: vec![9.try_into().unwrap()],
        }
    }

    fn from_hex(text: &str) -> Vec<u8> {
        text.split_ascii_whitespace()
            .map(|word| u8::from_str_radix(word, 16).unwrap())
            .collect()
    }

    #[test]
    fn exact_point_to_point_payloads_and_v3_source_binding() {
        let local = "fe80::1".parse().unwrap();
        let interface = 2.try_into().unwrap();
        let hello = hello();
        let v2 = from_hex(
            "02 01 00 30 01 02 03 04 00 00 00 07 f8 85 00 00 00 00 00 00 00 00 00 00 ff ff ff 00 00 0a 02 00 00 00 00 28 00 00 00 00 00 00 00 00 00 00 00 09",
        );
        let v3 = from_hex(
            "03 01 00 28 01 02 03 04 00 00 00 07 fa 6e 00 00 00 00 00 02 00 00 00 13 00 0a 00 28 00 00 00 00 00 00 00 00 00 00 00 09",
        );
        assert_eq!(encode_v2(&hello, 24).unwrap(), v2);
        assert_eq!(encode_v3(&hello, interface, local).unwrap(), v3);
        assert_eq!(decode_v2(&v2), Ok((hello.clone(), 24)));
        assert_eq!(decode_v3(&v3, local), Ok((hello, interface)));
        assert_eq!(
            decode_v3(&v3, "fe80::2".parse().unwrap()),
            Err(WireError::Checksum)
        );
        assert_eq!(
            decode_v3(&v3, "2001:db8::1".parse().unwrap()),
            Err(WireError::Source)
        );
        assert_eq!(decode_v2(&v3), Err(WireError::Length));
        assert_eq!(decode_v3(&v2, local), Err(WireError::Header));
    }

    #[test]
    fn bounded_neighbors_timers_prefixes_and_ordinary_data_corruption() {
        let mut hello = hello();
        for prefix in [0, 1, 24, 31, 32] {
            assert_eq!(
                decode_v2(&encode_v2(&hello, prefix).unwrap()).unwrap().1,
                prefix
            );
        }
        assert_eq!(encode_v2(&hello, 33), Err(WireError::Prefix));
        let mut wire = encode_v2(&hello, 24).unwrap();
        wire[11] ^= 1;
        assert_eq!(decode_v2(&wire), Err(WireError::Checksum));
        assert_eq!(decode_v2(&wire[..wire.len() - 1]), Err(WireError::Length));
        hello.neighbors.push(9.try_into().unwrap());
        assert_eq!(encode_v2(&hello, 24), Err(WireError::Neighbor));
        hello.neighbors = vec![hello.router];
        assert_eq!(encode_v2(&hello, 24), Err(WireError::Neighbor));
        hello.neighbors = (100..100 + MAX_NEIGHBORS as u32)
            .map(|n| n.try_into().unwrap())
            .collect();
        assert_eq!(
            decode_v2(&encode_v2(&hello, 24).unwrap())
                .unwrap()
                .0
                .neighbors
                .len(),
            MAX_NEIGHBORS
        );
        hello.neighbors.push(999.try_into().unwrap());
        assert_eq!(encode_v2(&hello, 24), Err(WireError::Length));
        hello.neighbors.clear();
        hello.dead_after_seconds = 10.try_into().unwrap();
        assert_eq!(encode_v2(&hello, 24), Err(WireError::Timers));
        hello.dead_after_seconds = 65536.try_into().unwrap();
        assert_eq!(
            encode_v3(&hello, 1.try_into().unwrap(), "fe80::1".parse().unwrap()),
            Err(WireError::Timers)
        );
    }
}
