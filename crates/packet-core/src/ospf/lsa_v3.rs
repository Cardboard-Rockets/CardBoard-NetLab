//! Bounded OSPFv3 point-to-point Router and Intra-Area Prefix LSAs (RFC 5340).
use super::{
    V3_OPTIONS, WireError,
    lsa::{LS_CHECK, checksum, valid_checksum},
    u16_at, u32_at, v3_checksum,
};
use netlab_topology::ipv6::{Network, is_unicast};
use std::{
    collections::BTreeSet,
    net::Ipv6Addr,
    num::{NonZeroU16, NonZeroU32},
};

pub use super::lsa::{INITIAL_SEQUENCE, MAX_AGE};
const LSU: usize = 20;
const HEADER: usize = 20;
const ROUTER_BASE: usize = 24;
const PREFIX_BASE: usize = 32;
const LINK_BYTES: usize = 16;
const ROUTER_TYPE: u16 = 0x2001;
const PREFIX_TYPE: u16 = 0x2009;
const MAX_ENTRIES: usize = 32;
const MAX_PACKET: usize = 1240; // IPv6 minimum MTU minus the IPv6 header.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    pub age: u16,
    pub sequence: i32,
}
impl Stamp {
    pub(crate) fn validate(self) -> Result<(), WireError> {
        if self.age > MAX_AGE || self.sequence < INITIAL_SEQUENCE {
            return Err(WireError::Header);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    pub local_interface: NonZeroU32,
    pub neighbor_interface: NonZeroU32,
    pub neighbor: NonZeroU32,
    pub cost: NonZeroU16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix {
    pub network: Network,
    pub cost: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrefixLsa {
    pub stamp: Stamp,
    pub prefixes: Vec<Prefix>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Update {
    pub sender: NonZeroU32,
    pub area: u32,
    pub router: NonZeroU32,
    pub stamp: Stamp,
    pub links: Vec<Link>,
    pub prefixes: Option<PrefixLsa>,
}

fn padded_len(bits: u8) -> usize {
    usize::from(bits).div_ceil(32) * 4
}

pub(crate) fn validate(update: &Update) -> Result<(), WireError> {
    update.stamp.validate()?;
    if update.links.len() > MAX_ENTRIES {
        return Err(WireError::Length);
    }
    let mut ids = BTreeSet::new();
    if update
        .links
        .iter()
        .any(|link| link.neighbor == update.router || !ids.insert(link.local_interface))
    {
        return Err(WireError::Neighbor);
    }
    if let Some(prefixes) = &update.prefixes {
        prefixes.stamp.validate()?;
        if !(1..=MAX_ENTRIES).contains(&prefixes.prefixes.len()) {
            return Err(WireError::Length);
        }
        let mut seen = BTreeSet::new();
        for prefix in &prefixes.prefixes {
            let addr = prefix.network.address();
            if addr.is_unicast_link_local()
                || (prefix.network.prefix() != 0 && !is_unicast(addr))
                || !seen.insert((addr, prefix.network.prefix()))
            {
                return Err(WireError::Prefix);
            }
        }
    }
    Ok(())
}

fn write_header(body: &mut [u8], kind: u16, origin: NonZeroU32, stamp: Stamp) {
    let len = body.len() as u16;
    body[..2].copy_from_slice(&stamp.age.to_be_bytes());
    body[2..4].copy_from_slice(&kind.to_be_bytes());
    body[8..12].copy_from_slice(&origin.get().to_be_bytes());
    body[12..16].copy_from_slice(&stamp.sequence.to_be_bytes());
    body[18..20].copy_from_slice(&len.to_be_bytes());
}

fn seal(body: &mut [u8]) {
    let value = checksum(body);
    body[LS_CHECK..LS_CHECK + 2].copy_from_slice(&value);
}

pub fn encode(update: &Update, source: Ipv6Addr) -> Result<Vec<u8>, WireError> {
    validate(update)?;
    let router_len = ROUTER_BASE + update.links.len() * LINK_BYTES;
    let prefix_len = update.prefixes.as_ref().map_or(0, |lsa| {
        PREFIX_BASE
            + lsa
                .prefixes
                .iter()
                .map(|p| 4 + padded_len(p.network.prefix()))
                .sum::<usize>()
    });
    let len = LSU + router_len + prefix_len;
    if len > MAX_PACKET {
        return Err(WireError::Length);
    }
    let mut packet = vec![0; len];
    packet[..2].copy_from_slice(&[3, 4]);
    packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    packet[4..8].copy_from_slice(&update.sender.get().to_be_bytes());
    packet[8..12].copy_from_slice(&update.area.to_be_bytes());
    packet[16..20].copy_from_slice(&(if prefix_len == 0 { 1_u32 } else { 2 }).to_be_bytes());
    let (router, prefixes) = packet[LSU..].split_at_mut(router_len);
    write_header(router, ROUTER_TYPE, update.router, update.stamp);
    router[23] = V3_OPTIONS;
    for (row, link) in router[ROUTER_BASE..]
        .as_chunks_mut::<LINK_BYTES>()
        .0
        .iter_mut()
        .zip(&update.links)
    {
        row[0] = 1;
        row[2..4].copy_from_slice(&link.cost.get().to_be_bytes());
        row[4..8].copy_from_slice(&link.local_interface.get().to_be_bytes());
        row[8..12].copy_from_slice(&link.neighbor_interface.get().to_be_bytes());
        row[12..16].copy_from_slice(&link.neighbor.get().to_be_bytes());
    }
    seal(router);
    if let Some(lsa) = &update.prefixes {
        write_header(prefixes, PREFIX_TYPE, update.router, lsa.stamp);
        prefixes[20..22].copy_from_slice(&(lsa.prefixes.len() as u16).to_be_bytes());
        prefixes[22..24].copy_from_slice(&ROUTER_TYPE.to_be_bytes());
        prefixes[28..32].copy_from_slice(&update.router.get().to_be_bytes());
        let mut at = PREFIX_BASE;
        for prefix in &lsa.prefixes {
            let bits = prefix.network.prefix();
            let bytes = padded_len(bits);
            prefixes[at] = bits;
            prefixes[at + 2..at + 4].copy_from_slice(&prefix.cost.to_be_bytes());
            prefixes[at + 4..at + 4 + bytes]
                .copy_from_slice(&prefix.network.address().octets()[..bytes]);
            at += 4 + bytes;
        }
        seal(prefixes);
    }
    let sum = v3_checksum(source, &packet)?;
    packet[12..14].copy_from_slice(&sum.to_be_bytes());
    Ok(packet)
}

fn take_lsa(bytes: &[u8], min: usize, kind: u16) -> Result<(&[u8], &[u8]), WireError> {
    if bytes.len() < HEADER {
        return Err(WireError::Length);
    }
    let len = usize::from(u16_at(bytes, 18));
    if !(min..=bytes.len()).contains(&len) {
        return Err(WireError::Length);
    }
    let (body, remaining) = bytes.split_at(len);
    if u16_at(body, 2) != kind || u32_at(body, 4) != 0 {
        return Err(WireError::Unsupported);
    }
    if !valid_checksum(body) {
        return Err(WireError::Checksum);
    }
    Ok((body, remaining))
}

fn stamp(body: &[u8]) -> Stamp {
    Stamp {
        age: u16_at(body, 0),
        sequence: u32_at(body, 12) as i32,
    }
}

fn id(value: u32) -> Result<NonZeroU32, WireError> {
    NonZeroU32::new(value).ok_or(WireError::Neighbor)
}

fn decode_prefixes(body: &[u8], origin: NonZeroU32) -> Result<PrefixLsa, WireError> {
    if u32_at(body, 8) != origin.get()
        || u16_at(body, 22) != ROUTER_TYPE
        || u32_at(body, 24) != 0
        || u32_at(body, 28) != origin.get()
    {
        return Err(WireError::Unsupported);
    }
    let count = usize::from(u16_at(body, 20));
    if !(1..=MAX_ENTRIES).contains(&count) {
        return Err(WireError::Length);
    }
    let mut prefixes = Vec::with_capacity(count);
    let mut bytes = &body[PREFIX_BASE..];
    for _ in 0..count {
        if bytes.len() < 4 {
            return Err(WireError::Length);
        }
        let bits = bytes[0];
        if bits > 128 {
            return Err(WireError::Prefix);
        }
        if bytes[1] != 0 {
            return Err(WireError::Unsupported);
        }
        let size = padded_len(bits);
        if bytes.len() < 4 + size {
            return Err(WireError::Length);
        }
        let mut addr = [0; 16];
        addr[..size].copy_from_slice(&bytes[4..4 + size]);
        let network = Network::new(Ipv6Addr::from(addr), bits).ok_or(WireError::Prefix)?;
        prefixes.push(Prefix {
            network,
            cost: u16_at(bytes, 2),
        });
        bytes = &bytes[4 + size..];
    }
    if !bytes.is_empty() {
        return Err(WireError::Length);
    }
    Ok(PrefixLsa {
        stamp: stamp(body),
        prefixes,
    })
}

pub fn decode(packet: &[u8], source: Ipv6Addr) -> Result<Update, WireError> {
    if !(LSU + ROUTER_BASE..=MAX_PACKET).contains(&packet.len())
        || usize::from(u16_at(packet, 2)) != packet.len()
    {
        return Err(WireError::Length);
    }
    if packet[..2] != [3, 4] {
        return Err(WireError::Header);
    }
    let count = u32_at(packet, 16);
    if packet[14..16] != [0, 0] || !(1..=2).contains(&count) {
        return Err(WireError::Unsupported);
    }
    if v3_checksum(source, packet)? != 0 {
        return Err(WireError::Checksum);
    }
    let (router, remaining) = take_lsa(&packet[LSU..], ROUTER_BASE, ROUTER_TYPE)?;
    if router[20..24] != [0, 0, 0, V3_OPTIONS] {
        return Err(WireError::Unsupported);
    }
    let size = router.len() - ROUTER_BASE;
    if !size.is_multiple_of(LINK_BYTES) || size / LINK_BYTES > MAX_ENTRIES {
        return Err(WireError::Length);
    }
    let origin = NonZeroU32::new(u32_at(router, 8)).ok_or(WireError::Router)?;
    let mut links = Vec::with_capacity(size / LINK_BYTES);
    for row in router[ROUTER_BASE..].as_chunks::<LINK_BYTES>().0 {
        if row[..2] != [1, 0] {
            return Err(WireError::Unsupported);
        }
        links.push(Link {
            local_interface: id(u32_at(row, 4))?,
            neighbor_interface: id(u32_at(row, 8))?,
            neighbor: id(u32_at(row, 12))?,
            cost: NonZeroU16::new(u16_at(row, 2)).ok_or(WireError::Header)?,
        });
    }
    let prefixes = if count == 2 {
        let (prefix, trailing) = take_lsa(remaining, PREFIX_BASE, PREFIX_TYPE)?;
        if !trailing.is_empty() {
            return Err(WireError::Length);
        }
        Some(decode_prefixes(prefix, origin)?)
    } else {
        if !remaining.is_empty() {
            return Err(WireError::Length);
        }
        None
    };
    let update = Update {
        sender: NonZeroU32::new(u32_at(packet, 4)).ok_or(WireError::Router)?,
        area: u32_at(packet, 8),
        router: origin,
        stamp: stamp(router),
        links,
        prefixes,
    };
    validate(&update)?;
    Ok(update)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Update {
        Update {
            sender: id(2).unwrap(),
            area: 7,
            router: id(1).unwrap(),
            stamp: Stamp {
                age: 10,
                sequence: INITIAL_SEQUENCE,
            },
            links: vec![Link {
                local_interface: id(11).unwrap(),
                neighbor_interface: id(12).unwrap(),
                neighbor: id(2).unwrap(),
                cost: 10.try_into().unwrap(),
            }],
            prefixes: Some(PrefixLsa {
                stamp: Stamp {
                    age: 20,
                    sequence: INITIAL_SEQUENCE + 1,
                },
                prefixes: vec![Prefix {
                    network: Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
                    cost: 5,
                }],
            }),
        }
    }

    fn set_packet_checksum(p: &mut [u8], source: Ipv6Addr) {
        p[12..14].fill(0);
        let sum = v3_checksum(source, p).unwrap();
        p[12..14].copy_from_slice(&sum.to_be_bytes());
    }

    #[test]
    fn exact_bytes_and_separate_stamp_with_link_local_source() {
        let expected = "03 04 00 68 00 00 00 02 00 00 00 07 19 04 00 00 00 00 00 02 00 0a 20 01 00 00 00 00 00 00 00 01 80 00 00 01 53 a9 00 28 00 00 00 13 01 00 00 0a 00 00 00 0b 00 00 00 0c 00 00 00 02 00 14 20 09 00 00 00 00 00 00 00 01 80 00 00 02 c2 14 00 2c 00 01 20 01 00 00 00 00 00 00 00 01 40 00 00 05 20 01 0d b8 00 01 00 00"
            .split_ascii_whitespace().map(|s| u8::from_str_radix(s, 16).unwrap()).collect::<Vec<_>>();
        let source = "fe80::2".parse().unwrap();
        let mut u = sample();
        assert_eq!(encode(&u, source).unwrap(), expected);
        assert_eq!(decode(&expected, source), Ok(u.clone()));
        assert_eq!(
            decode(&expected, "fe80::3".parse().unwrap()),
            Err(WireError::Checksum)
        );
        assert_eq!(
            decode(&expected, "2001:db8::2".parse().unwrap()),
            Err(WireError::Source)
        );
        let mut p = expected;
        p[60..62].copy_from_slice(&MAX_AGE.to_be_bytes());
        set_packet_checksum(&mut p, source);
        u.prefixes.as_mut().unwrap().stamp.age = MAX_AGE;
        assert_eq!(decode(&p, source), Ok(u));
    }

    #[test]
    fn bounded_lists_reject_truncation_corruption_and_wrong_reference() {
        let source = "fe80::2".parse().unwrap();
        let u = sample();
        let mut p = encode(&u, source).unwrap();
        assert_eq!(decode(&p[..p.len() - 1], source), Err(WireError::Length));
        p[91] ^= 1;
        set_packet_checksum(&mut p, source);
        assert_eq!(decode(&p, source), Err(WireError::Checksum));
        p[76..78].fill(0);
        seal(&mut p[60..]);
        set_packet_checksum(&mut p, source);
        assert_eq!(decode(&p, source), Err(WireError::Unsupported));

        let mut duplicate = u.clone();
        let prefixes = &mut duplicate.prefixes.as_mut().unwrap().prefixes;
        prefixes.push(prefixes[0]);
        assert_eq!(encode(&duplicate, source), Err(WireError::Prefix));
        let mut overflow = u.clone();
        overflow.links.resize(MAX_ENTRIES + 1, overflow.links[0]);
        assert_eq!(encode(&overflow, source), Err(WireError::Length));

        let mut standalone = u;
        standalone.prefixes = None;
        assert_eq!(
            decode(&encode(&standalone, source).unwrap(), source),
            Ok(standalone)
        );
    }

    #[test]
    fn prefix_word_padding_is_canonical_and_packet_fits_minimum_mtu() {
        let source = "fe80::2".parse().unwrap();
        let mut u = sample();
        let prototype = u.links[0];
        u.links = (1..=32)
            .map(|local| Link {
                local_interface: id(local).unwrap(),
                ..prototype
            })
            .collect();
        u.prefixes.as_mut().unwrap().prefixes = (1..=32)
            .map(|n| Prefix {
                network: Network::new(Ipv6Addr::from(0x20010db8_u128 << 96 | n), 128).unwrap(),
                cost: 0,
            })
            .collect();
        let full = encode(&u, source).unwrap();
        assert_eq!(full.len(), 1228);
        assert_eq!(decode(&full, source), Ok(u));
        let mut odd = sample();
        odd.prefixes.as_mut().unwrap().prefixes[0].network =
            Network::new("2001:db8:1:0:8000::".parse().unwrap(), 65).unwrap();
        let mut p = encode(&odd, source).unwrap();
        assert_eq!(decode(&p, source), Ok(odd));
        *p.last_mut().unwrap() |= 1;
        p[76..78].fill(0);
        seal(&mut p[60..]);
        set_packet_checksum(&mut p, source);
        assert_eq!(decode(&p, source), Err(WireError::Prefix));
    }
}
