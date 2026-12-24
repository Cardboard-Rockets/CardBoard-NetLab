//! Ordinary, single Router-LSA OSPFv2 Link State Update payloads.
//! RFC 2328 A.3.5/A.4.1/A.4.2, without authentication or flooding logic.
use super::{V2_OPTIONS, WireError, u16_at, u32_at};
use crate::wire::internet_checksum;
use netlab_topology::{HostIpv4, routing::Network};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
};

const OSPF_HEADER: usize = 24;
const LS_START: usize = OSPF_HEADER + 4;
const LSA_BASE: usize = 24;
const ROW_SIZE: usize = 12;
const MAX_LINKS: usize = 64;
pub use super::lsa::{INITIAL_SEQUENCE, MAX_AGE};
use super::lsa::{LS_CHECK, checksum, valid_checksum};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Link {
    PointToPoint {
        neighbor: NonZeroU32,
        local: Ipv4Addr,
        cost: NonZeroU16,
    },
    Stub {
        network: Network,
        cost: NonZeroU16,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouterLsa {
    pub router: NonZeroU32,
    pub age: u16,
    pub sequence: i32,
    pub links: Vec<Link>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Update {
    pub sender: NonZeroU32,
    pub area: u32,
    pub lsa: RouterLsa,
}

impl Link {
    fn fields(self) -> (u8, u32, u32, NonZeroU16) {
        match self {
            Self::PointToPoint {
                neighbor,
                local,
                cost,
            } => (1, neighbor.get(), local.into(), cost),
            Self::Stub { network, cost } => {
                (3, network.address().into(), netmask(network.prefix()), cost)
            }
        }
    }
}

fn netmask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

pub(crate) fn validate(lsa: &RouterLsa) -> Result<(), WireError> {
    if lsa.links.len() > MAX_LINKS {
        return Err(WireError::Length);
    }
    if lsa.age > MAX_AGE || lsa.sequence < INITIAL_SEQUENCE {
        return Err(WireError::Header);
    }
    let mut keys = BTreeSet::new();
    for &link in &lsa.links {
        if let Link::PointToPoint {
            neighbor, local, ..
        } = link
            && (neighbor == lsa.router || !HostIpv4::valid_address(local))
        {
            return Err(WireError::Neighbor);
        }
        let (kind, id, data, _) = link.fields();
        if !keys.insert((kind, id, data)) {
            return Err(WireError::Neighbor);
        }
    }
    Ok(())
}

pub fn encode(update: &Update) -> Result<Vec<u8>, WireError> {
    let lsa = &update.lsa;
    validate(lsa)?;
    let len = LSA_BASE + lsa.links.len() * ROW_SIZE;
    let mut packet = vec![0; LS_START + len];
    let packet_len = packet.len() as u16;
    packet[..2].copy_from_slice(&[2, 4]);
    packet[2..4].copy_from_slice(&packet_len.to_be_bytes());
    packet[4..8].copy_from_slice(&update.sender.get().to_be_bytes());
    packet[8..12].copy_from_slice(&update.area.to_be_bytes());
    packet[OSPF_HEADER..LS_START].copy_from_slice(&1_u32.to_be_bytes());
    let body = &mut packet[LS_START..];
    body[..2].copy_from_slice(&lsa.age.to_be_bytes());
    body[2..4].copy_from_slice(&[V2_OPTIONS, 1]);
    body[4..8].copy_from_slice(&lsa.router.get().to_be_bytes());
    body[8..12].copy_from_slice(&lsa.router.get().to_be_bytes());
    body[12..16].copy_from_slice(&lsa.sequence.to_be_bytes());
    body[18..20].copy_from_slice(&(len as u16).to_be_bytes());
    body[22..24].copy_from_slice(&(lsa.links.len() as u16).to_be_bytes());
    for (row, link) in body[LSA_BASE..]
        .as_chunks_mut::<ROW_SIZE>()
        .0
        .iter_mut()
        .zip(&lsa.links)
    {
        let (kind, id, data, cost) = link.fields();
        row[..4].copy_from_slice(&id.to_be_bytes());
        row[4..8].copy_from_slice(&data.to_be_bytes());
        row[8] = kind;
        row[10..12].copy_from_slice(&cost.get().to_be_bytes());
    }
    let checksum = checksum(body);
    body[LS_CHECK..LS_CHECK + 2].copy_from_slice(&checksum);
    let ip_checksum = internet_checksum(&packet);
    packet[12..14].copy_from_slice(&ip_checksum.to_be_bytes());
    Ok(packet)
}

pub fn decode(packet: &[u8]) -> Result<Update, WireError> {
    let min = LS_START + LSA_BASE;
    if !(min..=min + ROW_SIZE * MAX_LINKS).contains(&packet.len())
        || !(packet.len() - min).is_multiple_of(ROW_SIZE)
        || usize::from(u16_at(packet, 2)) != packet.len()
    {
        return Err(WireError::Length);
    }
    if packet[..2] != [2, 4] {
        return Err(WireError::Header);
    }
    if packet[14..24] != [0; 10] || u32_at(packet, OSPF_HEADER) != 1 {
        return Err(WireError::Unsupported);
    }
    if internet_checksum(packet) != 0 {
        return Err(WireError::Checksum);
    }
    let body = &packet[LS_START..];
    if usize::from(u16_at(body, 18)) != body.len()
        || usize::from(u16_at(body, 22)) != (body.len() - LSA_BASE) / ROW_SIZE
    {
        return Err(WireError::Length);
    }
    if body[2..4] != [V2_OPTIONS, 1] || body[20..22] != [0, 0] {
        return Err(WireError::Unsupported);
    }
    if !valid_checksum(body) {
        return Err(WireError::Checksum);
    }
    let router = NonZeroU32::new(u32_at(body, 8)).ok_or(WireError::Router)?;
    if u32_at(body, 4) != router.get() {
        return Err(WireError::Router);
    }
    let mut links = Vec::new();
    for row in body[LSA_BASE..].as_chunks::<ROW_SIZE>().0 {
        let id = u32_at(row, 0);
        let data = u32_at(row, 4);
        let cost = NonZeroU16::new(u16_at(row, 10)).ok_or(WireError::Header)?;
        let link = match (row[8], row[9]) {
            (1, 0) => Link::PointToPoint {
                neighbor: NonZeroU32::new(id).ok_or(WireError::Neighbor)?,
                local: Ipv4Addr::from(data),
                cost,
            },
            (3, 0) => {
                let prefix = data.leading_ones() as u8;
                if netmask(prefix) != data {
                    return Err(WireError::Prefix);
                }
                let network = Network::new(Ipv4Addr::from(id), prefix).ok_or(WireError::Prefix)?;
                Link::Stub { network, cost }
            }
            _ => return Err(WireError::Unsupported),
        };
        links.push(link);
    }
    let lsa = RouterLsa {
        router,
        age: u16_at(body, 0),
        sequence: u32_at(body, 12) as i32,
        links,
    };
    validate(&lsa)?;
    Ok(Update {
        sender: NonZeroU32::new(u32_at(packet, 4)).ok_or(WireError::Router)?,
        area: u32_at(packet, 8),
        lsa,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update() -> Update {
        Update {
            sender: 2.try_into().unwrap(),
            area: 7,
            lsa: RouterLsa {
                router: 1.try_into().unwrap(),
                age: 10,
                sequence: INITIAL_SEQUENCE,
                links: vec![
                    Link::PointToPoint {
                        neighbor: 2.try_into().unwrap(),
                        local: "192.0.2.1".parse().unwrap(),
                        cost: 10.try_into().unwrap(),
                    },
                    Link::Stub {
                        network: Network::new("192.0.3.0".parse().unwrap(), 24).unwrap(),
                        cost: 5.try_into().unwrap(),
                    },
                ],
            },
        }
    }

    fn set_packet_checksum(bytes: &mut [u8]) {
        bytes[12..14].fill(0);
        let checksum = internet_checksum(bytes);
        bytes[12..14].copy_from_slice(&checksum.to_be_bytes());
    }

    #[test]
    fn exact_router_lsa_bytes_and_age_outside_the_lsa_checksum() {
        let expected = "02 04 00 4c 00 00 00 02 00 00 00 07 8a 0f 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 0a 02 01 00 00 00 01 00 00 00 01 80 00 00 01 69 41 00 30 00 00 00 02 00 00 00 02 c0 00 02 01 01 00 00 0a c0 00 03 00 ff ff ff 00 03 00 00 05"
            .split_ascii_whitespace().map(|n| u8::from_str_radix(n, 16).unwrap()).collect::<Vec<_>>();
        let mut sample = update();
        assert_eq!(encode(&sample).unwrap(), expected);
        assert_eq!(decode(&expected), Ok(sample.clone()));
        let mut later = expected;
        later[LS_START..LS_START + 2].copy_from_slice(&60_u16.to_be_bytes());
        set_packet_checksum(&mut later);
        sample.lsa.age = 60;
        assert_eq!(decode(&later), Ok(sample));
    }

    #[test]
    fn unsupported_shape_and_ordinary_data_corruption_are_rejected() {
        let mut p = encode(&update()).unwrap();
        assert_eq!(decode(&p[..p.len() - 1]), Err(WireError::Length));
        p[1] = 1;
        assert_eq!(decode(&p), Err(WireError::Header));
        p[1] = 4;
        p[LS_START + LSA_BASE] ^= 1;
        assert_eq!(decode(&p), Err(WireError::Checksum));
        set_packet_checksum(&mut p);
        assert_eq!(decode(&p), Err(WireError::Checksum));
        let mut long = update();
        long.lsa.links.resize(MAX_LINKS + 1, long.lsa.links[0]);
        assert_eq!(encode(&long), Err(WireError::Length));
        let mut duplicate = update();
        duplicate.lsa.links.push(duplicate.lsa.links[0]);
        assert_eq!(encode(&duplicate), Err(WireError::Neighbor));
        let mut invalid = update();
        invalid.lsa.sequence = i32::MIN;
        assert_eq!(encode(&invalid), Err(WireError::Header));
        invalid.lsa.sequence = INITIAL_SEQUENCE;
        invalid.lsa.age = MAX_AGE + 1;
        assert_eq!(encode(&invalid), Err(WireError::Header));
    }
}
