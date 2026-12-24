//! Offline RIPv2 response messages and per-router distance-vector state.
//! This module does not open sockets or inspect the host routing table.
mod runtime;
mod table;
pub mod v1;
pub use runtime::Session;
pub(super) use runtime::{PERIODIC, Runtime, TRIGGERED};
pub use table::{Candidate, Learned, Neighbor};

use netlab_topology::{HostIpv4, routing::Network};
use std::net::Ipv4Addr;

pub const MAX_ENTRIES: usize = 25;
pub const UNREACHABLE: u8 = 16;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
pub const PORT: u16 = 520;
const HEADER: [u8; 4] = [2, 2, 0, 0];
const IPV4_AFI: [u8; 2] = [0, 2];
const RTE_LEN: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub network: Network,
    pub route_tag: u16,
    /// None means forward via the advertising neighbor.
    pub next_hop: Option<Ipv4Addr>,
    pub metric: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Header,
    Length,
    Family,
    Network,
    NextHop,
    Metric,
    Duplicate,
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0))
}

fn ip(bytes: &[u8]) -> Ipv4Addr {
    // All callers slice exact fields from a validated fixed-size entry.
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
}

pub fn encode_response(entries: &[Entry]) -> Result<Vec<u8>, WireError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(WireError::Length);
    }
    let mut bytes = Vec::with_capacity(HEADER.len() + RTE_LEN * entries.len());
    bytes.extend_from_slice(&HEADER);
    let mut prefixes = std::collections::BTreeSet::new();
    for entry in entries {
        if !prefixes.insert(entry.network) {
            return Err(WireError::Duplicate);
        }
        if !(1..=UNREACHABLE).contains(&entry.metric) {
            return Err(WireError::Metric);
        }
        if entry
            .next_hop
            .is_some_and(|hop| !HostIpv4::valid_address(hop))
        {
            return Err(WireError::NextHop);
        }
        bytes.extend_from_slice(&IPV4_AFI);
        bytes.extend_from_slice(&entry.route_tag.to_be_bytes());
        bytes.extend_from_slice(&entry.network.address().octets());
        bytes.extend_from_slice(&mask(entry.network.prefix()).octets());
        bytes.extend_from_slice(&entry.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        bytes.extend_from_slice(&u32::from(entry.metric).to_be_bytes());
    }
    Ok(bytes)
}

pub fn decode_response(bytes: &[u8]) -> Result<Vec<Entry>, WireError> {
    let (header, payload) = bytes
        .split_at_checked(HEADER.len())
        .ok_or(WireError::Length)?;
    if payload.is_empty()
        || payload.len() > MAX_ENTRIES * RTE_LEN
        || !payload.len().is_multiple_of(RTE_LEN)
    {
        return Err(WireError::Length);
    }
    if header != HEADER {
        return Err(WireError::Header);
    }
    let mut entries = Vec::with_capacity(payload.len() / RTE_LEN);
    let mut prefixes = std::collections::BTreeSet::new();
    for chunk in payload.as_chunks::<RTE_LEN>().0 {
        if chunk[..2] != IPV4_AFI {
            // This educational subset rejects authentication and other AFIs.
            return Err(WireError::Family);
        }
        let prefix = Network::prefix_from_mask(ip(&chunk[8..12])).ok_or(WireError::Network)?;
        let network = Network::new(ip(&chunk[4..8]), prefix).ok_or(WireError::Network)?;
        if !prefixes.insert(network) {
            return Err(WireError::Duplicate);
        }
        let candidate = ip(&chunk[12..16]);
        let next_hop = (!candidate.is_unspecified()).then_some(candidate);
        if next_hop.is_some_and(|hop| !HostIpv4::valid_address(hop)) {
            return Err(WireError::NextHop);
        }
        let metric = u32::from_be_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
        if !(1..=u32::from(UNREACHABLE)).contains(&metric) {
            return Err(WireError::Metric);
        }
        entries.push(Entry {
            network,
            route_tag: u16::from_be_bytes([chunk[2], chunk[3]]),
            next_hop,
            metric: metric as u8,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn response_matches_header_rte_and_network_byte_order() {
        let network = Network::new(Ipv4Addr::new(192, 168, 1, 0), 26).unwrap();
        let entry = Entry {
            network,
            route_tag: 0x1234,
            next_hop: None,
            metric: 16,
        };
        let expect = [
            2, 2, 0, 0, 0, 2, 0x12, 0x34, 192, 168, 1, 0, 255, 255, 255, 192, 0, 0, 0, 0, 0, 0, 0,
            16,
        ];
        assert_eq!(encode_response(&[entry]).unwrap(), expect);
        assert_eq!(decode_response(&expect), Ok(vec![entry]));
    }

    #[test]
    fn rejects_invalid_version_mask_metric_family_size_and_duplicate() {
        let base = [
            2, 2, 0, 0, 0, 2, 0, 0, 10, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        for (i, n, error) in [
            (1, 1, WireError::Header),
            (5, 1, WireError::Family),
            (13, 253, WireError::Network),
            (11, 1, WireError::Network),
            (23, 0, WireError::Metric),
            (23, 17, WireError::Metric),
            (16, 224, WireError::NextHop),
        ] {
            let mut bad = base;
            bad[i] = n;
            assert_eq!(decode_response(&bad), Err(error), "offset {i}");
        }
        assert_eq!(decode_response(&base[..23]), Err(WireError::Length));
        let duplicate = [base.as_slice(), &base[4..]].concat();
        assert_eq!(decode_response(&duplicate), Err(WireError::Duplicate));
        let too_long = [base[..4].to_vec(), base[4..].repeat(26)].concat();
        assert_eq!(decode_response(&too_long), Err(WireError::Length));
    }
}
