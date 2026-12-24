//! Classful RIPv1 response subset for the offline simulator (RFC 1058 §§3.1–3.2).
use super::{MAX_ENTRIES, RTE_LEN, UNREACHABLE, WireError, ip};
use netlab_topology::{HostIpv4, routing::Network};
use std::{collections::BTreeSet, net::Ipv4Addr};

const HEADER: [u8; 4] = [2, 1, 0, 0];
const IPV4_AFI: [u8; 2] = [0, 2];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub destination: Ipv4Addr,
    pub metric: u8,
}

fn major(address: Ipv4Addr) -> Option<Network> {
    let prefix = match address.octets()[0] {
        1..=126 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => return None,
    };
    Network::containing(address, prefix)
}

fn validate(entry: Entry, seen: &mut BTreeSet<Ipv4Addr>) -> Result<(), WireError> {
    if !entry.destination.is_unspecified() && major(entry.destination).is_none() {
        return Err(WireError::Network);
    }
    if !(1..=UNREACHABLE).contains(&entry.metric) {
        return Err(WireError::Metric);
    }
    if !seen.insert(entry.destination) {
        return Err(WireError::Duplicate);
    }
    Ok(())
}

pub fn encode_response(entries: &[Entry]) -> Result<Vec<u8>, WireError> {
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return Err(WireError::Length);
    }
    let mut bytes = Vec::with_capacity(HEADER.len() + RTE_LEN * entries.len());
    bytes.extend_from_slice(&HEADER);
    let mut seen = BTreeSet::new();
    for &entry in entries {
        validate(entry, &mut seen)?;
        bytes.extend_from_slice(&IPV4_AFI);
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&entry.destination.octets());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(&u32::from(entry.metric).to_be_bytes());
    }
    Ok(bytes)
}

pub fn decode_response(bytes: &[u8]) -> Result<Vec<Entry>, WireError> {
    let (header, payload) = bytes
        .split_at_checked(HEADER.len())
        .ok_or(WireError::Length)?;
    if payload.is_empty()
        || payload.len() > RTE_LEN * MAX_ENTRIES
        || !payload.len().is_multiple_of(RTE_LEN)
    {
        return Err(WireError::Length);
    }
    if header != HEADER {
        return Err(WireError::Header);
    }
    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(payload.len() / RTE_LEN);
    for chunk in payload.as_chunks::<RTE_LEN>().0 {
        if chunk[..2] != IPV4_AFI {
            return Err(WireError::Family);
        }
        if chunk[2..4] != [0; 2] || chunk[8..16] != [0; 8] {
            return Err(WireError::Header);
        }
        let metric = u8::try_from(u32::from_be_bytes(
            chunk[16..20].try_into().expect("fixed entry"),
        ))
        .map_err(|_| WireError::Metric)?;
        let entry = Entry {
            destination: ip(&chunk[4..8]),
            metric,
        };
        validate(entry, &mut seen)?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Interpret one advertised network in the receiver's interface context.
/// Only uniform subnet masks are modeled within a major network; no host routes.
/// The default route is a recognizable wire entry but is not installed here.
pub fn infer_network(destination: Ipv4Addr, receiving: HostIpv4) -> Option<Network> {
    let remote = major(destination)?;
    let local = major(receiving.address())?;
    if !(local.prefix()..32).contains(&receiving.prefix()) {
        return None;
    }
    let prefix = if remote == local {
        receiving.prefix()
    } else {
        remote.prefix()
    };
    Network::new(destination, prefix)
}

/// Prepare a route for an interface where the receiver has the same mask.
/// A subnet crossing its classful boundary becomes a major-network summary.
/// Policy for collecting and choosing among multiple summaries belongs to the sender.
pub fn advertise_network(network: Network, outgoing: HostIpv4) -> Option<Ipv4Addr> {
    let remote = major(network.address())?;
    let local = major(outgoing.address())?;
    if network.prefix() < remote.prefix()
        || network.prefix() == 32
        || !(local.prefix()..32).contains(&outgoing.prefix())
    {
        return None;
    }
    if remote == local {
        (network.prefix() == outgoing.prefix()).then_some(network.address())
    } else {
        Some(remote.address())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_ripv1_response_has_no_mask_next_hop_or_tag() {
        let expected = [
            2, 1, 0, 0, 0, 2, 0, 0, 10, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
        ];
        let entry = Entry {
            destination: Ipv4Addr::new(10, 4, 0, 0),
            metric: 3,
        };
        assert_eq!(encode_response(&[entry]).unwrap(), expected);
        assert_eq!(decode_response(&expected).unwrap(), [entry]);
        assert_eq!(
            super::super::decode_response(&expected),
            Err(WireError::Header)
        );
    }

    #[test]
    fn respects_bounds_and_rejects_non_v1_fields_and_metrics() {
        let entry = Entry {
            destination: Ipv4Addr::new(172, 16, 0, 0),
            metric: 16,
        };
        let expected = encode_response(&[entry]).unwrap();
        assert_eq!(decode_response(&expected), Ok(vec![entry]));
        assert_eq!(encode_response(&[entry, entry]), Err(WireError::Duplicate));
        assert_eq!(
            encode_response(&[entry; MAX_ENTRIES + 1]),
            Err(WireError::Length)
        );
        assert_eq!(
            decode_response(&expected[..expected.len() - 1]),
            Err(WireError::Length)
        );
        for idx in [1, 2, 6, 12, 16] {
            let mut other = expected.clone();
            other[idx] += 1;
            assert_eq!(decode_response(&other), Err(WireError::Header));
        }
        let mut other = expected;
        other[23] = 17;
        assert_eq!(decode_response(&other), Err(WireError::Metric));
    }

    #[test]
    fn same_major_uses_port_mask_and_crossing_major_summarizes() {
        let local = HostIpv4::new("10.0.1.1".parse().unwrap(), 24).unwrap();
        let other = HostIpv4::new("172.16.0.1".parse().unwrap(), 16).unwrap();
        let lan = Network::new("10.4.0.0".parse().unwrap(), 24).unwrap();
        assert_eq!(advertise_network(lan, local), Some(lan.address()));
        assert_eq!(infer_network(lan.address(), local), Some(lan));
        assert_eq!(infer_network("10.4.0.1".parse().unwrap(), local), None);
        assert_eq!(infer_network(lan.address(), other), None);
        let abroad = advertise_network(lan, other).unwrap();
        assert_eq!(abroad, Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(infer_network(abroad, other).unwrap().prefix(), 8);
        let mixed = Network::new("10.4.0.0".parse().unwrap(), 25).unwrap();
        assert_eq!(advertise_network(mixed, local), None);
        assert_eq!(infer_network(Ipv4Addr::UNSPECIFIED, local), None);
    }
}
