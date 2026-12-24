//! RIPng response wire subset for the offline lab (RFC 2080 §§2.1–2.2).
use netlab_topology::ipv6::Network;
use std::{collections::BTreeSet, net::Ipv6Addr, num::NonZeroU16};

pub const PORT: NonZeroU16 = NonZeroU16::new(521).unwrap();
pub const MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 9);
pub const UNREACHABLE: u8 = 16;
const HEADER: [u8; 4] = [2, 1, 0, 0];
const RTE_LEN: usize = 20;
const NEXT_HOP: u8 = 0xff;
/// Includes next hop markers. One message fits a 1280-byte IPv6 packet.
pub const MAX_ENTRIES: usize = (1280 - 40 - 8 - HEADER.len()) / RTE_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub network: Network,
    pub tag: u16,
    pub metric: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    Route(Route),
    /// None selects the sending router again; otherwise the address is link-local.
    NextHop(Option<Ipv6Addr>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    Length,
    Header,
    Network,
    Metric,
    NextHop,
    Duplicate,
}

pub(crate) fn is_advertisable(network: Network) -> bool {
    let address = network.address();
    network.prefix() == 0
        || (netlab_topology::ipv6::is_unicast(address) && !address.is_unicast_link_local())
}

fn validate(route: Route, seen: &mut BTreeSet<Network>) -> Result<(), WireError> {
    if !is_advertisable(route.network) {
        return Err(WireError::Network);
    }
    if !(1..=UNREACHABLE).contains(&route.metric) {
        return Err(WireError::Metric);
    }
    if !seen.insert(route.network) {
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
        match entry {
            Entry::Route(route) => {
                validate(route, &mut seen)?;
                bytes.extend_from_slice(&route.network.address().octets());
                bytes.extend_from_slice(&route.tag.to_be_bytes());
                bytes.extend_from_slice(&[route.network.prefix(), route.metric]);
            }
            Entry::NextHop(next_hop) => {
                if next_hop.is_some_and(|ip| !ip.is_unicast_link_local()) {
                    return Err(WireError::NextHop);
                }
                bytes.extend_from_slice(&next_hop.unwrap_or(Ipv6Addr::UNSPECIFIED).octets());
                bytes.extend_from_slice(&[0, 0, 0, NEXT_HOP]);
            }
        }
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
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(&chunk[..16]).expect("fixed RTE"));
        let metric = chunk[19];
        if metric == NEXT_HOP {
            // RFC 2080 treats the tag and prefix length as irrelevant for this entry.
            entries.push(Entry::NextHop(
                address.is_unicast_link_local().then_some(address),
            ));
        } else {
            let route = Route {
                network: Network::new(address, chunk[18]).ok_or(WireError::Network)?,
                tag: u16::from_be_bytes([chunk[16], chunk[17]]),
                metric,
            };
            validate(route, &mut seen)?;
            entries.push(Entry::Route(route));
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn route(s: &str, prefix: u8, tag: u16, metric: u8) -> Entry {
        Entry::Route(Route {
            network: Network::new(ip(s), prefix).unwrap(),
            tag,
            metric,
        })
    }

    #[test]
    fn exact_response_prefix_tag_hops_and_poison() {
        let entries = [
            route("2001:db8:3210:ab00::", 56, 0x1234, 2),
            route("::", 0, 0, UNREACHABLE),
        ];
        let bytes = [
            2, 1, 0, 0, 0x20, 1, 0x0d, 0xb8, 0x32, 0x10, 0xab, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12,
            0x34, 56, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
        ];
        assert_eq!(encode_response(&entries).unwrap(), bytes);
        assert_eq!(decode_response(&bytes).unwrap(), entries);
    }

    #[test]
    fn handles_next_hop_marker_and_falls_back_to_sender() {
        let marker = Entry::NextHop(Some(ip("fe80::12")));
        let entries = [
            marker,
            route("2001:db8:12::", 64, 0, 1),
            Entry::NextHop(None),
        ];
        let mut bytes = encode_response(&entries).unwrap();
        assert_eq!(
            &bytes[4..24],
            &[
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0, 0, 0, 255
            ]
        );
        assert_eq!(decode_response(&bytes).unwrap(), entries);
        bytes[20..23].copy_from_slice(&[1, 2, 255]);
        assert_eq!(decode_response(&bytes).unwrap(), entries);
        let remote = ip("2001:db8::12");
        bytes[4..20].copy_from_slice(&remote.octets());
        assert_eq!(decode_response(&bytes).unwrap()[0], Entry::NextHop(None));
        assert_eq!(
            encode_response(&[Entry::NextHop(Some(remote))]),
            Err(WireError::NextHop)
        );
    }

    #[test]
    fn rejects_bad_lengths_reserved_bytes_and_route_entries() {
        let route = route("2001:db8::", 64, 0, 1);
        let bytes = encode_response(&[route]).unwrap();
        assert_eq!(decode_response(&bytes[..23]), Err(WireError::Length));
        assert_eq!(encode_response(&[]), Err(WireError::Length));
        let max = vec![Entry::NextHop(None); MAX_ENTRIES];
        let largest = encode_response(&max).unwrap();
        assert_eq!(MAX_ENTRIES, 61);
        assert!(largest.len() + 48 <= 1280);
        assert_eq!(decode_response(&largest).unwrap(), max);
        assert_eq!(
            decode_response(&[largest, vec![0; RTE_LEN]].concat()),
            Err(WireError::Length)
        );
        assert_eq!(encode_response(&[route, route]), Err(WireError::Duplicate));
        assert_eq!(
            decode_response(&[bytes.clone(), bytes[4..].to_vec()].concat()),
            Err(WireError::Duplicate)
        );
        for (index, value, error) in [
            (0, 1, WireError::Header),
            (1, 2, WireError::Header),
            (3, 1, WireError::Header),
            (19, 1, WireError::Network),
            (22, 129, WireError::Network),
            (23, 0, WireError::Metric),
            (23, 17, WireError::Metric),
        ] {
            let mut corrupted = bytes.clone();
            corrupted[index] = value;
            assert_eq!(decode_response(&corrupted), Err(error));
        }
        let mut multicast = bytes;
        multicast[4..20].copy_from_slice(&ip("ff02::").octets());
        assert_eq!(decode_response(&multicast), Err(WireError::Network));
    }
}
