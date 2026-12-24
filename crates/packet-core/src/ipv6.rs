//! Fixed-header IPv6 and ICMPv6 payloads for NetLab's offline teaching model.
//! Echo, bounded errors and a subset of neighbor discovery; Echo fragmentation only.
use netlab_topology::ipv6::is_unicast;
use std::net::Ipv6Addr;

mod advertisement;
pub(crate) mod direct;
pub mod fragment;
pub mod reassembly;
pub mod udp;
pub use advertisement::{ALL_NODES, ALL_ROUTERS, PrefixInformation, RouterAdvertisement};
pub use direct::{
    AddressActivation, AddressAssignment, AddressReport, AddressSession, CheckedAddress,
    CheckedAddressReport, DadOutcome, DadReport, DirectError, DirectReport, DnsService,
    EchoPathMtus, Exchange, ExchangeKind, HostObservations, InformationError, InformationReply,
    InformationReport, RenewalReport, RipngCandidate, RipngExchange, RipngReceived, RipngSession,
    RouterDiscoveryReport, RouterObservation, SlaacAddress, SlaacError, SlaacSnapshot,
    StatefulError, bootstrap_slaac, check_address, direct_echo, discover_routers,
    exchange_connected_ripng, request_configured_ipv6_information, request_ipv6_information,
    routed_echo, routed_echo_with_limit, routed_echo_with_observations, routed_echo_with_path_mtus,
    routed_echo_with_slaac,
};

const HEADER: usize = 40;
const ICMPV6: u8 = 58;
const ECHO_HEADER: usize = 8;
const DAD_PROBE_LENGTH: usize = 24;
const ND_LENGTH: usize = 32;
pub const MIN_IPV6_MTU: usize = 1280;
pub const MAX_ERROR_QUOTE: usize = MIN_IPV6_MTU - HEADER - ECHO_HEADER;
const OVERRIDE: u8 = 0x20;
const SOLICITED_OVERRIDE: u8 = 0x40 | OVERRIDE;
const ROUTER: u8 = 0x80;
pub const MAX_ECHO_DATA: usize = super::wire::MTU - HEADER - ECHO_HEADER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Mtu,
    Header,
    Unsupported,
    Checksum,
    InvalidAddress,
    InvalidNeighbor,
    InvalidRouterDiscovery,
    InvalidErrorQuote,
}

/// ICMPv6 error subset for forwarded virtual Echo traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IcmpError {
    HopLimitExceeded,
    PacketTooBig { mtu: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Message<'a> {
    Echo {
        reply: bool,
        identifier: u16,
        sequence: u16,
        data: &'a [u8],
    },
    Error {
        reason: IcmpError,
        invoking: &'a [u8],
    },
    RouterSolicitation {
        link_address: Option<[u8; 6]>,
    },
    RouterAdvertisement(RouterAdvertisement),
    DadProbe {
        target: Ipv6Addr,
    },
    DadReply {
        target: Ipv6Addr,
        link_address: [u8; 6],
        router: bool,
    },
    NeighborSolicitation {
        target: Ipv6Addr,
        link_address: [u8; 6],
    },
    NeighborAdvertisement {
        target: Ipv6Addr,
        link_address: [u8; 6],
        router: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet<'a> {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub hop_limit: u8,
    pub message: Message<'a>,
}

pub fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let low = u128::from(target) & 0x00ff_ffff;
    Ipv6Addr::from(0xff02_0000_0000_0000_0000_0001_ff00_0000_u128 | low)
}

pub fn multicast_link_address(target: Ipv6Addr) -> Option<[u8; 6]> {
    if !target.is_multicast() {
        return None;
    }
    let bytes = target.octets();
    Some([0x33, 0x33, bytes[12], bytes[13], bytes[14], bytes[15]])
}

fn usable_link_address(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

impl Packet<'_> {
    fn validate(self) -> Result<(), Error> {
        if self.hop_limit == 0 {
            return Err(Error::Header);
        }
        if !is_unicast(self.source)
            && !(self.source.is_unspecified()
                && matches!(
                    self.message,
                    Message::RouterSolicitation { .. } | Message::DadProbe { .. }
                ))
        {
            return Err(Error::InvalidAddress);
        }
        match self.message {
            Message::Echo { data, .. } => {
                if !is_unicast(self.destination) {
                    return Err(Error::InvalidAddress);
                }
                if data.len() > MAX_ECHO_DATA {
                    return Err(Error::Mtu);
                }
            }
            Message::Error { reason, invoking } => {
                if let IcmpError::PacketTooBig { mtu } = reason
                    && mtu < MIN_IPV6_MTU as u32
                {
                    return Err(Error::Mtu);
                }
                check_error_quote(invoking, self.destination)?;
            }
            Message::RouterSolicitation { link_address } => {
                if self.hop_limit != 255
                    || self.destination != ALL_ROUTERS
                    || (self.source.is_unspecified() && link_address.is_some())
                    || !(self.source.is_unspecified() || self.source.is_unicast_link_local())
                    || link_address.is_some_and(|mac| !usable_link_address(mac))
                {
                    return Err(Error::InvalidRouterDiscovery);
                }
            }
            Message::RouterAdvertisement(advertisement) => {
                if self.hop_limit != 255
                    || !self.source.is_unicast_link_local()
                    || !(self.destination == ALL_NODES || self.destination.is_unicast_link_local())
                    || self.source == self.destination
                    || !advertisement.is_valid()
                {
                    return Err(Error::InvalidRouterDiscovery);
                }
            }
            Message::DadProbe { target } => {
                if self.hop_limit != 255
                    || !self.source.is_unspecified()
                    || !is_unicast(target)
                    || self.destination != solicited_node(target)
                {
                    return Err(Error::InvalidNeighbor);
                }
            }
            Message::DadReply {
                target,
                link_address,
                ..
            } => {
                if self.hop_limit != 255
                    || target != self.source
                    || !usable_link_address(link_address)
                    || self.destination != ALL_NODES
                {
                    return Err(Error::InvalidNeighbor);
                }
            }
            Message::NeighborSolicitation {
                target,
                link_address,
            } => {
                if self.hop_limit != 255
                    || !is_unicast(target)
                    || !usable_link_address(link_address)
                    || self.source == target
                    || self.destination != solicited_node(target)
                {
                    return Err(Error::InvalidNeighbor);
                }
            }
            Message::NeighborAdvertisement {
                target,
                link_address,
                ..
            } => {
                if self.hop_limit != 255
                    || target != self.source
                    || !usable_link_address(link_address)
                    || !is_unicast(self.destination)
                    || self.source == self.destination
                {
                    return Err(Error::InvalidNeighbor);
                }
            }
        }
        Ok(())
    }

    pub fn encode(self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let body_len = match self.message {
            Message::Echo { data, .. } => ECHO_HEADER + data.len(),
            Message::Error { invoking, .. } => ECHO_HEADER + invoking.len(),
            Message::RouterSolicitation { link_address } => {
                ECHO_HEADER + 8 * usize::from(link_address.is_some())
            }
            Message::RouterAdvertisement(advertisement) => advertisement.body_len(),
            Message::DadProbe { .. } => DAD_PROBE_LENGTH,
            _ => ND_LENGTH,
        };
        let mut bytes = vec![0; HEADER + body_len];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&(body_len as u16).to_be_bytes());
        bytes[6] = ICMPV6;
        bytes[7] = self.hop_limit;
        bytes[8..24].copy_from_slice(&self.source.octets());
        bytes[24..40].copy_from_slice(&self.destination.octets());
        let body = &mut bytes[HEADER..];
        match self.message {
            Message::Echo {
                reply,
                identifier,
                sequence,
                data,
            } => {
                body[0] = if reply { 129 } else { 128 };
                body[4..6].copy_from_slice(&identifier.to_be_bytes());
                body[6..8].copy_from_slice(&sequence.to_be_bytes());
                body[8..].copy_from_slice(data);
            }
            Message::Error { reason, invoking } => {
                match reason {
                    IcmpError::HopLimitExceeded => body[0] = 3,
                    IcmpError::PacketTooBig { mtu } => {
                        body[0] = 2;
                        body[4..8].copy_from_slice(&mtu.to_be_bytes());
                    }
                }
                body[8..].copy_from_slice(invoking);
            }
            Message::RouterSolicitation { link_address } => {
                body[0] = 133;
                if let Some(address) = link_address {
                    body[8..10].copy_from_slice(&[1, 1]);
                    body[10..16].copy_from_slice(&address);
                }
            }
            Message::RouterAdvertisement(advertisement) => advertisement.write(body),
            Message::DadProbe { target } => {
                body[0] = 135;
                body[8..24].copy_from_slice(&target.octets());
            }
            Message::DadReply {
                target,
                link_address,
                router,
            } => {
                body[0] = 136;
                body[4] = OVERRIDE | if router { ROUTER } else { 0 };
                write_neighbor_option(body, target, link_address, 2);
            }
            Message::NeighborSolicitation {
                target,
                link_address,
            } => {
                body[0] = 135;
                write_neighbor_option(body, target, link_address, 1);
            }
            Message::NeighborAdvertisement {
                target,
                link_address,
                router,
            } => {
                body[0] = 136;
                body[4] = SOLICITED_OVERRIDE | if router { ROUTER } else { 0 };
                write_neighbor_option(body, target, link_address, 2);
            }
        }
        let sum = checksum(self.source, self.destination, body);
        body[2..4].copy_from_slice(&sum.to_be_bytes());
        Ok(bytes)
    }
}

fn check_error_quote(bytes: &[u8], recipient: Ipv6Addr) -> Result<(), Error> {
    if !(HEADER + ECHO_HEADER..=MAX_ERROR_QUOTE).contains(&bytes.len())
        || bytes[0] >> 4 != 6
        || bytes[6] != ICMPV6
        || bytes[7] == 0
        || read_address(&bytes[8..24]) != recipient
        || !is_unicast(recipient)
        || !is_unicast(read_address(&bytes[24..40]))
        || !matches!(bytes[HEADER], 128 | 129)
        || bytes[HEADER + 1] != 0
    {
        return Err(Error::InvalidErrorQuote);
    }
    let declared = HEADER + usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if declared > super::wire::MTU
        || bytes.len() > declared
        || (bytes.len() < declared && bytes.len() != MAX_ERROR_QUOTE)
    {
        return Err(Error::InvalidErrorQuote);
    }
    if declared == bytes.len() {
        // Already checked that the inner message is Echo, never another error.
        decode(bytes).map_err(|_| Error::InvalidErrorQuote)?;
    }
    Ok(())
}

fn write_neighbor_option(body: &mut [u8], target: Ipv6Addr, address: [u8; 6], kind: u8) {
    body[8..24].copy_from_slice(&target.octets());
    body[24..26].copy_from_slice(&[kind, 1]);
    body[26..32].copy_from_slice(&address);
}

fn checksum(source: Ipv6Addr, destination: Ipv6Addr, body: &[u8]) -> u16 {
    upper_layer_checksum(source, destination, ICMPV6, body)
}

pub(super) fn upper_layer_checksum(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    next: u8,
    body: &[u8],
) -> u16 {
    let mut pseudo = [0; HEADER];
    pseudo[..16].copy_from_slice(&source.octets());
    pseudo[16..32].copy_from_slice(&destination.octets());
    pseudo[32..36].copy_from_slice(&(body.len() as u32).to_be_bytes());
    pseudo[39] = next;
    super::wire::internet_checksum(&[pseudo.as_slice(), body].concat())
}

/// Decode an exact IPv6 packet, after the Ethernet layer has removed framing.
pub fn decode(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    if bytes.len() < HEADER + ECHO_HEADER {
        return Err(Error::Length);
    }
    if bytes.len() > super::wire::MTU {
        return Err(Error::Mtu);
    }
    if bytes[0] >> 4 != 6 || bytes[7] == 0 {
        return Err(Error::Header);
    }
    if bytes[6] != ICMPV6 {
        return Err(Error::Unsupported);
    }
    if usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len() - HEADER {
        return Err(Error::Length);
    }
    let source = read_address(&bytes[8..24]);
    let destination = read_address(&bytes[24..40]);
    let body = &bytes[HEADER..];
    if checksum(source, destination, body) != 0 {
        return Err(Error::Checksum);
    }
    if body[1] != 0 {
        return Err(Error::Unsupported);
    }
    let message = match body[0] {
        2 | 3 => Message::Error {
            reason: if body[0] == 2 {
                IcmpError::PacketTooBig {
                    mtu: u32::from_be_bytes(body[4..8].try_into().expect("checked header")),
                }
            } else {
                IcmpError::HopLimitExceeded
            },
            invoking: &body[8..],
        },
        128 | 129 => Message::Echo {
            reply: body[0] == 129,
            identifier: u16::from_be_bytes([body[4], body[5]]),
            sequence: u16::from_be_bytes([body[6], body[7]]),
            data: &body[8..],
        },
        133 => advertisement::read_solicitation(body)?,
        134 => Message::RouterAdvertisement(RouterAdvertisement::read(body)?),
        135 if body.len() == DAD_PROBE_LENGTH => {
            if body[4..8] != [0; 4] {
                return Err(Error::InvalidNeighbor);
            }
            Message::DadProbe {
                target: read_address(&body[8..24]),
            }
        }
        protocol @ (135 | 136) => {
            if body.len() != ND_LENGTH {
                return Err(Error::Length);
            }
            let target = read_address(&body[8..24]);
            let link_address = body[26..32].try_into().expect("checked ND length");
            match protocol {
                135 if body[4..8] == [0; 4] && body[24..26] == [1, 1] => {
                    Message::NeighborSolicitation {
                        target,
                        link_address,
                    }
                }
                136 if body[4] & !ROUTER == OVERRIDE
                    && body[5..8] == [0; 3]
                    && body[24..26] == [2, 1] =>
                {
                    Message::DadReply {
                        target,
                        link_address,
                        router: body[4] & ROUTER != 0,
                    }
                }
                136 if body[4] & !ROUTER == SOLICITED_OVERRIDE
                    && body[5..8] == [0; 3]
                    && body[24..26] == [2, 1] =>
                {
                    Message::NeighborAdvertisement {
                        target,
                        link_address,
                        router: body[4] & ROUTER != 0,
                    }
                }
                _ => return Err(Error::InvalidNeighbor),
            }
        }
        _ => return Err(Error::Unsupported),
    };
    let packet = Packet {
        source,
        destination,
        hop_limit: bytes[7],
        message,
    };
    packet.validate()?;
    Ok(packet)
}

fn read_address(bytes: &[u8]) -> Ipv6Addr {
    Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("fixed IPv6 field width"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn ping(data: &[u8]) -> Packet<'_> {
        Packet {
            source: ip("2001:db8::1"),
            destination: ip("2001:db8::2"),
            hop_limit: 64,
            message: Message::Echo {
                reply: false,
                identifier: 0x1234,
                sequence: 7,
                data,
            },
        }
    }

    #[test]
    fn dad_probe_uses_unspecified_source_and_no_address_option() {
        let target = ip("2001:db8:20::1234");
        let probe = Packet {
            source: Ipv6Addr::UNSPECIFIED,
            destination: solicited_node(target),
            hop_limit: 255,
            message: Message::DadProbe { target },
        };
        let bytes = probe.encode().unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(&bytes[4..8], &[0, 24, 58, 255]);
        assert_eq!(&bytes[40..42], &[135, 0]);
        assert_eq!(&bytes[44..48], &[0; 4]);
        assert_eq!(&bytes[48..64], &target.octets());
        assert_eq!(decode(&bytes), Ok(probe));
        for invalid in [
            Packet {
                hop_limit: 254,
                ..probe
            },
            Packet {
                source: ip("fe80::a"),
                ..probe
            },
            Packet {
                destination: ALL_NODES,
                ..probe
            },
            Packet {
                message: Message::DadProbe { target: ALL_NODES },
                destination: solicited_node(ALL_NODES),
                ..probe
            },
        ] {
            assert_eq!(invalid.encode(), Err(Error::InvalidNeighbor));
        }
        let mut with_option = bytes;
        with_option.extend([1, 1, 2, 0, 0, 0, 0, 1]);
        with_option[4..6].copy_from_slice(&32u16.to_be_bytes());
        with_option[42..44].fill(0);
        let sum = checksum(probe.source, probe.destination, &with_option[40..]);
        with_option[42..44].copy_from_slice(&sum.to_be_bytes());
        assert!(decode(&with_option).is_err());
    }

    #[test]
    fn dad_reply_is_multicast_with_solicited_flag_clear() {
        let source = ip("fe80::a");
        let reply = Packet {
            source,
            destination: ALL_NODES,
            hop_limit: 255,
            message: Message::DadReply {
                target: source,
                link_address: [2, 0, 0, 0, 0, 1],
                router: true,
            },
        };
        let mut bytes = reply.encode().unwrap();
        assert_eq!(&bytes[40..42], &[136, 0]);
        assert_eq!(bytes[44], 0xa0);
        assert_eq!(&bytes[64..72], &[2, 1, 2, 0, 0, 0, 0, 1]);
        assert_eq!(decode(&bytes), Ok(reply));
        for invalid in [
            Packet {
                hop_limit: 64,
                ..reply
            },
            Packet {
                source: ip("fe80::b"),
                ..reply
            },
            Packet {
                destination: ip("fe80::b"),
                ..reply
            },
        ] {
            assert_eq!(invalid.encode(), Err(Error::InvalidNeighbor));
        }
        bytes[44] |= 0x40;
        bytes[42..44].fill(0);
        let sum = checksum(reply.source, reply.destination, &bytes[40..]);
        bytes[42..44].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(decode(&bytes), Err(Error::InvalidNeighbor));
    }

    #[test]
    fn echo_odd_payload_matches_known_wire_bytes() {
        let request = ping(&[9, 8, 7]);
        let encoded = request.encode().unwrap();
        assert_eq!(encoded[..8], [0x60, 0, 0, 0, 0, 11, 58, 64]);
        assert_eq!(
            encoded[40..],
            [128, 0, 0x02, 0x02, 0x12, 0x34, 0, 7, 9, 8, 7]
        );
        assert_eq!(decode(&encoded), Ok(request));
        let reply = Packet {
            source: request.destination,
            destination: request.source,
            message: Message::Echo {
                reply: true,
                identifier: 0x1234,
                sequence: 7,
                data: &[9, 8, 7],
            },
            ..request
        };
        assert_eq!(decode(&reply.encode().unwrap()), Ok(reply));
    }

    #[test]
    fn mtu_truncation_checksums_and_extension_headers_are_enforced() {
        let data = [42; MAX_ECHO_DATA];
        let packet = ping(&data);
        let wire = packet.encode().unwrap();
        assert_eq!(wire.len(), 1500);
        assert_eq!(decode(&wire), Ok(packet));
        assert_eq!(ping(&[0; MAX_ECHO_DATA + 1]).encode(), Err(Error::Mtu));
        assert_eq!(decode(&wire[..1499]), Err(Error::Length));
        let mut bad = wire.clone();
        bad[1470] ^= 1;
        assert_eq!(decode(&bad), Err(Error::Checksum));
        bad = wire.clone();
        bad[23] ^= 1;
        assert_eq!(decode(&bad), Err(Error::Checksum));
        bad = wire;
        bad[6] = 44;
        assert_eq!(decode(&bad), Err(Error::Unsupported));
        bad[6] = ICMPV6;
        bad[0] = 0x40;
        assert_eq!(decode(&bad), Err(Error::Header));
    }

    #[test]
    fn solicitation_and_solicited_advertisement_are_typed_and_link_scoped() {
        let target = ip("fe80::aabb:ccdd");
        let sender = ip("fe80::101");
        let destination = solicited_node(target);
        assert_eq!(destination, ip("ff02::1:ffbb:ccdd"));
        assert_eq!(
            multicast_link_address(destination),
            Some([0x33, 0x33, 0xff, 0xbb, 0xcc, 0xdd])
        );
        assert_eq!(multicast_link_address(sender), None);
        let ns = Packet {
            source: sender,
            destination,
            hop_limit: 255,
            message: Message::NeighborSolicitation {
                target,
                link_address: [2, 1, 2, 3, 4, 5],
            },
        };
        assert_eq!(decode(&ns.encode().unwrap()), Ok(ns));
        let na = Packet {
            source: target,
            destination: sender,
            hop_limit: 255,
            message: Message::NeighborAdvertisement {
                target,
                link_address: [2, 6, 7, 8, 9, 10],
                router: true,
            },
        };
        assert_eq!(decode(&na.encode().unwrap()), Ok(na));
        let mut below_link_hop = ns.encode().unwrap();
        below_link_hop[7] = 254;
        assert_eq!(decode(&below_link_hop), Err(Error::InvalidNeighbor));
        assert_eq!(
            Packet {
                source: ip("::"),
                ..ns
            }
            .encode(),
            Err(Error::InvalidAddress)
        );
        assert_eq!(
            Packet {
                destination: target,
                ..ns
            }
            .encode(),
            Err(Error::InvalidNeighbor)
        );
        assert_eq!(
            Packet { destination, ..na }.encode(),
            Err(Error::InvalidNeighbor)
        );
        let mut bad_option = na.encode().unwrap();
        bad_option[65] = 0;
        bad_option[42..44].fill(0);
        let sum = checksum(na.source, na.destination, &bad_option[40..]);
        bad_option[42..44].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(decode(&bad_option), Err(Error::InvalidNeighbor));
    }

    #[test]
    fn error_messages_encode_type_mtu_and_checked_echo_quote() {
        let request = ping(&[0x4e; 17]);
        let invoking = request.encode().unwrap();
        for (reason, protocol, word) in [
            (IcmpError::HopLimitExceeded, 3, [0; 4]),
            (
                IcmpError::PacketTooBig { mtu: 1280 },
                2,
                1280_u32.to_be_bytes(),
            ),
        ] {
            let notification = Packet {
                source: ip("2001:db8::fe"),
                destination: request.source,
                hop_limit: 64,
                message: Message::Error {
                    reason,
                    invoking: &invoking,
                },
            };
            let mut wire = notification.encode().unwrap();
            assert_eq!(wire[40..42], [protocol, 0]);
            assert_eq!(wire[44..48], word);
            assert_eq!(&wire[48..], invoking);
            assert_eq!(decode(&wire), Ok(notification));
            wire[60] ^= 0x80;
            assert_eq!(decode(&wire), Err(Error::Checksum));
            assert_eq!(
                Packet {
                    destination: request.destination,
                    ..notification
                }
                .encode(),
                Err(Error::InvalidErrorQuote)
            );
            assert_eq!(
                Packet {
                    message: Message::Error {
                        reason,
                        invoking: &invoking[..48]
                    },
                    ..notification
                }
                .encode(),
                Err(Error::InvalidErrorQuote)
            );
        }
    }

    #[test]
    fn long_error_quote_stops_at_ipv6_minimum_mtu_and_cannot_nest_errors() {
        let data = vec![0x4e; MAX_ECHO_DATA];
        let request = ping(&data);
        let full = request.encode().unwrap();
        let create = |invoking| Packet {
            source: ip("2001:db8::fe"),
            destination: request.source,
            hop_limit: 64,
            message: Message::Error {
                reason: IcmpError::PacketTooBig { mtu: 1280 },
                invoking,
            },
        };
        assert_eq!(create(&full).encode(), Err(Error::InvalidErrorQuote));
        let truncated = create(&full[..MAX_ERROR_QUOTE]);
        let wire = truncated.encode().unwrap();
        assert_eq!(wire.len(), MIN_IPV6_MTU);
        assert_eq!(decode(&wire), Ok(truncated));
        assert_eq!(
            create(&wire[..MAX_ERROR_QUOTE]).encode(),
            Err(Error::InvalidErrorQuote)
        );
    }
}
