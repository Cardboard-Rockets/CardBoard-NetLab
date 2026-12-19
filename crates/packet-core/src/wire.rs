//! Ethernet II with ARP and fixed-header IPv4, ICMP echo, UDP and TCP, on virtual links only.
//! Frames include padding and IEEE FCS, but not the PHY preamble or interframe gap.

use super::{Frame, FrameHeaders, Mac, Protocol, TcpFlags, TcpHeader, VlanId};
use std::{net::Ipv4Addr, num::NonZeroU16};

pub(super) const ETH_HEADER: usize = 14;
pub(super) const FCS_LEN: usize = 4;
pub(super) const DOT1Q_LEN: usize = 4;
const ETH_DOT1Q: u16 = 0x8100;
const CRC32: [u32; 256] = crc_table();
const REFLECTED_IEEE_POLYNOMIAL: u32 = 0xedb8_8320;
const ETH_MIN_BODY: usize = 46;
pub(super) const MTU: usize = 1500;
const IPV4_HEADER: usize = 20;
const TRANSPORT_HEADER: usize = 8;
const UDP: u8 = 17;
const TCP: u8 = 6;
const TCP_HEADER: usize = 20;
const TCP_WINDOW: u16 = u16::MAX;
pub(super) const MAX_TCP_DATA: usize = MTU - IPV4_HEADER - TCP_HEADER;
const ICMP: u8 = 1;
pub(super) const MAX_TRANSPORT_DATA: usize = MTU - IPV4_HEADER - TRANSPORT_HEADER;
const ARP_HEADER: [u8; 6] = [0, 1, 8, 0, 6, 4];
const ARP_SIZE: usize = 28;
pub(super) const OBSERVED_HEADER_LEN: usize = ETH_HEADER + IPV4_HEADER + TCP_HEADER;
const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Error {
    FrameLength,
    FrameCheckSequence,
    Unsupported,
    Header,
    Checksum,
    Mtu,
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < table.len() {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1)
                ^ if value & 1 == 1 {
                    REFLECTED_IEEE_POLYNOMIAL
                } else {
                    0
                };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

fn frame_check_sequence(frame: &[u8]) -> [u8; FCS_LEN] {
    let crc = frame.iter().fold(u32::MAX, |crc, &b| {
        let index = usize::from((crc as u8) ^ b);
        (crc >> 8) ^ CRC32[index]
    });
    (!crc).to_le_bytes()
}

#[cfg(test)]
fn reseal_frame(bytes: &mut [u8]) {
    let (frame, fcs) = bytes.split_at_mut(bytes.len() - FCS_LEN);
    fcs.copy_from_slice(&frame_check_sequence(frame));
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for chunk in bytes.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// RFC 768 pseudoheader; its even size means the datagram's padding remains
// identical to checksumming the two spans together.
fn transport_checksum(protocol: u8, ip: &[u8], data: &[u8]) -> u16 {
    let mut pseudo = [0; 12];
    pseudo[..8].copy_from_slice(&ip[12..20]);
    pseudo[9] = protocol;
    pseudo[10..].copy_from_slice(&(data.len() as u16).to_be_bytes());
    internet_checksum(&[pseudo.as_slice(), data].concat())
}

fn valid_tcp_data(flags: TcpFlags, ack: u32, length: usize) -> bool {
    if flags == TcpFlags::Syn && ack != 0 {
        return false;
    }
    length == 0 || flags == TcpFlags::Ack
}

fn write_tcp(ip: &[u8], data: &mut [u8], header: TcpHeader) -> Result<(), Error> {
    if !valid_tcp_data(header.flags, header.acknowledgment, data.len() - TCP_HEADER) {
        return Err(Error::Header);
    }
    data[0..2].copy_from_slice(&header.source.get().to_be_bytes());
    data[2..4].copy_from_slice(&header.destination.get().to_be_bytes());
    data[4..8].copy_from_slice(&header.sequence.to_be_bytes());
    data[8..12].copy_from_slice(&header.acknowledgment.to_be_bytes());
    data[12] = 0x50;
    data[13] = header.flags.bits();
    data[14..16].copy_from_slice(&TCP_WINDOW.to_be_bytes());
    let sum = transport_checksum(TCP, ip, data);
    data[16..18].copy_from_slice(&sum.to_be_bytes());
    Ok(())
}

fn read_tcp(ip: &[u8], data: &[u8]) -> Result<TcpHeader, Error> {
    if data.len() < TCP_HEADER || data[12] != 0x50 || data[18..20] != [0, 0] {
        return Err(Error::Header);
    }
    if transport_checksum(TCP, ip, data) != 0 {
        return Err(Error::Checksum);
    }
    let source = NonZeroU16::new(u16::from_be_bytes([data[0], data[1]])).ok_or(Error::Header)?;
    let destination =
        NonZeroU16::new(u16::from_be_bytes([data[2], data[3]])).ok_or(Error::Header)?;
    let sequence = u32::from_be_bytes(data[4..8].try_into().map_err(|_| Error::Header)?);
    let acknowledgment = u32::from_be_bytes(data[8..12].try_into().map_err(|_| Error::Header)?);
    let flags = TcpFlags::from_bits(data[13]).ok_or(Error::Unsupported)?;
    if !valid_tcp_data(flags, acknowledgment, data.len() - TCP_HEADER) {
        return Err(Error::Header);
    }
    Ok(TcpHeader {
        source,
        destination,
        sequence,
        acknowledgment,
        flags,
    })
}

pub(super) fn ethernet_header_len(vlan: Option<VlanId>) -> usize {
    ETH_HEADER + if vlan.is_some() { DOT1Q_LEN } else { 0 }
}

fn vlan_id(bytes: &[u8]) -> Result<Option<VlanId>, Error> {
    let outer = bytes.get(12..14).ok_or(Error::FrameLength)?;
    if outer != ETH_DOT1Q.to_be_bytes() {
        return Ok(None);
    }
    let control = bytes.get(14..16).ok_or(Error::FrameLength)?;
    let id = u16::from_be_bytes([control[0], control[1]]) & 0x0fff;
    VlanId::new(id).map(Some).ok_or(Error::Header)
}

pub(super) fn encode(frame: &Frame) -> Result<Vec<u8>, Error> {
    let arp = matches!(frame.kind, Protocol::ArpRequest | Protocol::ArpReply);
    let transport_header = if matches!(frame.kind, Protocol::Tcp(_)) {
        TCP_HEADER
    } else {
        TRANSPORT_HEADER
    };
    let max_data = if transport_header == TCP_HEADER {
        MAX_TCP_DATA
    } else {
        MAX_TRANSPORT_DATA
    };
    if !arp && frame.data.len() > max_data {
        return Err(Error::Mtu);
    }
    let body_len = if arp {
        ARP_SIZE
    } else {
        IPV4_HEADER + transport_header + frame.data.len()
    };
    let header_len = ethernet_header_len(frame.vlan);
    let mut bytes = vec![0; header_len + body_len.max(ETH_MIN_BODY)];
    bytes[..6].copy_from_slice(&frame.to.0);
    bytes[6..12].copy_from_slice(&frame.from.0);
    if let Some(vlan) = frame.vlan {
        bytes[12..14].copy_from_slice(&ETH_DOT1Q.to_be_bytes());
        bytes[14..16].copy_from_slice(&u16::from(vlan).to_be_bytes());
    }
    bytes[header_len - 2..header_len]
        .copy_from_slice(&(if arp { ETH_ARP } else { ETH_IPV4 }).to_be_bytes());
    let body = &mut bytes[header_len..][..body_len];
    if arp {
        body[..6].copy_from_slice(&ARP_HEADER);
        body[7] = if frame.kind == Protocol::ArpRequest {
            1
        } else {
            2
        };
        body[8..14].copy_from_slice(&frame.from.0);
        body[14..18].copy_from_slice(&frame.source.octets());
        if frame.kind == Protocol::ArpReply {
            body[18..24].copy_from_slice(&frame.to.0);
        }
        body[24..28].copy_from_slice(&frame.target.octets());
    } else {
        let (ip, transport) = body.split_at_mut(IPV4_HEADER);
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
        ip[6] = 0x40; // Don't Fragment: this model reports MTU rather than fragmenting.
        if frame.ttl == 0 {
            return Err(Error::Header);
        }
        ip[8] = frame.ttl;
        ip[9] = match frame.kind {
            Protocol::Udp { .. } => UDP,
            Protocol::Tcp(_) => TCP,
            _ => ICMP,
        };
        ip[12..16].copy_from_slice(&frame.source.octets());
        ip[16..20].copy_from_slice(&frame.target.octets());
        let ip_sum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        transport[transport_header..].copy_from_slice(&frame.data);
        if let Protocol::Tcp(header) = frame.kind {
            write_tcp(ip, transport, header)?;
        } else if let Protocol::Udp {
            source,
            destination,
        } = frame.kind
        {
            transport[..2].copy_from_slice(&source.get().to_be_bytes());
            transport[2..4].copy_from_slice(&destination.get().to_be_bytes());
            let length = transport.len() as u16;
            transport[4..6].copy_from_slice(&length.to_be_bytes());
            let sum = match transport_checksum(UDP, ip, transport) {
                0 => u16::MAX,
                sum => sum,
            };
            transport[6..8].copy_from_slice(&sum.to_be_bytes());
        } else {
            transport[0] = match frame.kind {
                Protocol::EchoRequest => 8,
                Protocol::TimeExceeded => 11,
                _ => 0,
            };
            if frame.kind == Protocol::TimeExceeded
                && frame.data.len() != IPV4_HEADER + TRANSPORT_HEADER
            {
                return Err(Error::Header);
            }
            if matches!(frame.kind, Protocol::EchoRequest | Protocol::EchoReply) {
                transport[4..8].copy_from_slice(&frame.echo_id_sequence);
            }
            let sum = internet_checksum(transport);
            transport[2..4].copy_from_slice(&sum.to_be_bytes());
        }
    }
    let fcs = frame_check_sequence(&bytes);
    bytes.extend_from_slice(&fcs);
    Ok(bytes)
}

// RFC 792: quote the received IPv4 header and the first eight data bytes.
pub(super) fn icmp_quote(headers: FrameHeaders) -> Vec<u8> {
    let start = ethernet_header_len(headers.vlan());
    headers.bytes()[start..start + IPV4_HEADER + TRANSPORT_HEADER].to_vec()
}

pub(super) fn quote_matches_echo(
    quote: &[u8],
    source: Ipv4Addr,
    target: Ipv4Addr,
    echo_data: usize,
    identity: [u8; 4],
) -> bool {
    if quote.len() != IPV4_HEADER + TRANSPORT_HEADER {
        return false;
    }
    let (ip, icmp) = quote.split_at(IPV4_HEADER);
    ip[0] == 0x45
        && usize::from(u16::from_be_bytes([ip[2], ip[3]])) == quote.len() + echo_data
        && ip[8] == 1
        && ip[9] == ICMP
        && ip[12..16] == source.octets()
        && ip[16..20] == target.octets()
        && internet_checksum(ip) == 0
        && icmp[..2] == [8, 0]
        && icmp[4..] == identity
}

// Only called with successfully encoded or decoded bytes.
pub(super) fn headers(bytes: &[u8]) -> Option<FrameHeaders> {
    let tag = vlan_id(bytes).ok()?;
    let header_len = ethernet_header_len(tag);
    let eth_ipv4 = bytes.get(header_len - 2..header_len)? == ETH_IPV4.to_be_bytes();
    let len = header_len
        + if eth_ipv4 && bytes.get(header_len + 9) == Some(&TCP) {
            IPV4_HEADER + TCP_HEADER
        } else {
            ARP_SIZE
        };
    let mut copied = [0; OBSERVED_HEADER_LEN + DOT1Q_LEN];
    copied[..len].copy_from_slice(bytes.get(..len)?);
    Some(FrameHeaders(copied, len as u8, tag))
}

pub(super) fn decode(bytes: &[u8], remaining: u8) -> Result<Frame, Error> {
    let without_fcs = bytes.len().checked_sub(FCS_LEN).ok_or(Error::FrameLength)?;
    let (frame, fcs) = bytes.split_at(without_fcs);
    let bytes = frame;
    let vlan = vlan_id(bytes)?;
    let header_len = ethernet_header_len(vlan);
    let body = bytes.get(header_len..).ok_or(Error::FrameLength)?;
    if body.len() < ETH_MIN_BODY {
        return Err(Error::FrameLength);
    }
    if body.len() > MTU {
        return Err(Error::Mtu);
    }
    if frame_check_sequence(frame) != fcs {
        return Err(Error::FrameCheckSequence);
    }
    let from = Mac(bytes[6..12].try_into().map_err(|_| Error::FrameLength)?);
    let to = Mac(bytes[..6].try_into().map_err(|_| Error::FrameLength)?);
    let ip = |octets: &[u8]| {
        <[u8; 4]>::try_from(octets)
            .map(Ipv4Addr::from)
            .map_err(|_| Error::Header)
    };
    let (source, target, kind, ttl, data) =
        match u16::from_be_bytes([bytes[header_len - 2], bytes[header_len - 1]]) {
            ETH_ARP => {
                if body[..6] != ARP_HEADER || body[8..14] != from.0 || body.len() != ETH_MIN_BODY {
                    return Err(Error::Header);
                }
                let kind = match [body[6], body[7]] {
                    [0, 1] if to == Mac::BROADCAST && body[18..24] == [0; 6] => {
                        Protocol::ArpRequest
                    }
                    [0, 2] if body[18..24] == to.0 => Protocol::ArpReply,
                    _ => return Err(Error::Unsupported),
                };
                (ip(&body[14..18])?, ip(&body[24..28])?, kind, 64, Vec::new())
            }
            ETH_IPV4 => {
                if body[0] != 0x45 || !matches!(body[9], ICMP | UDP | TCP) {
                    return Err(Error::Unsupported);
                }
                let fragment = u16::from_be_bytes([body[6], body[7]]);
                let length = usize::from(u16::from_be_bytes([body[2], body[3]]));
                if fragment & !0x4000 != 0
                    || body[8] == 0
                    || length < IPV4_HEADER + TRANSPORT_HEADER
                {
                    return Err(Error::Header);
                }
                if body.len() != length.max(ETH_MIN_BODY) {
                    return Err(Error::FrameLength);
                }
                let transport = &body[IPV4_HEADER..length];
                if internet_checksum(&body[..IPV4_HEADER]) != 0 {
                    return Err(Error::Checksum);
                }
                let (kind, header_size) = if body[9] == TCP {
                    (Protocol::Tcp(read_tcp(body, transport)?), TCP_HEADER)
                } else if body[9] == UDP {
                    let word = |i| u16::from_be_bytes([transport[i], transport[i + 1]]);
                    if usize::from(word(4)) != transport.len() {
                        return Err(Error::Header);
                    }
                    if word(6) != 0 && transport_checksum(UDP, body, transport) != 0 {
                        return Err(Error::Checksum);
                    }
                    (
                        Protocol::Udp {
                            source: NonZeroU16::new(word(0)).ok_or(Error::Unsupported)?,
                            destination: NonZeroU16::new(word(2)).ok_or(Error::Unsupported)?,
                        },
                        TRANSPORT_HEADER,
                    )
                } else {
                    if internet_checksum(transport) != 0 {
                        return Err(Error::Checksum);
                    }
                    let kind = match [transport[0], transport[1]] {
                        [8, 0] => Protocol::EchoRequest,
                        [0, 0] => Protocol::EchoReply,
                        [11, 0]
                            if transport.len() == IPV4_HEADER + TRANSPORT_HEADER * 2
                                && transport[4..8] == [0; 4] =>
                        {
                            Protocol::TimeExceeded
                        }
                        _ => return Err(Error::Unsupported),
                    };
                    (kind, TRANSPORT_HEADER)
                };
                (
                    ip(&body[12..16])?,
                    ip(&body[16..20])?,
                    kind,
                    body[8],
                    transport[header_size..].to_vec(),
                )
            }
            _ => return Err(Error::Unsupported),
        };
    let echo_id_sequence = if matches!(kind, Protocol::EchoRequest | Protocol::EchoReply) {
        body[IPV4_HEADER + 4..IPV4_HEADER + 8]
            .try_into()
            .map_err(|_| Error::Header)?
    } else {
        [0; 4]
    };
    Ok(Frame {
        from,
        to,
        source,
        target,
        kind,
        remaining,
        ttl,
        vlan,
        echo_id_sequence,
        router_ingress: None,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_identifier_sequence_are_preserved_and_validated_in_quotes() {
        let identity = [0x12, 0x34, 0, 0x07];
        let mut frame = fixture(Protocol::EchoRequest);
        frame.ttl = 1;
        frame.echo_id_sequence = identity;
        frame.data = vec![0xa5; 32];
        let mut bytes = encode(&frame).unwrap();
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        let quote = icmp_quote(headers(&bytes).unwrap());
        assert!(quote_matches_echo(
            &quote,
            frame.source,
            frame.target,
            32,
            identity
        ));
        assert!(!quote_matches_echo(
            &quote,
            frame.source,
            frame.target,
            32,
            [0x12, 0x34, 0, 0x08]
        ));
        let index = ETH_HEADER + IPV4_HEADER + 7;
        bytes[index] = 8;
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, frame.remaining), Err(Error::Checksum));
        frame.kind = Protocol::EchoReply;
        let bytes = encode(&frame).unwrap();
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
    }

    #[test]
    fn ipv4_ttl_is_in_wire_header_and_independent_from_link_budget() {
        let mut frame = fixture(Protocol::EchoRequest);
        frame.ttl = 3;
        let bytes = encode(&frame).unwrap();
        assert_eq!(headers(&bytes).unwrap().ipv4().unwrap().0, 3);
        let decoded = decode(&bytes, 9).unwrap();
        assert_eq!((decoded.ttl, decoded.remaining), (3, 9));
        frame.ttl = 0;
        assert_eq!(encode(&frame), Err(Error::Header));
    }

    fn fixture(kind: Protocol) -> Frame {
        Frame::new(
            Mac::for_host(1),
            if kind == Protocol::ArpRequest {
                Mac::BROADCAST
            } else {
                Mac::for_host(2)
            },
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            kind,
        )
    }

    #[test]
    fn ethernet_fcs_matches_reference_and_covers_padding_and_addresses() {
        assert_eq!(frame_check_sequence(b"123456789"), [0x26, 0x39, 0xf4, 0xcb]);
        let frame = encode(&fixture(Protocol::ArpRequest)).unwrap();
        assert_eq!(&frame[60..], &[0x51, 0xa7, 0x8d, 0x1c]); // Python zlib fixture.
        for offset in [0, 6, 12, 21, 59, 63] {
            let mut corrupted = frame.clone();
            corrupted[offset] ^= 1;
            assert_eq!(decode(&corrupted, 2), Err(Error::FrameCheckSequence));
        }
    }

    #[test]
    fn arp_wire_fields_and_padding_match_ethernet_ipv4_profile() {
        for kind in [Protocol::ArpRequest, Protocol::ArpReply] {
            let frame = fixture(kind);
            let bytes = encode(&frame).unwrap();
            assert_eq!(bytes.len(), 64);
            assert_eq!(&bytes[12..20], &[0x08, 0x06, 0, 1, 8, 0, 6, 4]);
            assert_eq!(&bytes[28..32], &[192, 0, 2, 1]);
            let header = headers(&bytes).unwrap();
            assert_eq!(header.addresses(), (frame.source, frame.target));
            assert_eq!(header.ipv4(), None);
            assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        }
    }

    #[test]
    fn ipv4_echo_preserves_odd_payload_and_excludes_ethernet_padding() {
        let mut frame = fixture(Protocol::EchoRequest);
        frame.data = vec![0xaa, 0xbb, 0x0c];
        let bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(&bytes[12..18], &[0x08, 0, 0x45, 0, 0, 31]);
        assert_eq!(internet_checksum(&[0x01, 0x02, 0x03]), 0xfbfd);
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
    }

    #[test]
    fn udp_wire_vector_has_expected_length_and_pseudoheader_checksum() {
        let mut frame = fixture(Protocol::Udp {
            source: NonZeroU16::new(5000).unwrap(),
            destination: NonZeroU16::new(5353).unwrap(),
        });
        frame.data = vec![0xde, 0xad, 1];
        let mut bytes = encode(&frame).unwrap();
        let start = ETH_HEADER + IPV4_HEADER;
        assert_eq!(bytes[ETH_HEADER + 9], 17);
        assert_eq!(
            &bytes[start..start + 11],
            &[0x13, 0x88, 0x14, 0xe9, 0, 11, 0x73, 0xb5, 0xde, 0xad, 1]
        );
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        bytes[start + 8] ^= 1;
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, 2), Err(Error::Checksum));
        bytes[start + 8] ^= 1;
        bytes[start + 5] -= 1;
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, 2), Err(Error::Header));
        bytes[start + 5] += 1;
        bytes[start + 6..start + 8].fill(0);
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
    }

    #[test]
    fn tcp_wire_vector_covers_pseudoheader_flags_padding_and_odd_payload() {
        let header = TcpHeader {
            source: NonZeroU16::new(5000).unwrap(),
            destination: NonZeroU16::new(80).unwrap(),
            sequence: 0x0102_0304,
            acknowledgment: 0x1020_3040,
            flags: TcpFlags::Ack,
        };
        let mut frame = fixture(Protocol::Tcp(header));
        frame.data = vec![0xde, 0xad, 1];
        let mut bytes = encode(&frame).unwrap();
        let start = ETH_HEADER + IPV4_HEADER;
        assert_eq!(bytes.len(), 64);
        assert_eq!(bytes[ETH_HEADER + 9], 6);
        assert_eq!(headers(&bytes).unwrap().bytes().len(), start + TCP_HEADER);
        assert_eq!(
            &bytes[start..start + 23],
            &[
                0x13, 0x88, 0, 0x50, 1, 2, 3, 4, 0x10, 0x20, 0x30, 0x40, 0x50, 0x10, 0xff, 0xff,
                0xf3, 0xe1, 0, 0, 0xde, 0xad, 1
            ]
        );
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        bytes[start + 22] ^= 1;
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, 9), Err(Error::Checksum));
        bytes[start + 22] ^= 1;
        bytes[start + 12] = 0x60; // unsupported options
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, 9), Err(Error::Header));

        frame.data = vec![0; MAX_TCP_DATA + 1];
        assert_eq!(encode(&frame), Err(Error::Mtu));
        frame.data.truncate(1);
        frame.kind = Protocol::Tcp(TcpHeader {
            flags: TcpFlags::Syn,
            acknowledgment: 0,
            ..header
        });
        assert_eq!(encode(&frame), Err(Error::Header));
    }

    #[test]
    fn single_dot1q_tag_round_trips_without_reducing_payload_mtu() {
        for kind in [Protocol::ArpRequest, Protocol::EchoReply] {
            let mut frame = fixture(kind);
            frame.vlan = VlanId::new(27);
            if kind == Protocol::EchoReply {
                frame.data = vec![0xa5; MAX_TRANSPORT_DATA];
            }
            let mut bytes = encode(&frame).unwrap();
            assert_eq!(
                bytes.len(),
                if kind == Protocol::EchoReply {
                    1522
                } else {
                    68
                }
            );
            assert_eq!(&bytes[12..16], &[0x81, 0x00, 0x00, 27]);
            let header = headers(&bytes).unwrap();
            assert_eq!(header.bytes(), &bytes[..46]);
            assert_eq!(header.vlan(), frame.vlan);
            assert_eq!(header.addresses(), (frame.source, frame.target));
            assert_eq!(
                header.ipv4(),
                (kind == Protocol::EchoReply).then_some((64, 1500))
            );
            assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
            bytes[15] = 28;
            assert_eq!(decode(&bytes, 2), Err(Error::FrameCheckSequence));
            reseal_frame(&mut bytes);
            bytes[14..16].copy_from_slice(&[0x0f, 0xff]);
            reseal_frame(&mut bytes);
            assert_eq!(decode(&bytes, 2), Err(Error::Header));
            bytes[14..18].copy_from_slice(&[0, 27, 0x81, 0x00]);
            reseal_frame(&mut bytes);
            assert_eq!(decode(&bytes, 2), Err(Error::Unsupported));
        }
    }

    #[test]
    fn bounded_ethernet_input_validates_lengths_and_integrity() {
        let mut frame = fixture(Protocol::EchoReply);
        frame.data = vec![0xa5; MAX_TRANSPORT_DATA];
        let mut bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), 1518);
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        assert_eq!(decode(&bytes[..54], 2), Err(Error::FrameLength));
        bytes[IPV4_HEADER + ETH_HEADER + TRANSPORT_HEADER] ^= 0x01;
        assert_eq!(decode(&bytes, 2), Err(Error::FrameCheckSequence));
        reseal_frame(&mut bytes);
        assert_eq!(decode(&bytes, 2), Err(Error::Checksum));
        bytes.push(0);
        assert_eq!(decode(&bytes, 2), Err(Error::Mtu));
        frame.data.push(0);
        assert_eq!(encode(&frame), Err(Error::Mtu));
    }
}
