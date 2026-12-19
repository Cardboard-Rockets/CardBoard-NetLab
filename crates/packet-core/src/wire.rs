//! Ethernet II with ARP and fixed-header IPv4/ICMP echo and UDP, on virtual links only.
//! Frames include padding and IEEE FCS, but not the PHY preamble or interframe gap.

use super::{Frame, FrameHeaders, Mac, Protocol, VlanId};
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
const ICMP: u8 = 1;
pub(super) const MAX_TRANSPORT_DATA: usize = MTU - IPV4_HEADER - TRANSPORT_HEADER;
const ARP_HEADER: [u8; 6] = [0, 1, 8, 0, 6, 4];
const ARP_SIZE: usize = 28;
pub(super) const OBSERVED_HEADER_LEN: usize = ETH_HEADER + ARP_SIZE;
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
fn udp_checksum(ip: &[u8], data: &[u8]) -> u16 {
    let mut pseudo = [0; 12];
    pseudo[..8].copy_from_slice(&ip[12..20]);
    pseudo[9] = UDP;
    pseudo[10..].copy_from_slice(&(data.len() as u16).to_be_bytes());
    internet_checksum(&[pseudo.as_slice(), data].concat())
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
    if !arp && frame.data.len() > MAX_TRANSPORT_DATA {
        return Err(Error::Mtu);
    }
    let body_len = if arp {
        ARP_SIZE
    } else {
        IPV4_HEADER + TRANSPORT_HEADER + frame.data.len()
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
        ip[8] = 64;
        ip[9] = if matches!(frame.kind, Protocol::Udp { .. }) {
            UDP
        } else {
            ICMP
        };
        ip[12..16].copy_from_slice(&frame.source.octets());
        ip[16..20].copy_from_slice(&frame.target.octets());
        let ip_sum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        transport[TRANSPORT_HEADER..].copy_from_slice(&frame.data);
        if let Protocol::Udp {
            source,
            destination,
        } = frame.kind
        {
            transport[..2].copy_from_slice(&source.get().to_be_bytes());
            transport[2..4].copy_from_slice(&destination.get().to_be_bytes());
            let length = transport.len() as u16;
            transport[4..6].copy_from_slice(&length.to_be_bytes());
            let sum = match udp_checksum(ip, transport) {
                0 => u16::MAX,
                sum => sum,
            };
            transport[6..8].copy_from_slice(&sum.to_be_bytes());
        } else {
            transport[0] = if frame.kind == Protocol::EchoRequest {
                8
            } else {
                0
            };
            let sum = internet_checksum(transport);
            transport[2..4].copy_from_slice(&sum.to_be_bytes());
        }
    }
    let fcs = frame_check_sequence(&bytes);
    bytes.extend_from_slice(&fcs);
    Ok(bytes)
}

// Only called with successfully encoded or decoded bytes.
pub(super) fn headers(bytes: &[u8]) -> Option<FrameHeaders> {
    let tag = vlan_id(bytes).ok()?;
    let count = ethernet_header_len(tag) + ARP_SIZE;
    let mut header = [0; OBSERVED_HEADER_LEN + DOT1Q_LEN];
    header[..count].copy_from_slice(bytes.get(..count)?);
    Some(FrameHeaders(header, tag))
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
    let (source, target, kind, data) =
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
                (ip(&body[14..18])?, ip(&body[24..28])?, kind, Vec::new())
            }
            ETH_IPV4 => {
                if body[0] != 0x45 || !matches!(body[9], ICMP | UDP) {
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
                let kind = if body[9] == UDP {
                    let word = |i| u16::from_be_bytes([transport[i], transport[i + 1]]);
                    if usize::from(word(4)) != transport.len() {
                        return Err(Error::Header);
                    }
                    if word(6) != 0 && udp_checksum(body, transport) != 0 {
                        return Err(Error::Checksum);
                    }
                    Protocol::Udp {
                        source: NonZeroU16::new(word(0)).ok_or(Error::Unsupported)?,
                        destination: NonZeroU16::new(word(2)).ok_or(Error::Unsupported)?,
                    }
                } else {
                    if internet_checksum(transport) != 0 {
                        return Err(Error::Checksum);
                    }
                    match [transport[0], transport[1]] {
                        [8, 0] => Protocol::EchoRequest,
                        [0, 0] => Protocol::EchoReply,
                        _ => return Err(Error::Unsupported),
                    }
                };
                (
                    ip(&body[12..16])?,
                    ip(&body[16..20])?,
                    kind,
                    transport[TRANSPORT_HEADER..].to_vec(),
                )
            }
            _ => return Err(Error::Unsupported),
        };
    Ok(Frame {
        from,
        to,
        source,
        target,
        kind,
        remaining,
        vlan,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
