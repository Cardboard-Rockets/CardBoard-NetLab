//! Ethernet II with ARP and fixed-header IPv4/ICMP echo, on virtual links only.
//! As at a MAC service boundary, preamble and FCS are not included.

use super::{Frame, Mac, Protocol};
use std::net::Ipv4Addr;

pub(super) const ETH_HEADER: usize = 14;
const ETH_MIN_BODY: usize = 46;
pub(super) const MTU: usize = 1500;
const IPV4_HEADER: usize = 20;
const ICMP_HEADER: usize = 8;
pub(super) const MAX_ECHO_DATA: usize = MTU - IPV4_HEADER - ICMP_HEADER;
const ARP_HEADER: [u8; 6] = [0, 1, 8, 0, 6, 4];
const ARP_SIZE: usize = 28;
const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Error {
    FrameLength,
    Unsupported,
    Header,
    Checksum,
    Mtu,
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

pub(super) fn encode(frame: &Frame) -> Result<Vec<u8>, Error> {
    let arp = matches!(frame.kind, Protocol::ArpRequest | Protocol::ArpReply);
    if !arp && frame.data.len() > MAX_ECHO_DATA {
        return Err(Error::Mtu);
    }
    let body_len = if arp {
        ARP_SIZE
    } else {
        IPV4_HEADER + ICMP_HEADER + frame.data.len()
    };
    let mut bytes = vec![0; ETH_HEADER + body_len.max(ETH_MIN_BODY)];
    bytes[..6].copy_from_slice(&frame.to.0);
    bytes[6..12].copy_from_slice(&frame.from.0);
    bytes[12..14].copy_from_slice(&(if arp { ETH_ARP } else { ETH_IPV4 }).to_be_bytes());
    let body = &mut bytes[ETH_HEADER..][..body_len];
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
        let (ip, icmp) = body.split_at_mut(IPV4_HEADER);
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
        ip[6] = 0x40; // Don't Fragment: this model reports MTU rather than fragmenting.
        ip[8] = 64;
        ip[9] = 1;
        ip[12..16].copy_from_slice(&frame.source.octets());
        ip[16..20].copy_from_slice(&frame.target.octets());
        let ip_sum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        icmp[0] = if frame.kind == Protocol::EchoRequest {
            8
        } else {
            0
        };
        icmp[ICMP_HEADER..].copy_from_slice(&frame.data);
        let icmp_sum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());
    }
    Ok(bytes)
}

pub(super) fn decode(bytes: &[u8], remaining: u8) -> Result<Frame, Error> {
    let body = bytes.get(ETH_HEADER..).ok_or(Error::FrameLength)?;
    if body.len() < ETH_MIN_BODY {
        return Err(Error::FrameLength);
    }
    if body.len() > MTU {
        return Err(Error::Mtu);
    }
    let from = Mac(bytes[6..12].try_into().map_err(|_| Error::FrameLength)?);
    let to = Mac(bytes[..6].try_into().map_err(|_| Error::FrameLength)?);
    let ip = |octets: &[u8]| {
        <[u8; 4]>::try_from(octets)
            .map(Ipv4Addr::from)
            .map_err(|_| Error::Header)
    };
    let (source, target, kind, data) = match u16::from_be_bytes([bytes[12], bytes[13]]) {
        ETH_ARP => {
            if body[..6] != ARP_HEADER || body[8..14] != from.0 || body.len() != ETH_MIN_BODY {
                return Err(Error::Header);
            }
            let kind = match [body[6], body[7]] {
                [0, 1] if to == Mac::BROADCAST && body[18..24] == [0; 6] => Protocol::ArpRequest,
                [0, 2] if body[18..24] == to.0 => Protocol::ArpReply,
                _ => return Err(Error::Unsupported),
            };
            (ip(&body[14..18])?, ip(&body[24..28])?, kind, Vec::new())
        }
        ETH_IPV4 => {
            if body[0] != 0x45 || body[9] != 1 {
                return Err(Error::Unsupported);
            }
            let fragment = u16::from_be_bytes([body[6], body[7]]);
            let length = usize::from(u16::from_be_bytes([body[2], body[3]]));
            if fragment & !0x4000 != 0 || body[8] == 0 || length < IPV4_HEADER + ICMP_HEADER {
                return Err(Error::Header);
            }
            if body.len() != length.max(ETH_MIN_BODY) {
                return Err(Error::FrameLength);
            }
            let icmp = &body[IPV4_HEADER..length];
            if internet_checksum(&body[..IPV4_HEADER]) != 0 || internet_checksum(icmp) != 0 {
                return Err(Error::Checksum);
            }
            let kind = match [icmp[0], icmp[1]] {
                [8, 0] => Protocol::EchoRequest,
                [0, 0] => Protocol::EchoReply,
                _ => return Err(Error::Unsupported),
            };
            (
                ip(&body[12..16])?,
                ip(&body[16..20])?,
                kind,
                icmp[ICMP_HEADER..].to_vec(),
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
    fn arp_wire_fields_and_padding_match_ethernet_ipv4_profile() {
        for kind in [Protocol::ArpRequest, Protocol::ArpReply] {
            let frame = fixture(kind);
            let bytes = encode(&frame).unwrap();
            assert_eq!(bytes.len(), 60);
            assert_eq!(&bytes[12..20], &[0x08, 0x06, 0, 1, 8, 0, 6, 4]);
            assert_eq!(&bytes[28..32], &[192, 0, 2, 1]);
            assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        }
    }

    #[test]
    fn ipv4_echo_preserves_odd_payload_and_excludes_ethernet_padding() {
        let mut frame = fixture(Protocol::EchoRequest);
        frame.data = vec![0xaa, 0xbb, 0x0c];
        let bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), 60);
        assert_eq!(&bytes[12..18], &[0x08, 0, 0x45, 0, 0, 31]);
        assert_eq!(internet_checksum(&[0x01, 0x02, 0x03]), 0xfbfd);
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
    }

    #[test]
    fn bounded_ethernet_input_validates_lengths_and_integrity() {
        let mut frame = fixture(Protocol::EchoReply);
        frame.data = vec![0xa5; MAX_ECHO_DATA];
        let mut bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), 1514);
        assert_eq!(decode(&bytes, frame.remaining).unwrap(), frame);
        assert_eq!(decode(&bytes[..54], 2), Err(Error::FrameLength));
        bytes[IPV4_HEADER + ETH_HEADER + ICMP_HEADER] ^= 0x01;
        assert_eq!(decode(&bytes, 2), Err(Error::Checksum));
        bytes.push(0);
        assert_eq!(decode(&bytes, 2), Err(Error::Mtu));
        frame.data.push(0);
        assert_eq!(encode(&frame), Err(Error::Mtu));
    }
}
