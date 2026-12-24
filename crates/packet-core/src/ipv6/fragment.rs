//! Source fragmentation for ordinary virtual ICMPv6 Echo packets.
//! Fixed headers only. Routers do not use this module to split transit traffic.
use super::{ECHO_HEADER, Error, HEADER, ICMPV6, MIN_IPV6_MTU, Message, Packet, read_address};
use netlab_topology::ipv6::is_unicast;
use std::net::Ipv6Addr;

const FRAGMENT: u8 = 44;
const FRAGMENT_HEADER: usize = 8;
const ALIGN: usize = 8;
const MAX_BODY: usize = crate::wire::MTU - HEADER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment<'a> {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub hop_limit: u8,
    pub identification: u32,
    /// Position in bytes within the original ICMPv6 message.
    pub offset: usize,
    pub more: bool,
    pub payload: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourcePacket {
    Whole(Vec<u8>),
    Fragments(Vec<Vec<u8>>),
}

/// Encode an Echo and split it only if it exceeds the explicitly supplied
/// virtual path MTU. All fragments carry the original upper-layer checksum
/// unchanged in the first part of the ICMPv6 message.
pub fn source_echo(
    packet: Packet<'_>,
    mtu: usize,
    identification: u32,
) -> Result<SourcePacket, Error> {
    if !matches!(packet.message, Message::Echo { .. }) {
        return Err(Error::Unsupported);
    }
    if !(MIN_IPV6_MTU..=crate::wire::MTU).contains(&mtu) {
        return Err(Error::Mtu);
    }
    let bytes = packet.encode()?;
    if bytes.len() <= mtu {
        return Ok(SourcePacket::Whole(bytes));
    }
    let room = mtu - HEADER - FRAGMENT_HEADER;
    let aligned = (room / ALIGN) * ALIGN;
    let body = &bytes[HEADER..];
    let mut fragments = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        let remain = body.len() - offset;
        let length = if remain <= room { remain } else { aligned };
        let more = length < remain;
        let mut frame = Vec::with_capacity(HEADER + FRAGMENT_HEADER + length);
        frame.extend_from_slice(&bytes[..HEADER]);
        frame[4..6].copy_from_slice(&((FRAGMENT_HEADER + length) as u16).to_be_bytes());
        frame[6] = FRAGMENT;
        frame.extend_from_slice(&[ICMPV6, 0]);
        // The byte offset is 8-aligned, already in the bit position used by
        // the 13-bit offset field. The low bit carries the More flag.
        frame.extend_from_slice(&((offset as u16) | u16::from(more)).to_be_bytes());
        frame.extend_from_slice(&identification.to_be_bytes());
        frame.extend_from_slice(&body[offset..offset + length]);
        fragments.push(frame);
        offset += length;
    }
    Ok(SourcePacket::Fragments(fragments))
}

/// Decode one complete fragment packet. Reserved bits are ignored on
/// reception. The upper-layer message is verified only after reassembly.
pub fn decode(bytes: &[u8]) -> Result<Fragment<'_>, Error> {
    if bytes.len() <= HEADER + FRAGMENT_HEADER {
        return Err(Error::Length);
    }
    if bytes.len() > crate::wire::MTU {
        return Err(Error::Mtu);
    }
    if bytes[0] >> 4 != 6 || bytes[7] == 0 {
        return Err(Error::Header);
    }
    if bytes[6] != FRAGMENT || bytes[HEADER] != ICMPV6 {
        return Err(Error::Unsupported);
    }
    let body = &bytes[HEADER + FRAGMENT_HEADER..];
    if usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != FRAGMENT_HEADER + body.len() {
        return Err(Error::Length);
    }
    let source = read_address(&bytes[8..24]);
    let destination = read_address(&bytes[24..40]);
    if !is_unicast(source) || !is_unicast(destination) {
        return Err(Error::InvalidAddress);
    }
    let field = u16::from_be_bytes([bytes[HEADER + 2], bytes[HEADER + 3]]);
    let offset = usize::from(field & !0b111);
    let more = field & 1 != 0;
    if (more && !body.len().is_multiple_of(ALIGN)) || (offset == 0 && body.len() < ECHO_HEADER) {
        return Err(Error::Length);
    }
    if offset + body.len() > MAX_BODY {
        return Err(Error::Mtu);
    }
    let identification = u32::from_be_bytes(
        bytes[HEADER + 4..HEADER + 8]
            .try_into()
            .expect("checked header"),
    );
    Ok(Fragment {
        source,
        destination,
        hop_limit: bytes[7],
        identification,
        offset,
        more,
        payload: body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(payload: &[u8]) -> Packet<'_> {
        Packet {
            source: "2001:db8:40::1".parse().unwrap(),
            destination: "2001:db8:41::b".parse().unwrap(),
            hop_limit: 64,
            message: Message::Echo {
                reply: false,
                identifier: 0x1234,
                sequence: 7,
                data: payload,
            },
        }
    }

    #[test]
    fn normal_echo_splits_into_two_ordered_parts_at_path_mtu() {
        let payload = vec![0x4e; 1361];
        let packet = echo(&payload);
        let original = packet.encode().unwrap();
        let SourcePacket::Fragments(frames) = source_echo(packet, 1280, 0x0123_4567).unwrap()
        else {
            panic!("expected two fragments");
        };
        assert_eq!(frames.len(), 2);
        let first = decode(&frames[0]).unwrap();
        let second = decode(&frames[1]).unwrap();
        assert_eq!(frames[0].len(), 1280);
        assert_eq!(frames[1].len(), 185);
        assert_eq!(&frames[0][40..48], &[58, 0, 0, 1, 1, 0x23, 0x45, 0x67]);
        assert_eq!(first.offset, 0);
        assert!(first.more);
        assert_eq!(second.offset, 1232);
        assert!(!second.more);
        assert_eq!(first.identification, second.identification);
        assert_eq!(first.source, packet.source);
        assert_eq!(second.destination, packet.destination);
        assert_eq!(first.hop_limit, 64);
        assert_eq!([first.payload, second.payload].concat(), original[HEADER..]);
    }

    #[test]
    fn exact_path_mtu_needs_no_header_and_truncated_frames_are_rejected() {
        let data = vec![7; 1280 - HEADER - ECHO_HEADER];
        let packet = echo(&data);
        assert_eq!(
            source_echo(packet, 1280, 12),
            Ok(SourcePacket::Whole(packet.encode().unwrap()))
        );
        assert_eq!(source_echo(packet, 1279, 12), Err(Error::Mtu));
        let more = vec![7; 1300];
        let SourcePacket::Fragments(frames) = source_echo(echo(&more), 1280, 12).unwrap() else {
            unreachable!()
        };
        for cut in [0, HEADER, HEADER + FRAGMENT_HEADER, frames[0].len() - 1] {
            assert_eq!(decode(&frames[0][..cut]), Err(Error::Length));
        }
    }
}
