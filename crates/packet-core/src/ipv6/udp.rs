//! Fixed-header IPv6 UDP datagrams used by virtual lab services.
//! No extension headers, jumbograms or zero-checksum tunnels.
use super::{Error, HEADER, read_address, upper_layer_checksum};
use netlab_topology::ipv6::is_unicast;
use std::net::Ipv6Addr;

const UDP: u8 = 17;
const UDP_HEADER: usize = 8;
pub const MAX_DATA: usize = crate::wire::MTU - HEADER - UDP_HEADER;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Datagram<'a> {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub hop_limit: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub data: &'a [u8],
}

impl Datagram<'_> {
    fn validate(self) -> Result<(), Error> {
        if self.hop_limit == 0 || self.destination_port == 0 {
            return Err(Error::Header);
        }
        if !is_unicast(self.source)
            || !(is_unicast(self.destination) || self.destination.is_multicast())
        {
            return Err(Error::InvalidAddress);
        }
        if self.data.len() > MAX_DATA {
            return Err(Error::Mtu);
        }
        Ok(())
    }

    pub fn encode(self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let length = UDP_HEADER + self.data.len();
        let size = (length as u16).to_be_bytes();
        let mut bytes = vec![0; HEADER + length];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&size);
        bytes[6] = UDP;
        bytes[7] = self.hop_limit;
        bytes[8..24].copy_from_slice(&self.source.octets());
        bytes[24..40].copy_from_slice(&self.destination.octets());
        let body = &mut bytes[HEADER..];
        body[..2].copy_from_slice(&self.source_port.to_be_bytes());
        body[2..4].copy_from_slice(&self.destination_port.to_be_bytes());
        body[4..6].copy_from_slice(&size);
        body[UDP_HEADER..].copy_from_slice(self.data);
        let checksum = upper_layer_checksum(self.source, self.destination, UDP, body);
        let checksum = if checksum == 0 { u16::MAX } else { checksum };
        body[6..8].copy_from_slice(&checksum.to_be_bytes());
        Ok(bytes)
    }
}

/// Decode one exact datagram after removing Ethernet framing.
pub fn decode(bytes: &[u8]) -> Result<Datagram<'_>, Error> {
    if bytes.len() < HEADER + UDP_HEADER {
        return Err(Error::Length);
    }
    if bytes.len() > crate::wire::MTU {
        return Err(Error::Mtu);
    }
    if bytes[0] >> 4 != 6 || bytes[7] == 0 {
        return Err(Error::Header);
    }
    if bytes[6] != UDP {
        return Err(Error::Unsupported);
    }
    let body = &bytes[HEADER..];
    if usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != body.len()
        || usize::from(u16::from_be_bytes([body[4], body[5]])) != body.len()
    {
        return Err(Error::Length);
    }
    let value = Datagram {
        source: read_address(&bytes[8..24]),
        destination: read_address(&bytes[24..40]),
        hop_limit: bytes[7],
        source_port: u16::from_be_bytes([body[0], body[1]]),
        destination_port: u16::from_be_bytes([body[2], body[3]]),
        data: &body[UDP_HEADER..],
    };
    value.validate()?;
    if body[6..8] == [0, 0] || upper_layer_checksum(value.source, value.destination, UDP, body) != 0
    {
        return Err(Error::Checksum);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(data: &[u8]) -> Datagram<'_> {
        Datagram {
            source: "fe80::1".parse().unwrap(),
            destination: "ff02::1:2".parse().unwrap(),
            hop_limit: 1,
            source_port: 546,
            destination_port: 547,
            data,
        }
    }

    #[test]
    fn exact_multicast_udp_bytes_and_odd_payload_checksum() {
        let data = [0x12, 0x34, 0x0b];
        let value = sample(&data);
        let bytes = value.encode().unwrap();
        assert_eq!(&bytes[..8], &[0x60, 0, 0, 0, 0, 11, 17, 1]);
        assert_eq!(
            &bytes[40..],
            &[2, 34, 2, 35, 0, 11, 0xe0, 0xd7, 0x12, 0x34, 0x0b]
        );
        assert_eq!(decode(&bytes), Ok(value));
        for count in 0..bytes.len() {
            assert_eq!(decode(&bytes[..count]), Err(Error::Length));
        }
    }

    #[test]
    fn zero_sum_transmits_all_ones_and_zero_on_wire_is_rejected() {
        let value = sample(&[0xfe, 0x0d]);
        let mut bytes = value.encode().unwrap();
        assert_eq!(&bytes[46..48], &[0xff, 0xff]);
        assert_eq!(decode(&bytes), Ok(value));
        bytes[46..48].fill(0);
        assert_eq!(decode(&bytes), Err(Error::Checksum));
    }

    #[test]
    fn validates_lengths_addressing_and_transport_checksum() {
        let value = sample(&[1, 2, 3]);
        let original = value.encode().unwrap();
        let mut bytes = original.clone();
        bytes[45] = 8;
        assert_eq!(decode(&bytes), Err(Error::Length));
        bytes = original.clone();
        bytes[39] = 3;
        assert_eq!(decode(&bytes), Err(Error::Checksum));
        bytes = original.clone();
        bytes[6] = 44;
        assert_eq!(decode(&bytes), Err(Error::Unsupported));
        bytes = original;
        bytes[42..44].fill(0);
        assert_eq!(decode(&bytes), Err(Error::Header));
        assert_eq!(
            Datagram {
                source: value.destination,
                ..value
            }
            .encode(),
            Err(Error::InvalidAddress)
        );
        let full = [1; MAX_DATA];
        assert_eq!(decode(&sample(&full).encode().unwrap()).unwrap().data, full);
        assert_eq!(sample(&[0; MAX_DATA + 1]).encode(), Err(Error::Mtu));
    }
}
