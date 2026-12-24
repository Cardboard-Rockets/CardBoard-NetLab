use super::{Error, Message, read_address, usable_link_address};
use netlab_topology::ipv6::{Network, is_unicast};
use std::net::Ipv6Addr;

pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const RA_HEADER: usize = 16;
const LINK_OPTION: usize = 8;
const PREFIX_OPTION: usize = 32;

/// One Ethernet /64 Prefix Information option. Lifetimes are wire seconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixInformation {
    pub network: Network,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_seconds: u32,
    pub preferred_seconds: u32,
}

impl PrefixInformation {
    pub fn is_valid(self) -> bool {
        self.network.prefix() == 64
            && is_unicast(self.network.address())
            && !self.network.address().is_unicast_link_local()
            && self.preferred_seconds <= self.valid_seconds
    }
}

/// Bounded Ethernet Router Advertisement: at most one SLLA and one /64 PIO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouterAdvertisement {
    pub current_hop_limit: u8,
    pub managed: bool,
    pub other_configuration: bool,
    pub router_lifetime_seconds: u16,
    pub reachable_time_ms: u32,
    pub retransmit_timer_ms: u32,
    pub link_address: Option<[u8; 6]>,
    pub prefix: Option<PrefixInformation>,
}

impl RouterAdvertisement {
    pub(super) fn is_valid(self) -> bool {
        self.link_address.is_none_or(usable_link_address)
            && self.prefix.is_none_or(PrefixInformation::is_valid)
    }

    pub(super) fn body_len(self) -> usize {
        RA_HEADER
            + LINK_OPTION * usize::from(self.link_address.is_some())
            + PREFIX_OPTION * usize::from(self.prefix.is_some())
    }

    pub(super) fn write(self, body: &mut [u8]) {
        body[0] = 134;
        body[4] = self.current_hop_limit;
        body[5] = (u8::from(self.managed) << 7) | (u8::from(self.other_configuration) << 6);
        body[6..8].copy_from_slice(&self.router_lifetime_seconds.to_be_bytes());
        body[8..12].copy_from_slice(&self.reachable_time_ms.to_be_bytes());
        body[12..16].copy_from_slice(&self.retransmit_timer_ms.to_be_bytes());
        let mut options = &mut body[RA_HEADER..];
        if let Some(address) = self.link_address {
            options[..2].copy_from_slice(&[1, 1]);
            options[2..LINK_OPTION].copy_from_slice(&address);
            options = &mut options[LINK_OPTION..];
        }
        if let Some(prefix) = self.prefix {
            options[..3].copy_from_slice(&[3, 4, prefix.network.prefix()]);
            options[3] = (u8::from(prefix.on_link) << 7) | (u8::from(prefix.autonomous) << 6);
            options[4..8].copy_from_slice(&prefix.valid_seconds.to_be_bytes());
            options[8..12].copy_from_slice(&prefix.preferred_seconds.to_be_bytes());
            options[16..32].copy_from_slice(&prefix.network.address().octets());
        }
    }

    pub(super) fn read(body: &[u8]) -> Result<Self, Error> {
        if body.len() < RA_HEADER {
            return Err(Error::Length);
        }
        if body[5] & 0x3f != 0 {
            return Err(Error::Unsupported);
        }
        let mut result = Self {
            current_hop_limit: body[4],
            managed: body[5] & 0x80 != 0,
            other_configuration: body[5] & 0x40 != 0,
            router_lifetime_seconds: u16::from_be_bytes([body[6], body[7]]),
            reachable_time_ms: read_u32(&body[8..12]),
            retransmit_timer_ms: read_u32(&body[12..16]),
            link_address: None,
            prefix: None,
        };
        let mut options = &body[RA_HEADER..];
        while !options.is_empty() {
            let &[kind, count, ..] = options else {
                return Err(Error::Length);
            };
            let length = usize::from(count) * 8;
            if length == 0 || length > options.len() {
                return Err(Error::InvalidRouterDiscovery);
            }
            let option = &options[..length];
            match kind {
                1 if length == LINK_OPTION && result.link_address.is_none() => {
                    result.link_address = Some(option[2..8].try_into().expect("Ethernet option"));
                }
                3 if length == PREFIX_OPTION && result.prefix.is_none() => {
                    if option[2] != 64 || option[3] & 0x3f != 0 || option[12..16] != [0; 4] {
                        return Err(Error::InvalidRouterDiscovery);
                    }
                    result.prefix = Some(PrefixInformation {
                        network: Network::new(read_address(&option[16..32]), option[2])
                            .ok_or(Error::InvalidRouterDiscovery)?,
                        on_link: option[3] & 0x80 != 0,
                        autonomous: option[3] & 0x40 != 0,
                        valid_seconds: read_u32(&option[4..8]),
                        preferred_seconds: read_u32(&option[8..12]),
                    });
                }
                1 | 3 => return Err(Error::InvalidRouterDiscovery),
                _ => return Err(Error::Unsupported),
            }
            options = &options[length..];
        }
        Ok(result)
    }
}

pub(super) fn read_solicitation(body: &[u8]) -> Result<Message<'_>, Error> {
    if body[4..8] != [0; 4] {
        return Err(Error::InvalidRouterDiscovery);
    }
    let link_address = match body.len() {
        8 => None,
        16 if body[8..10] == [1, 1] => Some(body[10..16].try_into().expect("Ethernet option")),
        _ => return Err(Error::InvalidRouterDiscovery),
    };
    Ok(Message::RouterSolicitation { link_address })
}

fn read_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("fixed lifetime field width"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv6::{Packet, checksum, decode, multicast_link_address};

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    fn ip(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    fn ra() -> RouterAdvertisement {
        RouterAdvertisement {
            current_hop_limit: 64,
            managed: false,
            other_configuration: true,
            router_lifetime_seconds: 900,
            reachable_time_ms: 0,
            retransmit_timer_ms: 1000,
            link_address: Some(MAC),
            prefix: Some(PrefixInformation {
                network: Network::new(ip("2001:db8:20::"), 64).unwrap(),
                on_link: true,
                autonomous: true,
                valid_seconds: 1800,
                preferred_seconds: 600,
            }),
        }
    }

    fn packet(advertisement: RouterAdvertisement) -> Packet<'static> {
        Packet {
            source: ip("fe80::1"),
            destination: ALL_NODES,
            hop_limit: 255,
            message: Message::RouterAdvertisement(advertisement),
        }
    }

    #[test]
    fn router_solicitation_with_or_without_assigned_source() {
        let local = Packet {
            source: ip("fe80::5"),
            destination: ALL_ROUTERS,
            hop_limit: 255,
            message: Message::RouterSolicitation {
                link_address: Some(MAC),
            },
        };
        let bytes = local.encode().unwrap();
        assert_eq!(&bytes[40..42], &[133, 0]);
        assert_eq!(&bytes[48..56], &[1, 1, 2, 0, 0, 0, 0, 1]);
        assert_eq!(decode(&bytes), Ok(local));
        let unknown = Packet {
            source: Ipv6Addr::UNSPECIFIED,
            message: Message::RouterSolicitation { link_address: None },
            ..local
        };
        assert_eq!(decode(&unknown.encode().unwrap()), Ok(unknown));
        assert_eq!(
            Packet {
                source: Ipv6Addr::UNSPECIFIED,
                ..local
            }
            .encode(),
            Err(Error::InvalidRouterDiscovery)
        );
        assert_eq!(
            Packet {
                destination: ALL_NODES,
                ..local
            }
            .encode(),
            Err(Error::InvalidRouterDiscovery)
        );
        assert_eq!(
            multicast_link_address(ALL_ROUTERS),
            Some([0x33, 0x33, 0, 0, 0, 2])
        );
    }

    #[test]
    fn router_advertisement_carries_prefix_flags_lifetimes_and_zero_withdrawal() {
        let packet = packet(ra());
        let bytes = packet.encode().unwrap();
        assert_eq!(&bytes[44..48], &[64, 0x40, 0x03, 0x84]);
        assert_eq!(&bytes[56..64], &[1, 1, 2, 0, 0, 0, 0, 1]);
        assert_eq!(&bytes[64..68], &[3, 4, 64, 0xc0]);
        assert_eq!(&bytes[68..76], &[0, 0, 7, 8, 0, 0, 2, 88]);
        assert_eq!(decode(&bytes), Ok(packet));
        let withdrawal = Packet {
            message: Message::RouterAdvertisement(RouterAdvertisement {
                router_lifetime_seconds: 0,
                link_address: None,
                prefix: None,
                ..ra()
            }),
            destination: ip("fe80::33"),
            ..packet
        };
        assert_eq!(decode(&withdrawal.encode().unwrap()), Ok(withdrawal));
    }

    #[test]
    fn router_advertisement_rejects_bad_scope_and_prefix_lifetimes() {
        let valid = packet(ra());
        for malformed in [
            Packet {
                source: ip("2001:db8::1"),
                ..valid
            },
            Packet {
                destination: ALL_ROUTERS,
                ..valid
            },
            Packet {
                hop_limit: 254,
                ..valid
            },
        ] {
            assert_eq!(malformed.encode(), Err(Error::InvalidRouterDiscovery));
        }
        let prefix = ra().prefix.unwrap();
        for malformed in [
            PrefixInformation {
                network: Network::new(ip("fe80::"), 64).unwrap(),
                ..prefix
            },
            PrefixInformation {
                preferred_seconds: 1801,
                ..prefix
            },
        ] {
            assert_eq!(
                packet(RouterAdvertisement {
                    prefix: Some(malformed),
                    ..ra()
                })
                .encode(),
                Err(Error::InvalidRouterDiscovery)
            );
        }
    }

    #[test]
    fn malformed_router_options_rejected_even_with_a_valid_checksum() {
        let packet = packet(ra());
        for (index, value) in [(65, 0), (65, 5), (66, 63), (95, 1)] {
            let mut raw = packet.encode().unwrap();
            raw[index] = value;
            raw[42..44].fill(0);
            let sum = checksum(packet.source, packet.destination, &raw[40..]);
            raw[42..44].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(decode(&raw), Err(Error::InvalidRouterDiscovery));
        }
    }
}
