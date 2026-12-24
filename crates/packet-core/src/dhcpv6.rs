//! A bounded DHCPv6 payload subset for the offline lab (RFC 9915 and RFC 3646).
//! This models one Ethernet DUID and one non-temporary address per association.
//! Encoding/decoding has no socket or host networking access.
use std::net::Ipv6Addr;

mod leases;
pub use leases::{ClientBinding, Lease, LeaseBook, LeaseError, Offer};

const MAX_PAYLOAD: usize = 1232; // IPv6 minimum MTU less IPv6 and UDP headers
const MAX_REQUESTS: usize = 16;
const MAX_DNS_ADDRESSES: usize = 4;
const MAX_STATUS_TEXT: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Solicit = 1,
    Advertise = 2,
    Request = 3,
    Renew = 5,
    Reply = 7,
    InformationRequest = 11,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EthernetDuid(pub [u8; 6]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseAddress {
    pub address: Ipv6Addr,
    pub preferred: u32,
    pub valid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub code: u16,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Association {
    pub id: u32,
    pub renew: u32,
    pub rebind: u32,
    pub address: Option<LeaseAddress>,
    pub status: Option<Status>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Options {
    pub client: Option<EthernetDuid>,
    pub server: Option<EthernetDuid>,
    pub elapsed: Option<u16>,
    pub association: Option<Association>,
    pub requested: Vec<u16>,
    pub dns: Vec<Ipv6Addr>,
    pub status: Option<Status>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    pub kind: Kind,
    pub transaction: [u8; 3],
    pub options: Options,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Unsupported,
    DuplicateOption,
    InvalidValue,
}

fn ipv6_address(value: Ipv6Addr) -> bool {
    netlab_topology::ipv6::is_unicast(value)
}

fn u16be(bytes: &[u8]) -> u16 {
    u16::from_be_bytes(bytes.try_into().expect("checked field size"))
}

fn u32be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("checked field size"))
}

fn duid(bytes: &[u8]) -> Result<EthernetDuid, Error> {
    let [0, 3, 0, 1, mac @ ..] = bytes else {
        return Err(Error::Unsupported);
    };
    let mac: [u8; 6] = mac.try_into().map_err(|_| Error::Length)?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return Err(Error::InvalidValue);
    }
    Ok(EthernetDuid(mac))
}

fn status(bytes: &[u8]) -> Result<Status, Error> {
    let Some((code, text)) = bytes.split_at_checked(2) else {
        return Err(Error::Length);
    };
    if text.len() > MAX_STATUS_TEXT {
        return Err(Error::Length);
    }
    let text = std::str::from_utf8(text).map_err(|_| Error::InvalidValue)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidValue);
    }
    Ok(Status {
        code: u16be(code),
        message: text.to_owned(),
    })
}

fn visit(
    mut data: &[u8],
    mut option: impl FnMut(u16, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    while !data.is_empty() {
        let (header, rest) = data.split_at_checked(4).ok_or(Error::Length)?;
        let (body, remaining) = rest
            .split_at_checked(usize::from(u16be(&header[2..])))
            .ok_or(Error::Length)?;
        option(u16be(&header[..2]), body)?;
        data = remaining;
    }
    Ok(())
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::DuplicateOption);
    }
    *slot = Some(value);
    Ok(())
}

fn ia(bytes: &[u8]) -> Result<Association, Error> {
    let (header, children) = bytes.split_at_checked(12).ok_or(Error::Length)?;
    let mut assoc = Association {
        id: u32be(&header[..4]),
        renew: u32be(&header[4..8]),
        rebind: u32be(&header[8..]),
        address: None,
        status: None,
    };
    if assoc.rebind != 0 && assoc.renew > assoc.rebind {
        return Err(Error::InvalidValue);
    }
    visit(children, |code, bytes| match code {
        5 if bytes.len() == 24 => {
            let address =
                Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16]).expect("checked IAADDR size"));
            let preferred = u32be(&bytes[16..20]);
            let valid = u32be(&bytes[20..]);
            if !ipv6_address(address) || address.is_unicast_link_local() || preferred > valid {
                return Err(Error::InvalidValue);
            }
            set(
                &mut assoc.address,
                LeaseAddress {
                    address,
                    preferred,
                    valid,
                },
            )
        }
        5 => Err(Error::Length),
        13 => set(&mut assoc.status, status(bytes)?),
        _ => Err(Error::Unsupported),
    })?;
    Ok(assoc)
}

impl Message {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if !(4..=MAX_PAYLOAD).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        let kind = match bytes[0] {
            1 => Kind::Solicit,
            2 => Kind::Advertise,
            3 => Kind::Request,
            5 => Kind::Renew,
            7 => Kind::Reply,
            11 => Kind::InformationRequest,
            _ => return Err(Error::Unsupported),
        };
        let mut options = Options::default();
        visit(&bytes[4..], |code, body| match code {
            1 => set(&mut options.client, duid(body)?),
            2 => set(&mut options.server, duid(body)?),
            3 => set(&mut options.association, ia(body)?),
            6 => {
                if !options.requested.is_empty() {
                    return Err(Error::DuplicateOption);
                }
                if body.is_empty() || body.len() % 2 != 0 || body.len() > MAX_REQUESTS * 2 {
                    return Err(Error::Length);
                }
                for chunk in body.as_chunks::<2>().0 {
                    let value = u16be(chunk);
                    if value == 0 || options.requested.contains(&value) {
                        return Err(Error::InvalidValue);
                    }
                    options.requested.push(value);
                }
                Ok(())
            }
            8 if body.len() == 2 => set(&mut options.elapsed, u16be(body)),
            8 => Err(Error::Length),
            13 => set(&mut options.status, status(body)?),
            23 => {
                if !options.dns.is_empty() {
                    return Err(Error::DuplicateOption);
                }
                if body.is_empty() || body.len() % 16 != 0 || body.len() > MAX_DNS_ADDRESSES * 16 {
                    return Err(Error::Length);
                }
                for chunk in body.as_chunks::<16>().0 {
                    let address = Ipv6Addr::from(*chunk);
                    if !ipv6_address(address) {
                        return Err(Error::InvalidValue);
                    }
                    options.dns.push(address);
                }
                Ok(())
            }
            _ => Err(Error::Unsupported),
        })?;
        let roles = match kind {
            Kind::Solicit => {
                options.client.is_some()
                    && options.server.is_none()
                    && options.association.is_some()
            }
            Kind::Advertise => {
                options.client.is_some()
                    && options.server.is_some()
                    && options.association.is_some()
            }
            Kind::Request => {
                options.client.is_some()
                    && options.server.is_some()
                    && options.association.is_some()
            }
            Kind::Renew => {
                options.client.is_some()
                    && options.server.is_some()
                    && options
                        .association
                        .as_ref()
                        .is_some_and(|ia| ia.address.is_some())
            }
            Kind::Reply => {
                options.server.is_some()
                    && (options.association.is_none() || options.client.is_some())
            }
            Kind::InformationRequest => {
                options.server.is_none()
                    && options.association.is_none()
                    && !options.requested.is_empty()
            }
        };
        let originated_by_client = matches!(
            kind,
            Kind::Solicit | Kind::Request | Kind::Renew | Kind::InformationRequest
        );
        if !roles
            || originated_by_client != options.elapsed.is_some()
            || (originated_by_client && (!options.dns.is_empty() || options.status.is_some()))
            || (!originated_by_client && !options.requested.is_empty())
        {
            return Err(Error::InvalidValue);
        }
        Ok(Self {
            kind,
            transaction: bytes[1..4].try_into().expect("checked header"),
            options,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let o = &self.options;
        if o.requested.len() > MAX_REQUESTS || o.dns.len() > MAX_DNS_ADDRESSES {
            return Err(Error::Length);
        }
        let mut data = vec![self.kind as u8];
        data.extend_from_slice(&self.transaction);
        for (code, duid) in [(1, o.client), (2, o.server)] {
            if let Some(EthernetDuid(mac)) = duid {
                let mut value = [0, 3, 0, 1, 0, 0, 0, 0, 0, 0];
                value[4..].copy_from_slice(&mac);
                emit(&mut data, code, &value)?;
            }
        }
        if let Some(assoc) = &o.association {
            let mut value = Vec::new();
            for number in [assoc.id, assoc.renew, assoc.rebind] {
                value.extend_from_slice(&number.to_be_bytes());
            }
            if let Some(address) = assoc.address {
                let mut record = address.address.octets().to_vec();
                record.extend_from_slice(&address.preferred.to_be_bytes());
                record.extend_from_slice(&address.valid.to_be_bytes());
                emit(&mut value, 5, &record)?;
            }
            if let Some(status) = &assoc.status {
                emit_status(&mut value, status)?;
            }
            emit(&mut data, 3, &value)?;
        }
        if !o.requested.is_empty() {
            let requests: Vec<_> = o
                .requested
                .iter()
                .flat_map(|code| code.to_be_bytes())
                .collect();
            emit(&mut data, 6, &requests)?;
        }
        if let Some(elapsed) = o.elapsed {
            emit(&mut data, 8, &elapsed.to_be_bytes())?;
        }
        if let Some(status) = &o.status {
            emit_status(&mut data, status)?;
        }
        if !o.dns.is_empty() {
            let dns: Vec<_> = o.dns.iter().flat_map(|addr| addr.octets()).collect();
            emit(&mut data, 23, &dns)?;
        }
        Self::decode(&data)?;
        Ok(data)
    }
}

fn emit(out: &mut Vec<u8>, code: u16, bytes: &[u8]) -> Result<(), Error> {
    let length = u16::try_from(bytes.len()).map_err(|_| Error::Length)?;
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn emit_status(out: &mut Vec<u8>, status: &Status) -> Result<(), Error> {
    if status.message.len() > MAX_STATUS_TEXT {
        return Err(Error::Length);
    }
    let mut value = status.code.to_be_bytes().to_vec();
    value.extend_from_slice(status.message.as_bytes());
    emit(out, 13, &value)
}

#[cfg(test)]
mod tests {
    use super::*;
    const INFO: [u8; 18] = [
        11, 0xa2, 0x0b, 0x9c, 0, 6, 0, 4, 0, 23, 0, 83, 0, 8, 0, 2, 0, 0,
    ];

    #[test]
    fn stateless_information_request_uses_exact_wire_bytes() {
        let outbound = Message {
            kind: Kind::InformationRequest,
            transaction: [0xa2, 0x0b, 0x9c],
            options: Options {
                requested: vec![23, 83],
                elapsed: Some(0),
                ..Options::default()
            },
        };
        assert_eq!(outbound.encode(), Ok(INFO.to_vec()));
        assert_eq!(Message::decode(&INFO), Ok(outbound));
        for length in 0..INFO.len() {
            assert!(Message::decode(&INFO[..length]).is_err());
        }
        let mut repeated = INFO.to_vec();
        repeated.extend_from_slice(&INFO[12..]);
        assert_eq!(Message::decode(&repeated), Err(Error::DuplicateOption));
    }

    #[test]
    fn renew_uses_type_five_and_a_bound_client_server_and_address() {
        let renew = Message {
            kind: Kind::Renew,
            transaction: [9, 8, 7],
            options: Options {
                client: Some(EthernetDuid([2, 0, 0, 0, 0, 1])),
                server: Some(EthernetDuid([2, 0, 0, 0, 0, 2])),
                elapsed: Some(0),
                association: Some(Association {
                    id: 8,
                    renew: 0,
                    rebind: 0,
                    status: None,
                    address: Some(LeaseAddress {
                        address: "2001:db8::11".parse().unwrap(),
                        preferred: 0,
                        valid: 0,
                    }),
                }),
                ..Options::default()
            },
        };
        let bytes = renew.encode().unwrap();
        assert_eq!(&bytes[..4], &[5, 9, 8, 7]);
        assert_eq!(&bytes[76..], &[0, 8, 0, 2, 0, 0]);
        assert_eq!(Message::decode(&bytes), Ok(renew.clone()));
        for end in 0..bytes.len() {
            assert!(Message::decode(&bytes[..end]).is_err(), "prefix {end}");
        }
        let mut no_server = renew.clone();
        no_server.options.server = None;
        assert_eq!(no_server.encode(), Err(Error::InvalidValue));
        let mut no_client = renew.clone();
        no_client.options.client = None;
        assert_eq!(no_client.encode(), Err(Error::InvalidValue));
        let mut no_address = renew;
        no_address.options.association.as_mut().unwrap().address = None;
        assert_eq!(no_address.encode(), Err(Error::InvalidValue));
    }

    #[test]
    fn stateful_reply_encodes_nested_lease_and_dns() {
        let mut reply = Message {
            kind: Kind::Reply,
            transaction: [1, 2, 3],
            options: Options {
                client: Some(EthernetDuid([2, 0, 0, 0, 0, 1])),
                server: Some(EthernetDuid([2, 0, 0, 0, 0, 2])),
                association: Some(Association {
                    id: 8,
                    renew: 30,
                    rebind: 48,
                    status: None,
                    address: Some(LeaseAddress {
                        address: "2001:db8::11".parse().unwrap(),
                        preferred: 60,
                        valid: 90,
                    }),
                }),
                dns: vec!["2001:db8::53".parse().unwrap()],
                ..Options::default()
            },
        };
        let encoded = reply.encode().unwrap();
        assert_eq!(&encoded[..8], &[7, 1, 2, 3, 0, 1, 0, 10]);
        assert_eq!(
            &encoded[32..52],
            &[
                0, 3, 0, 40, 0, 0, 0, 8, 0, 0, 0, 30, 0, 0, 0, 48, 0, 5, 0, 24
            ]
        );
        assert_eq!(&encoded[68..80], &[0, 0, 0, 60, 0, 0, 0, 90, 0, 23, 0, 16]);
        assert_eq!(Message::decode(&encoded), Ok(reply.clone()));
        reply
            .options
            .association
            .as_mut()
            .unwrap()
            .address
            .as_mut()
            .unwrap()
            .preferred = 91;
        assert_eq!(reply.encode(), Err(Error::InvalidValue));
        let mut damaged = encoded.clone();
        damaged[51] = 25;
        assert_eq!(Message::decode(&damaged), Err(Error::Length));
        let mut wrong_nesting = encoded;
        wrong_nesting[49] = 6;
        assert_eq!(Message::decode(&wrong_nesting), Err(Error::Unsupported));
    }
}
