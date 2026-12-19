//! Offline, single-question IN/A exchange. No recursive resolver or host I/O.
//! Selected uncompressed wire fields: https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1
use crate::{Error as NetworkError, Host, UdpBinding, UdpReport, UdpSend, run_udp};
use netlab_topology::Project;
use std::{collections::BTreeMap, net::Ipv4Addr, num::NonZeroU16};

const PORT: NonZeroU16 = NonZeroU16::new(53).unwrap();
const TYPE_CLASS: [u8; 4] = [0, 1, 0, 1];
const MAX_RECORDS: usize = 256;

/// ASCII hostname in canonical lower-case form without the root dot.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Name(String);

impl Name {
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.strip_suffix('.').unwrap_or(name);
        (name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            }))
        .then(|| Self(name.to_ascii_lowercase()))
    }

    fn wire(&self, out: &mut Vec<u8>) {
        for label in self.0.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub address: Ipv4Addr,
    pub ttl: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Zone(BTreeMap<Name, Record>);

impl Zone {
    /// Upsert a record. A full table may still update an existing name.
    pub fn put(&mut self, name: Name, record: Record) -> bool {
        if record.address.is_unspecified()
            || record.address.is_multicast()
            || record.address.is_broadcast()
            || (self.0.len() >= MAX_RECORDS && !self.0.contains_key(&name))
        {
            return false;
        }
        self.0.insert(name, record);
        true
    }

    pub fn remove(&mut self, name: &Name) -> Option<Record> {
        self.0.remove(name)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Address(Record),
    NxDomain,
    Timeout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NoLease,
    NoDnsOption,
    UnknownDnsServer,
    InvalidEndpoints,
    InvalidMessage,
    Network(NetworkError),
}

impl From<NetworkError> for Error {
    fn from(error: NetworkError) -> Self {
        Self::Network(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub outcome: Outcome,
    pub query: UdpReport,
    pub reply: Option<UdpReport>,
}

fn message(id: u16, flags: u16, question: &Name, record: Option<Record>) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [id, flags, 1, u16::from(record.is_some()), 0, 0] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    question.wire(&mut out);
    out.extend(TYPE_CLASS);
    if let Some(record) = record {
        question.wire(&mut out);
        out.extend(TYPE_CLASS);
        out.extend(record.ttl.to_be_bytes());
        out.extend([0, 4]);
        out.extend(record.address.octets());
    }
    out
}

fn read_reply(data: &[u8], id: u16, name: &Name) -> Option<Outcome> {
    let negative = message(id, 0x8403, name, None);
    if data == negative {
        return Some(Outcome::NxDomain);
    }
    let template = message(
        id,
        0x8400,
        name,
        Some(Record {
            address: Ipv4Addr::UNSPECIFIED,
            ttl: 0,
        }),
    );
    let ttl_offset = template.len() - 10;
    if data.len() != template.len()
        || data[..ttl_offset] != template[..ttl_offset]
        || data[ttl_offset + 4..ttl_offset + 6] != [0, 4]
    {
        return None;
    }
    Some(Outcome::Address(Record {
        address: Ipv4Addr::from(<[u8; 4]>::try_from(&data[ttl_offset + 6..]).ok()?),
        ttl: u32::from_be_bytes(data[ttl_offset..ttl_offset + 4].try_into().ok()?),
    }))
}

/// Query the chosen virtual server. Each leg runs the normal UDP probe;
/// its trace is local to that leg (not a single shared clock yet).
/// A disabled service has no UDP/53 binding and therefore never answers.
pub fn query(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    server: Host,
    zone: Option<&Zone>,
    name: &Name,
    id: u16,
) -> Result<Report, Error> {
    if client.host == server.port || !hosts.contains(&server) {
        return Err(Error::InvalidEndpoints);
    }
    let client_host = hosts
        .iter()
        .find(|h| h.port == client.host)
        .ok_or(Error::InvalidEndpoints)?;
    let response_address = server.address;
    let server = UdpBinding {
        host: server.port,
        port: PORT,
    };
    let bindings = [client, server];
    let enabled = if zone.is_some() {
        &bindings[..]
    } else {
        &bindings[..1]
    };
    let question = message(id, 0, name, None);
    let query = run_udp(
        project,
        hosts,
        enabled,
        UdpSend {
            from: client,
            destination: response_address,
            port: PORT,
            data: &question,
        },
    )?;
    let Some((received, zone)) = query.received.as_ref().zip(zone) else {
        return Ok(Report {
            outcome: Outcome::Timeout,
            query,
            reply: None,
        });
    };
    if received.to != server
        || received.from != (client_host.address, client.port)
        || received.data != question
    {
        return Err(Error::InvalidMessage);
    }
    let record = zone.0.get(name).copied();
    let body = message(
        id,
        if record.is_some() { 0x8400 } else { 0x8403 },
        name,
        record,
    );
    let reply = run_udp(
        project,
        hosts,
        enabled,
        UdpSend {
            from: server,
            destination: client_host.address,
            port: client.port,
            data: &body,
        },
    )?;
    let outcome = match &reply.received {
        Some(received) if received.to == client && received.from == (response_address, PORT) => {
            read_reply(&received.data, id, name).ok_or(Error::InvalidMessage)?
        }
        Some(_) => return Err(Error::InvalidMessage),
        None => Outcome::Timeout,
    };
    Ok(Report {
        outcome,
        query,
        reply: Some(reply),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};

    #[test]
    fn resolves_over_virtual_udp_and_distinguishes_nxdomain_from_timeout() {
        let (mut project, hosts) = crate::training_topology().unwrap();
        let client = UdpBinding {
            host: hosts[0].port,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let name = Name::parse("Arbuz.example.").unwrap();
        let record = Record {
            address: Ipv4Addr::new(192, 0, 2, 42),
            ttl: 60,
        };
        let mut zone = Zone::default();
        assert!(zone.put(name.clone(), record));
        let ask = |p: &Project, z: Option<&Zone>| {
            query(p, &hosts, client, hosts[1], z, &name, 7).unwrap()
        };
        let answer = ask(&project, Some(&zone));
        assert_eq!(answer.outcome, Outcome::Address(record));
        assert_eq!(answer, ask(&project, Some(&zone)));
        assert_eq!(answer.query.received.unwrap().to.port, PORT);
        assert_eq!(answer.reply.unwrap().received.unwrap().to, client);
        assert_eq!(zone.remove(&name), Some(record));
        assert_eq!(ask(&project, Some(&zone)).outcome, Outcome::NxDomain);
        let off = ask(&project, None);
        assert_eq!(off.outcome, Outcome::Timeout);
        assert!(off.reply.is_none());
        project.set_running_port(hosts[1].port, false).unwrap();
        let disconnected = ask(&project, Some(&zone));
        assert_eq!(disconnected.outcome, Outcome::Timeout);
        assert!(disconnected.query.trace.iter().any(|e| matches!(
            e.action,
            Action::Dropped {
                reason: Drop::DisabledPort,
                ..
            }
        )));
    }

    #[test]
    fn validates_names_and_requires_an_exact_reply_question() {
        let name = Name::parse("Lab-1.Example").unwrap();
        assert_eq!(name, Name::parse("lab-1.example.").unwrap());
        for malformed in ["", ".", "..", "a..b", "-foo", "a-", "a_1", "а", "https://a"] {
            assert!(Name::parse(malformed).is_none());
        }
        assert!(Name::parse(&"a".repeat(64)).is_none());
        let reply = message(3, 0x8403, &name, None);
        assert_eq!(read_reply(&reply, 3, &name), Some(Outcome::NxDomain));
        assert_eq!(read_reply(&reply, 4, &name), None);
        assert_eq!(
            read_reply(&reply, 3, &Name::parse("other.example").unwrap()),
            None
        );
        assert_eq!(read_reply(&reply[..reply.len() - 1], 3, &name), None);
    }
}
