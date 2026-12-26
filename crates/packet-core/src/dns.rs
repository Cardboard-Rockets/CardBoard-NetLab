//! Offline, single-question virtual IN DNS exchanges. No host I/O.
//! Selected wire fields: https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1
use crate::{
    Drop, Error as NetworkError, Host, Lab, LeaseNetwork, Probe, UdpBinding, UdpReport, UdpSend,
    nat::{Flow, Socket, Transport},
    start_leased_probe, wire,
};
pub use netlab_topology::dns::{AliasRecord, ExtraData, ExtraKind, RecordV6};

pub mod cache;
mod extra;
pub use extra::{ExtraAnswer, ExtraOutcome, ExtraReport, query_extra_project};
pub use netlab_topology::{DnsName as Name, DnsRecord as Record, DnsZone as Zone};
use netlab_topology::{
    Project,
    dns::{MAX_AAAA_PER_NAME, MAX_ALIAS_HOPS, MAX_RR_TTL},
};
use std::{
    borrow::Cow,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
};

const PORT: NonZeroU16 = NonZeroU16::new(53).unwrap();
const TYPE_CLASS: [u8; 4] = [0, 1, 0, 1];
const CNAME_CLASS: [u8; 4] = [0, 5, 0, 1];
const AAAA_CLASS: [u8; 4] = [0, 28, 0, 1];
const DNS_LIMIT: usize = 512;

#[derive(Clone, Copy)]
enum QuestionType {
    A,
    Aaaa,
    Cname,
    Extra(ExtraKind),
}

fn header(id: u16, flags: u16, question: &Name, qtype: [u8; 4], answers: u16) -> Vec<u8> {
    let mut out = Vec::new();
    for word in [id, flags, 1, answers, 0, 0] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    write_name(question, &mut out);
    out.extend(qtype);
    out
}

fn write_name(name: &Name, out: &mut Vec<u8>) {
    for label in name.as_str().split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome<T = Record> {
    Address(T),
    NoData,
    NxDomain,
    Timeout,
    Truncated,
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
pub struct ExchangeReport<O> {
    pub outcome: O,
    /// Minimum TTL of all records required for a validated positive answer.
    /// No value is supplied for negative, lost, or truncated replies.
    pub cache_ttl: Option<u32>,
    pub query: UdpReport,
    pub reply: Option<UdpReport>,
}

pub type Report<T = Record> = ExchangeReport<Outcome<T>>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CnameOutcome {
    Alias(AliasRecord),
    NoData,
    NxDomain,
    Timeout,
    Truncated,
}

pub type CnameReport = ExchangeReport<CnameOutcome>;

fn message(id: u16, flags: u16, question: &Name, record: Option<Record>) -> Vec<u8> {
    let mut out = header(id, flags, question, TYPE_CLASS, u16::from(record.is_some()));
    if let Some(record) = record {
        write_name(question, &mut out);
        out.extend(TYPE_CLASS);
        out.extend(record.ttl.to_be_bytes());
        out.extend([0, 4]);
        out.extend(record.address.octets());
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
struct Decoded<O> {
    outcome: O,
    cache_ttl: Option<u32>,
}

impl<O> Decoded<O> {
    fn without_ttl(outcome: O) -> Self {
        Self {
            outcome,
            cache_ttl: None,
        }
    }

    fn positive(outcome: O, cache_ttl: Option<u32>) -> Self {
        Self { outcome, cache_ttl }
    }
}

fn read_reply(data: &[u8], id: u16, name: &Name) -> Option<Decoded<Outcome>> {
    if data == header(id, 0x8600, name, TYPE_CLASS, 0) {
        return Some(Decoded::without_ttl(Outcome::Truncated));
    }
    let negative = message(id, 0x8403, name, None);
    if data == negative {
        return Some(Decoded::without_ttl(Outcome::NxDomain));
    }
    if data == message(id, 0x8400, name, None) {
        return Some(Decoded::without_ttl(Outcome::NoData));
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
    let (record, alias_ttl) = if data.len() == template.len()
        && data[..ttl_offset] == template[..ttl_offset]
        && data[ttl_offset + 4..ttl_offset + 6] == [0, 4]
    {
        (
            Record {
                address: Ipv4Addr::from(<[u8; 4]>::try_from(&data[ttl_offset + 6..]).ok()?),
                ttl: u32::from_be_bytes(data[ttl_offset..ttl_offset + 4].try_into().ok()?),
            },
            None,
        )
    } else {
        let chain = read_address_chain(data, id, name, TYPE_CLASS)?;
        match (chain.count, chain.nonexistent) {
            (0, true) if chain.rest.is_empty() => {
                return Some(Decoded::without_ttl(Outcome::NxDomain));
            }
            (0, false) if chain.rest.is_empty() => {
                return Some(Decoded::without_ttl(Outcome::NoData));
            }
            (1, false) => {
                let rr = read_record(chain.rest, name, &chain.final_name)?;
                if rr.kind != TYPE_CLASS || !rr.rest.is_empty() {
                    return None;
                }
                let address = Ipv4Addr::from(<[u8; 4]>::try_from(rr.data).ok()?);
                (
                    Record {
                        address,
                        ttl: rr.ttl,
                    },
                    Some(chain.min_ttl),
                )
            }
            _ => return None,
        }
    };
    // Preserve legacy A result TTLs; an out-of-range value is never cached.
    let ttl = (record.ttl <= MAX_RR_TTL).then(|| record.ttl.min(alias_ttl.unwrap_or(MAX_RR_TTL)));
    Some(Decoded::positive(Outcome::Address(record), ttl))
}

/// Use only the DNS zone configured on the requested virtual Server.
pub fn query_project(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    destination: Ipv4Addr,
    name: &Name,
    id: u16,
) -> Result<Report, Error> {
    exchange_project(
        project,
        NetworkView {
            hosts,
            network: LeaseNetwork::default(),
        },
        client,
        destination,
        Question {
            name,
            id,
            kind: QuestionType::A,
        },
    )?
    .decode(Outcome::Timeout, |data| read_reply(data, id, name))
}

pub(super) fn query_leased_project(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    destination: Ipv4Addr,
    name: &Name,
    id: u16,
    network: LeaseNetwork,
) -> Result<Report, Error> {
    exchange_project(
        project,
        NetworkView { hosts, network },
        client,
        destination,
        Question {
            name,
            id,
            kind: QuestionType::A,
        },
    )?
    .decode(Outcome::Timeout, |data| read_reply(data, id, name))
}

/// Query AAAA at the chosen virtual server over IPv4 UDP, without a host resolver.
pub fn query_ipv6_project(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    destination: Ipv4Addr,
    name: &Name,
    id: u16,
) -> Result<Report<Vec<RecordV6>>, Error> {
    exchange_project(
        project,
        NetworkView {
            hosts,
            network: LeaseNetwork::default(),
        },
        client,
        destination,
        Question {
            name,
            id,
            kind: QuestionType::Aaaa,
        },
    )?
    .decode(Outcome::Timeout, |data| read_aaaa_reply(data, id, name))
}

/// Ask for the alias record itself. The target is not queried on a CNAME question.
pub fn query_cname_project(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    destination: Ipv4Addr,
    name: &Name,
    id: u16,
) -> Result<CnameReport, Error> {
    exchange_project(
        project,
        NetworkView {
            hosts,
            network: LeaseNetwork::default(),
        },
        client,
        destination,
        Question {
            name,
            id,
            kind: QuestionType::Cname,
        },
    )?
    .decode(CnameOutcome::Timeout, |data| {
        let outcome = read_cname_reply(data, id, name)?;
        let ttl = match &outcome {
            CnameOutcome::Alias(record) => Some(record.ttl),
            _ => None,
        };
        Some(Decoded {
            outcome,
            cache_ttl: ttl,
        })
    })
}

fn active_zone(project: &Project, server: Host) -> Option<&Zone> {
    project
        .dns_config(server.port.node, false)
        .filter(|config| config.enabled)
        .map(|config| &config.zone)
}

/// Provenance of the one DNS question, updated only by a translation that
/// actually forwards the expected UDP datagram to its selected virtual server.
pub(crate) struct QuestionPath {
    source: Socket,
    destination: Socket,
}

impl QuestionPath {
    pub(crate) fn translated(&mut self, flow: Flow, alias: Socket) {
        if flow.transport == Transport::Udp
            && self.source == flow.local
            && self.destination == flow.remote
        {
            self.source = alias;
        }
    }
}

fn collect_leg(lab: &mut Lab<'_>) -> UdpReport {
    while lab.step() {}
    UdpReport {
        nat_hits: std::mem::take(&mut lab.nat_hits),
        received: lab.datagram.take(),
        ports: std::mem::take(&mut lab.counters),
        trace: std::mem::take(&mut lab.trace),
        trace_truncated: lab.trace_omitted != 0,
        trace_omitted: std::mem::take(&mut lab.trace_omitted),
    }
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
    exchange(
        project,
        hosts,
        client,
        server,
        zone,
        Question {
            name,
            id,
            kind: QuestionType::A,
        },
    )?
    .decode(Outcome::Timeout, |data| read_reply(data, id, name))
}

struct Question<'a> {
    name: &'a Name,
    id: u16,
    kind: QuestionType,
}

struct WireReport {
    query: UdpReport,
    reply: Option<UdpReport>,
}

impl WireReport {
    fn decode<O>(
        self,
        timeout: O,
        read: impl FnOnce(&[u8]) -> Option<Decoded<O>>,
    ) -> Result<ExchangeReport<O>, Error> {
        let decoded = match self.reply.as_ref().and_then(|leg| leg.received.as_ref()) {
            Some(data) => read(&data.data).ok_or(Error::InvalidMessage)?,
            None => Decoded::without_ttl(timeout),
        };
        Ok(ExchangeReport {
            outcome: decoded.outcome,
            cache_ttl: decoded.cache_ttl,
            query: self.query,
            reply: self.reply,
        })
    }
}

struct NetworkView<'a> {
    hosts: &'a [Host],
    network: LeaseNetwork,
}

fn exchange(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    server: Host,
    zone: Option<&Zone>,
    question: Question<'_>,
) -> Result<WireReport, Error> {
    if client.host == server.port || !hosts.contains(&server) {
        return Err(Error::InvalidEndpoints);
    }
    exchange_on_network(
        project,
        NetworkView {
            hosts,
            network: LeaseNetwork::default(),
        },
        client,
        server.address,
        zone.map(|zone| vec![(server, zone)]).unwrap_or_default(),
        question,
    )
}

// Bind all actual enabled DNS endpoints, then let wire delivery determine
// which one received the query. A disconnected duplicate is never chosen
// merely because it was created first; absent/unbound hosts simply time out.
fn exchange_project(
    project: &Project,
    view: NetworkView<'_>,
    client: UdpBinding,
    destination: Ipv4Addr,
    question: Question<'_>,
) -> Result<WireReport, Error> {
    let servers = view
        .hosts
        .iter()
        .copied()
        .filter(|server| server.port != client.host)
        .filter_map(|server| active_zone(project, server).map(|zone| (server, zone)))
        .collect();
    exchange_on_network(project, view, client, destination, servers, question)
}

fn exchange_on_network(
    project: &Project,
    NetworkView { hosts, network }: NetworkView<'_>,
    client: UdpBinding,
    response_address: Ipv4Addr,
    servers: Vec<(Host, &Zone)>,
    Question { name, id, kind }: Question<'_>,
) -> Result<WireReport, Error> {
    let client_host = hosts
        .iter()
        .find(|h| h.port == client.host)
        .ok_or(Error::InvalidEndpoints)?;
    let bindings = std::iter::once(client).chain(servers.iter().map(|(server, _)| UdpBinding {
        host: server.port,
        port: PORT,
    }));
    let qtype = match kind {
        QuestionType::A => TYPE_CLASS,
        QuestionType::Aaaa => AAAA_CLASS,
        QuestionType::Cname => CNAME_CLASS,
        QuestionType::Extra(kind) => extra::type_class(kind),
    };
    let question = header(id, 0, name, qtype, 0);
    let mut lab = start_leased_probe(
        Cow::Borrowed(project),
        hosts,
        client.host,
        response_address,
        Probe::Udp {
            send: UdpSend {
                from: client,
                destination: response_address,
                port: PORT,
                data: &question,
            },
            bindings: bindings.collect(),
        },
        network,
    )?;
    lab.dns_expected = Some(QuestionPath {
        source: Socket {
            address: client_host.address,
            port: client.port,
        },
        destination: Socket {
            address: response_address,
            port: PORT,
        },
    });
    let query = collect_leg(&mut lab);
    let Some(received) = query.received.as_ref() else {
        return Ok(WireReport { query, reply: None });
    };
    let Some((server, zone)) = servers
        .iter()
        .find(|(host, _)| host.port == received.to.host)
        .copied()
    else {
        return Err(Error::InvalidMessage);
    };
    let responder = UdpBinding {
        host: server.port,
        port: PORT,
    };
    let expected = lab.dns_expected.take().ok_or(Error::InvalidMessage)?.source;
    if received.to != responder
        || received.from != (expected.address, expected.port)
        || received.data != question
    {
        return Err(Error::InvalidMessage);
    }

    let flags = if zone.contains_name(name) {
        0x8400
    } else {
        0x8403
    };
    let body = match kind {
        QuestionType::A => address_chain(id, name, zone, false)
            .unwrap_or_else(|| message(id, flags, name, zone.get(name))),
        QuestionType::Aaaa => address_chain(id, name, zone, true)
            .unwrap_or_else(|| aaaa_reply(id, flags, name, zone.ipv6(name))),
        QuestionType::Cname => cname_reply(id, flags, name, zone.alias(name)),
        QuestionType::Extra(kind) => extra::answer(id, flags, name, kind, zone.extra(name, kind)),
    };
    let destination = received.from.0;
    lab.source = responder.host;
    lab.destination = destination;
    lab.probe = Probe::Udp {
        send: UdpSend {
            from: responder,
            destination,
            port: received.from.1,
            data: &body,
        },
        bindings: [client, responder].into_iter().collect(),
    };
    lab.complete = false;
    lab.arp_attempts = 0;
    lab.arp_completed = false;
    lab.udp_rejected = false;
    if body.len() > wire::MAX_TRANSPORT_DATA {
        lab.frame_drop(responder.host, Drop::MtuExceeded);
        lab.complete = true;
    } else if lab.budget == 0 {
        lab.settle(true);
    } else if let Some(hop) = lab.host_next_hop(&server, destination) {
        lab.first_hop = hop;
        lab.resolve_neighbor();
        lab.settle(false);
    } else {
        lab.drop(responder.host, Drop::OffSubnet);
        lab.complete = true;
    }
    let reply = collect_leg(&mut lab);
    if reply
        .received
        .as_ref()
        .is_some_and(|received| received.to != client || received.from != (response_address, PORT))
    {
        return Err(Error::InvalidMessage);
    }
    Ok(WireReport {
        query,
        reply: Some(reply),
    })
}

fn write_rr(
    out: &mut Vec<u8>,
    original: &Name,
    owner: &Name,
    kind: [u8; 4],
    ttl: u32,
    payload: &[u8],
) {
    if original == owner {
        out.extend([0xc0, 0x0c]);
    } else {
        write_name(owner, out);
    }
    out.extend(kind);
    out.extend(ttl.to_be_bytes());
    out.extend((payload.len() as u16).to_be_bytes());
    out.extend(payload);
}

/// Follow aliases only in the selected server's data. The CNAME records and
/// terminal addresses are delivered together in one DNS response.
fn address_chain(id: u16, name: &Name, zone: &Zone, v6: bool) -> Option<Vec<u8>> {
    zone.alias(name)?;
    let qtype = if v6 { AAAA_CLASS } else { TYPE_CLASS };
    let mut data = header(id, 0x8400, name, qtype, 0);
    let mut owner = name;
    let mut count = 0u16;
    for _ in 0..MAX_ALIAS_HOPS {
        let Some(record) = zone.alias(owner) else {
            break;
        };
        let mut target = Vec::new();
        write_name(&record.target, &mut target);
        write_rr(&mut data, name, owner, CNAME_CLASS, record.ttl, &target);
        owner = &record.target;
        count += 1;
    }
    if v6 {
        if let Some(set) = zone.ipv6(owner) {
            for address in set.addresses() {
                write_rr(&mut data, name, owner, qtype, set.ttl(), &address.octets());
                count += 1;
            }
        }
    } else if let Some(record) = zone.get(owner) {
        write_rr(
            &mut data,
            name,
            owner,
            qtype,
            record.ttl,
            &record.address.octets(),
        );
        count += 1;
    }
    if data.len() > DNS_LIMIT {
        return Some(header(id, 0x8600, name, qtype, 0));
    }
    if !zone.contains_name(owner) {
        data[3] = 3;
    }
    data[6..8].copy_from_slice(&count.to_be_bytes());
    Some(data)
}

struct ResourceRecord<'a> {
    kind: [u8; 4],
    ttl: u32,
    data: &'a [u8],
    rest: &'a [u8],
}

fn read_record<'a>(
    bytes: &'a [u8],
    original: &Name,
    expected: &Name,
) -> Option<ResourceRecord<'a>> {
    let fields = if let Some(fields) = bytes.strip_prefix(&[0xc0, 0x0c]) {
        if original != expected {
            return None;
        }
        fields
    } else {
        let (owner, fields) = read_literal_name(bytes)?;
        if owner != *expected {
            return None;
        }
        fields
    };
    let (meta, data) = fields.split_at_checked(10)?;
    let kind = meta[..4].try_into().ok()?;
    let ttl = u32::from_be_bytes(meta[4..8].try_into().ok()?);
    let len = usize::from(u16::from_be_bytes(meta[8..10].try_into().ok()?));
    let (data, rest) = data.split_at_checked(len)?;
    Some(ResourceRecord {
        kind,
        ttl,
        data,
        rest,
    })
}

fn parse_alias(rr: &ResourceRecord<'_>) -> Option<AliasRecord> {
    if rr.kind != CNAME_CLASS || rr.ttl > MAX_RR_TTL {
        return None;
    }
    let (target, leftover) = read_literal_name(rr.data)?;
    leftover.is_empty().then_some(AliasRecord {
        target,
        ttl: rr.ttl,
    })
}

struct Chain<'a> {
    final_name: Name,
    min_ttl: u32,
    nonexistent: bool,
    count: usize,
    rest: &'a [u8],
}

fn read_address_chain<'a>(
    data: &'a [u8],
    id: u16,
    name: &Name,
    qtype: [u8; 4],
) -> Option<Chain<'a>> {
    if data.len() > DNS_LIMIT {
        return None;
    }
    let count = u16::from_be_bytes(data.get(6..8)?.try_into().ok()?);
    let nonexistent = data.get(3) == Some(&3);
    let mut remaining = usize::from(count);
    if !(1..=MAX_ALIAS_HOPS + MAX_AAAA_PER_NAME).contains(&remaining) {
        return None;
    }
    let mut bytes = data.strip_prefix(
        header(
            id,
            if nonexistent { 0x8403 } else { 0x8400 },
            name,
            qtype,
            count,
        )
        .as_slice(),
    )?;
    let mut chain = vec![name.clone()];
    let mut min_ttl = MAX_RR_TTL;
    while remaining > 0 {
        let owner = chain.last()?;
        let rr = read_record(bytes, name, owner)?;
        if rr.kind != CNAME_CLASS {
            break;
        }
        let AliasRecord { target, ttl } = parse_alias(&rr)?;
        min_ttl = min_ttl.min(ttl);
        if chain.len() > MAX_ALIAS_HOPS || chain.contains(&target) {
            return None;
        }
        chain.push(target);
        remaining -= 1;
        bytes = rr.rest;
    }
    if chain.len() == 1 {
        return None;
    }
    Some(Chain {
        final_name: chain.pop()?,
        min_ttl,
        nonexistent,
        count: remaining,
        rest: bytes,
    })
}

fn cname_reply(id: u16, flags: u16, name: &Name, record: Option<&AliasRecord>) -> Vec<u8> {
    let mut data = header(id, flags, name, CNAME_CLASS, u16::from(record.is_some()));
    if let Some(record) = record {
        let mut target = Vec::new();
        write_name(&record.target, &mut target);
        // Only the owner may use the known question pointer. The target is
        // encoded as its own literal DNS name, so RDLENGTH is unambiguous.
        data.extend([0xc0, 0x0c]);
        data.extend(CNAME_CLASS);
        data.extend(record.ttl.to_be_bytes());
        data.extend((target.len() as u16).to_be_bytes());
        data.extend(target);
        if data.len() > DNS_LIMIT {
            return header(id, 0x8600, name, CNAME_CLASS, 0);
        }
    }
    data
}

fn read_literal_name(mut bytes: &[u8]) -> Option<(Name, &[u8])> {
    let mut text = String::new();
    loop {
        let (&len, rest) = bytes.split_first()?;
        bytes = rest;
        if len == 0 {
            return Some((Name::parse(&text)?, bytes));
        }
        let length = usize::from(len);
        if length > 63 || text.len() + usize::from(!text.is_empty()) + length > 253 {
            return None;
        }
        let (label, rest) = bytes.split_at_checked(length)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return None;
        }
        if !text.is_empty() {
            text.push('.');
        }
        text.push_str(std::str::from_utf8(label).ok()?);
        bytes = rest;
    }
}

fn read_cname_reply(data: &[u8], id: u16, name: &Name) -> Option<CnameOutcome> {
    if data.len() > DNS_LIMIT {
        return None;
    }
    for (flags, outcome) in [
        (0x8403, CnameOutcome::NxDomain),
        (0x8400, CnameOutcome::NoData),
        (0x8600, CnameOutcome::Truncated),
    ] {
        if data == header(id, flags, name, CNAME_CLASS, 0) {
            return Some(outcome);
        }
    }
    let bytes = data.strip_prefix(header(id, 0x8400, name, CNAME_CLASS, 1).as_slice())?;
    let rr = read_record(bytes, name, name)?;
    let record = parse_alias(&rr)?;
    (rr.rest.is_empty() && record.target != *name).then_some(CnameOutcome::Alias(record))
}

fn aaaa_reply(
    id: u16,
    flags: u16,
    name: &Name,
    set: Option<&netlab_topology::dns::Ipv6Rrset>,
) -> Vec<u8> {
    let count = set.map_or(0, |set| set.addresses().len());
    let mut data = header(id, flags, name, AAAA_CLASS, count as u16);
    if let Some(set) = set {
        for address in set.addresses() {
            // Fixed pointer to the one already validated question name at byte 12.
            data.extend([0xc0, 0x0c]);
            data.extend(AAAA_CLASS);
            data.extend(set.ttl().to_be_bytes());
            data.extend([0, 16]);
            data.extend(address.octets());
        }
    }
    data
}

fn read_aaaa_reply(data: &[u8], id: u16, name: &Name) -> Option<Decoded<Outcome<Vec<RecordV6>>>> {
    if data.len() > DNS_LIMIT {
        return None;
    }
    if data == header(id, 0x8600, name, AAAA_CLASS, 0) {
        return Some(Decoded::without_ttl(Outcome::Truncated));
    }
    if data == header(id, 0x8403, name, AAAA_CLASS, 0) {
        return Some(Decoded::without_ttl(Outcome::NxDomain));
    }
    if data == header(id, 0x8400, name, AAAA_CLASS, 0) {
        return Some(Decoded::without_ttl(Outcome::NoData));
    }
    let positive = |addresses: Vec<RecordV6>, min_ttl: u32| {
        // The entire terminal RRset has a common TTL (validated by read_aaaa_records).
        let ttl = addresses.first().map(|record| record.ttl.min(min_ttl));
        Decoded::positive(Outcome::Address(addresses), ttl)
    };
    let count = u16::from_be_bytes(data.get(6..8)?.try_into().ok()?);
    if let Some(bytes) = data.strip_prefix(header(id, 0x8400, name, AAAA_CLASS, count).as_slice())
        && let Some(addresses) = read_aaaa_records(bytes, name, name, usize::from(count))
    {
        return Some(positive(addresses, MAX_RR_TTL));
    }
    let chain = read_address_chain(data, id, name, AAAA_CLASS)?;
    match (chain.count, chain.nonexistent) {
        (0, true) if chain.rest.is_empty() => Some(Decoded::without_ttl(Outcome::NxDomain)),
        (0, false) if chain.rest.is_empty() => Some(Decoded::without_ttl(Outcome::NoData)),
        (n, false) => read_aaaa_records(chain.rest, name, &chain.final_name, n)
            .map(|addresses| positive(addresses, chain.min_ttl)),
        _ => None,
    }
}

fn read_aaaa_records(
    mut rest: &[u8],
    question: &Name,
    owner: &Name,
    count: usize,
) -> Option<Vec<RecordV6>> {
    if !(1..=MAX_AAAA_PER_NAME).contains(&count) {
        return None;
    }
    let mut records: Vec<RecordV6> = Vec::with_capacity(count);
    for _ in 0..count {
        let rr = read_record(rest, question, owner)?;
        let address = Ipv6Addr::from(<[u8; 16]>::try_from(rr.data).ok()?);
        if rr.kind != AAAA_CLASS
            || rr.ttl > MAX_RR_TTL
            || records
                .iter()
                .any(|r| r.ttl != rr.ttl || r.address == address)
        {
            return None;
        }
        records.push(RecordV6 {
            address,
            ttl: rr.ttl,
        });
        rest = rr.rest;
    }
    rest.is_empty().then_some(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};
    use netlab_topology::Profile;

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
    fn cname_codec_checks_literal_label_bounds_and_returns_truncated() {
        let owner = Name::parse("alias.example").unwrap();
        let target = Name::parse("actual.example").unwrap();
        let record = AliasRecord { target, ttl: 30 };
        let bytes = cname_reply(7, 0x8400, &owner, Some(&record));
        assert_eq!(
            read_cname_reply(&bytes, 7, &owner),
            Some(CnameOutcome::Alias(record))
        );
        assert_eq!(read_cname_reply(&bytes, 8, &owner), None);
        let start = header(7, 0x8400, &owner, CNAME_CLASS, 1).len();
        for (index, bad) in [
            (start + 1, 0x10),
            (start + 3, 1),
            (start + 4, 0x80),
            (start + 6, 0x80),
            (start + 11, 0),
            (start + 12, 0xc0),
            (start + 14, b'.'),
        ] {
            let mut corrupted = bytes.clone();
            corrupted[index] = bad;
            assert_eq!(
                read_cname_reply(&corrupted, 7, &owner),
                None,
                "index {index}"
            );
        }
        assert_eq!(read_cname_reply(&bytes[..bytes.len() - 1], 7, &owner), None);
        let label = "a".repeat(63);
        let big_owner =
            Name::parse(&format!("{label}.{label}.{label}.{}", "x".repeat(61))).unwrap();
        let big_target =
            Name::parse(&format!("{label}.{label}.{label}.{}", "y".repeat(61))).unwrap();
        let big = cname_reply(
            7,
            0x8400,
            &big_owner,
            Some(&AliasRecord {
                target: big_target,
                ttl: 60,
            }),
        );
        assert_eq!(big, header(7, 0x8600, &big_owner, CNAME_CLASS, 0));
        assert_eq!(
            read_cname_reply(&big, 7, &big_owner),
            Some(CnameOutcome::Truncated)
        );
    }

    #[test]
    fn aaaa_codec_fit_maximal_question_and_reject_bad_answers() {
        let field = "a".repeat(63);
        let name = Name::parse(&format!("{field}.{field}.{field}.{}", "b".repeat(61))).unwrap();
        let mut zone = Zone::default();
        let records = (1..=8)
            .map(|host| RecordV6 {
                address: format!("2001:db8::{host}").parse().unwrap(),
                ttl: 30,
            })
            .collect::<Vec<_>>();
        for &record in &records {
            assert!(zone.insert_ipv6(name.clone(), record));
        }
        let bytes = aaaa_reply(7, 0x8400, &name, zone.ipv6(&name));
        assert_eq!(bytes.len(), 495);
        assert_eq!(
            read_aaaa_reply(&bytes, 7, &name).map(|decoded| decoded.outcome),
            Some(Outcome::Address(records))
        );
        assert_eq!(read_aaaa_reply(&bytes, 8, &name), None);
        let rr = bytes.len() - 8 * 28;
        for (index, bad) in [
            (7, 9),
            (rr - 3, 1),
            (rr + 1, 0xff),
            (rr + 11, 4),
            (rr + 28 + 9, 31),
        ] {
            let mut corrupted = bytes.clone();
            corrupted[index] = bad;
            assert_eq!(read_aaaa_reply(&corrupted, 7, &name), None, "index {index}");
        }
        let mut duplicated = bytes.clone();
        duplicated.copy_within(rr + 12..rr + 28, rr + 40);
        assert!(read_aaaa_reply(&duplicated, 7, &name).is_none());
        assert!(read_aaaa_reply(&bytes[..bytes.len() - 1], 7, &name).is_none());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(read_aaaa_reply(&trailing, 7, &name).is_none());
    }

    #[test]
    fn aaaa_virtual_ipv4_routing_distinguishes_nodata_nxdomain_and_lost_reply() {
        use netlab_topology::{Applied, Command, DnsConfig, Endpoint, HostIpv4, Position};
        let mut project = Project::default();
        let mut node = |profile, label: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: label.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = node(Profile::Computer, "PC");
        let router = node(Profile::Router, "Transit");
        let dns = node(Profile::Server, "Names");
        let hosts = [
            (pc, router, "192.0.2.20", "192.0.2.1"),
            (
                dns,
                Endpoint { port: 1, ..router },
                "198.51.100.30",
                "198.51.100.1",
            ),
        ]
        .map(|(port, hop, address, gateway)| {
            let address = address.parse().unwrap();
            let gateway = gateway.parse().unwrap();
            project
                .apply(Command::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_interface_ipv4(hop, HostIpv4::new(gateway, 24).ok())
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address, 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(port.node, Some(gateway))
                .unwrap();
            Host {
                port,
                address,
                prefix: 24,
            }
        });
        let client = UdpBinding {
            host: pc,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let dual = Name::parse("dual.lab.example").unwrap();
        let only_v4 = Name::parse("only-v4.lab.example").unwrap();
        let only_v6 = Name::parse("only-v6.lab.example").unwrap();
        let ipv4 = Record {
            address: hosts[1].address,
            ttl: 90,
        };
        let ipv6 = RecordV6 {
            address: "2001:db8::30".parse().unwrap(),
            ttl: 60,
        };
        let mut zone = Zone::default();
        for name in [&dual, &only_v4] {
            assert!(zone.put(name.clone(), ipv4));
        }
        for name in [&dual, &only_v6] {
            assert!(zone.insert_ipv6(name.clone(), ipv6));
        }
        let first = Name::parse("first.lab.example").unwrap();
        let longer_first = Name::parse("longer-first.lab.example").unwrap();
        let zero = Name::parse("zero.lab.example").unwrap();
        let missing = Name::parse("bad-target.lab.example").unwrap();
        let wrong_type = Name::parse("legacy-alias.lab.example").unwrap();
        let alias = Name::parse("alias.lab.example").unwrap();
        for (owner, target) in [
            (first.clone(), alias.clone()),
            (missing.clone(), Name::parse("absent.lab.example").unwrap()),
            (wrong_type.clone(), only_v4.clone()),
        ] {
            assert!(zone.put_alias(owner, AliasRecord { target, ttl: 30 }));
        }
        assert!(zone.put_alias(
            longer_first.clone(),
            AliasRecord {
                target: alias.clone(),
                ttl: 80,
            }
        ));
        assert!(zone.put_alias(
            zero.clone(),
            AliasRecord {
                target: dual.clone(),
                ttl: 0,
            }
        ));
        let alias_record = AliasRecord {
            target: dual.clone(),
            ttl: 40,
        };
        assert!(zone.put_alias(alias.clone(), alias_record.clone()));
        let mx = ExtraData::Mx {
            preference: 10,
            exchange: Name::parse("mx.lab.example").unwrap(),
        };
        assert!(zone.insert_extra(dual.clone(), mx.clone(), 42));
        let mut config = DnsConfig {
            enabled: true,
            zone,
        };
        project
            .set_running_dns_config(dns.node, Some(config.clone()))
            .unwrap();
        let ask = |p: &Project, name: &Name| {
            query_ipv6_project(p, &hosts, client, hosts[1].address, name, 13).unwrap()
        };
        let answer = ask(&project, &dual);
        assert_eq!(answer.outcome, Outcome::Address(vec![ipv6]));
        assert_eq!(answer.cache_ttl, Some(60));
        let question = answer.query.received.unwrap();
        assert_eq!(question.to.host, dns);
        assert!(question.data.ends_with(&AAAA_CLASS));
        assert_eq!(answer.reply.unwrap().received.unwrap().to, client);
        assert_eq!(ask(&project, &only_v4).outcome, Outcome::NoData);
        assert_eq!(
            ask(&project, &Name::parse("absent.lab.example").unwrap()).outcome,
            Outcome::NxDomain
        );
        let ask_a =
            |name| query_project(&project, &hosts, client, hosts[1].address, name, 14).unwrap();
        let direct = ask_a(&dual);
        assert_eq!(direct.outcome, Outcome::Address(ipv4));
        assert_eq!(direct.cache_ttl, Some(90));
        let wrong_family = ask_a(&only_v6);
        assert_eq!(wrong_family.outcome, Outcome::NoData);
        assert_eq!(wrong_family.cache_ttl, None);

        for (alias, ttl) in [(&first, 30), (&longer_first, 40), (&zero, 0)] {
            let a = ask_a(alias);
            let aaaa = ask(&project, alias);
            assert_eq!(a.outcome, Outcome::Address(ipv4));
            assert_eq!(aaaa.outcome, Outcome::Address(vec![ipv6]));
            assert_eq!(a.cache_ttl, Some(ttl));
            assert_eq!(aaaa.cache_ttl, Some(ttl));
        }
        let chained = ask(&project, &first);
        let arrived = chained.reply.unwrap().received.unwrap();
        assert_eq!(
            u16::from_be_bytes(arrived.data[6..8].try_into().unwrap()),
            3
        );
        let missing_answer = ask(&project, &missing);
        assert_eq!(missing_answer.outcome, Outcome::NxDomain);
        assert_eq!(missing_answer.cache_ttl, None);
        let wrong_answer = ask(&project, &wrong_type);
        assert_eq!(wrong_answer.outcome, Outcome::NoData);
        assert_eq!(wrong_answer.cache_ttl, None);

        let ask_cname = |p: &Project, name: &Name| {
            query_cname_project(p, &hosts, client, hosts[1].address, name, 32).unwrap()
        };
        let alias_answer = ask_cname(&project, &alias);
        assert_eq!(alias_answer.outcome, CnameOutcome::Alias(alias_record));
        assert!(
            alias_answer
                .query
                .received
                .unwrap()
                .data
                .ends_with(&CNAME_CLASS)
        );
        assert_eq!(alias_answer.reply.unwrap().received.unwrap().to, client);
        assert_eq!(ask_cname(&project, &dual).outcome, CnameOutcome::NoData);
        assert_eq!(
            ask_cname(&project, &Name::parse("missing.example").unwrap()).outcome,
            CnameOutcome::NxDomain
        );

        let ask_mx = |p: &Project, name: &Name| {
            query_extra_project(p, &hosts, client, hosts[1].address, name, 41, ExtraKind::Mx)
                .unwrap()
        };
        let report = ask_mx(&project, &dual);
        assert!(
            report
                .query
                .received
                .unwrap()
                .data
                .ends_with(&[0, 15, 0, 1])
        );
        assert_eq!(report.reply.unwrap().received.unwrap().to, client);
        assert_eq!(
            report.outcome,
            ExtraOutcome::Records(vec![ExtraAnswer { data: mx, ttl: 42 }])
        );
        assert_eq!(ask_mx(&project, &alias).outcome, ExtraOutcome::NoData);
        assert_eq!(
            ask_mx(&project, &Name::parse("missing.example").unwrap()).outcome,
            ExtraOutcome::NxDomain
        );

        project.set_running_host_gateway(dns.node, None).unwrap();
        let broken = ask(&project, &first);
        assert_eq!(broken.outcome, Outcome::Timeout);
        assert!(broken.query.received.is_some());
        assert!(broken.reply.unwrap().received.is_none());
        let lost = ask_cname(&project, &alias);
        assert_eq!(lost.outcome, CnameOutcome::Timeout);
        assert!(lost.query.received.is_some() && lost.reply.unwrap().received.is_none());
        let lost = ask_mx(&project, &dual);
        assert_eq!(lost.outcome, ExtraOutcome::Timeout);
        assert!(lost.query.received.is_some() && lost.reply.unwrap().received.is_none());
        config.enabled = false;
        project
            .set_running_dns_config(dns.node, Some(config))
            .unwrap();
        let off = ask(&project, &dual);
        assert_eq!(off.outcome, Outcome::Timeout);
        assert_eq!(off.cache_ttl, None);
        assert!(off.query.received.is_none() && off.reply.is_none());
    }

    #[test]
    fn address_chain_rejects_bad_owner_loops_and_packets_with_extra_data() {
        let name = Name::parse("first.example").unwrap();
        let mid = Name::parse("other.example").unwrap();
        let final_name = Name::parse("third.example").unwrap();
        let addr = RecordV6 {
            address: "2001:db8::42".parse().unwrap(),
            ttl: 60,
        };
        let mut zone = Zone::default();
        assert!(zone.put_alias(
            name.clone(),
            AliasRecord {
                target: mid.clone(),
                ttl: 40
            }
        ));
        assert!(zone.put_alias(
            mid,
            AliasRecord {
                target: final_name.clone(),
                ttl: 30
            }
        ));
        assert!(zone.insert_ipv6(final_name, addr));
        let answer = address_chain(7, &name, &zone, true).unwrap();
        assert_eq!(
            read_aaaa_reply(&answer, 7, &name),
            Some(Decoded::positive(Outcome::Address(vec![addr]), Some(30)))
        );
        let prefix = header(7, 0x8400, &name, AAAA_CLASS, 3).len();
        let first = read_record(&answer[prefix..], &name, &name).unwrap();
        let mid_offset = answer.len() - first.rest.len();
        let mut wrong_owner = answer.clone();
        wrong_owner[mid_offset + 1] = b'x';
        assert_eq!(read_aaaa_reply(&wrong_owner, 7, &name), None);
        let mut looped = answer.clone();
        let mut literal = Vec::new();
        write_name(&name, &mut literal);
        let rdata = prefix + 12;
        looped[rdata..rdata + literal.len()].copy_from_slice(&literal);
        assert_eq!(read_aaaa_reply(&looped, 7, &name), None);
        let mut trailing = answer;
        trailing.push(0);
        assert_eq!(read_aaaa_reply(&trailing, 7, &name), None);
        let part = "a".repeat(63);
        let long = Name::parse(&format!("{part}.{part}.{part}.{}", "b".repeat(61))).unwrap();
        assert!(zone.put_alias(
            long.clone(),
            AliasRecord {
                target: long_target(),
                ttl: 30
            }
        ));
        assert_eq!(
            read_aaaa_reply(&address_chain(7, &long, &zone, true).unwrap(), 7, &long)
                .map(|decoded| decoded.outcome),
            Some(Outcome::Truncated)
        );
        assert_eq!(
            read_reply(&address_chain(7, &long, &zone, false).unwrap(), 7, &long)
                .map(|decoded| decoded.outcome),
            Some(Outcome::Truncated)
        );

        fn long_target() -> Name {
            let part = "z".repeat(63);
            Name::parse(&format!("{part}.{part}.{part}.{}", "y".repeat(61))).unwrap()
        }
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
        assert_eq!(
            read_reply(&reply, 3, &name).map(|decoded| decoded.outcome),
            Some(Outcome::NxDomain)
        );
        assert_eq!(read_reply(&reply, 4, &name), None);
        assert_eq!(
            read_reply(&reply, 3, &Name::parse("other.example").unwrap()),
            None
        );
        assert_eq!(read_reply(&reply[..reply.len() - 1], 3, &name), None);
    }
}
