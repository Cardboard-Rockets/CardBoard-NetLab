use super::{
    DNS_LIMIT, Error, ExchangeReport, ExtraData, ExtraKind, Host, LeaseNetwork, MAX_RR_TTL, Name,
    NetworkView, Project, Question, QuestionType, UdpBinding, exchange_project, header,
    read_literal_name, read_record, write_name, write_rr,
};
use netlab_topology::dns::{ExtraRrset, MAX_EXTRA_PER_KIND};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtraAnswer {
    pub data: ExtraData,
    pub ttl: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExtraOutcome {
    Records(Vec<ExtraAnswer>),
    NoData,
    NxDomain,
    Timeout,
    Truncated,
}

pub type ExtraReport = ExchangeReport<ExtraOutcome>;

/// Ask a virtual server for an exact owner's MX, NS, PTR or TXT set.
pub fn query_extra_project(
    project: &Project,
    hosts: &[Host],
    client: UdpBinding,
    destination: Ipv4Addr,
    name: &Name,
    id: u16,
    kind: ExtraKind,
) -> Result<ExtraReport, Error> {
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
            kind: QuestionType::Extra(kind),
        },
    )?
    .decode(ExtraOutcome::Timeout, |bytes| {
        let outcome = read(bytes, id, name, kind)?;
        let cache_ttl = match &outcome {
            ExtraOutcome::Records(records) => records.iter().map(|record| record.ttl).min(),
            _ => None,
        };
        Some(super::Decoded { outcome, cache_ttl })
    })
}

pub(super) const fn type_class(kind: ExtraKind) -> [u8; 4] {
    [
        0,
        match kind {
            ExtraKind::Ns => 2,
            ExtraKind::Ptr => 12,
            ExtraKind::Mx => 15,
            ExtraKind::Txt => 16,
        },
        0,
        1,
    ]
}

fn encode(data: &ExtraData, out: &mut Vec<u8>) {
    match data {
        ExtraData::Mx {
            preference,
            exchange,
        } => {
            out.extend(preference.to_be_bytes());
            write_name(exchange, out);
        }
        ExtraData::Ns(target) | ExtraData::Ptr(target) => write_name(target, out),
        ExtraData::Txt(text) => {
            out.push(text.len() as u8);
            out.extend(text.as_bytes());
        }
    }
}

fn decode(kind: ExtraKind, bytes: &[u8]) -> Option<ExtraData> {
    fn exact_name(bytes: &[u8]) -> Option<Name> {
        let (name, rest) = read_literal_name(bytes)?;
        rest.is_empty().then_some(name)
    }
    let value = match kind {
        ExtraKind::Mx => {
            let (pref, rest) = bytes.split_at_checked(2)?;
            ExtraData::Mx {
                preference: u16::from_be_bytes(pref.try_into().ok()?),
                exchange: exact_name(rest)?,
            }
        }
        ExtraKind::Ns => ExtraData::Ns(exact_name(bytes)?),
        ExtraKind::Ptr => ExtraData::Ptr(exact_name(bytes)?),
        ExtraKind::Txt => {
            let (&len, rest) = bytes.split_first()?;
            if usize::from(len) != rest.len() {
                return None;
            }
            ExtraData::Txt(std::str::from_utf8(rest).ok()?.to_owned())
        }
    };
    value.is_valid().then_some(value)
}

pub(super) fn answer(
    id: u16,
    flags: u16,
    name: &Name,
    kind: ExtraKind,
    set: Option<&ExtraRrset>,
) -> Vec<u8> {
    let qtype = type_class(kind);
    let mut out = header(
        id,
        flags,
        name,
        qtype,
        set.map_or(0, |set| set.values().len() as u16),
    );
    if let Some(set) = set {
        let mut payload = Vec::new();
        for value in set.values() {
            payload.clear();
            encode(value, &mut payload);
            write_rr(&mut out, name, name, qtype, set.ttl(), &payload);
            if out.len() > DNS_LIMIT {
                return header(id, 0x8600, name, qtype, 0);
            }
        }
    }
    out
}

fn read(data: &[u8], id: u16, name: &Name, kind: ExtraKind) -> Option<ExtraOutcome> {
    if data.len() > DNS_LIMIT {
        return None;
    }
    let qtype = type_class(kind);
    for (flags, outcome) in [
        (0x8403, ExtraOutcome::NxDomain),
        (0x8400, ExtraOutcome::NoData),
        (0x8600, ExtraOutcome::Truncated),
    ] {
        if data == header(id, flags, name, qtype, 0) {
            return Some(outcome);
        }
    }
    let count = u16::from_be_bytes(data.get(6..8)?.try_into().ok()?);
    if !(1..=MAX_EXTRA_PER_KIND).contains(&usize::from(count)) {
        return None;
    }
    let mut bytes = data.strip_prefix(header(id, 0x8400, name, qtype, count).as_slice())?;
    let mut records: Vec<ExtraAnswer> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let rr = read_record(bytes, name, name)?;
        if rr.kind != qtype || rr.ttl > MAX_RR_TTL {
            return None;
        }
        let data = decode(kind, rr.data)?;
        if records.iter().any(|r| r.ttl != rr.ttl || r.data == data) {
            return None;
        }
        records.push(ExtraAnswer { data, ttl: rr.ttl });
        bytes = rr.rest;
    }
    bytes.is_empty().then_some(ExtraOutcome::Records(records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Zone;

    #[test]
    fn exact_payloads_and_utf8_byte_length_for_each_kind() {
        let parse = |s: &str| Name::parse(s).unwrap();
        let name = parse("lab.example");
        for (value, payload) in [
            (
                ExtraData::Mx {
                    preference: 257,
                    exchange: parse("mx.example"),
                },
                &b"\x01\x01\x02mx\x07example\x00"[..],
            ),
            (
                ExtraData::Ptr(parse("pc.example")),
                &b"\x02pc\x07example\x00"[..],
            ),
            (
                ExtraData::Ns(parse("ns.example")),
                &b"\x02ns\x07example\x00"[..],
            ),
            (ExtraData::Txt("да".into()), &b"\x04\xd0\xb4\xd0\xb0"[..]),
        ] {
            let kind = value.kind();
            let mut zone = Zone::default();
            assert!(zone.insert_extra(name.clone(), value.clone(), 60));
            let packet = answer(12, 0x8400, &name, kind, zone.extra(&name, kind));
            assert!(packet.ends_with(payload));
            assert_eq!(
                read(&packet, 12, &name, kind),
                Some(ExtraOutcome::Records(vec![ExtraAnswer {
                    data: value,
                    ttl: 60
                }]))
            );
            assert_eq!(read(&packet, 13, &name, kind), None);
            assert_eq!(read(&packet[..packet.len() - 1], 12, &name, kind), None);
        }
    }

    #[test]
    fn never_returns_partial_sets_or_accepts_invalid_resources() {
        let name = Name::parse("lab.example").unwrap();
        let qtype = type_class(ExtraKind::Txt);
        let mut zone = Zone::default();
        for value in ["a".repeat(255), "b".repeat(255)] {
            assert!(zone.insert_extra(name.clone(), ExtraData::Txt(value), 1));
        }
        let packet = answer(
            1,
            0x8400,
            &name,
            ExtraKind::Txt,
            zone.extra(&name, ExtraKind::Txt),
        );
        assert_eq!(packet, header(1, 0x8600, &name, qtype, 0));
        assert_eq!(
            read(&packet, 1, &name, ExtraKind::Txt),
            Some(ExtraOutcome::Truncated)
        );
        let other = Name::parse("other.example").unwrap();
        for (owner, class, ttl, payload) in [
            (&name, qtype, 40, &b"\x01a"[..]),
            (&name, qtype, 41, &b"\x01b"[..]),
            (&name, qtype, 40, &b"\x01\xff"[..]),
            (&name, qtype, 40, &b"\x01b\x00"[..]),
            (&other, qtype, 40, &b"\x01b"[..]),
            (&name, type_class(ExtraKind::Mx), 40, &b"\x01b"[..]),
        ] {
            let mut packet = header(1, 0x8400, &name, qtype, 2);
            write_rr(&mut packet, &name, &name, qtype, 40, b"\x01a");
            write_rr(&mut packet, &name, owner, class, ttl, payload);
            assert_eq!(read(&packet, 1, &name, ExtraKind::Txt), None);
        }
        let mut packet = header(1, 0x8400, &name, qtype, 1);
        write_rr(&mut packet, &name, &name, qtype, 40, b"\x01a");
        packet.push(0);
        assert_eq!(read(&packet, 1, &name, ExtraKind::Txt), None);
    }
}
