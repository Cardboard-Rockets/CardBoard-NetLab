use crate::{
    Endpoint, Locale, NodeId, Workspace,
    services::{DnsClientNetwork, label},
};
use netlab_packet_core::dns::{
    AliasRecord, CnameOutcome, ExtraAnswer, ExtraData, ExtraKind, ExtraOutcome, Name, Outcome,
    Record, RecordV6,
    cache::{Key, PositiveCache, RecordType},
};
use netlab_topology::HostIpv4;
use std::net::Ipv4Addr;

pub(super) const USAGE: &str = "nslookup -type=<AAAA|CNAME|MX|NS|PTR|TXT> <hostname> [DNS IPv4]";

#[derive(Default)]
pub(super) struct ResolverCache {
    answers: PositiveCache<Positive>,
    network: Option<(u64, Endpoint, DnsClientNetwork)>,
}

enum Positive {
    Alias(AliasRecord),
    Extra(ExtraKind, Vec<ExtraAnswer>),
    Address4(Record),
    Address6(Vec<RecordV6>),
}

impl Positive {
    fn lines(&self, owner: &str, remaining: Option<u32>) -> Vec<String> {
        match self {
            Self::Alias(r) => vec![format!(
                "{owner} → {} · TTL {}",
                r.target.as_str(),
                remaining.unwrap_or(r.ttl)
            )],
            Self::Extra(kind, records) => records
                .iter()
                .map(|rr| {
                    format!(
                        "{owner}: {} {}",
                        Kind::Extra(*kind).caption(),
                        extra_line(rr, remaining)
                    )
                })
                .collect(),
            Self::Address4(r) => vec![format!(
                "{owner}: {} · TTL {}",
                r.address,
                remaining.unwrap_or(r.ttl)
            )],
            Self::Address6(records) => records
                .iter()
                .map(|r| {
                    format!(
                        "{owner}: {} · TTL {}",
                        r.address,
                        remaining.unwrap_or(r.ttl)
                    )
                })
                .collect(),
        }
    }
}

impl ResolverCache {
    pub(super) fn clock(&mut self, time: Option<&str>, locale: Locale) -> Vec<String> {
        if let Some(time) = time {
            let Ok(seconds) = time.parse::<u32>() else {
                return vec![
                    label(
                        locale,
                        "Usage: dns-time [seconds]",
                        "Формат: dns-time [секунды]",
                    )
                    .into(),
                ];
            };
            self.answers.advance(seconds.into());
        }
        vec![format!(
            "{}: {} s",
            label(locale, "Virtual DNS clock", "Виртуальное время DNS"),
            self.answers.seconds(),
        )]
    }

    pub(super) fn flush(&mut self, locale: Locale) -> Vec<String> {
        self.answers.clear();
        vec![
            label(
                locale,
                "Virtual DNS cache cleared.",
                "Кеш виртуального DNS очищен.",
            )
            .into(),
        ]
    }

    fn hit(&self, key: &Key, locale: Locale) -> Option<Vec<String>> {
        let (positive, remaining) = self.answers.get(key)?;
        let mut lines = positive.lines(key.name.as_str(), Some(remaining));
        lines.push(
            label(
                locale,
                "Source: virtual DNS cache.",
                "Источник: кеш виртуального DNS.",
            )
            .into(),
        );
        Some(lines)
    }

    fn fresh(
        &mut self,
        key: Option<Key>,
        name: &Name,
        positive: Positive,
        ttl: Option<u32>,
    ) -> Vec<String> {
        let lines = positive.lines(name.as_str(), None);
        if let (Some(key), Some(ttl)) = (key, ttl) {
            self.answers.put(key, positive, ttl);
        }
        lines
    }

    fn key(
        &mut self,
        workspace: &Workspace,
        id: NodeId,
        name: &Name,
        record_type: RecordType,
        explicit: Option<Ipv4Addr>,
    ) -> Result<Key, crate::services::DnsQueryProblem> {
        let client = Endpoint { node: id, port: 0 };
        let context = workspace.dns_client_context(id, explicit);
        // Keep answers for other explicit resolvers with the same client state.
        let network = context
            .as_ref()
            .ok()
            .map(|context| (workspace.revision, client, context.network));
        if network != self.network {
            self.answers.clear();
            self.network = network;
        }
        Ok(Key {
            client,
            server: context?.server,
            name: name.clone(),
            record_type,
        })
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Aaaa,
    Cname,
    Extra(ExtraKind),
}

impl Kind {
    fn parse(token: &str) -> Option<Self> {
        Some(match token {
            "-type=aaaa" => Self::Aaaa,
            "-type=cname" => Self::Cname,
            "-type=mx" => Self::Extra(ExtraKind::Mx),
            "-type=ns" => Self::Extra(ExtraKind::Ns),
            "-type=ptr" => Self::Extra(ExtraKind::Ptr),
            "-type=txt" => Self::Extra(ExtraKind::Txt),
            _ => return None,
        })
    }

    fn caption(self) -> &'static str {
        match self {
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Extra(ExtraKind::Mx) => "MX",
            Self::Extra(ExtraKind::Ns) => "NS",
            Self::Extra(ExtraKind::Ptr) => "PTR",
            Self::Extra(ExtraKind::Txt) => "TXT",
        }
    }

    fn name(self, input: &str) -> Option<Name> {
        if let Self::Extra(ExtraKind::Ptr) = self
            && let Ok(ip) = input.parse::<Ipv4Addr>()
        {
            let [a, b, c, d] = ip.octets();
            return Name::parse(&format!("{d}.{c}.{b}.{a}.in-addr.arpa"));
        }
        Name::parse(input)
    }
}

fn extra_line(rr: &ExtraAnswer, remaining: Option<u32>) -> String {
    let data = match &rr.data {
        ExtraData::Mx {
            preference,
            exchange,
        } => format!("{preference} {}", exchange.as_str()),
        ExtraData::Ns(name) | ExtraData::Ptr(name) => name.as_str().to_owned(),
        ExtraData::Txt(text) => format!("{text:?}"),
    };
    format!("{data} · TTL {}", remaining.unwrap_or(rr.ttl))
}

pub(super) fn run_a(
    cache: &mut ResolverCache,
    workspace: &Workspace,
    id: NodeId,
    input: &str,
    locale: Locale,
) -> Vec<String> {
    use netlab_packet_core::dns::Error;
    let tr = |en, ru| label(locale, en, ru);
    let one = |text: &str| vec![text.to_owned()];
    let Some(name) = Name::parse(input) else {
        return one(tr("Invalid DNS hostname.", "Недопустимое имя для DNS."));
    };
    // Manual DNS or the active DHCP resolver is part of the cache key.
    let key = cache.key(workspace, id, &name, RecordType::A, None).ok();
    if let Some(lines) = key.as_ref().and_then(|key| cache.hit(key, locale)) {
        return lines;
    }
    match workspace.lookup_dns_a(id, &name) {
        Ok(report) => match report.outcome {
            Outcome::Address(record) => {
                cache.fresh(key, &name, Positive::Address4(record), report.cache_ttl)
            }
            Outcome::NxDomain => vec![format!("NXDOMAIN: {}", name.as_str())],
            Outcome::NoData => one(tr(
                "The name has no IPv4 address (A record).",
                "У имени нет записи A с адресом IPv4.",
            )),
            Outcome::Truncated => one(tr(
                "DNS reply exceeds the virtual UDP limit.",
                "Ответ DNS не поместился в виртуальный UDP-пакет.",
            )),
            Outcome::Timeout => one(tr(
                "Virtual DNS request timed out.",
                "Время ожидания виртуального DNS истекло.",
            )),
        },
        Err(Error::NoLease | Error::NoDnsOption) => one(tr(
            "Acquire a DHCP address with a DNS server or configure static DNS first.",
            "Сначала получите адрес с DNS через DHCP или настройте DNS вручную.",
        )),
        Err(Error::UnknownDnsServer) => one(tr(
            "No virtual server has the configured DNS IPv4.",
            "Настроенный DNS-адрес не принадлежит виртуальному серверу.",
        )),
        Err(_) => one(tr(
            "Virtual DNS is unavailable.",
            "Виртуальный DNS недоступен.",
        )),
    }
}

pub(super) fn run(
    cache: &mut ResolverCache,
    workspace: &Workspace,
    id: NodeId,
    token: &str,
    args: &[&str],
    locale: Locale,
) -> Vec<String> {
    let tr = |en, ru| label(locale, en, ru);
    let one = |text: &str| vec![text.to_owned()];
    let (Some(kind), [input, server @ ..]) = (Kind::parse(token), args) else {
        return one(USAGE);
    };
    if server.len() > 1 {
        return one(USAGE);
    }
    let Some(name) = kind.name(input) else {
        return one(tr("Invalid DNS hostname.", "Недопустимое имя для DNS."));
    };
    let explicit = match server.first() {
        Some(value) => match value.parse::<Ipv4Addr>() {
            Ok(ip) if HostIpv4::valid_address(ip) => Some(ip),
            _ => {
                return one(tr(
                    "Enter a valid DNS IPv4 address.",
                    "Введите корректный IPv4-адрес DNS.",
                ));
            }
        },
        None => None,
    };
    let owner = name.as_str();
    let record_type = match kind {
        Kind::Aaaa => RecordType::Aaaa,
        Kind::Cname => RecordType::Cname,
        Kind::Extra(rr_type) => RecordType::Extra(rr_type),
    };
    let key = match cache.key(workspace, id, &name, record_type, explicit) {
        Ok(key) => key,
        Err(reason) => return one(reason.text(locale)),
    };
    if let Some(lines) = cache.hit(&key, locale) {
        return lines;
    }
    let positive_lines =
        |positive: Positive, ttl| Outcome::Address(cache.fresh(Some(key), &name, positive, ttl));
    let answer = match kind {
        Kind::Aaaa => workspace
            .lookup_dns_aaaa(id, &name, explicit)
            .map(|result| match result.outcome {
                Outcome::Address(records) => {
                    positive_lines(Positive::Address6(records), result.cache_ttl)
                }
                Outcome::NoData => Outcome::NoData,
                Outcome::NxDomain => Outcome::NxDomain,
                Outcome::Timeout => Outcome::Timeout,
                Outcome::Truncated => Outcome::Truncated,
            }),
        Kind::Cname => workspace
            .lookup_dns_cname(id, &name, explicit)
            .map(|result| match result.outcome {
                CnameOutcome::Alias(r) => positive_lines(Positive::Alias(r), result.cache_ttl),
                CnameOutcome::NoData => Outcome::NoData,
                CnameOutcome::NxDomain => Outcome::NxDomain,
                CnameOutcome::Timeout => Outcome::Timeout,
                CnameOutcome::Truncated => Outcome::Truncated,
            }),
        Kind::Extra(rr_type) => workspace
            .lookup_dns_extra(id, &name, explicit, rr_type)
            .map(|result| match result.outcome {
                ExtraOutcome::Records(records) => {
                    positive_lines(Positive::Extra(rr_type, records), result.cache_ttl)
                }
                ExtraOutcome::NoData => Outcome::NoData,
                ExtraOutcome::NxDomain => Outcome::NxDomain,
                ExtraOutcome::Timeout => Outcome::Timeout,
                ExtraOutcome::Truncated => Outcome::Truncated,
            }),
    };
    match answer {
        Ok(Outcome::Address(lines)) => lines,
        Ok(Outcome::NxDomain) => vec![format!("NXDOMAIN: {owner}")],
        Ok(Outcome::NoData) if matches!(kind, Kind::Aaaa) => one(tr(
            "The name has no IPv6 address (AAAA record).",
            "У имени нет записи AAAA с адресом IPv6.",
        )),
        Ok(Outcome::NoData) => {
            let rr_type = kind.caption();
            vec![match locale {
                Locale::Ru => format!("У имени нет записи {rr_type}."),
                _ => format!("The name has no {rr_type} record."),
            }]
        }
        Ok(Outcome::Truncated) => one(tr(
            "DNS reply exceeds the virtual UDP limit.",
            "Ответ DNS не поместился в виртуальный UDP-пакет.",
        )),
        Ok(Outcome::Timeout) => one(tr(
            "Virtual DNS request timed out.",
            "Время ожидания виртуального DNS истекло.",
        )),
        Err(reason) => one(reason.text(locale)),
    }
}
