//! Validated, bounded virtual DNS configuration; never performs resolution.
use crate::HostIpv4;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

const MAX_RECORDS: usize = 256;
pub const MAX_AAAA_PER_NAME: usize = 8;
pub const MAX_RR_TTL: u32 = i32::MAX as u32;
pub const MAX_ALIAS_HOPS: usize = 8;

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

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub address: Ipv4Addr,
    pub ttl: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordV6 {
    pub address: Ipv6Addr,
    pub ttl: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AliasRecord {
    pub target: Name,
    pub ttl: u32,
}

/// Additional data in the bounded local zone, not delegated to an OS resolver.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ExtraData {
    Mx { preference: u16, exchange: Name },
    Ns(Name),
    Ptr(Name),
    Txt(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ExtraKind {
    Mx,
    Ns,
    Ptr,
    Txt,
}

impl ExtraData {
    pub fn kind(&self) -> ExtraKind {
        match self {
            Self::Mx { .. } => ExtraKind::Mx,
            Self::Ns(_) => ExtraKind::Ns,
            Self::Ptr(_) => ExtraKind::Ptr,
            Self::Txt(_) => ExtraKind::Txt,
        }
    }

    pub fn is_valid(&self) -> bool {
        // The educational subset stores one UTF-8 character-string per TXT RR.
        !matches!(self, Self::Txt(text) if text.len() > 255 || text.chars().any(char::is_control))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtraRrset {
    ttl: u32,
    data: BTreeSet<ExtraData>,
}

impl ExtraRrset {
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    pub fn values(&self) -> impl ExactSizeIterator<Item = &ExtraData> {
        self.data.iter()
    }
}

pub const MAX_EXTRA_PER_KIND: usize = 8;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum StoredExtra {
    #[serde(rename = "MX")]
    Mx {
        preference: u16,
        exchange: String,
        ttl: u32,
    },
    #[serde(rename = "NS")]
    Ns { target: String, ttl: u32 },
    #[serde(rename = "PTR")]
    Ptr { target: String, ttl: u32 },
    #[serde(rename = "TXT")]
    Txt { text: String, ttl: u32 },
}

impl StoredExtra {
    fn new(data: &ExtraData, ttl: u32) -> Self {
        match data {
            ExtraData::Mx {
                preference,
                exchange,
            } => Self::Mx {
                preference: *preference,
                exchange: exchange.as_str().to_owned(),
                ttl,
            },
            ExtraData::Ns(target) => Self::Ns {
                target: target.as_str().to_owned(),
                ttl,
            },
            ExtraData::Ptr(target) => Self::Ptr {
                target: target.as_str().to_owned(),
                ttl,
            },
            ExtraData::Txt(text) => Self::Txt {
                text: text.clone(),
                ttl,
            },
        }
    }

    fn into_parts(self) -> Option<(ExtraData, u32)> {
        Some(match self {
            Self::Mx {
                preference,
                exchange,
                ttl,
            } => (
                ExtraData::Mx {
                    preference,
                    exchange: Name::parse(&exchange)?,
                },
                ttl,
            ),
            Self::Ns { target, ttl } => (ExtraData::Ns(Name::parse(&target)?), ttl),
            Self::Ptr { target, ttl } => (ExtraData::Ptr(Name::parse(&target)?), ttl),
            Self::Txt { text, ttl } => (ExtraData::Txt(text), ttl),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum AliasKind {
    #[serde(rename = "CNAME")]
    Cname,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredAlias {
    kind: AliasKind,
    target: String,
    ttl: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
enum StoredRecord {
    A(Record),
    Aaaa(RecordV6),
    Alias(StoredAlias),
    Extra(StoredExtra),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ipv6Rrset {
    ttl: u32,
    addresses: BTreeSet<Ipv6Addr>,
}

impl Ipv6Rrset {
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    pub fn addresses(&self) -> impl ExactSizeIterator<Item = Ipv6Addr> + '_ {
        self.addresses.iter().copied()
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Zone {
    a: BTreeMap<Name, Record>,
    aaaa: BTreeMap<Name, Ipv6Rrset>,
    aliases: BTreeMap<Name, AliasRecord>,
    extra: BTreeMap<Name, BTreeMap<ExtraKind, ExtraRrset>>,
}

impl Zone {
    fn record_count(&self) -> usize {
        self.a.len()
            + self.aliases.len()
            + self
                .iter_extra()
                .map(|(_, set)| set.data.len())
                .sum::<usize>()
            + self
                .aaaa
                .values()
                .map(|set| set.addresses.len())
                .sum::<usize>()
    }

    /// Upsert a record. A full table may still update an existing name.
    pub fn put(&mut self, name: Name, record: Record) -> bool {
        if self.aliases.contains_key(&name)
            || !HostIpv4::valid_address(record.address)
            || (self.record_count() >= MAX_RECORDS && !self.a.contains_key(&name))
        {
            return false;
        }
        self.a.insert(name, record);
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Name, &Record)> {
        self.a.iter()
    }

    pub fn get(&self, name: &Name) -> Option<Record> {
        self.a.get(name).copied()
    }

    pub fn remove(&mut self, name: &Name) -> Option<Record> {
        self.a.remove(name)
    }

    pub fn contains_name(&self, name: &Name) -> bool {
        self.a.contains_key(name)
            || self.aaaa.contains_key(name)
            || self.aliases.contains_key(name)
            || self.extra.contains_key(name)
    }

    pub fn has_ipv6(&self) -> bool {
        !self.aaaa.is_empty()
    }

    pub fn ipv6(&self, name: &Name) -> Option<&Ipv6Rrset> {
        self.aaaa.get(name)
    }

    pub fn iter_ipv6(&self) -> impl Iterator<Item = (&Name, &Ipv6Rrset)> {
        self.aaaa.iter()
    }

    /// Add a distinct IPv6 address to the RRset. Each name has one TTL.
    pub fn insert_ipv6(&mut self, name: Name, record: RecordV6) -> bool {
        if self.aliases.contains_key(&name)
            || record.ttl > MAX_RR_TTL
            || self.record_count() >= MAX_RECORDS
        {
            return false;
        }
        let set = self.aaaa.entry(name).or_insert_with(|| Ipv6Rrset {
            ttl: record.ttl,
            addresses: BTreeSet::new(),
        });
        set.ttl == record.ttl
            && set.addresses.len() < MAX_AAAA_PER_NAME
            && set.addresses.insert(record.address)
    }

    pub fn has_extra_records(&self) -> bool {
        !self.extra.is_empty()
    }

    pub fn has_extra_at(&self, owner: &Name) -> bool {
        self.extra.contains_key(owner)
    }

    pub fn extra(&self, owner: &Name, kind: ExtraKind) -> Option<&ExtraRrset> {
        self.extra.get(owner)?.get(&kind)
    }

    pub fn iter_extra(&self) -> impl Iterator<Item = (&Name, &ExtraRrset)> {
        self.extra
            .iter()
            .flat_map(|(name, sets)| sets.values().map(move |set| (name, set)))
    }

    pub fn insert_extra(&mut self, owner: Name, data: ExtraData, ttl: u32) -> bool {
        if ttl > MAX_RR_TTL
            || !data.is_valid()
            || self.aliases.contains_key(&owner)
            || self.record_count() >= MAX_RECORDS
        {
            return false;
        }
        let set = self
            .extra
            .entry(owner)
            .or_default()
            .entry(data.kind())
            .or_insert_with(|| ExtraRrset {
                ttl,
                data: BTreeSet::new(),
            });
        set.ttl == ttl && set.data.len() < MAX_EXTRA_PER_KIND && set.data.insert(data)
    }

    pub fn remove_extra(&mut self, owner: &Name, kind: ExtraKind) -> Option<ExtraRrset> {
        let sets = self.extra.get_mut(owner)?;
        let removed = sets.remove(&kind);
        if sets.is_empty() {
            self.extra.remove(owner);
        }
        removed
    }

    pub fn alias(&self, name: &Name) -> Option<&AliasRecord> {
        self.aliases.get(name)
    }

    pub fn iter_aliases(&self) -> impl Iterator<Item = (&Name, &AliasRecord)> {
        self.aliases.iter()
    }

    pub fn has_aliases(&self) -> bool {
        !self.aliases.is_empty()
    }

    /// Insert or replace CNAME without changing any other owner. Unknown
    /// targets are allowed, but stored chains must terminate within eight hops.
    pub fn put_alias(&mut self, owner: Name, record: AliasRecord) -> bool {
        if record.ttl > MAX_RR_TTL
            || self.a.contains_key(&owner)
            || self.aaaa.contains_key(&owner)
            || self.has_extra_at(&owner)
            || (self.record_count() >= MAX_RECORDS && !self.aliases.contains_key(&owner))
        {
            return false;
        }
        let previous = self.aliases.insert(owner.clone(), record);
        // Predecessors may become longer too when a record changes.
        // A loop cannot reach a non-alias node and exceeds the same bound.
        let valid = self.aliases.keys().all(|owner| {
            let mut cursor = owner;
            for _ in 0..MAX_ALIAS_HOPS {
                let Some(alias) = self.alias(cursor) else {
                    return true;
                };
                cursor = &alias.target;
            }
            self.alias(cursor).is_none()
        });
        if !valid {
            match previous {
                Some(record) => {
                    self.aliases.insert(owner, record);
                }
                None => {
                    self.aliases.remove(&owner);
                }
            }
        }
        valid
    }

    pub fn remove_alias(&mut self, name: &Name) -> Option<AliasRecord> {
        self.aliases.remove(name)
    }

    pub fn remove_ipv6(&mut self, name: &Name, address: Ipv6Addr) -> bool {
        let Some(set) = self.aaaa.get_mut(name) else {
            return false;
        };
        let removed = set.addresses.remove(&address);
        if set.addresses.is_empty() {
            self.aaaa.remove(name);
        }
        removed
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub zone: Zone,
}

impl Serialize for Zone {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let a = self
            .iter()
            .map(|(name, record)| (name.as_str(), StoredRecord::A(*record)));
        let aaaa = self.iter_ipv6().flat_map(|(name, set)| {
            set.addresses().map(move |address| {
                (
                    name.as_str(),
                    StoredRecord::Aaaa(RecordV6 {
                        address,
                        ttl: set.ttl(),
                    }),
                )
            })
        });
        let aliases = self.iter_aliases().map(|(owner, record)| {
            (
                owner.as_str(),
                StoredRecord::Alias(StoredAlias {
                    kind: AliasKind::Cname,
                    target: record.target.as_str().to_owned(),
                    ttl: record.ttl,
                }),
            )
        });
        let extra = self.iter_extra().flat_map(|(owner, set)| {
            set.values().map(move |data| {
                (
                    owner.as_str(),
                    StoredRecord::Extra(StoredExtra::new(data, set.ttl())),
                )
            })
        });
        serializer.collect_seq(a.chain(aaaa).chain(aliases).chain(extra))
    }
}

impl<'de> Deserialize<'de> for Zone {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Records;

        impl<'de> Visitor<'de> for Records {
            type Value = Zone;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("at most 256 valid virtual DNS records")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Zone, A::Error> {
                let mut zone = Zone::default();
                while let Some((name, record)) = seq.next_element::<(String, StoredRecord)>()? {
                    let name =
                        Name::parse(&name).ok_or_else(|| de::Error::custom("invalid DNS name"))?;
                    let added = match record {
                        StoredRecord::A(record) => {
                            !zone.a.contains_key(&name) && zone.put(name, record)
                        }
                        StoredRecord::Aaaa(record) => zone.insert_ipv6(name, record),
                        StoredRecord::Alias(record) => {
                            let target = Name::parse(&record.target)
                                .ok_or_else(|| de::Error::custom("invalid CNAME target"))?;
                            zone.alias(&name).is_none()
                                && zone.put_alias(
                                    name,
                                    AliasRecord {
                                        target,
                                        ttl: record.ttl,
                                    },
                                )
                        }
                        StoredRecord::Extra(record) => {
                            let (data, ttl) = record
                                .into_parts()
                                .ok_or_else(|| de::Error::custom("invalid DNS record target"))?;
                            zone.insert_extra(name, data, ttl)
                        }
                    };
                    if !added {
                        return Err(de::Error::custom("invalid, duplicate or excess DNS record"));
                    }
                }
                Ok(zone)
            }
        }

        deserializer.deserialize_seq(Records)
    }
}
