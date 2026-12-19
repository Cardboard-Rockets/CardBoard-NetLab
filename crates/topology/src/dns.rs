//! Validated, bounded virtual DNS configuration; never performs resolution.
use crate::HostIpv4;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, net::Ipv4Addr};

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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Zone(BTreeMap<Name, Record>);

impl Zone {
    /// Upsert a record. A full table may still update an existing name.
    pub fn put(&mut self, name: Name, record: Record) -> bool {
        if !HostIpv4::valid_address(record.address)
            || (self.0.len() >= MAX_RECORDS && !self.0.contains_key(&name))
        {
            return false;
        }
        self.0.insert(name, record);
        true
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Name, &Record)> {
        self.0.iter()
    }

    pub fn get(&self, name: &Name) -> Option<Record> {
        self.0.get(name).copied()
    }

    pub fn remove(&mut self, name: &Name) -> Option<Record> {
        self.0.remove(name)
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
        serializer.collect_seq(self.iter().map(|(name, record)| (name.as_str(), record)))
    }
}

impl<'de> Deserialize<'de> for Zone {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Records;

        impl<'de> Visitor<'de> for Records {
            type Value = Zone;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("at most 256 distinct DNS names and valid virtual A records")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Zone, A::Error> {
                let mut zone = Zone::default();
                while let Some((name, record)) = seq.next_element::<(String, Record)>()? {
                    let name =
                        Name::parse(&name).ok_or_else(|| de::Error::custom("invalid DNS name"))?;
                    if zone.0.contains_key(&name) || !zone.put(name, record) {
                        return Err(de::Error::custom("invalid, duplicate or excess DNS record"));
                    }
                }
                Ok(zone)
            }
        }

        deserializer.deserialize_seq(Records)
    }
}
