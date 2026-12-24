//! Offline teaching call settings, not an external telephony configuration.
use crate::{Endpoint, HostIpv4};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr};

/// Physical source selection. Never holds a live grant or a measured wattage.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PowerSource {
    #[default]
    Local,
    PoeOnly,
}

impl PowerSource {
    pub fn is_local(&self) -> bool {
        *self == Self::Local
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerStatus {
    Local,
    Off,
    NoCable,
    NotPoePort,
    SupplyOff,
    Poe { supplier: Endpoint },
}

impl PowerStatus {
    pub fn is_powered(self) -> bool {
        matches!(self, Self::Local | Self::Poe { .. })
    }
}

pub const MIN_EXTENSION_DIGITS: usize = 2;
pub const MAX_EXTENSION_DIGITS: usize = 6;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Extension(String);

impl Extension {
    pub fn new(value: &str) -> Option<Self> {
        ((MIN_EXTENSION_DIGITS..=MAX_EXTENSION_DIGITS).contains(&value.len())
            && value.bytes().all(|digit| digit.is_ascii_digit()))
        .then(|| Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Extension {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value).ok_or("virtual extension must contain 2–6 ASCII digits")
    }
}

/// A unicast address interpreted solely inside the open simulated network.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Ipv4Addr")]
pub struct ControllerAddress(Ipv4Addr);

impl ControllerAddress {
    pub fn new(value: Ipv4Addr) -> Option<Self> {
        HostIpv4::valid_address(value).then_some(Self(value))
    }

    pub fn get(self) -> Ipv4Addr {
        self.0
    }
}

impl TryFrom<Ipv4Addr> for ControllerAddress {
    type Error = &'static str;

    fn try_from(value: Ipv4Addr) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("virtual controller needs a unicast IPv4 address")
    }
}

/// These modes identify classroom scenarios. They do not implement SIP or SCCP.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Lesson {
    Sip,
    Sccp,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "role", deny_unknown_fields)]
pub enum Config {
    Controller {
        lesson: Lesson,
    },
    Cme {
        settings: Cme,
    },
    Phone {
        controller: ControllerAddress,
        extension: Extension,
        lesson: Lesson,
    },
}

/// Bounded, persistent classroom CME configuration. Partial configuration is
/// valid while commands are entered, but cannot bootstrap or route a phone.
pub const MAX_CME_ENTRIES: u16 = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cme {
    pub source: Option<ControllerAddress>,
    pub port: u16,
    pub max_ephones: u16,
    pub max_dn: u16,
    pub auto_assign: Option<(u16, u16)>,
    #[serde(with = "map_entries")]
    pub numbers: BTreeMap<u16, Extension>,
    #[serde(with = "map_entries")]
    pub peers: BTreeMap<u16, DialPeer>,
}

// A tagged voice Config is buffered by serde before variant decoding. JSON
// object keys are strings in that buffer, so represent numbered records as
// explicit pairs and reject duplicates rather than silently overwriting them.
mod map_entries {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
    use std::collections::BTreeMap;

    pub(super) fn serialize<S: Serializer, T: Serialize>(
        map: &BTreeMap<u16, T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(map.iter())
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u16, T>, D::Error> {
        let entries = Vec::<(u16, T)>::deserialize(deserializer)?;
        if entries.len() > usize::from(super::MAX_CME_ENTRIES) {
            return Err(D::Error::custom("too many CME entries"));
        }
        let mut records = BTreeMap::new();
        for (id, value) in entries {
            if records.insert(id, value).is_some() {
                return Err(D::Error::custom("duplicate CME entry"));
            }
        }
        Ok(records)
    }
}

impl Default for Cme {
    fn default() -> Self {
        Self {
            source: None,
            port: 2000,
            max_ephones: 8,
            max_dn: 8,
            auto_assign: None,
            numbers: BTreeMap::new(),
            peers: BTreeMap::new(),
        }
    }
}

impl Cme {
    pub fn valid(&self) -> bool {
        self.port != 0
            && (1..=MAX_CME_ENTRIES).contains(&self.max_ephones)
            && (1..=MAX_CME_ENTRIES).contains(&self.max_dn)
            && self
                .auto_assign
                .is_none_or(|(start, end)| start > 0 && start <= end && end <= MAX_CME_ENTRIES)
            && self
                .numbers
                .keys()
                .all(|id| (1..=MAX_CME_ENTRIES).contains(id))
            && self
                .numbers
                .values()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.numbers.len()
            && self
                .peers
                .keys()
                .all(|id| (1..=MAX_CME_ENTRIES).contains(id))
            && self.peers.values().all(DialPeer::valid)
    }

    pub fn available_numbers(&self) -> impl Iterator<Item = &Extension> {
        self.numbers.iter().filter_map(|(&id, extension)| {
            let (start, end) = self.auto_assign?;
            (id <= self.max_dn && id >= start && id <= end).then_some(extension)
        })
    }

    pub fn peer_for(&self, extension: &Extension) -> Option<ControllerAddress> {
        self.peers
            .iter()
            .filter_map(|(&id, peer)| {
                let pattern = peer.pattern.as_deref()?;
                if !peer.matches(extension) {
                    return None;
                }
                Some((
                    pattern.bytes().filter(|c| *c != b'.').count(),
                    std::cmp::Reverse(id),
                    peer.target?,
                ))
            })
            .max_by_key(|(specificity, id, _)| (*specificity, *id))
            .map(|(_, _, target)| target)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialPeer {
    pub pattern: Option<String>,
    pub target: Option<ControllerAddress>,
}
impl DialPeer {
    pub fn valid_pattern(pattern: &str) -> bool {
        (MIN_EXTENSION_DIGITS..=MAX_EXTENSION_DIGITS).contains(&pattern.len())
            && pattern
                .bytes()
                .all(|digit| digit.is_ascii_digit() || digit == b'.')
    }
    pub fn valid(&self) -> bool {
        self.pattern.as_deref().is_none_or(Self::valid_pattern)
    }
    pub fn matches(&self, extension: &Extension) -> bool {
        self.pattern.as_ref().is_some_and(|pattern| {
            let number = extension.as_str();
            pattern.len() == number.len()
                && pattern
                    .bytes()
                    .zip(number.bytes())
                    .all(|(p, n)| p == b'.' || p == n)
        })
    }
}
