//! Offline IPv4 traffic policy for virtual routers; no host network access.
use crate::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;

pub const MAX_LISTS: usize = 32;
pub const MAX_RULES: usize = 128;
const MAX_PORTS: usize = 64;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub address: Ipv4Addr,
    pub wildcard: Ipv4Addr,
}

impl Address {
    pub const ANY: Self = Self {
        address: Ipv4Addr::UNSPECIFIED,
        wildcard: Ipv4Addr::BROADCAST,
    };

    pub const fn host(address: Ipv4Addr) -> Self {
        Self {
            address,
            wildcard: Ipv4Addr::UNSPECIFIED,
        }
    }

    pub fn matches(self, address: Ipv4Addr) -> bool {
        (u32::from(self.address) ^ u32::from(address)) & !u32::from(self.wildcard) == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Verdict {
    Permit,
    Deny,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    Standard,
    Extended,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Protocol {
    Ip,
    Icmp,
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Port {
    Any,
    Eq(NonZeroU16),
}

impl Port {
    fn accepts(self, value: NonZeroU16) -> bool {
        matches!(self, Self::Any) || self == Self::Eq(value)
    }
}

/// Decoded facts from a valid IPv4 frame, not arbitrary text or a host socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub transport: Transport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Other,
    Icmp,
    Tcp {
        source: NonZeroU16,
        destination: NonZeroU16,
    },
    Udp {
        source: NonZeroU16,
        destination: NonZeroU16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub verdict: Verdict,
    pub protocol: Protocol,
    pub source: Address,
    pub destination: Address,
    pub source_port: Port,
    pub destination_port: Port,
}

impl Rule {
    fn valid(self, kind: Kind) -> bool {
        let any_ports = self.source_port == Port::Any && self.destination_port == Port::Any;
        match kind {
            Kind::Standard => {
                self.protocol == Protocol::Ip && self.destination == Address::ANY && any_ports
            }
            Kind::Extended => any_ports || matches!(self.protocol, Protocol::Tcp | Protocol::Udp),
        }
    }

    fn matches(self, packet: Packet) -> bool {
        self.source.matches(packet.source)
            && self.destination.matches(packet.destination)
            && match (self.protocol, packet.transport) {
                (Protocol::Ip, _) | (Protocol::Icmp, Transport::Icmp) => true,
                (
                    Protocol::Tcp,
                    Transport::Tcp {
                        source,
                        destination,
                    },
                )
                | (
                    Protocol::Udp,
                    Transport::Udp {
                        source,
                        destination,
                    },
                ) => self.source_port.accepts(source) && self.destination_port.accepts(destination),
                _ => false,
            }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub verdict: Verdict,
    /// One-based rule number, or None for the implicit deny.
    pub rule: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    kind: Kind,
    rules: Vec<Rule>,
}

impl List {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            rules: Vec::new(),
        }
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn append(&mut self, rule: Rule) -> Result<(), Error> {
        if self.rules.len() == MAX_RULES || !rule.valid(self.kind) {
            return Err(Error::InvalidAcl);
        }
        self.rules.push(rule);
        Ok(())
    }

    pub fn remove(&mut self, number: usize) -> Result<Rule, Error> {
        let index = number
            .checked_sub(1)
            .filter(|&i| i < self.rules.len())
            .ok_or(Error::InvalidAcl)?;
        Ok(self.rules.remove(index))
    }

    fn valid(&self) -> bool {
        self.rules.len() <= MAX_RULES && self.rules.iter().all(|rule| rule.valid(self.kind))
    }

    pub fn evaluate(&self, packet: Packet) -> Decision {
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(packet))
            .map_or(
                Decision {
                    verdict: Verdict::Deny,
                    rule: None,
                },
                |(i, rule)| Decision {
                    verdict: rule.verdict,
                    rule: Some(i + 1),
                },
            )
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Direction {
    In,
    Out,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bindings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outbound: Option<String>,
}

impl Bindings {
    fn slot(&self, direction: Direction) -> Option<&str> {
        match direction {
            Direction::In => self.inbound.as_deref(),
            Direction::Out => self.outbound.as_deref(),
        }
    }

    fn slot_mut(&mut self, direction: Direction) -> &mut Option<String> {
        match direction {
            Direction::In => &mut self.inbound,
            Direction::Out => &mut self.outbound,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    lists: BTreeMap<String, List>,
    interfaces: BTreeMap<u16, Bindings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    lists: BTreeMap<String, List>,
    interfaces: BTreeMap<u16, Bindings>,
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        let valid = data.lists.len() <= MAX_LISTS
            && data
                .lists
                .iter()
                .all(|(name, list)| valid_name(name) && list.valid())
            && data.interfaces.len() <= MAX_PORTS
            && data.interfaces.values().all(|binding| {
                (binding.inbound.is_some() || binding.outbound.is_some())
                    && [binding.inbound.as_ref(), binding.outbound.as_ref()]
                        .into_iter()
                        .flatten()
                        .all(|name| data.lists.contains_key(name))
            });
        if !valid {
            return Err("invalid IPv4 access-list configuration");
        }
        Ok(Self {
            lists: data.lists,
            interfaces: data.interfaces,
        })
    }
}

impl Config {
    pub fn list(&self, name: &str) -> Option<&List> {
        self.lists.get(name)
    }

    pub fn lists(&self) -> impl Iterator<Item = (&str, &List)> {
        self.lists.iter().map(|(name, list)| (name.as_str(), list))
    }

    pub fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.interfaces.keys().copied()
    }

    pub fn set_list(&mut self, name: String, list: List) -> Result<(), Error> {
        if !valid_name(&name)
            || !list.valid()
            || (self.lists.len() == MAX_LISTS && !self.lists.contains_key(&name))
        {
            return Err(Error::InvalidAcl);
        }
        self.lists.insert(name, list);
        Ok(())
    }

    pub fn delete_list(&mut self, name: &str) -> Result<bool, Error> {
        if self.interfaces.values().any(|binding| {
            [binding.inbound.as_deref(), binding.outbound.as_deref()].contains(&Some(name))
        }) {
            return Err(Error::InvalidAcl);
        }
        Ok(self.lists.remove(name).is_some())
    }

    pub fn assign(
        &mut self,
        port: u16,
        direction: Direction,
        name: Option<&str>,
    ) -> Result<(), Error> {
        if let Some(name) = name {
            if !self.lists.contains_key(name)
                || (self.interfaces.len() == MAX_PORTS && !self.interfaces.contains_key(&port))
            {
                return Err(Error::InvalidAcl);
            }
            *self.interfaces.entry(port).or_default().slot_mut(direction) = Some(name.into());
        } else if let Some(binding) = self.interfaces.get_mut(&port) {
            *binding.slot_mut(direction) = None;
            if binding.inbound.is_none() && binding.outbound.is_none() {
                self.interfaces.remove(&port);
            }
        }
        Ok(())
    }

    pub fn binding(&self, port: u16, direction: Direction) -> Option<(&str, &List)> {
        let name = self.interfaces.get(&port)?.slot(direction)?;
        self.lists.get(name).map(|list| (name, list))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const INSIDE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 23);
    const OUTSIDE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn rule(verdict: Verdict, destination: Address) -> Rule {
        Rule {
            verdict,
            destination,
            source: Address::ANY,
            protocol: Protocol::Ip,
            source_port: Port::Any,
            destination_port: Port::Any,
        }
    }

    #[test]
    fn first_match_and_implicit_deny() {
        let mut list = List::new(Kind::Extended);
        let incoming = Packet {
            source: OUTSIDE,
            destination: INSIDE,
            transport: Transport::Icmp,
        };
        let other = Packet {
            destination: OUTSIDE,
            ..incoming
        };
        assert_eq!(
            list.evaluate(incoming),
            Decision {
                verdict: Verdict::Deny,
                rule: None
            }
        );
        let subnet = Address {
            address: Ipv4Addr::new(192, 168, 1, 0),
            wildcard: Ipv4Addr::new(0, 0, 0, 255),
        };
        list.append(rule(Verdict::Deny, subnet)).unwrap();
        list.append(rule(Verdict::Permit, Address::ANY)).unwrap();
        assert_eq!(
            list.evaluate(incoming),
            Decision {
                verdict: Verdict::Deny,
                rule: Some(1)
            }
        );
        assert_eq!(
            list.evaluate(other),
            Decision {
                verdict: Verdict::Permit,
                rule: Some(2)
            }
        );
        list.remove(1).unwrap();
        assert_eq!(list.evaluate(incoming).verdict, Verdict::Permit);
    }

    #[test]
    fn extended_ports_do_not_apply_to_other_protocols() {
        let mut list = List::new(Kind::Extended);
        let port = NonZeroU16::new(80).unwrap();
        let http = Rule {
            protocol: Protocol::Tcp,
            destination_port: Port::Eq(port),
            ..rule(Verdict::Permit, Address::host(INSIDE))
        };
        list.append(http).unwrap();
        let source = NonZeroU16::new(5000).unwrap();
        let packet = Packet {
            source: OUTSIDE,
            destination: INSIDE,
            transport: Transport::Tcp {
                source,
                destination: port,
            },
        };
        assert_eq!(list.evaluate(packet).verdict, Verdict::Permit);
        let udp = Packet {
            transport: Transport::Udp {
                source,
                destination: port,
            },
            ..packet
        };
        assert_eq!(list.evaluate(udp).verdict, Verdict::Deny);
        assert!(List::new(Kind::Standard).append(http).is_err());
    }

    #[test]
    fn bindings_are_directional_and_invalid_edits_are_atomic() {
        let mut config = Config::default();
        let name = "OUTSIDE_IN";
        config
            .set_list(name.into(), List::new(Kind::Extended))
            .unwrap();
        config.assign(1, Direction::In, Some(name)).unwrap();
        let before = config.clone();
        assert!(config.binding(1, Direction::Out).is_none());
        assert_eq!(config.binding(1, Direction::In).unwrap().0, name);
        assert!(config.assign(1, Direction::In, Some("MISSING")).is_err());
        assert!(config.delete_list(name).is_err());
        assert_eq!(config, before);
        config.assign(1, Direction::In, None).unwrap();
        assert!(config.delete_list(name).unwrap());
        assert_eq!(config, Config::default());
    }

    #[test]
    fn non_contiguous_wildcard_ignores_only_selected_bits() {
        let pattern = Address {
            address: Ipv4Addr::new(192, 0, 2, 0),
            wildcard: Ipv4Addr::new(0, 255, 0, 5),
        };
        assert!(pattern.matches(Ipv4Addr::new(192, 15, 2, 5)));
        assert!(!pattern.matches(Ipv4Addr::new(192, 15, 2, 2)));
        assert!(!pattern.matches(Ipv4Addr::new(192, 15, 3, 5)));
    }
}
