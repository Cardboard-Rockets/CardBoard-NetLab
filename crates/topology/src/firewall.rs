//! Data-only IPv4 transit zoning for a virtual router. No runtime state is serialized.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_ZONES: u8 = 16;
pub const MAX_MEMBERS: usize = 16;
pub const MAX_RULES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Zone(u8);

impl TryFrom<u8> for Zone {
    type Error = Error;

    fn try_from(id: u8) -> Result<Self, Self::Error> {
        (1..=MAX_ZONES)
            .contains(&id)
            .then_some(Self(id))
            .ok_or(Error::Zones)
    }
}

impl From<Zone> for u8 {
    fn from(id: Zone) -> Self {
        id.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub port: u16,
    pub zone: Zone,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Echo,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Drop,
    Pass,
    Inspect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: Zone,
    pub to: Zone,
    pub protocol: Protocol,
    pub action: Action,
}

impl Rule {
    fn key(self) -> (Zone, Zone, Protocol) {
        (self.from, self.to, self.protocol)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    members: Vec<Member>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    members: Vec<Member>,
    rules: Vec<Rule>,
}

impl TryFrom<ConfigData> for Config {
    type Error = Error;

    fn try_from(value: ConfigData) -> Result<Self, Self::Error> {
        Self::new(value.members, value.rules)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Zones,
    Members,
    Rules,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Zones => "one or more invalid or missing firewall zones",
            Self::Members => "invalid or duplicate interface membership",
            Self::Rules => "invalid, duplicate or excess zone policy rule",
        })
    }
}

impl Config {
    pub fn new(mut members: Vec<Member>, mut rules: Vec<Rule>) -> Result<Self, Error> {
        if members.len() < 2 || members.len() > MAX_MEMBERS {
            return Err(Error::Members);
        }
        members.sort_unstable_by_key(|member| member.port);
        if members.windows(2).any(|pair| pair[0].port == pair[1].port) {
            return Err(Error::Members);
        }
        let zones: BTreeSet<_> = members.iter().map(|member| member.zone).collect();
        if zones.len() < 2 {
            return Err(Error::Zones);
        }
        if rules.len() > MAX_RULES
            || rules.iter().any(|rule| {
                rule.from == rule.to || !zones.contains(&rule.from) || !zones.contains(&rule.to)
            })
        {
            return Err(Error::Rules);
        }
        rules.sort_unstable_by_key(|rule| rule.key());
        if rules.windows(2).any(|pair| pair[0].key() == pair[1].key()) {
            return Err(Error::Rules);
        }
        Ok(Self { members, rules })
    }

    pub fn members(&self) -> &[Member] {
        &self.members
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn zone(&self, port: u16) -> Option<Zone> {
        let i = self
            .members
            .binary_search_by_key(&port, |member| member.port)
            .ok()?;
        Some(self.members[i].zone)
    }

    /// Stateless selection only. Runtime inspection must separately prove and
    /// bound any return flow; a missing rule never creates a session.
    pub fn rule(&self, from: Zone, to: Zone, protocol: Protocol) -> Option<Action> {
        let i = self
            .rules
            .binary_search_by_key(&(from, to, protocol), |rule| rule.key())
            .ok()?;
        Some(self.rules[i].action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zone(id: u8) -> Zone {
        Zone::try_from(id).unwrap()
    }

    fn standard() -> (Vec<Member>, Rule) {
        let (from, to) = (zone(1), zone(2));
        (
            vec![
                Member { port: 1, zone: to },
                Member {
                    port: 0,
                    zone: from,
                },
            ],
            Rule {
                from,
                to,
                protocol: Protocol::Tcp,
                action: Action::Inspect,
            },
        )
    }

    #[test]
    fn configuration_is_canonical_and_exactly_directional() {
        let (ports, rule) = standard();
        let config = Config::new(ports, vec![rule]).unwrap();
        assert_eq!(config.members()[0].port, 0);
        assert_eq!(config.zone(1), Some(zone(2)));
        assert_eq!(config.zone(2), None);
        assert_eq!(
            config.rule(zone(1), zone(2), Protocol::Tcp),
            Some(Action::Inspect)
        );
        assert_eq!(config.rule(zone(2), zone(1), Protocol::Tcp), None);
        assert_eq!(config.rule(zone(1), zone(2), Protocol::Udp), None);
    }

    #[test]
    fn configuration_rejects_ambiguous_members_and_unbound_rules() {
        let (ports, rule) = standard();
        assert!(Zone::try_from(0).is_err() && Zone::try_from(MAX_ZONES + 1).is_err());
        assert_eq!(
            Config::new(vec![ports[0], ports[0]], vec![]),
            Err(Error::Members)
        );
        assert_eq!(
            Config::new(ports.clone(), vec![rule; MAX_RULES + 1]),
            Err(Error::Rules)
        );
        assert_eq!(
            Config::new(
                ports.clone(),
                vec![
                    rule,
                    Rule {
                        action: Action::Pass,
                        ..rule
                    }
                ]
            ),
            Err(Error::Rules)
        );
        assert_eq!(
            Config::new(
                ports.clone(),
                vec![Rule {
                    to: zone(3),
                    ..rule
                }]
            ),
            Err(Error::Rules)
        );
        assert_eq!(
            Config::new(
                ports.clone(),
                vec![Rule {
                    to: rule.from,
                    ..rule
                }]
            ),
            Err(Error::Rules)
        );
        assert!(Config::new(ports, vec![]).is_ok());
    }
}
