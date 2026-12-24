//! Saved, data-only inspection configuration for virtual IPv4 routers.
use crate::{Error, acl::Direction};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAX_POLICIES: usize = 32;
const MAX_BINDINGS: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocols {
    pub icmp: bool,
    pub tcp: bool,
}

impl Protocols {
    fn empty(self) -> bool {
        !self.icmp && !self.tcp
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    port: u16,
    direction: Direction,
    name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    policies: BTreeMap<String, Protocols>,
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    policies: BTreeMap<String, Protocols>,
    bindings: Vec<Binding>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;
    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        if data.policies.len() > MAX_POLICIES
            || data
                .policies
                .iter()
                .any(|(name, protocols)| !valid_name(name) || protocols.empty())
            || data.bindings.len() > MAX_BINDINGS
            || data
                .bindings
                .iter()
                .any(|b| !data.policies.contains_key(&b.name))
            || !data
                .bindings
                .windows(2)
                .all(|p| (p[0].port, p[0].direction) < (p[1].port, p[1].direction))
        {
            return Err("invalid virtual inspection policy");
        }
        Ok(Self {
            policies: data.policies,
            bindings: data.bindings,
        })
    }
}

impl Config {
    pub fn policies(&self) -> impl Iterator<Item = (&str, Protocols)> {
        self.policies
            .iter()
            .map(|(name, &protocols)| (name.as_str(), protocols))
    }

    pub fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.bindings.iter().map(|entry| entry.port)
    }

    pub fn policy(&self, name: &str) -> Option<Protocols> {
        self.policies.get(name).copied()
    }

    pub fn set_policy(&mut self, name: String, protocols: Protocols) -> Result<(), Error> {
        if !valid_name(&name)
            || protocols.empty()
            || (self.policies.len() == MAX_POLICIES && !self.policies.contains_key(&name))
        {
            return Err(Error::InvalidInspection);
        }
        self.policies.insert(name, protocols);
        Ok(())
    }

    pub fn remove_policy(&mut self, name: &str) -> Result<bool, Error> {
        if self.bindings.iter().any(|b| b.name == name) {
            return Err(Error::InvalidInspection);
        }
        Ok(self.policies.remove(name).is_some())
    }

    pub fn bind(
        &mut self,
        port: u16,
        direction: Direction,
        name: Option<&str>,
    ) -> Result<(), Error> {
        let index = self
            .bindings
            .binary_search_by_key(&(port, direction), |b| (b.port, b.direction));
        if let Some(name) = name {
            if !self.policies.contains_key(name) {
                return Err(Error::InvalidInspection);
            }
            match index {
                Ok(i) => self.bindings[i].name = name.into(),
                Err(i) if self.bindings.len() < MAX_BINDINGS => self.bindings.insert(
                    i,
                    Binding {
                        port,
                        direction,
                        name: name.into(),
                    },
                ),
                Err(_) => return Err(Error::InvalidInspection),
            }
        } else if let Ok(i) = index {
            self.bindings.remove(i);
        }
        Ok(())
    }

    pub fn binding(&self, port: u16, direction: Direction) -> Option<(&str, Protocols)> {
        let index = self
            .bindings
            .binary_search_by_key(&(port, direction), |b| (b.port, b.direction))
            .ok()?;
        let name = &self.bindings[index].name;
        Some((name.as_str(), self.policy(name)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configuration_rejects_dangling_references_and_keeps_directions_separate() {
        let mut policy = Config::default();
        assert!(policy.bind(1, Direction::In, Some("Inside")).is_err());
        let protocols = Protocols {
            icmp: true,
            tcp: false,
        };
        policy.set_policy("Inside".into(), protocols).unwrap();
        policy.bind(1, Direction::In, Some("Inside")).unwrap();
        assert_eq!(
            policy.binding(1, Direction::In),
            Some(("Inside", protocols))
        );
        assert_eq!(policy.binding(1, Direction::Out), None);
        let before = policy.clone();
        assert!(policy.remove_policy("Inside").is_err());
        assert!(policy.set_policy("bad name".into(), protocols).is_err());
        assert_eq!(policy, before);
        policy.bind(1, Direction::In, None).unwrap();
        assert_eq!(policy.remove_policy("Inside"), Ok(true));
        assert_eq!(policy, Config::default());
    }
}
