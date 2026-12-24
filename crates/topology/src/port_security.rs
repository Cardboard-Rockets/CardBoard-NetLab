//! Administrative settings for access-port source admission in the virtual switch.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ADDRESSES: u8 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Violation {
    Protect,
    Restrict,
    Shutdown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "PortInput")]
pub struct Port {
    maximum: u8,
    violation: Violation,
    addresses: BTreeSet<[u8; 6]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortInput {
    maximum: u8,
    violation: Violation,
    addresses: Vec<[u8; 6]>,
}

impl TryFrom<PortInput> for Port {
    type Error = &'static str;

    fn try_from(input: PortInput) -> Result<Self, Self::Error> {
        Self::new(input.maximum, input.violation, input.addresses)
    }
}

impl Port {
    pub fn new(
        maximum: u8,
        violation: Violation,
        addresses: Vec<[u8; 6]>,
    ) -> Result<Self, &'static str> {
        if !(1..=MAX_ADDRESSES).contains(&maximum) || addresses.len() > usize::from(maximum) {
            return Err("invalid secure address limit");
        }
        let count = addresses.len();
        let addresses: BTreeSet<_> = addresses.into_iter().collect();
        if addresses.len() != count || addresses.iter().any(|a| a[0] & 1 != 0 || *a == [0; 6]) {
            return Err("secure addresses must be distinct nonzero individual addresses");
        }
        Ok(Self {
            maximum,
            violation,
            addresses,
        })
    }

    pub fn maximum(&self) -> u8 {
        self.maximum
    }

    pub fn violation(&self) -> Violation {
        self.violation
    }

    pub fn addresses(&self) -> &BTreeSet<[u8; 6]> {
        &self.addresses
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    ports: BTreeMap<u16, Port>,
}

impl Config {
    pub fn is_empty(&self) -> bool {
        self.ports.is_empty()
    }

    pub fn ports(&self) -> impl Iterator<Item = (u16, &Port)> {
        self.ports.iter().map(|(&id, policy)| (id, policy))
    }

    pub fn port(&self, id: u16) -> Option<&Port> {
        self.ports.get(&id)
    }

    pub fn set_port(&mut self, id: u16, policy: Option<Port>) {
        if let Some(policy) = policy {
            self.ports.insert(id, policy);
        } else {
            self.ports.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_limit_and_identity_are_validated() {
        let a = [2, 0, 0, 0, 0, 1];
        for (maximum, addresses) in [
            (0, vec![]),
            (33, vec![]),
            (1, vec![a, [2, 0, 0, 0, 0, 2]]),
            (2, vec![a, a]),
            (1, vec![[0; 6]]),
            (1, vec![[255; 6]]),
        ] {
            assert!(Port::new(maximum, Violation::Protect, addresses).is_err());
        }
        assert!(Port::new(1, Violation::Restrict, vec![a]).is_ok());
    }
}
