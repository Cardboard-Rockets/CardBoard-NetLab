//! Administrative settings for link-local discovery in the virtual topology.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Protocol {
    Cdp,
    Lldp,
}

impl Protocol {
    pub fn interval_seconds(self) -> u64 {
        match self {
            Self::Cdp => 60,
            Self::Lldp => 30,
        }
    }

    pub fn hold_seconds(self) -> u64 {
        match self {
            Self::Cdp => 180,
            Self::Lldp => 120,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    Off,
    Transmit,
    Receive,
    #[default]
    Both,
}

impl Direction {
    pub fn sends(self) -> bool {
        matches!(self, Self::Transmit | Self::Both)
    }

    pub fn receives(self) -> bool {
        matches!(self, Self::Receive | Self::Both)
    }

    fn is_both(&self) -> bool {
        *self == Self::Both
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Port {
    /// Disable both directions of CDP on this interface when CDP is on globally.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cdp_disabled: bool,
    #[serde(skip_serializing_if = "Direction::is_both")]
    pub lldp: Direction,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cdp_enabled: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub lldp_enabled: bool,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    ports: BTreeMap<u16, Port>,
}

impl Config {
    pub fn is_empty(&self) -> bool {
        !self.cdp_enabled && !self.lldp_enabled && self.ports.is_empty()
    }

    pub fn ports(&self) -> impl Iterator<Item = (u16, Port)> + '_ {
        self.ports.iter().map(|(&id, &policy)| (id, policy))
    }

    pub fn port(&self, id: u16) -> Port {
        self.ports.get(&id).copied().unwrap_or_default()
    }

    pub fn set_port(&mut self, port: u16, policy: Port) {
        if policy == Port::default() {
            self.ports.remove(&port);
        } else {
            self.ports.insert(port, policy);
        }
    }

    pub fn direction(&self, protocol: Protocol, port: u16) -> Direction {
        let policy = self.port(port);
        match protocol {
            Protocol::Cdp if self.cdp_enabled && !policy.cdp_disabled => Direction::Both,
            Protocol::Lldp if self.lldp_enabled => policy.lldp,
            _ => Direction::Off,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_overrides_are_directional_and_remain_when_globally_disabled() {
        let mut cfg = Config::default();
        assert_eq!(cfg.direction(Protocol::Cdp, 2), Direction::Off);
        assert_eq!(cfg.direction(Protocol::Lldp, 2), Direction::Off);
        cfg.set_port(
            2,
            Port {
                cdp_disabled: true,
                lldp: Direction::Receive,
            },
        );
        assert!(!cfg.is_empty());
        assert_eq!(cfg.direction(Protocol::Lldp, 2), Direction::Off);
        cfg.cdp_enabled = true;
        cfg.lldp_enabled = true;
        assert_eq!(cfg.direction(Protocol::Cdp, 1), Direction::Both);
        assert_eq!(cfg.direction(Protocol::Cdp, 2), Direction::Off);
        assert!(!cfg.direction(Protocol::Lldp, 2).sends());
        assert!(cfg.direction(Protocol::Lldp, 2).receives());
        cfg.set_port(2, Port::default());
        assert_eq!(cfg.ports().count(), 0);
        assert_eq!(cfg.direction(Protocol::Lldp, 2), Direction::Both);
    }
}
