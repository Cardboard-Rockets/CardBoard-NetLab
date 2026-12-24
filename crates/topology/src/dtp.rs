//! Administrative settings for opt-in virtual trunk negotiation.
//! The forwarding state does not belong to the saved topology.
use crate::vlan::{Allowed, Id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Mode {
    Auto,
    Desirable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Port {
    /// Keep the configured access policy until an eligible peer negotiates.
    Dynamic {
        mode: Mode,
        native: Id,
        allowed: Allowed,
    },
    /// Use the already configured static trunk and offer it to a dynamic peer.
    OfferTrunk,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Config(BTreeMap<u16, Port>);

impl Config {
    pub fn port(&self, port: u16) -> Option<&Port> {
        self.0.get(&port)
    }

    pub fn ports(&self) -> impl Iterator<Item = (u16, &Port)> {
        self.0.iter().map(|(&port, setting)| (port, setting))
    }

    pub fn set_port(&mut self, port: u16, setting: Option<Port>) {
        if let Some(setting) = setting {
            self.0.insert(port, setting);
        } else {
            self.0.remove(&port);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
