//! Stored settings for NetLab's independent virtual OSPF instances.
use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;

/// The teaching model uses v2 for IPv4 and v3 for IPv6.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Version {
    V2,
    V3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Active,
    /// Advertises an attached prefix without forming neighbors on this port.
    Passive,
}

/// Explicit opt-in; absence on an interface means OSPF is disabled.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    /// Area 0 is the backbone; all other IDs are separate areas.
    pub area: u32,
    pub cost: NonZeroU16,
    pub mode: Mode,
}
