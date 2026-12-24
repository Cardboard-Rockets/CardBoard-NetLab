//! Persisted per-interface RIPng settings, independent from IPv4 RIP.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Advertise this connected prefix and exchange updates.
    Active,
    /// Advertise this connected prefix on other active interfaces, but do not
    /// send or learn updates on this interface.
    Passive,
}
