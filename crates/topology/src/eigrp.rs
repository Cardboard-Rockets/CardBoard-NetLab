//! Stored settings for the offline classic IPv4 EIGRP model.
use serde::{Deserialize, Serialize};
use std::num::{NonZeroU16, NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Active,
    /// Advertise this connected prefix without discovering neighbors here.
    Passive,
}

/// Explicit per-port opt-in. The teaching model uses one AS per router
/// configuration lane, and stores local metric inputs rather than live routes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interface {
    pub asn: NonZeroU16,
    pub mode: Mode,
    pub bandwidth_kbps: NonZeroU32,
    pub delay_tens_us: NonZeroU32,
}

pub(crate) fn same_as<'a>(ports: impl IntoIterator<Item = &'a Interface>) -> bool {
    let mut ports = ports.into_iter();
    let Some(first) = ports.next() else {
        return true;
    };
    ports.all(|other| other.asn == first.asn)
}
