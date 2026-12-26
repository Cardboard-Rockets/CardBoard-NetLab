//! Settings for an offline wireless association lesson. No real radios,
//! host networking or authentication handshakes. Optional educational
//! passphrases are project configuration, not real network credentials.
use crate::{Error, HostIpv4};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Identity of one authenticated radio attachment in a disposable packet
/// snapshot. Synthetic Ethernet link IDs may be renumbered when other clients
/// join. The AP, authentication generation and physical uplink must not change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketAttachment {
    pub ap: crate::NodeId,
    pub session: u64,
    pub uplink: Option<crate::LinkId>,
}

pub const MAX_NAME_BYTES: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct NetworkName(String);

impl NetworkName {
    pub fn new(value: &str) -> Option<Self> {
        if value.trim().is_empty()
            || value.len() > MAX_NAME_BYTES
            || value.chars().any(char::is_control)
        {
            return None;
        }
        Some(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for NetworkName {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value).ok_or(
            "wireless lesson name must be 1–32 UTF-8 bytes and contain no control characters",
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Role {
    AccessPoint,
    Client,
}

/// Teaching labels, not an implementation of these security protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Lesson {
    Open,
    Wpa,
    Wpa2,
    Wpa3,
}

/// An IPv4 address for the simulated radio, independent of all wired ports.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "HostIpv4")]
pub struct Ipv4(HostIpv4);

impl Ipv4 {
    pub fn new(address: Ipv4Addr, prefix: u8) -> Result<Self, Error> {
        let address = HostIpv4::new(address, prefix)?;
        if prefix < 31 {
            let host = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
            let host_part = u32::from(address.address()) & host;
            if host_part == 0 || host_part == host {
                return Err(Error::InvalidIpv4);
            }
        }
        Ok(Self(address))
    }

    pub fn address(self) -> Ipv4Addr {
        self.0.address()
    }

    pub fn prefix(self) -> u8 {
        self.0.prefix()
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        let mask = u32::MAX
            .checked_shl(32 - u32::from(self.prefix()))
            .unwrap_or(0);
        (u32::from(self.address()) & mask) == (u32::from(address) & mask)
    }
}

impl TryFrom<HostIpv4> for Ipv4 {
    type Error = &'static str;

    fn try_from(value: HostIpv4) -> Result<Self, Self::Error> {
        Self::new(value.address(), value.prefix())
            .map_err(|_| "invalid virtual wireless IPv4 address")
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Passphrase(String);

impl Passphrase {
    pub fn new(value: &str) -> Option<Self> {
        (8..=63).contains(&value.len()).then_some(())?;
        (!value.chars().any(char::is_control)).then(|| Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl TryFrom<String> for Passphrase {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::new(&s).ok_or("wireless passphrase must be 8–63 bytes without controls")
    }
}
impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase([redacted])")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub role: Role,
    pub network: NetworkName,
    pub lesson: Lesson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<Passphrase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4>,
}
