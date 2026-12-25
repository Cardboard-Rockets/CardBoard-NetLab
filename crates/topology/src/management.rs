//! Persisted lab device login policy. No real credentials or host transport.
//! The deterministic digest avoids storing entered lab passwords in cleartext;
//! it is deliberately not a production password storage format.
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Clone, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Secret(String);
impl std::fmt::Debug for Secret {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Secret([redacted])")
    }
}
impl Secret {
    pub fn from_password(password: &str) -> Option<Self> {
        if password.is_empty()
            || password.len() > 64
            || password
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(b"NetLab virtual lab password v1\0");
        digest.update(password.as_bytes());
        Some(Self(format!("{:x}", digest.finalize())))
    }
    pub fn from_digest(value: &str) -> Option<Self> {
        (value.len() == 64 && value.bytes().all(|c| c.is_ascii_hexdigit()))
            .then(|| Self(value.to_ascii_lowercase()))
    }
    pub fn digest(&self) -> &str {
        &self.0
    }
    pub fn matches(&self, value: &str) -> bool {
        Self::from_password(value).is_some_and(|candidate| {
            candidate
                .0
                .as_bytes()
                .iter()
                .zip(self.0.as_bytes())
                .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                == 0
        })
    }
}
impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_digest(&String::deserialize(deserializer)?)
            .ok_or_else(|| serde::de::Error::custom("invalid lab password digest"))
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Login {
    #[default]
    None,
    Password,
    Local,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Transport {
    None,
    #[default]
    Telnet,
    Ssh,
    Both,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Telnet,
    Ssh,
}
impl Protocol {
    pub fn port(self) -> std::num::NonZeroU16 {
        std::num::NonZeroU16::new(match self {
            Self::Telnet => 23,
            Self::Ssh => 22,
        })
        .unwrap()
    }
}
impl Transport {
    pub fn allows(self, protocol: Protocol) -> bool {
        matches!(
            (self, protocol),
            (Self::Both, _) | (Self::Telnet, Protocol::Telnet) | (Self::Ssh, Protocol::Ssh)
        )
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Console,
    Vty,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub login: Login,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub privilege: u8,
    pub password: Secret,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_secret: Option<Secret>,
    #[serde(default)]
    pub console: Line,
    pub vty: Line,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub users: BTreeMap<String, User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default)]
    pub ssh_keys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<Ipv4Addr>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            enable_secret: None,
            console: Line::default(),
            vty: Line {
                login: Login::Password,
                password: None,
            },
            transport: Transport::Telnet,
            users: BTreeMap::new(),
            access_class: None,
            domain: None,
            ssh_keys: false,
            gateway: None,
        }
    }
}
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}
impl Config {
    pub fn valid(&self) -> bool {
        self.users.len() <= 32
            && self
                .users
                .iter()
                .all(|(name, user)| valid_name(name) && user.privilege <= 15)
            && self.access_class.as_deref().is_none_or(valid_name)
            && self.domain.as_ref().is_none_or(|name| {
                !name.is_empty()
                    && name.len() <= 96
                    && name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-'))
            })
            && self.gateway.is_none_or(crate::HostIpv4::valid_address)
    }
    pub fn line(&self, kind: LineKind) -> &Line {
        match kind {
            LineKind::Console => &self.console,
            LineKind::Vty => &self.vty,
        }
    }
    pub fn line_mut(&mut self, kind: LineKind) -> &mut Line {
        match kind {
            LineKind::Console => &mut self.console,
            LineKind::Vty => &mut self.vty,
        }
    }
    pub fn remote_enabled(&self, protocol: Protocol) -> bool {
        self.transport.allows(protocol)
            && match protocol {
                Protocol::Telnet => true,
                Protocol::Ssh => self.ssh_keys && self.domain.is_some(),
            }
    }
    /// Return the user's CLI privilege, or deny. Remote unauthenticated
    /// sessions are allowed only after the explicit Cisco-like "no login".
    pub fn authenticate(&self, kind: LineKind, username: &str, password: &str) -> Option<u8> {
        match self.line(kind).login {
            Login::None => Some(1),
            Login::Password => self
                .line(kind)
                .password
                .as_ref()?
                .matches(password)
                .then_some(1),
            Login::Local => self
                .users
                .get(username)
                .filter(|user| user.password.matches(password))
                .map(|user| user.privilege),
        }
    }
}
