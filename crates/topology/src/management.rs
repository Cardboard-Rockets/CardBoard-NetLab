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
    Aux,
    /// Legacy whole-line policy and registry selector.
    Vty,
    VtyRange {
        first: u8,
        last: u8,
    },
}
impl LineKind {
    pub fn vty_range(self) -> Option<(u8, u8)> {
        match self {
            Self::Vty => Some((0, 15)),
            Self::VtyRange { first, last } if first <= last && last <= 15 => Some((first, last)),
            _ => None,
        }
    }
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
pub struct VtyPolicy {
    pub line: Line,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_class: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_password: Option<Secret>,
    #[serde(default)]
    pub console: Line,
    #[serde(default, skip_serializing_if = "is_default_line")]
    pub aux: Line,
    // Legacy project files save a shared VTY policy in these fields. The
    // policy now also serves as line 0 / inherited default. Sparse overrides
    // distinguish each remaining line without changing old file behaviour.
    pub vty: Line,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vty_overrides: BTreeMap<u8, VtyPolicy>,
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
            enable_password: None,
            console: Line::default(),
            aux: Line::default(),
            vty: Line {
                login: Login::Password,
                password: None,
            },
            vty_overrides: BTreeMap::new(),
            transport: Transport::Telnet,
            users: BTreeMap::new(),
            access_class: None,
            domain: None,
            ssh_keys: false,
            gateway: None,
        }
    }
}
fn is_default_line(line: &Line) -> bool {
    line == &Line::default()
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
            && self.vty_overrides.iter().all(|(&index, policy)| {
                (1..=15).contains(&index)
                    && policy.access_class.as_deref().is_none_or(valid_name)
                    && *policy != self.baseline_vty()
            })
            && self.domain.as_ref().is_none_or(|name| {
                !name.is_empty()
                    && name.len() <= 96
                    && name
                        .bytes()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-'))
            })
            && self.gateway.is_none_or(crate::HostIpv4::valid_address)
    }
    pub fn enable_credential(&self) -> Option<&Secret> {
        self.enable_secret
            .as_ref()
            .or(self.enable_password.as_ref())
    }
    fn baseline_vty(&self) -> VtyPolicy {
        VtyPolicy {
            line: self.vty.clone(),
            transport: self.transport,
            access_class: self.access_class.clone(),
        }
    }
    pub fn vty_policy(&self, index: u8) -> Option<VtyPolicy> {
        (index <= 15).then(|| {
            self.vty_overrides
                .get(&index)
                .cloned()
                .unwrap_or_else(|| self.baseline_vty())
        })
    }
    /// Edit only the specified IOS line range. Materialize the old policies
    /// before changing line 0; otherwise its new policy would wrongly leak
    /// into every inherited line. Keep the sparse representation canonical.
    pub fn edit_vty(&mut self, kind: LineKind, mut update: impl FnMut(&mut VtyPolicy)) -> bool {
        let Some((first, last)) = kind.vty_range() else {
            return false;
        };
        let mut policies: Vec<_> = (0..=15)
            .filter_map(|index| self.vty_policy(index))
            .collect();
        for index in first..=last {
            update(&mut policies[usize::from(index)]);
        }
        let base = policies.remove(0);
        self.vty_overrides = policies
            .into_iter()
            .enumerate()
            .filter(|(_, policy)| *policy != base)
            .map(|(index, policy)| ((index + 1) as u8, policy))
            .collect();
        self.vty = base.line;
        self.transport = base.transport;
        self.access_class = base.access_class;
        true
    }
    pub fn edit_line(&mut self, kind: LineKind, mut update: impl FnMut(&mut Line)) -> bool {
        match kind {
            LineKind::Console => {
                update(&mut self.console);
                true
            }
            LineKind::Aux => {
                update(&mut self.aux);
                true
            }
            _ => self.edit_vty(kind, |policy| update(&mut policy.line)),
        }
    }
    pub fn line(&self, kind: LineKind) -> &Line {
        match kind {
            LineKind::Console => &self.console,
            LineKind::Aux => &self.aux,
            LineKind::Vty => &self.vty,
            LineKind::VtyRange { first, .. } => self
                .vty_overrides
                .get(&first)
                .map(|policy| &policy.line)
                .unwrap_or(&self.vty),
        }
    }
    /// One deterministic management transaction selects the lowest
    /// transport-capable VTY. A failed ACL/password never falls through to a
    /// weaker line. Concurrent slot occupancy is not modelled.
    pub fn selected_vty(&self, protocol: Protocol) -> Option<(u8, VtyPolicy)> {
        if protocol == Protocol::Ssh && !(self.ssh_keys && self.domain.is_some()) {
            return None;
        }
        (0..=15).find_map(|index| {
            self.vty_policy(index)
                .filter(|policy| policy.transport.allows(protocol))
                .map(|policy| (index, policy))
        })
    }
    pub fn remote_enabled(&self, protocol: Protocol) -> bool {
        self.selected_vty(protocol).is_some()
    }
    fn authenticate_line(&self, line: &Line, username: &str, password: &str) -> Option<u8> {
        match line.login {
            Login::None => Some(1),
            Login::Password => line.password.as_ref()?.matches(password).then_some(1),
            Login::Local => self
                .users
                .get(username)
                .filter(|user| user.password.matches(password))
                .map(|user| user.privilege),
        }
    }
    /// Return the user's CLI privilege, or deny. Remote unauthenticated
    /// sessions are allowed only after the explicit Cisco-like "no login".
    pub fn authenticate(&self, kind: LineKind, username: &str, password: &str) -> Option<u8> {
        if matches!(kind, LineKind::VtyRange { .. }) && kind.vty_range().is_none() {
            return None;
        }
        self.authenticate_line(self.line(kind), username, password)
    }
    pub fn authenticate_remote(
        &self,
        protocol: Protocol,
        username: &str,
        password: &str,
    ) -> Option<u8> {
        self.authenticate_line(&self.selected_vty(protocol)?.1.line, username, password)
    }
    pub fn has_extended_lines(&self) -> bool {
        self.enable_password.is_some()
            || !self.vty_overrides.is_empty()
            || self.aux != Line::default()
    }
}
