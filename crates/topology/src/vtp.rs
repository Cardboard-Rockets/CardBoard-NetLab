//! Saved administration for the classroom VLAN distribution model.
//! Learned VLANs and advertisements never belong to this configuration.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Off,
    Server,
    Client,
    Transparent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    domain: String,
    mode: Mode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    domain: String,
    mode: Mode,
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        Self::new(data.domain, data.mode).ok_or("invalid virtual VLAN distribution domain")
    }
}

impl Config {
    /// An explicit domain can be retained while the protocol is Off.
    /// No domain is inferred from traffic or assigned to legacy projects.
    pub fn new(domain: String, mode: Mode) -> Option<Self> {
        if !(1..=32).contains(&domain.len())
            || !domain.as_bytes()[0].is_ascii_alphanumeric()
            || !domain
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return None;
        }
        Some(Self { domain, mode })
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }
}
