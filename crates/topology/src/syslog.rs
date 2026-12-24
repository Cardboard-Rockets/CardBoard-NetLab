//! Saved settings for an offline collector, not its session journal.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    pub enabled: bool,
    max_severity: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    enabled: bool,
    max_severity: u8,
}

impl Config {
    pub const fn new(enabled: bool, max_severity: u8) -> Option<Self> {
        if max_severity > 7 {
            return None;
        }
        Some(Self {
            enabled,
            max_severity,
        })
    }

    pub const fn max_severity(self) -> u8 {
        self.max_severity
    }

    /// Smaller numbers indicate more urgent events; include the threshold.
    pub const fn accepts(self, severity: u8) -> bool {
        self.enabled && severity <= self.max_severity
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            max_severity: 7,
        }
    }
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        Self::new(data.enabled, data.max_severity).ok_or("virtual Syslog severity exceeds 7")
    }
}
