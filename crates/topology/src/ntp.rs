//! Persisted settings for a simulation-only clock source.
use serde::{Deserialize, Serialize};

pub const MAX_OFFSET_MS: i32 = 86_400_000;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    pub enabled: bool,
    offset_ms: i32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    enabled: bool,
    offset_ms: i32,
}

impl Config {
    pub const fn new(enabled: bool, offset_ms: i32) -> Option<Self> {
        if offset_ms < -MAX_OFFSET_MS || offset_ms > MAX_OFFSET_MS {
            return None;
        }
        Some(Self { enabled, offset_ms })
    }

    pub const fn offset_ms(self) -> i32 {
        self.offset_ms
    }
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        Self::new(data.enabled, data.offset_ms).ok_or("virtual NTP offset exceeds one day")
    }
}
