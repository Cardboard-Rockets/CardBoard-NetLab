//! Policy data for simulated remote administration. No sockets, credentials,
//! cryptography, transport bytes, or runtime sessions are stored here.
use serde::{Deserialize, Serialize};

pub const MIN_IDLE_SECONDS: u16 = 5;
pub const MAX_IDLE_SECONDS: u16 = 300;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Profile {
    /// Label for a teaching scenario, not a wire-compatible SSH endpoint.
    SshExercise,
    /// Label for a teaching scenario, not a wire-compatible Telnet endpoint.
    TelnetExercise,
    EitherExercise,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    interface: u16,
    profile: Profile,
    idle_seconds: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    interface: u16,
    profile: Profile,
    idle_seconds: u16,
}

impl Config {
    pub const fn new(interface: u16, profile: Profile, idle_seconds: u16) -> Option<Self> {
        if idle_seconds < MIN_IDLE_SECONDS || idle_seconds > MAX_IDLE_SECONDS {
            return None;
        }
        Some(Self {
            interface,
            profile,
            idle_seconds,
        })
    }

    pub const fn interface(self) -> u16 {
        self.interface
    }
    pub const fn profile(self) -> Profile {
        self.profile
    }
    pub const fn idle_seconds(self) -> u16 {
        self.idle_seconds
    }
}

impl TryFrom<ConfigData> for Config {
    type Error = &'static str;

    fn try_from(data: ConfigData) -> Result<Self, Self::Error> {
        Self::new(data.interface, data.profile, data.idle_seconds)
            .ok_or("virtual console idle time must be 5–300 seconds")
    }
}
