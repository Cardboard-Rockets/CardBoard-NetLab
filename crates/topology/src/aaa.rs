//! Settings for the offline AAA exercises. No accounts or secrets are persisted.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub network_enabled: bool,
    pub administration_enabled: bool,
}
