//! Saved settings for one common spanning tree. Port roles and timers are runtime only.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Stp,
    Rstp,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct Priority(u16);

impl Priority {
    pub const DEFAULT: Self = Self(32_768);

    pub fn new(value: u16) -> Option<Self> {
        (value <= 61_440 && value.is_multiple_of(4_096)).then_some(Self(value))
    }
}

impl TryFrom<u16> for Priority {
    type Error = &'static str;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("bridge priority must be 0..61440 in steps of 4096")
    }
}

impl From<Priority> for u16 {
    fn from(value: Priority) -> Self {
        value.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct PathCost(u32);

impl PathCost {
    pub fn new(value: u32) -> Option<Self> {
        (1..=200_000_000).contains(&value).then_some(Self(value))
    }
}

impl TryFrom<u32> for PathCost {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("spanning tree path cost must be 1..200000000")
    }
}

impl From<PathCost> for u32 {
    fn from(value: PathCost) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    path_cost: BTreeMap<u16, PathCost>,
}

impl Config {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            priority: Priority::DEFAULT,
            path_cost: BTreeMap::new(),
        }
    }

    pub fn path_cost(&self, port: u16) -> Option<PathCost> {
        self.path_cost.get(&port).copied()
    }

    pub fn set_path_cost(&mut self, port: u16, cost: Option<PathCost>) {
        if let Some(cost) = cost {
            self.path_cost.insert(port, cost);
        } else {
            self.path_cost.remove(&port);
        }
    }

    pub fn path_costs(&self) -> impl Iterator<Item = (u16, PathCost)> + '_ {
        self.path_cost.iter().map(|(&port, &cost)| (port, cost))
    }
}
