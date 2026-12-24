//! Saved switch port-channel membership. Negotiated state is never persisted.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_GROUPS: u8 = 16;
pub const MAX_MEMBERS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Id(u8);

impl Id {
    pub fn new(value: u8) -> Option<Self> {
        (1..=MAX_GROUPS).contains(&value).then_some(Self(value))
    }
}

impl TryFrom<u8> for Id {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("port-channel ID outside supported range")
    }
}

impl From<Id> for u8 {
    fn from(value: Id) -> Self {
        value.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    On,
    LacpActive,
    LacpPassive,
    PagpDesirable,
    PagpAuto,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    GroupExists,
    DuplicatePort,
    MemberCount,
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::GroupExists => "port-channel ID is already present",
            Self::DuplicatePort => "a port may belong to exactly one port-channel",
            Self::MemberCount => "expected 1 to 8 ports in each port-channel",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "GroupSpec")]
pub struct Group {
    id: Id,
    mode: Mode,
    members: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupSpec {
    id: Id,
    mode: Mode,
    members: Vec<u16>,
}

impl TryFrom<GroupSpec> for Group {
    type Error = Error;

    fn try_from(value: GroupSpec) -> Result<Self, Self::Error> {
        Self::new(value.id, value.mode, value.members)
    }
}

impl Group {
    pub fn new(id: Id, mode: Mode, mut members: Vec<u16>) -> Result<Self, Error> {
        if !(1..=MAX_MEMBERS).contains(&members.len()) {
            return Err(Error::MemberCount);
        }
        members.sort_unstable();
        if members.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::DuplicatePort);
        }
        Ok(Self { id, mode, members })
    }

    pub fn id(&self) -> Id {
        self.id
    }
    pub fn mode(&self) -> Mode {
        self.mode
    }
    pub fn members(&self) -> &[u16] {
        &self.members
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigSpec")]
pub struct Config {
    groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigSpec {
    groups: Vec<Group>,
}

impl TryFrom<ConfigSpec> for Config {
    type Error = Error;

    fn try_from(spec: ConfigSpec) -> Result<Self, Self::Error> {
        let mut result = Self::default();
        for group in spec.groups {
            if result.group(group.id()).is_some() {
                return Err(Error::GroupExists);
            }
            result.set(group)?;
        }
        Ok(result)
    }
}

impl Config {
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn group(&self, id: Id) -> Option<&Group> {
        self.groups
            .binary_search_by_key(&id, Group::id)
            .ok()
            .map(|pos| &self.groups[pos])
    }

    pub fn member(&self, port: u16) -> Option<&Group> {
        self.groups
            .iter()
            .find(|group| group.members.binary_search(&port).is_ok())
    }

    pub fn set(&mut self, group: Group) -> Result<(), Error> {
        let members: BTreeSet<_> = group.members.iter().collect();
        if self
            .groups
            .iter()
            .filter(|old| old.id() != group.id())
            .any(|old| old.members.iter().any(|port| members.contains(port)))
        {
            return Err(Error::DuplicatePort);
        }
        match self.groups.binary_search_by_key(&group.id(), Group::id) {
            Ok(pos) => self.groups[pos] = group,
            Err(pos) => self.groups.insert(pos, group),
        }
        Ok(())
    }

    pub fn remove(&mut self, id: Id) -> Option<Group> {
        self.groups
            .binary_search_by_key(&id, Group::id)
            .ok()
            .map(|pos| self.groups.remove(pos))
    }
}
