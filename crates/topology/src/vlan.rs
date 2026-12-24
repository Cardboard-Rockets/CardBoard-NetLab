//! Typed, offline Ethernet switching policy. Changing this policy does not send frames.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct Id(u16);

impl Id {
    pub const DEFAULT: Self = Self(1);
    pub const MAX: u16 = 4094;

    pub fn new(value: u16) -> Option<Self> {
        (1..=Self::MAX).contains(&value).then_some(Self(value))
    }
}

impl TryFrom<u16> for Id {
    type Error = &'static str;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("VLAN ID must be in 1..=4094")
    }
}

impl From<Id> for u16 {
    fn from(value: Id) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Registry(BTreeMap<Id, String>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    InvalidName,
    DefaultVlan,
}

impl Registry {
    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }

    pub fn entries(&self) -> impl Iterator<Item = (Id, &str)> {
        let default = (!self.0.contains_key(&Id::DEFAULT)).then_some((Id::DEFAULT, "default"));
        default
            .into_iter()
            .chain(self.0.iter().map(|(&id, name)| (id, name.as_str())))
    }

    pub fn contains(&self, id: Id) -> bool {
        id == Id::DEFAULT || self.0.contains_key(&id)
    }

    pub fn name(&self, id: Id) -> Option<&str> {
        self.0
            .get(&id)
            .map(String::as_str)
            .or((id == Id::DEFAULT).then_some("default"))
    }

    pub fn configure(&mut self, id: Id, name: String) -> Result<(), RegistryError> {
        if !Self::valid_name(&name) {
            return Err(RegistryError::InvalidName);
        }
        if id == Id::DEFAULT && name == "default" {
            self.0.remove(&id);
        } else {
            self.0.insert(id, name);
        }
        Ok(())
    }

    pub fn remove(&mut self, id: Id) -> Result<bool, RegistryError> {
        if id == Id::DEFAULT {
            return Err(RegistryError::DefaultVlan);
        }
        Ok(self.0.remove(&id).is_some())
    }
}

/// A trunk either explicitly admits a set, or admits all IDs minus exceptions.
/// Negated form keeps "all except 3" compact and meaningful after registry edits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Allowed {
    Only(BTreeSet<Id>),
    Except(BTreeSet<Id>),
}

impl Default for Allowed {
    fn default() -> Self {
        Self::Except(BTreeSet::new())
    }
}

impl Allowed {
    pub fn contains(&self, id: Id) -> bool {
        match self {
            Self::Only(set) => set.contains(&id),
            Self::Except(set) => !set.contains(&id),
        }
    }

    pub fn set(&mut self, id: Id, allowed: bool) {
        let (set, insert) = match self {
            Self::Only(set) => (set, allowed),
            Self::Except(set) => (set, !allowed),
        };
        if insert {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Port {
    Access { id: Id },
    Trunk { native: Id, allowed: Allowed },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Untagged,
    Dot1q(Id),
}

impl Default for Port {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Port {
    const DEFAULT: Self = Self::Access { id: Id::DEFAULT };

    pub fn ingress(&self, tag: Tag, registry: &Registry) -> Option<Id> {
        let id = match (self, tag) {
            (Self::Access { .. }, Tag::Dot1q(_)) => return None,
            (Self::Access { id }, Tag::Untagged) => *id,
            (Self::Trunk { native, .. }, Tag::Untagged) => *native,
            (Self::Trunk { .. }, Tag::Dot1q(id)) => id,
        };
        self.egress(id, registry).map(|_| id)
    }

    pub fn egress(&self, id: Id, registry: &Registry) -> Option<Tag> {
        if !registry.contains(id) {
            return None;
        }
        match self {
            Self::Access { id: local } if *local == id => Some(Tag::Untagged),
            Self::Trunk { native, allowed } if allowed.contains(id) => Some(if *native == id {
                Tag::Untagged
            } else {
                Tag::Dot1q(id)
            }),
            _ => None,
        }
    }
}

/// Running or startup switch policy. Runtime MAC learning belongs elsewhere.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchConfig {
    #[serde(default, skip_serializing_if = "registry_is_default")]
    registry: Registry,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ports: BTreeMap<u16, Port>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    voice_ports: BTreeMap<u16, Id>,
}

fn registry_is_default(registry: &Registry) -> bool {
    registry.0.is_empty()
}

impl SwitchConfig {
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut Registry {
        &mut self.registry
    }

    pub fn port(&self, port: u16) -> Port {
        self.port_policy(port).clone()
    }

    pub fn port_policy(&self, port: u16) -> &Port {
        self.ports.get(&port).unwrap_or(&Port::DEFAULT)
    }

    pub fn ingress(&self, port: u16, tag: Tag) -> Option<Id> {
        self.port_policy(port).ingress(tag, &self.registry)
    }

    pub fn egress(&self, port: u16, id: Id) -> Option<Tag> {
        self.port_policy(port).egress(id, &self.registry)
    }

    /// Voice VLAN on a dedicated phone-facing access port. Ordinary wired
    /// hosts continue to use the data access VLAN, not this voice setting.
    pub fn voice_vlan(&self, port: u16) -> Option<Id> {
        self.voice_ports.get(&port).copied()
    }
    pub fn set_voice_vlan(&mut self, port: u16, voice: Option<Id>) {
        if let Some(id) = voice {
            self.voice_ports.insert(port, id);
        } else {
            self.voice_ports.remove(&port);
        }
    }

    pub fn set_port(&mut self, port: u16, setting: Port) {
        if setting == Port::default() {
            self.ports.remove(&port);
        } else {
            self.ports.insert(port, setting);
        }
    }

    pub(crate) fn valid(&self, is_copper: impl Fn(u16) -> bool) -> bool {
        self.registry.0.iter().all(|(&id, name)| {
            Registry::valid_name(name) && (id != Id::DEFAULT || name != "default")
        }) && self
            .ports
            .iter()
            .all(|(&port, setting)| is_copper(port) && *setting != Port::default())
            && self
                .voice_ports
                .keys()
                .all(|&port| is_copper(port) && matches!(self.port(port), Port::Access { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_access_carries_legacy_untagged_only() {
        let registry = Registry::default();
        let port = Port::default();
        assert_eq!(registry.name(Id::DEFAULT), Some("default"));
        assert_eq!(port.ingress(Tag::Untagged, &registry), Some(Id::DEFAULT));
        assert_eq!(port.ingress(Tag::Dot1q(Id::DEFAULT), &registry), None);
        assert_eq!(port.egress(Id::DEFAULT, &registry), Some(Tag::Untagged));
        assert!(Id::new(0).is_none());
        assert!(Id::new(4095).is_none());
        assert!(Id::new(4094).is_some());
    }

    #[test]
    fn trunk_tags_and_prunes_in_both_directions() {
        let mut registry = Registry::default();
        let two = Id::new(2).unwrap();
        let three = Id::new(3).unwrap();
        registry.configure(two, "two".into()).unwrap();
        registry.configure(three, "three".into()).unwrap();
        let mut allowed = Allowed::default();
        allowed.set(three, false);
        let trunk = Port::Trunk {
            native: Id::DEFAULT,
            allowed,
        };
        assert_eq!(trunk.ingress(Tag::Untagged, &registry), Some(Id::DEFAULT));
        assert_eq!(trunk.egress(Id::DEFAULT, &registry), Some(Tag::Untagged));
        assert_eq!(trunk.ingress(Tag::Dot1q(two), &registry), Some(two));
        assert_eq!(trunk.egress(two, &registry), Some(Tag::Dot1q(two)));
        assert_eq!(trunk.ingress(Tag::Dot1q(three), &registry), None);
        assert_eq!(trunk.egress(three, &registry), None);
        assert!(registry.remove(two).unwrap());
        assert_eq!(trunk.ingress(Tag::Dot1q(two), &registry), None);
        assert_eq!(trunk.egress(two, &registry), None);
    }

    #[test]
    fn access_membership_never_falls_back_to_default() {
        let mut registry = Registry::default();
        let three = Id::new(3).unwrap();
        let access = Port::Access { id: three };
        assert_eq!(access.ingress(Tag::Untagged, &registry), None);
        assert_eq!(
            registry.configure(three, "not a token".into()),
            Err(RegistryError::InvalidName)
        );
        registry.configure(three, "workshop-three".into()).unwrap();
        assert_eq!(access.ingress(Tag::Untagged, &registry), Some(three));
        assert_eq!(access.egress(Id::DEFAULT, &registry), None);
        assert_eq!(access.egress(three, &registry), Some(Tag::Untagged));
        assert_eq!(
            registry.remove(Id::DEFAULT),
            Err(RegistryError::DefaultVlan)
        );
        let trunk = Port::Trunk {
            native: three,
            allowed: Allowed::Only(BTreeSet::new()),
        };
        assert_eq!(trunk.ingress(Tag::Untagged, &registry), None);
        assert_eq!(trunk.egress(three, &registry), None);
    }
}
