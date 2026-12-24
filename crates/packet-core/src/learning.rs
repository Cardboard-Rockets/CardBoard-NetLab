//! Bounded VLAN-scoped Ethernet learning, independent of the frame payload.

use crate::{Mac, Timed, VlanId};
use netlab_simulation_core::Tick;
use netlab_topology::NodeId;
use std::collections::BTreeMap;

pub(super) const MAC_LIFETIME: Tick = Tick(300);
pub(super) const MAX_LEARNED_MACS: usize = 4096;
type Key = (NodeId, VlanId, Mac);

pub(crate) struct Table<Path> {
    entries: BTreeMap<Key, Timed<Path>>,
}

impl<Path> Default for Table<Path> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

impl<Path: Copy + Eq> Table<Path> {
    /// Returns whether a fresh entry appeared or changed path.
    pub(crate) fn learn(&mut self, key: Key, path: Path, now: Tick) -> bool {
        if key.2.0[0] & 1 != 0 {
            return false;
        }
        if self.entries.len() >= MAX_LEARNED_MACS && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, entry| entry.fresh(now, MAC_LIFETIME).is_some());
        }
        if self.entries.len() >= MAX_LEARNED_MACS && !self.entries.contains_key(&key) {
            return false;
        }
        let previous = self.entries.insert(
            key,
            Timed {
                value: path,
                seen: now,
            },
        );
        previous.and_then(|entry| entry.fresh(now, MAC_LIFETIME)) != Some(path)
    }

    pub(crate) fn lookup(&self, key: Key, now: Tick) -> Option<Path> {
        self.entries.get(&key)?.fresh(now, MAC_LIFETIME)
    }

    pub(crate) fn forget(&mut self, key: Key) {
        self.entries.remove(&key);
    }

    pub(crate) fn forget_path(&mut self, path: Path) {
        self.entries.retain(|_, entry| entry.value != path);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    #[test]
    fn refresh_move_expiry_and_invalidation_are_payload_independent() {
        let mut project = Project::default();
        let Applied::NodeAdded(switch) = project
            .apply(Command::Add {
                profile: Profile::Switch,
                name: "Switch".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("switch not created")
        };
        let key = (switch, VlanId::DEFAULT, Mac([2, 0, 0, 0, 0, 1]));
        let multicast = (switch, VlanId::DEFAULT, Mac([0x33, 0x33, 0, 0, 0, 1]));
        let mut table = Table::default();
        assert!(!table.learn(multicast, 1, Tick(0)));
        assert_eq!(table.lookup(multicast, Tick(0)), None);
        assert!(table.learn(key, 1, Tick(5)));
        assert!(!table.learn(key, 1, Tick(6)));
        assert_eq!(table.lookup(key, Tick(305)), Some(1));
        assert_eq!(table.lookup(key, Tick(306)), None);
        assert!(table.learn(key, 1, Tick(306)));
        assert!(table.learn(key, 2, Tick(307)));
        table.forget_path(1);
        assert_eq!(table.lookup(key, Tick(307)), Some(2));
        table.forget_path(2);
        assert!(table.is_empty());
    }
}
