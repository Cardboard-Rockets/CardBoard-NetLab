//! Runtime-only positive answers driven by virtual time.
//! No host time, network, persistent storage, or negative answer caching.

use super::{ExtraKind, MAX_RR_TTL, Name};
use netlab_topology::Endpoint;
use std::{collections::BTreeMap, net::Ipv4Addr};

const MAX_ENTRIES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RecordType {
    A,
    Aaaa,
    Cname,
    Extra(ExtraKind),
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key {
    pub client: Endpoint,
    pub server: Ipv4Addr,
    pub name: Name,
    pub record_type: RecordType,
}

#[derive(Debug)]
struct Entry<V> {
    expires: u64,
    value: V,
}

/// An isolated cache. The caller inserts only verified positive answers,
/// using the shortest TTL in any validated chain needed for that answer.
#[derive(Debug)]
pub struct PositiveCache<V> {
    seconds: u64,
    entries: BTreeMap<Key, Entry<V>>,
}

impl<V> Default for PositiveCache<V> {
    fn default() -> Self {
        Self {
            seconds: 0,
            entries: BTreeMap::new(),
        }
    }
}

impl<V> PositiveCache<V> {
    pub fn advance(&mut self, seconds: u64) {
        self.seconds = self.seconds.saturating_add(seconds);
        self.entries.retain(|_, entry| entry.expires > self.seconds);
    }

    pub fn seconds(&self) -> u64 {
        self.seconds
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn flush_client(&mut self, client: Endpoint) {
        self.entries.retain(|key, _| key.client != client);
    }

    pub fn get(&self, key: &Key) -> Option<(&V, u32)> {
        let entry = self.entries.get(key)?;
        let remaining = u32::try_from(entry.expires.saturating_sub(self.seconds)).ok()?;
        (remaining != 0).then_some((&entry.value, remaining))
    }

    /// Cache at the supplied TTL, never refreshing it on reads. Replacing a
    /// verified value whose TTL is zero invalidates any older entry for that key.
    pub fn put(&mut self, key: Key, value: V, ttl: u32) -> bool {
        if ttl > MAX_RR_TTL {
            return false;
        }
        let previous = self.entries.remove(&key);
        let Some(expires) = self
            .seconds
            .checked_add(u64::from(ttl))
            .filter(|_| ttl != 0)
        else {
            // Overflow cannot happen in these labs in practice, but an
            // unrepresentable expiration is not a permanent cache entry.
            return false;
        };
        if previous.is_none()
            && self.entries.len() >= MAX_ENTRIES
            && let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(key, entry)| (entry.expires, *key))
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&victim);
        }
        self.entries.insert(key, Entry { expires, value });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    fn key(client: u64, name: &str, record_type: RecordType) -> Key {
        let mut project = Project::default();
        let node = (0..client)
            .map(|index| {
                let Applied::NodeAdded(node) = project
                    .apply(Command::Add {
                        profile: Profile::Computer,
                        name: format!("PC{index}"),
                        position: Position { x: 0, y: 0 },
                    })
                    .unwrap()
                else {
                    unreachable!()
                };
                node
            })
            .last()
            .unwrap();
        Key {
            client: Endpoint { node, port: 0 },
            server: "198.51.100.30".parse().unwrap(),
            name: Name::parse(name).unwrap(),
            record_type,
        }
    }

    #[test]
    fn exact_expiry_canonical_keys_and_zero_ttl() {
        let mut cache = PositiveCache::default();
        let lower = key(1, "lab.example", RecordType::A);
        let upper = key(1, "LAB.Example.", RecordType::A);
        assert!(cache.put(lower.clone(), 42, 3));
        assert_eq!(cache.get(&upper), Some((&42, 3)));
        cache.advance(2);
        assert_eq!(cache.get(&upper), Some((&42, 1)));
        assert_eq!(cache.get(&lower), Some((&42, 1)));
        cache.advance(1);
        assert_eq!(cache.get(&lower), None);
        assert!(cache.put(lower.clone(), 42, 60));
        assert!(!cache.put(upper, 43, 0));
        assert_eq!(cache.get(&lower), None);
        assert!(!cache.put(lower.clone(), 99, MAX_RR_TTL + 1));
        cache.advance(u64::MAX - 2);
        assert!(!cache.put(lower.clone(), 99, 60));
        assert_eq!(cache.get(&lower), None);
    }

    #[test]
    fn client_server_type_and_owner_do_not_share_entries() {
        let mut cache = PositiveCache::default();
        let original = key(1, "zone.example", RecordType::Cname);
        let mut alternate = original.clone();
        alternate.server = "198.51.100.31".parse().unwrap();
        let another_client = key(2, "zone.example", RecordType::Cname);
        let another_kind = key(1, "zone.example", RecordType::Aaaa);
        let another_owner = key(1, "other.example", RecordType::Cname);
        assert!(cache.put(original.clone(), 7, 30));
        for other in [&alternate, &another_client, &another_kind, &another_owner] {
            assert_eq!(cache.get(other), None);
            assert!(cache.put(other.clone(), 8, 60));
        }
        cache.flush_client(original.client);
        assert_eq!(cache.get(&original), None);
        assert_eq!(cache.get(&alternate), None);
        assert_eq!(cache.get(&another_client), Some((&8, 60)));
        assert_eq!(cache.get(&another_kind), None);
        assert_eq!(cache.get(&another_owner), None);
        cache.clear();
        assert_eq!(cache.get(&another_client), None);
    }

    #[test]
    fn bounds_and_evicts_earliest_expiration_deterministically() {
        let mut cache = PositiveCache::default();
        for index in 0..MAX_ENTRIES {
            let item = key(
                1,
                &format!("lab{index:02}.example"),
                RecordType::Extra(ExtraKind::Mx),
            );
            assert!(cache.put(item, index, 30));
        }
        let first = key(1, "lab00.example", RecordType::Extra(ExtraKind::Mx));
        let second = key(1, "lab01.example", RecordType::Extra(ExtraKind::Mx));
        let new = key(1, "room.example", RecordType::Extra(ExtraKind::Mx));
        assert!(cache.put(new.clone(), 100, 15));
        assert_eq!(cache.get(&first), None);
        assert_eq!(cache.get(&second), Some((&1, 30)));
        assert_eq!(cache.get(&new), Some((&100, 15)));
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        cache.advance(15);
        assert_eq!(cache.get(&new), None);
        assert!(cache.put(second, 4, 25));
        assert_eq!(cache.entries.len(), MAX_ENTRIES - 1);
    }
}
