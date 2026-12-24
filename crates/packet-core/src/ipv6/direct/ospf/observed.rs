//! Runtime LSDB of delivered advertisements, scoped by observer and area.
use crate::ospf::{lsa_v2, lsa_v3};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::ospf::Version;
use std::{collections::BTreeMap, num::NonZeroU32};

const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const TOMBSTONE_TICKS: u64 = 40 * SECOND;
const MAX_RECORDS: usize = super::MAX_SENDERS * super::MAX_SENDERS * 2;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    V2Router,
    V3Router,
    V3Prefix,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LsaPayload {
    V2Router(Vec<lsa_v2::Link>),
    V3Router(Vec<lsa_v3::Link>),
    V3Prefix(Vec<lsa_v3::Prefix>),
}

impl LsaPayload {
    fn kind(&self) -> Kind {
        match self {
            Self::V2Router(_) => Kind::V2Router,
            Self::V3Router(_) => Kind::V3Router,
            Self::V3Prefix(_) => Kind::V3Prefix,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    observer: NonZeroU32,
    area: u32,
    origin: NonZeroU32,
    kind: Kind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LsdbRecord {
    pub observer: NonZeroU32,
    pub area: u32,
    pub origin: NonZeroU32,
    pub sender: NonZeroU32,
    pub sequence: i32,
    pub received: Tick,
    pub expires: Tick,
    pub payload: LsaPayload,
}

#[derive(Clone, Debug)]
struct Entry {
    sequence: i32,
    record: Option<LsdbRecord>,
    forget: Tick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LsdbError {
    WrongVersion,
    OwnOrigin,
    InvalidAdvertisement,
    InvalidTime,
    Capacity,
}

/// A transient database of validated, already-delivered LSAs. No persistence,
/// flooding, authentication or external traffic. The caller owns delivery and
/// validates peer identity/area before handing off received updates.
#[derive(Clone, Debug)]
pub struct Lsdb {
    version: Version,
    now: Tick,
    entries: BTreeMap<Key, Entry>,
}

impl Lsdb {
    pub fn new(version: Version) -> Self {
        Self {
            version,
            now: Tick(0),
            entries: BTreeMap::new(),
        }
    }

    pub fn now(&self) -> Tick {
        self.now
    }

    pub fn advance(&mut self, time: Tick) -> Result<(), LsdbError> {
        self.validate_time(time)?;
        self.entries.retain(|_, entry| {
            if entry.record.as_ref().is_some_and(|row| row.expires <= time) {
                entry.record = None;
            }
            entry.forget > time
        });
        self.now = time;
        Ok(())
    }

    pub(super) fn validate_time(&self, time: Tick) -> Result<(), LsdbError> {
        if time < self.now
            || time.0 > u64::MAX - u64::from(lsa_v2::MAX_AGE) * SECOND - TOMBSTONE_TICKS
        {
            return Err(LsdbError::InvalidTime);
        }
        Ok(())
    }

    pub fn records(&self, observer: NonZeroU32, area: u32) -> impl Iterator<Item = &LsdbRecord> {
        let start = Key {
            observer,
            area,
            origin: NonZeroU32::MIN,
            kind: Kind::V2Router,
        };
        let end = Key {
            observer,
            area,
            origin: NonZeroU32::MAX,
            kind: Kind::V3Prefix,
        };
        self.entries
            .range(start..=end)
            .filter_map(|(_, entry)| entry.record.as_ref())
    }

    pub fn observe_v2(
        &mut self,
        observer: NonZeroU32,
        packet: lsa_v2::Update,
    ) -> Result<usize, LsdbError> {
        if self.version != Version::V2 {
            return Err(LsdbError::WrongVersion);
        }
        lsa_v2::validate(&packet.lsa).map_err(|_| LsdbError::InvalidAdvertisement)?;
        self.observe(
            observer,
            packet.area,
            packet.lsa.router,
            packet.sender,
            [(
                lsa_v3::Stamp {
                    age: packet.lsa.age,
                    sequence: packet.lsa.sequence,
                },
                LsaPayload::V2Router(packet.lsa.links),
            )],
        )
    }

    pub fn observe_v3(
        &mut self,
        observer: NonZeroU32,
        packet: lsa_v3::Update,
    ) -> Result<usize, LsdbError> {
        if self.version != Version::V3 {
            return Err(LsdbError::WrongVersion);
        }
        lsa_v3::validate(&packet).map_err(|_| LsdbError::InvalidAdvertisement)?;
        self.observe(
            observer,
            packet.area,
            packet.router,
            packet.sender,
            std::iter::once((packet.stamp, LsaPayload::V3Router(packet.links))).chain(
                packet
                    .prefixes
                    .map(|prefixes| (prefixes.stamp, LsaPayload::V3Prefix(prefixes.prefixes))),
            ),
        )
    }

    fn observe(
        &mut self,
        observer: NonZeroU32,
        area: u32,
        origin: NonZeroU32,
        sender: NonZeroU32,
        payloads: impl IntoIterator<Item = (lsa_v3::Stamp, LsaPayload)>,
    ) -> Result<usize, LsdbError> {
        if observer == origin {
            return Err(LsdbError::OwnOrigin);
        }
        let mut changes = Vec::new();
        let mut added = 0;
        for (stamp, payload) in payloads {
            let key = Key {
                observer,
                area,
                origin,
                kind: payload.kind(),
            };
            let withdraw = stamp.age == lsa_v2::MAX_AGE;
            if let Some(old) = self.entries.get(&key) {
                // In this subset only the origin supplies contents for a sequence.
                // Same-sequence duplicates never extend lifetime, but a flush wins.
                if old.sequence > stamp.sequence
                    || (old.sequence == stamp.sequence && (!withdraw || old.record.is_none()))
                {
                    continue;
                }
            } else {
                added += 1;
            }
            let expires = Tick(self.now.0 + u64::from(lsa_v2::MAX_AGE - stamp.age) * SECOND);
            changes.push((
                key,
                Entry {
                    sequence: stamp.sequence,
                    forget: Tick(expires.0 + TOMBSTONE_TICKS),
                    record: (!withdraw).then_some(LsdbRecord {
                        observer,
                        area,
                        origin,
                        sender,
                        sequence: stamp.sequence,
                        received: self.now,
                        expires,
                        payload,
                    }),
                },
            ));
        }
        if self.entries.len() + added > MAX_RECORDS {
            return Err(LsdbError::Capacity);
        }
        let count = changes.len();
        self.entries.extend(changes);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    fn v2(area: u32, age: u16, generation: i32) -> lsa_v2::Update {
        lsa_v2::Update {
            sender: id(2),
            area,
            lsa: lsa_v2::RouterLsa {
                router: id(3),
                age,
                sequence: lsa_v2::INITIAL_SEQUENCE + generation,
                links: vec![lsa_v2::Link::Stub {
                    network: netlab_topology::routing::Network::new(
                        "192.0.2.0".parse().unwrap(),
                        24,
                    )
                    .unwrap(),
                    cost: 5.try_into().unwrap(),
                }],
            },
        }
    }

    #[test]
    fn expired_duplicate_and_old_generation_cannot_renew_or_restore_record() {
        let mut db = Lsdb::new(Version::V2);
        assert_eq!(db.observe_v2(id(1), v2(7, 3598, 1)), Ok(1));
        db.advance(Tick(SECOND)).unwrap();
        assert_eq!(db.observe_v2(id(1), v2(7, 0, 1)), Ok(0));
        assert_eq!(db.observe_v2(id(1), v2(7, 0, 0)), Ok(0));
        assert_eq!(
            db.records(id(1), 7).next().unwrap().expires,
            Tick(2 * SECOND)
        );
        db.advance(Tick(2 * SECOND - 1)).unwrap();
        assert_eq!(db.records(id(1), 7).count(), 1);
        db.advance(Tick(2 * SECOND)).unwrap();
        assert_eq!(db.records(id(1), 7).count(), 0);
        assert_eq!(db.observe_v2(id(1), v2(7, 0, 1)), Ok(0));
        assert_eq!(db.observe_v2(id(1), v2(7, 0, 2)), Ok(1));
        assert_eq!(db.advance(Tick(SECOND)), Err(LsdbError::InvalidTime));
    }

    #[test]
    fn same_sequence_flush_respects_observer_area_and_tombstone_window() {
        let mut db = Lsdb::new(Version::V2);
        for (observer, area) in [(id(1), 7), (id(1), 8), (id(2), 7)] {
            assert_eq!(db.observe_v2(observer, v2(area, 0, 1)), Ok(1));
        }
        assert_eq!(db.observe_v2(id(1), v2(7, lsa_v2::MAX_AGE, 1)), Ok(1));
        assert_eq!(db.records(id(1), 7).count(), 0);
        assert_eq!(db.records(id(1), 8).count(), 1);
        assert_eq!(db.records(id(2), 7).count(), 1);
        assert_eq!(db.observe_v2(id(3), v2(7, 0, 1)), Err(LsdbError::OwnOrigin));
        db.advance(Tick(TOMBSTONE_TICKS - 1)).unwrap();
        assert_eq!(db.observe_v2(id(1), v2(7, 20, 1)), Ok(0));
        db.advance(Tick(TOMBSTONE_TICKS)).unwrap();
        assert_eq!(db.observe_v2(id(1), v2(7, 20, 1)), Ok(1));
    }

    #[test]
    fn v3_prefix_and_router_are_separate_and_only_install_in_v3() {
        let stamp = lsa_v3::Stamp {
            age: 0,
            sequence: lsa_v3::INITIAL_SEQUENCE,
        };
        let mut update = lsa_v3::Update {
            sender: id(2),
            area: 7,
            router: id(3),
            stamp,
            links: Vec::new(),
            prefixes: Some(lsa_v3::PrefixLsa {
                stamp,
                prefixes: vec![lsa_v3::Prefix {
                    network: netlab_topology::ipv6::Network::new(
                        "2001:db8:3::".parse().unwrap(),
                        64,
                    )
                    .unwrap(),
                    cost: 0,
                }],
            }),
        };
        let mut db = Lsdb::new(Version::V3);
        assert_eq!(
            db.observe_v2(id(1), v2(7, 0, 1)),
            Err(LsdbError::WrongVersion)
        );
        assert_eq!(db.observe_v3(id(1), update.clone()), Ok(2));
        let p = update.prefixes.as_mut().unwrap();
        p.stamp.age = lsa_v3::MAX_AGE;
        assert_eq!(db.observe_v3(id(1), update), Ok(1));
        let remaining: Vec<_> = db.records(id(1), 7).map(|row| &row.payload).collect();
        assert_eq!(remaining, [&LsaPayload::V3Router(Vec::new())]);
    }

    #[test]
    fn capacity_refuses_new_keys_and_preserves_known_records() {
        let mut db = Lsdb::new(Version::V2);
        for area in 0..MAX_RECORDS as u32 {
            assert_eq!(db.observe_v2(id(1), v2(area, 0, 1)), Ok(1));
        }
        assert_eq!(
            db.observe_v2(id(1), v2(MAX_RECORDS as u32, 0, 1)),
            Err(LsdbError::Capacity)
        );
        assert_eq!(db.observe_v2(id(1), v2(0, 0, 2)), Ok(1));
        assert_eq!(db.entries.len(), MAX_RECORDS);
    }
}
