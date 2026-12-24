//! Bounded, rotating intra-area retransmission of previously delivered LSAs.
use super::{DirectError, Endpoint, ExchangeKind, LsaPayload, Lsdb, LsdbRecord, Sender, Wire};
use crate::{
    Mac,
    ospf::{lsa_v2, lsa_v3},
};
use netlab_simulation_core::MICROS_PER_TICK;
use std::{collections::BTreeMap, num::NonZeroU32};

const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

#[derive(Clone, Debug, Default)]
pub(super) struct Cursors(BTreeMap<Endpoint, NonZeroU32>);

impl Cursors {
    fn pick<'a>(
        &mut self,
        db: &'a Lsdb,
        at: Endpoint,
        sender: Sender,
        peer: Option<NonZeroU32>,
    ) -> Option<&'a LsdbRecord> {
        let peer = peer?;
        let cursor = self.0.get(&at).copied();
        let mut options = db.records(sender.router, sender.area).filter(|row| {
            row.origin != peer
                && row.sender != peer
                && !matches!(row.payload, LsaPayload::V3Prefix(_))
                && age(db, row) < lsa_v2::MAX_AGE
        });
        let first = options.next()?;
        let row = if cursor.is_none_or(|id| first.origin > id) {
            first
        } else {
            options
                .find(|row| cursor.is_some_and(|id| row.origin > id))
                .unwrap_or(first)
        };
        self.0.insert(at, row.origin);
        Some(row)
    }

    pub(super) fn v2(
        &mut self,
        db: &Lsdb,
        at: Endpoint,
        sender: Sender,
        peer: Option<NonZeroU32>,
    ) -> Option<lsa_v2::Update> {
        let row = self.pick(db, at, sender, peer)?;
        let LsaPayload::V2Router(links) = &row.payload else {
            return None;
        };
        Some(lsa_v2::Update {
            sender: sender.router,
            area: row.area,
            lsa: lsa_v2::RouterLsa {
                router: row.origin,
                age: age(db, row),
                sequence: row.sequence,
                links: links.clone(),
            },
        })
    }

    pub(super) fn v3(
        &mut self,
        db: &Lsdb,
        at: Endpoint,
        sender: Sender,
        peer: Option<NonZeroU32>,
    ) -> Option<lsa_v3::Update> {
        let row = self.pick(db, at, sender, peer)?;
        let LsaPayload::V3Router(links) = &row.payload else {
            return None;
        };
        let prefixes = db
            .records(sender.router, row.area)
            .filter(|candidate| {
                candidate.origin == row.origin && age(db, candidate) < lsa_v3::MAX_AGE
            })
            .find_map(|candidate| {
                let LsaPayload::V3Prefix(prefixes) = &candidate.payload else {
                    return None;
                };
                Some(lsa_v3::PrefixLsa {
                    stamp: lsa_v3::Stamp {
                        age: age(db, candidate),
                        sequence: candidate.sequence,
                    },
                    prefixes: prefixes.clone(),
                })
            });
        Some(lsa_v3::Update {
            sender: sender.router,
            area: row.area,
            router: row.origin,
            stamp: lsa_v3::Stamp {
                age: age(db, row),
                sequence: row.sequence,
            },
            links: links.clone(),
            prefixes,
        })
    }
}

// Round the elapsed part up, so repacking never extends the advertised lifetime.
fn age(db: &Lsdb, row: &LsdbRecord) -> u16 {
    let remaining =
        (row.expires.0.saturating_sub(db.now().0) / SECOND).min(u64::from(lsa_v2::MAX_AGE)) as u16;
    lsa_v2::MAX_AGE - remaining
}

pub(super) fn send(
    wire: &mut Wire<'_>,
    at: Endpoint,
    group: Mac,
    kind: ExchangeKind,
    bytes: &[u8],
) -> Result<(), DirectError> {
    match wire.send_payload(at, group, kind, bytes) {
        Ok(())
        | Err(DirectError::Link(_) | DirectError::MtuExceeded | DirectError::UnsupportedEndpoint) => {
            Ok(())
        }
        Err(error) => Err(error),
    }
}
