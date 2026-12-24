//! Transient reassembly at one virtual ICMPv6 Echo destination.
use super::{Error, HEADER, ICMPV6, Message, fragment::decode};
use crate::{TICKS_PER_SECOND, Tick};
use std::{collections::BTreeMap, net::Ipv6Addr};

const TIMEOUT: u64 = 60 * TICKS_PER_SECOND;
const MAX_GROUPS: usize = 16;
const MAX_PIECES: usize = 16;
type Key = (Ipv6Addr, Ipv6Addr, u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReassemblyError {
    Packet(Error),
    ConflictingPieces,
    Capacity,
    Clock,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Progress {
    Pending,
    Complete(Vec<u8>),
}

#[derive(Default)]
pub struct Reassembler {
    now: Option<Tick>,
    groups: BTreeMap<Key, Group>,
}

struct Group {
    expires: Tick,
    first: Option<[u8; HEADER]>,
    last_end: Option<usize>,
    pieces: BTreeMap<usize, Piece>,
}

struct Piece {
    data: Vec<u8>,
    more: bool,
}

impl Reassembler {
    /// Discard incomplete packets 60 virtual seconds after their first arrival.
    pub fn advance(&mut self, now: Tick) -> Result<(), ReassemblyError> {
        if self.now.is_some_and(|previous| now < previous) {
            return Err(ReassemblyError::Clock);
        }
        self.now = Some(now);
        self.groups.retain(|_, group| now < group.expires);
        Ok(())
    }

    /// The caller must pass only fragments delivered to this endpoint.
    pub fn receive(&mut self, bytes: &[u8], now: Tick) -> Result<Progress, ReassemblyError> {
        self.advance(now)?;
        let part = decode(bytes).map_err(ReassemblyError::Packet)?;
        let header: [u8; HEADER] = bytes[..HEADER].try_into().expect("checked fragment header");
        if part.offset == 0 && !part.more {
            // An atomic fragment is not part of any other datagram.
            return finish(header, part.payload.iter().copied(), part.payload.len());
        }
        let key = (part.source, part.destination, part.identification);
        let end = part.offset + part.payload.len(); // Already bounded by decode.
        if let Some(group) = self.groups.get(&key) {
            if group
                .pieces
                .get(&part.offset)
                .is_some_and(|old| old.more == part.more && old.data == part.payload)
            {
                return Ok(Progress::Pending);
            }
            if group.pieces.iter().any(|(&start, old)| {
                let old_end = start + old.data.len();
                (start < end && part.offset < old_end) || (!part.more && old_end >= end)
            }) || group.last_end.is_some_and(|last| end >= last)
            {
                self.groups.remove(&key);
                return Err(ReassemblyError::ConflictingPieces);
            }
            if group.pieces.len() == MAX_PIECES {
                self.groups.remove(&key);
                return Err(ReassemblyError::Capacity);
            }
        } else {
            if self.groups.len() == MAX_GROUPS {
                return Err(ReassemblyError::Capacity);
            }
            let expires = Tick(now.0.checked_add(TIMEOUT).ok_or(ReassemblyError::Clock)?);
            self.groups.insert(
                key,
                Group {
                    expires,
                    first: None,
                    last_end: None,
                    pieces: BTreeMap::new(),
                },
            );
        }
        let group = self.groups.get_mut(&key).expect("present group");
        if part.offset == 0 {
            group.first = Some(header);
        }
        if !part.more {
            group.last_end = Some(end);
        }
        group.pieces.insert(
            part.offset,
            Piece {
                data: part.payload.to_vec(),
                more: part.more,
            },
        );
        let (Some(first), Some(last_end)) = (group.first, group.last_end) else {
            return Ok(Progress::Pending);
        };
        let mut next = 0;
        for (&start, piece) in &group.pieces {
            if start != next {
                return Ok(Progress::Pending);
            }
            next += piece.data.len();
        }
        if next != last_end {
            return Ok(Progress::Pending);
        }
        let group = self.groups.remove(&key).expect("completed group");
        finish(
            first,
            group.pieces.into_values().flat_map(|piece| piece.data),
            last_end,
        )
    }
}

fn finish(
    header: [u8; HEADER],
    data: impl Iterator<Item = u8>,
    length: usize,
) -> Result<Progress, ReassemblyError> {
    let mut packet = Vec::with_capacity(HEADER + length);
    packet.extend_from_slice(&header);
    packet[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    packet[6] = ICMPV6;
    packet.extend(data);
    let echo = super::decode(&packet).map_err(ReassemblyError::Packet)?;
    if !matches!(echo.message, Message::Echo { .. }) {
        return Err(ReassemblyError::Packet(Error::Unsupported));
    }
    Ok(Progress::Complete(packet))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv6::{
        Packet,
        fragment::{SourcePacket, source_echo},
    };

    fn frames(id: u32) -> (Vec<u8>, Vec<Vec<u8>>) {
        let data = vec![id as u8; 1300];
        let packet = Packet {
            source: "2001:db8:40::1".parse().unwrap(),
            destination: "2001:db8:41::b".parse().unwrap(),
            hop_limit: 64,
            message: Message::Echo {
                reply: false,
                identifier: 17,
                sequence: 3,
                data: &data,
            },
        };
        let SourcePacket::Fragments(parts) = source_echo(packet, 1280, id).unwrap() else {
            panic!("expected fragments");
        };
        (packet.encode().unwrap(), parts)
    }

    #[test]
    fn joins_either_order_without_mixing_ids_or_counting_retries() {
        let (a, pa) = frames(1);
        let (b, pb) = frames(2);
        let mut rx = Reassembler::default();
        for part in [&pa[1], &pb[0], &pa[1]] {
            assert_eq!(rx.receive(part, Tick(1)), Ok(Progress::Pending));
        }
        assert_eq!(rx.receive(&pa[0], Tick(2)), Ok(Progress::Complete(a)));
        assert_eq!(rx.receive(&pb[1], Tick(2)), Ok(Progress::Complete(b)));
    }

    #[test]
    fn expires_at_original_deadline_despite_duplicate_and_allows_next_attempt() {
        let (whole, parts) = frames(1);
        let mut rx = Reassembler::default();
        assert_eq!(rx.receive(&parts[0], Tick(0)), Ok(Progress::Pending));
        assert_eq!(
            rx.receive(&parts[0], Tick(TIMEOUT - 1)),
            Ok(Progress::Pending)
        );
        assert_eq!(rx.receive(&parts[1], Tick(TIMEOUT)), Ok(Progress::Pending));
        assert_eq!(
            rx.receive(&parts[0], Tick(TIMEOUT + 1)),
            Ok(Progress::Complete(whole))
        );
        assert_eq!(rx.advance(Tick(TIMEOUT)), Err(ReassemblyError::Clock));
    }

    #[test]
    fn bounds_groups_and_verifies_completed_checksum() {
        let mut rx = Reassembler::default();
        for id in 0..MAX_GROUPS as u32 {
            assert_eq!(rx.receive(&frames(id).1[0], Tick(0)), Ok(Progress::Pending));
        }
        let mut other = frames(MAX_GROUPS as u32).1;
        assert_eq!(
            rx.receive(&other[0], Tick(0)),
            Err(ReassemblyError::Capacity)
        );
        assert_eq!(rx.receive(&other[0], Tick(TIMEOUT)), Ok(Progress::Pending));
        *other[1].last_mut().unwrap() ^= 1;
        assert_eq!(
            rx.receive(&other[1], Tick(TIMEOUT)),
            Err(ReassemblyError::Packet(Error::Checksum))
        );
        assert!(rx.groups.is_empty());
    }
}
