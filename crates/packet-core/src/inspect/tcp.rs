//! Bounded state for the simulator's stop-and-wait TCP profile.
use crate::observations::{InspectionSession, SessionKind, TcpPhase};
use crate::{Endpoint, Frame, Protocol, TICKS_PER_SECOND, TcpFlags, TcpHeader, Tick};
use std::{collections::BTreeMap, net::Ipv4Addr, num::NonZeroU16};

const LIMIT: usize = 256;
const HANDSHAKE_IDLE: u64 = 10 * TICKS_PER_SECOND;
const TRANSFER_IDLE: u64 = 30 * TICKS_PER_SECOND;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Path {
    from: Endpoint,
    to: Endpoint,
    source: (Ipv4Addr, NonZeroU16),
    target: (Ipv4Addr, NonZeroU16),
}

impl Path {
    pub(crate) fn with_header(
        from: Endpoint,
        to: Endpoint,
        frame: &Frame,
    ) -> Option<(Self, TcpHeader)> {
        let Protocol::Tcp(header) = frame.kind else {
            return None;
        };
        Some((
            Self {
                from,
                to,
                source: (frame.source, header.source),
                target: (frame.target, header.destination),
            },
            header,
        ))
    }

    pub(super) fn reversed(self) -> Self {
        Self {
            from: self.to,
            to: self.from,
            source: self.target,
            target: self.source,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Syn { client: u32 },
    SynAck { client: u32, server: u32 },
    Transfer { next: [u32; 2], finished: [bool; 2] },
}

enum Update {
    Keep(State),
    Close,
}

impl State {
    fn lifetime(self) -> u64 {
        match self {
            Self::Syn { .. } | Self::SynAck { .. } => HANDSHAKE_IDLE,
            Self::Transfer { .. } => TRANSFER_IDLE,
        }
    }

    fn advance(self, reverse: bool, header: TcpHeader, bytes: u32) -> Option<Update> {
        use TcpFlags::*;
        match self {
            Self::Syn { client } if reverse && bytes == 0 && header.acknowledgment == client => {
                match header.flags {
                    SynAck => Some(Update::Keep(Self::SynAck {
                        client,
                        server: header.sequence.wrapping_add(1),
                    })),
                    ResetAck if header.sequence == 0 => Some(Update::Close),
                    _ => None,
                }
            }
            Self::SynAck { client, server }
                if !reverse
                    && header.flags == Ack
                    && header.sequence == client
                    && header.acknowledgment == server =>
            {
                Some(Update::Keep(Self::Transfer {
                    next: [client.wrapping_add(bytes), server],
                    finished: [false, false],
                }))
            }
            Self::Transfer {
                mut next,
                mut finished,
            } => {
                let sender = usize::from(reverse);
                let receiver = 1 - sender;
                if header.sequence != next[sender] || header.acknowledgment != next[receiver] {
                    return None;
                }
                match header.flags {
                    ResetAck if bytes == 0 => return Some(Update::Close),
                    Ack if finished == [true, true] && bytes == 0 => return Some(Update::Close),
                    Ack if !finished[sender] || bytes == 0 => {
                        next[sender] = next[sender].wrapping_add(bytes);
                    }
                    FinAck if !finished[sender] && bytes == 0 => {
                        next[sender] = next[sender].wrapping_add(1);
                        finished[sender] = true;
                    }
                    _ => return None,
                }
                Some(Update::Keep(Self::Transfer { next, finished }))
            }
            _ => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct Table {
    flows: BTreeMap<Path, (State, Tick)>,
}

impl Table {
    pub(crate) fn sessions(&self, now: Tick) -> impl Iterator<Item = InspectionSession> + '_ {
        self.flows
            .iter()
            .filter(move |&(_, &(_, expiry))| now < expiry)
            .map(|(path, &(state, expiry))| {
                let phase = match state {
                    State::Syn { .. } | State::SynAck { .. } => TcpPhase::Opening,
                    State::Transfer {
                        finished: [false, false],
                        ..
                    } => TcpPhase::Established,
                    State::Transfer { .. } => TcpPhase::Closing,
                };
                InspectionSession {
                    ingress: path.from,
                    egress: path.to,
                    source: path.source.0,
                    destination: path.target.0,
                    kind: SessionKind::Tcp {
                        source_port: path.source.1,
                        destination_port: path.target.1,
                        phase,
                    },
                    expires_at: expiry,
                }
            })
    }

    /// Read-only admission for the bounded stop-and-wait virtual profile.
    /// Merely checking a tuple does not start or renew its lifetime.
    pub(crate) fn permits_forward(
        &self,
        path: Path,
        header: TcpHeader,
        length: usize,
        now: Tick,
    ) -> bool {
        let Ok(bytes) = u32::try_from(length) else {
            return false;
        };
        let syn = header.flags == TcpFlags::Syn && header.acknowledgment == 0 && bytes == 0;
        if let Some(&(state, _)) = self.flows.get(&path).filter(|(_, expiry)| now < *expiry) {
            return state.advance(false, header, bytes).is_some()
                || (syn
                    && matches!(state, State::Syn { client } | State::SynAck { client, .. }
                    if client == header.sequence.wrapping_add(1)));
        }
        syn && !self
            .flows
            .get(&path.reversed())
            .is_some_and(|(_, expiry)| now < *expiry)
            && self
                .flows
                .values()
                .filter(|(_, expires)| now < *expires)
                .count()
                < LIMIT
    }

    pub(crate) fn permits_return(
        &self,
        path: Path,
        header: TcpHeader,
        length: usize,
        now: Tick,
    ) -> bool {
        u32::try_from(length).is_ok_and(|bytes| {
            self.flows
                .get(&path.reversed())
                .is_some_and(|(state, expiry)| {
                    now < *expiry && state.advance(true, header, bytes).is_some()
                })
        })
    }

    pub(crate) fn forwarded(
        &mut self,
        path: Path,
        header: TcpHeader,
        length: usize,
        now: Tick,
        inspected: [bool; 2],
    ) {
        let Ok(bytes) = u32::try_from(length) else {
            return;
        };
        self.flows.retain(|_, (_, expiry)| now < *expiry);
        let reverse_path = path.reversed();
        let existing = if self.flows.contains_key(&path) {
            Some((path, false))
        } else if self.flows.contains_key(&reverse_path) {
            Some((reverse_path, true))
        } else {
            None
        };
        if let Some((key, reverse)) = existing {
            if inspected[usize::from(reverse)] {
                match self.flows[&key].0.advance(reverse, header, bytes) {
                    Some(Update::Keep(next)) => self.save(key, next, now),
                    Some(Update::Close) => {
                        self.flows.remove(&key);
                    }
                    None => {}
                }
            }
        } else if inspected[0]
            && self.flows.len() < LIMIT
            && header.flags == TcpFlags::Syn
            && header.acknowledgment == 0
            && bytes == 0
        {
            self.save(
                path,
                State::Syn {
                    client: header.sequence.wrapping_add(1),
                },
                now,
            );
        }
    }

    fn save(&mut self, path: Path, state: State, now: Tick) {
        self.flows
            .insert(path, (state, Tick(now.0.saturating_add(state.lifetime()))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::training_topology;

    #[test]
    fn forward_admission_is_non_mutating_and_capacity_expires() {
        let (_, hosts) = training_topology().unwrap();
        let node = hosts[0].port.node;
        let src = Ipv4Addr::new(192, 0, 2, 21);
        let dst = Ipv4Addr::new(198, 51, 100, 44);
        let web = NonZeroU16::new(80).unwrap();
        let make = |offset: u16| {
            let port = NonZeroU16::new(8000 + offset).unwrap();
            (
                Path {
                    from: Endpoint { node, port: 0 },
                    to: Endpoint { node, port: 1 },
                    source: (src, port),
                    target: (dst, web),
                },
                TcpHeader {
                    source: port,
                    destination: web,
                    sequence: 34,
                    acknowledgment: 0,
                    flags: TcpFlags::Syn,
                },
            )
        };
        let mut table = Table::default();
        let (first, syn) = make(0);
        assert!(table.permits_forward(first, syn, 0, Tick(0)));
        assert!(table.flows.is_empty());
        assert!(!table.permits_forward(
            first,
            TcpHeader {
                flags: TcpFlags::Ack,
                ..syn
            },
            0,
            Tick(0)
        ));
        for offset in 0..u16::try_from(LIMIT).unwrap() {
            let (path, syn) = make(offset);
            assert!(table.permits_forward(path, syn, 0, Tick(0)));
            table.forwarded(path, syn, 0, Tick(0), [true, false]);
        }
        assert!(table.permits_forward(first, syn, 0, Tick(1)));
        assert!(!table.permits_forward(
            first,
            TcpHeader {
                sequence: 36,
                ..syn
            },
            0,
            Tick(1)
        ));
        let (next, syn) = make(u16::try_from(LIMIT).unwrap());
        assert!(!table.permits_forward(next, syn, 0, Tick(HANDSHAKE_IDLE - 1)));
        assert!(table.permits_forward(next, syn, 0, Tick(HANDSHAKE_IDLE)));
        table.forwarded(next, syn, 0, Tick(HANDSHAKE_IDLE), [true, false]);
        assert_eq!(table.flows.len(), 1);
    }

    #[test]
    fn tuple_matching_bounds_lifetime_and_orderly_close() {
        use TcpFlags::*;
        let (_, hosts) = training_topology().unwrap();
        let node = hosts[0].port.node;
        let first = NonZeroU16::new(54000).unwrap();
        let second = NonZeroU16::new(80).unwrap();
        let path = Path {
            from: Endpoint { node, port: 0 },
            to: Endpoint { node, port: 1 },
            source: (Ipv4Addr::new(192, 168, 1, 23), first),
            target: (Ipv4Addr::new(192, 0, 2, 10), second),
        };
        let header = |reverse, flags, sequence, acknowledgment| TcpHeader {
            source: if reverse { second } else { first },
            destination: if reverse { first } else { second },
            flags,
            sequence,
            acknowledgment,
        };
        let mut table = Table::default();
        let ret = path.reversed();
        let allowed = [true, false];
        let back = [false, true];
        let send = header(false, Syn, u32::MAX, 0);
        let reply = header(true, SynAck, 10, 0);
        assert!(!table.permits_return(ret, reply, 0, Tick(0)));
        table.forwarded(path, send, 0, Tick(0), allowed);
        assert!(table.permits_return(ret, reply, 0, Tick(HANDSHAKE_IDLE - 1)));
        assert!(matches!(
            table.sessions(Tick(0)).next().unwrap().kind,
            SessionKind::Tcp {
                phase: TcpPhase::Opening,
                ..
            }
        ));
        assert_eq!(table.sessions(Tick(HANDSHAKE_IDLE)).count(), 0);
        assert!(!table.permits_return(ret, reply, 0, Tick(HANDSHAKE_IDLE)));
        let wrong_port = Path {
            from: Endpoint { node, port: 2 },
            ..ret
        };
        assert!(!table.permits_return(wrong_port, reply, 0, Tick(1)));
        table.forwarded(ret, reply, 0, Tick(1), back);
        table.forwarded(path, header(false, Ack, 0, 11), 4, Tick(2), allowed);
        assert!(matches!(
            table.sessions(Tick(2)).next().unwrap().kind,
            SessionKind::Tcp {
                phase: TcpPhase::Established,
                ..
            }
        ));
        let data = header(true, Ack, 11, 4);
        assert!(table.permits_return(ret, data, 3, Tick(3)));
        table.forwarded(ret, data, 3, Tick(3), back);
        let server_fin = header(true, FinAck, 14, 4);
        assert!(table.permits_return(ret, server_fin, 0, Tick(4)));
        table.forwarded(ret, server_fin, 0, Tick(4), back);
        assert!(matches!(
            table.sessions(Tick(4)).next().unwrap().kind,
            SessionKind::Tcp {
                phase: TcpPhase::Closing,
                ..
            }
        ));
        table.forwarded(path, header(false, FinAck, 4, 15), 0, Tick(5), allowed);
        let last = header(true, Ack, 15, 5);
        assert!(table.permits_return(ret, last, 0, Tick(6)));
        table.forwarded(ret, last, 0, Tick(6), back);
        assert!(table.flows.is_empty());
        assert!(!table.permits_return(ret, last, 0, Tick(7)));

        for number in 1..=LIMIT as u16 {
            let source = (path.source.0, NonZeroU16::new(number).unwrap());
            let flow = Path { source, ..path };
            table.forwarded(
                flow,
                TcpHeader {
                    source: source.1,
                    ..send
                },
                0,
                Tick(8),
                allowed,
            );
        }
        table.forwarded(path, send, 0, Tick(8), allowed);
        assert_eq!(table.flows.len(), LIMIT);
        assert!(!table.flows.contains_key(&path));
        table.forwarded(path, send, 0, Tick(8 + HANDSHAKE_IDLE), allowed);
        assert_eq!(table.flows.len(), 1);
    }
}
