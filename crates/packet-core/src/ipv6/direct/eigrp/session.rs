use super::{DirectError, Endpoint, Project, Receipt, UpdateReceipt, exchange, senders};
use crate::eigrp::{RouteMetric, Vector};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{Command, LinkEffects, LinkId, routing::Network};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
};

const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const PERIOD: u64 = 5 * SECOND;
const MAX_ROUNDS: usize = 32;
const MAX_PENDING: usize = 4096;
const MAX_ROUTE_RECORDS: usize = 4096;
const ROUTE_HOLD: u64 = 15 * SECOND;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub at: Endpoint,
    pub from: Endpoint,
    pub next_hop: Ipv4Addr,
    pub network: Network,
    pub vector: Vector,
    pub mtu: NonZeroU16,
    pub hops: u8,
    pub last_seen: Tick,
    pub expires_at: Tick,
}

#[derive(Clone, Copy, Debug)]
struct RouteRecord {
    sequence: NonZeroU32,
    candidate: Option<Candidate>,
}

#[derive(Clone, Copy, Debug)]
enum Arrival {
    Hello(Receipt),
    Update(UpdateReceipt),
}

impl Arrival {
    fn touches(self, port: Endpoint) -> bool {
        match self {
            Self::Hello(row) => row.at == port || row.from == port,
            Self::Update(row) => row.at == port || row.from == port,
        }
    }
}

// None (Hello) precedes Some(prefix) at the same tick, globally.
type PendingKey = (Tick, Option<Network>, Endpoint, Tick);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Neighbor {
    pub at: Endpoint,
    pub from: Endpoint,
    pub source: Ipv4Addr,
    pub asn: NonZeroU16,
    pub last_seen: Tick,
    pub expires_at: Tick,
}

/// Live transit and discovery state for a private topology snapshot.
/// Receiving a Hello is directional; reciprocal discovery is intentionally
/// not represented as a synchronized adjacency. Candidates are not installed.
#[derive(Clone, Debug)]
pub struct Session {
    pub(super) project: Project,
    now: Tick,
    next_round: Tick,
    pending: BTreeMap<PendingKey, Arrival>,
    neighbors: BTreeMap<Endpoint, Neighbor>,
    loss: BTreeMap<Endpoint, u64>,
    update_loss: BTreeMap<Endpoint, u64>,
    routes: BTreeMap<(Endpoint, Network), RouteRecord>,
}

impl Session {
    pub fn new(project: &Project) -> Result<Self, DirectError> {
        senders(project)?;
        Ok(Self {
            project: project.clone(),
            now: Tick(0),
            next_round: Tick(1),
            pending: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            loss: BTreeMap::new(),
            update_loss: BTreeMap::new(),
            routes: BTreeMap::new(),
        })
    }

    pub fn matches_project(&self, project: &Project) -> bool {
        &self.project == project
    }

    pub fn now(&self) -> Tick {
        self.now
    }

    pub fn neighbors(&self) -> impl Iterator<Item = &Neighbor> {
        self.neighbors.values()
    }

    pub fn mutually_discovered(&self, port: Endpoint) -> bool {
        self.neighbors.get(&port).is_some_and(|local| {
            self.neighbors
                .get(&local.from)
                .is_some_and(|remote| remote.from == local.at && remote.asn == local.asn)
        })
    }

    pub fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.routes
            .values()
            .filter_map(|row| row.candidate.as_ref())
    }

    /// The caller can resume a long advance when a bounded round budget is
    /// spent. Timers use the virtual clock and are independent of wall time.
    pub fn advance(&mut self, target: Tick) -> Result<bool, DirectError> {
        let margin = (u64::from(u16::MAX) + 60) * SECOND;
        if target < self.now
            || target.0 > u64::MAX - margin
            || target.0 / PERIOD >= u64::from(u32::MAX)
        {
            return Err(DirectError::Scheduler);
        }
        for _ in 0..MAX_ROUNDS {
            if self.next_round > target {
                break;
            }
            let at = self.next_round;
            self.receive_through(at);
            let mut loss = self.loss.clone();
            let mut update_loss = self.update_loss.clone();
            let delivered = exchange(&self.project, &mut loss)?.receipts;
            let sequence =
                NonZeroU32::new((at.0 / PERIOD + 1) as u32).ok_or(DirectError::Scheduler)?;
            let updates = self
                .exchange_updates(sequence, &mut update_loss, true)?
                .receipts;
            if self.pending.len() + delivered.len() + updates.len() > MAX_PENDING {
                return Err(DirectError::Scheduler);
            }
            for receipt in delivered {
                let arrival = Tick(at.0 + receipt.arrived.0);
                self.pending
                    .insert((arrival, None, receipt.at, at), Arrival::Hello(receipt));
            }
            for receipt in updates {
                let arrival = Tick(at.0 + receipt.arrived.0);
                self.pending.insert(
                    (arrival, Some(receipt.update.route.network), receipt.at, at),
                    Arrival::Update(receipt),
                );
            }
            self.update_loss = update_loss;
            self.next_round = Tick(at.0 + PERIOD);
            self.loss = loss;
        }
        if self.next_round <= target {
            return Ok(false);
        }
        self.receive_through(target);
        Ok(true)
    }

    fn receive_through(&mut self, target: Tick) {
        while let Some(((arrival, _, _, _), _)) = self.pending.first_key_value() {
            if *arrival > target {
                break;
            }
            let ((arrival, _, _, _), packet) = self.pending.pop_first().expect("nonempty pending");
            self.expire_through(arrival);
            match packet {
                Arrival::Hello(receipt) => {
                    self.neighbors.insert(
                        receipt.at,
                        Neighbor {
                            at: receipt.at,
                            from: receipt.from,
                            source: receipt.source,
                            asn: receipt.hello.asn,
                            last_seen: arrival,
                            expires_at: Tick(
                                arrival.0 + u64::from(receipt.hello.hold_seconds.get()) * SECOND,
                            ),
                        },
                    );
                }
                Arrival::Update(receipt) => self.observe_update(arrival, receipt),
            }
        }
        self.expire_through(target);
        self.now = target;
    }

    fn expire_through(&mut self, now: Tick) {
        let mut closed = Vec::new();
        self.neighbors.retain(|_, row| {
            if row.expires_at <= now {
                closed.push((row.at, row.from));
                false
            } else {
                true
            }
        });
        if !closed.is_empty() {
            let on_closed = |at: Endpoint| closed.iter().any(|&(a, b)| at == a || at == b);
            self.pending
                .retain(|_, row| !matches!(row, Arrival::Update(update) if on_closed(update.at)));
            self.routes.retain(|(at, _), _| !on_closed(*at));
        }
        for row in self.routes.values_mut() {
            if row
                .candidate
                .is_some_and(|candidate| candidate.expires_at <= now)
            {
                row.candidate = None;
            }
        }
    }

    fn observe_update(&mut self, arrival: Tick, receipt: UpdateReceipt) {
        let update = receipt.update;
        if !self.mutually_discovered(receipt.at)
            || !self.neighbors.get(&receipt.at).is_some_and(|neighbor| {
                (neighbor.from, neighbor.source, neighbor.asn)
                    == (receipt.from, receipt.source, update.asn)
            })
        {
            return;
        }
        let key = (receipt.at, update.route.network);
        match self.routes.get(&key) {
            Some(row) if row.sequence >= update.sequence => return,
            None if self.routes.len() >= MAX_ROUTE_RECORDS => return,
            _ => {}
        }
        let candidate = match update.route.metric {
            RouteMetric::Reachable { vector, mtu, hops } => Some(Candidate {
                at: receipt.at,
                from: receipt.from,
                next_hop: receipt.source,
                network: update.route.network,
                vector,
                mtu,
                hops,
                last_seen: arrival,
                expires_at: Tick(arrival.0 + ROUTE_HOLD),
            }),
            RouteMetric::Withdraw => None,
        };
        // Keep the high-water mark after withdrawal or expiry until the
        // neighbor relationship closes. Old packets cannot revive a route.
        self.routes.insert(
            key,
            RouteRecord {
                sequence: update.sequence,
                candidate,
            },
        );
    }

    /// Administrative link changes apply to the simulation snapshot only.
    pub fn set_port(&mut self, port: Endpoint, enabled: bool) -> Result<(), DirectError> {
        if !self.project.permits_eigrp(port) {
            return Err(DirectError::UnsupportedEndpoint);
        }
        let mut candidate = self.project.clone();
        candidate
            .set_running_port(port, enabled)
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        senders(&candidate)?;
        self.project = candidate;
        if !enabled {
            self.neighbors
                .retain(|_, row| row.at != port && row.from != port);
            self.pending.retain(|_, row| !row.touches(port));
            // Expired/withdrawn records on either direction also lose
            // their replay barrier when either side is shut down.
            let peer = self.project.links().find_map(|(_, link)| {
                let [a, b] = link.ends;
                if a == port {
                    Some(b)
                } else if b == port {
                    Some(a)
                } else {
                    None
                }
            });
            self.routes
                .retain(|(at, _), _| *at != port && Some(*at) != peer);
        }
        Ok(())
    }

    /// Changing simulated link effects only affects future sends.
    pub fn set_link_effects(
        &mut self,
        link: LinkId,
        effects: LinkEffects,
    ) -> Result<(), DirectError> {
        self.project
            .apply(Command::SetLinkEffects { link, effects })
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{exchange_initial_hellos, tests::pair};
    use super::*;

    use super::super::updates::tests::add_stub;

    #[test]
    fn actual_updates_install_candidates_only_on_arrival_and_age_independently() {
        let (mut project, a, b, link) = pair();
        add_stub(&mut project, a, "198.51.100.1");
        add_stub(&mut project, b, "203.0.113.1");
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut session = Session::new(&project).unwrap();
        session.advance(Tick(SECOND)).unwrap();
        assert!(session.mutually_discovered(a));
        assert_eq!(session.candidates().count(), 0);
        let sample = session.exchange_local_updates().unwrap();
        let relative = sample
            .receipts
            .iter()
            .find(|row| row.at == b)
            .unwrap()
            .arrived;
        let arrives = PERIOD + 1 + relative.0;
        session.advance(Tick(arrives - 1)).unwrap();
        assert_eq!(session.candidates().count(), 0);
        session.advance(Tick(arrives)).unwrap();
        let received = session.candidates().copied().collect::<Vec<_>>();
        assert_eq!(received.len(), 2);
        let at_b = received.iter().find(|row| row.at == b).unwrap();
        assert_eq!(at_b.from, a);
        assert_eq!(
            at_b.network,
            Network::new("198.51.100.0".parse().unwrap(), 24).unwrap()
        );
        assert_eq!(at_b.last_seen, Tick(arrives));
        session.advance(Tick(arrives + PERIOD)).unwrap();
        let expiry = arrives + PERIOD + ROUTE_HOLD;
        assert_eq!(
            session
                .candidates()
                .find(|row| row.at == b)
                .unwrap()
                .expires_at,
            Tick(expiry)
        );
        let stub = Endpoint { port: 1, ..a };
        session.set_port(stub, false).unwrap();
        session.advance(Tick(expiry - 1)).unwrap();
        assert_eq!(session.candidates().count(), 2);
        session.advance(Tick(expiry)).unwrap();
        assert!(session.mutually_discovered(a));
        assert!(session.candidates().all(|row| row.at == a));
        assert_eq!(session.candidates().count(), 1);
        session.set_port(stub, true).unwrap();
        session.advance(Tick(expiry + PERIOD)).unwrap();
        assert_eq!(session.candidates().count(), 2);
        session.set_port(a, false).unwrap();
        assert_eq!(session.candidates().count(), 0);
        assert!(session.routes.is_empty());
        session.set_port(a, true).unwrap();
        session.advance(Tick(expiry + 3 * PERIOD)).unwrap();
        assert_eq!(session.candidates().count(), 2);
    }

    #[test]
    fn withdrawal_and_expiry_preserve_the_sequence_barrier_until_rediscovery() {
        let (mut project, a, b, _) = pair();
        add_stub(&mut project, a, "198.51.100.1");
        let mut session = Session::new(&project).unwrap();
        session.advance(Tick(PERIOD + SECOND)).unwrap();
        let wire = session.exchange_local_updates().unwrap().receipts[0];
        let key = (b, wire.update.route.network);
        let original = session.routes[&key].candidate.unwrap();
        let mut receipt = wire;
        receipt.update.sequence = session.routes[&key].sequence;
        session.observe_update(Tick(session.now.0 + 1), receipt);
        assert_eq!(session.routes[&key].candidate, Some(original));

        let time = Tick(session.now.0 + 2);
        let mut withdrawal = receipt;
        withdrawal.update.sequence = NonZeroU32::new(receipt.update.sequence.get() + 1).unwrap();
        withdrawal.update.route.metric = RouteMetric::Withdraw;
        session.observe_update(time, withdrawal);
        assert_eq!(session.candidates().count(), 0);
        session.observe_update(Tick(time.0 + 1), receipt);
        assert_eq!(session.candidates().count(), 0);

        receipt.update.sequence = NonZeroU32::new(withdrawal.update.sequence.get() + 1).unwrap();
        session.observe_update(Tick(time.0 + 2), receipt);
        assert_eq!(session.candidates().count(), 1);
        session.set_port(Endpoint { port: 1, ..a }, false).unwrap();
        let expires = session.routes[&key].candidate.unwrap().expires_at;
        session.advance(expires).unwrap();
        assert!(session.mutually_discovered(b));
        session.observe_update(expires, receipt);
        assert_eq!(session.candidates().count(), 0);
        assert_eq!(session.routes[&key].sequence, receipt.update.sequence);
        session.set_port(a, false).unwrap();
        assert!(session.routes.is_empty());
    }

    #[test]
    fn discovery_waits_for_delivery_then_expires_from_receipt_time() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let initial = exchange_initial_hellos(&project).unwrap();
        let received = Tick(1 + initial.receipts.iter().map(|r| r.arrived.0).max().unwrap());
        let expiry = Tick(received.0 + 15 * SECOND);
        let mut session = Session::new(&project).unwrap();
        assert!(session.advance(Tick(1)).unwrap());
        assert_eq!(session.neighbors().count(), 0);
        assert!(session.advance(received).unwrap());
        assert!(session.mutually_discovered(a));
        assert!(session.mutually_discovered(b));
        assert!(
            session
                .neighbors()
                .all(|n| n.last_seen == received && n.expires_at == expiry)
        );
        session
            .set_link_effects(
                link,
                LinkEffects {
                    loss_per_mille: 1000,
                    ..LinkEffects::default()
                },
            )
            .unwrap();
        assert!(session.advance(Tick(expiry.0 - 1)).unwrap());
        assert!(session.mutually_discovered(a));
        assert!(session.advance(expiry).unwrap());
        assert_eq!(session.neighbors().count(), 0);
        session
            .set_link_effects(link, LinkEffects::default())
            .unwrap();
        session.advance(Tick(expiry.0 + PERIOD)).unwrap();
        assert!(session.mutually_discovered(a));
        assert!(session.advance(Tick(1)).is_err());
    }

    #[test]
    fn port_shutdown_cancels_pending_delivery_and_immediately_withdraws_neighbors() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 60,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut session = Session::new(&project).unwrap();
        session.advance(Tick(1)).unwrap();
        assert!(!session.pending.is_empty());
        session.set_port(a, false).unwrap();
        session.advance(Tick(SECOND)).unwrap();
        assert_eq!(session.neighbors().count(), 0);
        assert!(session.pending.is_empty());
        session.set_port(a, true).unwrap();
        session.advance(Tick(6 * SECOND)).unwrap();
        assert!(session.mutually_discovered(b));
        session.set_port(b, false).unwrap();
        assert_eq!(session.neighbors().count(), 0);
        assert_eq!(project.link_state(a), Some(netlab_topology::LinkState::Up));
    }

    #[test]
    fn one_way_hello_is_not_mutual_and_large_advances_are_resumable() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    loss_per_mille: 500,
                    seed: 2,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut session = Session::new(&project).unwrap();
        session.advance(Tick(SECOND)).unwrap();
        let only = session.neighbors().copied().collect::<Vec<_>>();
        assert_eq!(only.len(), 1);
        assert_eq!((only[0].at, only[0].from), (b, a));
        assert!(!session.mutually_discovered(a));
        assert!(!session.mutually_discovered(b));
        let target = Tick(200 * SECOND);
        assert!(!session.advance(target).unwrap());
        assert!(session.now() < target);
        assert!(session.advance(target).unwrap());
        assert_eq!(session.now(), target);
        assert!(session.advance(Tick(u64::MAX)).is_err());
    }
}
