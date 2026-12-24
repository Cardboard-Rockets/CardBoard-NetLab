//! In-process, link-local discovery for virtual copper links.
//! This is an event model, not a wire implementation. No host interfaces are used.
use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, EventId, Limits, MICROS_PER_TICK, Step, Tick,
};
use netlab_topology::{
    Endpoint, LinkId, LinkState, MAX_LINKS, Medium, Profile, Project,
    discovery::{Direction, Protocol},
};
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
};

const ADVERTISEMENT_BYTES: u64 = 128;
const MAX_PENDING: NonZeroUsize = NonZeroUsize::new(4 * MAX_LINKS).unwrap();
const EVENT_BUDGET: usize = 2 * MAX_PENDING.get();
const TRACE_LIMIT: usize = 4096;

const fn seconds(value: u64) -> u64 {
    (value * 1_000_000).div_ceil(MICROS_PER_TICK)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TimeReversal,
    Budget,
    Scheduler,
    UnknownLink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Sent,
    Received,
    ReceiveDisabled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub at: Tick,
    pub link: LinkId,
    pub from: Endpoint,
    pub to: Endpoint,
    pub protocol: Protocol,
    pub kind: Kind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Neighbor {
    pub local: Endpoint,
    pub peer: Endpoint,
    pub peer_name: String,
    pub peer_port: &'static str,
    pub peer_profile: Profile,
    pub protocol: Protocol,
    pub last_seen: Tick,
    pub expires_at: Tick,
}

#[derive(Clone, Copy)]
struct Advert {
    link: LinkId,
    from: Endpoint,
    to: Endpoint,
    protocol: Protocol,
    transit: u64,
    in_flight: bool,
}

pub struct Session {
    project: Project,
    engine: Engine,
    device: DeviceId,
    pending: BTreeMap<EventId, Advert>,
    learned: BTreeMap<(Endpoint, Protocol), Neighbor>,
    trace: VecDeque<Entry>,
}

impl Session {
    pub fn new(project: &Project) -> Result<Self, Error> {
        let mut engine = Engine::new(Limits {
            queue: MAX_PENDING,
            per_tick: MAX_PENDING,
        });
        let Ok(Applied::Device(device)) = engine.apply(Command::AddDevice) else {
            return Err(Error::Scheduler);
        };
        let mut session = Self {
            project: project.clone(),
            engine,
            device,
            pending: BTreeMap::new(),
            learned: BTreeMap::new(),
            trace: VecDeque::new(),
        };
        // One pending timer per enabled protocol and outbound physical endpoint.
        for (link, cable) in project.links() {
            if cable.medium != Medium::Copper
                || project.connected_state(cable, cable.ends[0]) != Some(LinkState::Up)
            {
                continue;
            }
            let [a, b] = cable.ends;
            let Some(Ok((speed_mbps, _))) = project.negotiate_copper(a, b, cable.copper_wiring)
            else {
                continue;
            };
            let effective_rate = (u64::from(speed_mbps) * 1_000).min(u64::from(
                cable.copper_effects.rate_kbps.unwrap_or(u32::MAX),
            ));
            let transit = (ADVERTISEMENT_BYTES * 8_000).div_ceil(effective_rate * MICROS_PER_TICK)
                + (u64::from(cable.copper_effects.delay_ms) * 1_000).div_ceil(MICROS_PER_TICK);
            for protocol in [Protocol::Cdp, Protocol::Lldp] {
                for (from, to) in [(a, b), (b, a)] {
                    if session.direction(from, protocol).sends() {
                        session.schedule(
                            Advert {
                                link,
                                from,
                                to,
                                protocol,
                                transit,
                                in_flight: false,
                            },
                            1,
                        )?;
                    }
                }
            }
        }
        Ok(session)
    }

    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn time(&self) -> Tick {
        self.engine.snapshot().now
    }

    pub fn trace(&self) -> impl Iterator<Item = &Entry> {
        self.trace.iter()
    }

    pub fn neighbors(&self) -> impl Iterator<Item = &Neighbor> {
        let now = self.time();
        self.learned
            .values()
            .filter(move |entry| entry.expires_at > now)
    }

    /// Keep a previously learned neighbor only until its advertised hold expires.
    /// Cancel both in-flight delivery and future sends on the unplugged link.
    pub fn disconnect(&mut self, link: LinkId) -> Result<(), Error> {
        self.project
            .apply(netlab_topology::Command::Disconnect(link))
            .map_err(|_| Error::UnknownLink)?;
        let cancel: Vec<_> = self
            .pending
            .iter()
            .filter_map(|(&id, advert)| (advert.link == link).then_some(id))
            .collect();
        for id in cancel {
            self.engine
                .apply(Command::Cancel(id))
                .map_err(|_| Error::Scheduler)?;
            self.pending.remove(&id);
        }
        Ok(())
    }

    fn direction(&self, port: Endpoint, protocol: Protocol) -> Direction {
        self.project
            .discovery(port.node, false)
            .map_or(Direction::Off, |config| {
                config.direction(protocol, port.port)
            })
    }

    fn schedule(&mut self, advert: Advert, delay: u64) -> Result<(), Error> {
        let Ok(Applied::Timer(id)) = self.engine.apply(Command::Schedule {
            target: self.device,
            delay: Tick(delay),
            tag: 0,
        }) else {
            return Err(Error::Scheduler);
        };
        self.pending.insert(id, advert);
        Ok(())
    }

    fn log(&mut self, advert: Advert, kind: Kind) {
        if self.trace.len() == TRACE_LIMIT {
            self.trace.pop_front();
        }
        self.trace.push_back(Entry {
            at: self.time(),
            link: advert.link,
            from: advert.from,
            to: advert.to,
            protocol: advert.protocol,
            kind,
        });
    }

    fn deliver(&mut self, advert: Advert) -> Result<(), Error> {
        if !self.direction(advert.to, advert.protocol).receives() {
            self.log(advert, Kind::ReceiveDisabled);
            return Ok(());
        }
        let peer = self
            .project
            .node(advert.from.node)
            .ok_or(Error::Scheduler)?;
        let name = self
            .project
            .device_hostname(advert.from.node, false)
            .unwrap_or(&peer.name);
        let peer_port = peer.port(advert.from.port).ok_or(Error::Scheduler)?.name;
        let now = self.time();
        self.learned.insert(
            (advert.to, advert.protocol),
            Neighbor {
                local: advert.to,
                peer: advert.from,
                peer_name: name.to_owned(),
                peer_port,
                peer_profile: peer.profile,
                protocol: advert.protocol,
                last_seen: now,
                expires_at: Tick(
                    now.0
                        .saturating_add(seconds(advert.protocol.hold_seconds())),
                ),
            },
        );
        self.log(advert, Kind::Received);
        Ok(())
    }

    /// Advances a bounded slice; Budget leaves the session resumable at time().
    pub fn advance(&mut self, to: Tick) -> Result<(), Error> {
        if to < self.time() {
            return Err(Error::TimeReversal);
        }
        for index in 0..=EVENT_BUDGET {
            if self.engine.next_due().is_none_or(|at| at > to) {
                if !self.engine.advance_idle(to) {
                    return Err(Error::Scheduler);
                }
                self.learned.retain(|_, entry| entry.expires_at > to);
                return Ok(());
            }
            if index == EVENT_BUDGET {
                return Err(Error::Budget);
            }
            let Step::Event(timer) = self.engine.step() else {
                return Err(Error::Scheduler);
            };
            let mut advert = self.pending.remove(&timer.id).ok_or(Error::Scheduler)?;
            if advert.in_flight {
                self.deliver(advert)?;
                advert.in_flight = false;
                let delay = seconds(advert.protocol.interval_seconds())
                    .saturating_sub(advert.transit)
                    .max(1);
                self.schedule(advert, delay)?;
            } else {
                self.log(advert, Kind::Sent);
                advert.in_flight = true;
                self.schedule(advert, advert.transit)?;
            }
        }
        Err(Error::Budget)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position,
        discovery::{Config, Port},
    };

    fn lab() -> (Project, [Endpoint; 4], LinkId) {
        let mut p = Project::default();
        let [a, s, b] = [Profile::Router, Profile::Switch, Profile::Router].map(|profile| {
            let Applied::NodeAdded(node) = p
                .apply(Command::Add {
                    profile,
                    name: "Equipment".into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("device")
            };
            let mut cfg = Config::default();
            cfg.cdp_enabled = true;
            cfg.lldp_enabled = true;
            p.set_running_discovery(node, cfg).unwrap();
            node
        });
        p.set_running_hostname(a, Some("Router-A".into())).unwrap();
        let ep = |node, port| Endpoint { node, port };
        let ends = [ep(a, 0), ep(s, 0), ep(s, 1), ep(b, 0)];
        let mut left = None;
        for (a, b) in [(ends[0], ends[1]), (ends[2], ends[3])] {
            let Applied::LinkAdded(id) = p.apply(Command::Connect { a, b, cable: None }).unwrap()
            else {
                panic!("link")
            };
            left.get_or_insert(id);
        }
        (p, ends, left.unwrap())
    }

    #[test]
    fn advertisements_stay_one_hop_with_independent_directions_and_cadence() {
        let (mut p, [a, s_a, s_b, b], _) = lab();
        let mut cfg = p.discovery(a.node, false).unwrap().clone();
        cfg.set_port(
            a.port,
            Port {
                cdp_disabled: false,
                lldp: Direction::Transmit,
            },
        );
        p.set_running_discovery(a.node, cfg).unwrap();
        let mut session = Session::new(&p).unwrap();
        assert_eq!(session.neighbors().count(), 0);
        assert_eq!(session.trace().count(), 0);
        session.advance(Tick(1)).unwrap();
        assert_eq!(session.neighbors().count(), 0);
        assert!(session.trace().all(|e| e.kind == Kind::Sent));
        session.advance(Tick(seconds(1))).unwrap();
        assert_eq!(session.neighbors().count(), 7);
        let expected = session
            .neighbors()
            .find(|row| row.local == s_a && row.protocol == Protocol::Lldp)
            .unwrap();
        assert_eq!(expected.peer_name, "Router-A");
        assert_eq!(expected.peer, a);
        assert_eq!(expected.peer_profile, Profile::Router);
        assert!(
            !session
                .neighbors()
                .any(|row| row.local == a && row.peer != s_a
                    || row.local == b && row.peer != s_b
                    || row.local == a && row.protocol == Protocol::Lldp)
        );
        assert!(session.trace().any(|event| event.to == a
            && event.protocol == Protocol::Lldp
            && event.kind == Kind::ReceiveDisabled));
        session.advance(Tick(seconds(61))).unwrap();
        assert_eq!(
            session
                .trace()
                .filter(|e| e.from == a && e.kind == Kind::Sent && e.protocol == Protocol::Cdp)
                .count(),
            2
        );
        assert_eq!(
            session
                .trace()
                .filter(|e| e.from == a && e.kind == Kind::Sent && e.protocol == Protocol::Lldp)
                .count(),
            3
        );
        assert_eq!(session.project(), &p);
    }

    #[test]
    fn unplug_cancels_pending_arrival_and_previously_learned_neighbor_expires() {
        let (p, [a, s_a, _, _], left) = lab();
        let mut cold = Session::new(&p).unwrap();
        cold.advance(Tick(1)).unwrap();
        cold.disconnect(left).unwrap();
        cold.advance(Tick(seconds(1))).unwrap();
        assert!(
            !cold
                .trace()
                .any(|e| e.link == left && e.kind == Kind::Received)
        );
        let mut settled = Session::new(&p).unwrap();
        settled.advance(Tick(seconds(1))).unwrap();
        let deadline = |s: &Session, proto| {
            s.neighbors()
                .find(|r| r.local == a && r.protocol == proto)
                .unwrap()
                .expires_at
        };
        let lldp = deadline(&settled, Protocol::Lldp);
        let cdp = deadline(&settled, Protocol::Cdp);
        assert!(lldp < cdp);
        settled.disconnect(left).unwrap();
        settled.advance(Tick(lldp.0 - 1)).unwrap();
        assert!(
            settled
                .neighbors()
                .any(|e| e.local == a && e.peer == s_a && e.protocol == Protocol::Lldp)
        );
        settled.advance(lldp).unwrap();
        assert!(
            !settled
                .neighbors()
                .any(|e| e.local == a && e.protocol == Protocol::Lldp)
        );
        assert!(
            settled
                .neighbors()
                .any(|e| e.local == a && e.protocol == Protocol::Cdp)
        );
        settled.advance(cdp).unwrap();
        assert!(!settled.neighbors().any(|e| e.local == a));
        assert_eq!(settled.advance(lldp), Err(Error::TimeReversal));
    }
}
