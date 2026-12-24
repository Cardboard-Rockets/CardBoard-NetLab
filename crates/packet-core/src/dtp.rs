//! Bounded virtual control exchange for opt-in copper trunks.
//! A delivery is created only from two saved virtual endpoint policies.
use super::TICKS_PER_SECOND;
use netlab_simulation_core::{
    Applied, Command, Engine, EventId, Limits, MICROS_PER_TICK, Step, Tick,
};
use netlab_topology::{
    Endpoint, LinkId, LinkState, MAX_LINKS, Medium, Project,
    dtp::{Mode, Port},
    vlan,
};
use std::collections::BTreeMap;
use std::num::NonZeroUsize;

const MAX_PENDING: NonZeroUsize = NonZeroUsize::new(2 * MAX_LINKS).unwrap();
const ADVERTISEMENT_BYTES: u64 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TimeReversal,
    Scheduler,
}

#[derive(Clone, Debug)]
struct Delivery {
    link: LinkId,
    index: u8,
}

#[derive(Clone, Debug)]
struct Pair {
    ends: [Endpoint; 2],
    dynamic: [Option<vlan::Port>; 2],
    received: u8,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Forwarding(BTreeMap<Endpoint, vlan::Port>);

impl Forwarding {
    pub(crate) fn port(&self, port: Endpoint) -> Option<&vlan::Port> {
        self.0.get(&port)
    }
}

pub struct Session {
    engine: Engine,
    events: BTreeMap<EventId, Delivery>,
    pairs: BTreeMap<LinkId, Pair>,
    forwarding: Forwarding,
    peers: BTreeMap<Endpoint, Endpoint>,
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
        let mut events = BTreeMap::new();
        let mut pairs = BTreeMap::new();
        for (link, cable) in project.links() {
            if cable.medium != Medium::Copper
                || project.connected_state(cable, cable.ends[0]) != Some(LinkState::Up)
                || cable.copper_effects.loss_per_mille == 1000
            {
                continue;
            }
            let ends = cable.ends;
            let [Some(a), Some(b)] =
                ends.map(|port| project.dtp(port.node, false)?.port(port.port))
            else {
                continue;
            };
            let dynamic = [a, b].map(dynamic_policy);
            if dynamic == [None, None]
                || matches!(
                    (a, b),
                    (
                        Port::Dynamic {
                            mode: Mode::Auto,
                            ..
                        },
                        Port::Dynamic {
                            mode: Mode::Auto,
                            ..
                        }
                    )
                )
            {
                continue;
            }
            let natives = ends.map(|end| native(project, end));
            if natives[0].is_none() || natives[0] != natives[1] {
                continue;
            }
            let Some(Ok((speed_mbps, _))) =
                project.negotiate_copper(ends[0], ends[1], cable.copper_wiring)
            else {
                continue;
            };
            let effective_rate = (u64::from(speed_mbps) * 1_000).min(u64::from(
                cable.copper_effects.rate_kbps.unwrap_or(u32::MAX),
            ));
            let transit = (ADVERTISEMENT_BYTES * 8_000).div_ceil(effective_rate * MICROS_PER_TICK)
                + (u64::from(cable.copper_effects.delay_ms) * 1_000).div_ceil(MICROS_PER_TICK);
            // Each endpoint must receive from the other. The finite bootstrap does
            // not emulate steady-state periodic ads, random partial loss or aging.
            pairs.insert(
                link,
                Pair {
                    ends,
                    dynamic,
                    received: 0,
                },
            );
            for index in 0..2 {
                let Ok(Applied::Timer(timer)) = engine.apply(Command::Schedule {
                    target: device,
                    delay: Tick(1 + transit),
                    tag: 0,
                }) else {
                    return Err(Error::Scheduler);
                };
                events.insert(timer, Delivery { link, index });
            }
        }
        Ok(Self {
            engine,
            events,
            pairs,
            forwarding: Forwarding::default(),
            peers: BTreeMap::new(),
        })
    }

    /// Sample the same bounded initial exchange as ordinary virtual probes.
    pub fn preview(project: &Project) -> Result<Self, Error> {
        let mut session = Self::new(project)?;
        session.advance(Tick(100 * TICKS_PER_SECOND))?;
        Ok(session)
    }

    pub fn time(&self) -> Tick {
        self.engine.snapshot().now
    }

    pub fn advance(&mut self, to: Tick) -> Result<(), Error> {
        if to < self.time() {
            return Err(Error::TimeReversal);
        }
        while self.engine.next_due().is_some_and(|at| at <= to) {
            let Step::Event(timer) = self.engine.step() else {
                return Err(Error::Scheduler);
            };
            let delivery = self.events.remove(&timer.id).ok_or(Error::Scheduler)?;
            let pair = self.pairs.get_mut(&delivery.link).ok_or(Error::Scheduler)?;
            pair.received |= 1 << delivery.index;
            if pair.received == 0b11 {
                let settled = self.pairs.remove(&delivery.link).ok_or(Error::Scheduler)?;
                let [left, right] = settled.ends;
                self.peers.insert(left, right);
                self.peers.insert(right, left);
                for (port, policy) in settled.ends.into_iter().zip(settled.dynamic) {
                    if let Some(policy) = policy {
                        self.forwarding.0.insert(port, policy);
                    }
                }
            }
        }
        self.engine
            .advance_idle(to)
            .then_some(())
            .ok_or(Error::Scheduler)
    }

    /// The exact negotiated setting in this virtual session, not a configured fallback.
    pub fn negotiated(&self, port: Endpoint) -> Option<&vlan::Port> {
        self.forwarding.port(port)
    }

    /// The peer after both modeled deliveries, including for a static offer.
    /// This reports control negotiation, not whether VLAN forwarding is permitted.
    pub fn settled_peer(&self, port: Endpoint) -> Option<Endpoint> {
        self.peers.get(&port).copied()
    }

    pub(crate) fn into_forwarding(self) -> Forwarding {
        self.forwarding
    }
}

fn dynamic_policy(port: &Port) -> Option<vlan::Port> {
    match port {
        Port::Dynamic {
            native, allowed, ..
        } => Some(vlan::Port::Trunk {
            native: *native,
            allowed: allowed.clone(),
        }),
        Port::OfferTrunk => None,
    }
}

fn native(project: &Project, endpoint: Endpoint) -> Option<vlan::Id> {
    match project.dtp(endpoint.node, false)?.port(endpoint.port)? {
        Port::Dynamic { native, .. } => Some(*native),
        Port::OfferTrunk => match project
            .switch_vlan(endpoint.node, false)?
            .port(endpoint.port)
        {
            vlan::Port::Trunk { native, .. } => Some(native),
            _ => None,
        },
    }
}
