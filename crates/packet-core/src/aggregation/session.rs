//! Bounded, reliable virtual negotiation. Not a vendor wire implementation.
use super::{Candidate, Plan, PortState, Protocol};
use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, EventId, Limits, MICROS_PER_TICK, Step, Tick,
};
use netlab_topology::{Endpoint, LinkId, MAX_LINKS, Project};
use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroUsize,
};

const TRACE_LIMIT: usize = 4096;
const CONTROL_BYTES: u64 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TimeReversal,
    Scheduler,
    InvalidPort,
    UnknownLink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Hello,
    Confirm,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub at: Tick,
    pub link: LinkId,
    pub from: Endpoint,
    pub to: Endpoint,
    pub protocol: Protocol,
    pub kind: Kind,
    pub arrived: bool,
}

#[derive(Clone, Copy)]
struct Exchange {
    candidate: Candidate,
    delay: Tick,
    active: bool,
    pending: [Option<EventId>; 2],
}

#[derive(Clone, Copy)]
struct Message {
    link: LinkId,
    origin: usize,
    kind: Kind,
}

pub struct Session {
    project: Project,
    plan: Plan,
    engine: Engine,
    device: DeviceId,
    members: BTreeMap<LinkId, Exchange>,
    pending: BTreeMap<EventId, Message>,
    trace: VecDeque<Entry>,
}

impl Session {
    pub fn new(project: &Project) -> Result<Self, Error> {
        let capacity = NonZeroUsize::new(2 * MAX_LINKS).unwrap();
        let mut engine = Engine::new(Limits {
            queue: capacity,
            per_tick: capacity,
        });
        let Ok(Applied::Device(device)) = engine.apply(Command::AddDevice) else {
            return Err(Error::Scheduler);
        };
        let mut session = Self {
            project: project.clone(),
            plan: Plan::default(),
            engine,
            device,
            members: BTreeMap::new(),
            pending: BTreeMap::new(),
            trace: VecDeque::new(),
        };
        session.refresh()?;
        Ok(session)
    }

    pub fn time(&self) -> Tick {
        self.engine.snapshot().now
    }

    pub(crate) fn next_due(&self) -> Option<Tick> {
        self.engine.next_due()
    }

    pub fn project(&self) -> &Project {
        &self.project
    }

    pub fn trace(&self) -> impl Iterator<Item = &Entry> {
        self.trace.iter()
    }

    pub fn port(&self, port: Endpoint) -> Option<PortState> {
        self.plan.port(port)
    }

    pub fn active(&self, port: Endpoint) -> Option<&Candidate> {
        let PortState::Candidate(id) = self.port(port)? else {
            return None;
        };
        let member = self.members.get(&id)?;
        member.active.then_some(&member.candidate)
    }

    /// Probe the present virtual bundle state without warming it up.
    pub fn echo(
        &self,
        source: netlab_topology::NodeId,
        destination: std::net::Ipv4Addr,
    ) -> Result<crate::EchoReport, crate::Error> {
        crate::start_probe_at_control(
            std::borrow::Cow::Borrowed(self.project()),
            &crate::project_hosts(self.project()),
            crate::host_port(source),
            destination,
            crate::Probe::Echo(32),
            BTreeMap::new(),
            crate::ControlView::Aggregation(self.forwarding()),
        )
        .map(|lab| crate::finish_probe(lab).echo)
    }

    pub fn forwarding(&self) -> super::Forwarding {
        super::Forwarding::from_session(self)
    }

    pub(super) fn active_members(&self) -> impl Iterator<Item = &Candidate> {
        self.members
            .values()
            .filter(|member| member.active)
            .map(|member| &member.candidate)
    }

    pub(super) fn controlled_ports(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.plan.ports.keys().copied()
    }

    pub fn set_port(&mut self, port: Endpoint, enabled: bool) -> Result<(), Error> {
        let previous = self
            .project
            .enabled(port, false)
            .ok_or(Error::InvalidPort)?;
        if previous != enabled {
            self.project
                .set_running_port(port, enabled)
                .map_err(|_| Error::InvalidPort)?;
            self.refresh()?;
        }
        Ok(())
    }

    pub fn disconnect(&mut self, id: LinkId) -> Result<(), Error> {
        self.project
            .apply(netlab_topology::Command::Disconnect(id))
            .map_err(|_| Error::UnknownLink)?;
        self.refresh()
    }

    fn refresh(&mut self) -> Result<(), Error> {
        let plan = Plan::from_project(&self.project);
        // Retire canceled IDs before scheduling new exchanges, even if a flap
        // restores an identical candidate on the same physical link.
        let retiring: Vec<_> = self
            .members
            .iter()
            .filter_map(|(&id, member)| {
                (plan.members.get(&id) != Some(&member.candidate)).then_some(id)
            })
            .collect();
        for link in retiring {
            let member = self.members.remove(&link).ok_or(Error::Scheduler)?;
            for id in member.pending.into_iter().flatten() {
                self.engine
                    .apply(Command::Cancel(id))
                    .map_err(|_| Error::Scheduler)?;
                self.pending.remove(&id);
            }
        }
        let effects: BTreeMap<_, _> = self
            .project
            .links()
            .map(|(id, link)| (id, link.copper_effects))
            .collect();
        for &candidate in plan.candidates() {
            if self.members.contains_key(&candidate.link) {
                continue;
            }
            let effect = effects[&candidate.link];
            let rate = (u64::from(candidate.speed_mbps) * 1_000)
                .min(u64::from(effect.rate_kbps.unwrap_or(u32::MAX)));
            let delay = Tick(
                (CONTROL_BYTES * 8_000).div_ceil(rate * MICROS_PER_TICK)
                    + (u64::from(effect.delay_ms) * 1_000).div_ceil(MICROS_PER_TICK),
            );
            self.members.insert(
                candidate.link,
                Exchange {
                    candidate,
                    delay,
                    active: candidate.protocol == Protocol::Static,
                    pending: [None, None],
                },
            );
            for (origin, initiates) in candidate.initiates.into_iter().enumerate() {
                if initiates {
                    self.send(Message {
                        link: candidate.link,
                        origin,
                        kind: Kind::Hello,
                    })?;
                }
            }
        }
        self.plan = plan;
        Ok(())
    }

    fn log(&mut self, message: Message, candidate: Candidate, arrived: bool) {
        if self.trace.len() == TRACE_LIMIT {
            self.trace.pop_front();
        }
        let from = match message.kind {
            Kind::Hello => message.origin,
            Kind::Confirm => 1 - message.origin,
        };
        self.trace.push_back(Entry {
            at: self.time(),
            link: message.link,
            from: candidate.ports[from],
            to: candidate.ports[1 - from],
            protocol: candidate.protocol,
            kind: message.kind,
            arrived,
        });
    }

    fn send(&mut self, message: Message) -> Result<(), Error> {
        let member = self
            .members
            .get_mut(&message.link)
            .ok_or(Error::Scheduler)?;
        let Ok(Applied::Timer(id)) = self.engine.apply(Command::Schedule {
            target: self.device,
            delay: member.delay,
            tag: 0,
        }) else {
            return Err(Error::Scheduler);
        };
        let candidate = member.candidate;
        member.pending[message.origin] = Some(id);
        self.pending.insert(id, message);
        self.log(message, candidate, false);
        Ok(())
    }

    pub fn advance(&mut self, to: Tick) -> Result<(), Error> {
        if to < self.time() {
            return Err(Error::TimeReversal);
        }
        // Each candidate initiates at most twice, with one reply per hello.
        for _ in 0..=4 * MAX_LINKS {
            if self.engine.next_due().is_none_or(|at| at > to) {
                return self
                    .engine
                    .advance_idle(to)
                    .then_some(())
                    .ok_or(Error::Scheduler);
            }
            let Step::Event(timer) = self.engine.step() else {
                return Err(Error::Scheduler);
            };
            let Some(message) = self.pending.remove(&timer.id) else {
                continue;
            };
            let member = self
                .members
                .get_mut(&message.link)
                .ok_or(Error::Scheduler)?;
            if member.pending[message.origin] != Some(timer.id) {
                continue;
            }
            member.pending[message.origin] = None;
            let candidate = member.candidate;
            if message.kind == Kind::Confirm {
                member.active = true;
            }
            self.log(message, candidate, true);
            if message.kind == Kind::Hello {
                self.send(Message {
                    kind: Kind::Confirm,
                    ..message
                })?;
            }
        }
        Err(Error::Scheduler)
    }
}
