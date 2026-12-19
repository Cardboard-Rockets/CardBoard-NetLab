//! Deterministic virtual time and bounded event dispatch. No host I/O.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DeviceId(u64);

impl DeviceId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct Tick(pub u64);

/// Duration of one logical tick for simulated link and protocol times.
pub const MICROS_PER_TICK: u64 = 100;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EventId {
    at: Tick,
    ordinal: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timer {
    pub id: EventId,
    pub target: DeviceId,
    pub tag: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    AddDevice,
    RemoveDevice(DeviceId),
    Schedule {
        target: DeviceId,
        delay: Tick,
        tag: u32,
    },
    Cancel(EventId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    Device(DeviceId),
    Timer(EventId),
    Removed { timers: usize },
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    UnknownDevice,
    UnknownEvent,
    ClockOverflow,
    IdExhausted,
    QueueFull,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Event(Timer),
    Idle,
    TickLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub queue: NonZeroUsize,
    pub per_tick: NonZeroUsize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub now: Tick,
    pub devices: usize,
    pub pending: usize,
    pub delivered: u64,
    pub cancelled: u64,
}

#[derive(Clone)]
pub struct Engine {
    state: Snapshot,
    limits: Limits,
    next_device: u64,
    next_event: u64,
    at_tick: usize,
    devices: BTreeSet<DeviceId>,
    queue: BTreeMap<EventId, Timer>,
}

impl Engine {
    pub fn new(limits: Limits) -> Self {
        Self {
            state: Snapshot {
                now: Tick(0),
                devices: 0,
                pending: 0,
                delivered: 0,
                cancelled: 0,
            },
            limits,
            next_device: 1,
            next_event: 1,
            at_tick: 0,
            devices: BTreeSet::new(),
            queue: BTreeMap::new(),
        }
    }

    /// The timestamp of the next timer without dispatching or changing state.
    pub fn next_due(&self) -> Option<Tick> {
        self.queue.first_key_value().map(|(id, _)| id.at)
    }

    /// Advance idle virtual time without skipping an event.
    pub fn advance_idle(&mut self, to: Tick) -> bool {
        if to < self.state.now || self.next_due().is_some_and(|at| at <= to) {
            return false;
        }
        if to != self.state.now {
            self.at_tick = 0;
            self.state.now = to;
        }
        true
    }

    pub fn snapshot(&self) -> Snapshot {
        self.state
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        let result = match command {
            Command::AddDevice => {
                let id = DeviceId(self.next_device);
                self.next_device = self.next_device.checked_add(1).ok_or(Error::IdExhausted)?;
                self.devices.insert(id);
                Applied::Device(id)
            }
            Command::RemoveDevice(target) => {
                if !self.devices.remove(&target) {
                    return Err(Error::UnknownDevice);
                }
                let previous = self.queue.len();
                self.queue.retain(|_, timer| timer.target != target);
                let timers = previous - self.queue.len();
                self.state.cancelled += timers as u64;
                Applied::Removed { timers }
            }
            Command::Schedule { target, delay, tag } => {
                if !self.devices.contains(&target) {
                    return Err(Error::UnknownDevice);
                }
                let at = Tick(
                    self.state
                        .now
                        .0
                        .checked_add(delay.0)
                        .ok_or(Error::ClockOverflow)?,
                );
                if self.queue.len() >= self.limits.queue.get() {
                    return Err(Error::QueueFull);
                }
                let id = EventId {
                    at,
                    ordinal: self.next_event,
                };
                self.next_event = self.next_event.checked_add(1).ok_or(Error::IdExhausted)?;
                self.queue.insert(id, Timer { id, target, tag });
                Applied::Timer(id)
            }
            Command::Cancel(id) => {
                if self.queue.remove(&id).is_none() {
                    return Err(Error::UnknownEvent);
                }
                self.state.cancelled += 1;
                Applied::Cancelled
            }
        };
        self.state.devices = self.devices.len();
        self.state.pending = self.queue.len();
        Ok(result)
    }

    pub fn step(&mut self) -> Step {
        let Some((&id, _)) = self.queue.first_key_value() else {
            return Step::Idle;
        };
        if self.state.now == id.at && self.at_tick >= self.limits.per_tick.get() {
            return Step::TickLimit;
        }
        let Some((_, timer)) = self.queue.pop_first() else {
            return Step::Idle;
        };
        if id.at != self.state.now {
            self.at_tick = 0;
        }
        self.state.now = id.at;
        self.at_tick += 1;
        self.state.pending = self.queue.len();
        self.state.delivered += 1;
        Step::Event(timer)
    }

    /// Runs at most a caller-selected number of events. No queued event is lost on a stop.
    pub fn run(&mut self, budget: NonZeroUsize, mut observe: impl FnMut(Tick, Timer)) -> RunStop {
        for _ in 0..budget.get() {
            match self.step() {
                Step::Idle => return RunStop::Idle,
                Step::TickLimit => return RunStop::TickLimit,
                Step::Event(timer) => observe(self.state.now, timer),
            }
        }
        if self.queue.is_empty() {
            RunStop::Idle
        } else {
            RunStop::Budget
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunStop {
    Idle,
    TickLimit,
    Budget,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn engine(queue: usize, per_tick: usize) -> Engine {
        Engine::new(Limits {
            queue: NonZeroUsize::new(queue).unwrap(),
            per_tick: NonZeroUsize::new(per_tick).unwrap(),
        })
    }
    fn device(e: &mut Engine) -> DeviceId {
        let Applied::Device(id) = e.apply(Command::AddDevice).unwrap() else {
            panic!("device");
        };
        id
    }
    fn timer(e: &mut Engine, target: DeviceId, delay: u64, tag: u32) -> EventId {
        let Applied::Timer(id) = e
            .apply(Command::Schedule {
                target,
                delay: Tick(delay),
                tag,
            })
            .unwrap()
        else {
            panic!("timer");
        };
        id
    }
    #[test]
    fn orders_by_tick_then_insertion_across_devices() {
        let mut e = engine(8, 8);
        let a = device(&mut e);
        let b = device(&mut e);
        timer(&mut e, a, 3, 10);
        timer(&mut e, b, 1, 11);
        timer(&mut e, a, 1, 12);
        let mut output = vec![];
        assert_eq!(
            e.run(NonZeroUsize::new(8).unwrap(), |t, event| output
                .push((t.0, event.tag))),
            RunStop::Idle
        );
        assert_eq!(output, [(1, 11), (1, 12), (3, 10)]);
        assert_eq!(e.snapshot().delivered, 3);
    }
    #[test]
    fn cancels_explicitly_and_when_device_removed_without_reusing_identity() {
        let mut e = engine(8, 8);
        let a = device(&mut e);
        let b = device(&mut e);
        let id = timer(&mut e, a, 3, 1);
        timer(&mut e, a, 4, 2);
        let keep = timer(&mut e, b, 4, 3);
        assert_eq!(e.apply(Command::Cancel(id)), Ok(Applied::Cancelled));
        assert_eq!(e.apply(Command::Cancel(id)), Err(Error::UnknownEvent));
        assert_eq!(
            e.apply(Command::RemoveDevice(a)),
            Ok(Applied::Removed { timers: 1 })
        );
        assert_eq!(
            e.apply(Command::Schedule {
                target: a,
                delay: Tick(0),
                tag: 4
            }),
            Err(Error::UnknownDevice)
        );
        assert_ne!(a, device(&mut e));
        assert!(matches!(e.step(), Step::Event(event) if event.id == keep));
        assert_eq!(e.step(), Step::Idle);
        assert_eq!(e.snapshot().cancelled, 2);
    }
    #[test]
    fn clock_overflow_does_not_mutate_state() {
        let mut e = engine(8, 8);
        let a = device(&mut e);
        timer(&mut e, a, u64::MAX, 1);
        assert!(matches!(e.step(), Step::Event(_)));
        let snapshot = e.snapshot();
        assert_eq!(
            e.apply(Command::Schedule {
                target: a,
                delay: Tick(1),
                tag: 2
            }),
            Err(Error::ClockOverflow)
        );
        assert_eq!(e.snapshot(), snapshot);
    }
    #[test]
    fn chain_of_zero_time_reschedules_is_stopped_and_cancelable() {
        let mut e = engine(2, 3);
        let a = device(&mut e);
        let later = timer(&mut e, a, 1, 200);
        let mut blocked = timer(&mut e, a, 0, 0);
        for n in 1..=3 {
            assert!(matches!(e.step(), Step::Event(event) if event.id == blocked));
            blocked = timer(&mut e, a, 0, n);
        }
        let paused = e.snapshot();
        assert_eq!(paused.now, Tick(0));
        assert_eq!(paused.pending, 2);
        assert_eq!(e.step(), Step::TickLimit);
        assert_eq!(e.snapshot(), paused);
        assert_eq!(e.apply(Command::Cancel(blocked)), Ok(Applied::Cancelled));
        assert!(matches!(e.step(), Step::Event(event) if event.id == later));
        assert_eq!(e.snapshot().now, Tick(1));
    }

    #[test]
    fn queue_and_run_limits_preserve_pending_events() {
        let mut e = engine(3, 2);
        let a = device(&mut e);
        timer(&mut e, a, 0, 1);
        timer(&mut e, a, 0, 2);
        let blocked = timer(&mut e, a, 0, 3);
        let before = e.snapshot();
        assert_eq!(
            e.apply(Command::Schedule {
                target: a,
                delay: Tick(1),
                tag: 4
            }),
            Err(Error::QueueFull)
        );
        assert_eq!(e.snapshot(), before);
        assert_eq!(e.run(NonZeroUsize::MIN, |_, _| {}), RunStop::Budget);
        assert_eq!(
            e.run(NonZeroUsize::new(3).unwrap(), |_, _| {}),
            RunStop::TickLimit
        );
        assert_eq!(e.snapshot().pending, 1);
        assert_eq!(e.step(), Step::TickLimit);
        e.apply(Command::Cancel(blocked)).unwrap();
        timer(&mut e, a, 1, 4);
        assert!(matches!(e.step(), Step::Event(event) if event.tag == 4));
    }
}
