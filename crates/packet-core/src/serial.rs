//! One-hop virtual serial transfer diagnostic. No physical or host device access.
use netlab_simulation_core::{Applied, Command, Engine, Limits, MICROS_PER_TICK, Step, Tick};
use netlab_topology::{Endpoint, LinkState, Project};
use std::num::NonZeroUsize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NoSerialLink,
    LinkDown(LinkState),
    InvalidLength,
    Scheduler,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub peer: Endpoint,
    pub bytes: usize,
    pub delivered_at: Tick,
}

/// Uses the common virtual clock unit. The diagnostic adds a fixed 1 ms model
/// propagation delay after serializing the opaque payload at the DCE rate.
pub fn transfer(project: &Project, from: Endpoint, bytes: usize) -> Result<Transfer, Error> {
    if !(1..=1500).contains(&bytes) {
        return Err(Error::InvalidLength);
    }
    let status = project.serial_status(from).ok_or(Error::NoSerialLink)?;
    if status.state != LinkState::Up {
        return Err(Error::LinkDown(status.state));
    }
    let clock = status
        .clock_bps
        .ok_or(Error::LinkDown(LinkState::SerialNeedsClock))?;
    let transmission = (bytes as u64 * 8 * 1_000_000).div_ceil(u64::from(clock) * MICROS_PER_TICK);
    let delay = Tick(transmission + 1_000 / MICROS_PER_TICK);
    let mut engine = Engine::new(Limits {
        queue: NonZeroUsize::MIN,
        per_tick: NonZeroUsize::MIN,
    });
    let Ok(Applied::Device(target)) = engine.apply(Command::AddDevice) else {
        return Err(Error::Scheduler);
    };
    let Ok(Applied::Timer(expected)) = engine.apply(Command::Schedule {
        target,
        delay,
        tag: 0,
    }) else {
        return Err(Error::Scheduler);
    };
    match engine.step() {
        Step::Event(delivered) if delivered.id == expected => Ok(Transfer {
            peer: status.peer,
            bytes,
            delivered_at: engine.snapshot().now,
        }),
        _ => Err(Error::Scheduler),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied as Edit, Command as Change, Position, Profile};

    #[test]
    fn serial_requires_clock_and_each_direction_uses_the_dce_rate() {
        let mut project = Project::default();
        let mut router = |name: &str| {
            let Edit::NodeAdded(node) = project
                .apply(Change::Add {
                    profile: Profile::Router,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected router")
            };
            Endpoint { node, port: 2 }
        };
        let a = router("A");
        let b = router("B");
        assert_eq!(transfer(&project, a, 64), Err(Error::NoSerialLink));
        project
            .apply(Change::Connect { a, b, cable: None })
            .unwrap();
        assert_eq!(
            transfer(&project, a, 64),
            Err(Error::LinkDown(LinkState::SerialNeedsClock))
        );
        project.set_running_clock(a, Some(64_000)).unwrap();
        assert_eq!(transfer(&project, a, 64).unwrap().delivered_at, Tick(90));
        assert_eq!(transfer(&project, b, 64).unwrap().delivered_at, Tick(90));
        assert_eq!(transfer(&project, a, 1501), Err(Error::InvalidLength));
        project.set_running_clock(a, Some(9_600)).unwrap();
        assert_eq!(transfer(&project, b, 64).unwrap().delivered_at, Tick(544));
        project.set_running_port(a, false).unwrap();
        assert_eq!(
            transfer(&project, b, 64),
            Err(Error::LinkDown(LinkState::PeerAdminDown))
        );
    }
}
