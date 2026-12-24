//! Bounded UI playback of an isolated virtual probe, not the workspace engine.
use netlab_packet_core::EchoSession;
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use std::time::{Duration, Instant};

pub(super) const EVENTS_PER_FRAME: usize = 64;
pub(super) const REFRESH: Duration = Duration::from_millis(16);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Speed {
    Slow,
    #[default]
    Normal,
    High,
}

impl Speed {
    pub(super) const VALUES: [Self; 3] = [Self::Slow, Self::Normal, Self::High];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Slow => "0.25×",
            Self::Normal => "1×",
            Self::High => "4×",
        }
    }

    fn elapsed_ticks(self, elapsed: Duration) -> u64 {
        let micros = elapsed.as_micros();
        let scaled = match self {
            Self::Slow => micros / 4,
            Self::Normal => micros,
            Self::High => micros * 4,
        };
        u64::try_from(scaled / u128::from(MICROS_PER_TICK)).unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Run {
    Realtime { since: Instant, base: Tick },
    Fast,
}

impl Run {
    pub(super) fn realtime(since: Instant, current: Tick) -> Self {
        Self::Realtime {
            since,
            base: current,
        }
    }

    fn due(self, speed: Speed, now: Instant) -> Tick {
        match self {
            Self::Realtime { since, base } => Tick(
                base.0
                    .saturating_add(speed.elapsed_ticks(now.saturating_duration_since(since))),
            ),
            Self::Fast => Tick(u64::MAX),
        }
    }

    pub(super) fn pump(self, session: &mut EchoSession, speed: Speed, now: Instant) -> usize {
        session.advance_until(self.due(speed, now), EVENTS_PER_FRAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, Kind, Workspace};
    use netlab_topology::{Endpoint, HostIpv4};
    use std::net::Ipv4Addr;

    fn fixtures() -> (EchoSession, EchoSession, EchoSession) {
        let mut ws = Workspace::new();
        ws.add(Kind::Pc);
        let source = ws.selected.unwrap();
        ws.add(Kind::Switch);
        let switch = ws.selected.unwrap();
        ws.add(Kind::Pc);
        let target = ws.selected.unwrap();
        let target_ip = Ipv4Addr::new(192, 0, 2, 22);
        let end = |node, port| Endpoint { node, port };
        for (node, ip, port) in [
            (source, Ipv4Addr::new(192, 0, 2, 11), 0),
            (target, target_ip, 1),
        ] {
            ws.topology
                .set_running_host_ipv4(node, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            assert!(ws.change(Change::Connect {
                a: end(node, 0),
                b: end(switch, port),
                cable: None
            }));
        }
        let start =
            || netlab_packet_core::start_project_echo(&ws.topology, source, target_ip).unwrap();
        (start(), start(), start())
    }

    #[test]
    fn rates_and_rebase_use_the_given_virtual_time_without_jumps() {
        let t = Instant::now();
        let run = Run::realtime(t, Tick(50));
        let next = t + Duration::from_millis(100);
        assert_eq!(run.due(Speed::Slow, next), Tick(300));
        assert_eq!(run.due(Speed::Normal, next), Tick(1050));
        assert_eq!(run.due(Speed::High, next), Tick(4050));
        let switched = Run::realtime(next, Tick(413));
        assert_eq!(switched.due(Speed::Slow, next), Tick(413));
        assert_eq!(switched.due(Speed::High, t), Tick(413));
    }

    #[test]
    fn step_realtime_and_fast_forward_deliver_identical_virtual_trace() {
        let (mut steps, mut fast, mut timed) = fixtures();
        let t = Instant::now();
        let initial = timed.now();
        let run = Run::realtime(t, initial);
        assert_eq!(timed.now(), initial); // an unpumped paused probe has no clock
        for frame in 1..=64 {
            for _ in 0..EVENTS_PER_FRAME {
                if !steps.step() {
                    break;
                }
            }
            assert!(Run::Fast.pump(&mut fast, Speed::Slow, t) <= EVENTS_PER_FRAME);
            assert!(
                run.pump(
                    &mut timed,
                    Speed::High,
                    t + Duration::from_millis(frame * 50)
                ) <= EVENTS_PER_FRAME
            );
            if steps.is_complete() && fast.is_complete() && timed.is_complete() {
                break;
            }
        }
        assert!(steps.is_complete() && fast.is_complete() && timed.is_complete());
        assert!(steps.view().rtt.is_some());
        assert_eq!(steps.view().rtt, fast.view().rtt);
        assert_eq!(steps.view().rtt, timed.view().rtt);
        assert_eq!(steps.view().trace, fast.view().trace);
        assert_eq!(steps.view().trace, timed.view().trace);
    }
}
