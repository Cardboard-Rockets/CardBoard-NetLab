//! Zone policy for routed virtual IPv4. Runtime state never leaves the simulator.
use super::{BTreeMap, Endpoint, Frame, Lab, Protocol, TICKS_PER_SECOND, Tick, inspect::tcp};
use netlab_topology::firewall::{Action, Config, Protocol as Class, Zone};
use std::net::Ipv4Addr;
use std::num::NonZeroU16;

const MAX_PENDING: usize = 256;
const LIFETIME: u64 = 10 * TICKS_PER_SECOND;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Selector {
    Udp(NonZeroU16, NonZeroU16),
    Echo([u8; 4]),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Exchange {
    input: Endpoint,
    output: Endpoint,
    source: Ipv4Addr,
    target: Ipv4Addr,
    selector: Selector,
}

impl Exchange {
    fn classify(input: Endpoint, output: Endpoint, frame: &Frame) -> Option<(Self, Class, bool)> {
        let (selector, class, request) = match frame.kind {
            Protocol::Udp {
                source,
                destination,
            } => (Selector::Udp(source, destination), Class::Udp, true),
            Protocol::EchoRequest => (Selector::Echo(frame.echo_id_sequence), Class::Echo, true),
            Protocol::EchoReply => (Selector::Echo(frame.echo_id_sequence), Class::Echo, false),
            _ => return None,
        };
        Some((
            Self {
                input,
                output,
                source: frame.source,
                target: frame.target,
                selector,
            },
            class,
            request,
        ))
    }

    fn reversed(self) -> Self {
        Self {
            input: self.output,
            output: self.input,
            source: self.target,
            target: self.source,
            selector: match self.selector {
                Selector::Udp(src, dst) => Selector::Udp(dst, src),
                echo => echo,
            },
        }
    }
}

#[derive(Default)]
pub(super) struct Pending(BTreeMap<Exchange, Tick>);

impl Pending {
    fn sessions(&self, now: Tick) -> impl Iterator<Item = crate::observations::ZoneSession> + '_ {
        use crate::observations::{ZoneSession, ZoneSessionKind};
        self.0.iter().filter_map(move |(path, &expires_at)| {
            (now < expires_at).then_some(ZoneSession {
                ingress: path.input,
                egress: path.output,
                source: path.source,
                destination: path.target,
                kind: match path.selector {
                    Selector::Udp(source_port, destination_port) => ZoneSessionKind::Udp {
                        source_port,
                        destination_port,
                    },
                    Selector::Echo([a, b, c, d]) => ZoneSessionKind::Echo {
                        identifier: u16::from_be_bytes([a, b]),
                        sequence: u16::from_be_bytes([c, d]),
                    },
                },
                expires_at,
            })
        })
    }

    fn live(&self, path: Exchange, now: Tick) -> bool {
        self.0.get(&path).is_some_and(|&deadline| now < deadline)
    }

    fn has_capacity(&self, path: Exchange, now: Tick) -> bool {
        self.live(path, now)
            || self.0.values().filter(|&&deadline| now < deadline).count() < MAX_PENDING
    }

    fn forwarded(
        &mut self,
        path: Exchange,
        class: Class,
        request: bool,
        now: Tick,
        inspected: [bool; 2],
    ) {
        self.0.retain(|_, deadline| now < *deadline);
        // A matching UDP return takes priority over opening a new exchange
        // when both directions explicitly inspect. Echo requests never consume.
        if inspected[1]
            && (class == Class::Udp || !request)
            && self.0.remove(&path.reversed()).is_some()
        {
            return;
        }
        if inspected[0] && request && self.has_capacity(path, now) {
            self.0.insert(path, Tick(now.0.saturating_add(LIFETIME)));
        }
    }
}

fn zones(policy: &Config, ingress: Endpoint, egress: Endpoint) -> Option<(Zone, Zone)> {
    Some((policy.zone(ingress.port)?, policy.zone(egress.port)?))
}

impl Lab<'_> {
    pub(super) fn zone_sessions(
        &self,
        now: Tick,
    ) -> impl Iterator<Item = crate::observations::ZoneSession> + '_ {
        use crate::observations::{SessionKind, ZoneSession, ZoneSessionKind};
        self.zone_pending
            .sessions(now)
            .chain(self.zone_tcp.sessions(now).filter_map(|flow| {
                let SessionKind::Tcp {
                    source_port,
                    destination_port,
                    phase,
                } = flow.kind
                else {
                    return None;
                };
                Some(ZoneSession {
                    ingress: flow.ingress,
                    egress: flow.egress,
                    source: flow.source,
                    destination: flow.destination,
                    kind: ZoneSessionKind::Tcp {
                        source_port,
                        destination_port,
                        phase,
                    },
                    expires_at: flow.expires_at,
                })
            }))
    }

    pub(super) fn zones_allow(
        &self,
        ingress: Endpoint,
        egress: Option<Endpoint>,
        tagged: bool,
        frame: &Frame,
    ) -> bool {
        let Some(policy) = self.project.firewall(ingress.node, false) else {
            return true;
        };
        let Some(egress) = egress.filter(|end| end.node == ingress.node && !tagged) else {
            return false;
        };
        if self.project.enabled(ingress, false) != Some(true) {
            return false;
        }
        let Some((from, to)) = zones(policy, ingress, egress) else {
            return false;
        };
        let protocol = match frame.kind {
            Protocol::EchoRequest | Protocol::EchoReply => Class::Echo,
            Protocol::Udp { .. } => Class::Udp,
            Protocol::Tcp(_) => Class::Tcp,
            _ => return false,
        };
        if from == to {
            return true;
        }
        let forward = policy.rule(from, to, protocol);
        match forward {
            Some(Action::Drop) => return false,
            Some(Action::Pass) => return true,
            _ => {}
        }
        let now = self.engine.snapshot().now;
        let backward = policy.rule(to, from, protocol);
        if let Some((path, header)) = tcp::Path::with_header(ingress, egress, frame) {
            return (backward == Some(Action::Inspect)
                && self
                    .zone_tcp
                    .permits_return(path, header, frame.data.len(), now))
                || (forward == Some(Action::Inspect)
                    && self
                        .zone_tcp
                        .permits_forward(path, header, frame.data.len(), now));
        }
        let Some((path, class, request)) = Exchange::classify(ingress, egress, frame) else {
            return false;
        };
        (backward == Some(Action::Inspect)
            && (class == Class::Udp || !request)
            && self.zone_pending.live(path.reversed(), now))
            || (forward == Some(Action::Inspect)
                && request
                && self.zone_pending.has_capacity(path, now))
    }

    pub(super) fn zone_forwarded(&mut self, out: Endpoint, frame: &Frame, now: super::Tick) {
        let Some(port) = frame.router_ingress else {
            return;
        };
        if frame.router_ingress_tagged || frame.vlan.is_some() {
            return;
        }
        let input = Endpoint {
            node: out.node,
            port,
        };
        let Some(policy) = self.project.firewall(out.node, false) else {
            return;
        };
        let Some((from, to)) = zones(policy, input, out) else {
            return;
        };
        if from == to {
            return;
        }
        let inspected = |class| {
            [
                policy.rule(from, to, class) == Some(Action::Inspect),
                policy.rule(to, from, class) == Some(Action::Inspect),
            ]
        };
        if let Some((path, header)) = tcp::Path::with_header(input, out, frame) {
            let inspected = inspected(Class::Tcp);
            if inspected.contains(&true) {
                self.zone_tcp
                    .forwarded(path, header, frame.data.len(), now, inspected);
            }
        } else if let Some((path, class, request)) = Exchange::classify(input, out, frame) {
            let inspected = inspected(class);
            if inspected.contains(&true) {
                self.zone_pending
                    .forwarded(path, class, request, now, inspected);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    fn exchange(selector: Selector) -> Exchange {
        let Applied::NodeAdded(node) = Project::default()
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual router");
        };
        Exchange {
            input: Endpoint { node, port: 0 },
            output: Endpoint { node, port: 1 },
            source: Ipv4Addr::new(192, 0, 2, 7),
            target: Ipv4Addr::new(203, 0, 113, 8),
            selector,
        }
    }

    #[test]
    fn pending_matches_exact_path_consumes_once_and_expires() {
        let mut pending = Pending::default();
        let src = NonZeroU16::new(53000).unwrap();
        let dst = NonZeroU16::new(53).unwrap();
        let path = exchange(Selector::Udp(src, dst));
        pending.forwarded(path, Class::Udp, true, Tick(0), [true, false]);
        let other_port = Exchange {
            selector: Selector::Udp(src, NonZeroU16::new(54).unwrap()),
            ..path
        };
        let other_lane = Exchange {
            output: Endpoint {
                port: 2,
                ..path.output
            },
            ..path
        };
        assert!(pending.live(path, Tick(LIFETIME - 1)));
        assert!(!pending.live(other_port, Tick(1)));
        assert!(!pending.live(other_lane, Tick(1)));
        assert!(!pending.live(path, Tick(LIFETIME)));
        let reply = path.reversed();
        pending.forwarded(reply, Class::Udp, true, Tick(2), [true, true]);
        assert!(!pending.live(path, Tick(3)));
        assert!(!pending.live(reply, Tick(3)));
    }

    #[test]
    fn pending_echo_budget_is_reclaimed_and_replies_do_not_open_state() {
        let mut pending = Pending::default();
        let path = |sequence: u32| exchange(Selector::Echo(sequence.to_be_bytes()));
        for sequence in 0..MAX_PENDING as u32 {
            pending.forwarded(path(sequence), Class::Echo, true, Tick(0), [true, false]);
        }
        let extra = path(MAX_PENDING as u32);
        assert!(!pending.has_capacity(extra, Tick(1)));
        pending.forwarded(extra, Class::Echo, true, Tick(1), [true, false]);
        assert_eq!(pending.0.len(), MAX_PENDING);
        let reply = path(0).reversed();
        pending.forwarded(reply, Class::Echo, false, Tick(2), [true, true]);
        assert!(!pending.live(path(0), Tick(2)));
        assert!(!pending.live(reply, Tick(2)));
        pending.forwarded(extra, Class::Echo, true, Tick(LIFETIME), [true, false]);
        assert_eq!(pending.0.len(), 1);
        assert!(pending.live(extra, Tick(LIFETIME)));
    }
}
