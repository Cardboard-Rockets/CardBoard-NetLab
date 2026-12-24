//! Bounded return-path state for the offline simulator.
pub(crate) mod tcp;
use super::{BTreeMap, Endpoint, Frame, Lab, Protocol, TICKS_PER_SECOND, Tick};
use crate::observations::{InspectionSession, SessionKind};
use netlab_topology::acl::Direction;
use std::net::Ipv4Addr;

const MAX_PENDING: usize = 256;
const ECHO_LIFETIME: u64 = 10 * TICKS_PER_SECOND;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct EchoPath {
    from: Endpoint,
    to: Endpoint,
    source: Ipv4Addr,
    target: Ipv4Addr,
    id_sequence: [u8; 4],
}

impl EchoPath {
    fn request(from: Endpoint, to: Endpoint, frame: &Frame) -> Self {
        Self {
            from,
            to,
            source: frame.source,
            target: frame.target,
            id_sequence: frame.echo_id_sequence,
        }
    }

    fn reply(from: Endpoint, to: Endpoint, frame: &Frame) -> Self {
        Self::request(to, from, frame).reverse_addresses()
    }

    fn reverse_addresses(mut self) -> Self {
        std::mem::swap(&mut self.source, &mut self.target);
        self
    }
}

#[derive(Default)]
pub(super) struct Runtime {
    pending: BTreeMap<EchoPath, Tick>,
    tcp: tcp::Table,
}

impl Runtime {
    pub(super) fn sessions(&self, now: Tick) -> impl Iterator<Item = InspectionSession> + '_ {
        self.pending
            .iter()
            .filter(move |&(_, &expiry)| now < expiry)
            .map(|(path, &expiry)| InspectionSession {
                ingress: path.from,
                egress: path.to,
                source: path.source,
                destination: path.target,
                kind: SessionKind::Icmp,
                expires_at: expiry,
            })
            .chain(self.tcp.sessions(now))
    }

    fn permits(&self, path: EchoPath, now: Tick) -> bool {
        self.pending
            .get(&path)
            .is_some_and(|&deadline| now < deadline)
    }

    fn expire(&mut self, now: Tick) {
        self.pending.retain(|_, deadline| now < *deadline);
    }

    fn open(&mut self, path: EchoPath, now: Tick) {
        self.expire(now);
        // Keep already-admitted exchanges intact when the budget is exhausted.
        if self.pending.contains_key(&path) || self.pending.len() < MAX_PENDING {
            self.pending
                .insert(path, Tick(now.0.saturating_add(ECHO_LIFETIME)));
        }
    }

    fn finish(&mut self, path: EchoPath, now: Tick) {
        self.expire(now);
        self.pending.remove(&path);
    }
}

impl Lab<'_> {
    fn inspects(
        &self,
        from: Endpoint,
        to: Endpoint,
        enabled: fn(netlab_topology::inspect::Protocols) -> bool,
    ) -> bool {
        from.node == to.node
            && from != to
            // Inspection state currently names only physical ports. Never
            // let it permit or track a flow through a tagged parent.
            && !self.tagged_parent(from)
            && !self.tagged_parent(to)
            && self.project.enabled(from, false) == Some(true)
            && self.project.enabled(to, false) == Some(true)
            && self
                .project
                .inspection(from.node, false)
                .is_some_and(|config| {
                    config
                        .binding(from.port, Direction::In)
                        .is_some_and(|(_, p)| enabled(p))
                        || config
                            .binding(to.port, Direction::Out)
                            .is_some_and(|(_, p)| enabled(p))
                })
    }

    pub(super) fn inspection_permits(
        &mut self,
        at: Endpoint,
        direction: Direction,
        frame: &Frame,
    ) -> bool {
        if !matches!(frame.kind, Protocol::EchoReply | Protocol::Tcp(_)) {
            return false;
        }
        let mut logical = None;
        let (from, to) = match direction {
            Direction::In => {
                if self.project.inspection(at.node, false).is_none() {
                    return false;
                }
                if matches!(frame.kind, Protocol::Tcp(_))
                    && self.project.nat(at.node, false).is_some_and(|policy| {
                        policy.side(at.port) == Some(netlab_topology::nat::Side::Outside)
                    })
                {
                    let mut candidate = frame.clone();
                    match self.reverse_nat(at, &mut candidate) {
                        Ok(true) => logical = Some(candidate),
                        Ok(false) => {}
                        Err(()) => return false,
                    }
                }
                let destination = logical.as_ref().unwrap_or(frame).target;
                let Some((lane, _, _)) = self.route_for(at.node, destination) else {
                    return false;
                };
                if logical.is_some() && !self.nat_is_inside_lane(at.node, lane) {
                    return false;
                }
                let Some(endpoint) = lane.physical() else {
                    return false;
                };
                (at, endpoint)
            }
            Direction::Out => {
                let Some(port) = frame.router_ingress else {
                    return false;
                };
                (
                    Endpoint {
                        node: at.node,
                        port,
                    },
                    at,
                )
            }
        };
        let frame = logical.as_ref().unwrap_or(frame);
        let now = self.engine.snapshot().now;
        if let Some((path, header)) = tcp::Path::with_header(from, to, frame) {
            return self.inspects(to, from, |p| p.tcp)
                && self
                    .inspection
                    .tcp
                    .permits_return(path, header, frame.data.len(), now);
        }
        self.inspects(to, from, |p| p.icmp)
            && self
                .inspection
                .permits(EchoPath::reply(from, to, frame), now)
    }

    // Only a successfully queued forwarding event can open or consume state.
    pub(super) fn inspect_forwarded(&mut self, out: Endpoint, frame: &Frame, now: Tick) {
        let Some(port) = frame.router_ingress else {
            return;
        };
        let ingress = Endpoint {
            node: out.node,
            port,
        };
        if let Some((path, header)) = tcp::Path::with_header(ingress, out, frame) {
            let enabled = [
                self.inspects(ingress, out, |p| p.tcp),
                self.inspects(out, ingress, |p| p.tcp),
            ];
            self.inspection
                .tcp
                .forwarded(path, header, frame.data.len(), now, enabled);
            return;
        }
        match frame.kind {
            Protocol::EchoRequest if self.inspects(ingress, out, |p| p.icmp) => {
                self.inspection
                    .open(EchoPath::request(ingress, out, frame), now);
            }
            Protocol::EchoReply if self.inspects(out, ingress, |p| p.icmp) => {
                self.inspection
                    .finish(EchoPath::reply(ingress, out, frame), now);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    #[test]
    fn inspection_is_port_bound_one_reply_only_and_expires_at_deadline() {
        let mut project = Project::default();
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R0".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual router");
        };
        let ingress = Endpoint { node, port: 0 };
        let egress = Endpoint { node, port: 1 };
        let mut request = Frame::new(
            Mac::for_host(1),
            Mac::for_host(2),
            Ipv4Addr::new(192, 168, 1, 23),
            Ipv4Addr::new(192, 0, 2, 10),
            Protocol::EchoRequest,
        );
        request.echo_id_sequence = [0, 1, 0, 2];
        let path = EchoPath::request(ingress, egress, &request);
        let mut reply = Frame::new(
            Mac::for_host(2),
            Mac::for_host(1),
            request.target,
            request.source,
            Protocol::EchoReply,
        );
        reply.echo_id_sequence = request.echo_id_sequence;
        let expected = EchoPath::reply(egress, ingress, &reply);
        let mut table = Runtime::default();
        assert!(!table.permits(expected, Tick(0)));
        table.open(path, Tick(5));
        assert!(table.permits(expected, Tick(5)));
        let wrong_port = Endpoint { node, port: 2 };
        assert!(!table.permits(EchoPath::reply(egress, wrong_port, &reply), Tick(5)));
        let mut different_reply = reply.clone();
        different_reply.echo_id_sequence[3] = 3;
        assert!(!table.permits(EchoPath::reply(egress, ingress, &different_reply), Tick(5)));
        table.finish(expected, Tick(6));
        assert!(!table.permits(expected, Tick(6)));
        table.open(path, Tick(10));
        assert!(table.permits(expected, Tick(10 + ECHO_LIFETIME - 1)));
        assert!(!table.permits(expected, Tick(10 + ECHO_LIFETIME)));
        table.expire(Tick(10 + ECHO_LIFETIME));
        assert!(table.pending.is_empty());

        for number in 0..MAX_PENDING {
            let [a, b] = u16::try_from(number).unwrap().to_be_bytes();
            table.open(
                EchoPath {
                    id_sequence: [0, 2, a, b],
                    ..path
                },
                Tick(0),
            );
        }
        table.open(path, Tick(0));
        assert_eq!(table.pending.len(), MAX_PENDING);
        assert!(!table.permits(expected, Tick(0)));
        table.open(path, Tick(ECHO_LIFETIME));
        assert_eq!(table.pending.len(), 1);
        assert!(table.permits(expected, Tick(ECHO_LIFETIME)));
    }
}
