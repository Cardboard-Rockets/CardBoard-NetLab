use super::{Advertisements, Connected, Interfaces, RipngExchange, enabled_ports, exchange};
use crate::{
    ipv6::{DirectError, DirectReport, EchoPathMtus, HostObservations},
    ripng::{Route, UNREACHABLE},
};
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{
    Endpoint, NodeId, Project,
    ipv6::{Choice, Network, is_unicast},
};
use std::{collections::BTreeMap, net::Ipv6Addr, num::NonZeroU8};

const TICKS_PER_SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const PERIOD: u64 = 30 * TICKS_PER_SECOND;
const TIMEOUT: u64 = 180 * TICKS_PER_SECOND;
const GARBAGE: u64 = 120 * TICKS_PER_SECOND;
const MAX_ROUNDS_PER_ADVANCE: usize = 32;
const MAX_ROWS_PER_ROUTER: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RipngCandidate {
    pub network: Network,
    pub next_hop: Ipv6Addr,
    pub interface: Endpoint,
    pub metric: u8,
    pub tag: u16,
    /// Timeout when reachable, deletion deadline when the metric is 16.
    pub deadline: Tick,
}

type Rib = BTreeMap<NodeId, BTreeMap<Network, RipngCandidate>>;

/// Independent, user-clocked session for an immutable virtual lab revision.
/// Per-round transport is bounded and drained before its observations commit.
pub struct RipngSession {
    project: Project,
    active: Interfaces,
    connected: Connected,
    now: Tick,
    next_round: Option<Tick>,
    rib: Rib,
    last_exchange: Option<RipngExchange>,
}

impl RipngSession {
    pub fn new(project: &Project) -> Result<Self, DirectError> {
        let (active, connected) = enabled_ports(project)?;
        Ok(Self {
            project: project.clone(),
            active,
            connected,
            now: Tick(0),
            next_round: Some(Tick(1)),
            rib: Rib::new(),
            last_exchange: None,
        })
    }

    pub fn time(&self) -> Tick {
        self.now
    }

    pub fn routes(&self, router: NodeId) -> impl Iterator<Item = RipngCandidate> + '_ {
        self.rib
            .get(&router)
            .into_iter()
            .flat_map(|rows| rows.values().copied())
    }

    pub fn last_exchange(&self) -> Option<&RipngExchange> {
        self.last_exchange.as_ref()
    }

    /// Ping inside the session's project revision using its learned routes.
    /// This read-only probe does not alter the virtual routing clock or the RIB.
    pub fn echo(
        &self,
        from: Endpoint,
        destination: Ipv6Addr,
        size: usize,
    ) -> Result<DirectReport, DirectError> {
        self.echo_with_observations(
            from,
            destination,
            size,
            NonZeroU8::new(64).unwrap(),
            HostObservations {
                now: self.now,
                slaac: &[],
                dhcp: &[],
            },
        )
    }

    pub fn echo_with_observations(
        &self,
        from: Endpoint,
        destination: Ipv6Addr,
        size: usize,
        hop_limit: NonZeroU8,
        observations: HostObservations<'_>,
    ) -> Result<DirectReport, DirectError> {
        self.echo_with_path_mtus(from, destination, size, hop_limit, observations, None)
    }

    /// Probe with the current RIPng table and optional source path MTUs.
    /// The RIPng clock selects eligible routes. The separate host clock in
    /// observations determines SLAAC/DHCPv6 validity and probe timing.
    pub fn echo_with_path_mtus(
        &self,
        from: Endpoint,
        destination: Ipv6Addr,
        size: usize,
        hop_limit: NonZeroU8,
        observations: HostObservations<'_>,
        path: Option<EchoPathMtus>,
    ) -> Result<DirectReport, DirectError> {
        super::super::routed::routed_echo_via_ripng(
            self,
            from,
            destination,
            size,
            hop_limit,
            observations,
            path,
        )
    }

    pub(in crate::ipv6::direct) fn project(&self) -> &Project {
        &self.project
    }

    pub(in crate::ipv6::direct) fn forwarding_choice(
        &self,
        router: NodeId,
        target: Ipv6Addr,
        scope: Option<Endpoint>,
    ) -> Option<Choice> {
        if !is_unicast(target)
            || target.is_unicast_link_local()
            || self
                .project
                .active_ipv6_addresses(router)
                .iter()
                .any(|(_, ip)| ip.address() == target)
        {
            return None;
        }
        self.routes(router)
            .filter(|row| {
                row.metric < UNREACHABLE
                    && row.network.contains(target)
                    && self.active.contains_key(&row.interface)
                    && scope.is_none_or(|at| at == row.interface)
                    && self
                        .project
                        .select_ipv6_route(router, row.next_hop, Some(row.interface))
                        .is_some_and(|route| route.connected && route.interface == row.interface)
            })
            .max_by_key(|row| row.network.prefix())
            .map(|row| Choice {
                destination: row.network,
                interface: row.interface,
                next_hop: row.next_hop,
                connected: false,
            })
    }

    /// Edit a single administrative port in the isolated lab. Directly lost
    /// next hops are poisoned immediately; other routers learn at later rounds.
    pub fn set_port(&mut self, port: Endpoint, enabled: bool) -> Result<(), DirectError> {
        let mut next = self.project.clone();
        next.set_running_port(port, enabled)
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        let (active, connected) = enabled_ports(&next)?;
        for (&router, rows) in &mut self.rib {
            rows.retain(|network, row| {
                if connected
                    .get(&router)
                    .is_some_and(|direct| direct.contains_key(network))
                {
                    return false;
                }
                if !active.contains_key(&row.interface) {
                    poison(row, self.now);
                }
                true
            });
        }
        self.project = next;
        self.active = active;
        self.connected = connected;
        self.last_exchange = None;
        Ok(())
    }

    /// Advance the virtual clock. At most 32 fully processed rounds per call.
    /// On budget exhaustion, the next call may resume toward the same deadline.
    pub fn advance(&mut self, to: Tick) -> Result<(), DirectError> {
        if to < self.now {
            return Err(DirectError::Scheduler);
        }
        for completed in 0..=MAX_ROUNDS_PER_ADVANCE {
            let Some(at) = self.next_round.filter(|&when| when <= to) else {
                age(&mut self.rib, to);
                self.now = to;
                return Ok(());
            };
            if completed == MAX_ROUNDS_PER_ADVANCE {
                return Err(DirectError::Scheduler);
            }
            let mut rows = self.rib.clone();
            age(&mut rows, at);
            let report = exchange(&self.project, &self.active, &self.advertisements(&rows))?;
            for receipt in &report.receipts {
                let router = receipt.at.node;
                for &route in &receipt.routes {
                    if self
                        .connected
                        .get(&router)
                        .is_some_and(|direct| direct.contains_key(&route.network))
                    {
                        continue;
                    }
                    learn(
                        rows.entry(router).or_default(),
                        receipt.at,
                        receipt.sender,
                        route,
                        at,
                    );
                }
            }
            self.rib = rows;
            self.last_exchange = Some(report);
            self.now = at;
            self.next_round = at.0.checked_add(PERIOD).map(Tick);
        }
        unreachable!("round loop either reaches the requested time or its budget")
    }

    fn advertisements(&self, rib: &Rib) -> Advertisements {
        self.active
            .keys()
            .map(|&out| {
                let mut rows: BTreeMap<_, _> = rib
                    .get(&out.node)
                    .into_iter()
                    .flat_map(|rows| rows.values())
                    .map(|row| {
                        (
                            row.network,
                            Route {
                                network: row.network,
                                tag: row.tag,
                                metric: if row.interface == out {
                                    UNREACHABLE
                                } else {
                                    row.metric
                                },
                            },
                        )
                    })
                    .collect();
                if let Some(connected) = self.connected.get(&out.node) {
                    rows.extend(connected);
                }
                (out, rows)
            })
            .collect()
    }
}

fn poison(candidate: &mut RipngCandidate, at: Tick) {
    if candidate.metric < UNREACHABLE {
        candidate.metric = UNREACHABLE;
        candidate.deadline = Tick(at.0.saturating_add(GARBAGE));
    }
}

fn age(rib: &mut Rib, now: Tick) {
    rib.retain(|_, rows| {
        rows.retain(|_, row| {
            if row.deadline <= now && row.metric < UNREACHABLE {
                poison(row, row.deadline);
            }
            row.deadline > now
        });
        !rows.is_empty()
    });
}

fn learn(
    rows: &mut BTreeMap<Network, RipngCandidate>,
    interface: Endpoint,
    next_hop: Ipv6Addr,
    route: Route,
    at: Tick,
) {
    let metric = route.metric.saturating_add(1).min(UNREACHABLE);
    if let Some(old) = rows.get_mut(&route.network) {
        let same = (old.interface, old.next_hop) == (interface, next_hop);
        if !same && metric >= old.metric {
            return;
        }
        if metric == UNREACHABLE {
            poison(old, at);
            return;
        }
    } else if metric == UNREACHABLE || rows.len() == MAX_ROWS_PER_ROUTER {
        return;
    }
    rows.insert(
        route.network,
        RipngCandidate {
            network: route.network,
            interface,
            next_hop,
            metric,
            tag: route.tag,
            deadline: Tick(at.0.saturating_add(TIMEOUT)),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv6::direct::ripng::tests::{add, configured, ip, lan};
    use netlab_topology::{Command, Profile, ripng::Mode};

    fn three_routers() -> (Project, Endpoint, Endpoint, Endpoint, Endpoint) {
        let mut project = Project::default();
        let a = add(&mut project, Profile::Router, "A");
        let b = add(&mut project, Profile::Router, "B");
        let c = add(&mut project, Profile::Router, "C");
        let b_downstream = Endpoint { port: 1, ..b };
        let c_lan = Endpoint { port: 1, ..c };
        let client = add(&mut project, Profile::Computer, "PC");
        for (port, local) in [
            (a, "fe80::a"),
            (b, "fe80::b"),
            (b_downstream, "fe80::1"),
            (c, "fe80::c"),
        ] {
            configured(&mut project, port, None, local, Mode::Active);
        }
        configured(
            &mut project,
            c_lan,
            Some("2001:db8:40::1"),
            "fe80::1",
            Mode::Passive,
        );
        for (left, right) in [(a, b), (b_downstream, c), (c_lan, client)] {
            project
                .apply(Command::Connect {
                    a: left,
                    b: right,
                    cable: None,
                })
                .unwrap();
        }
        (project, a, b, b_downstream, c)
    }

    #[test]
    fn propagates_two_rounds_poisons_reverse_and_recovers_after_link_change() {
        let (project, a, b, b_downstream, c) = three_routers();
        let network = lan("2001:db8:40::");
        let mut lab = RipngSession::new(&project).unwrap();
        assert_eq!(lab.routes(a.node).count(), 0);
        lab.advance(Tick(1)).unwrap();
        assert_eq!(lab.routes(a.node).count(), 0);
        let b_route = lab
            .routes(b.node)
            .find(|row| row.network == network)
            .unwrap();
        assert_eq!(
            (b_route.interface, b_route.next_hop, b_route.metric),
            (b_downstream, ip("fe80::c"), 2)
        );
        lab.advance(Tick(1 + PERIOD)).unwrap();
        let learned = lab
            .routes(a.node)
            .find(|row| row.network == network)
            .unwrap();
        assert_eq!(
            (learned.interface, learned.next_hop, learned.metric),
            (a, ip("fe80::b"), 3)
        );
        assert!(lab.last_exchange().unwrap().receipts.iter().any(|receipt| {
            receipt.at == c
                && receipt
                    .routes
                    .iter()
                    .any(|row| row.network == network && row.metric == UNREACHABLE)
        }));

        lab.set_port(b_downstream, false).unwrap();
        assert!(project.enabled(b_downstream, false).unwrap());
        assert_eq!(lab.routes(b.node).next().unwrap().metric, UNREACHABLE);
        lab.advance(Tick(1 + 2 * PERIOD)).unwrap();
        assert_eq!(lab.routes(a.node).next().unwrap().metric, UNREACHABLE);
        lab.advance(Tick(1 + 2 * PERIOD + GARBAGE)).unwrap();
        assert_eq!(lab.routes(a.node).count(), 0);

        lab.set_port(b_downstream, true).unwrap();
        lab.advance(Tick(1 + 8 * PERIOD)).unwrap();
        assert_eq!(lab.routes(a.node).next().unwrap().metric, 3);
    }

    #[test]
    fn echo_crosses_three_routers_both_ways_without_static_router_routes() {
        use netlab_topology::ipv6::{Address, HostGateway, Interface};
        let (mut project, a, _, b_downstream, c) = three_routers();
        let c_lan = Endpoint { port: 1, ..c };
        let a_lan = Endpoint { port: 1, ..a };
        let right = project
            .links()
            .find_map(|(_, l)| {
                l.ends
                    .contains(&c_lan)
                    .then(|| *l.ends.iter().find(|&&port| port != c_lan).unwrap())
            })
            .unwrap();
        let left = add(&mut project, Profile::Computer, "PC A");
        configured(
            &mut project,
            a_lan,
            Some("2001:db8:20::1"),
            "fe80::1",
            Mode::Passive,
        );
        project
            .apply(Command::Connect {
                a: left,
                b: a_lan,
                cable: None,
            })
            .unwrap();
        let left_ip = ip("2001:db8:20::a");
        let right_ip = ip("2001:db8:40::c");
        for (host, global, local) in [
            (left, left_ip, ip("fe80::a")),
            (right, right_ip, ip("fe80::c")),
        ] {
            let config = Interface::new(Address::new(global, 64), Address::new(local, 64)).unwrap();
            project
                .set_running_interface_ipv6(host, Some(config))
                .unwrap();
            project
                .set_running_ipv6_gateway(
                    host.node,
                    Some(HostGateway {
                        port: host.port,
                        next_hop: ip("fe80::1"),
                    }),
                )
                .unwrap();
        }
        assert!(
            project
                .nodes()
                .all(|(node, _)| project.ipv6_routes(node, false).is_none())
        );

        let mut lab = RipngSession::new(&project).unwrap();
        assert!(lab.echo(left, right_ip, 64).is_err());
        lab.advance(Tick(1 + PERIOD)).unwrap();
        for (from, destination) in [(left, right_ip), (right, left_ip)] {
            let report = lab.echo(from, destination, 64).unwrap();
            assert_eq!(
                report
                    .exchanges
                    .iter()
                    .filter(|e| e.kind == crate::ipv6::ExchangeKind::EchoRequest)
                    .count(),
                4
            );
            assert_eq!(
                report
                    .exchanges
                    .iter()
                    .filter(|e| e.kind == crate::ipv6::ExchangeKind::EchoReply)
                    .count(),
                4
            );
        }
        assert!(crate::ipv6::routed_echo(&project, left, right_ip, 64).is_err());
        lab.set_port(b_downstream, false).unwrap();
        assert!(lab.echo(left, right_ip, 64).is_err());
        assert!(lab.echo(right, left_ip, 64).is_err());
        lab.set_port(b_downstream, true).unwrap();
        lab.advance(Tick(1 + 3 * PERIOD)).unwrap();
        assert!(lab.echo(left, right_ip, 64).is_ok());
        assert!(lab.echo(right, left_ip, 64).is_ok());
    }

    #[test]
    fn timeout_and_repeated_poison_do_not_extend_garbage() {
        let (_, a, b, _, _) = three_routers();
        let prefix = lan("2001:db8:70::");
        let route = Route {
            network: prefix,
            metric: 1,
            tag: 4,
        };
        let mut rib = Rib::new();
        learn(
            rib.entry(b.node).or_default(),
            b,
            ip("fe80::a"),
            route,
            Tick(0),
        );
        age(&mut rib, Tick(TIMEOUT - 1));
        assert_eq!(rib[&b.node][&prefix].metric, 2);
        age(&mut rib, Tick(TIMEOUT));
        assert_eq!(rib[&b.node][&prefix].metric, UNREACHABLE);
        learn(
            rib.entry(b.node).or_default(),
            b,
            ip("fe80::a"),
            Route {
                metric: UNREACHABLE,
                ..route
            },
            Tick(TIMEOUT + 1),
        );
        assert_eq!(rib[&b.node][&prefix].deadline, Tick(TIMEOUT + GARBAGE));
        age(&mut rib, Tick(TIMEOUT + GARBAGE));
        assert!(rib.is_empty());
        assert_ne!(a.node, b.node);
    }
}
