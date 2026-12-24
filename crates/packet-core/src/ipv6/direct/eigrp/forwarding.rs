use super::{
    Endpoint, Session, senders,
    updates::{DEFAULT_MTU, connected},
};
use crate::eigrp::Vector;
use netlab_topology::{NodeId, routing::Network};
use std::{borrow::Cow, collections::BTreeMap, net::Ipv4Addr, num::NonZeroU16};

/// Best eligible route learned from a received Update, in the private model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub network: Network,
    pub interface: Endpoint,
    pub next_hop: Ipv4Addr,
    pub vector: Vector,
    pub mtu: NonZeroU16,
    pub hops: u8,
}

/// Optional live sources for a probe. Each must refer to the same virtual
/// project as the EIGRP session. IPv6 OSPF instances are not accepted here.
#[derive(Clone, Copy, Default)]
pub struct ProbeSources<'a, 'p> {
    pub rip: Option<&'a crate::rip::Session>,
    pub ospf: Option<&'a crate::ospf::Session>,
    pub dhcp: Option<&'a crate::DhcpSession<'p>>,
}

struct ProbeInputs {
    hosts: Vec<crate::Host>,
    network: crate::LeaseNetwork,
    routes: crate::routing::DynamicSnapshots,
}

impl Session {
    pub fn routes(&self, router: NodeId) -> Vec<Route> {
        self.forwarding_snapshot()
            .remove(&router)
            .unwrap_or_default()
    }

    pub(super) fn forwarding_snapshot(&self) -> crate::EigrpForwarding {
        let Ok(active) = senders(&self.project) else {
            return BTreeMap::new();
        };
        let anchors: BTreeMap<_, _> = active
            .iter()
            .map(|(port, sender)| (port.node, sender.asn))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .map(|(router, asn)| (router, connected(&self.project, router, asn)))
            .collect();
        let mut proposals = Vec::new();
        let rank = |row: &Route| (row.vector.distance(), row.hops, row.interface, row.next_hop);
        for row in self.candidates() {
            if !self.mutually_discovered(row.at)
                || !active
                    .get(&row.at)
                    .is_some_and(|port| port.peer == row.from)
                || !active
                    .get(&row.from)
                    .is_some_and(|port| port.address.address() == row.next_hop)
            {
                continue;
            }
            let Some(cfg) = self.project.eigrp_interface(row.at, false) else {
                continue;
            };
            let Some(vector) = row.vector.prepend(cfg.bandwidth_kbps, cfg.delay_tens_us) else {
                continue;
            };
            let Some(hops) = row.hops.checked_add(1).filter(|&value| value <= 31) else {
                continue;
            };
            let mtu = self
                .project
                .copper_settings(row.at, false)
                .and_then(|value| NonZeroU16::new(value.mtu))
                .unwrap_or(DEFAULT_MTU)
                .min(row.mtu);
            let learned = Route {
                network: row.network,
                interface: row.at,
                next_hop: row.next_hop,
                vector,
                mtu,
                hops,
            };
            proposals.push((learned, row.from.node));
        }
        // Every installed step for a prefix must lead to a connected origin
        // or to an already installed step with a strictly smaller metric.
        // This is a conservative teaching guard, not the EIGRP DUAL FSM.
        // A live but stale advertisement may be withheld from forwarding.
        proposals.sort_by_key(|(row, _)| rank(row));
        let mut best = BTreeMap::<(NodeId, Network), Route>::new();
        for (row, next) in proposals {
            let at = (row.interface.node, row.network);
            let downstream = (next, row.network);
            if best.contains_key(&at)
                || anchors
                    .get(&at.0)
                    .is_some_and(|routes| routes.contains_key(&row.network))
            {
                continue;
            }
            let anchored = anchors
                .get(&next)
                .and_then(|routes| routes.get(&row.network))
                .is_some_and(|(metric, _)| metric.distance() < row.vector.distance());
            let descending = best
                .get(&downstream)
                .is_some_and(|route| route.vector.distance() < row.vector.distance());
            if anchored || descending {
                best.insert(at, row);
            }
        }
        let mut result = crate::EigrpForwarding::new();
        for ((router, _), route) in best {
            result.entry(router).or_default().push(route);
        }
        result
    }

    /// Sends an ordinary virtual ICMP Echo using this snapshot's learned routes.
    /// The packet engine runs independently and does not advance EIGRP time.
    pub fn echo_v4(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
    ) -> Result<crate::EchoReport, crate::Error> {
        self.echo_with_sources(source, destination, ProbeSources::default())
    }

    pub fn echo_with_sources(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        sources: ProbeSources<'_, '_>,
    ) -> Result<crate::EchoReport, crate::Error> {
        let inputs = self.probe_inputs(sources)?;
        let mut lab = crate::start_leased_probe(
            Cow::Borrowed(&self.project),
            &inputs.hosts,
            crate::host_port(source),
            destination,
            crate::Probe::Echo(32),
            inputs.network,
        )?;
        lab.eigrp_forwarding = inputs.routes.eigrp;
        lab.ospf_forwarding = inputs.routes.ospf;
        lab.rip_forwarding = inputs.routes.rip;
        Ok(crate::finish_probe(lab).echo)
    }

    /// Reports only hops that sent a virtual ICMP reply.
    pub fn trace_v4(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        max_hops: NonZeroU16,
    ) -> Result<Vec<crate::TraceHop>, crate::Error> {
        self.trace_with_sources(source, destination, max_hops, ProbeSources::default())
    }

    pub fn trace_with_sources(
        &self,
        source: NodeId,
        destination: Ipv4Addr,
        max_hops: NonZeroU16,
        sources: ProbeSources<'_, '_>,
    ) -> Result<Vec<crate::TraceHop>, crate::Error> {
        let inputs = self.probe_inputs(sources)?;
        crate::routing::trace_route(
            &self.project,
            &inputs.hosts,
            crate::host_port(source),
            destination,
            max_hops,
            &inputs.network,
            &inputs.routes,
        )
    }

    fn probe_inputs(&self, sources: ProbeSources<'_, '_>) -> Result<ProbeInputs, crate::Error> {
        if sources
            .rip
            .is_some_and(|rip| !self.matches_project(rip.project()))
            || sources
                .dhcp
                .is_some_and(|dhcp| !self.matches_project(dhcp.project.as_ref()))
        {
            return Err(crate::Error::InvalidBinding);
        }
        let ospf = sources
            .ospf
            .map(|session| session.ipv4_forwarding_for(&self.project))
            .transpose()?
            .unwrap_or_default();
        Ok(ProbeInputs {
            hosts: sources.dhcp.map_or_else(
                || crate::project_hosts(&self.project),
                crate::DhcpSession::leased_hosts,
            ),
            network: sources
                .dhcp
                .map_or_else(Default::default, crate::DhcpSession::lease_network),
            routes: crate::routing::DynamicSnapshots {
                eigrp: self.forwarding_snapshot().into(),
                ospf: ospf.into(),
                rip: sources
                    .rip
                    .map_or_else(Default::default, crate::rip::Session::forwarding_snapshot),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Tick, tests::pair, updates::tests::add_stub};
    use super::*;
    use netlab_topology::HostIpv4;

    #[test]
    fn a_relayed_update_is_required_end_to_end_and_stale_paths_cannot_cycle() {
        use super::super::tests::{set_address, settings};
        use netlab_topology::{Applied, Command, Position, Profile, eigrp::Mode};
        let (mut project, a, mid_left, _) = pair();
        let Applied::NodeAdded(last) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "R2".into(),
                position: Position { x: 200, y: 0 },
            })
            .unwrap()
        else {
            panic!("last router")
        };
        let c = Endpoint {
            node: last,
            port: 0,
        };
        let mid_right = Endpoint {
            port: 1,
            ..mid_left
        };
        project
            .apply(Command::Connect {
                a: mid_right,
                b: c,
                cable: None,
            })
            .unwrap();
        for (port, addr) in [(mid_right, "192.0.3.1"), (c, "192.0.3.2")] {
            set_address(&mut project, port, addr);
            project
                .set_running_eigrp_interface(port, Some(settings(7, Mode::Active)))
                .unwrap();
        }
        let left_gw = "198.51.100.1";
        let right_gw = "203.0.113.1";
        let left = add_stub(&mut project, a, left_gw);
        let right = add_stub(&mut project, c, right_gw);
        let left_ip = "198.51.100.2".parse().unwrap();
        let right_ip = "203.0.113.2".parse().unwrap();
        let prefix = Network::containing(right_ip, 24).unwrap();
        let max_hops = NonZeroU16::new(4).unwrap();
        for (host, ip, gw) in [(left, left_ip, left_gw), (right, right_ip, right_gw)] {
            project
                .set_running_host_ipv4(host, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(host, Some(gw.parse().unwrap()))
                .unwrap();
        }
        let mut session = Session::new(&project).unwrap();
        let has_right =
            |s: &Session, router| s.routes(router).iter().any(|route| route.network == prefix);
        let echo = |s: &Session| {
            [(left, right_ip), (right, left_ip)]
                .map(|(from, to)| s.echo_v4(from, to).unwrap().rtt.is_some())
        };
        session.advance(Tick(60_000)).unwrap();
        assert!(has_right(&session, mid_left.node));
        assert!(!has_right(&session, a.node));
        assert!(
            !session
                .exchange_local_updates()
                .unwrap()
                .receipts
                .iter()
                .any(|r| r.at == a && r.update.route.network == prefix)
        );
        assert_eq!(echo(&session), [false, false]);
        session.advance(Tick(110_000)).unwrap();
        let selected = session
            .routes(a.node)
            .into_iter()
            .find(|row| row.network == prefix)
            .unwrap();
        assert_eq!(
            (
                selected.hops,
                selected.vector.distance(),
                selected.interface
            ),
            (2, 33_280, a)
        );
        assert!(session.candidates().any(|row| row.at == a
            && row.from == mid_left
            && row.hops == 1
            && row.network == prefix));
        assert!(
            !session
                .candidates()
                .any(|row| row.at == c && row.network == prefix)
        );
        assert_eq!(echo(&session), [true, true]);
        for (source, destination) in [(left, right_ip), (right, left_ip)] {
            let trace = session.trace_v4(source, destination, max_hops).unwrap();
            assert_eq!(trace.len(), 4);
            assert!(
                matches!(trace[3].outcome, crate::TraceOutcome::Reached { address, .. } if address == destination)
            );
        }
        let stub = Endpoint { port: 1, ..c };
        session.set_port(stub, false).unwrap();
        assert!(
            session
                .candidates()
                .any(|row| row.at == a && row.network == prefix)
        );
        assert!(!has_right(&session, a.node));
        assert!(!has_right(&session, mid_left.node));
        assert_eq!(echo(&session), [false, false]);
        session.advance(Tick(310_000)).unwrap();
        assert!(session.candidates().all(|row| row.network != prefix));
        session.set_port(stub, true).unwrap();
        session.advance(Tick(360_000)).unwrap();
        assert!(has_right(&session, mid_left.node));
        assert!(!has_right(&session, a.node));
        session.advance(Tick(410_000)).unwrap();
        assert_eq!(echo(&session), [true, true]);
    }

    #[test]
    fn actual_echo_moves_between_eigrp_and_ospf_on_distinct_links() {
        use super::super::tests::{set_address, settings};
        use crate::{Action, EchoReport, Error, Protocol, ospf};
        use netlab_topology::{
            Applied, Command, CustomLayout, Position, Profile, Project, eigrp::Mode as EigrpMode,
            ospf::Mode as OspfMode,
        };
        let mut project = Project::default();
        let mut add = |name: &str, profile| {
            let position = Position { x: 0, y: 0 };
            let command = if profile == Profile::Router {
                Command::AddCustom {
                    profile,
                    name: name.into(),
                    position,
                    layout: CustomLayout {
                        copper: 4,
                        fast_ethernet: 0,
                        uplink: 0,
                    },
                }
            } else {
                Command::Add {
                    profile,
                    name: name.into(),
                    position,
                }
            };
            let Applied::NodeAdded(node) = project.apply(command).unwrap() else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let a = add("R-East", Profile::Router);
        let b = add("R-West", Profile::Router);
        let left = add("PC-East", Profile::Computer);
        let right = add("PC-West", Profile::Computer);
        let a1 = Endpoint { port: 1, ..a };
        let b1 = Endpoint { port: 1, ..b };
        let a2 = Endpoint { port: 2, ..a };
        let b2 = Endpoint { port: 2, ..b };
        for (one, other) in [(a, b), (a1, b1), (a2, left), (b2, right)] {
            project
                .apply(Command::Connect {
                    a: one,
                    b: other,
                    cable: None,
                })
                .unwrap();
        }
        for (port, addr) in [
            (a, "10.0.10.1"),
            (b, "10.0.10.2"),
            (a1, "10.0.20.1"),
            (b1, "10.0.20.2"),
            (a2, "192.0.2.1"),
            (b2, "198.51.100.1"),
        ] {
            set_address(&mut project, port, addr);
        }
        for (at, mode) in [
            (a, EigrpMode::Active),
            (b, EigrpMode::Active),
            (a2, EigrpMode::Passive),
            (b2, EigrpMode::Passive),
        ] {
            project
                .set_running_eigrp_interface(at, Some(settings(7, mode)))
                .unwrap();
        }
        for (at, mode) in [
            (a1, OspfMode::Active),
            (b1, OspfMode::Active),
            (a2, OspfMode::Passive),
            (b2, OspfMode::Passive),
        ] {
            project
                .set_running_ospf_interface(
                    at,
                    netlab_topology::ospf::Version::V2,
                    Some(netlab_topology::ospf::Interface {
                        area: 7,
                        cost: 10.try_into().unwrap(),
                        mode,
                    }),
                )
                .unwrap();
        }
        let ip_a = "192.0.2.20".parse().unwrap();
        let ip_b = "198.51.100.20".parse().unwrap();
        for (at, addr, gateway) in [(left, ip_a, "192.0.2.1"), (right, ip_b, "198.51.100.1")] {
            project
                .set_running_host_ipv4(at.node, HostIpv4::new(addr, 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(at.node, Some(gateway.parse().unwrap()))
                .unwrap();
        }

        let sent = |report: &EchoReport, port, expected| {
            report.trace.iter().any(|entry| {
                matches!(entry.action,
                Action::Sent { from, protocol, .. } if from == port && protocol == expected)
            })
        };
        let exercise = |candidate: &Session,
                        fallback: &ospf::Session,
                        selected: [Endpoint; 2],
                        unused: [Endpoint; 2]| {
            let sources = ProbeSources {
                ospf: Some(fallback),
                ..ProbeSources::default()
            };
            for (host, dest, index) in [(left, ip_b, 0), (right, ip_a, 1)] {
                let report = candidate
                    .echo_with_sources(host.node, dest, sources)
                    .unwrap();
                assert!(report.rtt.is_some(), "{:?}", report.trace);
                assert!(sent(&report, selected[index], Protocol::EchoRequest));
                assert!(sent(&report, selected[1 - index], Protocol::EchoReply));
                assert!(!sent(&report, unused[index], Protocol::EchoRequest));
                let hops = candidate
                    .trace_with_sources(host.node, dest, NonZeroU16::new(4).unwrap(), sources)
                    .unwrap();
                assert_eq!(hops.len(), 3);
                assert!(
                    matches!(hops[2].outcome, crate::TraceOutcome::Reached { address, .. } if address == dest)
                );
            }
        };
        let mut candidate = Session::new(&project).unwrap();
        let mut fallback =
            ospf::Session::new(&project, netlab_topology::ospf::Version::V2).unwrap();
        assert!(
            candidate
                .echo_with_sources(
                    left.node,
                    ip_b,
                    ProbeSources {
                        ospf: Some(&fallback),
                        ..ProbeSources::default()
                    }
                )
                .unwrap()
                .rtt
                .is_none()
        );
        fallback.advance(Tick(310_000)).unwrap();
        exercise(&candidate, &fallback, [a1, b1], [a, b]);
        candidate.advance(Tick(60_000)).unwrap();
        exercise(&candidate, &fallback, [a, b], [a1, b1]);

        // After the same virtual physical state is supplied to both sessions,
        // a genuinely withdrawn route falls back; mixed snapshots are rejected.
        candidate.set_port(a, false).unwrap();
        assert!(matches!(
            candidate.echo_with_sources(
                left.node,
                ip_b,
                ProbeSources {
                    ospf: Some(&fallback),
                    ..ProbeSources::default()
                }
            ),
            Err(Error::InvalidBinding)
        ));
        fallback.set_port(a, false).unwrap();
        assert!(
            candidate
                .routes(a.node)
                .iter()
                .all(|route| !route.network.contains(ip_b))
        );
        exercise(&candidate, &fallback, [a1, b1], [a, b]);
        candidate.set_port(a, true).unwrap();
        fallback.set_port(a, true).unwrap();
        candidate.advance(Tick(170_000)).unwrap();
        exercise(&candidate, &fallback, [a, b], [a1, b1]);
    }

    #[test]
    fn two_router_icmp_and_each_trace_hop_depend_on_the_actual_update() {
        let (mut project, a, b, _) = pair();
        let left_gw = "198.51.100.1";
        let right_gw = "203.0.113.1";
        let left = add_stub(&mut project, a, left_gw);
        let right = add_stub(&mut project, b, right_gw);
        let left_ip = "198.51.100.2".parse().unwrap();
        let right_ip = "203.0.113.2".parse().unwrap();
        for (host, ip, gw) in [(left, left_ip, left_gw), (right, right_ip, right_gw)] {
            project
                .set_running_host_ipv4(host, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(host, Some(gw.parse().unwrap()))
                .unwrap();
        }
        let mut session = Session::new(&project).unwrap();
        let max_hops = NonZeroU16::new(4).unwrap();
        let echoes = |s: &Session| {
            [(left, right_ip), (right, left_ip)]
                .map(|(from, to)| s.echo_v4(from, to).unwrap().rtt.is_some())
        };
        assert_eq!(echoes(&session), [false, false]);
        session.advance(Tick(10_000)).unwrap();
        assert!(session.mutually_discovered(a));
        assert!(session.routes(a.node).is_empty());
        assert_eq!(echoes(&session), [false, false]);

        session.advance(Tick(60_000)).unwrap();
        let learned = session.routes(a.node);
        assert_eq!(learned.len(), 1);
        assert_eq!(learned[0].interface, a);
        assert_eq!(
            learned[0].network,
            Network::new("203.0.113.0".parse().unwrap(), 24).unwrap()
        );
        assert_eq!(learned[0].vector.distance(), 30_720);
        assert_eq!(learned[0].hops, 1);
        assert_eq!(echoes(&session), [true, true]);
        for (from, to, ingress, egress) in [
            (left, right_ip, left_gw, "192.0.2.2"),
            (right, left_ip, right_gw, "192.0.2.1"),
        ] {
            let hops = session.trace_v4(from, to, max_hops).unwrap();
            assert_eq!(hops.len(), 3);
            assert_eq!(
                hops[0].outcome,
                crate::TraceOutcome::ExpiredAt(ingress.parse().unwrap())
            );
            assert_eq!(
                hops[1].outcome,
                crate::TraceOutcome::ExpiredAt(egress.parse().unwrap())
            );
            assert!(
                matches!(hops[2].outcome, crate::TraceOutcome::Reached { address, .. } if address == to)
            );
        }
        assert_eq!(session.now(), Tick(60_000));
        session.set_port(b, false).unwrap();
        assert_eq!(echoes(&session), [false, false]);
        assert!(session.routes(a.node).is_empty());
        session.set_port(b, true).unwrap();
        session.advance(Tick(170_000)).unwrap();
        assert_eq!(echoes(&session), [true, true]);

        // The same scope's configured route wins a tie, but a less specific
        // static default does not mask a route actually learned by EIGRP.
        use netlab_topology::routing::{Static, Table};
        for (prefix, expected) in [(0, true), (24, false)] {
            let mut configured_project = project.clone();
            let mut table = Table::default();
            table
                .put(Static {
                    destination: Network::containing(right_ip, prefix).unwrap(),
                    next_hop: "192.0.2.254".parse().unwrap(),
                })
                .unwrap();
            configured_project
                .set_running_static_routes(a.node, table)
                .unwrap();
            let mut competing = Session::new(&configured_project).unwrap();
            competing.advance(Tick(60_000)).unwrap();
            assert_eq!(competing.routes(a.node).len(), 1);
            assert_eq!(echoes(&competing), [expected, expected]);
        }
    }
}
