use super::{DirectError, Endpoint, Project, Receipt, Role, Sender, Tick, exchange, senders};
use crate::{EchoReport, Error, Mac};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::NodeId;
use std::{borrow::Cow, collections::BTreeMap, net::Ipv4Addr};

const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const HELLO: u64 = 3 * SECOND;
const HOLD: u64 = 10 * SECOND;
const MAX_ROUNDS: usize = 32;
const MAX_PENDING: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub hello: Receipt,
    pub expires_at: Tick,
}

#[derive(Clone, Copy)]
struct Station {
    config: Sender,
    ready_at: Tick,
    role: Role,
}

/// Bounded, receipt-driven election for a local NetLab teaching scenario.
/// Roles are computed independently at each participating interface.
pub struct Session {
    project: Project,
    now: Tick,
    next_round: Tick,
    stations: BTreeMap<Endpoint, Station>,
    observations: BTreeMap<(Endpoint, Endpoint), Observation>,
    newest_sent: BTreeMap<(Endpoint, Endpoint), Tick>,
    pending: BTreeMap<(Tick, Endpoint, Endpoint, Tick), Receipt>,
    loss: BTreeMap<Endpoint, u64>,
}

impl Session {
    pub fn new(project: &Project) -> Result<Self, DirectError> {
        let stations = senders(project)?
            .into_iter()
            .map(|(at, config)| (at, Station::new(config, Tick(0))))
            .collect();
        Ok(Self {
            project: project.clone(),
            now: Tick(0),
            next_round: Tick(1),
            stations,
            observations: BTreeMap::new(),
            newest_sent: BTreeMap::new(),
            pending: BTreeMap::new(),
            loss: BTreeMap::new(),
        })
    }

    pub fn now(&self) -> Tick {
        self.now
    }

    pub fn role(&self, port: Endpoint) -> Option<Role> {
        self.stations.get(&port).map(|station| station.role)
    }

    pub fn observations(&self) -> impl Iterator<Item = &Observation> {
        self.observations.values()
    }

    /// Runs one echo over the session's virtual LAN and routed links using
    /// configured host gateways. Only elected, operational ports answer ARP.
    pub fn echo_v4(&self, source: NodeId, destination: Ipv4Addr) -> Result<EchoReport, Error> {
        let project = &self.project;
        let mut lab = crate::start_probe_with_gateways(
            Cow::Borrowed(project),
            &crate::project_hosts(project),
            crate::host_port(source),
            destination,
            crate::Probe::Echo(32),
            BTreeMap::new(),
        )?;
        lab.virtual_gateways = self
            .stations
            .iter()
            .filter_map(|(&port, station)| {
                if station.role != Role::Active {
                    return None;
                }
                let (_, group) = project.active_hsrp_interface(port)?;
                // Stable locally administered lab-only identity per group and IP.
                let [a, b, c, d] = group.virtual_ip().octets();
                let mac = Mac([0x06, group.group, a, b, c, d]);
                Some((port, (group.virtual_ip(), mac)))
            })
            .collect();
        Ok(crate::finish_probe(lab).echo)
    }

    /// The caller can resume a long advance if the round budget is spent.
    pub fn advance(&mut self, target: Tick) -> Result<bool, DirectError> {
        if target < self.now || target.0 > u64::MAX - 60 * SECOND {
            return Err(DirectError::Scheduler);
        }
        for _ in 0..MAX_ROUNDS {
            let at = self.next_round;
            if at > target {
                break;
            }
            self.receive_through(at);
            let mut loss = self.loss.clone();
            let roles = self
                .stations
                .iter()
                .map(|(&at, station)| (at, station.role))
                .collect();
            let delivered = exchange(&self.project, &roles, &mut loss)?.receipts;
            if self.pending.len() + delivered.len() > MAX_PENDING {
                return Err(DirectError::Scheduler);
            }
            for mut receipt in delivered {
                receipt.arrived = Tick(
                    at.0.checked_add(receipt.arrived.0)
                        .filter(|&due| due <= u64::MAX - HOLD)
                        .ok_or(DirectError::Scheduler)?,
                );
                self.pending
                    .insert((receipt.arrived, receipt.at, receipt.from, at), receipt);
            }
            self.next_round = Tick(at.0 + HELLO);
            self.loss = loss;
        }
        if self.next_round <= target {
            return Ok(false);
        }
        self.receive_through(target);
        Ok(true)
    }

    /// An isolated operational change; it never edits the saved document.
    pub fn set_port(&mut self, port: Endpoint, up: bool) -> Result<(), DirectError> {
        let mut next = self.project.clone();
        next.set_running_port(port, up)
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        if next == self.project {
            return Ok(());
        }
        let stations = senders(&next)?;
        self.stations.retain(|at, _| stations.contains_key(at));
        for (at, config) in stations {
            self.stations
                .entry(at)
                .or_insert_with(|| Station::new(config, self.now));
        }
        // A path may have gone down: cancel in-flight observations, but a
        // live receiver still waits for the hold time of its last valid one.
        self.pending.clear();
        self.newest_sent.retain(|(at, from), _| {
            self.stations.contains_key(at) && self.stations.contains_key(from)
        });
        self.observations
            .retain(|(at, _), _| self.stations.contains_key(at));
        self.project = next;
        Ok(())
    }

    fn receive_through(&mut self, target: Tick) {
        while self.now < target
            || self
                .pending
                .first_key_value()
                .is_some_and(|(key, _)| key.0 <= target)
        {
            let mut event = target;
            if let Some((key, _)) = self.pending.first_key_value() {
                event = event.min(key.0);
            }
            for at in self
                .observations
                .values()
                .map(|row| row.expires_at)
                .chain(self.stations.values().map(|station| station.ready_at))
                .filter(|&at| at > self.now)
            {
                event = event.min(at);
            }
            while self
                .pending
                .first_key_value()
                .is_some_and(|(key, _)| key.0 <= event)
            {
                let ((arrived, at, from, sent), hello) =
                    self.pending.pop_first().expect("checked nonempty");
                let key = (at, from);
                if self.newest_sent.get(&key).is_some_and(|&seen| seen >= sent) {
                    continue;
                }
                self.newest_sent.insert(key, sent);
                self.observations.insert(
                    key,
                    Observation {
                        hello,
                        expires_at: Tick(arrived.0 + HOLD),
                    },
                );
            }
            self.observations.retain(|_, row| row.expires_at > event);
            self.now = event;
            self.elect();
        }
    }

    fn elect(&mut self) {
        for (&at, station) in &mut self.stations {
            if station.ready_at > self.now {
                continue;
            }

            let peers = self
                .observations
                .iter()
                .filter(|((receiver, _), _)| *receiver == at)
                .map(|(_, row)| row.hello);
            let rank = |hello: &Receipt| (hello.priority, hello.source);
            let incumbent = peers
                .clone()
                .filter(|peer| peer.role == Role::Active)
                .max_by_key(rank);
            let local = (
                station.config.cfg.priority,
                station.config.address.address(),
            );
            let highest = peers.clone().max_by_key(rank);
            let wins = match incumbent {
                Some(other) => {
                    local > rank(&other)
                        && (station.role == Role::Active || station.config.cfg.preempt)
                }
                None => {
                    station.role == Role::Active || highest.is_none_or(|peer| local > rank(&peer))
                }
            };
            station.role = if wins {
                Role::Active
            } else {
                // Pick the highest remaining peer (including a cold apparent
                // winner if no peer has announced Active yet).
                let winner = incumbent.or(highest).map(|peer| peer.from);
                if peers
                    .filter(|peer| Some(peer.from) != winner)
                    .any(|peer| rank(&peer) > local)
                {
                    Role::Listening
                } else {
                    Role::Standby
                }
            };
        }
    }
}

impl Station {
    fn new(config: Sender, now: Tick) -> Self {
        Self {
            config,
            ready_at: Tick(now.0 + HELLO),
            role: Role::Listening,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{endpoint, lab, settings};
    use super::*;
    use netlab_topology::{
        hsrp::Interface,
        vlan::{Id, Port, SwitchConfig},
    };

    fn seconds(time: u64) -> Tick {
        Tick(time * SECOND)
    }

    #[test]
    fn waits_for_last_active_receipt_then_fails_over_and_optional_preempt_returns() {
        for preempt in [false, true] {
            let (mut project, a, b, _, _) = lab();
            let original = settings(7, 1, 120);
            project
                .set_running_hsrp_interface(
                    a,
                    Interface::new(
                        original.group,
                        original.virtual_ip(),
                        original.priority,
                        preempt,
                    ),
                )
                .unwrap();
            let mut session = Session::new(&project).unwrap();
            session.advance(Tick(1)).unwrap();
            assert_eq!(session.role(a), Some(Role::Listening));
            assert_eq!(session.observations().count(), 0);
            session.advance(seconds(5)).unwrap();
            assert_eq!(
                (session.role(a), session.role(b)),
                (Some(Role::Active), Some(Role::Standby))
            );
            let active_until = session
                .observations()
                .find(|row| row.hello.at == b && row.hello.role == Role::Active)
                .unwrap()
                .expires_at;
            session.set_port(a, false).unwrap();
            assert_eq!(session.role(a), None);
            session.advance(Tick(active_until.0 - 1)).unwrap();
            assert_eq!(session.role(b), Some(Role::Standby));
            session.advance(active_until).unwrap();
            assert_eq!(session.role(b), Some(Role::Active));
            session.set_port(a, true).unwrap();
            assert_eq!(session.role(a), Some(Role::Listening));
            session.advance(seconds(25)).unwrap();
            assert_eq!(
                (session.role(a), session.role(b)),
                if preempt {
                    (Some(Role::Active), Some(Role::Standby))
                } else {
                    (Some(Role::Standby), Some(Role::Active))
                }
            );
            assert_eq!(project.hsrp_interface(a, false).unwrap().preempt, preempt);
            assert!(
                Session::new(&project)
                    .unwrap()
                    .observations()
                    .next()
                    .is_none()
            );
        }
    }

    #[test]
    fn obsolete_delayed_hello_cannot_revive_an_expired_peer() {
        let (project, a, b, _, _) = lab();
        let mut session = Session::new(&project).unwrap();
        let mut hello = crate::hsrp::exchange_initial_hellos(&project)
            .unwrap()
            .receipts
            .into_iter()
            .find(|row| row.at == b)
            .unwrap();
        hello.role = Role::Active;
        hello.arrived = seconds(4);
        session
            .pending
            .insert((hello.arrived, b, a, seconds(3)), hello);
        hello.arrived = seconds(15);
        session
            .pending
            .insert((hello.arrived, b, a, Tick(1)), hello);
        session.receive_through(seconds(4));
        assert_eq!(session.role(b), Some(Role::Standby));
        session.receive_through(seconds(15));
        assert_eq!(session.role(b), Some(Role::Active));
        assert!(session.observations().next().is_none());
    }

    #[test]
    fn same_gateway_identity_forwards_through_the_active_then_backup_router() {
        use crate::{Action, Drop, Protocol};
        use netlab_topology::{Command, HostIpv4, Profile};
        let (mut project, a, b, left_switch, _) = lab();
        let left_host = project
            .links()
            .find_map(|(_, link)| {
                let [l, r] = link.ends;
                [(l, r), (r, l)].into_iter().find_map(|(sw, host)| {
                    (sw.node == left_switch.node
                        && project.node(host.node).unwrap().profile == Profile::Computer)
                        .then_some(host)
                })
            })
            .unwrap();
        let right_host = endpoint(&mut project, Profile::Computer, "Outside");
        let right_switch = endpoint(&mut project, Profile::Switch, "Outside LAN");
        let a_right = Endpoint { port: 1, ..a };
        let b_right = Endpoint { port: 1, ..b };
        let vip_left = Ipv4Addr::new(192, 0, 2, 1);
        let vip_right = Ipv4Addr::new(198, 51, 100, 1);
        for (port, device) in [right_host, a_right, b_right].into_iter().enumerate() {
            project
                .apply(Command::Connect {
                    a: device,
                    b: Endpoint {
                        port: u16::try_from(port).unwrap(),
                        ..right_switch
                    },
                    cable: None,
                })
                .unwrap();
        }
        let left_ip = Ipv4Addr::new(192, 0, 2, 20);
        let right_ip = Ipv4Addr::new(198, 51, 100, 20);
        for (host, address, router) in [
            (left_host, left_ip, vip_left),
            (right_host, right_ip, vip_right),
        ] {
            project
                .set_running_host_ipv4(host.node, HostIpv4::new(address, 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(host.node, Some(router))
                .unwrap();
        }
        for (port, suffix, priority) in [(a_right, 2, 120), (b_right, 3, 100)] {
            project
                .set_running_interface_ipv4(
                    port,
                    HostIpv4::new(Ipv4Addr::new(198, 51, 100, suffix), 24).ok(),
                )
                .unwrap();
            project
                .set_running_hsrp_interface(port, Interface::new(8, vip_right, priority, false))
                .unwrap();
        }

        let mut session = Session::new(&project).unwrap();
        let fails = |session: &Session| {
            let echo = session.echo_v4(left_host.node, right_ip).unwrap();
            assert!(echo.rtt.is_none());
            assert!(echo.trace.iter().any(|entry| matches!(
                entry.action,
                Action::Dropped {
                    reason: Drop::NoArpReply,
                    ..
                }
            )));
        };
        let route = |session: &Session, via_left: Endpoint, via_right: Endpoint| {
            let check = |src: Endpoint,
                         target: Ipv4Addr,
                         router_in: Endpoint,
                         router_out: Endpoint,
                         vip,
                         group| {
                let report = session.echo_v4(src.node, target).unwrap();
                assert!(report.rtt.is_some());
                let (prefix, octets) = ([0x06, group], Ipv4Addr::octets(&vip));
                let mac = [
                    prefix[0], prefix[1], octets[0], octets[1], octets[2], octets[3],
                ];
                assert!(report.trace.iter().any(|step| {
                    matches!(step.action, Action::Received { at, protocol: Protocol::ArpReply, headers }
                        if at == src && headers.addresses().0 == vip && headers.macs().is_some_and(|(from, _)| from == mac))
                }));
                assert!(report.trace.iter().any(|step| {
                    matches!(step.action, Action::Received { at, protocol: Protocol::EchoRequest, headers }
                        if at == router_in && headers.macs().is_some_and(|(_, to)| to == mac))
                }));
                assert!(report.trace.iter().any(|step| {
                    matches!(step.action, Action::Received { at, protocol: Protocol::EchoReply, .. } if at == router_out)
                }));
            };
            check(left_host, right_ip, via_left, via_right, vip_left, 7);
            check(right_host, left_ip, via_right, via_left, vip_right, 8);
        };
        fails(&session);
        session.advance(seconds(5)).unwrap();
        route(&session, a, a_right);
        session.set_port(a, false).unwrap();
        session.set_port(a_right, false).unwrap();
        session.advance(seconds(11)).unwrap();
        fails(&session);
        session.advance(seconds(14)).unwrap();
        route(&session, b, b_right);
        session.set_port(a, true).unwrap();
        session.set_port(a_right, true).unwrap();
        session.advance(seconds(21)).unwrap();
        route(&session, b, b_right);
        assert!(
            crate::project_echo(&project, left_host.node, right_ip)
                .unwrap()
                .rtt
                .is_none()
        );
    }

    #[test]
    fn equal_priorities_use_physical_ip_and_vlans_elect_independently() {
        let (mut project, a, b, switch, _) = lab();
        project
            .set_running_hsrp_interface(a, Some(settings(7, 1, 100)))
            .unwrap();
        let mut session = Session::new(&project).unwrap();
        session.advance(seconds(4)).unwrap();
        assert_eq!(
            (session.role(a), session.role(b)),
            (Some(Role::Standby), Some(Role::Active))
        );
        let mut cfg = SwitchConfig::default();
        let id = Id::new(10).unwrap();
        cfg.registry_mut().configure(id, "isolated".into()).unwrap();
        cfg.set_port(1, Port::Access { id });
        project.set_running_switch_vlan(switch.node, cfg).unwrap();
        let mut session = Session::new(&project).unwrap();
        session.advance(seconds(20)).unwrap();
        assert_eq!(
            (session.role(a), session.role(b)),
            (Some(Role::Active), Some(Role::Active))
        );
        assert_eq!(session.observations().count(), 0);
        assert!(session.advance(seconds(19)).is_err());
        assert!(!session.advance(seconds(130)).unwrap());
        assert!(session.advance(seconds(130)).unwrap());
        assert_eq!(session.now(), seconds(130));
    }
    #[test]
    fn hsrp_election_and_routed_echo_cross_lacp_stp_and_survive_member_and_router_failures() {
        use crate::{Action, Protocol};
        use netlab_topology::{
            Command, HostIpv4, Profile, aggregation as agg, spanning_tree as stp,
            vlan::{Allowed, SwitchConfig},
        };
        let (mut project, a, b, sw, old_a) = lab();
        let left_host = project
            .links()
            .find_map(|(_, link)| {
                link.ends.into_iter().find(|p| {
                    project
                        .node(p.node)
                        .is_some_and(|n| n.profile == Profile::Computer)
                })
            })
            .unwrap();
        project.apply(Command::Disconnect(old_a)).unwrap();
        let sw_a = endpoint(&mut project, Profile::Switch, "Active-side switch");
        let alternate = endpoint(&mut project, Profile::Switch, "Alternate path");
        let ep = |node: Endpoint, port| Endpoint {
            node: node.node,
            port,
        };
        for (one, other) in [
            (a, sw_a),
            (ep(sw, 3), ep(sw_a, 1)),
            (ep(sw, 4), ep(sw_a, 2)),
            (ep(sw, 5), ep(alternate, 0)),
            (ep(alternate, 1), ep(sw_a, 3)),
        ] {
            project
                .apply(Command::Connect {
                    a: one,
                    b: other,
                    cable: None,
                })
                .unwrap();
        }
        for (device, ports) in [
            (sw, vec![3, 4, 5]),
            (sw_a, vec![1, 2, 3]),
            (alternate, vec![0, 1]),
        ] {
            let mut vlan = SwitchConfig::default();
            for port in ports {
                vlan.set_port(
                    port,
                    Port::Trunk {
                        native: Id::DEFAULT,
                        allowed: Allowed::default(),
                    },
                );
            }
            project.set_running_switch_vlan(device.node, vlan).unwrap();
            project
                .set_running_spanning_tree(device.node, Some(stp::Config::new(stp::Mode::Stp)))
                .unwrap();
        }
        for (device, mode, ports) in [
            (sw, agg::Mode::LacpActive, vec![3, 4]),
            (sw_a, agg::Mode::LacpPassive, vec![1, 2]),
        ] {
            let mut cfg = agg::Config::default();
            cfg.set(agg::Group::new(agg::Id::new(1).unwrap(), mode, ports).unwrap())
                .unwrap();
            project.set_running_aggregation(device.node, cfg).unwrap();
        }
        let outside = endpoint(&mut project, Profile::Switch, "Outside");
        let remote = endpoint(&mut project, Profile::Computer, "Remote PC");
        let ar = ep(a, 1);
        let br = ep(b, 1);
        for (port, device) in [(0, remote), (1, ar), (2, br)] {
            project
                .apply(Command::Connect {
                    a: device,
                    b: ep(outside, port),
                    cable: None,
                })
                .unwrap();
        }
        let left_ip = Ipv4Addr::new(192, 0, 2, 20);
        let right_ip = Ipv4Addr::new(198, 51, 100, 20);
        let vip_left = Ipv4Addr::new(192, 0, 2, 1);
        let vip_right = Ipv4Addr::new(198, 51, 100, 1);
        for (pc, ip, gw) in [
            (left_host, left_ip, vip_left),
            (remote, right_ip, vip_right),
        ] {
            project
                .set_running_host_ipv4(pc.node, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            project.set_running_host_gateway(pc.node, Some(gw)).unwrap();
        }
        for (interface, suffix, priority) in [(ar, 2, 120), (br, 3, 100)] {
            project
                .set_running_interface_ipv4(
                    interface,
                    Some(HostIpv4::new(Ipv4Addr::new(198, 51, 100, suffix), 24).unwrap()),
                )
                .unwrap();
            project
                .set_running_hsrp_interface(
                    interface,
                    Interface::new(8, vip_right, priority, false),
                )
                .unwrap();
        }
        let mut session = Session::new(&project).unwrap();
        session.advance(seconds(5)).unwrap();
        let check = |session: &Session, router: Endpoint| {
            let echo = session.echo_v4(left_host.node, right_ip).unwrap();
            assert!(echo.rtt.is_some(), "{:?}", echo.trace);
            assert!(echo.trace.iter().any(|row|matches!(row.action,Action::Received{at,protocol:Protocol::EchoRequest,..} if at==router)));
        };
        assert_eq!(session.role(a), Some(Role::Active));
        assert_eq!(session.role(b), Some(Role::Standby));
        check(&session, a);
        session.set_port(ep(sw, 3), false).unwrap();
        session.advance(seconds(8)).unwrap();
        assert_eq!(session.role(a), Some(Role::Active));
        check(&session, a);
        session.set_port(ep(sw, 4), false).unwrap();
        session.advance(seconds(13)).unwrap();
        // This HSRP stage samples warmed underlying STP; the alternate link
        // becomes available in that snapshot, not an invented active gateway.
        let echo = session.echo_v4(left_host.node, right_ip).unwrap();
        assert!(echo.rtt.is_some(), "{:?}", echo.trace);
        assert!(echo.trace.iter().any(|row|matches!(row.action,Action::Received{at,protocol:Protocol::EchoRequest,..} if at.node==alternate.node)));
        assert_eq!(session.role(a), Some(Role::Active));
        session.set_port(a, false).unwrap();
        session.set_port(ar, false).unwrap();
        session.advance(seconds(27)).unwrap();
        assert_eq!(session.role(b), Some(Role::Active));
        check(&session, b);
    }
}
