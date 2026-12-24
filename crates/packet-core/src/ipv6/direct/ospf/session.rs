//! Bounded logical time for a single virtual OSPF family.
use super::relay::Cursors;
use super::{
    DirectError, Endpoint, Lsdb, Project, Receipt, V2UpdateReceipt, V3UpdateReceipt, Version,
    exchange, senders,
};
use crate::ospf::lsa_v2;
use netlab_simulation_core::{MICROS_PER_TICK, Tick};
use netlab_topology::{LinkEffects, LinkId};
use std::{collections::BTreeMap, net::IpAddr, num::NonZeroU32};

const SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const HELLO: u64 = 10 * SECOND;
const DEAD: u64 = 40 * SECOND;
const MAX_ROUNDS: usize = 32;
const MAX_PENDING: usize = super::MAX_SENDERS * 9;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NeighborState {
    Init,
    TwoWay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Neighbor {
    pub at: Endpoint,
    pub from: Endpoint,
    pub router: NonZeroU32,
    pub source: IpAddr,
    pub area: u32,
    pub state: NeighborState,
    pub last_seen: Tick,
    pub expires_at: Tick,
}

#[derive(Clone, Debug)]
enum Pending {
    Hello(Receipt),
    V2(V2UpdateReceipt),
    V3(V3UpdateReceipt),
}

impl Pending {
    fn endpoints(&self) -> (Endpoint, Endpoint) {
        match self {
            Self::Hello(row) => (row.at, row.from),
            Self::V2(row) => (row.at, row.from),
            Self::V3(row) => (row.at, row.from),
        }
    }

    fn delay(&self) -> Tick {
        match self {
            Self::Hello(row) => row.arrived,
            Self::V2(row) => row.arrived,
            Self::V3(row) => row.arrived,
        }
    }

    fn origin(&self) -> u32 {
        match self {
            Self::Hello(_) => 0,
            Self::V2(row) => row.update.lsa.router.get(),
            Self::V3(row) => row.update.router.get(),
        }
    }

    fn order(&self) -> u8 {
        if matches!(self, Self::Hello(_)) { 0 } else { 1 }
    }
}

/// Live in-memory neighbor observations over the project's own virtual links.
/// TwoWay is bidirectional Hello recognition, not a synchronized database.
#[derive(Clone, Debug)]
pub struct Session {
    pub(super) project: Project,
    pub(super) version: Version,
    now: Tick,
    next_round: Tick,
    pending: BTreeMap<(Tick, u8, Endpoint, Tick, u32), Pending>,
    neighbors: BTreeMap<Endpoint, Neighbor>,
    loss: BTreeMap<Endpoint, u64>,
    update_loss: BTreeMap<Endpoint, u64>,
    relay_cursors: Cursors,
    lsdb: Lsdb,
}

struct V4Inputs {
    hosts: Vec<crate::Host>,
    network: crate::LeaseNetwork,
    tables: crate::routing::DynamicSnapshots,
}

impl Session {
    pub fn new(project: &Project, version: Version) -> Result<Self, DirectError> {
        senders(project, version)?;
        Ok(Self {
            project: project.clone(),
            version,
            now: Tick(0),
            next_round: Tick(1),
            pending: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            loss: BTreeMap::new(),
            update_loss: BTreeMap::new(),
            relay_cursors: Cursors::default(),
            lsdb: Lsdb::new(version),
        })
    }

    /// Run ICMPv4 on this same project snapshot using the current OSPFv2
    /// routes. The packet probe has its own clock and does not change OSPF.
    pub fn echo_v4(
        &self,
        source: netlab_topology::NodeId,
        destination: std::net::Ipv4Addr,
    ) -> Result<crate::EchoReport, crate::Error> {
        self.echo_v4_with_sources(source, destination, None, None)
    }

    /// Probe with observed OSPFv2 routes and optional same-project RIP and DHCP.
    pub fn echo_v4_with_sources(
        &self,
        source: netlab_topology::NodeId,
        destination: std::net::Ipv4Addr,
        rip: Option<&crate::rip::Session>,
        dhcp: Option<&crate::DhcpSession<'_>>,
    ) -> Result<crate::EchoReport, crate::Error> {
        let inputs = self.v4_inputs(rip, dhcp)?;
        let mut lab = crate::start_leased_probe(
            std::borrow::Cow::Borrowed(&self.project),
            &inputs.hosts,
            crate::host_port(source),
            destination,
            crate::Probe::Echo(32),
            inputs.network,
        )?;
        lab.rip_forwarding = inputs.tables.rip;
        lab.ospf_forwarding = inputs.tables.ospf;
        Ok(crate::finish_probe(lab).echo)
    }

    /// Uses the same current routing and lease snapshots for every virtual TTL.
    pub fn trace_v4(
        &self,
        source: netlab_topology::NodeId,
        destination: std::net::Ipv4Addr,
        max_hops: std::num::NonZeroU16,
        rip: Option<&crate::rip::Session>,
        dhcp: Option<&crate::DhcpSession<'_>>,
    ) -> Result<Vec<crate::TraceHop>, crate::Error> {
        let inputs = self.v4_inputs(rip, dhcp)?;
        crate::routing::trace_route(
            &self.project,
            &inputs.hosts,
            crate::host_port(source),
            destination,
            max_hops,
            &inputs.network,
            &inputs.tables,
        )
    }

    fn v4_inputs(
        &self,
        rip: Option<&crate::rip::Session>,
        dhcp: Option<&crate::DhcpSession<'_>>,
    ) -> Result<V4Inputs, crate::Error> {
        if self.version != Version::V2
            || rip.is_some_and(|rip| rip.project() != &self.project)
            || dhcp.is_some_and(|dhcp| dhcp.project.as_ref() != &self.project)
        {
            return Err(crate::Error::InvalidBinding);
        }
        Ok(V4Inputs {
            hosts: dhcp.map_or_else(
                || crate::project_hosts(&self.project),
                crate::DhcpSession::leased_hosts,
            ),
            network: dhcp.map_or_else(Default::default, crate::DhcpSession::lease_network),
            tables: crate::routing::DynamicSnapshots {
                rip: rip.map_or_else(Default::default, crate::rip::Session::forwarding_snapshot),
                ospf: self.forwarding_snapshot().into(),
                ..Default::default()
            },
        })
    }

    /// Run ICMPv6 with the current OSPFv3 forwarding snapshot.
    pub fn echo_v6(
        &self,
        from: Endpoint,
        destination: std::net::Ipv6Addr,
        size: usize,
    ) -> Result<super::super::DirectReport, DirectError> {
        self.echo_v6_with_options(
            from,
            destination,
            size,
            std::num::NonZeroU8::new(64).unwrap(),
            super::super::HostObservations {
                now: self.now,
                slaac: &[],
                dhcp: &[],
            },
            None,
        )
    }

    /// OSPFv3 determines router paths. The caller's separate, transient host
    /// observations determine the validity of DHCPv6 and SLAAC identities.
    pub fn echo_v6_with_options(
        &self,
        from: Endpoint,
        destination: std::net::Ipv6Addr,
        size: usize,
        hop_limit: std::num::NonZeroU8,
        observations: super::super::HostObservations<'_>,
        path: Option<super::super::EchoPathMtus>,
    ) -> Result<super::super::DirectReport, DirectError> {
        self.echo_v6_with_ripng(
            from,
            destination,
            size,
            hop_limit,
            observations,
            (path, None),
        )
    }

    /// Probe with both observed OSPFv3 and RIPng routes without moving either
    /// virtual clock. Both sessions must describe the same virtual project.
    pub fn echo_v6_with_ripng(
        &self,
        from: Endpoint,
        destination: std::net::Ipv6Addr,
        size: usize,
        hop_limit: std::num::NonZeroU8,
        observations: super::super::HostObservations<'_>,
        (path, ripng): (
            Option<super::super::EchoPathMtus>,
            Option<&super::super::RipngSession>,
        ),
    ) -> Result<super::super::DirectReport, DirectError> {
        if self.version != Version::V3
            || ripng.is_some_and(|session| session.project() != &self.project)
        {
            return Err(DirectError::UnsupportedEndpoint);
        }
        let forwarding = self.forwarding_snapshot();
        super::super::routed::routed_echo_via_ospf(
            &self.project,
            from,
            destination,
            size,
            hop_limit,
            observations,
            (path, &forwarding, ripng),
        )
    }

    pub(crate) fn ipv4_forwarding_for(
        &self,
        project: &Project,
    ) -> Result<crate::OspfForwarding, crate::Error> {
        if self.version != Version::V2 || &self.project != project {
            return Err(crate::Error::InvalidBinding);
        }
        Ok(self.forwarding_snapshot())
    }

    fn forwarding_snapshot(&self) -> crate::OspfForwarding {
        let routers: std::collections::BTreeSet<_> =
            self.neighbors().map(|neighbor| neighbor.at.node).collect();
        routers
            .into_iter()
            .filter_map(|router| {
                let routes = self.routes(router);
                (!routes.is_empty()).then_some((router, routes))
            })
            .collect()
    }

    pub fn now(&self) -> Tick {
        self.now
    }

    pub fn neighbors(&self) -> impl Iterator<Item = &Neighbor> {
        self.neighbors.values()
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// Advertisements actually received through virtual links and used for SPF.
    pub fn observed_database(&self) -> &Lsdb {
        &self.lsdb
    }

    /// Check that both ends of a particular link currently recognize each other.
    pub fn mutually_two_way(&self, port: Endpoint) -> bool {
        self.neighbors.get(&port).is_some_and(|local| {
            local.state == NeighborState::TwoWay
                && self.neighbors.get(&local.from).is_some_and(|remote| {
                    remote.state == NeighborState::TwoWay
                        && remote.from == local.at
                        && remote.area == local.area
                })
        })
    }

    /// Changing administrative state affects only this session's private copy.
    pub fn set_port(&mut self, port: Endpoint, enabled: bool) -> Result<(), DirectError> {
        let mut candidate = self.project.clone();
        candidate
            .set_running_port(port, enabled)
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        senders(&candidate, self.version)?;
        self.project = candidate;
        if !enabled {
            self.neighbors
                .retain(|_, row| row.at != port && row.from != port);
            self.pending.retain(|_, row| {
                let (at, from) = row.endpoints();
                at != port && from != port
            });
        }
        Ok(())
    }

    /// New link conditions affect future transmissions only.
    pub fn set_link_effects(
        &mut self,
        link: LinkId,
        effects: LinkEffects,
    ) -> Result<(), DirectError> {
        self.project
            .apply(netlab_topology::Command::SetLinkEffects { link, effects })
            .map_err(|_| DirectError::UnsupportedEndpoint)?;
        Ok(())
    }

    /// Returns false if the round budget was spent before the requested tick.
    /// Calling again with the same target resumes at the next unsent round.
    pub fn advance(&mut self, target: Tick) -> Result<bool, DirectError> {
        // A session keeps a representable sequence and room for expiry.
        self.lsdb
            .validate_time(target)
            .map_err(|_| DirectError::Scheduler)?;
        if target < self.now || target.0 / HELLO >= u64::from(u32::MAX) {
            return Err(DirectError::Scheduler);
        }
        for _ in 0..MAX_ROUNDS {
            if self.next_round > target {
                self.receive_through(target)?;
                return Ok(true);
            }
            let at = self.next_round;
            self.receive_through(at)?;
            let seen = self
                .neighbors
                .iter()
                .map(|(port, row)| (*port, row.router))
                .collect();
            let mut loss = self.loss.clone();
            let mut update_loss = self.update_loss.clone();
            let mut cursors = self.relay_cursors.clone();
            let mut received: Vec<_> = exchange(&self.project, self.version, &seen, &mut loss)?
                .receipts
                .into_iter()
                .map(Pending::Hello)
                .collect();
            let index = (at.0 - 1) / HELLO;
            let sequence = i32::try_from(i64::from(lsa_v2::INITIAL_SEQUENCE) + index as i64)
                .map_err(|_| DirectError::Scheduler)?;
            match self.version {
                Version::V2 => received.extend(
                    self.exchange_v2(sequence, &mut update_loss, Some(&mut cursors))?
                        .receipts
                        .into_iter()
                        .map(Pending::V2),
                ),
                Version::V3 => received.extend(
                    self.exchange_v3(sequence, &mut update_loss, Some(&mut cursors))?
                        .receipts
                        .into_iter()
                        .map(Pending::V3),
                ),
            }
            if self.pending.len() + received.len() > MAX_PENDING {
                return Err(DirectError::Scheduler);
            }
            for receipt in received {
                let delay = receipt.delay();
                let (receiver, _) = receipt.endpoints();
                self.pending.insert(
                    (
                        Tick(at.0 + delay.0),
                        receipt.order(),
                        receiver,
                        at,
                        receipt.origin(),
                    ),
                    receipt,
                );
            }
            self.loss = loss;
            self.update_loss = update_loss;
            self.relay_cursors = cursors;
            self.next_round = Tick(at.0 + HELLO);
        }
        if self.next_round > target {
            self.receive_through(target)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn transit_age(&self, age: u16, delay: Tick) -> u16 {
        let seconds = delay.0.div_ceil(SECOND).min(u64::from(lsa_v2::MAX_AGE)) as u16;
        (age + seconds).min(lsa_v2::MAX_AGE)
    }

    fn receive_through(&mut self, target: Tick) -> Result<(), DirectError> {
        while let Some((&(arrival, _, _, _, _), _)) = self.pending.first_key_value() {
            if arrival > target {
                break;
            }
            let (_, receipt) = self.pending.pop_first().expect("nonempty pending queue");
            self.neighbors.retain(|_, row| row.expires_at > arrival);
            self.lsdb
                .advance(arrival)
                .map_err(|_| DirectError::Scheduler)?;
            self.now = arrival;
            let (at, _) = receipt.endpoints();
            let Some(own) = self.project.ospf_router_id(at.node) else {
                continue;
            };
            match receipt {
                Pending::Hello(receipt) => {
                    let state = if receipt.hello.neighbors.contains(&own) {
                        NeighborState::TwoWay
                    } else {
                        NeighborState::Init
                    };
                    self.neighbors.insert(
                        at,
                        Neighbor {
                            at,
                            from: receipt.from,
                            router: receipt.hello.router,
                            source: receipt.source,
                            area: receipt.hello.area,
                            state,
                            last_seen: arrival,
                            expires_at: Tick(arrival.0 + DEAD),
                        },
                    );
                }
                Pending::V2(mut receipt) if self.mutually_two_way(at) => {
                    receipt.update.lsa.age =
                        self.transit_age(receipt.update.lsa.age, receipt.arrived);
                    self.lsdb
                        .observe_v2(own, receipt.update)
                        .map_err(|_| DirectError::Scheduler)?;
                }
                Pending::V3(mut receipt) if self.mutually_two_way(at) => {
                    receipt.update.stamp.age =
                        self.transit_age(receipt.update.stamp.age, receipt.arrived);
                    if let Some(prefixes) = &mut receipt.update.prefixes {
                        prefixes.stamp.age = self.transit_age(prefixes.stamp.age, receipt.arrived);
                    }
                    self.lsdb
                        .observe_v3(own, receipt.update)
                        .map_err(|_| DirectError::Scheduler)?;
                }
                _ => {}
            }
        }
        self.neighbors.retain(|_, row| row.expires_at > target);
        self.lsdb
            .advance(target)
            .map_err(|_| DirectError::Scheduler)?;
        self.now = target;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{exchange_initial_hellos, tests::pair};
    use super::*;
    use netlab_topology::Command;

    #[test]
    fn bounded_lsdb_relays_over_two_links_without_crossing_areas() {
        let (mut project, a, b1, c, shortcut) = super::super::database::tests::lab();
        project.set_running_port(shortcut, false).unwrap();
        let observer = project.ospf_router_id(a.node).unwrap();
        let relay = project.ospf_router_id(b1.node).unwrap();
        let origin = project.ospf_router_id(c.node).unwrap();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&project, version).unwrap();
            s.advance(Tick(21 * SECOND)).unwrap();
            assert!(
                s.observed_database()
                    .records(relay, 7)
                    .any(|row| row.origin == origin)
            );
            assert!(
                !s.observed_database()
                    .records(observer, 7)
                    .any(|row| row.origin == origin)
            );
            let original = s
                .observed_database()
                .records(relay, 7)
                .find(|row| row.origin == origin)
                .unwrap()
                .clone();
            s.advance(Tick(31 * SECOND)).unwrap();
            let remote: Vec<_> = s
                .observed_database()
                .records(observer, 7)
                .filter(|row| row.origin == origin)
                .collect();
            assert_eq!(remote.len(), if version == Version::V2 { 1 } else { 2 });
            assert_eq!(remote[0].sender, relay);
            assert_eq!(remote[0].sequence, original.sequence);
            assert_eq!(remote[0].payload, original.payload);
            assert!(remote[0].expires <= original.expires);
            assert!(
                !s.observed_database()
                    .records(observer, 8)
                    .any(|row| row.origin == origin)
            );

            let mut separated = project.clone();
            for port in [b1, c] {
                let mut config = separated.ospf_interface(port, version, false).unwrap();
                config.area = 8;
                separated
                    .set_running_ospf_interface(port, version, Some(config))
                    .unwrap();
            }
            let mut s = Session::new(&separated, version).unwrap();
            s.advance(Tick(51 * SECOND)).unwrap();
            assert!(
                s.observed_database()
                    .records(relay, 8)
                    .any(|row| row.origin == origin)
            );
            assert!(
                !s.observed_database()
                    .records(observer, 7)
                    .any(|row| row.origin == origin)
            );
        }
    }

    #[test]
    fn relay_loss_does_not_install_a_remote_lsa_until_next_successful_round() {
        let (mut project, a, b1, c, shortcut) = super::super::database::tests::lab();
        project.set_running_port(shortcut, false).unwrap();
        let first = project
            .links()
            .find(|(_, link)| link.ends.contains(&a))
            .unwrap()
            .0;
        let observer = project.ospf_router_id(a.node).unwrap();
        let relay = project.ospf_router_id(b1.node).unwrap();
        let origin = project.ospf_router_id(c.node).unwrap();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&project, version).unwrap();
            s.advance(Tick(21 * SECOND)).unwrap();
            s.set_link_effects(
                first,
                LinkEffects {
                    loss_per_mille: 1000,
                    ..LinkEffects::default()
                },
            )
            .unwrap();
            s.advance(Tick(31 * SECOND)).unwrap();
            assert!(
                s.observed_database()
                    .records(relay, 7)
                    .any(|row| row.origin == origin)
            );
            assert!(
                !s.observed_database()
                    .records(observer, 7)
                    .any(|row| row.origin == origin)
            );
            s.set_link_effects(first, LinkEffects::default()).unwrap();
            s.advance(Tick(41 * SECOND)).unwrap();
            assert!(
                s.observed_database()
                    .records(observer, 7)
                    .any(|row| row.origin == origin && row.sender == relay)
            );
        }
    }

    #[test]
    fn lsdb_installs_after_delivery_on_virtual_time_only() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let observer = project.ospf_router_id(a.node).unwrap();
        let origin = project.ospf_router_id(b.node).unwrap();
        for version in [Version::V2, Version::V3] {
            let mut s = Session::new(&project, version).unwrap();
            s.advance(Tick(11 * SECOND)).unwrap();
            assert!(s.mutually_two_way(a));
            assert_eq!(s.observed_database().records(observer, 7).count(), 0);
            let delay = match version {
                Version::V2 => {
                    s.exchange_local_v2_updates()
                        .unwrap()
                        .receipts
                        .into_iter()
                        .find(|row| row.at == a)
                        .unwrap()
                        .arrived
                        .0
                }
                Version::V3 => {
                    s.exchange_local_v3_updates()
                        .unwrap()
                        .receipts
                        .into_iter()
                        .find(|row| row.at == a)
                        .unwrap()
                        .arrived
                        .0
                }
            };
            let arrival = 2 * HELLO + 1 + delay;
            s.advance(Tick(arrival - 1)).unwrap();
            assert_eq!(s.observed_database().records(observer, 7).count(), 0);
            s.advance(Tick(arrival)).unwrap();
            let row = s.observed_database().records(observer, 7).next().unwrap();
            assert_eq!(
                (row.origin, row.received, row.sequence),
                (origin, Tick(arrival), lsa_v2::INITIAL_SEQUENCE + 2)
            );
            assert_eq!(s.observed_database().records(observer, 8).count(), 0);
            s.advance(Tick(arrival + HELLO)).unwrap();
            assert_eq!(
                s.observed_database()
                    .records(observer, 7)
                    .next()
                    .unwrap()
                    .sequence,
                lsa_v2::INITIAL_SEQUENCE + 3
            );
        }
    }

    #[test]
    fn lost_or_cancelled_updates_never_install_before_recovery() {
        let (mut project, a, _, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let observer = project.ospf_router_id(a.node).unwrap();
        for version in [Version::V2, Version::V3] {
            for drop_in_flight in [false, true] {
                let mut s = Session::new(&project, version).unwrap();
                s.advance(Tick(11 * SECOND)).unwrap();
                if !drop_in_flight {
                    s.set_link_effects(
                        link,
                        LinkEffects {
                            loss_per_mille: 1000,
                            ..LinkEffects::default()
                        },
                    )
                    .unwrap();
                }
                s.advance(Tick(2 * HELLO + 1)).unwrap();
                if drop_in_flight {
                    s.set_port(a, false).unwrap();
                }
                s.advance(Tick(21 * SECOND)).unwrap();
                assert_eq!(s.observed_database().records(observer, 7).count(), 0);
                s.set_port(a, true).unwrap();
                s.set_link_effects(link, LinkEffects::default()).unwrap();
                s.advance(Tick(55 * SECOND)).unwrap();
                assert_eq!(s.observed_database().records(observer, 7).count(), 1);
            }
        }
    }

    #[test]
    fn delayed_hellos_reach_init_then_mutual_two_way_in_both_families() {
        let (mut project, a, b, link) = pair();
        project
            .apply(netlab_topology::Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        for version in [Version::V2, Version::V3] {
            let arrival = exchange_initial_hellos(&project, version).unwrap().receipts[0]
                .arrived
                .0;
            let mut session = Session::new(&project, version).unwrap();
            assert!(session.advance(Tick(arrival)).unwrap());
            assert_eq!(session.neighbors().count(), 0);
            session.advance(Tick(arrival + 1)).unwrap();
            assert_eq!(session.neighbors().count(), 2);
            assert!(
                session
                    .neighbors()
                    .all(|row| row.state == NeighborState::Init)
            );
            session.advance(Tick(HELLO + arrival)).unwrap();
            assert!(!session.mutually_two_way(a));
            session.advance(Tick(HELLO + arrival + 1)).unwrap();
            assert!(session.mutually_two_way(a));
            assert!(session.mutually_two_way(b));
            session.set_port(a, false).unwrap();
            assert_eq!(session.neighbors().count(), 0);
            session.advance(Tick(2 * HELLO + arrival + 1)).unwrap();
            assert_eq!(session.neighbors().count(), 0);
            session.set_port(a, true).unwrap();
            session.advance(Tick(3 * HELLO + arrival + 1)).unwrap();
            assert!(!session.mutually_two_way(b));
            session.advance(Tick(4 * HELLO + arrival + 1)).unwrap();
            assert!(session.mutually_two_way(b));
            assert_eq!(project.link_state(a), Some(netlab_topology::LinkState::Up));
        }
    }

    #[test]
    fn missing_hellos_expire_at_the_deadline_and_recovery_needs_new_receipts() {
        let (project, a, _, link) = pair();
        let mut session = Session::new(&project, Version::V2).unwrap();
        session.advance(Tick(HELLO + SECOND)).unwrap();
        assert!(session.mutually_two_way(a));
        let expires = session.neighbors().map(|n| n.expires_at).max().unwrap();
        session
            .set_link_effects(
                link,
                LinkEffects {
                    loss_per_mille: 1000,
                    ..LinkEffects::default()
                },
            )
            .unwrap();
        session.advance(Tick(expires.0 - 1)).unwrap();
        assert!(session.neighbors().count() > 0);
        session.advance(expires).unwrap();
        assert_eq!(session.neighbors().count(), 0);
        session
            .set_link_effects(link, LinkEffects::default())
            .unwrap();
        session.advance(Tick(expires.0 + HELLO * 2)).unwrap();
        assert!(session.mutually_two_way(a));
    }

    #[test]
    fn one_way_first_round_and_port_shutdown_cannot_report_in_flight_neighbors() {
        let (mut project, a, b, link) = pair();
        project
            .apply(netlab_topology::Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    loss_per_mille: 500,
                    seed: 2,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let mut session = Session::new(&project, Version::V3).unwrap();
        session.advance(Tick(SECOND)).unwrap();
        let [row] = session.neighbors().collect::<Vec<_>>().try_into().unwrap();
        assert_eq!((row.at, row.from, row.state), (b, a, NeighborState::Init));
        assert!(!session.mutually_two_way(b));
        // Seed 2: the reverse direction first survives in round three.
        // Resetting the link sampler each round would never reach this state.
        session.advance(Tick(2 * HELLO + SECOND)).unwrap();
        assert_eq!(session.neighbors().count(), 2);
        assert!(!session.mutually_two_way(b));
        session.advance(Tick(3 * HELLO + SECOND)).unwrap();
        assert!(session.mutually_two_way(b));
        let mut cancelled = Session::new(&project, Version::V3).unwrap();
        cancelled.advance(Tick(1)).unwrap();
        cancelled.set_port(a, false).unwrap();
        cancelled.advance(Tick(SECOND)).unwrap();
        assert_eq!(cancelled.neighbors().count(), 0);
    }

    #[test]
    fn advancing_is_bounded_and_can_resume_without_skipping_rounds() {
        let (project, a, _, _) = pair();
        let mut session = Session::new(&project, Version::V2).unwrap();
        let deadline = Tick(50 * HELLO + SECOND);
        assert!(!session.advance(deadline).unwrap());
        assert_eq!(session.now(), Tick(31 * HELLO + 1));
        assert!(session.advance(deadline).unwrap());
        assert_eq!(session.now(), deadline);
        assert!(session.mutually_two_way(a));
        assert_eq!(session.advance(Tick(0)), Err(DirectError::Scheduler));
    }
}
