use super::{
    DadOutcome, DirectError, Endpoint, LinkState, Project, RouterDiscoveryReport, check_address,
    discovery::discover_from, host_port, mac,
};
use crate::{Mac, TICKS_PER_SECOND};
use netlab_simulation_core::Tick;
use netlab_topology::ipv6::{Address, Discovery, Network};
use std::{collections::BTreeSet, net::Ipv6Addr};

const MAX_PREFIXES: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlaacError {
    Transport(DirectError),
    LinkLocalConflict(DadOutcome),
    ClockOverflow,
}

impl From<DirectError> for SlaacError {
    fn from(error: DirectError) -> Self {
        Self::Transport(error)
    }
}

/// Initial DAD result and lifetimes for a candidate. None means infinite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlaacAddress {
    pub address: Address,
    pub dad: DadOutcome,
    pub checked_at: Tick,
    pub preferred_until: Option<Tick>,
    pub valid_until: Option<Tick>,
}

impl SlaacAddress {
    pub fn usable_at(self, now: Tick) -> bool {
        self.dad == DadOutcome::NoConflictObserved
            && now >= self.checked_at
            && alive(self.valid_until, now)
    }

    pub fn preferred_at(self, now: Tick) -> bool {
        self.usable_at(now) && alive(self.preferred_until, now)
    }
}

/// Runtime-only initial configuration. Later refresh or topology changes
/// require a new observation, not restoration of this state from a project.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlaacSnapshot {
    host: Endpoint,
    completed: Tick,
    discovery_started: Tick,
    link_local: Address,
    manual_address: Option<Address>,
    manual_gateway: Option<Ipv6Addr>,
    discovery: RouterDiscoveryReport,
    on_link: Vec<(Network, Option<Tick>)>,
    default_routers: Vec<(Ipv6Addr, Tick)>,
    candidates: Vec<SlaacAddress>,
}

impl SlaacSnapshot {
    pub fn host(&self) -> Endpoint {
        self.host
    }
    pub fn completed(&self) -> Tick {
        self.completed
    }
    pub fn discovery_started(&self) -> Tick {
        self.discovery_started
    }
    pub fn link_local(&self) -> Address {
        self.link_local
    }
    pub fn discovery(&self) -> &RouterDiscoveryReport {
        &self.discovery
    }
    pub fn candidates(&self) -> &[SlaacAddress] {
        &self.candidates
    }
    pub fn address_at(&self, now: Tick) -> Option<Address> {
        (now >= self.completed)
            .then(|| {
                self.manual_address.or_else(|| {
                    self.candidates
                        .iter()
                        .find(|row| row.preferred_at(now))
                        .or_else(|| self.candidates.iter().find(|row| row.usable_at(now)))
                        .map(|row| row.address)
                })
            })
            .flatten()
    }
    pub fn default_router_at(&self, now: Tick) -> Option<Ipv6Addr> {
        (now >= self.completed)
            .then(|| {
                self.manual_gateway.or_else(|| {
                    self.default_routers
                        .iter()
                        .find(|(_, until)| now < *until)
                        .map(|(router, _)| *router)
                })
            })
            .flatten()
    }
    pub(super) fn learned_router_at(&self, now: Tick) -> Option<Ipv6Addr> {
        self.default_routers
            .iter()
            .find(|(_, until)| now < *until)
            .map(|(router, _)| *router)
    }
    pub fn on_link_at(&self, now: Tick) -> impl Iterator<Item = Network> + '_ {
        self.on_link.iter().filter_map(move |(prefix, until)| {
            (now >= self.completed && alive(*until, now)).then_some(*prefix)
        })
    }
}

fn alive(deadline: Option<Tick>, now: Tick) -> bool {
    deadline.is_none_or(|until| now < until)
}

fn add_ticks(start: Tick, elapsed: Tick) -> Result<Tick, SlaacError> {
    start
        .0
        .checked_add(elapsed.0)
        .map(Tick)
        .ok_or(SlaacError::ClockOverflow)
}

fn deadline(received: Tick, seconds: u32) -> Result<Option<Tick>, SlaacError> {
    if seconds == u32::MAX {
        Ok(None)
    } else {
        add_ticks(received, Tick(u64::from(seconds) * TICKS_PER_SECOND)).map(Some)
    }
}

fn address_from_prefix(prefix: Network, mac: Mac) -> Result<Address, SlaacError> {
    let [a, b, c, d, e, f] = mac.0;
    let suffix = u64::from_be_bytes([a ^ 2, b, c, 0xff, 0xfe, d, e, f]);
    let ip = Ipv6Addr::from(u128::from(prefix.address()) | u128::from(suffix));
    Address::new(ip, prefix.prefix()).ok_or(DirectError::InvalidAddress.into())
}

/// Bootstrap IPv6 address and router observations once on one virtual connector.
/// A, L and the default-router lifetime remain independent. Project is read-only.
pub fn bootstrap_slaac(
    project: &Project,
    host: Endpoint,
    start: Tick,
) -> Result<SlaacSnapshot, SlaacError> {
    if !host_port(project, host)
        || project.ipv6_discovery(host, false) != Some(Discovery::Automatic {})
    {
        return Err(DirectError::UnsupportedEndpoint.into());
    }
    let link = project
        .link_state(host)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if link != LinkState::Up {
        return Err(DirectError::Link(link).into());
    }
    let static_config = project.interface_ipv6(host, false);
    let mac = mac(host)?;
    let mut next = start;
    let link_local = match static_config.and_then(|cfg| cfg.link_local()) {
        Some(assigned) => assigned,
        None => {
            let prefix =
                Network::new("fe80::".parse().expect("link-local subnet"), 64).expect("/64");
            let candidate = address_from_prefix(prefix, mac)?;
            let report = check_address(project, host, candidate.address())?;
            if report.outcome != DadOutcome::NoConflictObserved {
                return Err(SlaacError::LinkLocalConflict(report.outcome));
            }
            next = add_ticks(next, report.completed)?;
            candidate
        }
    };
    let discovery = discover_from(project, host, link_local.address())?;
    let elapsed = discovery
        .exchanges
        .last()
        .map_or(Tick(0), |event| event.arrived);
    let manual_address = static_config.and_then(|cfg| cfg.unicast());
    let manual_gateway = project
        .ipv6_gateway(host.node, false)
        .filter(|value| value.port == host.port)
        .map(|value| value.next_hop);
    let mut snapshot = SlaacSnapshot {
        host,
        completed: add_ticks(next, elapsed)?,
        discovery_started: next,
        link_local,
        manual_address,
        manual_gateway,
        discovery,
        on_link: Vec::new(),
        default_routers: Vec::new(),
        candidates: Vec::new(),
    };
    let mut autonomous = BTreeSet::new();
    for row in &snapshot.discovery.routers {
        let received = add_ticks(next, row.received)?;
        let ra = row.advertisement;
        if ra.router_lifetime_seconds != 0
            && snapshot.default_routers.len() < MAX_PREFIXES
            && snapshot
                .discovery
                .routers
                .iter()
                .filter(|other| other.router == row.router)
                .count()
                == 1
        {
            let until = add_ticks(
                received,
                Tick(u64::from(ra.router_lifetime_seconds) * TICKS_PER_SECOND),
            )?;
            snapshot.default_routers.push((row.router, until));
        }
        let Some(prefix) = ra.prefix.filter(|prefix| prefix.valid_seconds != 0) else {
            continue;
        };
        let valid_until = deadline(received, prefix.valid_seconds)?;
        if prefix.on_link
            && snapshot.on_link.len() < MAX_PREFIXES
            && !snapshot
                .on_link
                .iter()
                .any(|(net, _)| *net == prefix.network)
        {
            snapshot.on_link.push((prefix.network, valid_until));
        }
        if prefix.autonomous
            && snapshot.manual_address.is_none()
            && snapshot.candidates.len() < MAX_PREFIXES
            && autonomous.insert(prefix.network)
        {
            let address = address_from_prefix(prefix.network, mac)?;
            let report = check_address(project, host, address.address())?;
            snapshot.completed = add_ticks(snapshot.completed, report.completed)?;
            snapshot.candidates.push(SlaacAddress {
                address,
                dad: report.outcome,
                checked_at: snapshot.completed,
                preferred_until: deadline(received, prefix.preferred_seconds)?,
                valid_until,
            });
        }
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position, Profile,
        ipv6::{AdvertisedPrefix, HostGateway, Interface},
    };

    fn fixture(on_link: bool, autonomous: bool, lifetime: u16) -> (Project, Endpoint, Endpoint) {
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual device")
            };
            Endpoint { node, port: 0 }
        };
        let host = add(Profile::Computer, "PC");
        let router = add(Profile::Router, "R1");
        project
            .apply(Command::Connect {
                a: host,
                b: router,
                cable: None,
            })
            .unwrap();
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        project
            .set_running_interface_ipv6(
                router,
                Interface::new(None, Address::new("fe80::a".parse().unwrap(), 64)),
            )
            .unwrap();
        project
            .set_running_ipv6_discovery(
                router,
                Some(Discovery::Advertise {
                    router_lifetime_seconds: lifetime,
                    prefix: Some(AdvertisedPrefix {
                        network: Network::new("2001:db8:20::".parse().unwrap(), 64).unwrap(),
                        on_link,
                        autonomous,
                        valid_seconds: 10,
                        preferred_seconds: 5,
                    }),
                }),
            )
            .unwrap();
        (project, host, router)
    }

    #[test]
    fn slaac_waits_for_dad_and_expires_router_preferred_and_valid_lifetimes_independently() {
        let (project, host, _) = fixture(true, true, 3);
        let before = project.clone();
        let snapshot = bootstrap_slaac(&project, host, Tick(50)).unwrap();
        assert!(snapshot.link_local().address().is_unicast_link_local());
        assert_eq!(snapshot.discovery_started(), Tick(50 + TICKS_PER_SECOND));
        assert_eq!(snapshot.discovery().routers.len(), 1);
        assert!(snapshot.address_at(Tick(0)).is_none());
        let candidate = snapshot.candidates()[0];
        let now = snapshot.completed();
        assert_eq!(snapshot.address_at(now), Some(candidate.address));
        assert!(candidate.preferred_at(now));
        assert_eq!(
            snapshot.default_router_at(now),
            Some("fe80::a".parse().unwrap())
        );
        assert_eq!(snapshot.on_link_at(now).count(), 1);
        let ra_at = Tick(52 + TICKS_PER_SECOND);
        let router_end = Tick(ra_at.0 + 3 * TICKS_PER_SECOND);
        assert!(snapshot.default_router_at(Tick(router_end.0 - 1)).is_some());
        assert!(snapshot.default_router_at(router_end).is_none());
        let preferred_end = Tick(ra_at.0 + 5 * TICKS_PER_SECOND);
        assert!(candidate.preferred_at(Tick(preferred_end.0 - 1)));
        assert!(!candidate.preferred_at(preferred_end));
        assert!(candidate.usable_at(preferred_end));
        let valid_end = Tick(ra_at.0 + 10 * TICKS_PER_SECOND);
        assert!(snapshot.address_at(Tick(valid_end.0 - 1)).is_some());
        assert!(snapshot.address_at(valid_end).is_none());
        assert_eq!(snapshot.on_link_at(valid_end).count(), 0);
        assert_eq!(project, before);
        assert!(project.active_ipv6_addresses(host.node).is_empty());
    }

    #[test]
    fn slaac_a_flag_does_not_add_on_link_route_and_duplicate_is_not_usable() {
        let (mut project, host, router) = fixture(false, true, 0);
        let base = bootstrap_slaac(&project, host, Tick(0)).unwrap();
        assert_eq!(base.on_link_at(base.completed()).count(), 0);
        assert!(base.default_router_at(base.completed()).is_none());
        let global = base.address_at(base.completed()).unwrap();
        project
            .set_running_interface_ipv6(
                router,
                Interface::new(Some(global), Address::new("fe80::a".parse().unwrap(), 64)),
            )
            .unwrap();
        let duplicate = bootstrap_slaac(&project, host, Tick(0)).unwrap();
        assert!(matches!(
            duplicate.candidates()[0].dad,
            DadOutcome::Duplicate { .. }
        ));
        assert!(duplicate.address_at(duplicate.completed()).is_none());
        project
            .set_running_interface_ipv6(router, Interface::new(None, Some(base.link_local())))
            .unwrap();
        assert!(matches!(
            bootstrap_slaac(&project, host, Tick(0)),
            Err(SlaacError::LinkLocalConflict(DadOutcome::Duplicate { .. }))
        ));
    }

    #[test]
    fn slaac_l_flag_keeps_prefix_without_assigning_and_manual_configuration_wins() {
        let (project, host, _) = fixture(true, false, 1);
        let base = bootstrap_slaac(&project, host, Tick(0)).unwrap();
        assert!(base.candidates().is_empty());
        assert!(base.address_at(base.completed()).is_none());
        assert_eq!(base.on_link_at(base.completed()).count(), 1);
        let (mut project, host, _) = fixture(true, true, 0);
        let manual = Address::new("2001:db8:100::2".parse().unwrap(), 64).unwrap();
        let local = Address::new("fe80::f".parse().unwrap(), 64).unwrap();
        let gateway = "fe80::b".parse().unwrap();
        project
            .set_running_interface_ipv6(host, Interface::new(Some(manual), Some(local)))
            .unwrap();
        project
            .set_running_ipv6_gateway(
                host.node,
                Some(HostGateway {
                    port: host.port,
                    next_hop: gateway,
                }),
            )
            .unwrap();
        let snapshot = bootstrap_slaac(&project, host, Tick(1)).unwrap();
        assert_eq!(snapshot.link_local(), local);
        assert_eq!(snapshot.discovery_started(), Tick(1));
        assert_eq!(snapshot.address_at(snapshot.completed()), Some(manual));
        assert_eq!(
            snapshot.default_router_at(snapshot.completed()),
            Some(gateway)
        );
        assert!(snapshot.candidates().is_empty());
        assert_eq!(deadline(Tick(500), u32::MAX), Ok(None));
        assert_eq!(deadline(Tick(u64::MAX), 1), Err(SlaacError::ClockOverflow));
    }
}
