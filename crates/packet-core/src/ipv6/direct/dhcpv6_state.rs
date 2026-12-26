use super::{
    DadOutcome, DadReport, DirectError, Endpoint, Exchange, ExchangeKind, Project, SlaacError,
    Tick, Wire, bootstrap_slaac, dad::probe_tentative_address, host_port, mac,
};
use crate::{
    Mac,
    dhcpv6::{
        Association, ClientBinding, EthernetDuid, Kind, Lease, LeaseAddress, LeaseBook, LeaseError,
        Message, Options,
    },
    ipv6::{multicast_link_address, udp},
};
use std::{net::Ipv6Addr, sync::Arc};

const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatefulError {
    Transport(DirectError),
    Discovery(SlaacError),
    Book(LeaseError),
    NoServerPool,
    NoServerLinkLocal,
    InvalidClient,
    SameTransaction,
}

impl From<DirectError> for StatefulError {
    fn from(error: DirectError) -> Self {
        Self::Transport(error)
    }
}
impl From<LeaseError> for StatefulError {
    fn from(error: LeaseError) -> Self {
        Self::Book(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressAssignment {
    Acknowledged(Lease),
    NotDelivered(ExchangeKind),
    NoAvailableAddress,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AddressReport {
    pub result: AddressAssignment,
    pub exchanges: Vec<Exchange>,
    pub completed: Tick,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckedAddress {
    endpoint: Endpoint,
    server: Endpoint,
    lease: Lease,
    verified_at: Tick,
}

impl CheckedAddress {
    pub fn endpoint(self) -> Endpoint {
        self.endpoint
    }
    pub fn server(self) -> Endpoint {
        self.server
    }
    pub fn verified_at(self) -> Tick {
        self.verified_at
    }
    pub fn preferred_until(self) -> Tick {
        self.lease.preferred_until
    }
    pub fn valid_until(self) -> Tick {
        self.lease.valid_until
    }

    pub fn address_at(self, now: Tick) -> Option<Ipv6Addr> {
        (now >= self.verified_at && self.lease.is_valid_at(now))
            .then_some(self.lease.address.address)
    }

    pub fn is_preferred_at(self, now: Tick) -> bool {
        now >= self.verified_at && self.lease.is_preferred_at(now)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressActivation {
    NoLease,
    Expired,
    Duplicate,
    Inconclusive,
    ProbeFailed(DirectError),
    Ready(CheckedAddress),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckedAddressReport {
    pub exchange: AddressReport,
    pub dad: Option<DadReport>,
    pub activation: AddressActivation,
    pub completed: Tick,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalReport {
    pub exchange: AddressReport,
    pub address: Option<CheckedAddress>,
}

/// One selected virtual DHCPv6 server on an immutable topology. Acknowledgment
/// is evidence of a lease reply, not address activation or a route.
pub struct AddressSession {
    project: Arc<Project>,
    server: Peer,
    book: LeaseBook,
    now: Tick,
}

#[derive(Clone, Copy)]
struct Peer {
    endpoint: Endpoint,
    mac: Mac,
    ip: Ipv6Addr,
}

impl AddressSession {
    pub fn new(project: &Project, server: Endpoint) -> Result<Self, StatefulError> {
        Self::from_snapshot(Arc::new(project.clone()), server)
    }

    /// Retains a read-only revision independently of the caller or UI thread.
    pub fn from_snapshot(project: Arc<Project>, server: Endpoint) -> Result<Self, StatefulError> {
        let pool = project
            .dhcpv6_pool(server, false)
            .ok_or(StatefulError::NoServerPool)?;
        let ip = manual_link_local(&project, server).ok_or(StatefulError::NoServerLinkLocal)?;
        let topology = project.as_ref();
        let island = topology.data_island(server.node);
        let reserved = topology
            .nodes()
            .filter(|(node, _)| island.contains(node))
            .flat_map(|(node, device)| {
                device.ports().iter().filter_map(move |(port, _)| {
                    topology
                        .interface_ipv6(Endpoint { node, port }, false)?
                        .unicast()
                        .map(|addr| addr.address())
                })
            });
        let book = LeaseBook::new(pool, reserved);
        Ok(Self {
            project,
            server: Peer {
                endpoint: server,
                mac: mac(server)?,
                ip,
            },
            book,
            now: Tick(0),
        })
    }

    pub fn now(&self) -> Tick {
        self.now
    }

    pub fn advance(&mut self, to: Tick) -> Result<(), StatefulError> {
        self.book.advance(to)?;
        self.now = to;
        Ok(())
    }

    pub fn request(
        &mut self,
        host: Endpoint,
        iaid: u32,
        solicit_xid: [u8; 3],
        request_xid: [u8; 3],
    ) -> Result<AddressReport, StatefulError> {
        self.request_preferred(host, iaid, solicit_xid, request_xid, None)
    }

    fn request_preferred(
        &mut self,
        host: Endpoint,
        iaid: u32,
        solicit_xid: [u8; 3],
        request_xid: [u8; 3],
        preferred: Option<Ipv6Addr>,
    ) -> Result<AddressReport, StatefulError> {
        if host == self.server.endpoint || !host_port(&self.project, host) {
            return Err(StatefulError::InvalidClient);
        }
        if solicit_xid == request_xid {
            return Err(StatefulError::SameTransaction);
        }
        let client = self.client_peer(host)?;
        let project = Arc::clone(&self.project);
        let mut wire = Wire::new(&project)?;
        let outcome = self.exchange(&mut wire, client, iaid, solicit_xid, request_xid, preferred);
        let completed = self.absolute(wire.now())?;
        self.advance(completed)?;
        Ok(AddressReport {
            result: outcome?,
            exchanges: wire.exchanges,
            completed,
        })
    }

    /// Request a lease and verify it through a separate real virtual DAD exchange
    /// before it is eligible for runtime use. This does not install an address or route.
    pub fn request_checked(
        &mut self,
        host: Endpoint,
        iaid: u32,
        solicit_xid: [u8; 3],
        request_xid: [u8; 3],
    ) -> Result<CheckedAddressReport, StatefulError> {
        self.request_checked_preferred(host, iaid, solicit_xid, request_xid, None)
    }

    /// Reopen an address only after the actual current DHCPv6 exchange and DAD.
    pub fn request_checked_preferred(
        &mut self,
        host: Endpoint,
        iaid: u32,
        solicit_xid: [u8; 3],
        request_xid: [u8; 3],
        preferred: Option<Ipv6Addr>,
    ) -> Result<CheckedAddressReport, StatefulError> {
        let exchange = self.request_preferred(host, iaid, solicit_xid, request_xid, preferred)?;
        let mut result = CheckedAddressReport {
            exchange,
            dad: None,
            activation: AddressActivation::NoLease,
            completed: self.now,
        };
        let AddressAssignment::Acknowledged(lease) = result.exchange.result else {
            return Ok(result);
        };
        if !lease.is_valid_at(self.now) {
            result.activation = AddressActivation::Expired;
            return Ok(result);
        }
        let dad = match probe_tentative_address(&self.project, host, lease.address.address) {
            Ok(dad) => dad,
            Err(error) => {
                result.activation = AddressActivation::ProbeFailed(error);
                return Ok(result);
            }
        };
        let completed = self.absolute(dad.completed)?;
        self.advance(completed)?;
        result.completed = completed;
        result.activation = match dad.outcome {
            DadOutcome::Duplicate { .. } => AddressActivation::Duplicate,
            DadOutcome::Inconclusive => AddressActivation::Inconclusive,
            DadOutcome::NoConflictObserved if !lease.is_valid_at(completed) => {
                AddressActivation::Expired
            }
            DadOutcome::NoConflictObserved => AddressActivation::Ready(CheckedAddress {
                endpoint: host,
                server: self.server.endpoint,
                lease,
                verified_at: completed,
            }),
        };
        result.dad = Some(dad);
        Ok(result)
    }

    /// Renew the same DAD-verified address through the original virtual
    /// server. The caller retains its old observation on any failed exchange.
    pub fn renew_checked(
        &mut self,
        current: CheckedAddress,
        xid: [u8; 3],
    ) -> Result<RenewalReport, StatefulError> {
        let address = current.address_at(self.now).ok_or(LeaseError::NoBinding)?;
        let client = self.client_peer(current.endpoint)?;
        let binding = current.lease.client;
        if current.server != self.server.endpoint
            || binding.duid != EthernetDuid(client.mac.0)
            || self.book.lease(binding, self.now).is_none_or(|lease| {
                lease.address.address != address || lease.request_xid != current.lease.request_xid
            })
        {
            return Err(LeaseError::NoBinding.into());
        }
        let project = Arc::clone(&self.project);
        let mut wire = Wire::new(&project)?;
        let outcome = self.exchange_renewal(&mut wire, client, current.lease, xid);
        let completed = self.absolute(wire.now())?;
        self.advance(completed)?;
        let result = outcome?;
        let renewed = match result {
            AddressAssignment::Acknowledged(lease) if lease.is_valid_at(completed) => {
                Some(CheckedAddress { lease, ..current })
            }
            _ => None,
        };
        Ok(RenewalReport {
            exchange: AddressReport {
                result,
                exchanges: wire.exchanges,
                completed,
            },
            address: renewed,
        })
    }

    fn exchange_renewal(
        &mut self,
        wire: &mut Wire<'_>,
        client: Peer,
        old: Lease,
        xid: [u8; 3],
    ) -> Result<AddressAssignment, StatefulError> {
        use ExchangeKind::{DhcpRenew, DhcpReply};
        let server = self.server;
        let address = LeaseAddress {
            preferred: 0,
            valid: 0,
            ..old.address
        };
        let request = Message {
            kind: Kind::Renew,
            transaction: xid,
            options: Options {
                client: Some(old.client.duid),
                server: Some(EthernetDuid(server.mac.0)),
                elapsed: Some(0),
                association: Some(Association {
                    id: old.client.iaid,
                    renew: 0,
                    rebind: 0,
                    address: Some(address),
                    status: None,
                }),
                ..Options::default()
            },
        };
        if !transfer(wire, client, server, DhcpRenew, &request)? {
            return Ok(AddressAssignment::NotDelivered(DhcpRenew));
        }
        let lease =
            self.book
                .renew(old.client, address.address, xid, self.absolute(wire.now())?)?;
        let reply = Message {
            kind: Kind::Reply,
            options: Options {
                elapsed: None,
                association: request.options.association.map(|ia| Association {
                    address: Some(lease.address),
                    ..ia
                }),
                ..request.options
            },
            ..request
        };
        if !transfer(wire, server, client, DhcpReply, &reply)? {
            return Ok(AddressAssignment::NotDelivered(DhcpReply));
        }
        Ok(AddressAssignment::Acknowledged(lease))
    }

    fn client_peer(&self, host: Endpoint) -> Result<Peer, StatefulError> {
        if host == self.server.endpoint || !host_port(&self.project, host) {
            return Err(StatefulError::InvalidClient);
        }
        let ip = if let Some(ip) = manual_link_local(&self.project, host) {
            ip
        } else {
            bootstrap_slaac(&self.project, host, Tick(0))
                .map_err(StatefulError::Discovery)?
                .link_local()
                .address()
        };
        if ip == self.server.ip {
            return Err(StatefulError::InvalidClient);
        }
        Ok(Peer {
            endpoint: host,
            mac: mac(host)?,
            ip,
        })
    }

    fn absolute(&self, elapsed: Tick) -> Result<Tick, StatefulError> {
        self.now
            .0
            .checked_add(elapsed.0)
            .map(Tick)
            .ok_or(LeaseError::ClockOverflow.into())
    }

    fn exchange(
        &mut self,
        wire: &mut Wire<'_>,
        client: Peer,
        iaid: u32,
        solicit_xid: [u8; 3],
        request_xid: [u8; 3],
        preferred: Option<Ipv6Addr>,
    ) -> Result<AddressAssignment, StatefulError> {
        use AddressAssignment::{Acknowledged, NoAvailableAddress, NotDelivered};
        use ExchangeKind::{DhcpAdvertise, DhcpReply, DhcpRequest, DhcpSolicit};
        let server = self.server;
        let binding = ClientBinding {
            duid: EthernetDuid(client.mac.0),
            iaid,
        };
        let server_duid = EthernetDuid(server.mac.0);
        let make = |kind, transaction, address: Option<LeaseAddress>| Message {
            kind,
            transaction,
            options: Options {
                client: Some(binding.duid),
                server: (kind != Kind::Solicit).then_some(server_duid),
                elapsed: matches!(kind, Kind::Solicit | Kind::Request).then_some(0),
                association: Some(Association {
                    id: iaid,
                    renew: 0,
                    rebind: 0,
                    address,
                    status: None,
                }),
                ..Options::default()
            },
        };

        if !transfer(
            wire,
            client,
            server,
            DhcpSolicit,
            &make(Kind::Solicit, solicit_xid, None),
        )? {
            return Ok(NotDelivered(DhcpSolicit));
        }
        let offer = match self.book.offer_preferred(
            binding,
            solicit_xid,
            self.absolute(wire.now())?,
            preferred,
        ) {
            Ok(offer) => offer,
            Err(LeaseError::Exhausted) => return Ok(NoAvailableAddress),
            Err(error) => return Err(error.into()),
        };
        if !transfer(
            wire,
            server,
            client,
            DhcpAdvertise,
            &make(Kind::Advertise, solicit_xid, Some(offer.address)),
        )? {
            return Ok(NotDelivered(DhcpAdvertise));
        }
        let requested = LeaseAddress {
            preferred: 0,
            valid: 0,
            ..offer.address
        };
        if !transfer(
            wire,
            client,
            server,
            DhcpRequest,
            &make(Kind::Request, request_xid, Some(requested)),
        )? {
            return Ok(NotDelivered(DhcpRequest));
        }
        let lease = self
            .book
            .bind(offer, request_xid, self.absolute(wire.now())?)?;
        if !transfer(
            wire,
            server,
            client,
            DhcpReply,
            &make(Kind::Reply, request_xid, Some(lease.address)),
        )? {
            return Ok(NotDelivered(DhcpReply));
        }
        Ok(Acknowledged(lease))
    }
}

fn manual_link_local(project: &Project, port: Endpoint) -> Option<Ipv6Addr> {
    project
        .interface_ipv6(port, false)?
        .link_local()
        .map(|address| address.address())
}

fn transfer(
    wire: &mut Wire<'_>,
    from: Peer,
    to: Peer,
    phase: ExchangeKind,
    expected: &Message,
) -> Result<bool, DirectError> {
    let towards_server = matches!(
        phase,
        ExchangeKind::DhcpSolicit | ExchangeKind::DhcpRequest | ExchangeKind::DhcpRenew
    );
    let (destination, mac_to, sport, dport) = if towards_server {
        (
            GROUP,
            Mac(multicast_link_address(GROUP).expect("fixed IPv6 multicast group")),
            546,
            547,
        )
    } else {
        (to.ip, to.mac, 547, 546)
    };
    let payload = expected.encode().map_err(|_| DirectError::Frame)?;
    let bytes = udp::Datagram {
        source: from.ip,
        destination,
        hop_limit: 1,
        source_port: sport,
        destination_port: dport,
        data: &payload,
    }
    .encode()
    .map_err(|_| DirectError::Frame)?;
    match wire.send_payload(from.endpoint, mac_to, phase, &bytes) {
        Ok(()) => {}
        Err(DirectError::Link(_) | DirectError::MtuExceeded) => return Ok(false),
        Err(error) => return Err(error),
    }
    while let Some(delivery) = wire.next_receiver(false)? {
        if delivery.at != to.endpoint
            || delivery.kind != phase
            || delivery.header.from != from.mac
            || delivery.header.to != mac_to
        {
            continue;
        }
        let packet = udp::decode(&delivery.payload).map_err(|_| DirectError::Frame)?;
        if packet.source == from.ip
            && packet.destination == destination
            && packet.source_port == sport
            && packet.destination_port == dport
            && &Message::decode(packet.data).map_err(|_| DirectError::Frame)? == expected
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, Position, Profile,
        ipv6::{Address, DhcpPool, Interface, Network},
        vlan::{Id, Port, SwitchConfig},
    };

    const SOLICIT: [u8; 3] = [1, 2, 3];
    const REQUEST: [u8; 3] = [4, 5, 6];

    fn device(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    }

    fn link(project: &mut Project, a: Endpoint, b: Endpoint) {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }

    fn address(text: &str) -> Option<Address> {
        Address::new(text.parse().unwrap(), 64)
    }

    fn fixture(slots: u16) -> (Project, Endpoint, Endpoint, Endpoint) {
        let mut project = Project::default();
        let host = device(&mut project, Profile::Computer, "PC");
        let server = device(&mut project, Profile::Server, "DHCPv6");
        let other = device(&mut project, Profile::Computer, "Other");
        project
            .set_running_interface_ipv6(host, Interface::new(None, address("fe80::1")))
            .unwrap();
        project
            .set_running_interface_ipv6(
                server,
                Interface::new(address("2001:db8:1::10"), address("fe80::2")),
            )
            .unwrap();
        project
            .set_running_interface_ipv6(other, Interface::new(None, address("fe80::3")))
            .unwrap();
        let network = Network::new("2001:db8:1::".parse().unwrap(), 64).unwrap();
        let pool = DhcpPool::new(network, "2001:db8:1::10".parse().unwrap(), slots, 5, 10).unwrap();
        project.set_running_dhcpv6_pool(server, Some(pool)).unwrap();
        (project, host, server, other)
    }

    #[test]
    fn checked_dhcpv6_address_uses_dad_with_manual_link_local_and_expires() {
        let (mut project, host, server, _) = fixture(2);
        link(&mut project, host, server);
        let mut session = AddressSession::new(&project, server).unwrap();
        let report = session.request_checked(host, 7, SOLICIT, REQUEST).unwrap();
        let AddressActivation::Ready(ready) = report.activation else {
            panic!("{report:?}")
        };
        assert_eq!(report.exchange.exchanges.len(), 4);
        let dad = report.dad.unwrap();
        assert_eq!(dad.outcome, DadOutcome::NoConflictObserved);
        assert_eq!(dad.exchanges[0].kind, ExchangeKind::DadProbe);
        assert_eq!(ready.endpoint(), host);
        assert_eq!(ready.address_at(report.exchange.completed), None);
        assert_eq!(
            ready.address_at(report.completed),
            Some("2001:db8:1::11".parse().unwrap())
        );
        assert!(ready.is_preferred_at(report.completed));
        assert!(!ready.is_preferred_at(ready.preferred_until()));
        assert!(ready.address_at(ready.preferred_until()).is_some());
        assert_eq!(ready.address_at(ready.valid_until()), None);
        assert!(project.ipv6_gateway(host.node, false).is_none());
        assert!(
            project
                .interface_ipv6(host, false)
                .unwrap()
                .unicast()
                .is_none()
        );

        let pool = project.dhcpv6_pool(server, false).unwrap();
        project
            .set_running_dhcpv6_pool(
                server,
                Some(DhcpPool::new(pool.network(), pool.first(), pool.slots(), 0, 1).unwrap()),
            )
            .unwrap();
        let expired = AddressSession::new(&project, server)
            .unwrap()
            .request_checked(host, 7, SOLICIT, REQUEST)
            .unwrap();
        assert_eq!(expired.dad.unwrap().outcome, DadOutcome::NoConflictObserved);
        assert_eq!(expired.activation, AddressActivation::Expired);
    }

    #[test]
    fn renewal_uses_two_frames_to_extend_the_same_checked_address() {
        let (mut project, host, server, _) = fixture(2);
        link(&mut project, host, server);
        let mut session = AddressSession::new(&project, server).unwrap();
        let AddressActivation::Ready(current) = session
            .request_checked(host, 7, SOLICIT, REQUEST)
            .unwrap()
            .activation
        else {
            panic!("no initial lease")
        };
        let time = session.now();
        session.advance(Tick(time.0 + 1000)).unwrap();
        let xid = [7, 8, 9];
        let report = session.renew_checked(current, xid).unwrap();
        let renewed = report.address.unwrap();
        assert_eq!(renewed.verified_at(), current.verified_at());
        assert_eq!(
            renewed.address_at(report.exchange.completed),
            current.address_at(time)
        );
        assert!(renewed.preferred_until() > current.preferred_until());
        assert!(renewed.valid_until() > current.valid_until());
        assert_eq!(
            report
                .exchange
                .exchanges
                .iter()
                .map(|row| (row.kind, row.from, row.to))
                .collect::<Vec<_>>(),
            [
                (ExchangeKind::DhcpRenew, host, server),
                (ExchangeKind::DhcpReply, server, host)
            ]
        );
        assert_eq!(
            session.renew_checked(renewed, xid).unwrap().address,
            Some(renewed)
        );
        let mut empty = AddressSession::new(&project, server).unwrap();
        empty.advance(time).unwrap();
        assert_eq!(
            empty.renew_checked(current, xid),
            Err(LeaseError::NoBinding.into())
        );
        session.advance(renewed.valid_until()).unwrap();
        assert_eq!(
            session.renew_checked(renewed, [9, 9, 9]),
            Err(LeaseError::NoBinding.into())
        );
    }

    #[test]
    fn a_lost_renew_does_not_change_the_server_lease_or_client_observation() {
        let (mut project, host, server, _) = fixture(2);
        link(&mut project, host, server);
        let mut session = AddressSession::new(&project, server).unwrap();
        let AddressActivation::Ready(current) = session
            .request_checked(host, 7, SOLICIT, REQUEST)
            .unwrap()
            .activation
        else {
            panic!("no initial lease")
        };
        // Inject a physical loss into the test-only delivery snapshot.
        let cable = project.links().next().unwrap().0;
        project
            .apply(Command::SetLinkEffects {
                link: cable,
                effects: LinkEffects {
                    loss_per_mille: 1_000,
                    ..Default::default()
                },
            })
            .unwrap();
        session.project = Arc::new(project);
        let report = session.renew_checked(current, [7, 8, 9]).unwrap();
        assert_eq!(
            report.exchange.result,
            AddressAssignment::NotDelivered(ExchangeKind::DhcpRenew)
        );
        assert_eq!(report.address, None);
        assert!(current.address_at(session.now()).is_some());
        assert_eq!(
            session.book.lease(current.lease.client, session.now()),
            Some(current.lease)
        );
    }

    #[test]
    fn incomplete_dad_does_not_make_an_acknowledged_lease_usable() {
        let (mut project, host, server, delayed) = fixture(2);
        let switch = device(&mut project, Profile::Switch, "SW");
        link(&mut project, host, switch);
        link(&mut project, server, Endpoint { port: 1, ..switch });
        link(&mut project, delayed, Endpoint { port: 2, ..switch });
        let link = project
            .links()
            .find(|(_, cable)| cable.ends.contains(&delayed))
            .unwrap()
            .0;
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 1100,
                    ..Default::default()
                },
            })
            .unwrap();
        let report = AddressSession::new(&project, server)
            .unwrap()
            .request_checked(host, 7, SOLICIT, REQUEST)
            .unwrap();
        assert!(matches!(
            report.exchange.result,
            AddressAssignment::Acknowledged(_)
        ));
        assert_eq!(report.dad.unwrap().outcome, DadOutcome::Inconclusive);
        assert_eq!(report.activation, AddressActivation::Inconclusive);
    }

    #[test]
    fn direct_assignment_is_four_actual_frames_and_excludes_server_static_ip() {
        let (mut project, host, server, _) = fixture(2);
        link(&mut project, host, server);
        let before = project.clone();
        let mut session = AddressSession::new(&project, server).unwrap();
        let response = session.request(host, 7, SOLICIT, REQUEST).unwrap();
        let AddressAssignment::Acknowledged(lease) = response.result else {
            panic!("{response:?}")
        };
        assert_eq!(
            lease.address.address,
            "2001:db8:1::11".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(lease.issued_at, Tick(3));
        assert_eq!(response.completed, Tick(4));
        assert_eq!(
            response
                .exchanges
                .iter()
                .map(|row| (row.kind, row.from, row.to, row.wire_bytes))
                .collect::<Vec<_>>(),
            [
                (ExchangeKind::DhcpSolicit, host, server, 106),
                (ExchangeKind::DhcpAdvertise, server, host, 142),
                (ExchangeKind::DhcpRequest, host, server, 148),
                (ExchangeKind::DhcpReply, server, host, 142),
            ]
        );
        assert_eq!(project, before);
        assert!(project.ipv6_gateway(host.node, false).is_none());
        assert_eq!(
            session.request(host, 7, SOLICIT, SOLICIT),
            Err(StatefulError::SameTransaction)
        );
    }

    #[test]
    fn two_clients_share_one_pool_in_a_vlan_and_reuse_only_after_expiry() {
        let (mut project, host, server, other) = fixture(2);
        let switch = device(&mut project, Profile::Switch, "SW");
        let p2 = Endpoint { port: 1, ..switch };
        let p3 = Endpoint { port: 2, ..switch };
        link(&mut project, host, switch);
        link(&mut project, server, p2);
        link(&mut project, other, p3);
        let mut session = AddressSession::new(&project, server).unwrap();
        let AddressAssignment::Acknowledged(lease) =
            session.request(host, 7, SOLICIT, REQUEST).unwrap().result
        else {
            panic!("no first lease")
        };
        assert_eq!(
            session.request(other, 7, SOLICIT, REQUEST).unwrap().result,
            AddressAssignment::NoAvailableAddress
        );
        session.advance(lease.valid_until).unwrap();
        let AddressAssignment::Acknowledged(replacement) =
            session.request(other, 7, SOLICIT, REQUEST).unwrap().result
        else {
            panic!("no replacement lease")
        };
        assert_eq!(lease.address, replacement.address);

        let mut config = SwitchConfig::default();
        let id = Id::try_from(20).unwrap();
        config.registry_mut().configure(id, "Other".into()).unwrap();
        config.set_port(p2.port, Port::Access { id });
        project
            .set_running_switch_vlan(switch.node, config)
            .unwrap();
        let mut isolated = AddressSession::new(&project, server).unwrap();
        let response = isolated.request(host, 7, SOLICIT, REQUEST).unwrap();
        assert_eq!(
            response.result,
            AddressAssignment::NotDelivered(ExchangeKind::DhcpSolicit)
        );
        assert!(response.exchanges.iter().all(|row| row.to != server));
    }
}
