//! Single-transaction, offline DHCP relay.
use super::*;

pub(super) const FORWARDED: Protocol = Protocol::Udp {
    source: DHCP_SERVER_PORT,
    destination: DHCP_SERVER_PORT,
};

#[derive(Clone, Copy)]
pub(super) struct Discover {
    ingress: Endpoint,
    server: Endpoint,
    client: Mac,
    transaction: u32,
    forwarded: Option<(dhcp::RelayHop, Ipv4Addr)>,
}

/// Observe whether a client's DISCOVER reaches the selected virtual server
/// through the configured first relay. This diagnostic never creates a lease.
pub fn discover_through_relay(
    project: &Project,
    source: Endpoint,
    ingress: Endpoint,
    server: Endpoint,
    transaction: u32,
) -> Result<UdpReport, Error> {
    let client = dhcp_endpoints(project, source, server)?;
    if !project.permits_dhcp_relay(ingress)
        || !project.dhcp_client(source.node, false)
        || ingress.node == server.node
    {
        return Err(Error::InvalidBinding);
    }
    let probe = Discover {
        ingress,
        server,
        client,
        transaction,
        forwarded: None,
    };
    let mut lab = empty_lab(
        Cow::Borrowed(project),
        source,
        Ipv4Addr::BROADCAST,
        Probe::DhcpRelayDiscover(probe),
    )?;
    if let Some(ip) = project.host_ipv4(server.node, false) {
        lab.hosts.insert(
            server,
            HostState {
                host: Host {
                    port: server,
                    address: ip.address(),
                    prefix: ip.prefix(),
                },
                mac: Mac::for_node(server.node)?,
            },
        );
    }
    let mut frame = Frame::new(
        client,
        Mac::BROADCAST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        DHCP_DISCOVERY,
    );
    frame.data = dhcp::discover_payload(dhcp::ClientId(client.0), transaction).to_vec();
    lab.emit(source, frame);
    lab.settle(false);
    while lab.step() {}
    Ok(UdpReport {
        nat_hits: lab.nat_hits,
        received: lab.datagram,
        ports: lab.counters,
        trace: lab.trace,
        trace_truncated: lab.trace_omitted != 0,
        trace_omitted: lab.trace_omitted,
    })
}

pub(super) fn server_ip(project: &Project, server: Endpoint) -> Option<Ipv4Addr> {
    project
        .interface_ipv4(server, false)
        .or_else(|| project.host_ipv4(server.node, false))
        .map(HostIpv4::address)
}

impl Lab<'_> {
    pub(super) fn receive_relay_discover(&mut self, at: Endpoint, frame: &Frame) -> bool {
        let Probe::DhcpRelayDiscover(mut discover) = self.probe else {
            return false;
        };
        let client_id = dhcp::ClientId(discover.client.0);
        if at == discover.ingress
            && frame.kind == DHCP_DISCOVERY
            && frame.source == Ipv4Addr::UNSPECIFIED
            && frame.target == Ipv4Addr::BROADCAST
            && frame.to == Mac::BROADCAST
            && frame.from == discover.client
            && dhcp::read_discover(&frame.data) == Some((client_id, discover.transaction))
        {
            if discover.forwarded.is_some() {
                return true;
            }
            let Some((lan, relay)) = self.project.active_dhcp_relay(at) else {
                return true;
            };
            let target = relay.server();
            if server_ip(&self.project, discover.server) != Some(target) {
                return true;
            }
            let Some(hop) = dhcp::RelayHop::new(lan) else {
                return true;
            };
            let Some(data) = hop.request(&frame.data) else {
                return true;
            };
            let Some((lane, egress, next_hop)) = self.route_for(at.node, target) else {
                self.drop(at, Drop::NoRoute);
                return true;
            };
            let Ok(mac) = Mac::for_node(at.node) else {
                return true;
            };
            let mut forwarded = Frame::new(mac, Mac::BROADCAST, hop.address(), target, FORWARDED);
            forwarded.data = data.to_vec();
            discover.forwarded = Some((hop, target));
            self.probe = Probe::DhcpRelayDiscover(discover);
            self.send_on(lane, at, egress.address(), mac, next_hop, forwarded);
            return true;
        }

        let Some((hop, server)) = discover.forwarded else {
            return false;
        };
        if at == discover.server
            && frame.kind == FORWARDED
            && frame.source == hop.address()
            && frame.target == server
            && Mac::for_node(at.node).ok() == Some(frame.to)
            && hop
                .request(&dhcp::discover_payload(client_id, discover.transaction))
                .is_some_and(|expected| frame.data == expected)
        {
            self.log(Action::DatagramDelivered {
                at,
                port: DHCP_SERVER_PORT,
                bytes: frame.data.len(),
            });
            self.datagram = Some(Datagram {
                from: (frame.source, DHCP_SERVER_PORT),
                to: UdpBinding {
                    host: at,
                    port: DHCP_SERVER_PORT,
                },
                data: frame.data.clone(),
                time: self.engine.snapshot().now,
            });
            return true;
        }
        false
    }
}

#[derive(Clone, Copy)]
pub(super) struct Path {
    pub(super) ingress: Endpoint,
    pub(super) hop: dhcp::RelayHop,
}

#[derive(Clone, Copy)]
pub(super) enum Phase {
    ClientBroadcast,
    ToServer,
    ToRelay,
    RelayBroadcast,
}

pub(super) enum Arrival {
    Ignore,
    Forwarded,
    Deliver,
}

pub(super) fn exact(frame: &Frame, expected: &Frame) -> bool {
    frame.from == expected.from
        && frame.to == expected.to
        && frame.source == expected.source
        && frame.target == expected.target
        && frame.kind == expected.kind
        && frame.data == expected.data
}

/// Canonical frame as observed on the *client-side* switch. The relay
/// replaces the Ethernet source/destination and sets its giaddr on initial
/// DORA, while ordinary routed renewal preserves the original DHCP payload.
/// This never trusts an arbitrary server reply or an intermediate transit hop.
pub(super) fn client_switch_frame(exchange: &DhcpExchange<'_>) -> Option<Frame> {
    use dhcp::Message::{Ack, Renew, Request};
    let mut expected = exchange.frame(exchange.expected);
    if let Some(path) = exchange.relay {
        let mac = Mac::for_node(path.ingress.node).ok()?;
        match exchange.expected {
            Request if matches!(exchange.relay_phase, Phase::ClientBroadcast) => {}
            Renew if exchange.routed_maintenance() => expected.to = mac,
            Ack if exchange.routed_maintenance() => expected.from = mac,
            Ack if matches!(exchange.relay_phase, Phase::RelayBroadcast) => {
                expected.from = mac;
                expected.data = path.hop.reply(&expected.data)?.to_vec();
            }
            _ => return None,
        }
    }
    Some(expected)
}

impl Lab<'_> {
    /// The relay helped acquire the lease. Subsequent maintenance is ordinary
    /// unicast to the server, using the gateway delivered in that lease.
    pub(super) fn start_routed_dhcp_client(
        &mut self,
        at: Endpoint,
        mac: Mac,
        lease: DhcpAddress,
        frame: Frame,
    ) {
        let address = lease.lease.address;
        let host = Host {
            port: at,
            address,
            prefix: lease.prefix,
        };
        let next_hop = if same_network(address, frame.target, lease.prefix) {
            Some(frame.target)
        } else {
            lease.router.filter(|gateway| {
                *gateway != address
                    && netlab_topology::routing::Network::containing(address, lease.prefix)
                        .is_some_and(|network| network.contains_host(*gateway))
            })
        };
        let Some(next_hop) = next_hop else {
            self.drop(at, Drop::OffSubnet);
            return;
        };
        self.hosts.insert(at, HostState { host, mac });
        self.send_via(at, address, mac, next_hop, frame);
    }

    pub(super) fn receive_routed_dhcp_maintenance(
        &self,
        at: Endpoint,
        frame: &Frame,
        exchange: &DhcpExchange<'_>,
    ) -> bool {
        let target = match exchange.expected {
            dhcp::Message::Renew | dhcp::Message::Release => exchange.receiver,
            dhcp::Message::Ack => self.source,
            _ => return false,
        };
        let mut expected = exchange.frame(exchange.expected);
        // The source MAC belongs to the last router on the actual path.
        // Match the exact endpoint, final MAC, original IPv4 pair, transport,
        // and canonical transaction/body, including the original client MAC.
        expected.from = frame.from;
        at == target && exact(frame, &expected)
    }

    pub(super) fn send_routed_dhcp(&mut self, at: Endpoint, frame: Frame) {
        let Some((lane, egress, next_hop)) = self.route_for(at.node, frame.target) else {
            self.drop(at, Drop::NoRoute);
            return;
        };
        let mac = frame.from;
        self.send_on(lane, at, egress.address(), mac, next_hop, frame);
    }

    pub(super) fn next_relay_message(
        &mut self,
        at: Endpoint,
        exchange: &mut DhcpExchange<'_>,
        path: Path,
    ) {
        let mut frame = exchange.frame(exchange.expected);
        match exchange.expected {
            dhcp::Message::Request => {
                exchange.relay_phase = Phase::ClientBroadcast;
                self.emit(at, frame);
            }
            dhcp::Message::Offer | dhcp::Message::Ack => {
                let Some(data) = path.hop.reply(&frame.data) else {
                    return;
                };
                frame.kind = FORWARDED;
                frame.target = path.hop.address();
                frame.data = data.to_vec();
                exchange.relay_phase = Phase::ToRelay;
                self.send_routed_dhcp(at, frame);
            }
            _ => {}
        }
    }

    pub(super) fn receive_relay_exchange(
        &mut self,
        at: Endpoint,
        frame: &Frame,
        exchange: &mut DhcpExchange<'_>,
        path: Path,
    ) -> Arrival {
        let template = exchange.frame(exchange.expected);
        match exchange.relay_phase {
            Phase::ClientBroadcast if at == path.ingress && exact(frame, &template) => {
                let (Ok(mac), Some(data)) = (
                    Mac::for_node(path.ingress.node),
                    path.hop.request(&frame.data),
                ) else {
                    return Arrival::Ignore;
                };
                let mut routed = Frame::new(
                    mac,
                    Mac::BROADCAST,
                    path.hop.address(),
                    exchange.server,
                    FORWARDED,
                );
                routed.data = data.to_vec();
                exchange.relay_phase = Phase::ToServer;
                self.send_routed_dhcp(at, routed);
                Arrival::Forwarded
            }
            Phase::ToServer
                if at == exchange.receiver
                    && frame.to == exchange.server_mac
                    && frame.kind == FORWARDED
                    && frame.source == path.hop.address()
                    && frame.target == exchange.server
                    && path
                        .hop
                        .request(&template.data)
                        .is_some_and(|data| frame.data == data) =>
            {
                Arrival::Deliver
            }
            Phase::ToRelay
                if at.node == path.ingress.node
                    && Mac::for_node(at.node).ok() == Some(frame.to)
                    && frame.kind == FORWARDED
                    && frame.source == exchange.server
                    && frame.target == path.hop.address()
                    && path
                        .hop
                        .reply(&template.data)
                        .is_some_and(|data| frame.data == data) =>
            {
                let mut landing = template;
                landing.from = frame.to;
                landing.data = frame.data.clone();
                exchange.relay_phase = Phase::RelayBroadcast;
                self.emit(path.ingress, landing);
                Arrival::Forwarded
            }
            Phase::RelayBroadcast
                if at == self.source
                    && frame.kind == DHCP_REPLY
                    && Mac::for_node(path.ingress.node).ok() == Some(frame.from)
                    && frame.to == Mac::BROADCAST
                    && frame.source == exchange.server
                    && frame.target == Ipv4Addr::BROADCAST
                    && path
                        .hop
                        .reply(&template.data)
                        .is_some_and(|data| frame.data == data) =>
            {
                Arrival::Deliver
            }
            _ => Arrival::Ignore,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position,
        acl::{Config, Direction, Kind, List},
        dhcp_relay::Relay,
        routing::{Network, Static, Table},
    };

    const CLIENT_LAN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 19);
    const TRANSIT: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

    fn lab() -> (Project, [Endpoint; 6]) {
        lab_with_server(Profile::Server)
    }

    fn lab_with_server(profile: Profile) -> (Project, [Endpoint; 6]) {
        let mut project = Project::default();
        let mut add = |name: &str, profile| {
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
        };
        let pc = add("Client", Profile::Computer);
        let switch = add("Client switch", Profile::Switch);
        let relay = add("Relay", Profile::Router);
        let transit = add("Transit", Profile::Router);
        let server = add("DHCP server", profile);
        let relay_out = Endpoint { port: 1, ..relay };
        let transit_lan = Endpoint { port: 1, ..transit };
        for (a, b) in [
            (pc, switch),
            (Endpoint { port: 1, ..switch }, relay),
            (relay_out, transit),
            (transit_lan, server),
        ] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        project.set_running_dhcp_client(pc.node, true).unwrap();
        if profile == Profile::Router {
            project
                .set_running_interface_ipv4(server, HostIpv4::new(SERVER, 24).ok())
                .unwrap();
        } else {
            project
                .set_running_host_ipv4(server.node, HostIpv4::new(SERVER, 24).ok())
                .unwrap();
        }
        for (port, ip) in [
            (relay, CLIENT_LAN),
            (relay_out, Ipv4Addr::new(203, 0, 113, 1)),
            (transit, TRANSIT),
            (transit_lan, Ipv4Addr::new(198, 51, 100, 1)),
        ] {
            project
                .set_running_interface_ipv4(port, HostIpv4::new(ip, 24).ok())
                .unwrap();
        }
        let mut routes = Table::default();
        routes
            .put(Static {
                destination: Network::containing(SERVER, 24).unwrap(),
                next_hop: TRANSIT,
            })
            .unwrap();
        project
            .set_running_static_routes(relay.node, routes)
            .unwrap();
        project
            .set_running_dhcp_relay(relay, Relay::new(SERVER))
            .unwrap();
        (
            project,
            [pc, relay, relay_out, transit, transit_lan, server],
        )
    }

    #[test]
    fn dora_crosses_both_subnets_and_only_acknowledges_after_the_final_broadcast() {
        use netlab_topology::{RouterDhcp, RouterSubnet};
        let (mut project, [pc, relay, relay_out, transit, transit_lan, server]) =
            lab_with_server(Profile::Router);
        let remote_router = Ipv4Addr::new(198, 51, 100, 1);
        let relay_uplink = Ipv4Addr::new(203, 0, 113, 1);
        let gateway = Ipv4Addr::new(192, 0, 2, 254);
        let mut pools = RouterDhcp::default();
        for (name, network, router) in [
            ("clients", Ipv4Addr::new(192, 0, 2, 0), gateway),
            ("server_lan", Ipv4Addr::new(198, 51, 100, 0), remote_router),
        ] {
            pools
                .set_pool(
                    name,
                    RouterSubnet {
                        network,
                        prefix: 24,
                        gateway: Some(router),
                        dns: Some(SERVER),
                        tftp_server: None,
                    },
                )
                .unwrap();
        }
        let first = Ipv4Addr::new(192, 0, 2, 20);
        pools
            .exclude(CLIENT_LAN, Ipv4Addr::new(192, 0, 2, 19))
            .unwrap();
        project.set_running_router_dhcp(server.node, pools).unwrap();
        for (node, next) in [(server.node, remote_router), (transit.node, relay_uplink)] {
            let mut table = Table::default();
            table
                .put(Static {
                    destination: Network::containing(CLIENT_LAN, 24).unwrap(),
                    next_hop: next,
                })
                .unwrap();
            project.set_running_static_routes(node, table).unwrap();
        }
        let mut service = DhcpSession::configured_relay(&project, relay, server).unwrap();
        let lease = service.acquire(pc, 0xa2).unwrap();
        let address = lease.address.unwrap_or_else(|| panic!("{:?}", lease.trace));
        assert_eq!(
            (
                address.lease.address,
                address.prefix,
                address.router,
                address.dns
            ),
            (first, 24, Some(gateway), Some(SERVER))
        );
        assert_eq!(service.address(pc), Some(address));
        assert_eq!(service.bindings().count(), 1);
        let stages: Vec<_> = lease
            .trace
            .iter()
            .filter_map(|row| match row.action {
                Action::DhcpMessage { at, message } => Some((at, message)),
                _ => None,
            })
            .collect();
        assert_eq!(
            stages,
            [
                (server, dhcp::Message::Discover),
                (pc, dhcp::Message::Offer),
                (server, dhcp::Message::Request),
                (pc, dhcp::Message::Ack),
            ]
        );
        let passes = |target, proto, ips| {
            lease
                .trace
                .iter()
                .filter(|row| {
                    matches!(row.action, Action::Received { at, protocol, headers }
                if at == target && protocol == proto && headers.addresses() == ips)
                })
                .count()
        };
        assert_eq!(passes(server, FORWARDED, (CLIENT_LAN, SERVER)), 2);
        assert_eq!(passes(transit_lan, FORWARDED, (SERVER, CLIENT_LAN)), 2);
        assert_eq!(passes(relay_out, FORWARDED, (SERVER, CLIENT_LAN)), 2);
        assert_eq!(passes(pc, DHCP_REPLY, (SERVER, Ipv4Addr::BROADCAST)), 2);
        assert_eq!(passes(server, DHCP_REPLY, (SERVER, Ipv4Addr::BROADCAST)), 0);
        let renew = service.renew(pc, 0xa3).unwrap();
        assert!(renew.address.is_none());
        assert!(renew.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::NoArpReply } if at == pc)));
        assert_eq!(service.address(pc), Some(address));

        let mut unreachable = project.clone();
        unreachable
            .set_running_static_routes(server.node, Table::default())
            .unwrap();
        let mut service = DhcpSession::configured_relay(&unreachable, relay, server).unwrap();
        let failed = service.acquire(pc, 0xb0).unwrap();
        assert!(failed.address.is_none());
        assert_eq!(service.address(pc), None);
        assert_eq!(service.bindings().count(), 0);
        assert!(failed.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::NoRoute } if at == server)));
        assert!(failed.trace.iter().all(|entry| !matches!(
            entry.action,
            Action::DhcpMessage {
                message: dhcp::Message::Offer | dhcp::Message::Ack,
                ..
            }
        )));

        let mut denied = project.clone();
        let mut acl = Config::default();
        acl.set_list("LAB_RETURN".into(), List::new(Kind::Extended))
            .unwrap();
        acl.assign(relay_out.port, Direction::In, Some("LAB_RETURN"))
            .unwrap();
        denied.set_running_acl(relay.node, acl).unwrap();
        let mut service = DhcpSession::configured_relay(&denied, relay, server).unwrap();
        let failed = service.acquire(pc, 0xb1).unwrap();
        assert!(failed.address.is_none());
        assert!(failed.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: None } } if at == relay_out)));
        let mut missing_pool = project;
        missing_pool
            .set_running_router_dhcp(server.node, RouterDhcp::default())
            .unwrap();
        assert!(DhcpSession::configured_relay(&missing_pool, relay, server).is_err());
    }

    #[test]
    fn maintenance_routes_unicast_not_relay_broadcast_and_ack_controls_client_expiry() {
        use netlab_topology::{RouterDhcp, RouterSubnet};
        let (mut original, [pc, relay, relay_out, transit, transit_lan, server]) =
            lab_with_server(Profile::Router);
        let remote_router = Ipv4Addr::new(198, 51, 100, 1);
        let uplink = Ipv4Addr::new(203, 0, 113, 1);
        for (prefix, has_ack) in [(24, true), (32, false)] {
            let subnet = Network::containing(CLIENT_LAN, prefix).unwrap();
            let mut project = original.clone();
            for (end, next_hop) in [(server, remote_router), (transit, uplink)] {
                let mut table = Table::default();
                table
                    .put(Static {
                        destination: subnet,
                        next_hop,
                    })
                    .unwrap();
                project.set_running_static_routes(end.node, table).unwrap();
            }
            let mut pools = RouterDhcp::default();
            pools
                .set_pool(
                    "clients",
                    RouterSubnet {
                        network: "192.0.2.0".parse().unwrap(),
                        prefix: 24,
                        gateway: Some(CLIENT_LAN),
                        dns: None,
                        tftp_server: Some(SERVER),
                    },
                )
                .unwrap();
            project.set_running_router_dhcp(server.node, pools).unwrap();
            let mut service = DhcpSession::configured_relay(&project, relay, server).unwrap();
            let acquired = service.acquire(pc, 50).unwrap().address.unwrap();
            assert_eq!(acquired.tftp_server, Some(SERVER));
            let client_ip = acquired.lease.address;
            let tick_before = Tick(service.time().0 + 500);
            service.advance(tick_before).unwrap();
            let report = service.renew(pc, 51).unwrap();
            let forwarded = |row: &Entry, at, protocol, addrs| {
                matches!(row.action, Action::Received { at: port, protocol: kind, headers }
                    if port == at && kind == protocol && headers.addresses() == addrs)
            };
            for at in [relay, transit, server] {
                assert!(report.trace.iter().any(|row| forwarded(
                    row,
                    at,
                    DHCP_DISCOVERY,
                    (client_ip, SERVER)
                )));
            }
            assert!(report.trace.iter().all(|row| !matches!(
                row.action,
                Action::Received {
                    protocol: FORWARDED,
                    ..
                }
            )));
            assert_eq!(report.address.is_some(), has_ack);
            assert!(
                report
                    .trace
                    .iter()
                    .any(|row| matches!(row.action, Action::DhcpMessage {
                at, message: dhcp::Message::Renew,
            } if at == server))
            );
            if has_ack {
                assert_eq!(report.address.unwrap().tftp_server, Some(SERVER));
                for at in [transit_lan, relay_out, pc] {
                    assert!(report.trace.iter().any(|row| forwarded(
                        row,
                        at,
                        DHCP_REPLY,
                        (SERVER, client_ip)
                    )));
                }
                let after = service.address(pc).unwrap();
                assert_eq!(after.lease.address, client_ip);
                assert!(after.lease.expires > acquired.lease.expires);
            } else {
                assert_eq!(service.address(pc), Some(acquired));
                assert!(
                    report
                        .trace
                        .iter()
                        .any(|row| matches!(row.action, Action::Dropped {
                    at, reason: Drop::NoRoute,
                } if at == server))
                );
            }
            let release = service.release(pc, 52).unwrap();
            assert!(release.released);
            assert!(release.trace.iter().any(|row| forwarded(
                row,
                server,
                DHCP_DISCOVERY,
                (client_ip, SERVER)
            )));
            assert_eq!(service.address(pc), None);
            assert_eq!(service.bindings().count(), 0);
            original = project;
        }

        // Initial DORA uses giaddr, so it can succeed without option 3.
        // Renew and Release must not secretly send via giaddr as the gateway.
        let mut pools = RouterDhcp::default();
        pools
            .set_pool(
                "clients",
                RouterSubnet {
                    network: "192.0.2.0".parse().unwrap(),
                    prefix: 24,
                    gateway: None,
                    dns: None,
                    tftp_server: None,
                },
            )
            .unwrap();
        original
            .set_running_router_dhcp(server.node, pools)
            .unwrap();
        let mut service = DhcpSession::configured_relay(&original, relay, server).unwrap();
        let before = service.acquire(pc, 60).unwrap().address.unwrap();
        assert_eq!(before.router, None);
        let failed_renew = service.renew(pc, 61).unwrap();
        assert!(failed_renew.address.is_none());
        assert_eq!(service.address(pc), Some(before));
        let failed_release = service.release(pc, 62).unwrap();
        assert!(!failed_release.released);
        assert!(
            failed_release
                .trace
                .iter()
                .any(|row| matches!(row.action, Action::Dropped {
            at, reason: Drop::OffSubnet,
        } if at == pc))
        );
        assert_eq!(service.address(pc), None);
        assert_eq!(service.bindings().count(), 1);
    }

    #[test]
    fn discover_reaches_virtual_server_via_arp_and_a_real_static_route() {
        let (project, [pc, relay, out, transit, _, server]) = lab();
        let report = discover_through_relay(&project, pc, relay, server, 0x1234_5678).unwrap();
        let datagram = report.received.unwrap();
        assert_eq!(datagram.from, (CLIENT_LAN, DHCP_SERVER_PORT));
        assert_eq!(
            datagram.to,
            UdpBinding {
                host: server,
                port: DHCP_SERVER_PORT
            }
        );
        assert_eq!(datagram.data[3], 1);
        assert_eq!(&datagram.data[4..8], &0x1234_5678u32.to_be_bytes());
        assert_eq!(&datagram.data[24..28], &CLIENT_LAN.octets());
        assert_eq!(&datagram.data[28..34], &Mac::for_node(pc.node).unwrap().0);
        let arrived = |target, proto| {
            report.trace.iter().any(|entry| {
            matches!(entry.action, Action::Received { at, protocol, .. } if at == target && proto == protocol)
        })
        };
        assert!(arrived(relay, DHCP_DISCOVERY));
        assert!(arrived(out, Protocol::ArpReply));
        assert!(arrived(transit, FORWARDED));
        assert!(arrived(server, FORWARDED));
        assert!(!arrived(server, DHCP_DISCOVERY));
        assert!(
            discover_dhcp(&project, pc, server, 7)
                .unwrap()
                .received
                .is_none()
        );
    }

    #[test]
    fn discover_stops_at_configuration_route_link_and_acl_boundaries() {
        let (project, [pc, relay, out, transit, _, server]) = lab();
        let send =
            |project: &Project| discover_through_relay(project, pc, relay, server, 7).unwrap();
        let mut disabled = project.clone();
        disabled.set_running_dhcp_relay(relay, None).unwrap();
        assert!(send(&disabled).received.is_none());
        disabled
            .set_running_dhcp_relay(relay, Relay::new(Ipv4Addr::new(198, 51, 100, 20)))
            .unwrap();
        assert!(send(&disabled).received.is_none());
        let mut no_route = project.clone();
        no_route
            .set_running_static_routes(relay.node, Table::default())
            .unwrap();
        let no_route = send(&no_route);
        assert!(no_route.received.is_none());
        assert!(no_route.trace.iter().any(|entry| matches!(entry.action, Action::Dropped { at, reason: Drop::NoRoute } if at == relay)));
        let mut no_link = project.clone();
        no_link.set_running_port(out, false).unwrap();
        assert!(send(&no_link).received.is_none());

        let mut denied = project;
        let mut acl = Config::default();
        acl.set_list("LAB_ISOLATION".into(), List::new(Kind::Extended))
            .unwrap();
        acl.assign(transit.port, Direction::In, Some("LAB_ISOLATION"))
            .unwrap();
        denied.set_running_acl(transit.node, acl).unwrap();
        let denied = send(&denied);
        assert!(denied.received.is_none());
        assert!(denied.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::AclDenied { direction: Direction::In, rule: None } } if at == transit)));
    }
    #[test]
    fn relayed_dora_snooping_and_port_security_learn_renew_and_deny_wrong_ports() {
        use netlab_topology::{
            RouterDhcp, RouterSubnet,
            dhcp_snooping::{Config as Snooping, VlanPolicy},
            port_security::{Config as Security, Port, Violation},
            vlan,
        };
        let (mut project, [pc, relay, _, transit, _, server]) = lab_with_server(Profile::Router);
        let switch = project
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        let client_port = Endpoint {
            node: switch,
            port: 0,
        };
        let uplink = Endpoint {
            node: switch,
            port: 1,
        };
        let server_gateway = Ipv4Addr::new(198, 51, 100, 1);
        let relay_uplink = Ipv4Addr::new(203, 0, 113, 1);
        let mut pools = RouterDhcp::default();
        pools
            .set_pool(
                "clients",
                RouterSubnet {
                    network: Ipv4Addr::new(192, 0, 2, 0),
                    prefix: 24,
                    gateway: Some(CLIENT_LAN),
                    dns: Some(SERVER),
                    tftp_server: None,
                },
            )
            .unwrap();
        project.set_running_router_dhcp(server.node, pools).unwrap();
        for (node, next) in [(server.node, server_gateway), (transit.node, relay_uplink)] {
            let mut table = Table::default();
            table
                .put(Static {
                    destination: Network::containing(CLIENT_LAN, 24).unwrap(),
                    next_hop: next,
                })
                .unwrap();
            project.set_running_static_routes(node, table).unwrap();
        }
        let snooping = |trusted| {
            Some(
                Snooping::new(vec![VlanPolicy {
                    vlan: vlan::Id::DEFAULT,
                    trusted: vec![trusted],
                    check_arp: true,
                }])
                .unwrap(),
            )
        };
        let mut policy = Security::default();
        policy.set_port(
            client_port.port,
            Some(
                Port::new(
                    1,
                    Violation::Restrict,
                    vec![Mac::for_node(pc.node).unwrap().0],
                )
                .unwrap(),
            ),
        );
        project
            .set_running_port_security(switch, policy.clone())
            .unwrap();
        project
            .set_running_dhcp_snooping(switch, snooping(uplink.port))
            .unwrap();
        let mut session = DhcpSession::configured_relay(&project, relay, server).unwrap();
        let initial = session.acquire(pc, 0xabc).unwrap();
        let address = initial
            .address
            .unwrap_or_else(|| panic!("trusted relay denied: {:?}", initial.trace));
        let rows = session.switch_leases().collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].client_port, client_port);
        assert_eq!(rows[0].server_port, uplink);
        assert_eq!(rows[0].lease, address.lease);
        assert!(session.echo(pc, SERVER).unwrap().rtt.is_some());
        session.advance(Tick(session.time().0 + 10000)).unwrap();
        let renewed = session.renew(pc, 0xabd).unwrap().address.unwrap();
        assert!(renewed.lease.expires > address.lease.expires);
        let rows = session.switch_leases().collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].lease, renewed.lease);
        assert!(session.release(pc, 0xabe).unwrap().released);
        assert_eq!(session.switch_leases().count(), 0);
        let mut untrusted = project.clone();
        untrusted
            .set_running_dhcp_snooping(switch, snooping(client_port.port))
            .unwrap();
        let mut session = DhcpSession::configured_relay(&untrusted, relay, server).unwrap();
        let denied = session.acquire(pc, 0xabf).unwrap();
        assert!(denied.address.is_none());
        assert_eq!(session.switch_leases().count(), 0);
        assert!(denied.trace.iter().any(|row|matches!(row.action,Action::Dropped{at,reason:Drop::DhcpUntrustedServerPort} if at==uplink)));
        policy.set_port(
            client_port.port,
            Some(
                Port::new(
                    1,
                    Violation::Restrict,
                    vec![Mac::for_node(relay.node).unwrap().0],
                )
                .unwrap(),
            ),
        );
        project.set_running_port_security(switch, policy).unwrap();
        let mut session = DhcpSession::configured_relay(&project, relay, server).unwrap();
        let denied = session.acquire(pc, 0xac0).unwrap();
        assert!(denied.address.is_none());
        assert_eq!(session.switch_leases().count(), 0);
        assert!(denied.trace.iter().any(|row|matches!(row.action,Action::Dropped{at,reason:Drop::PortSecurityViolation} if at==client_port)));
    }
}
