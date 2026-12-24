use super::{
    DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Profile, Project, SlaacError, Wire,
    bootstrap_slaac, host_port, mac,
};
use crate::{
    Mac,
    dhcpv6::{EthernetDuid, Kind, Message, Options},
    ipv6::{multicast_link_address, udp},
};
use netlab_simulation_core::Tick;
use netlab_topology::ipv6::DhcpDns;
use std::{collections::BTreeMap, net::Ipv6Addr};

const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const CLIENT: u16 = 546;
const SERVER: u16 = 547;
const DNS: u16 = 23;
const INF_MAX_RT: u16 = 83;
const MAX_SERVICES: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsService {
    pub endpoint: Endpoint,
    pub resolvers: Vec<Ipv6Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationReply {
    pub server: Endpoint,
    pub source: Ipv6Addr,
    pub resolvers: Vec<Ipv6Addr>,
    pub received: Tick,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InformationReport {
    pub host: Endpoint,
    pub replies: Vec<InformationReply>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InformationError {
    Transport(DirectError),
    Discovery(SlaacError),
    InvalidService,
}

impl From<DirectError> for InformationError {
    fn from(error: DirectError) -> Self {
        Self::Transport(error)
    }
}

/// Use only DNS service configuration stored on the project's server ports.
pub fn request_configured_ipv6_information(
    project: &Project,
    host: Endpoint,
    transaction: [u8; 3],
) -> Result<InformationReport, InformationError> {
    let services: Vec<_> = project
        .active_dhcpv6_dns()
        .take(MAX_SERVICES + 1)
        .map(|(endpoint, config)| DnsService {
            endpoint,
            resolvers: config.resolvers().to_vec(),
        })
        .collect();
    request_ipv6_information(project, host, transaction, &services)
}

/// One explicit stateless request in a virtual laboratory. A server replies only
/// if its configured connector actually receives the multicast. This changes
/// neither an address nor a route and never calls system DNS or opens a socket.
pub fn request_ipv6_information(
    project: &Project,
    host: Endpoint,
    transaction: [u8; 3],
    services: &[DnsService],
) -> Result<InformationReport, InformationError> {
    if !host_port(project, host) {
        return Err(DirectError::UnsupportedEndpoint.into());
    }
    let link = project
        .link_state(host)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if link != LinkState::Up {
        return Err(DirectError::Link(link).into());
    }
    let eligible = validate_services(project, services)?;
    let source = if let Some(addr) = project
        .interface_ipv6(host, false)
        .and_then(|cfg| cfg.link_local())
    {
        addr.address()
    } else {
        bootstrap_slaac(project, host, Tick(0))
            .map_err(InformationError::Discovery)?
            .link_local()
            .address()
    };
    let host_mac = mac(host)?;
    let group = Mac(multicast_link_address(GROUP).expect("fixed IPv6 multicast group"));
    let client_duid = EthernetDuid(host_mac.0);
    let request = Message {
        kind: Kind::InformationRequest,
        transaction,
        options: Options {
            client: Some(client_duid),
            requested: vec![DNS, INF_MAX_RT],
            elapsed: Some(0),
            ..Options::default()
        },
    };
    let mut wire = Wire::new(project)?;
    let payload = request.encode().map_err(|_| DirectError::Frame)?;
    let bytes = packet(source, GROUP, CLIENT, SERVER, &payload)
        .encode()
        .map_err(|_| DirectError::Frame)?;
    wire.send_payload(host, group, ExchangeKind::DhcpInformationRequest, &bytes)?;
    let mut outstanding = BTreeMap::new();
    let mut replies = Vec::new();
    while let Some(delivery) = wire.next_receiver(false)? {
        let datagram = udp::decode(&delivery.payload).map_err(|_| DirectError::Frame)?;
        let message = Message::decode(datagram.data).map_err(|_| DirectError::Frame)?;
        if message.transaction != transaction || message.options.client != Some(client_duid) {
            continue;
        }
        match (delivery.kind, message.kind) {
            (ExchangeKind::DhcpInformationRequest, Kind::InformationRequest)
                if delivery.header.from == host_mac
                    && delivery.header.to == group
                    && datagram.source == source
                    && datagram.destination == GROUP
                    && datagram.source_port == CLIENT
                    && datagram.destination_port == SERVER
                    && message.options.requested.contains(&DNS) =>
            {
                let Some(service) = eligible.get(&delivery.at) else {
                    continue;
                };
                let Some(address) = project
                    .interface_ipv6(delivery.at, false)
                    .and_then(|cfg| cfg.link_local())
                else {
                    continue;
                };
                let local = address.address();
                let server_mac = mac(delivery.at)?;
                let key = (server_mac.0, local);
                if local == source || outstanding.contains_key(&key) {
                    continue;
                }
                let reply = Message {
                    kind: Kind::Reply,
                    transaction,
                    options: Options {
                        client: Some(client_duid),
                        server: Some(EthernetDuid(server_mac.0)),
                        dns: service.resolvers.clone(),
                        ..Options::default()
                    },
                };
                let bytes = reply.encode().map_err(|_| DirectError::Frame)?;
                let bytes = packet(local, source, SERVER, CLIENT, &bytes)
                    .encode()
                    .map_err(|_| DirectError::Frame)?;
                match wire.send_payload(delivery.at, host_mac, ExchangeKind::DhcpReply, &bytes) {
                    Ok(()) => {
                        outstanding.insert(key, (delivery.at, false));
                    }
                    Err(DirectError::Link(_) | DirectError::MtuExceeded) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            (ExchangeKind::DhcpReply, Kind::Reply)
                if delivery.at == host
                    && delivery.header.to == host_mac
                    && datagram.destination == source
                    && datagram.source.is_unicast_link_local()
                    && datagram.source_port == SERVER
                    && datagram.destination_port == CLIENT
                    && message.options.server == Some(EthernetDuid(delivery.header.from.0))
                    && message.options.association.is_none()
                    && !message.options.dns.is_empty() =>
            {
                if let Some((server, seen)) =
                    outstanding.get_mut(&(delivery.header.from.0, datagram.source))
                    && !*seen
                {
                    *seen = true;
                    replies.push(InformationReply {
                        server: *server,
                        source: datagram.source,
                        resolvers: message.options.dns,
                        received: wire.now(),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(InformationReport {
        host,
        replies,
        exchanges: wire.exchanges,
    })
}

fn packet(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    source_port: u16,
    destination_port: u16,
    data: &[u8],
) -> udp::Datagram<'_> {
    udp::Datagram {
        source,
        destination,
        hop_limit: 1,
        source_port,
        destination_port,
        data,
    }
}

fn validate_services<'a>(
    project: &Project,
    services: &'a [DnsService],
) -> Result<BTreeMap<Endpoint, &'a DnsService>, InformationError> {
    let mut result = BTreeMap::new();
    if services.len() > MAX_SERVICES {
        return Err(InformationError::InvalidService);
    }
    for service in services {
        if DhcpDns::new(service.resolvers.clone()).is_err()
            || !project.permits_interface_ipv6(service.endpoint)
            || project
                .node(service.endpoint.node)
                .is_none_or(|node| node.profile != Profile::Server)
            || result.insert(service.endpoint, service).is_some()
        {
            return Err(InformationError::InvalidService);
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position,
        ipv6::{Address, Discovery, Interface},
        vlan::{Id, Port, SwitchConfig},
    };

    fn add(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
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

    fn set_local(project: &mut Project, at: Endpoint, ip: &str) {
        project
            .set_running_interface_ipv6(
                at,
                Interface::new(None, Address::new(ip.parse().unwrap(), 64)),
            )
            .unwrap();
    }

    fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }

    #[test]
    fn stateless_dns_request_has_two_real_frames_and_never_assigns_an_address() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Computer, "PC");
        let server = add(&mut project, Profile::Server, "DNS");
        connect(&mut project, host, server);
        set_local(&mut project, host, "fe80::1");
        set_local(&mut project, server, "fe80::2");
        let dns = "2001:db8::53".parse().unwrap();
        let service = DnsService {
            endpoint: server,
            resolvers: vec![dns],
        };
        let before = project.clone();
        let report =
            request_ipv6_information(&project, host, [0, 2, 1], std::slice::from_ref(&service))
                .unwrap();
        assert_eq!(
            report
                .exchanges
                .iter()
                .map(|event| (event.kind, event.to, event.wire_bytes))
                .collect::<Vec<_>>(),
            [
                (ExchangeKind::DhcpInformationRequest, server, 98),
                (ExchangeKind::DhcpReply, host, 118),
            ]
        );
        assert_eq!(
            report.replies,
            [InformationReply {
                server,
                source: "fe80::2".parse().unwrap(),
                resolvers: vec![dns],
                received: Tick(2),
            }]
        );
        assert_eq!(project, before);
        assert!(
            request_ipv6_information(&project, host, [0, 0, 2], &[])
                .unwrap()
                .replies
                .is_empty()
        );
        assert_eq!(
            request_ipv6_information(&project, host, [0, 0, 2], &[service.clone(), service]),
            Err(InformationError::InvalidService)
        );
    }

    #[test]
    fn stateless_dns_works_on_one_vlan_only_and_accepts_slaac_link_local() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Computer, "Auto");
        let switch = add(&mut project, Profile::Switch, "SW");
        let server = add(&mut project, Profile::Server, "DNS");
        let server_port = Endpoint {
            node: switch.node,
            port: 1,
        };
        connect(&mut project, host, switch);
        connect(&mut project, server_port, server);
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        set_local(&mut project, server, "fe80::9");
        let service = DnsService {
            endpoint: server,
            resolvers: vec!["2001:db8::53".parse().unwrap()],
        };
        let probe = |p: &Project| {
            request_ipv6_information(p, host, [1, 0, 0], std::slice::from_ref(&service)).unwrap()
        };
        assert_eq!(probe(&project).replies.len(), 1);
        let mut config = SwitchConfig::default();
        let vlan = Id::try_from(20).unwrap();
        config
            .registry_mut()
            .configure(vlan, "Other".into())
            .unwrap();
        config.set_port(server_port.port, Port::Access { id: vlan });
        project
            .set_running_switch_vlan(switch.node, config)
            .unwrap();
        let result = probe(&project);
        assert!(result.replies.is_empty());
        assert!(result.exchanges.iter().all(|row| row.to != server));
        assert!(project.interface_ipv6(host, false).is_none());
    }
}
