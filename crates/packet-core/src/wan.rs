//! Explicit flow boundary: real host I/O belongs to an adapter supplied by the
//! desktop. The packet engine itself still owns all virtual ARP/TCP, routing,
//! ACL, NAT and the return path. No OS sockets are opened in this crate.
use crate::{Endpoint, Error, Profile, Project, project_hosts, tcp};
use netlab_topology::{HostIpv4, LinkState, Medium, NodeId};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Boundary {
    pub gateway: Endpoint,
    pub router: Endpoint,
    pub gateway_ip: HostIpv4,
    pub router_ip: HostIpv4,
}

/// A nominated Server Ethernet port represents the offline WAN boundary. It
/// must have its own IPv4, a direct link to a configured router WAN interface,
/// and a default gateway back to that interface (for non-NAT return traffic).
/// It is never enabled as a socket gateway by project configuration alone.
pub fn boundary(project: &Project, node: NodeId) -> Option<Boundary> {
    let gateway = Endpoint { node, port: 0 };
    if project.node(node)?.profile != Profile::Server
        || project.link_state(gateway) != Some(LinkState::Up)
    {
        return None;
    }
    let (_, link) = project.link_at(gateway)?;
    if link.medium != Medium::Copper {
        return None;
    }
    let router = link.ends.into_iter().find(|&end| end != gateway)?;
    if project.node(router.node)?.profile != Profile::Router {
        return None;
    }
    let gateway_ip = project.host_ipv4(node, false)?;
    let router_ip = project.interface_ipv4(router, false)?;
    if !crate::same_network(
        gateway_ip.address(),
        router_ip.address(),
        gateway_ip.prefix(),
    ) || gateway_ip.prefix() != router_ip.prefix()
        || gateway_ip.address() == router_ip.address()
        || project.host_gateway(node, false) != Some(router_ip.address())
    {
        return None;
    }
    Some(Boundary {
        gateway,
        router,
        gateway_ip,
        router_ip,
    })
}

/// True for a deliberately conservative, ordinary globally-routable IPv4
/// destination. Local/special-use allocations are denied at both layers.
pub fn public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}

/// Complete one bounded virtual TCP transaction. The adapter is called exactly
/// when the actual request reaches the nominated boundary after a successful
/// virtual handshake. Its returned bytes traverse the same virtual NAT/ACL
/// state on the way back. Never use this as an unchecked host I/O entrypoint:
/// the application must first enforce session consent and verify the actual
/// host route/destination independently.
pub fn exchange(
    project: &Project,
    gateway: NodeId,
    send: tcp::Send<'_>,
    respond: &tcp::ExternalResponder<'_>,
) -> Result<tcp::Report, Error> {
    exchange_mode(project, gateway, send, respond, false)
}

/// GET-only adapter may return bounded multiple TCP segments. The callback
/// still runs only after the actual simulated request reaches the boundary;
/// the response/ACK sequence traverses virtual routing, NAT and ACLs.
pub fn exchange_streamed(
    project: &Project,
    gateway: NodeId,
    send: tcp::Send<'_>,
    respond: &tcp::ExternalResponder<'_>,
) -> Result<tcp::Report, Error> {
    if !matches!(send.port.get(), 80 | 443) {
        return Err(Error::InvalidDestination);
    }
    exchange_mode(project, gateway, send, respond, true)
}

fn exchange_mode(
    project: &Project,
    gateway: NodeId,
    send: tcp::Send<'_>,
    respond: &tcp::ExternalResponder<'_>,
    stream: bool,
) -> Result<tcp::Report, Error> {
    let boundary = boundary(project, gateway).ok_or(Error::InvalidBinding)?;
    let hosts = project_hosts(project);
    if send.from.host.node == gateway
        || !public_ipv4(send.destination)
        || !matches!(send.port.get(), 53 | 80 | 443)
        || hosts.iter().any(|host| host.address == send.destination)
        || project.nodes().any(|(node, device)| {
            device.ports().iter().any(|(port, _)| {
                project
                    .interface_ipv4(Endpoint { node, port }, false)
                    .is_some_and(|ip| ip.address() == send.destination)
            })
        })
    {
        return Err(Error::InvalidDestination);
    }
    tcp::external_exchange(
        project,
        &hosts,
        tcp::ExternalListener {
            gateway: boundary.gateway,
            respond,
            stream,
        },
        send,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position, nat,
        routing::{Network, Static, Table},
    };
    use std::{cell::Cell, num::NonZeroU16};
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Own disposable topology: client -> router inside/NAT -> WAN boundary.
    pub(crate) fn fixture() -> (Project, [NodeId; 3]) {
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
                unreachable!()
            };
            node
        };
        let ids = [
            add(Profile::Computer, "PC"),
            add(Profile::Router, "NAT router"),
            add(Profile::Server, "Internet boundary"),
        ];
        let [client, router, gateway] = ids;
        let end = |node, port| Endpoint { node, port };
        for (a, b) in [
            (end(client, 0), end(router, 0)),
            (end(router, 1), end(gateway, 0)),
        ] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        for (node, address, next) in [
            (client, "10.0.0.10", "10.0.0.1"),
            (gateway, "192.0.2.2", "192.0.2.1"),
        ] {
            project
                .set_running_host_ipv4(node, Some(HostIpv4::new(ip(address), 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(node, Some(ip(next)))
                .unwrap();
        }
        for (port, address) in [(0, "10.0.0.1"), (1, "192.0.2.1")] {
            project
                .set_running_interface_ipv4(
                    end(router, port),
                    Some(HostIpv4::new(ip(address), 24).unwrap()),
                )
                .unwrap();
        }
        let mut table = Table::default();
        table
            .put(Static {
                destination: Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap(),
                next_hop: ip("192.0.2.2"),
            })
            .unwrap();
        project.set_running_static_routes(router, table).unwrap();
        let policy = nat::Config::new(
            vec![0],
            vec![1],
            vec![],
            Some(nat::Dynamic::Pat {
                source: Network::new(ip("10.0.0.0"), 24).unwrap(),
                address: ip("203.0.113.42"),
                first_port: NonZeroU16::new(40000).unwrap(),
                last_port: NonZeroU16::new(40050).unwrap(),
            }),
        )
        .unwrap();
        project.set_running_nat(router, Some(policy)).unwrap();
        (project, ids)
    }

    #[test]
    fn external_callback_needs_real_router_route_and_return_nat() {
        let (mut project, [client, router, gateway]) = fixture();
        let request = |address| tcp::Send {
            from: tcp::Socket {
                host: Endpoint {
                    node: client,
                    port: 0,
                },
                port: NonZeroU16::new(53001).unwrap(),
            },
            destination: ip(address),
            port: NonZeroU16::new(80).unwrap(),
            data: b"bounded request",
        };
        let calls = Cell::new(0);
        let reply = |data: &[u8]| {
            assert_eq!(data, b"bounded request");
            calls.set(calls.get() + 1);
            Ok(b"actual adapter result".to_vec())
        };
        let report = exchange(&project, gateway, request("8.8.8.8"), &reply).unwrap();
        assert_eq!(
            report.outcome,
            tcp::Outcome::Received(b"actual adapter result".to_vec())
        );
        assert_eq!(calls.get(), 1);
        assert!(
            report
                .nat_hits
                .get(&router)
                .is_some_and(|c| c.outbound > 0 && c.inbound > 0)
        );
        assert!(exchange(&project, gateway, request("127.0.0.1"), &reply).is_err());
        assert_eq!(calls.get(), 1);
        project
            .set_running_static_routes(router, Table::default())
            .unwrap();
        let report = exchange(&project, gateway, request("8.8.8.8"), &reply).unwrap();
        assert!(matches!(report.outcome, tcp::Outcome::Failed(_)));
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn explicit_tcp_443_boundary_uses_packet_engine_without_host_tls() {
        let (project, [client, router, gateway]) = fixture();
        let report = exchange(
            &project,
            gateway,
            tcp::Send {
                from: tcp::Socket {
                    host: Endpoint {
                        node: client,
                        port: 0,
                    },
                    port: NonZeroU16::new(53001).unwrap(),
                },
                destination: ip("8.8.8.8"),
                port: NonZeroU16::new(443).unwrap(),
                data: b"TLS proxy request",
            },
            &|bytes| {
                assert_eq!(bytes, b"TLS proxy request");
                Ok(b"test-only decrypted response".to_vec())
            },
        )
        .unwrap();
        assert_eq!(
            report.outcome,
            tcp::Outcome::Received(b"test-only decrypted response".to_vec())
        );
        assert!(
            report
                .nat_hits
                .get(&router)
                .is_some_and(|c| c.outbound > 0 && c.inbound > 0)
        );
    }

    #[test]
    fn streamed_real_page_uses_segmented_virtual_tcp_and_keeps_boundary_policy() {
        let (mut project, [client, router, gateway]) = fixture();
        let data = (0..16_384).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let request = |destination: &str, port| tcp::Send {
            from: tcp::Socket {
                host: Endpoint {
                    node: client,
                    port: 0,
                },
                port: NonZeroU16::new(53001).unwrap(),
            },
            destination: ip(destination),
            port: NonZeroU16::new(port).unwrap(),
            data: b"GET /index.css HTTP/1.1",
        };
        let calls = Cell::new(0);
        let reply = |request: &[u8]| {
            assert_eq!(request, b"GET /index.css HTTP/1.1");
            calls.set(calls.get() + 1);
            Ok(data.clone())
        };
        let report = exchange_streamed(&project, gateway, request("8.8.8.8", 443), &reply).unwrap();
        assert_eq!(report.outcome, tcp::Outcome::Received(data.clone()));
        let received: Vec<_> = report
            .trace
            .iter()
            .filter_map(|row| match row.action {
                crate::Action::TcpAccepted { at, bytes, .. } if at.node == client && bytes > 0 => {
                    Some(bytes)
                }
                _ => None,
            })
            .collect();
        assert!(received.len() > 5);
        assert!(received.iter().all(|&bytes| bytes <= tcp::MAX_PAYLOAD));
        assert_eq!(received.iter().sum::<usize>(), data.len());
        assert!(
            report
                .nat_hits
                .get(&router)
                .is_some_and(|c| c.outbound > 0 && c.inbound > 0)
        );
        assert_eq!(calls.get(), 1);
        for blocked in ["127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1"] {
            assert!(exchange_streamed(&project, gateway, request(blocked, 443), &reply).is_err());
        }
        assert!(exchange_streamed(&project, gateway, request("8.8.8.8", 22), &reply).is_err());
        assert_eq!(calls.get(), 1);
        project
            .set_running_static_routes(router, Table::default())
            .unwrap();
        let failed = exchange_streamed(&project, gateway, request("8.8.8.8", 443), &reply).unwrap();
        assert!(matches!(failed.outcome, tcp::Outcome::Failed(_)));
        assert_eq!(
            calls.get(),
            1,
            "disconnected path must not invoke host callback"
        );
    }

    #[test]
    fn public_policy_denies_special_addresses() {
        for blocked in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.1.2",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.1.1",
            "192.0.2.5",
            "198.18.1.2",
            "198.51.100.3",
            "203.0.113.8",
            "224.1.2.3",
            "255.255.255.255",
        ] {
            assert!(!public_ipv4(ip(blocked)), "{blocked}");
        }
        assert!(public_ipv4(ip("8.8.8.8")));
    }
}
