//! Virtual management transactions: TCP reaches the actual configured device; no host sockets.
use super::*;
use netlab_topology::management::{Config, Protocol as ManagementProtocol};

pub fn endpoint(id: svi::InterfaceId) -> Endpoint {
    Endpoint {
        node: id.switch,
        port: 0x8000 | u16::from(id.vlan),
    }
}
pub(crate) fn svi_id(at: Endpoint) -> Option<svi::InterfaceId> {
    (at.port & 0x8000 != 0)
        .then(|| VlanId::new(at.port & 0x7fff))
        .flatten()
        .map(|vlan| svi::InterfaceId {
            switch: at.node,
            vlan,
        })
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pub endpoint: Endpoint,
    pub address: Ipv4Addr,
}

pub fn targets(project: &Project, address: Ipv4Addr) -> Vec<Target> {
    let mut found = Vec::new();
    for (node, device) in project.nodes() {
        if project.powered(node) != Some(true) {
            continue;
        }
        if device.profile == Profile::Router {
            for (port, _) in device.ports().iter() {
                let at = Endpoint { node, port };
                if project
                    .interface_ipv4(at, false)
                    .is_some_and(|ip| ip.address() == address)
                {
                    found.push(Target {
                        endpoint: at,
                        address,
                    });
                }
            }
        }
        if let Some(config) = project.switch_interfaces(node, false) {
            for interface in config.interfaces() {
                if interface.ipv4.address() == address && interface.enabled {
                    found.push(Target {
                        endpoint: endpoint(svi::InterfaceId {
                            switch: node,
                            vlan: interface.vlan,
                        }),
                        address,
                    });
                }
            }
        }
    }
    found
}

pub fn policy(project: &Project, target: Target) -> Config {
    project
        .management(target.endpoint.node, false)
        .cloned()
        .unwrap_or_default()
}

pub fn exchange(
    project: &Project,
    client: NodeId,
    target: Target,
    protocol: ManagementProtocol,
) -> Result<tcp::Report, String> {
    if !targets(project, target.address).contains(&target)
        || !policy(project, target).remote_enabled(protocol)
    {
        return Err("Virtual management listener unavailable".into());
    }
    let hosts = project_hosts(project);
    let response = |_: &[u8]| b"NetLab management accepted".to_vec();
    let port = protocol.port();
    let from = tcp::Socket {
        host: host_port(client),
        port: std::num::NonZeroU16::new(49152).unwrap(),
    };
    tcp::exchange(
        project,
        &hosts,
        Some(tcp::Listener {
            socket: tcp::Socket {
                host: target.endpoint,
                port,
            },
            respond: &response,
        }),
        tcp::Send {
            from,
            destination: target.address,
            port,
            data: b"NetLab virtual session",
        },
    )
    .map_err(|err| format!("{err:?}"))
}
pub fn connect(
    project: &Project,
    client: NodeId,
    target: Target,
    protocol: ManagementProtocol,
    username: &str,
    password: &str,
) -> Result<u8, String> {
    let report = exchange(project, client, target, protocol)?;
    if !matches!(report.outcome, tcp::Outcome::Received(_)) {
        return Err(format!("Connection failed: {:?}", report.outcome));
    }
    policy(project, target)
        .authenticate_remote(protocol, username, password)
        .ok_or_else(|| "Access denied".into())
}
/// Resolve a management destination through the same virtual TCP/ARP path as
/// browser traffic. A matching address on a disconnected or separate VLAN
/// must neither make the address ambiguous nor choose the wrong credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectFailure {
    Network,
    Refused,
    Timeout,
    Authentication,
}

pub fn connect_address(
    project: &Project,
    client: NodeId,
    address: Ipv4Addr,
    protocol: ManagementProtocol,
    username: &str,
    password: &str,
) -> Result<(Target, u8), ConnectFailure> {
    let port = protocol.port();
    let listeners = targets(project, address)
        .into_iter()
        .filter(|target| policy(project, *target).remote_enabled(protocol))
        .map(|target| tcp::Socket {
            host: target.endpoint,
            port,
        })
        .collect();
    let delivered = std::cell::Cell::new(None);
    let response = |endpoint, _: &[u8]| {
        delivered.set(Some(endpoint));
        b"NetLab management accepted".to_vec()
    };
    let from = tcp::Socket {
        host: host_port(client),
        port: std::num::NonZeroU16::new(49152).unwrap(),
    };
    let report = tcp::exchange_listeners_on_network(
        project,
        &project_hosts(project),
        listeners,
        &response,
        tcp::Send {
            from,
            destination: address,
            port,
            data: b"NetLab virtual session",
        },
        LeaseNetwork::default(),
    )
    .map_err(|_| ConnectFailure::Network)?;
    match report.outcome {
        tcp::Outcome::Received(_) => {
            let target = Target {
                endpoint: delivered.get().ok_or(ConnectFailure::Network)?,
                address,
            };
            let privilege = policy(project, target)
                .authenticate_remote(protocol, username, password)
                .ok_or(ConnectFailure::Authentication)?;
            Ok((target, privilege))
        }
        tcp::Outcome::Refused => Err(ConnectFailure::Refused),
        tcp::Outcome::Failed(_) => Err(ConnectFailure::Timeout),
    }
}

impl Lab<'_> {
    pub(super) fn receive_management_tcp(&mut self, at: Endpoint, frame: Frame) -> bool {
        let Protocol::Tcp(header) = frame.kind else {
            return false;
        };
        let Probe::Tcp(flow) = &self.probe else {
            return false;
        };
        if !flow.has_listener(tcp::Socket {
            host: at,
            port: header.destination,
        }) {
            // A reachable management address with an inactive transport
            // rejects the SYN; an isolated duplicate address cannot answer
            // for the local device or turn a refusal into a successful login.
            if matches!(header.destination.get(), 22 | 23) && flow.expects_at(at, &frame) {
                self.receive_tcp(at, frame, header);
                return true;
            }
            return false;
        }
        let management_protocol = match header.destination.get() {
            22 => Some(ManagementProtocol::Ssh),
            23 => Some(ManagementProtocol::Telnet),
            _ => None,
        };
        let access_class = self.project.management(at.node, false).and_then(|cfg| {
            cfg.selected_vty(management_protocol?)
                .and_then(|(_, policy)| policy.access_class)
        });
        if let Some(name) = access_class.as_deref() {
            let packet = netlab_topology::acl::Packet {
                source: frame.source,
                destination: frame.target,
                transport: netlab_topology::acl::Transport::Tcp {
                    source: header.source,
                    destination: header.destination,
                },
            };
            let decision = self
                .project
                .acl(at.node, false)
                .and_then(|acl| acl.list(name))
                .map(|list| list.evaluate(packet));
            if !decision.is_some_and(|d| d.verdict == netlab_topology::acl::Verdict::Permit) {
                self.frame_drop(
                    at,
                    Drop::AclDenied {
                        direction: netlab_topology::acl::Direction::In,
                        rule: decision.and_then(|d| d.rule),
                    },
                );
                return true;
            }
        }
        self.receive_tcp(at, frame, header);
        true
    }

    pub(super) fn management_egress(
        &self,
        from: Endpoint,
        target: Ipv4Addr,
    ) -> Option<(routing::Lane, Ipv4Addr, Ipv4Addr, Mac)> {
        let mac = Mac::for_node(from.node).ok()?;
        if let Some(id) = svi_id(from) {
            if self.switch_interface_state(id) != Some(svi::State::Up) {
                return None;
            }
            let interface = self
                .project
                .switch_interfaces(id.switch, false)?
                .get(id.vlan)?;
            let net = interface.network()?;
            let next = if net.contains_host(target) {
                target
            } else {
                self.project
                    .management(id.switch, false)?
                    .gateway
                    .filter(|gateway| net.contains_host(*gateway))?
            };
            Some((
                routing::Lane::Switch(id),
                interface.ipv4.address(),
                next,
                mac,
            ))
        } else {
            let (lane, ip, next) = self.route_for(from.node, target)?;
            Some((lane, ip.address(), next, mac))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, HostIpv4, Medium, Position, acl,
        management::{Login, Secret, Transport, User},
    };
    fn add(project: &mut Project, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: format!("{profile:?}"),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        id
    }
    fn link(project: &mut Project, a: NodeId, b: NodeId) {
        project
            .apply(Command::Connect {
                a: Endpoint { node: a, port: 0 },
                b: Endpoint { node: b, port: 0 },
                cable: Some(Medium::Copper),
            })
            .unwrap();
    }
    fn policy_config() -> Config {
        let mut cfg = Config {
            transport: Transport::Both,
            domain: Some("example.lab".into()),
            ssh_keys: true,
            ..Config::default()
        };
        cfg.vty.login = Login::Local;
        cfg.users.insert(
            "admin".into(),
            User {
                privilege: 15,
                password: Secret::from_password("lab-test").unwrap(),
            },
        );
        cfg
    }
    #[test]
    fn management_address_uses_only_the_actual_reached_router() {
        let mut project = Project::default();
        let isolated = add(&mut project, Profile::Router);
        let pc = add(&mut project, Profile::Computer);
        let local = add(&mut project, Profile::Router);
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        project
            .set_running_host_ipv4(pc, HostIpv4::new(source, 24).ok())
            .unwrap();
        for router in [isolated, local] {
            let at = Endpoint {
                node: router,
                port: 0,
            };
            project
                .set_running_interface_ipv4(at, HostIpv4::new(dest, 24).ok())
                .unwrap();
            project.set_running_port(at, true).unwrap();
            project
                .set_running_management(router, policy_config())
                .unwrap();
        }
        link(&mut project, pc, local);
        let result = connect_address(
            &project,
            pc,
            dest,
            ManagementProtocol::Ssh,
            "admin",
            "lab-test",
        )
        .unwrap();
        assert_eq!(result.0.endpoint.node, local);
        assert_eq!(result.1, 15);
        assert_eq!(
            connect_address(
                &project,
                pc,
                dest,
                ManagementProtocol::Ssh,
                "admin",
                "wrong"
            ),
            Err(ConnectFailure::Authentication)
        );
        let mut disabled = policy_config();
        disabled.transport = Transport::Telnet;
        project.set_running_management(local, disabled).unwrap();
        assert_eq!(
            connect_address(
                &project,
                pc,
                dest,
                ManagementProtocol::Ssh,
                "admin",
                "lab-test"
            ),
            Err(ConnectFailure::Refused)
        );
        project
            .set_running_management(local, policy_config())
            .unwrap();
        project
            .set_running_port(
                Endpoint {
                    node: local,
                    port: 0,
                },
                false,
            )
            .unwrap();
        assert!(
            connect_address(
                &project,
                pc,
                dest,
                ManagementProtocol::Ssh,
                "admin",
                "lab-test"
            )
            .is_err()
        );
    }
    #[test]
    fn management_router_tcp_login_acl_and_disconnect() {
        let mut project = Project::default();
        let pc = add(&mut project, Profile::Computer);
        let router = add(&mut project, Profile::Router);
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let destination = Ipv4Addr::new(192, 0, 2, 1);
        let at = Endpoint {
            node: router,
            port: 0,
        };
        project
            .set_running_host_ipv4(pc, HostIpv4::new(source, 24).ok())
            .unwrap();
        project
            .set_running_interface_ipv4(at, HostIpv4::new(destination, 24).ok())
            .unwrap();
        project.set_running_port(at, true).unwrap();
        link(&mut project, pc, router);
        let mut config = policy_config();
        project
            .set_running_management(router, config.clone())
            .unwrap();
        let target = targets(&project, destination)[0];
        let good = |project: &Project| {
            connect(
                project,
                pc,
                target,
                ManagementProtocol::Ssh,
                "admin",
                "lab-test",
            )
        };
        assert_eq!(good(&project), Ok(15));
        assert!(
            connect(
                &project,
                pc,
                target,
                ManagementProtocol::Telnet,
                "admin",
                "wrong"
            )
            .is_err()
        );
        let mut acls = acl::Config::default();
        let mut standard = acl::List::new(acl::Kind::Standard);
        standard
            .append(acl::Rule {
                verdict: acl::Verdict::Permit,
                protocol: acl::Protocol::Ip,
                source: acl::Address::ANY,
                destination: acl::Address::ANY,
                source_port: acl::Port::Any,
                destination_port: acl::Port::Any,
            })
            .unwrap();
        acls.set_list("10".into(), standard).unwrap();
        project.set_running_acl(router, acls.clone()).unwrap();
        config.access_class = Some("10".into());
        project
            .set_running_management(router, config.clone())
            .unwrap();
        assert_eq!(good(&project), Ok(15));
        acls.set_list("10".into(), acl::List::new(acl::Kind::Standard))
            .unwrap();
        project.set_running_acl(router, acls).unwrap();
        assert!(good(&project).is_err());
        config.access_class = None;
        project.set_running_management(router, config).unwrap();
        project.set_running_port(at, false).unwrap();
        assert!(good(&project).is_err());
    }
    #[test]
    fn management_switch_svi_tcp() {
        let mut project = Project::default();
        let pc = add(&mut project, Profile::Computer);
        let sw = add(&mut project, Profile::Switch);
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let destination = Ipv4Addr::new(192, 0, 2, 1);
        project
            .set_running_host_ipv4(pc, HostIpv4::new(source, 24).ok())
            .unwrap();
        link(&mut project, pc, sw);
        project
            .set_running_switch_interfaces(
                sw,
                netlab_topology::svi::Config::try_from(vec![netlab_topology::svi::Interface {
                    vlan: VlanId::DEFAULT,
                    ipv4: HostIpv4::new(destination, 24).unwrap(),
                    enabled: true,
                }])
                .unwrap(),
            )
            .unwrap();
        project.set_running_management(sw, policy_config()).unwrap();
        let target = targets(&project, destination)[0];
        assert_eq!(
            connect(
                &project,
                pc,
                target,
                ManagementProtocol::Ssh,
                "admin",
                "lab-test"
            ),
            Ok(15)
        );
    }
    #[test]
    fn management_tcp_crosses_firewall_and_ingress_acl() {
        use netlab_topology::{firewall, routing};
        let mut project = Project::default();
        let pc = add(&mut project, Profile::Computer);
        let edge = add(&mut project, Profile::Router);
        let target_router = add(&mut project, Profile::Router);
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let uplink = Ipv4Addr::new(198, 51, 100, 1);
        let destination = Ipv4Addr::new(198, 51, 100, 2);
        let target_at = Endpoint {
            node: target_router,
            port: 0,
        };
        project
            .set_running_host_ipv4(pc, HostIpv4::new(source, 24).ok())
            .unwrap();
        project.set_running_host_gateway(pc, Some(gateway)).unwrap();
        for (at, address) in [
            (
                Endpoint {
                    node: edge,
                    port: 0,
                },
                gateway,
            ),
            (
                Endpoint {
                    node: edge,
                    port: 1,
                },
                uplink,
            ),
            (target_at, destination),
        ] {
            project
                .set_running_interface_ipv4(at, HostIpv4::new(address, 24).ok())
                .unwrap();
            project.set_running_port(at, true).unwrap();
        }
        link(&mut project, pc, edge);
        project
            .apply(Command::Connect {
                a: Endpoint {
                    node: edge,
                    port: 1,
                },
                b: target_at,
                cable: Some(Medium::Copper),
            })
            .unwrap();
        let mut routes = routing::Table::default();
        routes
            .put(routing::Static {
                destination: routing::Network::containing(source, 24).unwrap(),
                next_hop: uplink,
            })
            .unwrap();
        project
            .set_running_static_routes(target_router, routes)
            .unwrap();
        project
            .set_running_management(target_router, policy_config())
            .unwrap();
        let target = targets(&project, destination)[0];
        let good = |project: &Project| {
            connect(
                project,
                pc,
                target,
                ManagementProtocol::Ssh,
                "admin",
                "lab-test",
            )
        };
        assert_eq!(good(&project), Ok(15));
        let inside = firewall::Zone::try_from(1).unwrap();
        let outside = firewall::Zone::try_from(2).unwrap();
        let members = vec![
            firewall::Member {
                port: 0,
                zone: inside,
            },
            firewall::Member {
                port: 1,
                zone: outside,
            },
        ];
        project
            .set_running_firewall(
                edge,
                Some(firewall::Config::new(members.clone(), vec![]).unwrap()),
            )
            .unwrap();
        assert!(good(&project).is_err());
        let allow = firewall::Rule {
            from: inside,
            to: outside,
            protocol: firewall::Protocol::Tcp,
            action: firewall::Action::Inspect,
        };
        project
            .set_running_firewall(
                edge,
                Some(firewall::Config::new(members, vec![allow]).unwrap()),
            )
            .unwrap();
        assert_eq!(good(&project), Ok(15));
        let mut rules = acl::Config::default();
        rules
            .set_list("BLOCK".into(), acl::List::new(acl::Kind::Extended))
            .unwrap();
        rules.assign(0, acl::Direction::In, Some("BLOCK")).unwrap();
        project.set_running_acl(target_router, rules).unwrap();
        assert!(good(&project).is_err());
    }
}
