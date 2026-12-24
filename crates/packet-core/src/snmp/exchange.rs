//! Single-object monitoring over simulated UDP. The small records are
//! internal to NetLab, deliberately not SNMP wire datagrams.

use super::{Object, OperStatus, Value, get};
use crate::{Endpoint, Host, UdpBinding, UdpReport, UdpSend, run_udp};
use netlab_topology::{NodeId, Profile, Project};
use std::num::NonZeroU16;

pub const SERVICE_PORT: NonZeroU16 = NonZeroU16::new(161).unwrap();
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(50_161).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    Endpoints,
    Network(crate::Error),
    UnexpectedDatagram,
    Agent(super::Problem),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Exchange<'a> {
    pub request: UdpReport,
    pub reply: Option<UdpReport>,
    pub value: Option<Value<'a>>,
}

fn host(project: &Project, node: NodeId, expected: Profile) -> Result<Host, ExchangeError> {
    if !project.node(node).is_some_and(|n| n.profile == expected) {
        return Err(ExchangeError::Endpoints);
    }
    let ip = project
        .host_ipv4(node, false)
        .ok_or(ExchangeError::Endpoints)?;
    Ok(Host {
        port: Endpoint { node, port: 0 },
        address: ip.address(),
        prefix: ip.prefix(),
    })
}

fn request_bytes(object: Object) -> [u8; 7] {
    let (kind, index) = match object {
        Object::SystemName => (1, 0),
        Object::InterfaceCount => (2, 0),
        Object::InterfaceAdmin(row) => (3, row.get()),
        Object::InterfaceOper(row) => (4, row.get()),
    };
    let [hi, lo] = index.to_be_bytes();
    [b'N', b'L', b'M', 1, kind, hi, lo]
}

fn reply_bytes(request: &[u8; 7], value: Value<'_>) -> Vec<u8> {
    let mut buffer = request.to_vec();
    match value {
        Value::Name(name) => {
            buffer.push(1);
            buffer.extend_from_slice(name.as_bytes());
        }
        Value::Count(count) => {
            buffer.push(2);
            buffer.extend_from_slice(
                &u32::try_from(count)
                    .expect("port manifest fits u32")
                    .to_be_bytes(),
            );
        }
        Value::AdminUp(up) => buffer.extend_from_slice(&[3, u8::from(up)]),
        Value::OperStatus(status) => buffer.extend_from_slice(&[
            4,
            match status {
                OperStatus::Up => 1,
                OperStatus::Down => 2,
                OperStatus::LowerLayerDown => 7,
            },
        ]),
        Value::NoSuchInstance => buffer.push(5),
    }
    buffer
}

/// No raw payloads or addresses are accepted from the caller. Both exact
/// endpoints are selected by in-project ID, and no host socket is opened.
pub fn query(
    project: &Project,
    client: NodeId,
    server: NodeId,
    object: Object,
) -> Result<Exchange<'_>, ExchangeError> {
    let client = host(project, client, Profile::Computer)?;
    let server = host(project, server, Profile::Server)?;
    if client.address == server.address {
        return Err(ExchangeError::Endpoints);
    }
    let hosts = [client, server];
    let client_socket = UdpBinding {
        host: client.port,
        port: CLIENT_PORT,
    };
    let listener = UdpBinding {
        host: server.port,
        port: SERVICE_PORT,
    };
    let sockets = [client_socket, listener];
    let listening = project
        .snmp_config(server.port.node, false)
        .is_some_and(|config| config.enabled);
    let bytes = request_bytes(object);
    let request = run_udp(
        project,
        &hosts,
        &sockets[..if listening { 2 } else { 1 }],
        UdpSend {
            from: client_socket,
            destination: server.address,
            port: SERVICE_PORT,
            data: &bytes,
        },
    )
    .map_err(ExchangeError::Network)?;
    let Some(received) = &request.received else {
        return Ok(Exchange {
            request,
            reply: None,
            value: None,
        });
    };
    if !listening
        || received.to != listener
        || received.from != (client.address, CLIENT_PORT)
        || received.data != bytes
    {
        return Err(ExchangeError::UnexpectedDatagram);
    }
    let value = get(project, server.port.node, object).map_err(ExchangeError::Agent)?;
    let bytes = reply_bytes(&bytes, value);
    let reply = run_udp(
        project,
        &hosts,
        &sockets,
        UdpSend {
            from: listener,
            destination: client.address,
            port: CLIENT_PORT,
            data: &bytes,
        },
    )
    .map_err(ExchangeError::Network)?;
    if reply.received.as_ref().is_some_and(|received| {
        received.to != client_socket
            || received.from != (server.address, SERVICE_PORT)
            || received.data != bytes
    }) {
        return Err(ExchangeError::UnexpectedDatagram);
    }
    let value = reply.received.is_some().then_some(value);
    Ok(Exchange {
        request,
        reply: Some(reply),
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};
    use netlab_topology::{Applied, Command, HostIpv4, Position, snmp::Config};

    fn lab(enabled: bool, gateway: bool) -> (Project, NodeId, NodeId) {
        let mut project = Project::default();
        let mut add = |profile, name: &str, x| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x, y: 180 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "Workstation", 145);
        let router = add(Profile::Router, "Transit", 390);
        let server = add(Profile::Server, "Сервер", 635);
        for (port, hop, address, next_hop) in [
            (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
            (
                server,
                Endpoint { port: 1, ..router },
                [198, 51, 100, 30],
                [198, 51, 100, 1],
            ),
        ] {
            let next_hop = next_hop.into();
            project
                .apply(Command::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address.into(), 24).ok())
                .unwrap();
            project
                .set_running_host_gateway(
                    port.node,
                    (port != server || gateway).then_some(next_hop),
                )
                .unwrap();
            project
                .set_running_interface_ipv4(hop, HostIpv4::new(next_hop, 24).ok())
                .unwrap();
        }
        project
            .set_running_snmp_config(server.node, Some(Config { enabled }))
            .unwrap();
        (project, pc.node, server.node)
    }

    #[test]
    fn routed_query_returns_only_after_both_datagrams() {
        let (project, pc, server) = lab(true, true);
        let before = project.clone();
        let result = query(&project, pc, server, Object::SystemName).unwrap();
        let request = result.request.received.as_ref().unwrap();
        let reply = result.reply.unwrap().received.unwrap();
        assert_eq!(request.to.host.node, server);
        assert_eq!(request.to.port, SERVICE_PORT);
        assert_eq!(reply.from.1, SERVICE_PORT);
        assert_eq!(reply.to.host.node, pc);
        assert_eq!(&reply.data[8..], "Сервер".as_bytes());
        assert_eq!(result.value, Some(Value::Name("Сервер")));
        let missing = query(&project, pc, server, Object::InterfaceOper(NonZeroU16::MAX)).unwrap();
        assert_eq!(missing.value, Some(Value::NoSuchInstance));
        assert_eq!(project, before);
        assert_eq!(
            query(&project, server, pc, Object::SystemName),
            Err(ExchangeError::Endpoints)
        );
    }

    #[test]
    fn no_listener_and_no_reverse_route_have_distinct_evidence() {
        let (mut project, pc, server) = lab(false, true);
        let disabled = query(&project, pc, server, Object::SystemName).unwrap();
        assert!(
            disabled.request.received.is_none()
                && disabled.reply.is_none()
                && disabled.value.is_none()
        );
        let disabled_request = disabled.request;
        assert!(disabled_request.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
        project.set_running_snmp_config(server, None).unwrap();
        let absent = query(&project, pc, server, Object::SystemName).unwrap();
        assert_eq!(absent.request, disabled_request);
        assert!(absent.reply.is_none() && absent.value.is_none());
        let (project, pc, server) = lab(true, false);
        let no_return = query(&project, pc, server, Object::SystemName).unwrap();
        assert!(no_return.request.received.is_some() && no_return.value.is_none());
        let reply = no_return.reply.unwrap();
        assert!(reply.received.is_none());
        assert!(reply.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::OffSubnet,
                ..
            }
        )));
    }
}
