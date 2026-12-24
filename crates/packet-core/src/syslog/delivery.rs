use std::net::Ipv4Addr;
use std::num::NonZeroU16;

use netlab_topology::{NodeId, Profile, Project};

use super::{CodecError, Message, SERVER_PORT, decode};
use crate::{Tick, UdpBinding, UdpReport, UdpSend, project_hosts, run_udp};

const SERVER: NonZeroU16 = NonZeroU16::new(SERVER_PORT).unwrap();
const SENDER: NonZeroU16 = NonZeroU16::new(50_514).unwrap();

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Event {
    pub source: NodeId,
    pub source_ipv4: Ipv4Addr,
    pub facility: u8,
    pub severity: u8,
    pub host: String,
    pub app: String,
    pub id: String,
    pub text: String,
    /// Elapsed simulation ticks for this datagram, not a calendar timestamp.
    pub delivery_ticks: Tick,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    NotDelivered,
    Filtered { severity: u8, maximum: u8 },
    Accepted(Event),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Delivery {
    pub datagram: UdpReport,
    pub outcome: Outcome,
    collector: NodeId,
}

impl Delivery {
    pub fn collector(&self) -> NodeId {
        self.collector
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryError {
    Endpoints,
    Packet(CodecError),
    Network(crate::Error),
    UnexpectedDatagram,
}

/// Send one offline event from a configured PC or Server to another Server
/// in this project. UDP Syslog is one-way; no application ACK is simulated.
/// A collector can retain only the event decoded from the delivered datagram.
pub fn send(
    project: &Project,
    source: NodeId,
    server: NodeId,
    message: Message<'_>,
) -> Result<Delivery, DeliveryError> {
    if source == server
        || !project
            .node(source)
            .is_some_and(|node| matches!(node.profile, Profile::Computer | Profile::Server))
        || !project
            .node(server)
            .is_some_and(|node| node.profile == Profile::Server)
    {
        return Err(DeliveryError::Endpoints);
    }
    let hosts = project_hosts(project);
    let from = hosts
        .iter()
        .find(|h| h.port.node == source)
        .ok_or(DeliveryError::Endpoints)?;
    let to = hosts
        .iter()
        .find(|h| h.port.node == server)
        .ok_or(DeliveryError::Endpoints)?;
    let sender = UdpBinding {
        host: from.port,
        port: SENDER,
    };
    let listener = UdpBinding {
        host: to.port,
        port: SERVER,
    };
    let config = project
        .syslog_config(server, false)
        .filter(|config| config.enabled);
    let sockets = [sender, listener];
    let payload = message.encode().map_err(DeliveryError::Packet)?;
    let datagram = run_udp(
        project,
        &hosts,
        &sockets[..if config.is_some() { 2 } else { 1 }],
        UdpSend {
            from: sender,
            destination: to.address,
            port: SERVER,
            data: &payload,
        },
    )
    .map_err(DeliveryError::Network)?;
    let outcome = match &datagram.received {
        None => Outcome::NotDelivered,
        Some(rx) => {
            if rx.from != (from.address, SENDER) || rx.to != listener {
                return Err(DeliveryError::UnexpectedDatagram);
            }
            let config = config.ok_or(DeliveryError::UnexpectedDatagram)?;
            let msg = decode(&rx.data).map_err(DeliveryError::Packet)?;
            if config.accepts(msg.severity) {
                Outcome::Accepted(Event {
                    source,
                    source_ipv4: rx.from.0,
                    facility: msg.facility,
                    severity: msg.severity,
                    host: msg.host.into(),
                    app: msg.app.into(),
                    id: msg.id.into(),
                    text: msg.text.into(),
                    delivery_ticks: rx.time,
                })
            } else {
                Outcome::Filtered {
                    severity: msg.severity,
                    maximum: config.max_severity(),
                }
            }
        }
    };
    Ok(Delivery {
        datagram,
        outcome,
        collector: server,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};
    use netlab_topology::{Applied, Command, Endpoint, HostIpv4, Position, syslog::Config};

    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
    const SERVER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 30);
    const MESSAGE: Message<'static> = Message {
        facility: 16,
        severity: 4,
        host: "Workstation",
        app: "NetLab",
        id: "LAB",
        text: "Событие виртуального устройства",
    };

    fn lab() -> (Project, NodeId, NodeId) {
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
        let collector = add(Profile::Server, "Journal", 635);
        for (port, hop, host, gateway) in [
            (pc, router, SOURCE, Ipv4Addr::new(192, 0, 2, 1)),
            (
                collector,
                Endpoint { port: 1, ..router },
                SERVER,
                Ipv4Addr::new(198, 51, 100, 1),
            ),
        ] {
            project
                .apply(Command::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(host, 24).ok())
                .unwrap();
            project
                .set_running_interface_ipv4(hop, HostIpv4::new(gateway, 24).ok())
                .unwrap();
            if port == pc {
                project
                    .set_running_host_gateway(port.node, Some(gateway))
                    .unwrap();
            }
        }
        project
            .set_running_syslog_config(collector.node, Config::new(true, 4))
            .unwrap();
        (project, pc.node, collector.node)
    }

    #[test]
    fn one_way_routed_event_is_read_only_without_collector_gateway() {
        let (project, pc, collector) = lab();
        let unchanged = project.clone();
        let result = send(&project, pc, collector, MESSAGE).unwrap();
        let Outcome::Accepted(row) = &result.outcome else {
            panic!("no event: {result:?}")
        };
        let rx = result.datagram.received.as_ref().unwrap();
        assert_eq!(rx.to.host.node, collector);
        assert_eq!(rx.to.port.get(), SERVER_PORT);
        assert_eq!(rx.from.0, SOURCE);
        assert_eq!(row.source, pc);
        assert_eq!(row.source_ipv4, SOURCE);
        assert_eq!(row.severity, 4);
        assert_eq!(
            (row.host.as_str(), row.app.as_str(), row.id.as_str()),
            ("Workstation", "NetLab", "LAB")
        );
        assert_eq!(row.text, MESSAGE.text);
        assert_eq!(row.delivery_ticks, rx.time);
        assert!(row.delivery_ticks.0 > 0);
        assert_eq!(send(&project, pc, collector, MESSAGE).unwrap(), result);
        assert_eq!(project, unchanged);
    }

    #[test]
    fn severity_filter_applies_only_after_delivery() {
        let (project, pc, collector) = lab();
        let less_urgent = Message {
            severity: 5,
            ..MESSAGE
        };
        let result = send(&project, pc, collector, less_urgent).unwrap();
        assert!(result.datagram.received.is_some());
        assert_eq!(
            result.outcome,
            Outcome::Filtered {
                severity: 5,
                maximum: 4
            }
        );
    }

    #[test]
    fn off_absent_and_missing_route_do_not_deliver() {
        let (mut project, pc, collector) = lab();
        for config in [Config::new(false, 7), None] {
            project
                .set_running_syslog_config(collector, config)
                .unwrap();
            let result = send(&project, pc, collector, MESSAGE).unwrap();
            assert!(result.datagram.received.is_none());
            assert_eq!(result.outcome, Outcome::NotDelivered);
            assert!(result.datagram.trace.iter().any(|entry| matches!(
                entry.action,
                Action::Dropped {
                    reason: Drop::UdpPortUnbound,
                    ..
                }
            )));
        }
        project
            .set_running_syslog_config(collector, Config::new(true, 7))
            .unwrap();
        project.set_running_host_gateway(pc, None).unwrap();
        let result = send(&project, pc, collector, MESSAGE).unwrap();
        assert!(result.datagram.received.is_none());
        assert_eq!(result.outcome, Outcome::NotDelivered);
        assert!(!result.datagram.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
    }

    #[test]
    fn refuses_self_non_collector_unaddressed_and_malformed_sends() {
        let (mut project, pc, collector) = lab();
        for (source, target) in [(pc, pc), (collector, pc), (collector, collector)] {
            assert_eq!(
                send(&project, source, target, MESSAGE),
                Err(DeliveryError::Endpoints)
            );
        }
        let bad = Message {
            text: "line\nbreak",
            ..MESSAGE
        };
        assert_eq!(
            send(&project, pc, collector, bad),
            Err(DeliveryError::Packet(CodecError::Body))
        );
        project.set_running_host_ipv4(pc, None).unwrap();
        assert_eq!(
            send(&project, pc, collector, MESSAGE),
            Err(DeliveryError::Endpoints)
        );
    }
}
