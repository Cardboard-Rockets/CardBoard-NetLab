//! A single offline NTP sample. The two legs use the virtual IPv4 UDP
//! scheduler, and their observed delivery times form a local timeline.

use super::{Error, PORT, Reply, Request, Sample, Stamp};
use crate::{Datagram, Host, Tick, UdpBinding, UdpReport, UdpSend, run_udp};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::{Profile, Project, ntp::MAX_OFFSET_MS};
use std::num::NonZeroU16;

const SERVICE_PORT: NonZeroU16 = NonZeroU16::new(PORT).unwrap();
const VIRTUAL_EPOCH_SECONDS: i128 = 3_900_000_000;
const MICROS_PER_SECOND: i128 = 1_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query {
    pub client: UdpBinding,
    pub server: Host,
    pub start: Tick,
    pub client_offset_ms: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExchangeError {
    Endpoints,
    Clock,
    Packet(Error),
    Network(crate::Error),
    UnexpectedDatagram,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Exchange {
    pub request: UdpReport,
    /// Absent if the request never reached a listening virtual server.
    pub reply: Option<UdpReport>,
    pub sample: Option<Sample>,
}

fn stamp_at(tick: Tick, offset_ms: i32) -> Result<Stamp, ExchangeError> {
    let micros = VIRTUAL_EPOCH_SECONDS * MICROS_PER_SECOND
        + i128::from(tick.0) * i128::from(MICROS_PER_TICK)
        + i128::from(offset_ms) * 1_000;
    let bits = (micros << 32).div_euclid(MICROS_PER_SECOND);
    u64::try_from(bits)
        .ok()
        .and_then(Stamp::from_bits)
        .ok_or(ExchangeError::Clock)
}

fn advance(tick: Tick, elapsed: Tick) -> Result<Tick, ExchangeError> {
    tick.0
        .checked_add(elapsed.0)
        .map(Tick)
        .ok_or(ExchangeError::Clock)
}

fn matches_endpoints(
    rx: &Datagram,
    from: (std::net::Ipv4Addr, NonZeroU16),
    to: UdpBinding,
) -> bool {
    rx.from == from && rx.to == to
}

/// Query only project devices. This never opens a host socket or reads,
/// changes, or synchronizes the Mac clock. Each datagram begins with its
/// own cold neighbor cache; return propagation is measured separately.
pub fn query(project: &Project, hosts: &[Host], query: Query) -> Result<Exchange, ExchangeError> {
    let Query {
        client,
        server,
        start,
        client_offset_ms,
    } = query;
    let client_host = hosts
        .iter()
        .find(|h| h.port == client.host)
        .ok_or(ExchangeError::Endpoints)?;
    if client.host == server.port
        || client.port == SERVICE_PORT
        || !hosts.contains(&server)
        || !project
            .node(server.port.node)
            .is_some_and(|node| node.profile == Profile::Server)
    {
        return Err(ExchangeError::Endpoints);
    }
    if !(-MAX_OFFSET_MS..=MAX_OFFSET_MS).contains(&client_offset_ms) {
        return Err(ExchangeError::Clock);
    }

    let listener = UdpBinding {
        host: server.port,
        port: SERVICE_PORT,
    };
    let config = project
        .ntp_config(server.port.node, false)
        .filter(|config| config.enabled);
    let request = Request {
        sent: stamp_at(start, client_offset_ms)?,
    };
    let sockets = [client, listener];
    let request_leg = run_udp(
        project,
        hosts,
        &sockets[..if config.is_some() { 2 } else { 1 }],
        UdpSend {
            from: client,
            destination: server.address,
            port: SERVICE_PORT,
            data: &request.encode(),
        },
    )
    .map_err(ExchangeError::Network)?;
    let Some(inbound) = &request_leg.received else {
        return Ok(Exchange {
            request: request_leg,
            reply: None,
            sample: None,
        });
    };
    let config = config.ok_or(ExchangeError::UnexpectedDatagram)?;
    if !matches_endpoints(inbound, (client_host.address, client.port), listener) {
        return Err(ExchangeError::UnexpectedDatagram);
    }
    let incoming = Request::decode(&inbound.data).map_err(ExchangeError::Packet)?;
    let receipt = advance(start, inbound.time)?;
    let server_clock = stamp_at(receipt, config.offset_ms())?;
    // The local virtual server answers without additional processing delay.
    let response = Reply {
        origin: incoming.sent,
        received: server_clock,
        sent: server_clock,
    };
    let bytes = response.encode().map_err(ExchangeError::Packet)?;
    let response_leg = run_udp(
        project,
        hosts,
        &sockets,
        UdpSend {
            from: listener,
            destination: client_host.address,
            port: client.port,
            data: &bytes,
        },
    )
    .map_err(ExchangeError::Network)?;
    let sample = response_leg
        .received
        .as_ref()
        .map(|inbound| {
            if !matches_endpoints(inbound, (server.address, SERVICE_PORT), client) {
                return Err(ExchangeError::UnexpectedDatagram);
            }
            let response = Reply::decode(&inbound.data).map_err(ExchangeError::Packet)?;
            let arrival = advance(receipt, inbound.time)?;
            response
                .sample(request, stamp_at(arrival, client_offset_ms)?)
                .map_err(ExchangeError::Packet)
        })
        .transpose()?;
    Ok(Exchange {
        request: request_leg,
        reply: Some(response_leg),
        sample,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Drop};
    use netlab_topology::{Applied, Command, Endpoint, HostIpv4, Position, ntp::Config};

    fn lab(enabled: bool, gateway: bool) -> (Project, [Host; 2], Query) {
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
        let server = add(Profile::Server, "Clock", 635);
        let outside = Endpoint { port: 1, ..router };
        let fixtures = [
            (pc, router, [192, 0, 2, 20], [192, 0, 2, 1]),
            (server, outside, [198, 51, 100, 30], [198, 51, 100, 1]),
        ];
        let hosts = fixtures.map(|(port, hop, address, next_hop)| {
            let address = address.into();
            let next_hop = next_hop.into();
            project
                .apply(Command::Connect {
                    a: port,
                    b: hop,
                    cable: None,
                })
                .unwrap();
            project
                .set_running_host_ipv4(port.node, HostIpv4::new(address, 24).ok())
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
            Host {
                port,
                address,
                prefix: 24,
            }
        });
        project
            .set_running_ntp_config(server.node, Config::new(enabled, -750))
            .unwrap();
        let config = Query {
            client: UdpBinding {
                host: pc,
                port: NonZeroU16::new(50_001).unwrap(),
            },
            server: hosts[1],
            start: Tick(12_000),
            client_offset_ms: 500,
        };
        (project, hosts, config)
    }

    #[test]
    fn routed_exchange_uses_both_delivered_packets_and_virtual_offsets() {
        let (project, hosts, config) = lab(true, true);
        let unchanged = project.clone();
        let result = query(&project, &hosts, config).unwrap();
        let first = result.request.received.as_ref().unwrap();
        let last = result.reply.as_ref().unwrap().received.as_ref().unwrap();
        assert_eq!(first.to.host, hosts[1].port);
        assert_eq!(first.to.port, SERVICE_PORT);
        assert_eq!(last.from, (hosts[1].address, SERVICE_PORT));
        assert_eq!(last.to, config.client);
        let req = Request::decode(&first.data).unwrap();
        let reply = Reply::decode(&last.data).unwrap();
        assert_eq!(reply.origin, req.sent);
        assert_eq!(reply.received, reply.sent);
        let sample = result.sample.unwrap();
        let scale = 1_i128 << 32;
        let forward_us = i128::from(first.time.0) * i128::from(MICROS_PER_TICK);
        let reverse_us = i128::from(last.time.0) * i128::from(MICROS_PER_TICK);
        assert!(forward_us > 0 && reverse_us > 0);
        let delay = (forward_us + reverse_us) * scale / MICROS_PER_SECOND;
        let offset = (-1_250_000 + (forward_us - reverse_us) / 2) * scale / MICROS_PER_SECOND;
        assert!((i128::from(sample.delay_units) - delay).abs() <= 1);
        assert!((sample.offset_units - offset).abs() <= 1);
        assert_eq!(query(&project, &hosts, config).unwrap(), result);
        assert_eq!(project, unchanged);
    }

    #[test]
    fn disabled_and_absent_listener_have_no_reply_but_missing_gateway_loses_return_only() {
        let (mut project, hosts, config) = lab(false, true);
        let disabled = query(&project, &hosts, config).unwrap();
        assert!(disabled.request.received.is_none());
        assert!(disabled.reply.is_none());
        assert!(disabled.sample.is_none());
        assert!(disabled.request.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UdpPortUnbound,
                ..
            }
        )));
        project
            .set_running_ntp_config(hosts[1].port.node, None)
            .unwrap();
        assert_eq!(query(&project, &hosts, config).unwrap(), disabled);
        let (project, hosts, config) = lab(true, false);
        let blocked = query(&project, &hosts, config).unwrap();
        assert!(blocked.request.received.is_some());
        let reply = blocked.reply.unwrap();
        assert!(reply.received.is_none());
        assert!(blocked.sample.is_none());
        assert!(reply.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::OffSubnet,
                ..
            }
        )));
    }

    #[test]
    fn clock_rejects_out_of_era_and_handles_different_observed_leg_times() {
        let (project, hosts, config) = lab(true, true);
        assert_eq!(
            query(
                &project,
                &hosts,
                Query {
                    start: Tick(u64::MAX),
                    ..config
                }
            ),
            Err(ExchangeError::Clock)
        );
        assert_eq!(
            query(
                &project,
                &hosts,
                Query {
                    client_offset_ms: i32::MIN,
                    ..config
                }
            ),
            Err(ExchangeError::Clock)
        );
        let send = Tick(80);
        // 10 forward ticks, 30 return ticks with no server processing.
        let received = advance(send, Tick(10)).unwrap();
        let arrival = advance(received, Tick(30)).unwrap();
        let request = Request {
            sent: stamp_at(send, 0).unwrap(),
        };
        let server = stamp_at(received, 4).unwrap();
        let reply = Reply {
            origin: request.sent,
            received: server,
            sent: server,
        };
        let sample = reply
            .sample(request, stamp_at(arrival, 0).unwrap())
            .unwrap();
        assert!((sample.offset_units - ((3_i128 << 32) / 1_000)).abs() <= 1);
        assert!((i128::from(sample.delay_units) - ((4_i128 << 32) / 1_000)).abs() <= 1);
    }
}
