//! Connected only to NetLab's virtual UDP scheduler. Each datagram has its
//! own bounded probe trace; reports keep only one compact observation per leg.
use super::{BLOCK_BYTES, Error, ErrorCode, FileName, Message};
use crate::{Action, Drop, Host, Tick, UdpBinding, UdpSend, run_udp};
use netlab_topology::{Profile, Project};
use std::num::NonZeroU16;

use netlab_topology::tftp::FileError;
const MAX_HOSTS: usize = 64;
const SERVICE_PORT: NonZeroU16 = NonZeroU16::new(69).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    pub client: UdpBinding,
    pub server: Host,
    pub transfer_port: NonZeroU16,
    pub name: FileName<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Read,
    Write,
    Data(u16),
    Ack(u16),
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flight {
    pub phase: Phase,
    pub from: UdpBinding,
    pub to: UdpBinding,
    pub body_bytes: usize,
    /// Relative to this datagram's probe, not the transfer's wall clock.
    pub received_after: Option<Tick>,
    pub drop: Option<Drop>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Received(Vec<u8>),
    Stored(usize),
    Denied(ErrorCode),
    TimedOut(Phase),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub outcome: Outcome,
    pub flights: Vec<Flight>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferError {
    InvalidEndpoints,
    TooManyHosts,
    Packet(Error),
    Network(crate::Error),
    UnexpectedPacket,
    Storage(FileError),
    ProjectStorage,
}

struct Flow<'a> {
    project: &'a Project,
    hosts: &'a [Host],
    client_host: Host,
    client: UdpBinding,
    server_host: Host,
    listener: UdpBinding,
    transfer: UdpBinding,
    flights: Vec<Flight>,
}

impl Flow<'_> {
    fn send<'msg>(
        &mut self,
        phase: Phase,
        message: Message<'msg>,
        from: UdpBinding,
        to: UdpBinding,
        enabled: bool,
    ) -> Result<Option<Vec<u8>>, TransferError> {
        let address = |socket: UdpBinding| {
            if socket.host == self.client.host {
                self.client_host.address
            } else {
                self.server_host.address
            }
        };
        let data = message.encode().map_err(TransferError::Packet)?;
        let bindings = [from, to];
        let report = run_udp(
            self.project,
            self.hosts,
            &bindings[..if enabled { 2 } else { 1 }],
            UdpSend {
                from,
                destination: address(to),
                port: to.port,
                data: &data,
            },
        )
        .map_err(TransferError::Network)?;
        let received_after = match &report.received {
            Some(rx)
                if rx.to == to
                    && rx.from == (address(from), from.port)
                    && Message::decode(&rx.data).ok() == Some(message) =>
            {
                Some(rx.time)
            }
            Some(_) => return Err(TransferError::UnexpectedPacket),
            None => None,
        };
        let drop = if received_after.is_some() {
            None
        } else {
            let reasons = || {
                report
                    .trace
                    .iter()
                    .rev()
                    .filter_map(|entry| match entry.action {
                        Action::Dropped { reason, .. } => Some(reason),
                        _ => None,
                    })
            };
            reasons()
                .find(|reason| !matches!(reason, Drop::NoUdpDelivery | Drop::NoArpReply))
                .or_else(|| reasons().find(|reason| *reason != Drop::NoUdpDelivery))
        };
        self.flights.push(Flight {
            phase,
            from,
            to,
            body_bytes: data.len(),
            received_after,
            drop,
        });
        Ok(report.received.map(|rx| rx.data))
    }

    fn reject(mut self, code: ErrorCode, notice: &str) -> Result<Report, TransferError> {
        let delivered = self.send(
            Phase::Error,
            Message::Error { code, notice },
            self.transfer,
            self.client,
            true,
        )?;
        Ok(self.result(if delivered.is_some() {
            Outcome::Denied(code)
        } else {
            Outcome::TimedOut(Phase::Error)
        }))
    }

    fn result(self, outcome: Outcome) -> Report {
        Report {
            outcome,
            flights: self.flights,
        }
    }
}

/// A single, synchronous download over a frozen offline topology. A disabled
/// service has no listening port. No retries, concurrent sessions or host files.
pub fn download(
    project: &Project,
    hosts: &[Host],
    request: Request<'_>,
) -> Result<Report, TransferError> {
    let mut flow = prepare(project, hosts, request)?;
    let Request {
        client,
        name,
        server,
        ..
    } = request;
    let service = project
        .tftp_config(server.port.node, false)
        .filter(|config| config.enabled);
    if flow
        .send(
            Phase::Read,
            Message::Read(name),
            client,
            flow.listener,
            service.is_some(),
        )?
        .is_none()
    {
        return Ok(flow.result(Outcome::TimedOut(Phase::Read)));
    }
    let Some(source) = service.and_then(|config| config.files.get(name)) else {
        return flow.reject(ErrorCode::NotFound, "File not found");
    };
    let from = flow.transfer;
    let outcome = match blocks(&mut flow, source, from, client)? {
        Ok(bytes) => Outcome::Received(bytes),
        Err(phase) => Outcome::TimedOut(phase),
    };
    Ok(flow.result(outcome))
}

/// A virtual server only accepts new files when writes have been explicitly
/// enabled. A transfer that does not reach the final ACK leaves storage intact.
pub fn upload(
    project: &mut Project,
    hosts: &[Host],
    request: Request<'_>,
    source: &[u8],
) -> Result<Report, TransferError> {
    let mut flow = prepare(project, hosts, request)?;
    let Request {
        client,
        name,
        server,
        ..
    } = request;
    let service = project
        .tftp_config(server.port.node, false)
        .filter(|config| config.enabled);
    if flow
        .send(
            Phase::Write,
            Message::Write(name),
            client,
            flow.listener,
            service.is_some(),
        )?
        .is_none()
    {
        return Ok(flow.result(Outcome::TimedOut(Phase::Write)));
    }
    let config = service.ok_or(TransferError::UnexpectedPacket)?;
    if !config.allow_writes {
        return flow.reject(ErrorCode::AccessDenied, "Writes are disabled");
    }
    if let Err(why) = config.files.check_insert(name, source.len()) {
        return match why {
            FileError::AlreadyExists => {
                flow.reject(ErrorCode::AlreadyExists, "File already exists")
            }
            FileError::TooLarge | FileError::StorageFull => {
                flow.reject(ErrorCode::DiskFull, "Virtual storage limit exceeded")
            }
        };
    }
    if source.len() > project.available_tftp_bytes() {
        return flow.reject(
            ErrorCode::DiskFull,
            "Virtual project storage limit exceeded",
        );
    }
    let to = flow.transfer;
    if flow
        .send(Phase::Ack(0), Message::Ack { block: 0 }, to, client, true)?
        .is_none()
    {
        return Ok(flow.result(Outcome::TimedOut(Phase::Ack(0))));
    }

    match blocks(&mut flow, source, client, to)? {
        Ok(bytes) => {
            let count = bytes.len();
            let mut updated = config.clone();
            updated
                .files
                .insert(name, bytes)
                .map_err(TransferError::Storage)?;
            let report = flow.result(Outcome::Stored(count));
            project
                .set_running_tftp_config(server.port.node, Some(updated))
                .map_err(|_| TransferError::ProjectStorage)?;
            Ok(report)
        }
        Err(phase) => Ok(flow.result(Outcome::TimedOut(phase))),
    }
}

fn prepare<'a>(
    project: &'a Project,
    hosts: &'a [Host],
    request: Request<'_>,
) -> Result<Flow<'a>, TransferError> {
    if hosts.len() > MAX_HOSTS || project.nodes().take(MAX_HOSTS + 1).count() > MAX_HOSTS {
        return Err(TransferError::TooManyHosts);
    }
    let Request {
        client,
        server,
        transfer_port,
        ..
    } = request;
    let client_host = hosts
        .iter()
        .find(|h| h.port == client.host)
        .copied()
        .ok_or(TransferError::InvalidEndpoints)?;
    if client.host == server.port
        || !hosts.contains(&server)
        || transfer_port == SERVICE_PORT
        || !project
            .node(server.port.node)
            .is_some_and(|node| node.profile == Profile::Server)
    {
        return Err(TransferError::InvalidEndpoints);
    }
    Ok(Flow {
        project,
        hosts,
        client_host,
        client,
        server_host: server,
        listener: UdpBinding {
            host: server.port,
            port: SERVICE_PORT,
        },
        transfer: UdpBinding {
            host: server.port,
            port: transfer_port,
        },
        flights: Vec::new(),
    })
}

fn blocks(
    flow: &mut Flow<'_>,
    source: &[u8],
    from: UdpBinding,
    to: UdpBinding,
) -> Result<Result<Vec<u8>, Phase>, TransferError> {
    let mut output = Vec::with_capacity(source.len());
    for idx in 0..=source.len() / BLOCK_BYTES {
        let start = idx * BLOCK_BYTES;
        let bytes = &source[start..(start + BLOCK_BYTES).min(source.len())];
        let block = (idx + 1) as u16;
        let data = Phase::Data(block);
        let ack = Phase::Ack(block);
        let Some(received) = flow.send(data, Message::Data { block, bytes }, from, to, true)?
        else {
            return Ok(Err(data));
        };
        let Message::Data { bytes, .. } =
            Message::decode(&received).map_err(TransferError::Packet)?
        else {
            return Err(TransferError::UnexpectedPacket);
        };
        output.extend_from_slice(bytes);
        if flow
            .send(ack, Message::Ack { block }, to, from, true)?
            .is_none()
        {
            return Ok(Err(ack));
        }
    }
    Ok(Ok(output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::tftp::{
        Config as TftpConfig, MAX_FILE_BYTES, MAX_FILES, MAX_STORED_BYTES,
    };
    use netlab_topology::{Applied, Command, Endpoint, HostIpv4, Position};
    use std::net::Ipv4Addr;

    fn fixture(routed: bool) -> (Project, [Host; 2]) {
        let ip = |a, b| Ipv4Addr::new(192, 0, a, b);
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
            Endpoint { node, port: 0 }
        };
        let a = add(Profile::Computer, "PC");
        let s = add(Profile::Server, "Files");
        let middle = add(
            if routed {
                Profile::Router
            } else {
                Profile::Switch
            },
            "Transit",
        );
        let far = Endpoint { port: 1, ..middle };
        for (a, b) in [(a, middle), (s, far)] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        let second = if routed { 3 } else { 2 };
        let hosts = [
            Host {
                port: a,
                address: ip(2, 20),
                prefix: 24,
            },
            Host {
                port: s,
                address: ip(second, 30),
                prefix: 24,
            },
        ];
        for host in hosts {
            project
                .set_running_host_ipv4(host.port.node, HostIpv4::new(host.address, 24).ok())
                .unwrap();
        }
        if routed {
            for (endpoint, host, subnet) in [(middle, a, 2), (far, s, 3)] {
                let gateway = ip(subnet, 1);
                project
                    .set_running_interface_ipv4(endpoint, HostIpv4::new(gateway, 24).ok())
                    .unwrap();
                project
                    .set_running_host_gateway(host.node, Some(gateway))
                    .unwrap();
            }
        }
        (project, hosts)
    }

    fn request(hosts: &[Host; 2]) -> Request<'static> {
        Request {
            client: UdpBinding {
                host: hosts[0].port,
                port: NonZeroU16::new(50_001).unwrap(),
            },
            server: hosts[1],
            transfer_port: NonZeroU16::new(50_002).unwrap(),
            name: FileName::parse("lab-01.cfg").unwrap(),
        }
    }

    fn configure(
        project: &mut Project,
        req: Request<'_>,
        enabled: bool,
        allow_writes: bool,
        files: &[(&str, Vec<u8>)],
    ) {
        let mut config = TftpConfig {
            enabled,
            allow_writes,
            ..Default::default()
        };
        for (name, bytes) in files {
            config
                .files
                .insert(FileName::parse(name).unwrap(), bytes.clone())
                .unwrap();
        }
        project
            .set_running_tftp_config(req.server.port.node, Some(config))
            .unwrap();
    }

    #[test]
    fn upload_acknowledges_start_and_final_block_and_round_trips_bytes() {
        let (mut project, hosts) = fixture(true);
        let req = request(&hosts);
        for size in [0, BLOCK_BYTES, BLOCK_BYTES + 1, MAX_FILE_BYTES] {
            configure(&mut project, req, true, true, &[]);
            let bytes: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            let report = upload(&mut project, &hosts, req, &bytes).unwrap();
            assert_eq!(report.outcome, Outcome::Stored(size));
            assert_eq!(report.flights.len(), 2 + 2 * (size / BLOCK_BYTES + 1));
            assert_eq!(report.flights[0].phase, Phase::Write);
            assert_eq!(report.flights[0].to.port, SERVICE_PORT);
            assert_eq!(report.flights[1].phase, Phase::Ack(0));
            assert_eq!(report.flights[1].from.port, req.transfer_port);
            assert_eq!(report.flights[2].from, req.client);
            assert_eq!(report.flights[2].to, report.flights[1].from);
            assert_eq!(
                report.flights[report.flights.len() - 2].body_bytes,
                4 + size % BLOCK_BYTES
            );
            assert_eq!(
                download(&project, &hosts, req).unwrap().outcome,
                Outcome::Received(bytes),
            );
        }
    }

    #[test]
    fn disabled_read_only_existing_and_full_stores_remain_unchanged() {
        let (mut project, hosts) = fixture(false);
        let req = request(&hosts);
        let mut check = |enabled, allowed, initial: &[(&str, Vec<u8>)], data: &[u8], outcome| {
            configure(&mut project, req, enabled, allowed, initial);
            let before = project.clone();
            let report = upload(&mut project, &hosts, req, data).unwrap();
            assert_eq!(report.outcome, outcome);
            assert_eq!(project, before);
            assert!(
                report
                    .flights
                    .iter()
                    .all(|l| !matches!(l.phase, Phase::Ack(_) | Phase::Data(_)))
            );
        };
        check(false, true, &[], &[7], Outcome::TimedOut(Phase::Write));
        check(
            true,
            false,
            &[],
            &[7],
            Outcome::Denied(ErrorCode::AccessDenied),
        );
        check(
            true,
            true,
            &[],
            &vec![0; MAX_FILE_BYTES + 1],
            Outcome::Denied(ErrorCode::DiskFull),
        );
        check(
            true,
            true,
            &[(req.name.as_str(), vec![1])],
            &[7],
            Outcome::Denied(ErrorCode::AlreadyExists),
        );
        let names: Vec<_> = (0..MAX_FILES).map(|i| format!("f{i}")).collect();
        let many: Vec<_> = names
            .iter()
            .map(|name| (name.as_str(), Vec::new()))
            .collect();
        let large: Vec<_> = names
            .iter()
            .take(MAX_STORED_BYTES / MAX_FILE_BYTES)
            .map(|name| (name.as_str(), vec![0; MAX_FILE_BYTES]))
            .collect();
        for files in [&many, &large] {
            check(
                true,
                true,
                files,
                &[7],
                Outcome::Denied(ErrorCode::DiskFull),
            );
        }
    }

    #[test]
    fn full_project_budget_is_refused_before_ack_zero() {
        let (mut project, hosts) = fixture(true);
        let req = request(&hosts);
        configure(&mut project, req, true, true, &[]);
        let mut index = 0;
        while project.available_tftp_bytes() != 0 {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Server,
                    name: format!("Spare {index}"),
                    position: Position { x: 1, y: 1 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            index += 1;
            let mut fill = TftpConfig::default();
            let mut left = project.available_tftp_bytes().min(MAX_STORED_BYTES);
            for name in ["a", "b", "c", "d"] {
                let size = left.min(MAX_FILE_BYTES);
                if size == 0 {
                    break;
                }
                fill.files
                    .insert(FileName::parse(name).unwrap(), vec![0; size])
                    .unwrap();
                left -= size;
            }
            project.set_running_tftp_config(node, Some(fill)).unwrap();
        }
        let before = project.clone();
        let report = upload(&mut project, &hosts, req, &[4]).unwrap();
        assert_eq!(report.outcome, Outcome::Denied(ErrorCode::DiskFull));
        assert_eq!(
            report
                .flights
                .iter()
                .map(|leg| leg.phase)
                .collect::<Vec<_>>(),
            [Phase::Write, Phase::Error]
        );
        assert_eq!(project, before);
    }

    #[test]
    fn defensive_filter_allows_request_and_ack_zero_but_blocks_data_without_publishing() {
        use netlab_topology::acl::{
            Address, Config, Direction, Kind, List, Port, Protocol, Rule, Verdict,
        };
        let (mut project, hosts) = fixture(true);
        let req = request(&hosts);
        let router = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Router)
            .unwrap()
            .0;
        let mut acl = Config::default();
        let mut list = List::new(Kind::Extended);
        let deny = Rule {
            verdict: Verdict::Deny,
            source: Address::ANY,
            destination: Address::ANY,
            protocol: Protocol::Udp,
            source_port: Port::Any,
            destination_port: Port::Eq(req.transfer_port),
        };
        list.append(deny).unwrap();
        list.append(Rule {
            verdict: Verdict::Permit,
            protocol: Protocol::Ip,
            destination_port: Port::Any,
            ..deny
        })
        .unwrap();
        acl.set_list("LAB_FILES".into(), list).unwrap();
        acl.assign(0, Direction::In, Some("LAB_FILES")).unwrap();
        project.set_running_acl(router, acl).unwrap();
        configure(
            &mut project,
            req,
            true,
            true,
            &[("untouched.cfg", vec![42])],
        );
        let before = project.clone();
        let result = upload(&mut project, &hosts, req, &[9]).unwrap();
        assert_eq!(result.outcome, Outcome::TimedOut(Phase::Data(1)));
        assert!(
            result.flights[..2]
                .iter()
                .all(|l| l.received_after.is_some())
        );
        assert_eq!(
            result.flights[2].drop,
            Some(Drop::AclDenied {
                direction: Direction::In,
                rule: Some(1)
            })
        );
        assert_eq!(project, before);
    }

    #[test]
    fn exact_boundary_and_empty_files_deliver_and_ack_the_empty_final_block() {
        let (mut project, hosts) = fixture(false);
        let request = request(&hosts);
        for size in [0, BLOCK_BYTES, BLOCK_BYTES + 1, MAX_FILE_BYTES] {
            let bytes: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
            configure(
                &mut project,
                request,
                true,
                false,
                &[(request.name.as_str(), bytes.clone())],
            );
            let unchanged = project.clone();
            let transfer = download(&project, &hosts, request).unwrap();
            assert_eq!(transfer.outcome, Outcome::Received(bytes));
            assert_eq!(transfer.flights.len(), 1 + 2 * (size / BLOCK_BYTES + 1));
            assert_eq!(transfer.flights[0].phase, Phase::Read);
            assert_eq!(transfer.flights[0].to.port, SERVICE_PORT);
            assert!(
                transfer
                    .flights
                    .iter()
                    .all(|leg| leg.received_after.is_some())
            );
            for pair in transfer.flights[1..].as_chunks::<2>().0 {
                assert_eq!(pair[0].from.port, request.transfer_port);
                assert_eq!(pair[0].to, request.client);
                assert_eq!(pair[1].to, pair[0].from);
                assert_eq!(pair[1].from, request.client);
            }
            assert_eq!(
                transfer.flights[transfer.flights.len() - 2].body_bytes,
                4 + size % BLOCK_BYTES
            );
            assert_eq!(project, unchanged);
        }
    }

    #[test]
    fn service_and_network_absence_are_not_a_successful_or_missing_file_reply() {
        let (mut project, hosts) = fixture(false);
        let request = request(&hosts);
        configure(&mut project, request, true, false, &[]);
        let missing = download(&project, &hosts, request).unwrap();
        assert_eq!(missing.outcome, Outcome::Denied(ErrorCode::NotFound));
        assert_eq!(missing.flights[1].from.port, request.transfer_port);
        assert!(missing.flights[1].received_after.is_some());
        configure(&mut project, request, false, true, &[]);
        let off = download(&project, &hosts, request).unwrap();
        assert_eq!(off.outcome, Outcome::TimedOut(Phase::Read));
        assert_eq!(off.flights[0].drop, Some(Drop::UdpPortUnbound));
        project.set_running_port(hosts[1].port, false).unwrap();
        configure(&mut project, request, true, false, &[]);
        let broken = download(&project, &hosts, request).unwrap();
        assert_eq!(broken.outcome, Outcome::TimedOut(Phase::Read));
        assert_eq!(broken.flights[0].drop, Some(Drop::DisabledPort));
    }

    #[test]
    fn routed_download_fails_on_broken_return_path_even_after_delivered_request() {
        let (mut project, hosts) = fixture(true);
        let request = request(&hosts);
        configure(
            &mut project,
            request,
            true,
            false,
            &[(request.name.as_str(), vec![1, 2, 3])],
        );
        let result = download(&project, &hosts, request).unwrap();
        assert_eq!(result.outcome, Outcome::Received(vec![1, 2, 3]));
        assert!(
            result
                .flights
                .iter()
                .all(|flight| flight.received_after.is_some())
        );
        project
            .set_running_host_gateway(hosts[1].port.node, None)
            .unwrap();
        let result = download(&project, &hosts, request).unwrap();
        assert_eq!(result.outcome, Outcome::TimedOut(Phase::Data(1)));
        assert!(result.flights[0].received_after.is_some());
        assert_eq!(result.flights[1].drop, Some(Drop::OffSubnet));
        configure(&mut project, request, true, false, &[]);
        let missing = download(&project, &hosts, request).unwrap();
        assert_eq!(missing.outcome, Outcome::TimedOut(Phase::Error));
    }
}
