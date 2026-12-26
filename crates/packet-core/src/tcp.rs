//! One bounded request/reply connection on the virtual packet engine.
//! This is not a host socket, general purpose TCP stack or packet injection API.
use super::{
    Action, Drop, Endpoint, Entry, Error, Frame, Host, Lab, LeaseNetwork, Mac, PortCounters, Probe,
    Protocol, TcpFlags, TcpHeader, lab_start_tcp, wire,
};
use netlab_topology::Project;
use std::{collections::BTreeMap, net::Ipv4Addr, num::NonZeroU16};

pub const MAX_PAYLOAD: usize = wire::MAX_TCP_DATA;
/// Bounded opt-in HTTP response stream (every segment still obeys MTU).
pub const MAX_STREAM_PAYLOAD: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Socket {
    pub host: Endpoint,
    pub port: NonZeroU16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Received(Vec<u8>),
    Refused,
    Failed(Drop),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Report {
    pub acl_hits: crate::observations::AclHits,
    pub nat_hits: crate::observations::NatHits,
    pub outcome: Outcome,
    pub trace: Vec<Entry>,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub trace_truncated: bool,
    /// Number of trace entries not retained, distinct from dropped frames.
    pub trace_omitted: usize,
}

pub struct Listener<'a> {
    pub socket: Socket,
    pub respond: &'a dyn Fn(&[u8]) -> Vec<u8>,
}

pub struct Send<'a> {
    pub from: Socket,
    pub destination: Ipv4Addr,
    pub port: NonZeroU16,
    pub data: &'a [u8],
}

/// Run a single transaction using virtual endpoints and a supplied listener.
/// Traffic never leaves the project. Without a matching listener a reachable
/// virtual host sends RST, while an unreachable destination cannot respond.
pub fn exchange(
    project: &Project,
    hosts: &[Host],
    listener: Option<Listener<'_>>,
    send: Send<'_>,
) -> Result<Report, Error> {
    exchange_on_network(project, hosts, listener, send, LeaseNetwork::default())
}

pub(super) fn exchange_on_network(
    project: &Project,
    hosts: &[Host],
    listener: Option<Listener<'_>>,
    send: Send<'_>,
    lease_network: LeaseNetwork,
) -> Result<Report, Error> {
    let mut lab = start(project, hosts, listener, None, send, lease_network)?;
    while lab.step() {}
    finish(lab)
}

/// Virtual listeners installed on real endpoints. The SYN that actually
/// reaches a host selects the handler; a matching IP elsewhere is irrelevant.
pub(super) fn exchange_listeners_on_network(
    project: &Project,
    hosts: &[Host],
    listeners: Vec<Socket>,
    respond: &dyn Fn(Endpoint, &[u8]) -> Vec<u8>,
    send: Send<'_>,
    lease_network: LeaseNetwork,
) -> Result<Report, Error> {
    let mut lab = start_with_listeners(
        project,
        hosts,
        None,
        Some(Listeners {
            sockets: listeners,
            respond,
            stream: true,
        }),
        None,
        send,
        lease_network,
    )?;
    while lab.step() {}
    finish(lab)
}

struct Listeners<'a> {
    sockets: Vec<Socket>,
    respond: &'a dyn Fn(Endpoint, &[u8]) -> Vec<u8>,
    stream: bool,
}

pub type ExternalResponder<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, Drop> + 'a;

pub(super) struct ExternalListener<'a> {
    pub gateway: Endpoint,
    pub respond: &'a ExternalResponder<'a>,
    pub stream: bool,
}

pub(super) fn external_exchange(
    project: &Project,
    hosts: &[Host],
    external: ExternalListener<'_>,
    send: Send<'_>,
) -> Result<Report, Error> {
    let mut lab = start(
        project,
        hosts,
        None,
        Some(external),
        send,
        LeaseNetwork::default(),
    )?;
    while lab.step() {}
    finish(lab)
}

fn start<'a>(
    project: &'a Project,
    hosts: &[Host],
    listener: Option<Listener<'a>>,
    external: Option<ExternalListener<'a>>,
    send: Send<'a>,
    lease_network: LeaseNetwork,
) -> Result<Lab<'a>, Error> {
    start_with_listeners(
        project,
        hosts,
        listener,
        None,
        external,
        send,
        lease_network,
    )
}

fn start_with_listeners<'a>(
    project: &'a Project,
    hosts: &[Host],
    listener: Option<Listener<'a>>,
    listeners: Option<Listeners<'a>>,
    external: Option<ExternalListener<'a>>,
    send: Send<'a>,
    lease_network: LeaseNetwork,
) -> Result<Lab<'a>, Error> {
    let valid_socket = |socket: Socket| {
        hosts.iter().any(|host| host.port == socket.host)
            || (project
                .node(socket.host.node)
                .is_some_and(|node| node.profile == netlab_topology::Profile::Router)
                && project
                    .interface_ipv4(socket.host, false)
                    .is_some_and(|ip| ip.address() == send.destination))
            || crate::management::svi_id(socket.host)
                .and_then(|id| project.switch_interfaces(id.switch, false)?.get(id.vlan))
                .is_some_and(|entry| entry.ipv4.address() == send.destination)
    };
    if listener
        .as_ref()
        .is_some_and(|listener| !valid_socket(listener.socket))
        || listeners
            .as_ref()
            .is_some_and(|group| group.sockets.iter().any(|socket| !valid_socket(*socket)))
    {
        return Err(Error::InvalidBinding);
    }
    lab_start_tcp(
        project,
        hosts,
        Flow {
            send,
            listener,
            listeners,
            external,
            server_endpoint: None,
            phase: Phase::Syn,
            in_flight: None,
            client_next: 0,
            server_next: 0,
            response: Vec::new(),
            pending_response: Vec::new(),
            response_offset: 0,
            outcome: None,
        },
        lease_network,
    )
}

fn finish(lab: Lab<'_>) -> Result<Report, Error> {
    let Probe::Tcp(flow) = lab.probe else {
        return Err(Error::Scheduler);
    };
    let outcome = flow.outcome.unwrap_or_else(|| {
        let reason = lab.trace.iter().rev().find_map(|e| match e.action {
            Action::Dropped { reason, .. } => Some(reason),
            _ => None,
        });
        Outcome::Failed(reason.unwrap_or(Drop::TcpTimeout))
    });
    Ok(Report {
        acl_hits: lab.acl_hits,
        nat_hits: lab.nat_hits,
        outcome,
        trace: lab.trace,
        ports: lab.counters,
        trace_truncated: lab.trace_omitted != 0,
        trace_omitted: lab.trace_omitted,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Syn,
    SynAck,
    Request,
    Response,
    ResponseAck,
    ServerFin,
    ClientFin,
    LastAck,
    Reset,
}

pub(super) struct Flight {
    pub from: Endpoint,
    pub frame: Frame,
    pub attempts: u8,
    arrival: (Ipv4Addr, Ipv4Addr, Protocol),
}

impl Flight {
    pub(super) fn new(from: Endpoint, frame: Frame, attempts: u8) -> Self {
        let arrival = (frame.source, frame.target, frame.kind);
        Self {
            from,
            frame,
            attempts,
            arrival,
        }
    }
}

pub(super) struct Flow<'a> {
    pub send: Send<'a>,
    listener: Option<Listener<'a>>,
    listeners: Option<Listeners<'a>>,
    external: Option<ExternalListener<'a>>,
    server_endpoint: Option<Endpoint>,
    phase: Phase,
    pub in_flight: Option<Flight>,
    client_next: u32,
    server_next: u32,
    response: Vec<u8>,
    pending_response: Vec<u8>,
    response_offset: usize,
    pub outcome: Option<Outcome>,
}

/// Fixed, deterministic initial sequence positions in a single offline
/// connection. This profile never interoperates with external hosts.
const CLIENT_ISN: u32 = u32::MAX - 2;
const SERVER_ISN: u32 = 4096;

impl Flow<'_> {
    pub(super) fn initial(&self, host: &super::HostState, peer: Mac) -> Frame {
        let header = TcpHeader {
            source: self.send.from.port,
            destination: self.send.port,
            sequence: CLIENT_ISN,
            acknowledgment: 0,
            flags: TcpFlags::Syn,
        };
        Frame::new(
            host.mac,
            peer,
            host.host.address,
            self.send.destination,
            Protocol::Tcp(header),
        )
    }

    /// The caller validates local MAC/IP and link delivery first. A stale
    /// duplicate or unrelated segment does not advance this stop-and-wait flow.
    pub(super) fn expects(&self, frame: &Frame) -> bool {
        self.in_flight.as_ref().is_some_and(|current| {
            current.arrival == (frame.source, frame.target, frame.kind)
                && current.frame.data == frame.data
        })
    }

    /// Match the actual endpoint as well as the expected wire tuple. Two
    /// nodes with a duplicate IP cannot jointly act as one TCP connection.
    pub(super) fn expects_at(&self, at: Endpoint, frame: &Frame) -> bool {
        use Phase::*;
        let correct_endpoint = match self.phase {
            Syn => true,
            Request | ResponseAck | ClientFin => self.server_endpoint == Some(at),
            SynAck | Response | ServerFin | LastAck | Reset => at == self.send.from.host,
        };
        correct_endpoint && self.expects(frame)
    }

    pub(super) fn has_listener(&self, socket: Socket) -> bool {
        self.listener
            .as_ref()
            .is_some_and(|listener| listener.socket == socket)
            || self
                .listeners
                .as_ref()
                .is_some_and(|group| group.sockets.contains(&socket))
    }

    /// The nominated gateway is an Ethernet boundary, not a fake host with
    /// the external IPv4 address. Only this flow's expected TCP segments can
    /// cross it after actual router/ACL/NAT traversal.
    pub(super) fn accepts_external(&self, at: Endpoint, frame: &Frame) -> bool {
        self.external
            .as_ref()
            .is_some_and(|external| external.gateway == at)
            && frame.target == self.send.destination
            && matches!(frame.kind, Protocol::Tcp(_))
            && self.expects(frame)
    }

    /// Only a translation actually forwarded by the simulator may change the
    /// expected endpoint tuple; the original packet stays available for retry.
    pub(super) fn observe_translation(&mut self, before: &Frame, after: &Frame) {
        if self.expects(before)
            && let Some(current) = &mut self.in_flight
        {
            current.arrival = (after.source, after.target, after.kind);
        }
    }

    pub(super) fn receive(&mut self, at: Endpoint, frame: Frame) -> Option<Frame> {
        use Phase::*;
        let (flags, sequence, acknowledgment, data) = match self.phase {
            Syn => {
                self.client_next = CLIENT_ISN.wrapping_add(1);
                let socket = Socket {
                    host: at,
                    port: self.send.port,
                };
                self.server_endpoint = Some(at);
                let local = self.has_listener(socket);
                let external = self
                    .external
                    .as_ref()
                    .is_some_and(|listener| listener.gateway == at);
                if !local && !external {
                    self.phase = Reset;
                    (TcpFlags::ResetAck, 0, self.client_next, Vec::new())
                } else {
                    self.phase = SynAck;
                    (TcpFlags::SynAck, SERVER_ISN, self.client_next, Vec::new())
                }
            }
            SynAck => {
                self.phase = Request;
                self.server_next = SERVER_ISN.wrapping_add(1);
                (
                    TcpFlags::Ack,
                    self.client_next,
                    self.server_next,
                    self.send.data.to_vec(),
                )
            }
            Request => {
                self.phase = Response;
                self.client_next = self.client_next.wrapping_add(frame.data.len() as u32);
                let response = if let Some(listener) = &self.listener {
                    (listener.respond)(&frame.data)
                } else if let Some(group) = &self.listeners {
                    (group.respond)(at, &frame.data)
                } else if let Some(external) = &self.external {
                    match (external.respond)(&frame.data) {
                        Ok(response) => response,
                        Err(reason) => {
                            self.outcome = Some(Outcome::Failed(reason));
                            return None;
                        }
                    }
                } else {
                    self.outcome = Some(Outcome::Failed(Drop::TcpTimeout));
                    return None;
                };
                let limit = if self.listeners.as_ref().is_some_and(|group| group.stream)
                    || self
                        .external
                        .as_ref()
                        .is_some_and(|external| external.stream)
                {
                    MAX_STREAM_PAYLOAD
                } else {
                    MAX_PAYLOAD
                };
                if response.len() > limit {
                    self.outcome = Some(Outcome::Failed(Drop::MtuExceeded));
                    return None;
                }
                self.pending_response = response;
                self.response_offset = self.pending_response.len().min(MAX_PAYLOAD);
                (
                    TcpFlags::Ack,
                    self.server_next,
                    self.client_next,
                    self.pending_response[..self.response_offset].to_vec(),
                )
            }
            Response => {
                self.phase = ResponseAck;
                self.server_next = self.server_next.wrapping_add(frame.data.len() as u32);
                self.response.extend_from_slice(&frame.data);
                (
                    TcpFlags::Ack,
                    self.client_next,
                    self.server_next,
                    Vec::new(),
                )
            }
            ResponseAck => {
                if self.response_offset < self.pending_response.len() {
                    let end = (self.response_offset + MAX_PAYLOAD).min(self.pending_response.len());
                    let data = self.pending_response[self.response_offset..end].to_vec();
                    self.response_offset = end;
                    self.phase = Response;
                    (TcpFlags::Ack, self.server_next, self.client_next, data)
                } else {
                    self.phase = ServerFin;
                    (
                        TcpFlags::FinAck,
                        self.server_next,
                        self.client_next,
                        Vec::new(),
                    )
                }
            }
            ServerFin => {
                self.phase = ClientFin;
                self.server_next = self.server_next.wrapping_add(1);
                (
                    TcpFlags::FinAck,
                    self.client_next,
                    self.server_next,
                    Vec::new(),
                )
            }
            ClientFin => {
                self.phase = LastAck;
                self.client_next = self.client_next.wrapping_add(1);
                (
                    TcpFlags::Ack,
                    self.server_next,
                    self.client_next,
                    Vec::new(),
                )
            }
            LastAck => {
                self.outcome = Some(Outcome::Received(std::mem::take(&mut self.response)));
                return None;
            }
            Reset => {
                self.outcome = Some(Outcome::Refused);
                return None;
            }
        };
        let Protocol::Tcp(previous) = frame.kind else {
            return None;
        };
        let kind = Protocol::Tcp(TcpHeader {
            source: previous.destination,
            destination: previous.source,
            sequence,
            acknowledgment,
            flags,
        });
        let mut next = Frame::new(frame.to, frame.from, frame.target, frame.source, kind);
        next.data = data;
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Command, Protocol, TCP_RETRY, Tick, training_topology};
    use std::cell::Cell;

    fn socket(host: Host, port: u16) -> Socket {
        Socket {
            host: host.port,
            port: NonZeroU16::new(port).unwrap(),
        }
    }

    fn send<'a>(hosts: &[Host; 2], data: &'a [u8]) -> Send<'a> {
        Send {
            from: socket(hosts[0], 54000),
            destination: hosts[1].address,
            port: NonZeroU16::new(80).unwrap(),
            data,
        }
    }

    #[test]
    fn handshake_delivers_req_reply_and_closes_with_wrapping_sequences() {
        let (project, hosts) = training_topology().unwrap();
        let reply = |request: &[u8]| {
            assert_eq!(request, b"test req");
            b"test response".to_vec()
        };
        let report = exchange(
            &project,
            &hosts,
            Some(Listener {
                socket: socket(hosts[1], 80),
                respond: &reply,
            }),
            send(&hosts, b"test req"),
        )
        .unwrap();
        assert_eq!(report.outcome, Outcome::Received(b"test response".to_vec()));
        let mut accepted = report.trace.iter().filter_map(|entry| match entry.action {
            Action::TcpAccepted { header, bytes, .. } => {
                Some((header.flags, header.sequence, header.acknowledgment, bytes))
            }
            _ => None,
        });
        assert_eq!(accepted.next(), Some((TcpFlags::Syn, CLIENT_ISN, 0, 0)));
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::SynAck, SERVER_ISN, CLIENT_ISN + 1, 0))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::Ack, CLIENT_ISN + 1, SERVER_ISN + 1, 8))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::Ack, SERVER_ISN + 1, 6, 13))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::Ack, 6, SERVER_ISN + 14, 0))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::FinAck, SERVER_ISN + 14, 6, 0))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::FinAck, 6, SERVER_ISN + 15, 0))
        );
        assert_eq!(
            accepted.next(),
            Some((TcpFlags::Ack, SERVER_ISN + 15, 7, 0))
        );
        assert!(accepted.next().is_none());
        assert!(
            !report
                .trace
                .iter()
                .any(|e| matches!(e.action, Action::TcpRetry { .. }))
        );
        assert!(report.trace.iter().any(|e| matches!(
            e.action,
            Action::Received {
                protocol: Protocol::ArpReply,
                ..
            }
        )));
    }

    #[test]
    fn unrelated_acknowledgment_leaves_the_in_flight_state_untouched() {
        let (project, hosts) = training_topology().unwrap();
        let reply = |request: &[u8]| request.to_vec();
        let mut lab = start(
            &project,
            &hosts,
            Some(Listener {
                socket: socket(hosts[1], 80),
                respond: &reply,
            }),
            None,
            send(&hosts, b"data"),
            LeaseNetwork::default(),
        )
        .unwrap();
        let (mut segment, mut header) = loop {
            assert!(lab.step());
            let Probe::Tcp(flow) = &lab.probe else {
                unreachable!()
            };
            if flow.phase == Phase::SynAck {
                let frame = flow.in_flight.as_ref().unwrap().frame.clone();
                let Protocol::Tcp(header) = frame.kind else {
                    unreachable!()
                };
                break (frame, header);
            }
        };
        let timer = lab.tcp_timer;
        header.acknowledgment = header.acknowledgment.wrapping_add(1);
        segment.kind = Protocol::Tcp(header);
        lab.receive_tcp(hosts[0].port, segment, header);
        assert_eq!(lab.tcp_timer, timer);
        while lab.step() {}
        let report = finish(lab).unwrap();
        assert_eq!(report.outcome, Outcome::Received(b"data".to_vec()));
        assert!(report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::UnexpectedTcp,
                ..
            }
        )));
    }

    #[test]
    fn no_listener_sends_reset_but_no_path_does_not_invent_response() {
        let (mut project, hosts) = training_topology().unwrap();
        let calls = Cell::new(0);
        let reply = |_: &[u8]| {
            calls.set(calls.get() + 1);
            vec![]
        };
        let refused = exchange(
            &project,
            &hosts,
            Some(Listener {
                socket: socket(hosts[1], 81),
                respond: &reply,
            }),
            send(&hosts, b"test req"),
        )
        .unwrap();
        assert_eq!(refused.outcome, Outcome::Refused);
        assert!(refused.trace.iter().any(|entry| matches!(
            entry.action,
            Action::TcpAccepted {
                header: TcpHeader {
                    flags: TcpFlags::ResetAck,
                    ..
                },
                ..
            }
        )));
        project.set_running_port(hosts[1].port, false).unwrap();
        let offline = exchange(
            &project,
            &hosts,
            Some(Listener {
                socket: socket(hosts[1], 80),
                respond: &reply,
            }),
            send(&hosts, b"test req"),
        )
        .unwrap();
        assert_eq!(offline.outcome, Outcome::Failed(Drop::NoArpReply));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn a_lost_segment_retries_without_redelivering_to_listener() {
        fn drop_data_on_virtual_link(lab: &mut Lab<'_>, server: Host) -> bool {
            let item = lab
                .pending
                .iter()
                .find(|(_, item)| {
                    item.from == server.port
                        && wire::decode(&item.bytes, item.remaining)
                            .is_ok_and(|f| matches!(f.kind, Protocol::Tcp(_)) && !f.data.is_empty())
                })
                .map(|(&id, _)| id);
            if let Some(id) = item {
                let pending = lab.pending.remove(&id).unwrap();
                Lab::release_slot(&mut lab.tx_pending, pending.from);
                Lab::release_slot(&mut lab.rx_pending, pending.at);
                lab.engine.apply(Command::Cancel(id)).unwrap();
                return true;
            }
            false
        }

        for every_attempt in [false, true] {
            let (project, hosts) = training_topology().unwrap();
            let calls = Cell::new(0);
            let reply = |_: &[u8]| {
                calls.set(calls.get() + 1);
                b"response".to_vec()
            };
            let mut lab = start(
                &project,
                &hosts,
                Some(Listener {
                    socket: socket(hosts[1], 80),
                    respond: &reply,
                }),
                None,
                send(&hosts, b"request"),
                LeaseNetwork::default(),
            )
            .unwrap();
            let mut lost = 0;
            while lab.step() {
                if (lost == 0 || every_attempt) && drop_data_on_virtual_link(&mut lab, hosts[1]) {
                    lost += 1;
                }
            }
            let report = finish(lab).unwrap();
            let retry: Vec<Tick> = report
                .trace
                .iter()
                .filter_map(|entry| {
                    matches!(entry.action, Action::TcpRetry { .. }).then_some(entry.time)
                })
                .collect();
            assert!(retry[0] >= TCP_RETRY);
            assert_eq!(calls.get(), 1);
            if every_attempt {
                assert_eq!(lost, 3);
                assert_eq!(retry.len(), 2);
                assert_eq!(report.outcome, Outcome::Failed(Drop::TcpTimeout));
            } else {
                assert_eq!(lost, 1);
                assert_eq!(retry.len(), 1);
                assert_eq!(report.outcome, Outcome::Received(b"response".to_vec()));
            }
        }
    }

    #[test]
    fn payload_over_mtu_is_rejected_without_claiming_delivery() {
        let (project, hosts) = training_topology().unwrap();
        let big = vec![0; MAX_PAYLOAD + 1];
        let reply = |_: &[u8]| big.clone();
        let outcome = |request| {
            exchange(
                &project,
                &hosts,
                Some(Listener {
                    socket: socket(hosts[1], 80),
                    respond: &reply,
                }),
                send(&hosts, request),
            )
            .unwrap()
            .outcome
        };
        assert_eq!(outcome(&big), Outcome::Failed(Drop::MtuExceeded));
        assert_eq!(outcome(b"small"), Outcome::Failed(Drop::MtuExceeded));
    }
}
