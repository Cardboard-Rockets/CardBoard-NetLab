//! Typed offline IPv4 Echo and UDP through simulated copper links and learning switches.
//! No host I/O. One bounded lab probe per run; forwarding is strictly virtual.

mod acl;
pub mod dhcp;
pub mod dns;
pub mod http;
mod inspect;
pub mod rip;
mod routing;
pub use routing::{TraceHop, TraceOutcome, project_trace_route};
pub mod serial;
pub mod tcp;
mod wire;

use netlab_simulation_core::{
    Applied, Command, DeviceId, Engine, EventId, Limits, MICROS_PER_TICK, Step, Tick,
};
use netlab_topology::{CopperWiring, Endpoint, HostIpv4, Medium, NodeId, Profile, Project};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
};

const FRAME_HOPS: u8 = 32;
const MAX_PENDING: NonZeroUsize = NonZeroUsize::new(2048).unwrap();
const MAX_STEPS: usize = 4096;
const MAX_PENDING_TX: u16 = 16;
const MAX_PENDING_RX: u16 = 16;
const MAX_TRACE: usize = 8192;
const ARP_ATTEMPTS: u8 = 3;
const ARP_RETRY: Tick = Tick(80);
const MAC_LIFETIME: Tick = Tick(300);
const MAX_LEARNED_MACS: usize = 4096;
const ARP_LIFETIME: Tick = Tick(600);
const DELIVER_FRAME: u32 = 0;
const RESOLVE_NEIGHBOR: u32 = 1;
const TCP_TIMER: u32 = 2;
const TCP_RETRY: Tick = Tick(2_000);
const TCP_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Host {
    pub port: Endpoint,
    pub address: Ipv4Addr,
    pub prefix: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    SyntheticTopology,
    InvalidHost,
    DuplicateHost,
    UnknownSource,
    InvalidDestination,
    Scheduler,
    InvalidBinding,
    DuplicateBinding,
    UnboundSource,
    InvalidDhcpService,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    ArpRequest,
    ArpReply,
    EchoRequest,
    EchoReply,
    TimeExceeded,
    Udp {
        source: NonZeroU16,
        destination: NonZeroU16,
    },
    Tcp(TcpHeader),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpHeader {
    pub source: NonZeroU16,
    pub destination: NonZeroU16,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: TcpFlags,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpFlags {
    Syn,
    SynAck,
    Ack,
    FinAck,
    ResetAck,
}

impl TcpFlags {
    fn bits(self) -> u8 {
        match self {
            Self::Syn => 0x02,
            Self::SynAck => 0x12,
            Self::Ack => 0x10,
            Self::FinAck => 0x11,
            Self::ResetAck => 0x14,
        }
    }

    fn from_bits(bits: u8) -> Option<Self> {
        [
            Self::Syn,
            Self::SynAck,
            Self::Ack,
            Self::FinAck,
            Self::ResetAck,
        ]
        .into_iter()
        .find(|flag| flag.bits() == bits)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Drop {
    Disconnected,
    DisabledPort,
    DeviceUnpowered,
    OffSubnet,
    ReplyOffSubnet,
    NoRoute,
    AclDenied {
        direction: netlab_topology::acl::Direction,
        rule: Option<usize>,
    },
    TtlExpired,
    HopBudget,
    QueueBudget,
    TxQueueFull,
    RxQueueFull,
    WrongDestinationMac,
    NoArpReply,
    NoEchoReply,
    UnsupportedDevice,
    MtuExceeded,
    SpeedMismatch,
    DuplexMismatch,
    WiringMismatch,
    InvalidFrame,
    VlanFiltered,
    BadFrameCheckSequence,
    UdpPortUnbound,
    NoUdpDelivery,
    NoDhcpDelivery,
    DhcpExhausted,
    TcpRefused,
    TcpTimeout,
    UnexpectedTcp,
}

/// The exact Ethernet, ARP or fixed IPv4+transport headers from one observed
/// frame. Payload and Ethernet padding are not stored in the event list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeaders(
    [u8; wire::OBSERVED_HEADER_LEN + wire::DOT1Q_LEN],
    u8,
    Option<VlanId>,
);

use netlab_topology::vlan::{Id as VlanId, Tag as VlanTag};

impl FrameHeaders {
    fn tag_len(&self) -> usize {
        if self.2.is_some() { wire::DOT1Q_LEN } else { 0 }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0[..usize::from(self.1)]
    }

    pub fn vlan(&self) -> Option<VlanId> {
        self.2
    }

    pub fn macs(&self) -> ([u8; 6], [u8; 6]) {
        let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, ..] = self.0;
        ([s0, s1, s2, s3, s4, s5], [d0, d1, d2, d3, d4, d5])
    }

    /// EtherType of the carried protocol, after any VLAN tag.
    pub fn ethernet_type(&self) -> u16 {
        let t = self.tag_len();
        u16::from_be_bytes([self.0[12 + t], self.0[13 + t]])
    }

    pub fn addresses(&self) -> (Ipv4Addr, Ipv4Addr) {
        let t = self.tag_len();
        let ([a, b, c, d], [e, f, g, h]) = match self.ethernet_type() {
            0x0806 => (
                [
                    self.0[28 + t],
                    self.0[29 + t],
                    self.0[30 + t],
                    self.0[31 + t],
                ],
                [
                    self.0[38 + t],
                    self.0[39 + t],
                    self.0[40 + t],
                    self.0[41 + t],
                ],
            ),
            _ => (
                [
                    self.0[26 + t],
                    self.0[27 + t],
                    self.0[28 + t],
                    self.0[29 + t],
                ],
                [
                    self.0[30 + t],
                    self.0[31 + t],
                    self.0[32 + t],
                    self.0[33 + t],
                ],
            ),
        };
        (Ipv4Addr::new(a, b, c, d), Ipv4Addr::new(e, f, g, h))
    }

    pub fn ipv4(&self) -> Option<(u8, u16)> {
        let t = self.tag_len();
        (self.ethernet_type() == 0x0800).then(|| {
            (
                self.0[22 + t],
                u16::from_be_bytes([self.0[16 + t], self.0[17 + t]]),
            )
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Sent {
        from: Endpoint,
        to: Endpoint,
        protocol: Protocol,
        headers: FrameHeaders,
    },
    Received {
        at: Endpoint,
        protocol: Protocol,
        headers: FrameHeaders,
    },
    Learned {
        at: Endpoint,
    },
    ArpRetry {
        at: Endpoint,
        attempt: u8,
    },
    Dropped {
        at: Endpoint,
        reason: Drop,
    },
    DatagramDelivered {
        at: Endpoint,
        port: NonZeroU16,
        bytes: usize,
    },
    DhcpMessage {
        at: Endpoint,
        message: dhcp::Message,
    },
    DhcpRetry {
        at: Endpoint,
        attempt: u8,
    },
    TcpRetry {
        at: Endpoint,
        attempt: u8,
    },
    TcpAccepted {
        at: Endpoint,
        header: TcpHeader,
        bytes: usize,
    },
    Complete {
        at: Endpoint,
        rtt: Tick,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub time: Tick,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortCounters {
    pub frames_sent: u32,
    pub frames_received: u32,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub frame_drops: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EchoReport {
    /// Neighbor learned by this probe, not a persistent host ARP table.
    pub neighbor: Option<(Ipv4Addr, [u8; 6])>,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub rtt: Option<Tick>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
}

/// An address-specific binding on a configured virtual host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct UdpBinding {
    pub host: Endpoint,
    pub port: NonZeroU16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpSend<'a> {
    pub from: UdpBinding,
    pub destination: Ipv4Addr,
    pub port: NonZeroU16,
    pub data: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Datagram {
    pub from: (Ipv4Addr, NonZeroU16),
    pub to: UdpBinding,
    pub data: Vec<u8>,
    pub time: Tick,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpReport {
    pub received: Option<Datagram>,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
}

const DHCP_CLIENT_PORT: NonZeroU16 = NonZeroU16::new(68).unwrap();
const DHCP_SERVER_PORT: NonZeroU16 = NonZeroU16::new(67).unwrap();
const DHCP_DISCOVERY: Protocol = Protocol::Udp {
    source: DHCP_CLIENT_PORT,
    destination: DHCP_SERVER_PORT,
};

enum Probe<'a> {
    Echo(usize),
    DhcpDiscover {
        receiver: Endpoint,
        mac: Mac,
        transaction: u32,
    },
    DhcpExchange,
    Tcp(tcp::Flow<'a>),
    Udp {
        send: UdpSend<'a>,
        bindings: BTreeSet<UdpBinding>,
    },
}

impl Probe<'_> {
    fn data_len(&self) -> usize {
        match self {
            Self::Echo(n) => *n,
            Self::DhcpDiscover { .. } | Self::DhcpExchange => dhcp::DISCOVER_LEN,
            Self::Udp { send, .. } => send.data.len(),
            Self::Tcp(flow) => flow.send.data.len(),
        }
    }
}

struct RunReport {
    echo: EchoReport,
    datagram: Option<Datagram>,
}

/// A read-only view of trace and counters; observing it never advances time.
pub struct EchoView<'a> {
    pub ports: &'a BTreeMap<Endpoint, PortCounters>,
    pub rtt: Option<Tick>,
    pub trace: &'a [Entry],
    pub trace_truncated: bool,
}

impl EchoReport {
    pub fn view(&self) -> EchoView<'_> {
        EchoView {
            ports: &self.ports,
            rtt: self.rtt,
            trace: &self.trace,
            trace_truncated: self.trace_truncated,
        }
    }
}

/// One paused-by-default ICMP probe on an immutable topology snapshot.
pub struct EchoSession(Lab<'static>);

impl EchoSession {
    pub fn step(&mut self) -> bool {
        self.0.step()
    }

    /// Process at most the specified number of scheduled events due by limit.
    /// This does not move time beyond the last event actually dispatched.
    pub fn advance_until(&mut self, limit: Tick, max_events: usize) -> usize {
        let mut count = 0;
        while count < max_events
            && self.0.engine.next_due().is_some_and(|due| due <= limit)
            && self.step()
        {
            count += 1;
        }
        count
    }

    pub fn now(&self) -> Tick {
        self.0.engine.snapshot().now
    }

    pub fn is_complete(&self) -> bool {
        self.0.complete
    }

    pub fn view(&self) -> EchoView<'_> {
        EchoView {
            ports: &self.0.counters,
            rtt: self.0.rtt,
            trace: &self.0.trace,
            trace_truncated: self.0.trace_truncated,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Mac([u8; 6]);

impl Mac {
    const BROADCAST: Self = Self([255; 6]);

    fn for_node(node: NodeId) -> Result<Self, Error> {
        let bytes = node.get().to_be_bytes();
        if bytes[..3] != [0; 3] {
            return Err(Error::InvalidHost);
        }
        Ok(Self([2, bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]))
    }

    #[cfg(test)]
    fn for_host(index: usize) -> Self {
        let bytes = (index as u32).to_be_bytes();
        Self([2, 0, bytes[0], bytes[1], bytes[2], bytes[3]])
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Frame {
    from: Mac,
    to: Mac,
    source: Ipv4Addr,
    target: Ipv4Addr,
    kind: Protocol,
    remaining: u8,
    ttl: u8,
    vlan: Option<VlanId>,
    echo_id_sequence: [u8; 4],
    // Metadata of this forwarding hop; never encoded or trusted from the wire.
    router_ingress: Option<u16>,
    data: Vec<u8>,
}

impl Frame {
    fn new(from: Mac, to: Mac, source: Ipv4Addr, target: Ipv4Addr, kind: Protocol) -> Self {
        Self {
            from,
            to,
            source,
            target,
            kind,
            remaining: FRAME_HOPS,
            ttl: 64,
            vlan: None,
            echo_id_sequence: [0; 4],
            router_ingress: None,
            data: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct HostState {
    host: Host,
    mac: Mac,
}

#[derive(Clone, Copy)]
struct Timed<T> {
    value: T,
    seen: Tick,
}

impl<T: Copy> Timed<T> {
    fn fresh(&self, now: Tick, lifetime: Tick) -> Option<T> {
        (now.0.saturating_sub(self.seen.0) < lifetime.0).then_some(self.value)
    }
}

type RipForwarding = BTreeMap<NodeId, Vec<(netlab_topology::routing::Network, rip::Candidate)>>;

struct Lab<'a> {
    project: Cow<'a, Project>,
    inspection: inspect::Runtime,
    engine: Engine,
    devices: BTreeMap<NodeId, DeviceId>,
    neighbors: BTreeMap<Endpoint, (Endpoint, CopperWiring)>,
    tx_available: BTreeMap<Endpoint, Tick>,
    tx_pending: BTreeMap<Endpoint, u16>,
    rx_pending: BTreeMap<Endpoint, u16>,
    hosts: BTreeMap<Endpoint, HostState>,
    learned: BTreeMap<(NodeId, VlanId, Mac), Timed<Endpoint>>,
    arp_cache: BTreeMap<(Endpoint, Ipv4Addr), Timed<Mac>>,
    arp_timer: Option<EventId>,
    routed_arp: routing::NeighborQueue,
    rip_live: Option<rip::Runtime>,
    rip_forwarding: std::sync::Arc<RipForwarding>,
    lease_gateways: BTreeMap<Endpoint, Ipv4Addr>,
    first_hop: Ipv4Addr,
    echo_ttl: u8,
    expired_at: Option<Ipv4Addr>,
    tcp_timer: Option<EventId>,
    arp_attempts: u8,
    pending: BTreeMap<EventId, Delivery>,
    probe: Probe<'a>,
    datagram: Option<Datagram>,
    dhcp_exchange: Option<DhcpExchange<'a>>,
    udp_rejected: bool,
    budget: usize,
    complete: bool,
    trace: Vec<Entry>,
    counters: BTreeMap<Endpoint, PortCounters>,
    trace_truncated: bool,
    source: Endpoint,
    destination: Ipv4Addr,
    arp_completed: bool,
    echo_sent_at: Option<(Tick, [u8; 4])>,
    rtt: Option<Tick>,
}

struct Delivery {
    from: Endpoint,
    at: Endpoint,
    bytes: Vec<u8>,
    remaining: u8,
}

fn same_network(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    u32::from(a) & mask == u32::from(b) & mask
}

/// Runs an echo in the user's project without changing configuration or time.
pub fn project_echo(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
) -> Result<EchoReport, Error> {
    project_echo_with_size(project, source, destination, 32)
}

/// As above, with an explicit ICMP Echo data length.
pub fn project_echo_with_size(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
    echo_data_len: usize,
) -> Result<EchoReport, Error> {
    run_echo_with_size(
        project,
        &project_hosts(project),
        host_port(source),
        destination,
        echo_data_len,
    )
}

/// Creates a probe without processing a scheduled event. The initial send or
/// validation failure occurs at tick zero; each step delivers at most one timer.
pub fn start_project_echo(
    project: &Project,
    source: NodeId,
    destination: Ipv4Addr,
) -> Result<EchoSession, Error> {
    start_probe(
        Cow::Owned(project.clone()),
        &project_hosts(project),
        host_port(source),
        destination,
        Probe::Echo(32),
    )
    .map(EchoSession)
}

fn host_port(node: NodeId) -> Endpoint {
    Endpoint { node, port: 0 }
}

fn project_hosts(project: &Project) -> Vec<Host> {
    project
        .nodes()
        .filter_map(|(node, _)| {
            let ip = project.host_ipv4(node, false)?;
            Some(Host {
                port: host_port(node),
                address: ip.address(),
                prefix: ip.prefix(),
            })
        })
        .collect()
}

/// Runs a single local-subnet echo on a project snapshot. Only PC/server Copper
/// ports and L2 switches participate. A failure is an observable trace result.
pub fn run_echo(
    project: &Project,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
) -> Result<EchoReport, Error> {
    run_echo_with_size(project, hosts, source, destination, 32)
}

/// Simulates an echo with the requested payload length. Oversize sends are
/// reported as MTU drops before the ARP queue is used or payload is allocated.
pub fn run_echo_with_size(
    project: &Project,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    echo_data_len: usize,
) -> Result<EchoReport, Error> {
    run_probe(
        project,
        hosts,
        source,
        destination,
        Probe::Echo(echo_data_len),
    )
    .map(|report| report.echo)
}

/// Sends exactly one datagram over virtual links. Bindings and delivery belong
/// only to this snapshot; no operating-system socket is involved. No UDP retries.
pub fn run_udp(
    project: &Project,
    hosts: &[Host],
    bindings: &[UdpBinding],
    send: UdpSend<'_>,
) -> Result<UdpReport, Error> {
    if bindings.len() > 4096 {
        return Err(Error::InvalidBinding);
    }
    let sockets: BTreeSet<_> = bindings.iter().copied().collect();
    if sockets.len() != bindings.len() {
        return Err(Error::DuplicateBinding);
    }
    if !sockets.contains(&send.from) {
        return Err(Error::UnboundSource);
    }
    let report = run_probe(
        project,
        hosts,
        send.from.host,
        send.destination,
        Probe::Udp {
            send,
            bindings: sockets,
        },
    )?;
    Ok(UdpReport {
        received: report.datagram,
        ports: report.echo.ports,
        trace: report.echo.trace,
        trace_truncated: report.echo.trace_truncated,
    })
}

/// Sends one DHCP DISCOVER across a virtual Ethernet segment, from a PC
/// without an IPv4 address to one eligible service endpoint. This checkpoint
/// does not make an offer or claim an address. The only possible I/O is
/// scheduled frame delivery inside this project snapshot.
pub fn discover_dhcp(
    project: &Project,
    source: Endpoint,
    receiver: Endpoint,
    transaction: u32,
) -> Result<UdpReport, Error> {
    let mac = dhcp_endpoints(project, source, receiver)?;
    let probe = Probe::DhcpDiscover {
        receiver,
        mac,
        transaction,
    };
    let mut lab = empty_lab(Cow::Borrowed(project), source, Ipv4Addr::BROADCAST, probe)?;
    let mut frame = Frame::new(
        mac,
        Mac::BROADCAST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        DHCP_DISCOVERY,
    );
    frame.data = dhcp::discover_payload(dhcp::ClientId(mac.0), transaction).to_vec();
    lab.emit(source, frame);
    lab.settle(false);
    while lab.step() {}
    Ok(UdpReport {
        received: lab.datagram,
        ports: lab.counters,
        trace: lab.trace,
        trace_truncated: lab.trace_truncated,
    })
}

fn dhcp_endpoints(project: &Project, source: Endpoint, receiver: Endpoint) -> Result<Mac, Error> {
    let source_node = project.node(source.node).ok_or(Error::UnknownSource)?;
    let server_node = project.node(receiver.node).ok_or(Error::InvalidBinding)?;
    if source_node.profile != Profile::Computer || source.port != 0 {
        return Err(Error::UnknownSource);
    }
    if !matches!(server_node.profile, Profile::Server | Profile::Router)
        || server_node.profile.ports().get(usize::from(receiver.port)) != Some(&Medium::Copper)
    {
        return Err(Error::InvalidBinding);
    }
    Mac::for_node(source.node)
}

const DHCP_REPLY: Protocol = Protocol::Udp {
    source: DHCP_SERVER_PORT,
    destination: DHCP_CLIENT_PORT,
};
const TICKS_PER_SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpAddress {
    pub lease: dhcp::Lease,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhcpReport {
    pub address: Option<DhcpAddress>,
    /// True only when the virtual server processed DHCPRELEASE; there is no ACK.
    pub released: bool,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
}

#[derive(Clone, Copy)]
enum DhcpFlow {
    Acquire,
    Renew {
        address: Ipv4Addr,
        requested_at: Tick,
    },
    Release(Ipv4Addr),
}

impl DhcpFlow {
    fn existing(self) -> Option<Ipv4Addr> {
        match self {
            Self::Acquire => None,
            Self::Renew { address, .. } | Self::Release(address) => Some(address),
        }
    }

    fn first(self) -> dhcp::Message {
        match self {
            Self::Acquire => dhcp::Message::Discover,
            Self::Renew { .. } => dhcp::Message::Renew,
            Self::Release(_) => dhcp::Message::Release,
        }
    }
}

struct DhcpExchange<'a> {
    flow: DhcpFlow,
    receiver: Endpoint,
    server: Ipv4Addr,
    server_mac: Mac,
    client_mac: Mac,
    transaction: u32,
    expected: dhcp::Message,
    clock_base: Tick,
    pool: &'a dhcp::Pool,
    book: &'a mut dhcp::LeaseBook,
    in_use: &'a BTreeSet<Ipv4Addr>,
    candidate: Option<Ipv4Addr>,
    pending_ack: Option<dhcp::Lease>,
    address: Option<DhcpAddress>,
    released: bool,
}

impl DhcpExchange<'_> {
    fn options(&self, address: Ipv4Addr) -> dhcp::Options {
        dhcp::Options {
            server: self.server,
            address,
            prefix: self.pool.prefix(),
            router: self.pool.gateway(),
            dns: self.pool.dns(),
        }
    }

    fn frame(&self, message: dhcp::Message) -> Frame {
        use dhcp::Message::*;
        let reply = matches!(message, Offer | Ack);
        let existing = self.flow.existing();
        let options = self.options(self.candidate.unwrap_or(Ipv4Addr::UNSPECIFIED));
        // Retain the virtual server MAC from the original exchange. Manual
        // renewal and release are unicast on the same simulated segment.
        let mut frame = Frame::new(
            if reply {
                self.server_mac
            } else {
                self.client_mac
            },
            existing.map_or(Mac::BROADCAST, |_| {
                if reply {
                    self.client_mac
                } else {
                    self.server_mac
                }
            }),
            if reply {
                self.server
            } else {
                existing.unwrap_or(Ipv4Addr::UNSPECIFIED)
            },
            existing.map_or(
                Ipv4Addr::BROADCAST,
                |ip| if reply { ip } else { self.server },
            ),
            if reply { DHCP_REPLY } else { DHCP_DISCOVERY },
        );
        frame.data = dhcp::exchange_payload(
            message,
            dhcp::ClientId(self.client_mac.0),
            self.transaction,
            options,
        )
        .to_vec();
        frame
    }
}

/// Local DHCP service runtime in one immutable topology snapshot. The
/// project does not store or share these leases, and the OS is not involved.
pub struct DhcpSession<'a> {
    project: Cow<'a, Project>,
    receiver: Endpoint,
    server: Ipv4Addr,
    pool: dhcp::Pool,
    book: dhcp::LeaseBook,
    in_use: BTreeSet<Ipv4Addr>,
    acknowledged: BTreeMap<Endpoint, ClientLease>,
    require_client_mode: bool,
    now: Tick,
}

#[derive(Clone, Copy)]
struct ClientLease {
    address: DhcpAddress,
    renewal: Option<(u32, Tick)>,
}

impl<'a> DhcpSession<'a> {
    pub fn new(project: &'a Project, receiver: Endpoint, pool: dhcp::Pool) -> Result<Self, Error> {
        Self::with_project(Cow::Borrowed(project), receiver, pool)
    }

    fn with_project(
        project: Cow<'a, Project>,
        receiver: Endpoint,
        pool: dhcp::Pool,
    ) -> Result<Self, Error> {
        let server_node = project.node(receiver.node).ok_or(Error::InvalidBinding)?;
        if !matches!(server_node.profile, Profile::Server | Profile::Router)
            || server_node.profile.ports().get(usize::from(receiver.port)) != Some(&Medium::Copper)
        {
            return Err(Error::InvalidBinding);
        }
        let server = project
            .host_ipv4(receiver.node, false)
            .or_else(|| project.interface_ipv4(receiver, false))
            .ok_or(Error::InvalidDhcpService)?;
        if !pool.matches_interface(server.address(), server.prefix()) {
            return Err(Error::InvalidDhcpService);
        }
        let snapshot = project.as_ref();
        let in_use = snapshot
            .nodes()
            .flat_map(|(node, profile)| {
                snapshot.host_ipv4(node, false).into_iter().chain(
                    (0..profile.profile.ports().len()).filter_map(move |port| {
                        snapshot.interface_ipv4(
                            Endpoint {
                                node,
                                port: port as u16,
                            },
                            false,
                        )
                    }),
                )
            })
            .map(HostIpv4::address)
            .collect();
        Ok(Self {
            project,
            receiver,
            server: server.address(),
            book: dhcp::LeaseBook::new(
                pool.clone(),
                NonZeroU64::new(4 * TICKS_PER_SECOND).unwrap(),
                NonZeroU64::new(u64::from(dhcp::LEASE_SECONDS) * TICKS_PER_SECOND).unwrap(),
            ),
            pool,
            in_use,
            acknowledged: BTreeMap::new(),
            require_client_mode: false,
            now: Tick(0),
        })
    }

    /// Starts a service explicitly enabled in the project configuration.
    /// Only clients whose running mode is DHCP may acquire addresses.
    pub fn configured(project: &'a Project, receiver: Endpoint) -> Result<Self, Error> {
        let pool = project
            .effective_dhcp_pool(receiver, false)
            .map(Cow::into_owned)
            .ok_or(Error::InvalidDhcpService)?;
        let mut service = Self::new(project, receiver, pool)?;
        service.require_client_mode = true;
        Ok(service)
    }

    pub fn service_endpoint(&self) -> Endpoint {
        self.receiver
    }

    /// Active server-side bindings only; pending offers are not leases.
    pub fn bindings(&self) -> impl Iterator<Item = (dhcp::ClientId, dhcp::Lease)> + '_ {
        self.book.bindings()
    }

    pub fn time(&self) -> Tick {
        self.now
    }

    /// Advance the virtual lease clock explicitly, without using wall time.
    pub fn advance(&mut self, now: Tick) -> Result<(), dhcp::LeaseError> {
        self.book.advance(now)?;
        self.now = now;
        self.acknowledged
            .retain(|_, client| client.address.lease.expires > now);
        Ok(())
    }

    pub fn address(&self, client: Endpoint) -> Option<DhcpAddress> {
        self.acknowledged.get(&client).map(|lease| lease.address)
    }

    /// Ping with virtual leases from this runtime and the snapshot's ordinary
    /// configured host addresses. Does not read the host routing table.
    pub fn echo(&self, client: Endpoint, destination: Ipv4Addr) -> Result<EchoReport, Error> {
        let gateways = self.lease_gateways();
        start_probe_with_gateways(
            Cow::Borrowed(self.project.as_ref()),
            &self.leased_hosts(),
            client,
            destination,
            Probe::Echo(32),
            gateways,
        )
        .map(|lab| finish_probe(lab).echo)
    }

    fn lease_gateways(&self) -> BTreeMap<Endpoint, Ipv4Addr> {
        self.acknowledged
            .iter()
            .filter_map(|(&port, lease)| Some((port, lease.address.router?)))
            .collect()
    }

    /// Virtual ICMP trace using this session's active client addresses/gateways.
    pub fn trace_route(
        &self,
        client: Endpoint,
        target: Ipv4Addr,
        max_hops: NonZeroU16,
    ) -> Result<Vec<TraceHop>, Error> {
        routing::trace_route(
            self.project.as_ref(),
            &self.leased_hosts(),
            client,
            target,
            max_hops,
            &self.lease_gateways(),
            &Default::default(),
        )
    }

    /// Use the DNS server actually delivered to this client in its ACK.
    pub fn resolve(
        &self,
        client: UdpBinding,
        name: &dns::Name,
        id: u16,
    ) -> Result<dns::Report, dns::Error> {
        let address = self.address(client.host).ok_or(dns::Error::NoLease)?;
        let destination = address.dns.ok_or(dns::Error::NoDnsOption)?;
        dns::query_project(
            self.project.as_ref(),
            &self.leased_hosts(),
            client,
            destination,
            name,
            id,
        )
    }

    /// Change DNS records or enable state, but not the DNS address supplied by DHCP.
    pub fn refresh_dns_config(
        &mut self,
        node: netlab_topology::NodeId,
        config: Option<netlab_topology::DnsConfig>,
    ) -> Result<(), netlab_topology::Error> {
        self.project.to_mut().set_running_dns_config(node, config)
    }

    fn leased_hosts(&self) -> Vec<Host> {
        self.project
            .nodes()
            .filter(|(_, node)| matches!(node.profile, Profile::Computer | Profile::Server))
            .filter_map(|(node, _)| {
                let port = Endpoint { node, port: 0 };
                if let Some(address) = self.address(port) {
                    return Some(Host {
                        port,
                        address: address.lease.address,
                        prefix: address.prefix,
                    });
                }
                let config = self.project.host_ipv4(node, false)?;
                Some(Host {
                    port,
                    address: config.address(),
                    prefix: config.prefix(),
                })
            })
            .collect()
    }

    /// Schedule one same-segment acquisition and retain only an acknowledged
    /// address as client state. Traces use a single monotonic virtual timeline.
    pub fn acquire(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        self.exchange(source, transaction, DhcpFlow::Acquire)
    }

    /// Explicit unicast REQUEST; the client changes its expiry only after ACK.
    pub fn renew(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        let flow = self
            .acknowledged
            .get_mut(&source)
            .map_or(DhcpFlow::Acquire, |current| {
                let origin = current
                    .renewal
                    .filter(|&(last, _)| last == transaction)
                    .map_or(self.now, |(_, tick)| tick);
                current.renewal = Some((transaction, origin));
                DhcpFlow::Renew {
                    address: current.address.lease.address,
                    requested_at: origin,
                }
            });
        self.exchange(source, transaction, flow)
    }

    /// One initial attempt and at most two retries on the virtual clock.
    /// This lab uses deterministic 4/8 second gaps, not wall time or T1/T2.
    /// Exhaustion is conclusive and is not retried.
    pub fn request_with_retry(
        &mut self,
        source: Endpoint,
        transaction: u32,
        renew: bool,
    ) -> Result<DhcpReport, Error> {
        let renewing = renew && self.address(source).is_some();
        let run = |service: &mut Self| {
            if renewing {
                service.renew(source, transaction)
            } else {
                service.acquire(source, transaction)
            }
        };
        let mut report = run(self)?;
        let exhausted = |report: &DhcpReport| {
            report.trace.iter().any(|entry| {
                matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::DhcpExhausted,
                        ..
                    }
                )
            })
        };
        let mut terminal = exhausted(&report);
        for (index, seconds) in [4, 8].into_iter().enumerate() {
            if report.address.is_some() || terminal {
                break;
            }
            let at =
                offset_tick(self.now, Tick(seconds * TICKS_PER_SECOND)).ok_or(Error::Scheduler)?;
            self.advance(at).map_err(|_| Error::Scheduler)?;
            if renewing && self.address(source).is_none() {
                break;
            }
            if report.trace.len() < MAX_TRACE {
                report.trace.push(Entry {
                    time: at,
                    action: Action::DhcpRetry {
                        at: source,
                        attempt: index as u8 + 2,
                    },
                });
            } else {
                report.trace_truncated = true;
            }
            let next = run(self)?;
            terminal = exhausted(&next);
            report.address = next.address;
            let room = MAX_TRACE.saturating_sub(report.trace.len());
            report.trace_truncated |= next.trace_truncated || next.trace.len() > room;
            report.trace.extend(next.trace.into_iter().take(room));
            for (endpoint, counts) in next.ports {
                let total = report.ports.entry(endpoint).or_default();
                total.frames_sent = total.frames_sent.saturating_add(counts.frames_sent);
                total.frames_received =
                    total.frames_received.saturating_add(counts.frames_received);
                total.bytes_sent = total.bytes_sent.saturating_add(counts.bytes_sent);
                total.bytes_received = total.bytes_received.saturating_add(counts.bytes_received);
                total.frame_drops = total.frame_drops.saturating_add(counts.frame_drops);
            }
        }
        Ok(report)
    }

    /// Stop using this address after sending RELEASE, even if delivery fails.
    /// The server does not free the address unless it receives RELEASE or the
    /// independent server-side lease expires.
    pub fn release(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        let address = self.address(source).ok_or(Error::InvalidDhcpService)?;
        let report = self.exchange(
            source,
            transaction,
            DhcpFlow::Release(address.lease.address),
        )?;
        self.acknowledged.remove(&source);
        Ok(report)
    }

    fn exchange(
        &mut self,
        source: Endpoint,
        transaction: u32,
        flow: DhcpFlow,
    ) -> Result<DhcpReport, Error> {
        if self.require_client_mode && !self.project.dhcp_client(source.node, false) {
            return Err(Error::InvalidDhcpService);
        }
        let client_mac = dhcp_endpoints(self.project.as_ref(), source, self.receiver)?;
        let exchange = DhcpExchange {
            flow,
            receiver: self.receiver,
            server: self.server,
            server_mac: Mac::for_node(self.receiver.node)?,
            client_mac,
            transaction,
            expected: flow.first(),
            clock_base: self.now,
            pool: &self.pool,
            book: &mut self.book,
            in_use: &self.in_use,
            candidate: flow.existing(),
            pending_ack: None,
            address: None,
            released: false,
        };
        let frame = exchange.frame(flow.first());
        let mut lab = empty_lab(
            Cow::Borrowed(self.project.as_ref()),
            source,
            Ipv4Addr::BROADCAST,
            Probe::DhcpExchange,
        )?;
        lab.dhcp_exchange = Some(exchange);
        lab.emit(source, frame);
        lab.settle(false);
        while lab.step() {}
        let end = offset_tick(self.now, lab.engine.snapshot().now).ok_or(Error::Scheduler)?;
        let mut trace = std::mem::take(&mut lab.trace);
        for entry in &mut trace {
            entry.time = offset_tick(self.now, entry.time).ok_or(Error::Scheduler)?;
        }
        let (address, released) = lab.dhcp_exchange.take().map_or((None, false), |exchange| {
            (exchange.address, exchange.released)
        });
        let report = DhcpReport {
            address,
            released,
            ports: lab.counters,
            trace,
            trace_truncated: lab.trace_truncated,
        };
        self.advance(end).map_err(|_| Error::Scheduler)?;
        if let Some(address) = address.filter(|value| value.lease.expires > end) {
            let renewal = match flow {
                DhcpFlow::Renew { requested_at, .. } => Some((transaction, requested_at)),
                _ => None,
            };
            self.acknowledged
                .insert(source, ClientLease { address, renewal });
        }
        Ok(report)
    }
}

impl DhcpSession<'static> {
    /// Owns the project revision so a desktop can keep a runtime beside its
    /// editable workspace. Invalidate this runtime when that revision changes.
    pub fn configured_snapshot(project: Project, receiver: Endpoint) -> Result<Self, Error> {
        let pool = project
            .effective_dhcp_pool(receiver, false)
            .map(Cow::into_owned)
            .ok_or(Error::InvalidDhcpService)?;
        let mut service = Self::with_project(Cow::Owned(project), receiver, pool)?;
        service.require_client_mode = true;
        Ok(service)
    }
}

fn offset_tick(base: Tick, elapsed: Tick) -> Option<Tick> {
    base.0.checked_add(elapsed.0).map(Tick)
}

/// One local DHCP acquisition with one explicitly selected virtual server.
/// Keeps service and client state in this run only. Does not edit the project,
/// create host sockets or ask the operating system to assign an address.
pub fn acquire_dhcp(
    project: &Project,
    source: Endpoint,
    receiver: Endpoint,
    pool: dhcp::Pool,
    transaction: u32,
) -> Result<DhcpReport, Error> {
    DhcpSession::new(project, receiver, pool)?.acquire(source, transaction)
}

fn run_probe(
    project: &Project,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'_>,
) -> Result<RunReport, Error> {
    start_probe(Cow::Borrowed(project), hosts, source, destination, probe).map(finish_probe)
}

fn finish_probe(mut lab: Lab<'_>) -> RunReport {
    while lab.step() {}
    RunReport {
        echo: EchoReport {
            neighbor: lab
                .arp_cache
                .get(&(lab.source, lab.first_hop))
                .map(|entry| (lab.first_hop, entry.value.0)),
            ports: lab.counters,
            rtt: lab.rtt,
            trace: lab.trace,
            trace_truncated: lab.trace_truncated,
        },
        datagram: lab.datagram,
    }
}

fn lab_start_tcp<'a>(
    project: &'a Project,
    hosts: &[Host],
    flow: tcp::Flow<'a>,
) -> Result<Lab<'a>, Error> {
    let source = flow.send.from.host;
    let destination = flow.send.destination;
    start_probe(
        Cow::Borrowed(project),
        hosts,
        source,
        destination,
        Probe::Tcp(flow),
    )
}

fn start_probe<'a>(
    project: Cow<'a, Project>,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
) -> Result<Lab<'a>, Error> {
    start_probe_with_gateways(project, hosts, source, destination, probe, BTreeMap::new())
}

fn start_probe_with_gateways<'a>(
    project: Cow<'a, Project>,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
    lease_gateways: BTreeMap<Endpoint, Ipv4Addr>,
) -> Result<Lab<'a>, Error> {
    if hosts.len() > netlab_topology::MAX_NODES {
        return Err(Error::InvalidHost);
    }
    let eligible = hosts
        .iter()
        .find(|host| host.port == source)
        .ok_or(Error::UnknownSource)?;
    if !HostIpv4::valid_address(destination) || destination == eligible.address {
        return Err(Error::InvalidDestination);
    }
    let mut ports = BTreeMap::new();
    let mut addresses = BTreeSet::new();
    let mut ordered = hosts.to_vec();
    ordered.sort_by_key(|host| host.port);
    for host in ordered {
        let Some(node) = project.node(host.port.node) else {
            return Err(Error::InvalidHost);
        };
        if !matches!(node.profile, Profile::Computer | Profile::Server)
            || host.port.port != 0
            || host.prefix > 32
            || !HostIpv4::valid_address(host.address)
        {
            return Err(Error::InvalidHost);
        }
        if !addresses.insert(host.address)
            || ports
                .insert(
                    host.port,
                    HostState {
                        host,
                        mac: Mac::for_node(host.port.node)?,
                    },
                )
                .is_some()
        {
            return Err(Error::DuplicateHost);
        }
    }
    if let Probe::Udp { bindings, .. } = &probe
        && bindings
            .iter()
            .any(|binding| !ports.contains_key(&binding.host))
    {
        return Err(Error::InvalidBinding);
    }
    let mut lab = empty_lab(project, source, destination, probe)?;
    let next_hop = if matches!(lab.probe, Probe::Tcp(_)) {
        // TCP's link-layer reply path is still same-segment only.
        same_network(eligible.address, destination, eligible.prefix).then_some(destination)
    } else {
        lab.lease_gateways = lease_gateways;
        lab.host_next_hop(eligible, destination)
    };
    lab.hosts = ports;
    let max_data = if matches!(lab.probe, Probe::Tcp(_)) {
        wire::MAX_TCP_DATA
    } else {
        wire::MAX_TRANSPORT_DATA
    };
    if lab.probe.data_len() > max_data {
        lab.frame_drop(source, Drop::MtuExceeded);
        lab.complete = true;
    } else if let Some(hop) = next_hop {
        lab.first_hop = hop;
        lab.resolve_neighbor();
        lab.settle(false);
    } else {
        lab.drop(source, Drop::OffSubnet);
        lab.complete = true;
    }
    Ok(lab)
}

fn empty_lab<'a>(
    project: Cow<'a, Project>,
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
) -> Result<Lab<'a>, Error> {
    let mut engine = Engine::new(Limits {
        queue: MAX_PENDING,
        per_tick: MAX_PENDING,
    });
    let mut devices = BTreeMap::new();
    for (node, _) in project.nodes() {
        let Applied::Device(id) = engine
            .apply(Command::AddDevice)
            .map_err(|_| Error::Scheduler)?
        else {
            return Err(Error::Scheduler);
        };
        devices.insert(node, id);
    }
    let mut neighbors = BTreeMap::new();
    for (_, link) in project
        .links()
        .filter(|(_, link)| link.medium == Medium::Copper)
    {
        let [a, b] = link.ends;
        neighbors.insert(a, (b, link.copper_wiring));
        neighbors.insert(b, (a, link.copper_wiring));
    }
    Ok(Lab {
        engine,
        project,
        devices,
        neighbors,
        tx_available: BTreeMap::new(),
        tx_pending: BTreeMap::new(),
        rx_pending: BTreeMap::new(),
        hosts: BTreeMap::new(),
        learned: BTreeMap::new(),
        arp_cache: BTreeMap::new(),
        arp_timer: None,
        routed_arp: routing::NeighborQueue::default(),
        rip_live: None,
        rip_forwarding: Default::default(),
        lease_gateways: BTreeMap::new(),
        first_hop: destination,
        echo_ttl: 64,
        expired_at: None,
        tcp_timer: None,
        arp_attempts: 0,
        pending: BTreeMap::new(),
        probe,
        datagram: None,
        dhcp_exchange: None,
        udp_rejected: false,
        budget: MAX_STEPS,
        complete: false,
        trace: Vec::new(),
        counters: BTreeMap::new(),
        trace_truncated: false,
        source,
        destination,
        arp_completed: false,
        inspection: inspect::Runtime::default(),
        echo_sent_at: None,
        rtt: None,
    })
}

fn frame_drop_reason(error: wire::Error) -> Drop {
    match error {
        wire::Error::Mtu => Drop::MtuExceeded,
        wire::Error::FrameCheckSequence => Drop::BadFrameCheckSequence,
        _ => Drop::InvalidFrame,
    }
}

impl Lab<'_> {
    fn step(&mut self) -> bool {
        if self.complete {
            return false;
        }
        let Step::Event(timer) = self.engine.step() else {
            // A nonempty engine can refuse dispatch at its per-tick bound.
            self.settle(self.engine.snapshot().pending != 0);
            return false;
        };
        self.budget -= 1;
        if matches!(timer.tag, rip::PERIODIC | rip::TRIGGERED) {
            self.on_rip_timer(timer);
        } else if timer.tag == RESOLVE_NEIGHBOR && self.arp_timer == Some(timer.id) {
            self.arp_timer = None;
            if self.arp_attempts < ARP_ATTEMPTS {
                self.resolve_neighbor();
            }
        } else if timer.tag == TCP_TIMER && self.tcp_timer == Some(timer.id) {
            self.retry_tcp();
        } else if timer.tag == routing::ROUTED_NEIGHBOR {
            self.retry_neighbor(timer.id);
        } else if let Some(delivery) = self.pending.remove(&timer.id) {
            Self::release_slot(&mut self.tx_pending, delivery.from);
            Self::release_slot(&mut self.rx_pending, delivery.at);
            match wire::decode(&delivery.bytes, delivery.remaining) {
                Ok(frame) => {
                    let Some(headers) = wire::headers(&delivery.bytes) else {
                        self.frame_drop(delivery.at, Drop::InvalidFrame);
                        self.settle(false);
                        return true;
                    };
                    let counters = self.counters.entry(delivery.at).or_default();
                    counters.frames_received += 1;
                    counters.bytes_received += delivery.bytes.len() as u64;
                    self.receive(delivery.at, frame, headers);
                }
                Err(error) => self.frame_drop(delivery.at, frame_drop_reason(error)),
            }
        }
        self.settle(false);
        true
    }

    fn settle(&mut self, forced_exhaustion: bool) {
        if self.rip_live.is_some() {
            self.complete = forced_exhaustion || self.budget == 0;
            return;
        }
        if self.complete || self.finished() {
            self.complete = true;
            return;
        }
        let exhausted = forced_exhaustion || self.budget == 0;
        if !exhausted && self.engine.snapshot().pending != 0 {
            return;
        }
        self.complete = true;
        self.drop(
            self.source,
            if exhausted {
                Drop::QueueBudget
            } else if matches!(self.probe, Probe::DhcpDiscover { .. } | Probe::DhcpExchange) {
                Drop::NoDhcpDelivery
            } else if !self.arp_completed {
                Drop::NoArpReply
            } else {
                match self.probe {
                    Probe::Echo(_) => Drop::NoEchoReply,
                    Probe::Udp { .. } => Drop::NoUdpDelivery,
                    Probe::Tcp(_) => Drop::TcpTimeout,
                    Probe::DhcpDiscover { .. } | Probe::DhcpExchange => Drop::NoDhcpDelivery,
                }
            },
        );
    }

    fn finished(&self) -> bool {
        self.rtt.is_some()
            || self.expired_at.is_some()
            || self.datagram.is_some()
            || self.udp_rejected
    }

    fn resolve_neighbor(&mut self) {
        let Some(host) = self.hosts.get(&self.source).cloned() else {
            return;
        };
        let key = (self.source, self.first_hop);
        let now = self.engine.snapshot().now;
        if let Some(mac) = self
            .arp_cache
            .get(&key)
            .and_then(|entry| entry.fresh(now, ARP_LIFETIME))
        {
            self.send_probe(&host, mac);
            return;
        }
        self.arp_cache.remove(&key);
        let Some(target) = self.devices.get(&self.source.node).copied() else {
            return;
        };
        let Ok(Applied::Timer(timer)) = self.engine.apply(Command::Schedule {
            target,
            delay: ARP_RETRY,
            tag: RESOLVE_NEIGHBOR,
        }) else {
            self.drop(self.source, Drop::QueueBudget);
            return;
        };
        self.arp_timer = Some(timer);
        self.arp_attempts += 1;
        if self.arp_attempts > 1 {
            self.log(Action::ArpRetry {
                at: self.source,
                attempt: self.arp_attempts,
            });
        }
        self.emit(
            self.source,
            Frame::new(
                host.mac,
                Mac::BROADCAST,
                host.host.address,
                self.first_hop,
                Protocol::ArpRequest,
            ),
        );
    }

    fn send_probe(&mut self, host: &HostState, target_mac: Mac) {
        self.arp_completed = true;
        let (kind, data) = match &self.probe {
            Probe::DhcpDiscover { .. } | Probe::DhcpExchange => return,
            Probe::Tcp(flow) => {
                let frame = flow.initial(host, target_mac);
                self.send_tcp(self.source, frame, 1);
                return;
            }
            Probe::Echo(size) => (Protocol::EchoRequest, vec![0xa5; *size]),
            Probe::Udp { send, .. } => (
                Protocol::Udp {
                    source: send.from.port,
                    destination: send.port,
                },
                send.data.to_vec(),
            ),
        };
        let mut frame = Frame::new(
            host.mac,
            target_mac,
            host.host.address,
            self.destination,
            kind,
        );
        frame.data = data;
        if kind == Protocol::EchoRequest {
            frame.ttl = self.echo_ttl;
            let tick = self.engine.snapshot().now;
            let [a, b] = (host.host.port.node.get() as u16).to_be_bytes();
            let [c, d] = (tick.0 as u16).to_be_bytes();
            frame.echo_id_sequence = [a, b, c, d];
            self.echo_sent_at = Some((tick, frame.echo_id_sequence));
        }
        self.emit(self.source, frame);
    }

    fn send_tcp(&mut self, from: Endpoint, frame: Frame, attempts: u8) {
        let Probe::Tcp(flow) = &mut self.probe else {
            return;
        };
        flow.in_flight = Some(tcp::Flight {
            from,
            frame: frame.clone(),
            attempts,
        });
        self.tcp_timer = self.devices.get(&from.node).and_then(|&target| {
            match self.engine.apply(Command::Schedule {
                target,
                delay: TCP_RETRY,
                tag: TCP_TIMER,
            }) {
                Ok(Applied::Timer(timer)) => Some(timer),
                _ => None,
            }
        });
        if self.tcp_timer.is_none() {
            self.drop(from, Drop::QueueBudget);
            self.complete = true;
            return;
        }
        self.emit(from, frame);
    }

    fn retry_tcp(&mut self) {
        self.tcp_timer = None;
        let Probe::Tcp(flow) = &mut self.probe else {
            return;
        };
        let Some(flight) = flow.in_flight.take() else {
            return;
        };
        if flight.attempts >= TCP_ATTEMPTS {
            self.drop(flight.from, Drop::TcpTimeout);
            self.complete = true;
            return;
        }
        let attempt = flight.attempts + 1;
        self.log(Action::TcpRetry {
            at: flight.from,
            attempt,
        });
        self.send_tcp(flight.from, flight.frame, attempt);
    }

    fn receive_tcp(&mut self, at: Endpoint, frame: Frame, header: TcpHeader) {
        let Probe::Tcp(flow) = &mut self.probe else {
            return;
        };
        if !flow.expects(&frame) {
            self.drop(at, Drop::UnexpectedTcp);
            return;
        }
        if let Some(timer) = self.tcp_timer.take() {
            let _ = self.engine.apply(Command::Cancel(timer));
        }
        let length = frame.data.len();
        let reply = flow.receive(at, frame);
        flow.in_flight = None;
        let terminal = flow.outcome.as_ref().map(|outcome| match outcome {
            tcp::Outcome::Received(_) => None,
            tcp::Outcome::Refused => Some(Drop::TcpRefused),
            tcp::Outcome::Failed(reason) => Some(*reason),
        });
        self.log(Action::TcpAccepted {
            at,
            header,
            bytes: length,
        });
        if let Some(reason) = terminal {
            if let Some(reason) = reason {
                self.drop(at, reason);
            }
            self.complete = true;
        } else if let Some(reply) = reply {
            self.send_tcp(at, reply, 1);
        }
    }

    fn log(&mut self, action: Action) {
        if self.trace.len() < MAX_TRACE {
            self.trace.push(Entry {
                time: self.engine.snapshot().now,
                action,
            });
        } else {
            self.trace_truncated = true;
        }
    }

    fn drop(&mut self, at: Endpoint, reason: Drop) {
        self.log(Action::Dropped { at, reason });
    }

    fn frame_drop(&mut self, at: Endpoint, reason: Drop) {
        self.counters.entry(at).or_default().frame_drops += 1;
        self.drop(at, reason);
    }

    fn release_slot(slots: &mut BTreeMap<Endpoint, u16>, at: Endpoint) {
        if let std::collections::btree_map::Entry::Occupied(mut count) = slots.entry(at) {
            if *count.get() == 1 {
                count.remove();
            } else {
                *count.get_mut() -= 1;
            }
        }
    }

    fn emit(&mut self, from: Endpoint, frame: Frame) {
        if self.project.powered(from.node) == Some(false) {
            self.frame_drop(from, Drop::DeviceUnpowered);
            return;
        }
        if !self.acl_allows(from, netlab_topology::acl::Direction::Out, &frame) {
            return;
        }
        let Some((to, wiring)) = self.neighbors.get(&from).copied() else {
            self.frame_drop(from, Drop::Disconnected);
            return;
        };
        if self.project.powered(to.node) == Some(false) {
            self.frame_drop(to, Drop::DeviceUnpowered);
            return;
        }
        for end in [from, to] {
            if self.project.enabled(end, false) != Some(true) {
                self.frame_drop(end, Drop::DisabledPort);
                return;
            }
        }
        if frame.remaining == 0 {
            self.frame_drop(from, Drop::HopBudget);
            return;
        }
        let (Some(tx), Some(rx)) = (
            self.project.copper_settings(from, false),
            self.project.copper_settings(to, false),
        ) else {
            self.frame_drop(from, Drop::UnsupportedDevice);
            return;
        };
        use netlab_topology::{Duplex, LinkState};
        let (speed, duplex) = match self.project.negotiate_copper(from, to, wiring) {
            Some(Ok(valid)) => valid,
            Some(Err(LinkState::WiringMismatch)) => {
                self.frame_drop(from, Drop::WiringMismatch);
                return;
            }
            Some(Err(LinkState::SpeedMismatch)) => {
                self.frame_drop(from, Drop::SpeedMismatch);
                return;
            }
            Some(Err(LinkState::DuplexMismatch)) => {
                self.frame_drop(from, Drop::DuplexMismatch);
                return;
            }
            _ => {
                self.frame_drop(from, Drop::UnsupportedDevice);
                return;
            }
        };
        let bytes = match wire::encode(&frame) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.frame_drop(from, frame_drop_reason(error));
                return;
            }
        };
        let Some(headers) = wire::headers(&bytes) else {
            self.frame_drop(from, Drop::InvalidFrame);
            return;
        };
        let payload = bytes.len() - wire::ethernet_header_len(frame.vlan) - wire::FCS_LEN;
        for (port, settings) in [(from, tx), (to, rx)] {
            if payload > usize::from(settings.mtu) {
                self.frame_drop(port, Drop::MtuExceeded);
                return;
            }
        }
        // A scheduled frame reserves one egress slot and one receive slot.
        // On this zero-propagation copper model, both free when the frame arrives,
        // even if the frame later fails FCS or link-layer destination validation.
        if self.tx_pending.get(&from).copied().unwrap_or(0) >= MAX_PENDING_TX {
            self.frame_drop(from, Drop::TxQueueFull);
            return;
        }
        if self.rx_pending.get(&to).copied().unwrap_or(0) >= MAX_PENDING_RX {
            self.frame_drop(to, Drop::RxQueueFull);
            return;
        }
        let now = self.engine.snapshot().now;
        let mut available = self.tx_available.get(&from).copied().unwrap_or(now);
        if duplex == Duplex::Half {
            available = available.max(self.tx_available.get(&to).copied().unwrap_or(now));
        }
        // An Ethernet tick is 100 microseconds. Rounded serialization takes at least one tick.
        let serialization = (bytes.len() as u64 * 8).div_ceil(u64::from(speed) * MICROS_PER_TICK);
        let occupied_until = Tick(now.0.max(available.0) + serialization);
        let Some(target) = self.devices.get(&to.node).copied() else {
            self.frame_drop(to, Drop::UnsupportedDevice);
            return;
        };
        match self.engine.apply(Command::Schedule {
            target,
            delay: Tick(occupied_until.0 - now.0),
            tag: DELIVER_FRAME,
        }) {
            Ok(Applied::Timer(id)) => {
                self.inspect_forwarded(from, &frame, now);
                self.tx_available.insert(from, occupied_until);
                if duplex == Duplex::Half {
                    self.tx_available.insert(to, occupied_until);
                }
                let counters = self.counters.entry(from).or_default();
                counters.frames_sent += 1;
                counters.bytes_sent += bytes.len() as u64;
                *self.tx_pending.entry(from).or_default() += 1;
                *self.rx_pending.entry(to).or_default() += 1;
                self.pending.insert(
                    id,
                    Delivery {
                        from,
                        at: to,
                        bytes,
                        remaining: frame.remaining - 1,
                    },
                );
                self.log(Action::Sent {
                    from,
                    to,
                    protocol: frame.kind,
                    headers,
                });
            }
            _ => self.frame_drop(from, Drop::QueueBudget),
        }
    }

    // Called after the real frame has passed link, queue and wire validation.
    // Our fixed profile recognizes canonical packets instead of accepting any
    // extra options, relays or frames outside the current transaction.
    fn process_dhcp(&mut self, at: Endpoint, frame: &Frame) -> bool {
        use dhcp::Message::*;
        let Some(mut exchange) = self.dhcp_exchange.take() else {
            return false;
        };
        let request = matches!(exchange.expected, Discover | Request | Renew | Release);
        let target = if request {
            exchange.receiver
        } else {
            self.source
        };
        if at != target {
            self.dhcp_exchange = Some(exchange);
            return false;
        }
        let expected = exchange.frame(exchange.expected);
        if frame.from != expected.from
            || frame.to != expected.to
            || frame.source != expected.source
            || frame.target != expected.target
            || frame.kind != expected.kind
            || frame.data != expected.data
        {
            self.dhcp_exchange = Some(exchange);
            return false;
        }
        let Some(now) = offset_tick(exchange.clock_base, self.engine.snapshot().now) else {
            self.complete = true;
            self.drop(at, Drop::NoDhcpDelivery);
            self.dhcp_exchange = Some(exchange);
            return true;
        };
        let client = dhcp::ClientId(exchange.client_mac.0);
        let msg = exchange.expected;
        self.log(Action::DhcpMessage { at, message: msg });
        let result = match msg {
            Discover => exchange
                .book
                .offer(client, exchange.transaction, now, exchange.in_use)
                .map(|offer| {
                    exchange.candidate = Some(offer.address);
                    Some(Offer)
                }),
            Offer => Ok(Some(Request)),
            Request => {
                let address = exchange.candidate.unwrap_or(Ipv4Addr::UNSPECIFIED);
                exchange
                    .book
                    .accept(client, exchange.transaction, address, now, exchange.in_use)
                    .map(|lease| {
                        exchange.pending_ack = Some(lease);
                        Some(Ack)
                    })
            }
            Renew => {
                let address = exchange.candidate.unwrap_or(Ipv4Addr::UNSPECIFIED);
                exchange
                    .book
                    .renew(client, exchange.transaction, address, now, exchange.in_use)
                    .map(|mut lease| {
                        // The client uses its own REQUEST send tick as the lease origin.
                        if let DhcpFlow::Renew { requested_at, .. } = exchange.flow
                            && let Some(expiry) = offset_tick(
                                requested_at,
                                Tick(u64::from(dhcp::LEASE_SECONDS) * TICKS_PER_SECOND),
                            )
                        {
                            lease.expires = lease.expires.min(expiry);
                        }
                        exchange.pending_ack = Some(lease);
                        Some(Ack)
                    })
            }
            Release => {
                let address = exchange.candidate.unwrap_or(Ipv4Addr::UNSPECIFIED);
                exchange.book.release(client, address, now).map(|()| {
                    exchange.released = true;
                    self.complete = true;
                    None
                })
            }
            Ack => {
                exchange.address = exchange.pending_ack.map(|lease| DhcpAddress {
                    lease,
                    prefix: exchange.pool.prefix(),
                    router: exchange.pool.gateway(),
                    dns: exchange.pool.dns(),
                });
                self.complete = exchange.address.is_some();
                Ok(None)
            }
        };
        match result {
            Ok(Some(next)) => {
                exchange.expected = next;
                self.emit(at, exchange.frame(next));
            }
            Ok(None) => {}
            Err(error) => {
                self.complete = true;
                let reason = if error == dhcp::LeaseError::Exhausted {
                    Drop::DhcpExhausted
                } else {
                    Drop::NoDhcpDelivery
                };
                self.drop(at, reason);
            }
        }
        self.dhcp_exchange = Some(exchange);
        true
    }

    fn receive(&mut self, at: Endpoint, frame: Frame, headers: FrameHeaders) {
        self.log(Action::Received {
            at,
            protocol: frame.kind,
            headers,
        });
        let profile = self.project.node(at.node).map(|node| node.profile);
        if matches!(
            profile,
            Some(Profile::Computer | Profile::Server | Profile::Router)
        ) && frame.vlan.is_some()
        {
            self.frame_drop(at, Drop::VlanFiltered);
            return;
        }
        if !self.acl_allows(at, netlab_topology::acl::Direction::In, &frame)
            || self.process_dhcp(at, &frame)
        {
            return;
        }
        if let Probe::DhcpDiscover {
            receiver,
            mac,
            transaction,
        } = self.probe
            && receiver == at
            && frame.kind == DHCP_DISCOVERY
            && frame.from == mac
            && frame.to == Mac::BROADCAST
            && frame.source == Ipv4Addr::UNSPECIFIED
            && frame.target == Ipv4Addr::BROADCAST
            && dhcp::read_discover(&frame.data) == Some((dhcp::ClientId(mac.0), transaction))
        {
            self.log(Action::DatagramDelivered {
                at,
                port: DHCP_SERVER_PORT,
                bytes: frame.data.len(),
            });
            self.datagram = Some(Datagram {
                from: (frame.source, DHCP_CLIENT_PORT),
                to: UdpBinding {
                    host: at,
                    port: DHCP_SERVER_PORT,
                },
                data: frame.data,
                time: self.engine.snapshot().now,
            });
            return;
        }
        match profile {
            Some(Profile::Switch) => self.switch(at, frame),
            Some(Profile::Router) => self.route_input(at, frame, headers),
            Some(Profile::Computer | Profile::Server) => {
                if let Some(host) = self.hosts.get(&at).cloned() {
                    self.host(at, host, frame);
                }
            }
            _ => self.frame_drop(at, Drop::UnsupportedDevice),
        }
    }

    fn switch_egress(&self, port: Endpoint, id: VlanId) -> Option<VlanTag> {
        match self.project.switch_vlan(port.node, false) {
            Some(config) => config.egress(port.port, id),
            None => (id == VlanId::DEFAULT).then_some(VlanTag::Untagged),
        }
    }

    fn emit_switched(&mut self, port: Endpoint, mut frame: Frame, tag: VlanTag) {
        frame.vlan = match tag {
            VlanTag::Untagged => None,
            VlanTag::Dot1q(id) => Some(id),
        };
        self.emit(port, frame);
    }

    fn switch(&mut self, at: Endpoint, frame: Frame) {
        let tag = frame.vlan.map_or(VlanTag::Untagged, VlanTag::Dot1q);
        let id = match self.project.switch_vlan(at.node, false) {
            Some(config) => config.ingress(at.port, tag),
            None => (tag == VlanTag::Untagged).then_some(VlanId::DEFAULT),
        };
        let Some(id) = id else {
            self.frame_drop(at, Drop::VlanFiltered);
            return;
        };
        let now = self.engine.snapshot().now;
        let key = (at.node, id, frame.from);
        if frame.from.0[0] & 1 == 0 {
            if self.learned.len() >= MAX_LEARNED_MACS && !self.learned.contains_key(&key) {
                self.learned
                    .retain(|_, entry| entry.fresh(now, MAC_LIFETIME).is_some());
            }
            if self.learned.len() < MAX_LEARNED_MACS || self.learned.contains_key(&key) {
                let previous = self.learned.insert(
                    key,
                    Timed {
                        value: at,
                        seen: now,
                    },
                );
                if previous.and_then(|entry| entry.fresh(now, MAC_LIFETIME)) != Some(at) {
                    self.log(Action::Learned { at });
                }
            }
        }
        let destination = (at.node, id, frame.to);
        if let Some(port) = self
            .learned
            .get(&destination)
            .and_then(|entry| entry.fresh(now, MAC_LIFETIME))
            && let Some(tag) = self.switch_egress(port, id)
        {
            if port != at {
                self.emit_switched(port, frame, tag);
            }
            return;
        }
        self.learned.remove(&destination);
        for (port, &medium) in Profile::Switch.ports().iter().enumerate() {
            let port = Endpoint {
                node: at.node,
                port: port as u16,
            };
            if port != at
                && medium == Medium::Copper
                && self.neighbors.contains_key(&port)
                && let Some(tag) = self.switch_egress(port, id)
            {
                self.emit_switched(port, frame.clone(), tag);
            }
        }
    }

    fn host(&mut self, at: Endpoint, record: HostState, frame: Frame) {
        let address = record.host.address;
        if frame.target != address {
            return;
        }
        if frame.to != record.mac
            && !(frame.to == Mac::BROADCAST && frame.kind == Protocol::ArpRequest)
        {
            self.frame_drop(at, Drop::WrongDestinationMac);
            return;
        }
        match frame.kind {
            Protocol::ArpRequest => self.emit(
                at,
                Frame::new(
                    record.mac,
                    frame.from,
                    address,
                    frame.source,
                    Protocol::ArpReply,
                ),
            ),
            Protocol::ArpReply
                if at == self.source
                    && frame.source == self.first_hop
                    && !self.arp_completed
                    && self.arp_timer.is_some() =>
            {
                if let Some(timer) = self.arp_timer.take() {
                    let _ = self.engine.apply(Command::Cancel(timer));
                }
                self.arp_cache.insert(
                    (at, frame.source),
                    Timed {
                        value: frame.from,
                        seen: self.engine.snapshot().now,
                    },
                );
                self.resolve_neighbor();
            }
            Protocol::ArpReply => self.accept_neighbor(at, frame),
            Protocol::EchoRequest => {
                let Some(next_hop) = self.host_next_hop(&record.host, frame.source) else {
                    self.drop(at, Drop::ReplyOffSubnet);
                    return;
                };
                let mut reply = Frame::new(
                    record.mac,
                    frame.from,
                    address,
                    frame.source,
                    Protocol::EchoReply,
                );
                reply.data = frame.data;
                reply.echo_id_sequence = frame.echo_id_sequence;
                if next_hop == frame.source {
                    // The original same-segment probe already authenticated this peer
                    // as the virtual Ethernet sender; avoid redundant ARP.
                    self.emit(at, reply);
                } else {
                    self.send_via(at, address, record.mac, next_hop, reply);
                }
            }
            Protocol::TimeExceeded if at == self.source => {
                if let (Probe::Echo(size), Some((_, identity))) = (&self.probe, self.echo_sent_at)
                    && wire::quote_matches_echo(
                        &frame.data,
                        address,
                        self.destination,
                        *size,
                        identity,
                    )
                {
                    self.expired_at = Some(frame.source);
                }
            }
            Protocol::EchoReply if at == self.source && frame.source == self.destination => {
                if let Some((sent, _)) = self.echo_sent_at.filter(|(_, identity)| {
                    *identity == frame.echo_id_sequence
                        && matches!(self.probe, Probe::Echo(size) if frame.data.len() == size)
                        && frame.data.iter().all(|&b| b == 0xa5)
                }) {
                    let rtt = Tick(self.engine.snapshot().now.0 - sent.0);
                    self.rtt = Some(rtt);
                    self.log(Action::Complete { at, rtt });
                }
            }
            Protocol::Tcp(header) => {
                if same_network(address, frame.source, record.host.prefix) {
                    self.receive_tcp(at, frame, header);
                } else {
                    self.drop(at, Drop::ReplyOffSubnet);
                }
            }
            Protocol::Udp {
                source,
                destination,
            } => {
                let Probe::Udp { bindings, .. } = &self.probe else {
                    return;
                };
                let socket = UdpBinding {
                    host: at,
                    port: destination,
                };
                if !bindings.contains(&socket) {
                    self.udp_rejected = true;
                    // Ingress succeeded; this is a transport drop, not a bad frame.
                    self.drop(at, Drop::UdpPortUnbound);
                    return;
                }
                let bytes = frame.data.len();
                self.datagram = Some(Datagram {
                    from: (frame.source, source),
                    to: socket,
                    data: frame.data,
                    time: self.engine.snapshot().now,
                });
                self.log(Action::DatagramDelivered {
                    at,
                    port: destination,
                    bytes,
                });
            }
            _ => {}
        }
    }
}

/// Lab fixture for exercising the real pipeline, not the user's saved project.
pub fn training_echo(disable_destination: bool) -> Result<EchoReport, Error> {
    let (mut project, hosts) = training_topology()?;
    if disable_destination {
        project
            .set_running_port(hosts[1].port, false)
            .map_err(|_| Error::SyntheticTopology)?;
    }
    run_echo(&project, &hosts, hosts[0].port, hosts[1].address)
}

fn training_topology() -> Result<(Project, [Host; 2]), Error> {
    use netlab_topology::{Applied as Edit, Command as Change, Position};
    let mut project = Project::default();
    let mut node = |profile, name: &str, x| {
        let Edit::NodeAdded(id) = project
            .apply(Change::Add {
                profile,
                name: name.into(),
                position: Position { x, y: 0 },
            })
            .map_err(|_| Error::SyntheticTopology)?
        else {
            return Err(Error::SyntheticTopology);
        };
        Ok(id)
    };
    let a = node(Profile::Computer, "PC A", 0)?;
    let switch = node(Profile::Switch, "Switch", 160)?;
    let b = node(Profile::Computer, "PC B", 320)?;
    let (a, b) = (Endpoint { node: a, port: 0 }, Endpoint { node: b, port: 0 });
    for (a, port) in [(a, 0), (b, 1)] {
        project
            .apply(Change::Connect {
                a,
                b: Endpoint { node: switch, port },
                cable: None,
            })
            .map_err(|_| Error::SyntheticTopology)?;
    }
    Ok((
        project,
        [
            Host {
                port: a,
                address: Ipv4Addr::new(192, 0, 2, 10),
                prefix: 24,
            },
            Host {
                port: b,
                address: Ipv4Addr::new(192, 0, 2, 20),
                prefix: 24,
            },
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_switches_forward_same_vlan_and_prune_only_the_selected_lane() {
        use netlab_topology::{
            Applied, Command, Position,
            vlan::{Allowed, Port, SwitchConfig},
        };
        let mut project = Project::default();
        let mut node = |profile, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("missing node")
            };
            id
        };
        let switches = [node(Profile::Switch, "S1"), node(Profile::Switch, "S2")];
        let pcs = ["A2", "A3", "B2", "B3"].map(|name| node(Profile::Computer, name));
        let hosts: [Host; 4] = std::array::from_fn(|i| Host {
            port: Endpoint {
                node: pcs[i],
                port: 0,
            },
            address: Ipv4Addr::new(192, 0, 2, 10 + i as u8),
            prefix: 24,
        });
        let trunk = switches.map(|node| Endpoint { node, port: 0 });
        project
            .apply(Command::Connect {
                a: trunk[0],
                b: trunk[1],
                cable: None,
            })
            .unwrap();
        for (i, host) in hosts.iter().enumerate() {
            project
                .apply(Command::Connect {
                    a: host.port,
                    b: Endpoint {
                        node: switches[i / 2],
                        port: 1 + (i % 2) as u16,
                    },
                    cable: None,
                })
                .unwrap();
        }
        let two = VlanId::new(2).unwrap();
        let three = VlanId::new(3).unwrap();
        let mut config = SwitchConfig::default();
        config.registry_mut().configure(two, "two".into()).unwrap();
        config
            .registry_mut()
            .configure(three, "three".into())
            .unwrap();
        config.set_port(
            0,
            Port::Trunk {
                native: VlanId::DEFAULT,
                allowed: Allowed::default(),
            },
        );
        config.set_port(1, Port::Access { id: two });
        config.set_port(2, Port::Access { id: three });
        for switch in switches {
            project
                .set_running_switch_vlan(switch, config.clone())
                .unwrap();
        }
        let ping = |p: &Project, from: usize, to: usize| {
            run_echo(p, &hosts, hosts[from].port, hosts[to].address).unwrap()
        };
        let first = ping(&project, 0, 2);
        assert!(first.rtt.is_some());
        assert!(first.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::ArpRequest, headers }
            if from == trunk[0] && to == trunk[1] && headers.vlan() == Some(two))));
        assert!(first.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { to, protocol: Protocol::EchoRequest, headers, .. }
            if to == hosts[2].port && headers.vlan().is_none())));
        assert!(ping(&project, 3, 1).rtt.is_some());
        let cross = ping(&project, 0, 3);
        assert!(cross.rtt.is_none());
        assert!(!cross.trace.iter().any(|entry| matches!(entry.action,
            Action::Received { at, .. } if at == hosts[3].port)));
        let mut blocked = config.clone();
        let mut allowed = Allowed::default();
        allowed.set(three, false);
        blocked.set_port(
            0,
            Port::Trunk {
                native: VlanId::DEFAULT,
                allowed,
            },
        );
        project
            .set_running_switch_vlan(switches[1], blocked)
            .unwrap();
        assert!(ping(&project, 0, 2).rtt.is_some());
        let pruned = ping(&project, 1, 3);
        assert!(pruned.rtt.is_none());
        assert!(pruned.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::VlanFiltered } if at == trunk[1])));

        for switch in switches {
            let mut native = config.clone();
            native.set_port(
                0,
                Port::Trunk {
                    native: two,
                    allowed: Allowed::default(),
                },
            );
            project.set_running_switch_vlan(switch, native).unwrap();
        }
        let native = ping(&project, 0, 2);
        assert!(native.rtt.is_some());
        assert!(native.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::ArpRequest, headers }
            if from == trunk[0] && to == trunk[1] && headers.vlan().is_none())));
        assert!(ping(&project, 1, 3).rtt.is_some());
        assert!(ping(&project, 0, 3).rtt.is_none());
    }

    #[test]
    fn identical_virtual_macs_are_learned_independently_per_vlan() {
        use netlab_topology::vlan::{Port, SwitchConfig};
        let (mut project, hosts) = training_topology().unwrap();
        let (switch, _) = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Switch)
            .unwrap();
        let mut config = SwitchConfig::default();
        let two = VlanId::new(2).unwrap();
        config.registry_mut().configure(two, "two".into()).unwrap();
        config.set_port(1, Port::Access { id: two });
        project.set_running_switch_vlan(switch, config).unwrap();
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            hosts[0].port,
            hosts[1].address,
            Probe::Echo(32),
        )
        .unwrap();
        let shared = Frame::new(
            Mac::for_host(33),
            Mac::BROADCAST,
            hosts[0].address,
            hosts[1].address,
            Protocol::ArpRequest,
        );
        let ports = [
            Endpoint {
                node: switch,
                port: 0,
            },
            Endpoint {
                node: switch,
                port: 1,
            },
        ];
        lab.switch(ports[0], shared.clone());
        lab.switch(ports[1], shared.clone());
        assert_eq!(
            lab.learned[&(switch, VlanId::DEFAULT, shared.from)].value,
            ports[0]
        );
        assert_eq!(lab.learned[&(switch, two, shared.from)].value, ports[1]);
        let mut tagged = shared;
        tagged.vlan = Some(two);
        lab.switch(ports[0], tagged);
        assert!(matches!(lab.trace.last().unwrap().action,
            Action::Dropped { at, reason: Drop::VlanFiltered } if at == ports[0]));
        assert_eq!(lab.learned.len(), 2);
    }

    fn discovery_fixture(profile: Profile) -> (Project, Endpoint, Endpoint) {
        use netlab_topology::{Applied, Command, Position};
        let (mut project, hosts) = training_topology().unwrap();
        let switch = project
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: "DHCP device".into(),
                position: Position { x: 180, y: 120 },
            })
            .unwrap()
        else {
            panic!("test topology should create a node");
        };
        let receiver = Endpoint { node, port: 0 };
        project
            .apply(Command::Connect {
                a: receiver,
                b: Endpoint {
                    node: switch,
                    port: 2,
                },
                cable: None,
            })
            .unwrap();
        (project, hosts[0].port, receiver)
    }

    #[test]
    fn dhcp_discover_reaches_server_and_router_over_the_same_switch_path() {
        for profile in [Profile::Server, Profile::Router] {
            let (project, source, receiver) = discovery_fixture(profile);
            assert!(project.host_ipv4(source.node, false).is_none());
            let report = discover_dhcp(&project, source, receiver, 0x0800_0042).unwrap();
            assert_eq!(
                report,
                discover_dhcp(&project, source, receiver, 0x0800_0042).unwrap()
            );
            let received = report.received.unwrap();
            assert_eq!(received.time, Tick(2));
            assert_eq!(received.to.host, receiver);
            assert_eq!(received.from, (Ipv4Addr::UNSPECIFIED, DHCP_CLIENT_PORT));
            assert_eq!(received.to.port, DHCP_SERVER_PORT);
            assert_eq!(&received.data[236..244], &[99, 130, 83, 99, 53, 1, 1, 255]);
            assert_eq!(dhcp::read_discover(&received.data).unwrap().1, 0x0800_0042);
            assert!(report.trace.iter().any(|entry| matches!(entry.action,
                Action::Sent { from, protocol: DHCP_DISCOVERY, headers, .. }
                    if from == source && headers.addresses() == (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST)
            )));
            assert!(!report.trace.iter().any(|entry| matches!(
                entry.action,
                Action::Sent {
                    protocol: Protocol::ArpRequest,
                    ..
                }
            )));
            assert_eq!(report.ports[&receiver].frames_received, 1);
            assert!(project.host_ipv4(source.node, false).is_none());
        }
    }

    #[test]
    fn dhcp_discover_respects_power_and_actual_cable() {
        let (mut project, source, receiver) = discovery_fixture(Profile::Server);
        project.set_power(receiver.node, false).unwrap();
        let off = discover_dhcp(&project, source, receiver, 7).unwrap();
        assert!(off.received.is_none());
        assert!(off.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::DeviceUnpowered } if at == receiver
        )));
        project.set_power(receiver.node, true).unwrap();
        let cable = project
            .links()
            .find(|(_, cable)| cable.ends.contains(&source))
            .unwrap()
            .0;
        project
            .apply(netlab_topology::Command::Disconnect(cable))
            .unwrap();
        let unplugged = discover_dhcp(&project, source, receiver, 7).unwrap();
        assert!(unplugged.received.is_none());
        assert!(unplugged.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::Disconnected } if at == source
        )));
    }

    fn configure_dhcp_server(project: &mut Project, receiver: Endpoint, profile: Profile) {
        let config = Some(HostIpv4::new(Ipv4Addr::new(192, 168, 10, 2), 24).unwrap());
        if profile == Profile::Server {
            project
                .set_running_host_ipv4(receiver.node, config)
                .unwrap();
        } else {
            project
                .set_running_interface_ipv4(receiver, config)
                .unwrap();
        }
    }

    #[test]
    fn dhcp_dora_requires_four_ordered_deliveries_before_client_gets_address() {
        use dhcp::Message::*;
        for profile in [Profile::Server, Profile::Router] {
            let (mut project, source, receiver) = discovery_fixture(profile);
            configure_dhcp_server(&mut project, receiver, profile);
            let dns = Ipv4Addr::new(192, 168, 10, 3);
            let router = Ipv4Addr::new(192, 168, 10, 1);
            let pool = dhcp::Pool::new(
                Ipv4Addr::new(192, 168, 10, 2),
                24,
                8,
                Some(router),
                Some(dns),
                &[],
            )
            .unwrap();
            let report = acquire_dhcp(&project, source, receiver, pool.clone(), 32).unwrap();
            let result = report.address.unwrap();
            assert_eq!(result.lease.address, Ipv4Addr::new(192, 168, 10, 4));
            assert_eq!(
                (result.prefix, result.router, result.dns),
                (24, Some(router), Some(dns))
            );
            let messages: Vec<_> = report
                .trace
                .iter()
                .filter_map(|entry| match entry.action {
                    Action::DhcpMessage { at, message } => Some((entry.time, at, message)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                messages,
                [
                    (Tick(2), receiver, Discover),
                    (Tick(4), source, Offer),
                    (Tick(6), receiver, Request),
                    (Tick(8), source, Ack),
                ]
            );
            assert_eq!(
                result.lease.expires,
                Tick(6 + u64::from(dhcp::LEASE_SECONDS) * TICKS_PER_SECOND)
            );
            assert_eq!(
                report,
                acquire_dhcp(&project, source, receiver, pool, 32).unwrap()
            );
            assert!(project.host_ipv4(source.node, false).is_none());
        }
    }

    #[test]
    fn dhcp_rejects_unconfigured_exhausted_and_disconnected_services() {
        let (mut project, source, receiver) = discovery_fixture(Profile::Server);
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        let normal = dhcp::Pool::new(ip(10), 24, 2, None, None, &[]).unwrap();
        assert_eq!(
            acquire_dhcp(&project, source, receiver, normal.clone(), 1),
            Err(Error::InvalidDhcpService)
        );
        configure_dhcp_server(&mut project, receiver, Profile::Server);
        let exhausted = dhcp::Pool::new(ip(2), 24, 1, None, None, &[]).unwrap();
        let report = acquire_dhcp(&project, source, receiver, exhausted, 1).unwrap();
        assert!(report.address.is_none());
        assert!(report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DhcpExhausted,
                ..
            }
        )));

        // Disconnect only the
        // real server cable and prove no topology-side Offer is manufactured.
        let cable = project
            .links()
            .find(|(_, cable)| cable.ends.contains(&receiver))
            .unwrap()
            .0;
        project
            .apply(netlab_topology::Command::Disconnect(cable))
            .unwrap();
        let report = acquire_dhcp(&project, source, receiver, normal, 2).unwrap();
        assert!(report.address.is_none());
        assert!(
            !report
                .trace
                .iter()
                .any(|entry| matches!(entry.action, Action::DhcpMessage { .. }))
        );
    }

    #[test]
    fn both_virtual_clients_get_distinct_leases_and_ping_using_them() {
        let (mut project, first, receiver) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, receiver, Profile::Server);
        let second = Endpoint {
            node: project
                .nodes()
                .find(|&(id, node)| id != first.node && node.profile == Profile::Computer)
                .unwrap()
                .0,
            port: 0,
        };
        let start = Ipv4Addr::new(192, 168, 10, 10);
        let pool = dhcp::Pool::new(start, 24, 2, None, None, &[]).unwrap();
        let mut session = DhcpSession::new(&project, receiver, pool.clone()).unwrap();
        let a = session.acquire(first, 1).unwrap().address.unwrap();
        assert_eq!(a.lease.address, start);
        assert_eq!(session.time(), Tick(8));
        let b = session.acquire(second, 2).unwrap();
        let b_addr = b.address.unwrap();
        assert_eq!(b_addr.lease.address, Ipv4Addr::new(192, 168, 10, 11));
        assert_eq!(b.trace.first().unwrap().time, Tick(8));
        assert_eq!(session.time(), Tick(16));
        assert!(
            session
                .echo(first, b_addr.lease.address)
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(
            session
                .echo(second, Ipv4Addr::new(192, 168, 10, 2))
                .unwrap()
                .rtt
                .is_some()
        );
        let mut isolated = DhcpSession::new(&project, receiver, pool).unwrap();
        assert_eq!(
            isolated
                .acquire(second, 3)
                .unwrap()
                .address
                .unwrap()
                .lease
                .address,
            start
        );
        session.advance(a.lease.expires).unwrap();
        assert_eq!(session.address(first), None);
        assert!(session.address(second).is_some());
        assert_eq!(project.host_ipv4(first.node, false), None);
    }

    #[test]
    fn leased_client_resolves_using_dns_from_ack_and_stops_after_expiry() {
        let (mut project, first, receiver) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, receiver, Profile::Server);
        let server = Ipv4Addr::new(192, 168, 10, 2);
        let client = UdpBinding {
            host: first,
            port: NonZeroU16::new(53000).unwrap(),
        };
        let pool = dhcp::Pool::new(
            Ipv4Addr::new(192, 168, 10, 10),
            24,
            2,
            None,
            Some(server),
            &[],
        )
        .unwrap();
        let name = dns::Name::parse("lab.example").unwrap();
        let record = dns::Record {
            address: server,
            ttl: 30,
        };
        let mut zone = dns::Zone::default();
        assert!(zone.put(name.clone(), record));
        project
            .set_running_dns_config(
                receiver.node,
                Some(netlab_topology::DnsConfig {
                    enabled: false,
                    zone: zone.clone(),
                }),
            )
            .unwrap();
        let mut off = DhcpSession::new(&project, receiver, pool.clone()).unwrap();
        off.acquire(first, 1).unwrap().address.unwrap();
        assert_eq!(
            off.resolve(client, &name, 2).unwrap().outcome,
            dns::Outcome::Timeout
        );

        project
            .set_running_dns_config(
                receiver.node,
                Some(netlab_topology::DnsConfig {
                    enabled: true,
                    zone,
                }),
            )
            .unwrap();
        let mut session = DhcpSession::new(&project, receiver, pool).unwrap();
        assert_eq!(session.resolve(client, &name, 1), Err(dns::Error::NoLease));
        let ack = session.acquire(first, 1).unwrap().address.unwrap();
        assert_eq!(ack.dns, Some(server));
        let reply = session.resolve(client, &name, 2).unwrap();
        assert_eq!(reply.outcome, dns::Outcome::Address(record));
        assert_eq!(reply.query.received.unwrap().from.0, ack.lease.address);
        session.advance(ack.lease.expires).unwrap();
        assert_eq!(session.resolve(client, &name, 4), Err(dns::Error::NoLease));

        let pool =
            dhcp::Pool::new(Ipv4Addr::new(192, 168, 10, 10), 24, 2, None, None, &[]).unwrap();
        let mut session = DhcpSession::new(&project, receiver, pool).unwrap();
        session.acquire(first, 1).unwrap().address.unwrap();
        assert_eq!(
            session.resolve(client, &name, 1),
            Err(dns::Error::NoDnsOption)
        );
    }

    #[test]
    fn virtual_browser_uses_dhcp_dns_and_tcp_and_reloads_project_pages() {
        use netlab_topology::http::{Config, Path};
        let (mut project, client, server) = discovery_fixture(Profile::Server);
        let second = Endpoint {
            node: project
                .nodes()
                .find(|(id, n)| *id != client.node && n.profile == Profile::Computer)
                .unwrap()
                .0,
            port: 0,
        };
        let ip = Ipv4Addr::new(192, 168, 20, 2);
        project
            .set_running_host_ipv4(server.node, Some(HostIpv4::new(ip, 24).unwrap()))
            .unwrap();
        let mut zone = dns::Zone::default();
        for (domain, address) in [
            ("lab.test", ip),
            ("empty.test", Ipv4Addr::new(192, 168, 20, 222)),
        ] {
            assert!(zone.put(
                dns::Name::parse(domain).unwrap(),
                dns::Record { address, ttl: 30 }
            ));
        }
        let dns_config = netlab_topology::DnsConfig {
            enabled: true,
            zone,
        };
        project
            .set_running_dns_config(server.node, Some(dns_config.clone()))
            .unwrap();
        let mut config = Config {
            enabled: true,
            ..Config::default()
        };
        let page = Path::parse("/index.html").unwrap();
        config
            .files
            .put(page.clone(), "<h1>First</h1>".into())
            .unwrap();
        project
            .set_running_http_config(server.node, Some(config.clone()))
            .unwrap();
        let pool =
            dhcp::Pool::new(Ipv4Addr::new(192, 168, 20, 10), 24, 2, None, Some(ip), &[]).unwrap();
        let mut session = DhcpSession::new(&project, server, pool).unwrap();
        let url = http::Url::parse("lab.test").unwrap();
        assert_eq!(
            session.browse(client, &url).result,
            Err(http::Failure::Dns(dns::Error::NoLease))
        );
        let lease = session.acquire(client, 1).unwrap().address.unwrap();
        let other_lease = session.acquire(second, 2).unwrap().address.unwrap();
        assert_eq!(lease.lease.address, Ipv4Addr::new(192, 168, 20, 10));
        assert_eq!(other_lease.lease.address, Ipv4Addr::new(192, 168, 20, 11));
        let first = session.browse(client, &url);
        assert!(first.dns.unwrap().query.received.is_some());
        assert!(first.tcp.is_some());
        assert_eq!(first.result.unwrap().body, "<h1>First</h1>");
        assert_eq!(session.browse(second, &url).result.unwrap().status, 200);
        config.files.put(page, "<h1>Edited</h1>".into()).unwrap();
        session
            .refresh_http_config(server.node, Some(config.clone()))
            .unwrap();
        assert_eq!(session.address(client), Some(lease));
        assert_eq!(
            session.browse(client, &url).result.unwrap().body,
            "<h1>Edited</h1>"
        );
        let missing = session.browse(client, &http::Url::parse("lab.test/missing.txt").unwrap());
        assert_eq!(missing.result.unwrap().status, 404);
        let unknown = session.browse(client, &http::Url::parse("unknown.test").unwrap());
        assert_eq!(unknown.result, Err(http::Failure::NxDomain));
        assert!(unknown.tcp.is_none());
        let no_route = session.browse(client, &http::Url::parse("empty.test").unwrap());
        assert_eq!(
            no_route.result,
            Err(http::Failure::Dropped(Drop::NoArpReply))
        );
        assert!(no_route.tcp.is_some());
        session.refresh_http_config(server.node, None).unwrap();
        assert_eq!(
            session.browse(client, &url).result,
            Err(http::Failure::Refused)
        );
        session
            .refresh_http_config(server.node, Some(config))
            .unwrap();
        session
            .refresh_dns_config(
                server.node,
                Some(netlab_topology::DnsConfig {
                    enabled: false,
                    ..dns_config
                }),
            )
            .unwrap();
        assert_eq!(session.address(client), Some(lease));
        assert_eq!(session.address(second), Some(other_lease));
        let no_dns = session.browse(client, &url);
        assert_eq!(no_dns.result, Err(http::Failure::DnsTimeout));
        assert!(no_dns.tcp.is_none());
        let direct = session.browse(client, &http::Url::parse(&ip.to_string()).unwrap());
        assert!(direct.dns.is_none());
        assert_eq!(direct.result.unwrap().status, 200);
    }

    #[test]
    fn five_virtual_pcs_acquire_from_named_router_pool_and_can_ping() {
        use netlab_topology::{Applied, Command, Position, RouterDhcp, RouterSubnet};
        let (mut project, first, router) = discovery_fixture(Profile::Router);
        let switch = project
            .nodes()
            .find(|(_, n)| n.profile == Profile::Switch)
            .unwrap()
            .0;
        let second = project
            .nodes()
            .find(|(id, n)| *id != first.node && n.profile == Profile::Computer)
            .unwrap()
            .0;
        let mut clients = vec![
            first,
            Endpoint {
                node: second,
                port: 0,
            },
        ];
        for i in 3..6 {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Computer,
                    name: format!("Extra PC {i}"),
                    position: Position {
                        x: 180 + i32::from(i) * 80,
                        y: 170,
                    },
                })
                .unwrap()
            else {
                panic!("PC missing")
            };
            let pc = Endpoint { node, port: 0 };
            project
                .apply(Command::Connect {
                    a: pc,
                    b: Endpoint {
                        node: switch,
                        port: i,
                    },
                    cable: None,
                })
                .unwrap();
            clients.push(pc);
        }
        let ip = |last| Ipv4Addr::new(10, 10, 0, last);
        project
            .set_running_interface_ipv4(router, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        let mut config = RouterDhcp::default();
        config.exclude(ip(1), ip(9)).unwrap();
        config
            .set_pool(
                "student",
                RouterSubnet {
                    network: ip(0),
                    prefix: 24,
                    gateway: Some(ip(1)),
                    dns: Some(ip(2)),
                },
            )
            .unwrap();
        project
            .set_running_router_dhcp(router.node, config)
            .unwrap();
        for pc in &clients {
            project.set_running_dhcp_client(pc.node, true).unwrap();
        }
        let mut service = DhcpSession::configured(&project, router).unwrap();
        for (i, pc) in clients.iter().enumerate() {
            let report = service.acquire(*pc, i as u32 + 1).unwrap();
            let lease = report.address.unwrap();
            assert_eq!(lease.lease.address, ip(10 + i as u8));
            assert_eq!(lease.prefix, 24);
            assert_eq!(lease.router, Some(ip(1)));
            assert_eq!(lease.dns, Some(ip(2)));
        }
        assert!(service.echo(first, ip(14)).unwrap().rtt.is_some());
    }

    #[test]
    fn dhcp_renews_and_releases_with_unicast_packets_then_reuses_the_address() {
        let (mut project, first, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let second = project
            .nodes()
            .find(|(id, n)| *id != first.node && n.profile == Profile::Computer)
            .unwrap()
            .0;
        let ip = Ipv4Addr::new(192, 168, 10, 10);
        let server_ip = project.host_ipv4(server.node, false).unwrap().address();
        let pool = dhcp::Pool::new(ip, 24, 1, None, None, &[]).unwrap();
        let mut service = DhcpSession::new(&project, server, pool).unwrap();
        let initial = service.acquire(first, 1).unwrap().address.unwrap();
        let after = service.renew(first, 2).unwrap();
        let renewed = after.address.unwrap();
        assert_eq!(renewed.lease.address, ip);
        assert!(renewed.lease.expires > initial.lease.expires);
        assert_eq!(service.address(first), Some(renewed));
        let messages: Vec<_> = after
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::DhcpMessage { at, message } => Some((at, message)),
                _ => None,
            })
            .collect();
        assert_eq!(
            messages,
            [(server, dhcp::Message::Renew), (first, dhcp::Message::Ack)]
        );
        assert!(after.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, headers, .. } if from == first
                && headers.addresses() == (ip, server_ip)
                && headers.macs().1 == Mac::for_node(server.node).unwrap().0
        )));
        assert_eq!(service.renew(first, 2).unwrap().address, Some(renewed));
        let released = service.release(first, 3).unwrap();
        assert!(released.released);
        let messages: Vec<_> = released
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::DhcpMessage { message, .. } => Some(message),
                _ => None,
            })
            .collect();
        assert_eq!(messages, [dhcp::Message::Release]);
        assert!(service.address(first).is_none());
        assert_eq!(service.bindings().count(), 0);
        let next = service
            .renew(
                Endpoint {
                    node: second,
                    port: 0,
                },
                4,
            )
            .unwrap()
            .address
            .unwrap();
        assert_eq!(next.lease.address, ip);
    }

    #[test]
    fn failed_dhcp_delivery_does_not_extend_or_free_server_binding() {
        let (mut project, pc, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let pool =
            dhcp::Pool::new(Ipv4Addr::new(192, 168, 10, 10), 24, 1, None, None, &[]).unwrap();
        let mut service = DhcpSession::new(&project, server, pool).unwrap();
        let lease = service.acquire(pc, 1).unwrap().address.unwrap();
        // Fault fixture: change only the link snapshot, retaining runtime
        // leases to exercise an interruption after successful acquisition.
        service
            .project
            .to_mut()
            .set_power(server.node, false)
            .unwrap();
        assert!(service.renew(pc, 2).unwrap().address.is_none());
        assert_eq!(service.address(pc), Some(lease));
        assert_eq!(service.bindings().next().unwrap().1, lease.lease);
        assert!(!service.release(pc, 3).unwrap().released);
        assert!(service.address(pc).is_none());
        assert_eq!(service.bindings().next().unwrap().1, lease.lease);
        service.advance(lease.lease.expires).unwrap();
        assert_eq!(service.bindings().count(), 0);
    }

    #[test]
    fn dhcp_retries_twice_on_virtual_time_but_not_for_exhaustion_or_success() {
        let (mut project, first, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let second = project
            .nodes()
            .find(|(id, n)| *id != first.node && n.profile == Profile::Computer)
            .unwrap()
            .0;
        let ip = Ipv4Addr::new(192, 168, 10, 10);
        let pool = dhcp::Pool::new(ip, 24, 1, None, None, &[]).unwrap();
        let mut service = DhcpSession::new(&project, server, pool.clone()).unwrap();
        let retried = |report: &DhcpReport| {
            report
                .trace
                .iter()
                .filter_map(|entry| match entry.action {
                    Action::DhcpRetry { attempt, .. } => Some((entry.time, attempt)),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let success = service.request_with_retry(first, 111, false).unwrap();
        assert_eq!(success.address.unwrap().lease.address, ip);
        assert!(retried(&success).is_empty());
        let blocked = service
            .request_with_retry(
                Endpoint {
                    node: second,
                    port: 0,
                },
                112,
                false,
            )
            .unwrap();
        assert!(retried(&blocked).is_empty());
        assert!(blocked.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DhcpExhausted,
                ..
            }
        )));
        project.set_power(server.node, false).unwrap();
        let mut service = DhcpSession::new(&project, server, pool).unwrap();
        let timeout = service.request_with_retry(first, 111, false).unwrap();
        let retries = retried(&timeout);
        assert!(timeout.address.is_none());
        assert_eq!(retries.len(), 2);
        assert_eq!((retries[0].1, retries[1].1), (2, 3));
        assert!(retries[0].0 >= Tick(4 * TICKS_PER_SECOND));
        assert!(retries[1].0.0 - retries[0].0.0 >= 8 * TICKS_PER_SECOND);
        assert!(
            timeout
                .trace
                .windows(2)
                .all(|pair| pair[0].time <= pair[1].time)
        );
        assert_eq!(timeout.ports[&first].frames_sent, 3);
        assert!(service.bindings().next().is_none());
    }

    #[test]
    fn configured_dhcp_respects_explicit_service_and_client_modes() {
        let (mut project, first, receiver) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, receiver, Profile::Server);
        let start = Ipv4Addr::new(192, 168, 10, 10);
        let pool = dhcp::Pool::new(start, 24, 2, None, None, &[]).unwrap();
        assert!(matches!(
            DhcpSession::configured(&project, receiver),
            Err(Error::InvalidDhcpService)
        ));
        project.set_running_dhcp_pool(receiver, Some(pool)).unwrap();
        assert!(matches!(
            DhcpSession::configured(&project, receiver)
                .unwrap()
                .acquire(first, 1),
            Err(Error::InvalidDhcpService)
        ));
        project.set_running_dhcp_client(first.node, true).unwrap();
        let report = DhcpSession::configured(&project, receiver)
            .unwrap()
            .acquire(first, 2)
            .unwrap();
        assert_eq!(report.address.unwrap().lease.address, start);
        assert!(project.host_ipv4(first.node, false).is_none());
    }

    fn udp_fixture(hosts: &[Host; 2]) -> (UdpSend<'static>, UdpBinding) {
        let from = UdpBinding {
            host: hosts[0].port,
            port: NonZeroU16::new(5000).unwrap(),
        };
        let to = UdpBinding {
            host: hosts[1].port,
            port: NonZeroU16::new(5353).unwrap(),
        };
        (
            UdpSend {
                from,
                destination: hosts[1].address,
                port: to.port,
                data: &[0xde, 0xad, 1],
            },
            to,
        )
    }

    #[test]
    fn udp_uses_arp_and_switch_then_delivers_payload_to_the_bound_socket() {
        let (project, hosts) = training_topology().unwrap();
        let (send, to) = udp_fixture(&hosts);
        let bindings = [send.from, to];
        let report = run_udp(&project, &hosts, &bindings, send).unwrap();
        assert_eq!(report, run_udp(&project, &hosts, &bindings, send).unwrap());
        assert_eq!(
            report.received,
            Some(Datagram {
                from: (hosts[0].address, send.from.port),
                to,
                data: send.data.to_vec(),
                time: Tick(6),
            })
        );
        let protocols: Vec<_> = report
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent { protocol, .. } => Some(protocol),
                _ => None,
            })
            .collect();
        let udp = Protocol::Udp {
            source: send.from.port,
            destination: to.port,
        };
        assert_eq!(
            protocols,
            [
                Protocol::ArpRequest,
                Protocol::ArpRequest,
                Protocol::ArpReply,
                Protocol::ArpReply,
                udp,
                udp,
            ]
        );
        assert_eq!(
            report.trace.last().unwrap().action,
            Action::DatagramDelivered {
                at: to.host,
                port: to.port,
                bytes: 3
            }
        );
    }

    #[test]
    fn udp_rejects_wrong_port_without_leaking_prior_run_bindings() {
        let (project, hosts) = training_topology().unwrap();
        let (send, to) = udp_fixture(&hosts);
        let wrong = UdpBinding {
            port: NonZeroU16::new(5354).unwrap(),
            ..to
        };
        assert!(
            run_udp(&project, &hosts, &[send.from, to], send)
                .unwrap()
                .received
                .is_some()
        );
        let report = run_udp(&project, &hosts, &[send.from, wrong], send).unwrap();
        assert!(report.received.is_none());
        assert_eq!(
            report.trace.last().unwrap().action,
            Action::Dropped {
                at: to.host,
                reason: Drop::UdpPortUnbound
            }
        );
        assert_eq!(report.ports[&to.host].frame_drops, 0);
        assert_eq!(
            run_udp(&project, &hosts, &[to], send),
            Err(Error::UnboundSource)
        );
        assert_eq!(
            run_udp(&project, &hosts, &[send.from, to, to], send),
            Err(Error::DuplicateBinding)
        );
        let bad = UdpBinding {
            host: Endpoint { port: 1, ..to.host },
            ..to
        };
        assert_eq!(
            run_udp(&project, &hosts, &[send.from, bad], send),
            Err(Error::InvalidBinding)
        );
    }

    #[test]
    fn udp_does_not_deliver_across_disabled_links_or_oversize_payloads() {
        let (mut project, hosts) = training_topology().unwrap();
        let (send, to) = udp_fixture(&hosts);
        let bindings = [send.from, to];
        let data = [1; wire::MAX_TRANSPORT_DATA + 1];
        let oversize = run_udp(
            &project,
            &hosts,
            &bindings,
            UdpSend {
                data: &data,
                ..send
            },
        )
        .unwrap();
        assert!(oversize.received.is_none());
        assert_eq!(
            oversize.trace,
            [Entry {
                time: Tick(0),
                action: Action::Dropped {
                    at: send.from.host,
                    reason: Drop::MtuExceeded
                }
            }]
        );
        project.set_running_port(to.host, false).unwrap();
        let disabled = run_udp(&project, &hosts, &bindings, send).unwrap();
        assert!(disabled.received.is_none());
        assert!(disabled.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DisabledPort,
                ..
            }
        )));
    }

    #[test]
    fn paused_probe_steps_one_timer_at_a_time_and_matches_a_continuous_run() {
        let (mut project, hosts) = training_topology().unwrap();
        for host in hosts {
            project
                .set_running_host_ipv4(
                    host.port.node,
                    Some(HostIpv4::new(host.address, host.prefix).unwrap()),
                )
                .unwrap();
        }
        let expected = project_echo(&project, hosts[0].port.node, hosts[1].address).unwrap();
        let mut paused =
            start_project_echo(&project, hosts[0].port.node, hosts[1].address).unwrap();
        assert_eq!(paused.now(), Tick(0));
        assert_eq!(paused.view().trace.len(), 1);
        assert!(paused.view().rtt.is_none());
        assert_eq!(paused.now(), Tick(0));
        assert_eq!(paused.0.engine.snapshot().delivered, 0);
        assert_eq!(paused.advance_until(Tick(0), 16), 0);
        assert_eq!(paused.advance_until(Tick(10), 0), 0);
        // An edit to the current workspace cannot modify an in-flight snapshot.
        project.set_running_port(hosts[1].port, false).unwrap();
        let mut dispatched = 0;
        while paused.step() {
            dispatched += 1;
            assert_eq!(paused.0.engine.snapshot().delivered, dispatched);
        }
        assert_eq!(dispatched, 8);
        assert!(paused.is_complete());
        assert_eq!(paused.view().rtt, expected.rtt);
        assert_eq!(paused.view().trace, expected.trace);
        assert_eq!(paused.view().ports, &expected.ports);
        assert!(!paused.step());
    }

    #[test]
    fn copper_speed_changes_timing_and_both_port_mtus_limit_delivery() {
        use netlab_topology::{CopperSettings, Duplex};
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let run = |project: &Project| {
            run_echo_with_size(project, &hosts, a.port, b.address, 1472).unwrap()
        };
        assert_eq!(run(&project).rtt, Some(Tick(4)));
        let slow = CopperSettings {
            speed_mbps: 10,
            duplex: Duplex::Half,
            mtu: 1500,
            fixed_mdi: false,
        };
        project.set_running_copper(a.port, slow).unwrap();
        assert_eq!(run(&project).rtt, Some(Tick(28)));
        project
            .set_running_copper(
                b.port,
                CopperSettings {
                    mtu: 576,
                    ..Default::default()
                },
            )
            .unwrap();
        let failure = run(&project);
        assert_eq!(failure.rtt, None);
        assert!(failure.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::MtuExceeded } if at == b.port)));
        let to_peer = project
            .links()
            .find(|(_, link)| link.ends.contains(&a.port))
            .unwrap()
            .1
            .ends;
        let peer = to_peer.into_iter().find(|&port| port != a.port).unwrap();
        project
            .set_running_copper(
                peer,
                CopperSettings {
                    speed_mbps: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(run(&project).trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::SpeedMismatch,
                ..
            }
        )));
        project
            .set_running_copper(
                peer,
                CopperSettings {
                    duplex: Duplex::Full,
                    ..slow
                },
            )
            .unwrap();
        assert!(run(&project).trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DuplexMismatch,
                ..
            }
        )));
    }

    #[test]
    fn unpowered_switch_neither_receives_nor_learns_and_power_on_recovers() {
        use netlab_topology::LinkState;
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let switch = project
            .nodes()
            .find(|(_, device)| device.profile == Profile::Switch)
            .unwrap()
            .0;
        let run = |project: &Project| run_echo(project, &hosts, a.port, b.address).unwrap();
        project.set_power(switch, false).unwrap();
        assert_eq!(project.link_state(a.port), Some(LinkState::PeerPowerOff));
        assert_eq!(
            project.link_state(Endpoint {
                node: switch,
                port: 0
            }),
            Some(LinkState::PowerOff)
        );
        let failure = run(&project);
        assert!(failure.rtt.is_none());
        assert!(failure.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason:Drop::DeviceUnpowered } if at.node == switch)));
        assert!(!failure.trace.iter().any(|entry| matches!(entry.action,
            Action::Received { at, .. } | Action::Learned {at} if at.node == switch)));
        assert_eq!(
            project.enabled(
                Endpoint {
                    node: switch,
                    port: 0
                },
                false
            ),
            Some(true)
        );
        project.set_power(switch, true).unwrap();
        assert_eq!(run(&project).rtt, Some(Tick(4)));
    }

    #[test]
    fn incompatible_copper_wiring_blocks_frames_before_arp_and_auto_mdix_recovers() {
        use netlab_topology::{Command as Edit, CopperSettings, LinkState};
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let (link_id, cable) = project
            .links()
            .find(|(_, cable)| cable.ends.contains(&a.port))
            .map(|(id, cable)| (id, *cable))
            .unwrap();
        for end in cable.ends {
            project
                .set_running_copper(
                    end,
                    CopperSettings {
                        fixed_mdi: true,
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let run = |project: &Project| run_echo(project, &hosts, a.port, b.address).unwrap();
        let change = |project: &mut Project, wiring| {
            project
                .apply(Edit::SetCopperWiring {
                    link: link_id,
                    wiring,
                })
                .unwrap()
        };
        for wiring in [CopperWiring::Auto, CopperWiring::StraightThrough] {
            change(&mut project, wiring);
            assert_eq!(project.link_state(a.port), Some(LinkState::Up));
            assert!(run(&project).rtt.is_some());
        }
        change(&mut project, CopperWiring::Crossover);
        assert!(
            cable
                .ends
                .iter()
                .all(|&end| project.link_state(end) == Some(LinkState::WiringMismatch))
        );
        let failure = run(&project);
        assert!(failure.rtt.is_none());
        assert_eq!(failure.ports[&a.port].frames_sent, 0);
        assert!(failure.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::WiringMismatch } if at == a.port)));
        project
            .set_running_copper(a.port, CopperSettings::default())
            .unwrap();
        assert_eq!(project.link_state(a.port), Some(LinkState::Up));
        assert!(run(&project).rtt.is_some());
    }

    #[test]
    fn arp_retries_use_virtual_time_and_stop_after_the_reply_or_budget() {
        let (project, [source, target]) = training_topology().unwrap();
        let working = run_echo(&project, &[source, target], source.port, target.address).unwrap();
        assert!(
            !working
                .trace
                .iter()
                .any(|entry| matches!(entry.action, Action::ArpRetry { .. }))
        );
        let absent = run_echo(&project, &[source], source.port, target.address).unwrap();
        let attempts: Vec<_> = absent
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::ArpRetry { attempt, .. } => Some((entry.time, attempt)),
                _ => None,
            })
            .collect();
        assert_eq!(attempts, [(Tick(80), 2), (Tick(160), 3)]);
        assert_eq!(
            absent.trace.last(),
            Some(&Entry {
                time: Tick(240),
                action: Action::Dropped {
                    at: source.port,
                    reason: Drop::NoArpReply
                }
            })
        );
    }

    #[test]
    fn temporary_entries_expire_exactly_at_their_virtual_lifetime() {
        let entry = Timed {
            value: 42,
            seen: Tick(5),
        };
        assert_eq!(entry.fresh(Tick(304), MAC_LIFETIME), Some(42));
        assert_eq!(entry.fresh(Tick(305), MAC_LIFETIME), None);
        assert_eq!(entry.fresh(Tick(604), ARP_LIFETIME), Some(42));
        assert_eq!(entry.fresh(Tick(605), ARP_LIFETIME), None);
    }

    #[test]
    fn egress_backpressure_is_bounded_and_fcs_failure_releases_slots() {
        let (project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            a.port,
            b.address,
            Probe::Echo(32),
        )
        .unwrap();
        let peer = lab.neighbors[&a.port].0;
        let packet = Frame::new(
            lab.hosts[&a.port].mac,
            Mac::BROADCAST,
            a.address,
            b.address,
            Protocol::ArpRequest,
        );
        for _ in 0..MAX_PENDING_TX {
            lab.emit(a.port, packet.clone());
        }
        assert_eq!(lab.tx_pending[&a.port], MAX_PENDING_TX);
        assert_eq!(lab.rx_pending[&peer], MAX_PENDING_RX);
        assert_eq!(lab.pending.len(), usize::from(MAX_PENDING_TX));
        assert_eq!(
            lab.trace.last().unwrap().action,
            Action::Dropped {
                at: a.port,
                reason: Drop::TxQueueFull
            }
        );
        lab.pending.values_mut().next().unwrap().bytes[0] ^= 1;
        assert!(lab.step());
        assert_eq!(lab.tx_pending[&a.port], MAX_PENDING_TX - 1);
        assert_eq!(lab.rx_pending[&peer], MAX_PENDING_RX - 1);
        assert_eq!(
            lab.trace.last().unwrap().action,
            Action::Dropped {
                at: peer,
                reason: Drop::BadFrameCheckSequence
            }
        );
        lab.emit(a.port, packet);
        assert_eq!(lab.pending.len(), usize::from(MAX_PENDING_TX));
        assert_eq!(
            lab.counters[&a.port].frames_sent,
            u32::from(MAX_PENDING_TX) + 1
        );
    }

    #[test]
    fn ethernet_host_ignores_l2_mismatch_and_switch_flood_never_reflects_ingress() {
        let (project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            a.port,
            b.address,
            Probe::Echo(32),
        )
        .unwrap();
        let a_mac = lab.hosts[&a.port].mac;
        let b_state = lab.hosts[&b.port].clone();
        let wrong_mac = Mac::for_host(100);
        for mac in [wrong_mac, Mac::BROADCAST] {
            let frame = Frame::new(a_mac, mac, a.address, b.address, Protocol::EchoRequest);
            lab.host(b.port, b_state.clone(), frame);
            assert_eq!(
                lab.trace.last().unwrap().action,
                Action::Dropped {
                    at: b.port,
                    reason: Drop::WrongDestinationMac
                }
            );
        }
        let ingress = lab.neighbors[&a.port].0;
        lab.trace.clear();
        let frame = Frame::new(
            a_mac,
            wrong_mac,
            a.address,
            b.address,
            Protocol::EchoRequest,
        );
        lab.switch(ingress, frame.clone());
        let forwarded: Vec<_> = lab
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent { to, .. } => Some(to),
                _ => None,
            })
            .collect();
        assert_eq!(forwarded, [b.port]);
        // A known destination on the same ingress segment is filtered, not reflected.
        lab.learned.insert(
            (ingress.node, VlanId::DEFAULT, wrong_mac),
            Timed {
                value: ingress,
                seen: Tick(0),
            },
        );
        lab.trace.clear();
        lab.switch(ingress, frame);
        assert!(lab.trace.is_empty());
    }

    #[test]
    fn damaged_virtual_frame_is_dropped_before_receive_or_mac_learning() {
        let (project, hosts) = training_topology().unwrap();
        let mut lab = start_probe(
            Cow::Borrowed(&project),
            &hosts,
            hosts[0].port,
            hosts[1].address,
            Probe::Echo(32),
        )
        .unwrap();
        let first = lab.pending.values_mut().next().unwrap();
        let at = first.at;
        first.bytes[0] ^= 1;
        assert!(lab.step());
        assert_eq!(
            lab.trace.last().unwrap().action,
            Action::Dropped {
                at,
                reason: Drop::BadFrameCheckSequence
            }
        );
        assert_eq!(lab.counters[&at].frame_drops, 1);
        assert_eq!(lab.counters[&at].frames_received, 0);
        assert_eq!(lab.counters[&at].bytes_received, 0);
        assert!(lab.learned.is_empty());
        while lab.step() {}
        assert_eq!(lab.rtt, Some(Tick(4)));
        assert_eq!(lab.counters[&at].frame_drops, 1);
        assert!(
            lab.trace
                .iter()
                .any(|entry| matches!(entry.action, Action::ArpRetry { attempt: 2, .. }))
        );
    }

    #[test]
    fn port_counters_account_for_virtual_frames_and_not_timeout_diagnostics() {
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let run =
            |project: &Project| run_echo_with_size(project, &hosts, a.port, b.address, 32).unwrap();
        let success = run(&project);
        assert_eq!(success.ports.len(), 4);
        for counter in success.ports.values() {
            assert_eq!(
                *counter,
                PortCounters {
                    frames_sent: 2,
                    frames_received: 2,
                    bytes_sent: 142,
                    bytes_received: 142,
                    frame_drops: 0
                }
            );
        }
        project.set_running_port(b.port, false).unwrap();
        let failed = run(&project);
        assert_eq!(failed.ports[&b.port].frame_drops, u32::from(ARP_ATTEMPTS));
        assert_eq!(failed.ports[&b.port].frames_received, 0);
        assert_eq!(failed.ports[&a.port].frame_drops, 0);
        assert!(failed.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::NoArpReply,
                ..
            }
        )));
    }

    #[test]
    fn virtual_echo_enforces_mtu_before_queuing() {
        let (project, hosts) = training_topology().unwrap();
        let run = |size| {
            run_echo_with_size(&project, &hosts, hosts[0].port, hosts[1].address, size).unwrap()
        };
        assert_eq!(run(wire::MAX_TRANSPORT_DATA).rtt, Some(Tick(4)));
        assert_eq!(run(1).rtt, Some(Tick(4)));
        let failure = run(usize::MAX);
        assert_eq!(failure.rtt, None);
        assert_eq!(
            failure.trace,
            [Entry {
                time: Tick(0),
                action: Action::Dropped {
                    at: hosts[0].port,
                    reason: Drop::MtuExceeded
                }
            }]
        );
    }

    #[test]
    fn project_ping_uses_current_saved_hosts_and_preserves_the_project() {
        let (mut project, [source, target]) = training_topology().unwrap();
        assert_eq!(
            project_echo(&project, source.port.node, target.address),
            Err(Error::UnknownSource)
        );
        for host in [source, target] {
            project
                .set_running_host_ipv4(
                    host.port.node,
                    Some(HostIpv4::new(host.address, host.prefix).unwrap()),
                )
                .unwrap();
        }
        let snapshot = project.clone();
        let report = project_echo(&project, source.port.node, target.address).unwrap();
        assert_eq!(report.rtt, Some(Tick(4)));
        assert_eq!(project, snapshot);
        project
            .set_running_host_ipv4(target.port.node, None)
            .unwrap();
        assert_eq!(
            project_echo(&project, source.port.node, target.address)
                .unwrap()
                .rtt,
            None
        );
    }

    #[test]
    fn echo_passes_through_all_four_protocols_and_learns_switch_ports() {
        let report = training_echo(false).unwrap();
        assert_eq!(report, training_echo(false).unwrap());
        assert_eq!(report.rtt, Some(Tick(4)));
        assert!(!report.trace_truncated);
        let sent: Vec<_> = report
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent { protocol, .. } => Some(protocol),
                _ => None,
            })
            .collect();
        use Protocol::*;
        assert_eq!(
            sent,
            [
                ArpRequest,
                ArpRequest,
                ArpReply,
                ArpReply,
                EchoRequest,
                EchoRequest,
                EchoReply,
                EchoReply
            ]
        );
        assert_eq!(
            report
                .trace
                .iter()
                .filter(|entry| matches!(entry.action, Action::Learned { .. }))
                .count(),
            2
        );
    }

    #[test]
    fn disabled_and_disconnected_links_do_not_yield_echo_reply() {
        let blocked = training_echo(true).unwrap();
        assert_eq!(blocked.rtt, None);
        assert!(blocked.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DisabledPort,
                ..
            }
        )));
        let (mut project, hosts) = training_topology().unwrap();
        let link = project
            .links()
            .find(|(_, cable)| cable.ends.contains(&hosts[0].port))
            .unwrap()
            .0;
        project
            .apply(netlab_topology::Command::Disconnect(link))
            .unwrap();
        let report = run_echo(&project, &hosts, hosts[0].port, hosts[1].address).unwrap();
        assert_eq!(report.rtt, None);
        assert!(report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::Disconnected,
                ..
            }
        )));
    }

    #[test]
    fn wrong_subnet_and_missing_arp_are_distinct() {
        let (project, hosts) = training_topology().unwrap();
        let source = hosts[0].port;
        let off = run_echo(&project, &hosts, source, Ipv4Addr::new(198, 51, 100, 4)).unwrap();
        assert_eq!(
            off.trace,
            [Entry {
                time: Tick(0),
                action: Action::Dropped {
                    at: source,
                    reason: Drop::OffSubnet
                }
            }]
        );
        let unresolved = run_echo(&project, &hosts, source, Ipv4Addr::new(192, 0, 2, 99)).unwrap();
        assert_eq!(unresolved.rtt, None);
        assert!(unresolved.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::NoArpReply,
                ..
            }
        )));
        assert!(!unresolved.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Sent {
                protocol: Protocol::EchoRequest,
                ..
            }
        )));
    }

    #[test]
    fn asymmetric_netmask_reports_the_return_path_failure_at_the_receiver() {
        let (project, mut hosts) = training_topology().unwrap();
        hosts[1].prefix = 32;
        let failure = run_echo(&project, &hosts, hosts[0].port, hosts[1].address).unwrap();
        assert_eq!(failure.rtt, None);
        assert!(failure.trace.iter().any(|entry| entry.action
            == Action::Dropped {
                at: hosts[1].port,
                reason: Drop::ReplyOffSubnet
            }));
        assert!(!failure.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Sent {
                protocol: Protocol::EchoReply,
                ..
            }
        )));
        assert_eq!(failure.ports[&hosts[1].port].frame_drops, 0);
    }

    #[test]
    fn ethernet_loop_bounds_broadcast_and_does_not_invent_an_arp_reply() {
        use netlab_topology::{Applied as Edit, Command as Change, Position};
        let (mut project, hosts) = training_topology().unwrap();
        let root = project
            .nodes()
            .find(|&(_, node)| node.profile == Profile::Switch)
            .unwrap()
            .0;
        let mut add_switch = |name: &str| {
            let Edit::NodeAdded(node) = project
                .apply(Change::Add {
                    profile: Profile::Switch,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("switch did not get a node id")
            };
            node
        };
        let left = add_switch("Left switch");
        let right = add_switch("Right switch");
        for (a, b) in [
            (
                Endpoint {
                    node: root,
                    port: 2,
                },
                Endpoint {
                    node: left,
                    port: 0,
                },
            ),
            (
                Endpoint {
                    node: left,
                    port: 1,
                },
                Endpoint {
                    node: right,
                    port: 0,
                },
            ),
            (
                Endpoint {
                    node: right,
                    port: 1,
                },
                Endpoint {
                    node: root,
                    port: 3,
                },
            ),
        ] {
            project
                .apply(Change::Connect { a, b, cable: None })
                .unwrap();
        }
        let target = Ipv4Addr::new(192, 0, 2, 99);
        let run = || run_echo(&project, &hosts, hosts[0].port, target).unwrap();
        let report = run();
        assert_eq!(report, run());
        assert_eq!(report.rtt, None);
        assert!(!report.trace_truncated);
        assert!(report.trace.len() < MAX_TRACE);
        assert!(report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::HopBudget,
                ..
            }
        )));
        assert!(report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::NoArpReply,
                ..
            }
        )));
    }

    #[test]
    fn duplicate_or_invalid_host_config_is_rejected_before_delivery() {
        let (project, mut hosts) = training_topology().unwrap();
        let destination = hosts[1].address;
        hosts[1].address = hosts[0].address;
        assert_eq!(
            run_echo(&project, &hosts, hosts[0].port, destination),
            Err(Error::DuplicateHost)
        );
        hosts[1].prefix = 33;
        assert_eq!(
            run_echo(&project, &hosts, hosts[0].port, destination),
            Err(Error::InvalidHost)
        );
    }
}
