//! Typed offline IPv4 Echo and UDP through simulated copper links and learning switches.
//! No host I/O. One bounded lab probe per run; forwarding is strictly virtual.

mod acl;
pub mod aggregation;
mod bridge;
pub mod dhcp;
mod dhcp_relay;
pub mod wan;
pub use dhcp_relay::discover_through_relay;
pub mod aaa;
pub mod device_diagnostics;
pub mod dhcpv6;
pub mod discovery;
pub mod dns;
pub mod dtp;
pub mod eigrp;
mod firewall;
pub mod ftp;
pub mod hsrp;
pub mod http;
mod inspect;
pub mod ipv6;
mod learning;
mod link_timing;
pub mod mail_lab;
mod mail_transport;
pub mod nat;
pub mod ntp;
pub mod observations;
pub mod ospf;
pub mod pop3;
pub mod port_security;
pub mod remote_console;
pub mod rip;
pub mod ripng;

mod routing;
pub use routing::{TraceHop, TraceOutcome, project_trace_route};
pub mod management;
mod phone_switch;
pub mod serial;
pub mod smtp;
pub mod snmp;
pub mod spanning_tree;
pub mod svi;
mod switching;
pub mod syslog;
pub mod tcp;
pub mod tftp;
pub mod voip;
pub mod vtp;
mod wire;
pub mod wireless;

use netlab_simulation_core::{Applied, Command, DeviceId, Engine, EventId, Limits, Step, Tick};
use netlab_topology::{
    CopperWiring, Endpoint, HostIpv4, LinkEffects, Medium, NodeId, Profile, Project,
};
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
const MAX_DHCP_OBSERVATIONS: usize = 256;
const ARP_ATTEMPTS: u8 = 3;
const ARP_RETRY: Tick = Tick(80);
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
    SpanningTree(spanning_tree::Error),
    Aggregation(aggregation::Error),
    DynamicTrunk(dtp::Error),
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
    SerialNextHop,
    SerialNeedsClock,
    AclDenied {
        direction: netlab_topology::acl::Direction,
        rule: Option<usize>,
    },
    TtlExpired,
    HopBudget,
    QueueBudget,
    TxQueueFull,
    RxQueueFull,
    LinkLoss,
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
    SpanningTreeBlocked,
    AggregationBlocked,
    PortSecurityViolation,
    PortSecurityDisabled,
    BadFrameCheckSequence,
    UdpPortUnbound,
    NoUdpDelivery,
    NoDhcpDelivery,
    DhcpExhausted,
    TcpRefused,
    TcpTimeout,
    UnexpectedTcp,
    NatUnavailable,
    FirewallDenied,
    DhcpUntrustedServerPort,
    DhcpArpBindingMismatch,
}

/// The exact link and network headers from one observed packet.
/// Payload and link padding are not stored in the event list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeaders {
    data: [u8; wire::OBSERVED_HEADER_LEN + wire::DOT1Q_LEN],
    len: u8,
    ethernet: Option<(u16, Option<VlanId>)>,
    ipv4_offset: Option<u8>,
}

use netlab_topology::vlan::{
    Id as VlanId, Port as VlanPort, Registry as VlanRegistry, SwitchConfig, Tag as VlanTag,
};

static DEFAULT_SWITCH_VLAN: std::sync::LazyLock<SwitchConfig> =
    std::sync::LazyLock::new(SwitchConfig::default);

impl FrameHeaders {
    pub fn bytes(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }

    pub fn vlan(&self) -> Option<VlanId> {
        self.ethernet.and_then(|(_, vlan)| vlan)
    }

    pub fn macs(&self) -> Option<([u8; 6], [u8; 6])> {
        self.ethernet.map(|_| {
            let [d0, d1, d2, d3, d4, d5, s0, s1, s2, s3, s4, s5, ..] = self.data;
            ([s0, s1, s2, s3, s4, s5], [d0, d1, d2, d3, d4, d5])
        })
    }

    /// EtherType of the carried protocol, after any VLAN tag.
    pub fn ethernet_type(&self) -> Option<u16> {
        self.ethernet.map(|(kind, _)| kind)
    }

    pub fn is_serial(&self) -> bool {
        self.ethernet.is_none()
    }

    pub fn addresses(&self) -> (Ipv4Addr, Ipv4Addr) {
        let (source, target) = match self.ipv4_offset {
            Some(offset) => (usize::from(offset) + 12, usize::from(offset) + 16),
            None => {
                let tag = if self.vlan().is_some() {
                    wire::DOT1Q_LEN
                } else {
                    0
                };
                (wire::ETH_HEADER + tag + 14, wire::ETH_HEADER + tag + 24)
            }
        };
        let addr = |i| {
            Ipv4Addr::new(
                self.data[i],
                self.data[i + 1],
                self.data[i + 2],
                self.data[i + 3],
            )
        };
        (addr(source), addr(target))
    }

    pub fn ipv4(&self) -> Option<(u8, u16)> {
        self.ipv4_offset.map(|offset| {
            let ip = &self.data[usize::from(offset)..];
            (ip[8], u16::from_be_bytes([ip[2], ip[3]]))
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
    NatTranslated {
        at: Endpoint,
        translation: observations::NatTranslation,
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
    pub port_security: port_security::Runtime,
    pub acl_hits: observations::AclHits,
    pub nat_hits: observations::NatHits,
    /// Neighbor learned by this probe, not a persistent host ARP table.
    pub neighbor: Option<(Ipv4Addr, [u8; 6])>,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub rtt: Option<Tick>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
    /// Number of trace entries not retained, distinct from dropped frames.
    pub trace_omitted: usize,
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
    pub nat_hits: observations::NatHits,
    pub received: Option<Datagram>,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
    /// Number of trace entries not retained, distinct from dropped frames.
    pub trace_omitted: usize,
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
    DhcpRelayDiscover(dhcp_relay::Discover),
    Tcp(Box<tcp::Flow<'a>>),
    Udp {
        send: UdpSend<'a>,
        bindings: BTreeSet<UdpBinding>,
    },
}

impl Probe<'_> {
    fn data_len(&self) -> usize {
        match self {
            Self::Echo(n) => *n,
            Self::DhcpDiscover { .. } | Self::DhcpRelayDiscover(_) | Self::DhcpExchange => {
                dhcp::DISCOVER_LEN
            }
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
    pub port_security: &'a port_security::Runtime,
    pub acl_hits: &'a observations::AclHits,
    pub nat_hits: &'a observations::NatHits,
    pub ports: &'a BTreeMap<Endpoint, PortCounters>,
    pub rtt: Option<Tick>,
    pub trace: &'a [Entry],
    pub trace_truncated: bool,
    /// Number of trace entries not retained, distinct from dropped frames.
    pub trace_omitted: usize,
}

impl EchoReport {
    pub fn view(&self) -> EchoView<'_> {
        EchoView {
            acl_hits: &self.acl_hits,
            nat_hits: &self.nat_hits,
            port_security: &self.port_security,
            ports: &self.ports,
            rtt: self.rtt,
            trace: &self.trace,
            trace_truncated: self.trace_truncated,
            trace_omitted: self.trace_omitted,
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

    /// Observations are usable only against the project snapshot that produced them.
    pub fn matches_project(&self, project: &Project) -> bool {
        self.0.project.as_ref() == project
    }

    /// Re-run a PDU on the same immutable topology with its retained
    /// access-port security state. Other transient probe state starts fresh.
    /// The caller must discard the session when the workspace changes.
    pub fn next_probe(&self, source: NodeId, destination: Ipv4Addr) -> Option<Result<Self, Error>> {
        if !self.is_complete() {
            return None;
        }
        let mut next = match start_project_echo(&self.0.project, source, destination) {
            Ok(next) => next,
            Err(error) => return Some(Err(error)),
        };
        next.inherit_access_security(self);
        Some(Ok(next))
    }

    /// Carry only completed security state into a fresh probe on the exact same
    /// snapshot, including a probe built from active virtual DHCP leases.
    pub fn inherit_access_security(&mut self, previous: &Self) -> bool {
        if self.now() != Tick(0)
            || self.is_complete()
            || !previous.is_complete()
            || !previous.matches_project(&self.0.project)
        {
            return false;
        }
        self.0.switching.security = previous.0.switching.security.clone();
        true
    }

    /// Operational status for this probe's topology and its current virtual port state.
    pub fn switch_interface_state(&self, id: svi::InterfaceId) -> Option<svi::State> {
        self.0.switch_interface_state(id)
    }

    /// Re-enable a security-disabled access port for the next probe.
    /// Preserve its violation count; clear dynamic secure addresses.
    pub fn recover_access_port(&mut self, project: &Project, port: Endpoint) -> bool {
        self.is_complete()
            && self.matches_project(project)
            && self.0.switching.security.recover(port)
    }

    /// Live state from this probe, with expired and completed runs excluded.
    pub fn inspection_sessions(
        &self,
    ) -> impl Iterator<Item = observations::InspectionSession> + '_ {
        self.0
            .inspection
            .sessions(self.now())
            .filter(|_| !self.0.complete)
    }

    /// Pending zone inspection exchanges; independent of interface CBAC.
    pub fn zone_sessions(&self) -> impl Iterator<Item = observations::ZoneSession> + '_ {
        self.0
            .zone_sessions(self.now())
            .filter(|_| !self.0.complete)
    }

    pub fn view(&self) -> EchoView<'_> {
        EchoView {
            acl_hits: &self.0.acl_hits,
            nat_hits: &self.0.nat_hits,
            port_security: &self.0.switching.security,
            ports: &self.0.counters,
            rtt: self.0.rtt,
            trace: &self.0.trace,
            trace_truncated: self.0.trace_omitted != 0,
            trace_omitted: self.0.trace_omitted,
        }
    }
}

/// Ethernet address assigned to a simulated node; never reads any host
/// interface. The DHCP lease book uses this same address.
pub fn virtual_mac_address(node: NodeId) -> Result<[u8; 6], Error> {
    Mac::for_node(node).map(|mac| mac.0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Mac([u8; 6]);

impl Mac {
    const BROADCAST: Self = Self([255; 6]);

    fn for_node(node: NodeId) -> Result<Self, Error> {
        netlab_topology::virtual_mac_address(node)
            .map(Self)
            .ok_or(Error::InvalidHost)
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
    router_ingress_tagged: bool,
    nat_original_target: Option<nat::Socket>,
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
            router_ingress_tagged: false,
            nat_original_target: None,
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

type OspfForwarding = BTreeMap<NodeId, Vec<ospf::Route>>;
type EigrpForwarding = BTreeMap<NodeId, Vec<eigrp::Route>>;

type TreePhases = BTreeMap<Endpoint, spanning_tree::Phase>;

#[derive(Default)]
enum ControlView {
    #[default]
    Warm,
    Aggregation(aggregation::Forwarding),
    Combined {
        tree: TreePhases,
        bundles: aggregation::Forwarding,
    },
}

struct Lab<'a> {
    switching: switching::Runtime,
    project: Cow<'a, Project>,
    inspection: inspect::Runtime,
    zone_tcp: inspect::tcp::Table,
    zone_pending: firewall::Pending,
    nat_tables: BTreeMap<NodeId, nat::Table>,
    nat_hits: observations::NatHits,
    acl_hits: observations::AclHits,
    engine: Engine,
    devices: BTreeMap<NodeId, DeviceId>,
    neighbors: switching::CopperPeers,
    fiber_peers: BTreeMap<Endpoint, Endpoint>,
    serial_peers: BTreeMap<Endpoint, (Endpoint, Endpoint)>,
    loss_state: BTreeMap<Endpoint, u64>,
    tx_available: BTreeMap<Endpoint, Tick>,
    tx_pending: BTreeMap<Endpoint, u16>,
    rx_pending: BTreeMap<Endpoint, u16>,
    hosts: BTreeMap<Endpoint, HostState>,
    bridge_learned: bridge::Learned,
    arp_cache: BTreeMap<routing::Key, Timed<Mac>>,
    arp_timer: Option<EventId>,
    routed_arp: routing::NeighborQueue,
    rip_live: Option<rip::Runtime>,
    rip_forwarding: std::sync::Arc<RipForwarding>,
    ospf_forwarding: std::sync::Arc<OspfForwarding>,
    eigrp_forwarding: std::sync::Arc<EigrpForwarding>,
    virtual_gateways: BTreeMap<Endpoint, (Ipv4Addr, Mac)>,
    lease_gateways: BTreeMap<Endpoint, Ipv4Addr>,
    first_hop: Ipv4Addr,
    echo_ttl: u8,
    expired_at: Option<(Ipv4Addr, Tick)>,
    tcp_timer: Option<EventId>,
    arp_attempts: u8,
    pending: BTreeMap<EventId, Delivery>,
    probe: Probe<'a>,
    dns_expected: Option<dns::QuestionPath>,
    datagram: Option<Datagram>,
    dhcp_exchange: Option<DhcpExchange<'a>>,
    udp_rejected: bool,
    budget: usize,
    complete: bool,
    trace: Vec<Entry>,
    counters: BTreeMap<Endpoint, PortCounters>,
    trace_omitted: usize,
    source: Endpoint,
    destination: Ipv4Addr,
    device_probe: Option<(routing::Lane, Ipv4Addr)>,
    arp_completed: bool,
    echo_sent_at: Option<(Tick, [u8; 4])>,
    rtt: Option<Tick>,
}

struct Delivery {
    lost: bool,
    medium: DataMedium,
    from: Endpoint,
    at: Endpoint,
    bytes: Vec<u8>,
    remaining: u8,
}

#[derive(Clone, Copy)]
enum DataMedium {
    Ethernet,
    Serial,
}

impl DataMedium {
    fn headers(self, bytes: &[u8]) -> Option<FrameHeaders> {
        match self {
            Self::Ethernet => wire::headers(bytes),
            Self::Serial => wire::serial_headers(bytes),
        }
    }
}

struct Transmission {
    medium: DataMedium,
    bytes: Vec<u8>,
    rate_bps: u64,
    effects: LinkEffects,
    half_duplex: bool,
    nat: Option<nat::Forward>,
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
        nat_hits: report.echo.nat_hits,
        received: report.datagram,
        ports: report.echo.ports,
        trace: report.echo.trace,
        trace_truncated: report.echo.trace_truncated,
        trace_omitted: report.echo.trace_omitted,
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
        nat_hits: lab.nat_hits,
        received: lab.datagram,
        ports: lab.counters,
        trace: lab.trace,
        trace_truncated: lab.trace_omitted != 0,
        trace_omitted: lab.trace_omitted,
    })
}

fn dhcp_endpoints(project: &Project, source: Endpoint, receiver: Endpoint) -> Result<Mac, Error> {
    let source_node = project.node(source.node).ok_or(Error::UnknownSource)?;
    let server_node = project.node(receiver.node).ok_or(Error::InvalidBinding)?;
    if source_node.profile != Profile::Computer || source.port != 0 {
        return Err(Error::UnknownSource);
    }
    if !matches!(server_node.profile, Profile::Server | Profile::Router)
        || server_node
            .port(receiver.port)
            .is_none_or(|p| p.medium != Medium::Copper)
    {
        return Err(Error::InvalidBinding);
    }
    Mac::for_node(source.node)
}

const DHCP_REPLY: Protocol = Protocol::Udp {
    source: DHCP_SERVER_PORT,
    destination: DHCP_CLIENT_PORT,
};
const TICKS_PER_SECOND: u64 = 1_000_000 / netlab_simulation_core::MICROS_PER_TICK;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpAddress {
    pub lease: dhcp::Lease,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub tftp_server: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DhcpReport {
    pub address: Option<DhcpAddress>,
    /// True only when the virtual server processed DHCPRELEASE; there is no ACK.
    pub released: bool,
    pub ports: BTreeMap<Endpoint, PortCounters>,
    pub trace: Vec<Entry>,
    pub trace_truncated: bool,
    /// Number of trace entries not retained, distinct from dropped frames.
    pub trace_omitted: usize,
}

#[derive(Clone, Copy)]
enum DhcpFlow {
    Acquire,
    AcquirePreferred(Ipv4Addr),
    Renew {
        address: Ipv4Addr,
        requested_at: Tick,
    },
    Release(Ipv4Addr),
}

impl DhcpFlow {
    fn existing(self) -> Option<Ipv4Addr> {
        match self {
            Self::Acquire | Self::AcquirePreferred(_) => None,
            Self::Renew { address, .. } | Self::Release(address) => Some(address),
        }
    }

    fn first(self) -> dhcp::Message {
        match self {
            Self::Acquire | Self::AcquirePreferred(_) => dhcp::Message::Discover,
            Self::Renew { .. } => dhcp::Message::Renew,
            Self::Release(_) => dhcp::Message::Release,
        }
    }
}

struct DhcpExchange<'a> {
    flow: DhcpFlow,
    relay: Option<dhcp_relay::Path>,
    relay_phase: dhcp_relay::Phase,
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
    client_ingress: Option<(Endpoint, netlab_topology::vlan::Id)>,
    trusted_ack: Option<Endpoint>,
    address: Option<DhcpAddress>,
    released: bool,
}

impl DhcpExchange<'_> {
    fn routed_maintenance(&self) -> bool {
        self.relay.is_some() && self.flow.existing().is_some()
    }

    fn options(&self, address: Ipv4Addr) -> dhcp::Options {
        dhcp::Options {
            server: self.server,
            address,
            prefix: self.pool.prefix(),
            router: self.pool.gateway(),
            dns: self.pool.dns(),
            tftp_server: self.pool.tftp_server(),
        }
    }

    fn frame(&self, message: dhcp::Message) -> Frame {
        use dhcp::Message::*;
        let reply = matches!(message, Offer | Ack);
        let existing = self.flow.existing();
        let options = self.options(self.candidate.unwrap_or(Ipv4Addr::UNSPECIFIED));
        // Direct maintenance retains the original MACs. Routed maintenance
        // uses this same payload, with per-hop Ethernet addresses from ARP.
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
        if self.routed_maintenance() && message == Ack {
            // The requester already has an address and did not ask for broadcast.
            frame.data[10..12].fill(0);
        }
        frame
    }
}

/// Local DHCP service runtime in one immutable topology snapshot. The
/// project does not store or share these leases, and the OS is not involved.
pub struct DhcpSession<'a> {
    project: Cow<'a, Project>,
    receiver: Endpoint,
    server: Ipv4Addr,
    relay: Option<dhcp_relay::Path>,
    pool: dhcp::Pool,
    book: dhcp::LeaseBook,
    in_use: BTreeSet<Ipv4Addr>,
    island: BTreeSet<netlab_topology::NodeId>,
    acknowledged: BTreeMap<Endpoint, ClientLease>,
    switch_leases: BTreeMap<Endpoint, SwitchDhcpLease>,
    require_client_mode: bool,
    now: Tick,
    // Additional independently reachable DHCP scopes in this virtual project.
    scopes: Vec<DhcpSession<'a>>,
}

/// A runtime observation of an acknowledged lease on one protected access segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchDhcpLease {
    pub vlan: netlab_topology::vlan::Id,
    pub client_port: Endpoint,
    pub server_port: Endpoint,
    pub client: dhcp::ClientId,
    pub lease: dhcp::Lease,
}

#[derive(Clone, Default)]
struct LeaseNetwork {
    gateways: BTreeMap<Endpoint, Ipv4Addr>,
    arp: switching::LeaseSnapshot,
}

#[derive(Clone, Copy)]
struct ClientLease {
    address: DhcpAddress,
    renewal: Option<(u32, Tick)>,
}

impl<'a> DhcpSession<'a> {
    pub fn new(project: &'a Project, receiver: Endpoint, pool: dhcp::Pool) -> Result<Self, Error> {
        Self::with_project(Cow::Borrowed(project), receiver, pool, None)
    }

    fn with_project(
        project: Cow<'a, Project>,
        receiver: Endpoint,
        pool: dhcp::Pool,
        relay: Option<dhcp_relay::Path>,
    ) -> Result<Self, Error> {
        let server_node = project.node(receiver.node).ok_or(Error::InvalidBinding)?;
        if !matches!(server_node.profile, Profile::Server | Profile::Router)
            || server_node
                .port(receiver.port)
                .is_none_or(|p| p.medium != Medium::Copper)
        {
            return Err(Error::InvalidBinding);
        }
        let server = project
            .host_ipv4(receiver.node, false)
            .or_else(|| project.interface_ipv4(receiver, false))
            .ok_or(Error::InvalidDhcpService)?;
        if relay.is_none() && !pool.matches_interface(server.address(), server.prefix()) {
            return Err(Error::InvalidDhcpService);
        }
        let snapshot = project.as_ref();
        let island = snapshot.data_island(receiver.node);
        let in_use = snapshot
            .nodes()
            .filter(|(node, _)| island.contains(node))
            .flat_map(|(node, device)| {
                snapshot
                    .host_ipv4(node, false)
                    .into_iter()
                    .chain(device.ports().iter().filter_map(move |(port, _)| {
                        snapshot.interface_ipv4(Endpoint { node, port }, false)
                    }))
                    // A switch's management SVI is a configured static host
                    // address even though it has no numbered physical port.
                    .chain(
                        snapshot
                            .switch_interfaces(node, false)
                            .into_iter()
                            .flat_map(|config| {
                                config.interfaces().iter().map(|interface| interface.ipv4)
                            }),
                    )
            })
            .map(HostIpv4::address)
            .collect();
        Ok(Self {
            project,
            receiver,
            server: server.address(),
            relay,
            book: dhcp::LeaseBook::new(
                pool.clone(),
                NonZeroU64::new(4 * TICKS_PER_SECOND).unwrap(),
                NonZeroU64::new(u64::from(dhcp::LEASE_SECONDS) * TICKS_PER_SECOND).unwrap(),
            ),
            pool,
            in_use,
            island,
            acknowledged: BTreeMap::new(),
            switch_leases: BTreeMap::new(),
            require_client_mode: false,
            now: Tick(0),
            scopes: Vec::new(),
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

    /// One explicitly selected relay and named pool on a remote virtual router.
    /// Initial DORA uses the normal packet engine; no OS networking is involved.
    pub fn configured_relay(
        project: &'a Project,
        ingress: Endpoint,
        receiver: Endpoint,
    ) -> Result<Self, Error> {
        Self::with_relay(Cow::Borrowed(project), ingress, receiver)
    }

    fn with_relay(
        project: Cow<'a, Project>,
        ingress: Endpoint,
        receiver: Endpoint,
    ) -> Result<Self, Error> {
        let (source, relay) = project
            .active_dhcp_relay(ingress)
            .ok_or(Error::InvalidDhcpService)?;
        let hop = dhcp::RelayHop::new(source).ok_or(Error::InvalidDhcpService)?;
        if receiver.node == ingress.node
            || project
                .interface_ipv4(receiver, false)
                .map(HostIpv4::address)
                != Some(relay.server())
        {
            return Err(Error::InvalidDhcpService);
        }
        let pool = project
            .router_dhcp(receiver.node, false)
            .and_then(|cfg| cfg.pool_for(source))
            .ok_or(Error::InvalidDhcpService)?;
        let mut service = Self::with_project(
            project,
            receiver,
            pool,
            Some(dhcp_relay::Path { ingress, hop }),
        )?;
        service.require_client_mode = true;
        Ok(service)
    }

    pub fn service_endpoint(&self) -> Endpoint {
        self.receiver
    }

    pub fn relay_ingress(&self) -> Option<Endpoint> {
        self.relay.map(|path| path.ingress)
    }

    /// Active server-side bindings only; pending offers are not leases.
    pub fn bindings(&self) -> impl Iterator<Item = (dhcp::ClientId, dhcp::Lease)> + '_ {
        self.all_scopes()
            .flat_map(|scope| scope.book.bindings())
            .map(|(client, lease)| ((client, lease.address), lease))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .map(|((client, _), lease)| (client, lease))
    }

    /// Active bindings of all scopes hosted by the given server/router.
    pub fn bindings_for(
        &self,
        node: netlab_topology::NodeId,
    ) -> impl Iterator<Item = (dhcp::ClientId, dhcp::Lease)> + '_ {
        self.all_scopes()
            .filter(move |scope| scope.receiver.node == node)
            .flat_map(|scope| scope.book.bindings())
            .map(|(client, lease)| ((client, lease.address), lease))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .map(|((client, _), lease)| (client, lease))
    }

    fn all_scopes(&self) -> impl Iterator<Item = &Self> {
        std::iter::once(self).chain(self.scopes.iter())
    }

    fn same_book(&self, other: &Self) -> bool {
        self.receiver.node == other.receiver.node && self.pool == other.pool
    }

    fn local_address(&self, client: Endpoint) -> Option<DhcpAddress> {
        self.acknowledged.get(&client).map(|lease| lease.address)
    }

    pub fn time(&self) -> Tick {
        self.now
    }

    /// Advance the virtual lease clock explicitly, without using wall time.
    pub fn advance(&mut self, now: Tick) -> Result<(), dhcp::LeaseError> {
        self.advance_local(now)?;
        for scope in &mut self.scopes {
            scope.advance_local(now)?;
        }
        Ok(())
    }

    fn advance_local(&mut self, now: Tick) -> Result<(), dhcp::LeaseError> {
        self.book.advance(now)?;
        self.now = now;
        self.acknowledged
            .retain(|_, client| client.address.lease.expires > now);
        self.switch_leases.retain(|_, row| row.lease.expires > now);
        Ok(())
    }

    /// Observations in this service runtime only. A directly connected client
    /// and trusted server/relay must share one access switch; multi-switch
    /// snooping, alternate routed gateways and trunk observations remain out of scope.
    pub fn switch_leases(&self) -> impl Iterator<Item = SwitchDhcpLease> + '_ {
        self.all_scopes()
            .flat_map(|scope| scope.switch_leases.values().copied())
    }

    pub fn address(&self, client: Endpoint) -> Option<DhcpAddress> {
        self.all_scopes()
            .find_map(|scope| scope.local_address(client))
    }

    /// Ping with virtual leases from this runtime and the snapshot's ordinary
    /// configured host addresses. Does not read the host routing table.
    pub fn echo(&self, client: Endpoint, destination: Ipv4Addr) -> Result<EchoReport, Error> {
        start_leased_probe(
            Cow::Borrowed(self.project.as_ref()),
            &self.leased_hosts(),
            client,
            destination,
            Probe::Echo(32),
            self.lease_network(),
        )
        .map(|lab| finish_probe(lab).echo)
    }

    /// Pause a probe on the same virtual lease/routing snapshot as this session.
    pub fn start_echo(
        &self,
        client: Endpoint,
        destination: Ipv4Addr,
    ) -> Result<EchoSession, Error> {
        start_leased_probe(
            Cow::Owned(self.project.as_ref().clone()),
            &self.leased_hosts(),
            client,
            destination,
            Probe::Echo(32),
            self.lease_network(),
        )
        .map(EchoSession)
    }

    fn arp_observations(
        &self,
    ) -> impl Iterator<Item = netlab_topology::dhcp_snooping::ArpObservation> + '_ {
        self.switch_leases()
            .map(|row| netlab_topology::dhcp_snooping::ArpObservation {
                client_port: row.client_port,
                vlan: row.vlan,
                mac: row.client.0,
                address: row.lease.address,
                // Strict expiry at frame arrival, including an already elapsed lease.
                remaining_ticks: row.lease.expires.0.saturating_sub(self.now.0),
            })
    }

    /// Build a disposable probe from the current revision, keeping application
    /// edits and allowing learned routes to be layered onto the same snapshot.
    pub fn project_for_probes(&self, current: &Project) -> Project {
        let mut project = current.clone().with_probe_arp(self.arp_observations());
        for (node, _) in current.nodes() {
            let client = Endpoint { node, port: 0 };
            if let Some(lease) = self.address(client)
                && self.access_unchanged(current, client)
                && let Ok(ip) = HostIpv4::new(lease.lease.address, lease.prefix)
                && project.set_running_host_ipv4(node, Some(ip)).is_ok()
            {
                let _ = project.set_running_host_gateway(node, lease.router);
            }
        }
        project
    }

    // Losing only the observation while retaining the client address would
    // turn a protected DHCP client into an unobserved static host.
    fn access_unchanged(&self, current: &Project, client: Endpoint) -> bool {
        let previous = self.project.as_ref();
        let Some((_, link)) = previous.link_at(client) else {
            return false;
        };
        let Some((_, current_link)) = current.link_at(client) else {
            return false;
        };
        let radio_before = previous.probe_radio_attachment(client.node);
        let radio_after = current.probe_radio_attachment(client.node);
        if radio_before.is_some() || radio_after.is_some() {
            // Synthetic link IDs/ports may shift when another station joins.
            // Keep a lease only for the SAME authenticated session and actual
            // AP uplink. Changed paths are still independently DORA-verified
            // by inherit_leases; no reachability or security check is skipped.
            if radio_before != radio_after {
                return false;
            }
        } else if current.link_at(client) != previous.link_at(client) {
            return false;
        }
        let Some(peer) = link.ends.iter().find(|&&end| end != client) else {
            return false;
        };
        let Some(current_peer) = current_link.ends.iter().find(|&&end| end != client) else {
            return false;
        };
        let switch = peer.node;
        let current_switch = current_peer.node;
        if previous.dhcp_snooping(switch, false) != current.dhcp_snooping(current_switch, false) {
            return false;
        }
        previous.switch_vlan(switch, false) == current.switch_vlan(current_switch, false)
            && previous.aggregation(switch, false) == current.aggregation(current_switch, false)
            && previous.dtp(switch, false) == current.dtp(current_switch, false)
            && previous.port_security(switch, false) == current.port_security(current_switch, false)
            && self
                .all_scopes()
                .filter_map(|scope| scope.switch_leases.get(&client))
                .all(|row| {
                    current.link_at(row.server_port) == previous.link_at(row.server_port)
                        && [row.client_port, row.server_port].iter().all(|&port| {
                            current.link_state(port) == Some(netlab_topology::LinkState::Up)
                        })
                })
    }

    fn lease_network(&self) -> LeaseNetwork {
        LeaseNetwork {
            gateways: self.lease_gateways(),
            arp: switching::LeaseSnapshot {
                rows: self.arp_observations().collect(),
            },
        }
    }

    fn lease_gateways(&self) -> BTreeMap<Endpoint, Ipv4Addr> {
        self.all_scopes()
            .flat_map(|scope| scope.acknowledged.iter())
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
            &self.lease_network(),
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
        dns::query_leased_project(
            self.project.as_ref(),
            &self.leased_hosts(),
            client,
            destination,
            name,
            id,
            self.lease_network(),
        )
    }

    /// Change DNS records or enable state, but not the DNS address supplied by DHCP.
    pub fn refresh_dns_config(
        &mut self,
        node: netlab_topology::NodeId,
        config: Option<netlab_topology::DnsConfig>,
    ) -> Result<(), netlab_topology::Error> {
        self.project
            .to_mut()
            .set_running_dns_config(node, config.clone())?;
        for scope in &mut self.scopes {
            scope
                .project
                .to_mut()
                .set_running_dns_config(node, config.clone())?;
        }
        Ok(())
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

    pub fn lease_hints(&self) -> Vec<netlab_topology::lease_hints::Ipv4Hint> {
        let mut hints: Vec<_> = self
            .all_scopes()
            .flat_map(|scope| {
                scope
                    .acknowledged
                    .iter()
                    .filter_map(move |(&client, lease)| {
                        (lease.address.lease.expires > scope.now).then_some(
                            netlab_topology::lease_hints::Ipv4Hint {
                                client,
                                service: scope.receiver,
                                relay: scope.relay_ingress(),
                                address: lease.address.lease.address,
                            },
                        )
                    })
            })
            .collect();
        hints.sort();
        hints
    }

    /// Revalidate a saved preference through the exact current service path.
    /// The server sends a real OFFER and ACK; if the address or path is no
    /// longer valid the hint never becomes an active lease.
    pub fn reacquire_hint(
        &mut self,
        hint: netlab_topology::lease_hints::Ipv4Hint,
        transaction: u32,
    ) -> Result<DhcpReport, Error> {
        if !self.project.dhcp_client(hint.client.node, false) || self.address(hint.client).is_some()
        {
            return Err(Error::InvalidDhcpService);
        }
        let index = self
            .all_scopes()
            .position(|scope| {
                scope.receiver == hint.service
                    && scope.relay_ingress() == hint.relay
                    && scope.island.contains(&hint.client.node)
            })
            .ok_or(Error::InvalidDhcpService)?;
        self.run_scope(index, |scope| {
            scope.exchange(
                hint.client,
                transaction,
                DhcpFlow::AcquirePreferred(hint.address),
            )
        })
    }

    /// Schedule one same-segment acquisition and retain only an acknowledged
    /// address as client state. Traces use a single monotonic virtual timeline.
    pub fn acquire(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        let existing = self
            .all_scopes()
            .position(|scope| scope.local_address(source).is_some());
        if let Some(index) = existing {
            return self.run_scope(index, |scope| {
                scope.exchange(source, transaction, DhcpFlow::Acquire)
            });
        }
        let mut combined = None;
        // Each scope receives a real packet exchange. Only an ACK delivered
        // through the actual switching/routing path makes a scope eligible.
        for index in 0..=self.scopes.len() {
            let next = self.run_scope(index, |scope| {
                scope.exchange(source, transaction, DhcpFlow::Acquire)
            })?;
            let success = next.address.is_some();
            if let Some(report) = &mut combined {
                merge_dhcp_report(report, next);
            } else {
                combined = Some(next);
            }
            if success {
                break;
            }
        }
        combined.ok_or(Error::InvalidDhcpService)
    }

    /// Run one candidate on the shared lease clock, then replicate the server's
    /// lease book to alternate relay paths to exactly that same pool.
    fn run_scope(
        &mut self,
        index: usize,
        run: impl FnOnce(&mut Self) -> Result<DhcpReport, Error>,
    ) -> Result<DhcpReport, Error> {
        let scope = self
            .all_scopes()
            .nth(index)
            .ok_or(Error::InvalidDhcpService)?;
        let occupied: BTreeSet<_> = self
            .all_scopes()
            .filter(|other| !other.same_book(scope) && scope.island.contains(&other.receiver.node))
            .flat_map(|other| other.book.bindings().map(|(_, lease)| lease.address))
            .collect();
        let scope = if index == 0 {
            &mut *self
        } else {
            &mut self.scopes[index - 1]
        };
        let static_addresses = scope.in_use.clone();
        scope.in_use.extend(occupied);
        let result = run(scope);
        scope.in_use = static_addresses;
        let (now, server, pool, book) = (
            scope.time(),
            scope.receiver.node,
            scope.pool.clone(),
            scope.book.clone(),
        );
        self.advance(now).map_err(|_| Error::Scheduler)?;
        // Same named pool reached via two relay interfaces is one server book,
        // not two allocators that could hand out the same IP.
        if self.receiver.node == server && self.pool == pool {
            self.book = book.clone();
        }
        for scope in &mut self.scopes {
            if scope.receiver.node == server && scope.pool == pool {
                scope.book = book.clone();
            }
        }
        result
    }

    /// Explicit unicast REQUEST; the client changes its expiry only after ACK.
    pub fn renew(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        let index = self
            .all_scopes()
            .position(|scope| scope.local_address(source).is_some());
        match index {
            Some(index) => self.run_scope(index, |scope| scope.renew_local(source, transaction)),
            None => self.acquire(source, transaction),
        }
    }

    fn renew_local(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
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
                report.trace_omitted = report.trace_omitted.saturating_add(1);
            }
            let next = run(self)?;
            terminal = exhausted(&next);
            report.address = next.address;
            let room = MAX_TRACE.saturating_sub(report.trace.len());
            report.trace_omitted = report
                .trace_omitted
                .saturating_add(next.trace_omitted)
                .saturating_add(next.trace.len().saturating_sub(room));
            report.trace_truncated = report.trace_omitted != 0;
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
        let index = self
            .all_scopes()
            .position(|scope| scope.local_address(source).is_some())
            .ok_or(Error::InvalidDhcpService)?;
        self.run_scope(index, |scope| scope.release_local(source, transaction))
    }

    fn release_local(&mut self, source: Endpoint, transaction: u32) -> Result<DhcpReport, Error> {
        let address = self
            .local_address(source)
            .ok_or(Error::InvalidDhcpService)?;
        let report = self.exchange(
            source,
            transaction,
            DhcpFlow::Release(address.lease.address),
        )?;
        self.acknowledged.remove(&source);
        self.switch_leases.remove(&source);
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
        let client_lease = if self.relay.is_some() && flow.existing().is_some() {
            Some(
                self.local_address(source)
                    .ok_or(Error::InvalidDhcpService)?,
            )
        } else {
            None
        };
        let exchange = DhcpExchange {
            flow,
            relay: self.relay,
            relay_phase: dhcp_relay::Phase::ClientBroadcast,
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
            client_ingress: None,
            trusted_ack: None,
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
        if let Some(lease) = client_lease {
            lab.start_routed_dhcp_client(source, client_mac, lease, frame);
        } else {
            lab.emit(source, frame);
        }
        lab.settle(false);
        while lab.step() {}
        let end = offset_tick(self.now, lab.engine.snapshot().now).ok_or(Error::Scheduler)?;
        let mut trace = std::mem::take(&mut lab.trace);
        for entry in &mut trace {
            entry.time = offset_tick(self.now, entry.time).ok_or(Error::Scheduler)?;
        }
        let (address, released, observation) =
            lab.dhcp_exchange
                .take()
                .map_or((None, false, None), |exchange| {
                    let observation = exchange
                        .address
                        .zip(exchange.client_ingress)
                        .zip(exchange.trusted_ack)
                        .map(
                            |((address, (client_port, vlan)), server_port)| SwitchDhcpLease {
                                client_port,
                                server_port,
                                vlan,
                                client: dhcp::ClientId(exchange.client_mac.0),
                                lease: address.lease,
                            },
                        );
                    (exchange.address, exchange.released, observation)
                });
        let report = DhcpReport {
            address,
            released,
            ports: lab.counters,
            trace,
            trace_truncated: lab.trace_omitted != 0,
            trace_omitted: lab.trace_omitted,
        };
        self.advance_local(end).map_err(|_| Error::Scheduler)?;
        if let Some(address) = address.filter(|value| value.lease.expires > end) {
            let renewal = match flow {
                DhcpFlow::Renew { requested_at, .. } => Some((transaction, requested_at)),
                _ => None,
            };
            self.acknowledged
                .insert(source, ClientLease { address, renewal });
            if let Some(observation) = observation
                && (self.switch_leases.len() < MAX_DHCP_OBSERVATIONS
                    || self.switch_leases.contains_key(&source))
            {
                self.switch_leases.insert(source, observation);
            }
        }
        Ok(report)
    }
}

impl DhcpSession<'static> {
    /// Compose validated snapshot scopes without bypassing packet delivery.
    /// Scopes share one deterministic lease clock and aggregate address view.
    pub fn combine(mut scopes: Vec<Self>) -> Option<Self> {
        if scopes.is_empty() {
            return None;
        }
        let mut primary = scopes.remove(0);
        // Combining unrelated snapshots would violate virtual-project isolation.
        if !primary.scopes.is_empty()
            || scopes.iter().any(|scope| {
                !scope.scopes.is_empty()
                    || scope.project != primary.project
                    || scope.now != primary.now
            })
        {
            return None;
        }
        primary.scopes = scopes;
        Some(primary)
    }

    /// Rebuild topology snapshots after an edit while keeping unaffected
    /// active allocations. Local leases are retained only on compatible scopes
    /// with operational endpoints and unchanged client attachment.
    pub fn inherit_leases(&mut self, previous: &Self) -> Result<(), dhcp::LeaseError> {
        self.advance(previous.time())?;
        let copy_scope = |scope: &mut Self| {
            let Some(old_book) = previous.all_scopes().find(|old| old.same_book(scope)) else {
                return;
            };
            scope.book = old_book.book.clone();
            let Some(old) = previous.all_scopes().find(|old| {
                old.receiver == scope.receiver
                    && old.relay_ingress() == scope.relay_ingress()
                    && old.server == scope.server
                    && old.pool == scope.pool
            }) else {
                return;
            };
            let project = scope.project.as_ref();
            let scope_up = project.link_state(scope.receiver)
                == Some(netlab_topology::LinkState::Up)
                && scope.relay_ingress().is_none_or(|ingress| {
                    project.link_state(ingress) == Some(netlab_topology::LinkState::Up)
                });
            if scope_up {
                let path_changed = !old
                    .project
                    .as_ref()
                    .same_except_application_services(project);
                // A direct link is not enough: a remote relay return route,
                // VLAN trunk, ACL or intermediate cable may have changed.
                // Verify a changed path on a disposable real DORA exchange,
                // without renewing an unaffected lease or editing topology.
                let path_valid = |client: Endpoint, address: Ipv4Addr| {
                    if !path_changed {
                        return true;
                    }
                    let probe = if let Some(ingress) = scope.relay_ingress() {
                        DhcpSession::configured_relay(project, ingress, scope.receiver)
                    } else {
                        DhcpSession::configured(project, scope.receiver)
                    };
                    probe.is_ok_and(|mut probe| {
                        probe
                            .exchange(client, 1, DhcpFlow::AcquirePreferred(address))
                            .is_ok_and(|report| {
                                report
                                    .address
                                    .is_some_and(|lease| lease.lease.address == address)
                            })
                    })
                };
                scope.acknowledged = old
                    .acknowledged
                    .iter()
                    .filter(|&(&client, lease)| {
                        project.dhcp_client(client.node, false)
                            && project.link_state(client) == Some(netlab_topology::LinkState::Up)
                            && old.access_unchanged(project, client)
                            && !scope.in_use.contains(&lease.address.lease.address)
                            && path_valid(client, lease.address.lease.address)
                    })
                    .map(|(&client, &lease)| (client, lease))
                    .collect();
                scope.switch_leases = old
                    .switch_leases
                    .iter()
                    .filter(|(client, row)| {
                        scope.acknowledged.contains_key(client)
                            && project.link_state(row.client_port)
                                == Some(netlab_topology::LinkState::Up)
                            && project.link_state(row.server_port)
                                == Some(netlab_topology::LinkState::Up)
                    })
                    .map(|(&client, &row)| (client, row))
                    .collect();
            }
        };
        copy_scope(self);
        for scope in &mut self.scopes {
            copy_scope(scope);
        }
        // Two formerly independent namespaces may have been cabled together.
        // Never preserve both identical active addresses in the new island.
        let mut owners: BTreeMap<(netlab_topology::NodeId, Ipv4Addr), BTreeSet<Endpoint>> =
            BTreeMap::new();
        for scope in self.all_scopes() {
            let namespace = scope.island.first().copied().unwrap_or(scope.receiver.node);
            for (&client, lease) in &scope.acknowledged {
                owners
                    .entry((namespace, lease.address.lease.address))
                    .or_default()
                    .insert(client);
            }
        }
        let conflicts: BTreeSet<_> = owners
            .into_iter()
            .filter_map(|(key, clients)| (clients.len() > 1).then_some(key))
            .collect();
        let revoke = |scope: &mut Self| {
            let namespace = scope.island.first().copied().unwrap_or(scope.receiver.node);
            let stale: Vec<_> = scope
                .acknowledged
                .iter()
                .filter_map(|(&client, lease)| {
                    conflicts
                        .contains(&(namespace, lease.address.lease.address))
                        .then_some((client, lease.address.lease.address))
                })
                .collect();
            for (client, address) in stale {
                scope.acknowledged.remove(&client);
                scope.switch_leases.remove(&client);
                if let Ok(mac) = Mac::for_node(client.node) {
                    scope
                        .book
                        .forget_conflicting(dhcp::ClientId(mac.0), address);
                }
            }
        };
        revoke(self);
        for scope in &mut self.scopes {
            revoke(scope);
        }
        Ok(())
    }

    /// Own the immutable relay topology for use by a desktop workspace.
    pub fn configured_relay_snapshot(
        project: Project,
        ingress: Endpoint,
        receiver: Endpoint,
    ) -> Result<Self, Error> {
        Self::with_relay(Cow::Owned(project), ingress, receiver)
    }

    /// Owns the project revision so a desktop can keep a runtime beside its
    /// editable workspace. Invalidate this runtime when that revision changes.
    pub fn configured_snapshot(project: Project, receiver: Endpoint) -> Result<Self, Error> {
        let pool = project
            .effective_dhcp_pool(receiver, false)
            .map(Cow::into_owned)
            .ok_or(Error::InvalidDhcpService)?;
        let mut service = Self::with_project(Cow::Owned(project), receiver, pool, None)?;
        service.require_client_mode = true;
        Ok(service)
    }
}

fn merge_dhcp_report(report: &mut DhcpReport, next: DhcpReport) {
    report.address = next.address;
    report.released |= next.released;
    let room = MAX_TRACE.saturating_sub(report.trace.len());
    report.trace_omitted = report
        .trace_omitted
        .saturating_add(next.trace_omitted)
        .saturating_add(next.trace.len().saturating_sub(room));
    report.trace_truncated = report.trace_omitted != 0;
    report.trace.extend(next.trace.into_iter().take(room));
    for (endpoint, counts) in next.ports {
        let total = report.ports.entry(endpoint).or_default();
        total.frames_sent = total.frames_sent.saturating_add(counts.frames_sent);
        total.frames_received = total.frames_received.saturating_add(counts.frames_received);
        total.bytes_sent = total.bytes_sent.saturating_add(counts.bytes_sent);
        total.bytes_received = total.bytes_received.saturating_add(counts.bytes_received);
        total.frame_drops = total.frame_drops.saturating_add(counts.frame_drops);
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
            port_security: lab.switching.security,
            acl_hits: lab.acl_hits,
            nat_hits: lab.nat_hits,
            neighbor: lab
                .arp_cache
                .get(&(routing::Lane::untagged(lab.source), lab.first_hop))
                .map(|entry| (lab.first_hop, entry.value.0)),
            ports: lab.counters,
            rtt: lab.rtt,
            trace: lab.trace,
            trace_truncated: lab.trace_omitted != 0,
            trace_omitted: lab.trace_omitted,
        },
        datagram: lab.datagram,
    }
}

fn lab_start_tcp<'a>(
    project: &'a Project,
    hosts: &[Host],
    flow: tcp::Flow<'a>,
    lease_network: LeaseNetwork,
) -> Result<Lab<'a>, Error> {
    let source = flow.send.from.host;
    let destination = flow.send.destination;
    start_leased_probe(
        Cow::Borrowed(project),
        hosts,
        source,
        destination,
        Probe::Tcp(Box::new(flow)),
        lease_network,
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

fn start_leased_probe<'a>(
    project: Cow<'a, Project>,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
    network: LeaseNetwork,
) -> Result<Lab<'a>, Error> {
    let mut lab =
        start_probe_with_gateways(project, hosts, source, destination, probe, network.gateways)?;
    // The first frame has been queued, but no ingress has been processed.
    lab.switching.arp_leases = network.arp;
    Ok(lab)
}

fn start_probe_with_gateways<'a>(
    project: Cow<'a, Project>,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
    lease_gateways: BTreeMap<Endpoint, Ipv4Addr>,
) -> Result<Lab<'a>, Error> {
    start_probe_at_control(
        project,
        hosts,
        source,
        destination,
        probe,
        lease_gateways,
        ControlView::default(),
    )
}

fn start_probe_at_control<'a>(
    project: Cow<'a, Project>,
    hosts: &[Host],
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
    lease_gateways: BTreeMap<Endpoint, Ipv4Addr>,
    control: ControlView,
) -> Result<Lab<'a>, Error> {
    if hosts.len() > netlab_topology::MAX_NODES {
        return Err(Error::InvalidHost);
    }
    let eligible = hosts
        .iter()
        .find(|host| host.port == source)
        .ok_or(Error::UnknownSource)?;
    if !HostIpv4::valid_address(destination)
        || (destination == eligible.address && !matches!(&probe, Probe::Echo(_)))
    {
        return Err(Error::InvalidDestination);
    }
    let local_echo = destination == eligible.address;
    let mut ports = BTreeMap::new();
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
        // IPv4 addresses are scoped by the packet path, not by the project.
        // Separate L2 domains may reuse an entire subnet. ARP resolves only
        // actual responders; the model rejects duplicate endpoint records.
        if ports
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
    let mut lab = empty_lab_at_control(project, source, destination, probe, control)?;
    lab.lease_gateways = lease_gateways;
    let next_hop = lab.host_next_hop(eligible, destination);
    lab.hosts = ports;
    let max_data = if matches!(lab.probe, Probe::Tcp(_)) {
        wire::MAX_TCP_DATA
    } else {
        wire::MAX_TRANSPORT_DATA
    };
    if lab.probe.data_len() > max_data {
        lab.frame_drop(source, Drop::MtuExceeded);
        lab.complete = true;
    } else if local_echo {
        // A host's own assigned address is local delivery, even with no link.
        // Never ARP for an identically addressed station in another LAN.
        let rtt = Tick(0);
        lab.rtt = Some(rtt);
        lab.log(Action::Complete { at: source, rtt });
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
    empty_lab_at_control(project, source, destination, probe, ControlView::default())
}

// A stateless probe samples the control plane after a bounded virtual warmup.
// The result is not assumed to be converged: any still-blocked port stays blocked.
fn warm_tree(project: &Project) -> Result<Option<spanning_tree::Session>, Error> {
    if !project
        .nodes()
        .any(|(id, _)| project.spanning_tree(id, false).is_some())
    {
        return Ok(None);
    }
    let mut control = spanning_tree::Session::new(project).map_err(Error::SpanningTree)?;
    control
        .advance(Tick(100 * TICKS_PER_SECOND))
        .map_err(Error::SpanningTree)?;
    Ok(Some(control))
}

fn warm_dtp(project: &Project) -> Result<dtp::Forwarding, Error> {
    if !project.has_dtp() {
        return Ok(dtp::Forwarding::default());
    }
    dtp::Session::preview(project)
        .map(dtp::Session::into_forwarding)
        .map_err(Error::DynamicTrunk)
}

fn warm_aggregation(project: &Project) -> Result<aggregation::Forwarding, Error> {
    if !project.has_aggregation() {
        return Ok(aggregation::Forwarding::default());
    }
    let mut session = aggregation::Session::new(project).map_err(Error::Aggregation)?;
    session
        .advance(Tick(100 * TICKS_PER_SECOND))
        .map_err(Error::Aggregation)?;
    Ok(session.forwarding())
}

fn resolve_control(
    project: &Project,
    control: ControlView,
) -> Result<(TreePhases, aggregation::Forwarding, bool), Error> {
    Ok(match control {
        ControlView::Combined { tree, bundles } => (tree, bundles, true),
        ControlView::Warm => {
            if let Some(session) = warm_tree(project)? {
                (session.phases(), session.forwarding(), true)
            } else {
                (TreePhases::new(), warm_aggregation(project)?, false)
            }
        }
        ControlView::Aggregation(bundles) => {
            // Different virtual timestamps: the warm tree is only suitable
            // for ordinary links in this aggregation-only probe.
            let tree = warm_tree(project)?.map_or_else(TreePhases::new, |session| session.phases());
            (tree, bundles, false)
        }
    })
}

fn empty_lab_at_control<'a>(
    project: Cow<'a, Project>,
    source: Endpoint,
    destination: Ipv4Addr,
    probe: Probe<'a>,
    control: ControlView,
) -> Result<Lab<'a>, Error> {
    let switching = switching::Runtime::new(&project, control)?;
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
    let mut fiber_peers = BTreeMap::new();
    let mut serial_peers = BTreeMap::new();
    for (_, link) in project.links() {
        let [a, b] = link.ends;
        match link.medium {
            Medium::Copper => {
                neighbors.insert(a, (b, link.copper_wiring, link.copper_effects));
                neighbors.insert(b, (a, link.copper_wiring, link.copper_effects));
            }
            Medium::Fiber => {
                fiber_peers.insert(a, b);
                fiber_peers.insert(b, a);
            }
            Medium::Serial => {
                // Stored serial cables order DCE first. Read its current clock
                // at transmission, so a runtime project refresh cannot stale it.
                serial_peers.insert(a, (b, a));
                serial_peers.insert(b, (a, a));
            }
            _ => {}
        }
    }
    Ok(Lab {
        engine,
        project,
        switching,
        devices,
        neighbors,
        fiber_peers,
        serial_peers,
        loss_state: BTreeMap::new(),
        tx_available: BTreeMap::new(),
        tx_pending: BTreeMap::new(),
        rx_pending: BTreeMap::new(),
        hosts: BTreeMap::new(),
        bridge_learned: BTreeMap::new(),
        arp_cache: BTreeMap::new(),
        arp_timer: None,
        routed_arp: routing::NeighborQueue::default(),
        rip_live: None,
        rip_forwarding: Default::default(),
        ospf_forwarding: Default::default(),
        eigrp_forwarding: Default::default(),
        virtual_gateways: BTreeMap::new(),
        lease_gateways: BTreeMap::new(),
        first_hop: destination,
        echo_ttl: 64,
        expired_at: None,
        tcp_timer: None,
        arp_attempts: 0,
        pending: BTreeMap::new(),
        probe,
        dns_expected: None,
        datagram: None,
        dhcp_exchange: None,
        udp_rejected: false,
        budget: MAX_STEPS,
        complete: false,
        trace: Vec::new(),
        counters: BTreeMap::new(),
        trace_omitted: 0,
        source,
        destination,
        device_probe: None,
        arp_completed: false,
        inspection: inspect::Runtime::default(),
        zone_tcp: inspect::tcp::Table::default(),
        zone_pending: firewall::Pending::default(),
        nat_tables: BTreeMap::new(),
        nat_hits: BTreeMap::new(),
        acl_hits: Default::default(),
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
            if delivery.lost {
                self.frame_drop(delivery.at, Drop::LinkLoss);
                self.settle(false);
                return true;
            }
            let decoded = match delivery.medium {
                DataMedium::Ethernet => wire::decode(&delivery.bytes, delivery.remaining),
                DataMedium::Serial => Mac::for_node(delivery.from.node)
                    .and_then(|from| Mac::for_node(delivery.at.node).map(|to| (from, to)))
                    .map_err(|_| wire::Error::Header)
                    .and_then(|(from, to)| {
                        wire::decode_serial(&delivery.bytes, from, to, delivery.remaining)
                    }),
            };
            match decoded {
                Ok(frame) => {
                    let Some(headers) = delivery.medium.headers(&delivery.bytes) else {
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
            } else if matches!(
                self.probe,
                Probe::DhcpDiscover { .. } | Probe::DhcpRelayDiscover(_) | Probe::DhcpExchange
            ) {
                Drop::NoDhcpDelivery
            } else if !self.arp_completed {
                Drop::NoArpReply
            } else {
                match self.probe {
                    Probe::Echo(_) => Drop::NoEchoReply,
                    Probe::Udp { .. } => Drop::NoUdpDelivery,
                    Probe::Tcp(_) => Drop::TcpTimeout,
                    Probe::DhcpDiscover { .. }
                    | Probe::DhcpRelayDiscover(_)
                    | Probe::DhcpExchange => Drop::NoDhcpDelivery,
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
        let key = (routing::Lane::untagged(self.source), self.first_hop);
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
            Probe::DhcpDiscover { .. } | Probe::DhcpRelayDiscover(_) | Probe::DhcpExchange => {
                return;
            }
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
        let host = self.hosts.get(&from).cloned();
        let host_hop = host
            .as_ref()
            .and_then(|host| self.host_next_hop(&host.host, frame.target));
        let management = if host.is_none() {
            self.management_egress(from, frame.target)
        } else {
            None
        };
        if host_hop.is_none() && management.is_none() {
            self.drop(from, Drop::ReplyOffSubnet);
            self.complete = true;
            return;
        }
        let Probe::Tcp(flow) = &mut self.probe else {
            return;
        };
        flow.in_flight = Some(tcp::Flight::new(from, frame.clone(), attempts));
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
        if let Some((lane, sender, next, mac)) = management {
            self.send_on(lane, from, sender, mac, next, frame);
        } else if let Some((host, next_hop)) = host.zip(host_hop) {
            if next_hop == frame.target {
                self.emit(from, frame);
            } else {
                self.send_via(from, host.host.address, host.mac, next_hop, frame);
            }
        }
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
        if !flow.expects_at(at, &frame) {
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
            self.trace_omitted = self.trace_omitted.saturating_add(1);
        }
    }

    fn drop(&mut self, at: Endpoint, reason: Drop) {
        self.log(Action::Dropped { at, reason });
    }

    fn frame_drop(&mut self, at: Endpoint, reason: Drop) {
        self.counters.entry(at).or_default().frame_drops += 1;
        if reason == Drop::NatUnavailable {
            let count = &mut self.nat_hits.entry(at.node).or_default().unavailable;
            *count = count.saturating_add(1);
        }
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

    fn emit(&mut self, from: Endpoint, mut frame: Frame) {
        if phone_switch::is_phone(&self.project, from)
            && from.port == 0
            && Mac::for_node(from.node).is_ok_and(|mac| mac == frame.from)
        {
            frame.vlan = phone_switch::voice_tag(&self.project, from);
        }
        if self.project.powered(from.node) == Some(false) {
            self.frame_drop(from, Drop::DeviceUnpowered);
            return;
        }
        if let Some(port) = frame.router_ingress
            && !self.zones_allow(
                Endpoint {
                    node: from.node,
                    port,
                },
                Some(from),
                frame.router_ingress_tagged || frame.vlan.is_some(),
                &frame,
            )
        {
            self.frame_drop(from, Drop::FirewallDenied);
            return;
        }
        let Ok(nat) = self.plan_nat_forward(from, &mut frame) else {
            self.frame_drop(from, Drop::NatUnavailable);
            return;
        };
        let logical = nat.map(|plan| plan.logical_for_inspection(&frame));
        if !self.acl_allows_with_view(
            from,
            netlab_topology::acl::Direction::Out,
            &frame,
            logical.as_ref(),
        ) {
            return;
        }
        let serial = self.serial_peers.get(&from).copied();
        let copper = self.neighbors.get(&from).copied();
        let fiber = self.fiber_peers.get(&from).copied();
        let Some(to) = serial
            .map(|(peer, _)| peer)
            .or_else(|| copper.map(|(peer, _, _)| peer))
            .or(fiber)
        else {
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
        if copper.is_some() {
            for port in [from, to] {
                if self.switch_attachment(port).is_none() {
                    self.frame_drop(port, Drop::AggregationBlocked);
                    return;
                }
            }
        }
        if frame.remaining == 0 {
            self.frame_drop(from, Drop::HopBudget);
            return;
        }
        if let Some((_, dce)) = serial {
            let Some(rate) = self.project.port_clock(dce, false) else {
                self.frame_drop(dce, Drop::SerialNeedsClock);
                return;
            };
            match wire::encode_serial(&frame) {
                Ok(bytes) => self.schedule_frame(
                    from,
                    to,
                    frame,
                    Transmission {
                        medium: DataMedium::Serial,
                        bytes,
                        rate_bps: u64::from(rate),
                        effects: LinkEffects::default(),
                        half_duplex: false,
                        nat,
                    },
                ),
                Err(error) => self.frame_drop(from, frame_drop_reason(error)),
            }
            return;
        }
        if fiber.is_some() {
            match wire::encode(&frame) {
                Ok(bytes) => {
                    let payload =
                        bytes.len() - wire::ethernet_header_len(frame.vlan) - wire::FCS_LEN;
                    if payload > 1500 {
                        self.frame_drop(from, Drop::MtuExceeded);
                        return;
                    }
                    self.schedule_frame(
                        from,
                        to,
                        frame,
                        Transmission {
                            medium: DataMedium::Ethernet,
                            bytes,
                            rate_bps: 1_000_000_000,
                            effects: LinkEffects::default(),
                            half_duplex: false,
                            nat,
                        },
                    );
                }
                Err(error) => self.frame_drop(from, frame_drop_reason(error)),
            }
            return;
        }
        let Some((_, wiring, effects)) = copper else {
            return;
        };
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
        let payload = bytes.len() - wire::ethernet_header_len(frame.vlan) - wire::FCS_LEN;
        for (port, settings) in [(from, tx), (to, rx)] {
            if payload > usize::from(settings.mtu) {
                self.frame_drop(port, Drop::MtuExceeded);
                return;
            }
        }
        self.schedule_frame(
            from,
            to,
            frame,
            Transmission {
                medium: DataMedium::Ethernet,
                bytes,
                rate_bps: link_timing::copper_rate(speed, effects),
                effects,
                half_duplex: duplex == Duplex::Half,
                nat,
            },
        );
    }

    fn schedule_frame(&mut self, from: Endpoint, to: Endpoint, frame: Frame, tx: Transmission) {
        let Transmission {
            medium,
            bytes,
            rate_bps,
            effects,
            half_duplex,
            nat,
        } = tx;
        let Some(headers) = medium.headers(&bytes) else {
            self.frame_drop(from, Drop::InvalidFrame);
            return;
        };
        // A scheduled frame reserves one egress slot and one receive slot.
        // Both reservations free at arrival, including on loss or FCS errors.
        // Transmission availability still follows serialization, not propagation.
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
        if half_duplex {
            available = available.max(self.tx_available.get(&to).copied().unwrap_or(now));
        }
        let serialization = link_timing::serialization(bytes.len(), rate_bps);
        let occupied_until = Tick(now.0.max(available.0) + serialization);
        let propagation = link_timing::propagation(effects);
        let Some(target) = self.devices.get(&to.node).copied() else {
            self.frame_drop(to, Drop::UnsupportedDevice);
            return;
        };
        match self.engine.apply(Command::Schedule {
            target,
            delay: Tick(occupied_until.0 - now.0 + propagation),
            tag: DELIVER_FRAME,
        }) {
            Ok(Applied::Timer(id)) => {
                let lost = link_timing::sample_loss(&mut self.loss_state, from, to, effects);
                if !lost {
                    if let Some(plan) = nat {
                        self.commit_nat_forward(from, now, plan);
                        self.record_nat_translation(from, plan.translation());
                        if let Some(path) = &mut self.dns_expected {
                            path.translated(plan.flow(), plan.translation().after);
                        }
                    } else if let Some(translation) = nat::reverse_observation(&frame) {
                        self.record_nat_translation(from, translation);
                    }
                    let logical = nat.map(|plan| plan.logical_for_inspection(&frame));
                    if let Probe::Tcp(flow) = &mut self.probe {
                        if let Some(original) = &logical {
                            flow.observe_translation(original, &frame);
                        } else if let Some(target) = frame.nat_original_target {
                            let mut original = frame.clone();
                            nat::set_target(&mut original, target);
                            flow.observe_translation(&original, &frame);
                        }
                    }
                    let logical = logical.as_ref().unwrap_or(&frame);
                    self.inspect_forwarded(from, logical, now);
                    self.zone_forwarded(from, logical, now);
                }
                self.tx_available.insert(from, occupied_until);
                if half_duplex {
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
                        lost,
                        medium,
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
        let ready = if exchange.routed_maintenance() {
            self.receive_routed_dhcp_maintenance(at, frame, &exchange)
        } else if let Some(path) = exchange.relay {
            match self.receive_relay_exchange(at, frame, &mut exchange, path) {
                dhcp_relay::Arrival::Ignore => false,
                dhcp_relay::Arrival::Forwarded => {
                    self.dhcp_exchange = Some(exchange);
                    return true;
                }
                dhcp_relay::Arrival::Deliver => true,
            }
        } else {
            let request = matches!(exchange.expected, Discover | Request | Renew | Release);
            let target = if request {
                exchange.receiver
            } else {
                self.source
            };
            at == target && dhcp_relay::exact(frame, &exchange.frame(exchange.expected))
        };
        if !ready {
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
                .offer_preferred(
                    client,
                    exchange.transaction,
                    now,
                    exchange.in_use,
                    match exchange.flow {
                        DhcpFlow::AcquirePreferred(address) => Some(address),
                        _ => None,
                    },
                )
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
                exchange.address = dhcp::read_tftp_server(&frame.data)
                    .zip(exchange.pending_ack)
                    .map(|(tftp_server, lease)| DhcpAddress {
                        lease,
                        prefix: exchange.pool.prefix(),
                        router: exchange.pool.gateway(),
                        dns: exchange.pool.dns(),
                        tftp_server,
                    });
                self.complete = exchange.address.is_some();
                Ok(None)
            }
        };
        match result {
            Ok(Some(next)) => {
                exchange.expected = next;
                if exchange.routed_maintenance() {
                    self.send_routed_dhcp(at, exchange.frame(next));
                } else if let Some(path) = exchange.relay {
                    self.next_relay_message(at, &mut exchange, path);
                } else {
                    self.emit(at, exchange.frame(next));
                }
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

    fn receive(&mut self, mut at: Endpoint, mut frame: Frame, headers: FrameHeaders) {
        self.log(Action::Received {
            at,
            protocol: frame.kind,
            headers,
        });
        if phone_switch::is_phone(&self.project, at) {
            let path = phone_switch::classify(&self.project, at, frame.to, frame.vlan);
            if let Some(port) = path.forward {
                self.emit(port, frame.clone());
            }
            if !path.local {
                return;
            }
            // Phone's internal NIC is always port 0, even for access traffic
            // received directly from its attached PC.
            at.port = 0;
            frame.vlan = None;
        }
        let profile = self.project.node(at.node).map(|node| node.profile);
        let rejected_vlan = match profile {
            Some(Profile::Router) => !self.router_accepts_vlan(at, frame.vlan),
            Some(Profile::Computer | Profile::Server) => frame.vlan.is_some(),
            _ => false,
        };
        if rejected_vlan {
            self.frame_drop(at, Drop::VlanFiltered);
            return;
        }
        if !self.acl_allows(at, netlab_topology::acl::Direction::In, &frame)
            || (frame.vlan.is_none()
                && (self.process_dhcp(at, &frame) || self.receive_relay_discover(at, &frame)))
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
            Some(Profile::Switch) => self.switch(at, frame, headers),
            Some(Profile::Hub | Profile::Repeater) => self.repeat_copper(at, frame),
            Some(Profile::Bridge) => self.bridge(at, frame),
            Some(Profile::Router) => self.route_input(at, frame, headers),
            Some(Profile::Computer | Profile::Server) => {
                if let Some(host) = self.hosts.get(&at).cloned() {
                    self.host(at, host, frame);
                }
            }
            _ => self.frame_drop(at, Drop::UnsupportedDevice),
        }
    }

    fn repeat_copper(&mut self, ingress: Endpoint, frame: Frame) {
        let Some(node) = self.project.node(ingress.node) else {
            return;
        };
        for (port, descriptor) in node.ports().iter() {
            let at = Endpoint {
                node: ingress.node,
                port,
            };
            if at != ingress
                && descriptor.medium == Medium::Copper
                && self.neighbors.contains_key(&at)
            {
                self.emit(at, frame.clone());
            }
        }
    }

    fn replace_control_project(&mut self, next: Project) -> Result<(), Error> {
        self.switching.replace_control(&self.project, &next)?;
        self.nat_tables.retain(|&node, _| {
            next.powered(node) == Some(true)
                && next.nat(node, false) == self.project.nat(node, false)
        });
        // Do not retain zone state across topology, route, address, policy,
        // port or power changes. Independent of session state for CBAC.
        if self.project.as_ref() != &next {
            self.zone_tcp = inspect::tcp::Table::default();
            self.zone_pending = firewall::Pending::default();
        }
        self.project = Cow::Owned(next);
        Ok(())
    }

    fn switch_links(&self) -> switching::Links<'_> {
        switching::Links {
            project: &self.project,
            copper: &self.neighbors,
            fiber: &self.fiber_peers,
        }
    }

    fn switch_attachment(&self, port: Endpoint) -> Option<aggregation::Attachment> {
        self.switching.attachment(self.switch_links(), port)
    }

    fn effective_vlan_registry(&self, node: NodeId) -> &VlanRegistry {
        self.switching.registry(&self.project, node)
    }

    fn switch_egress(&self, port: Endpoint, id: VlanId) -> Option<VlanTag> {
        self.switching.egress(&self.project, port, id)
    }

    fn emit_switched(&mut self, port: Endpoint, mut frame: Frame, tag: VlanTag) {
        frame.vlan = match tag {
            VlanTag::Untagged => None,
            VlanTag::Dot1q(id) => Some(id),
        };
        self.emit(port, frame);
    }

    fn switch(&mut self, at: Endpoint, frame: Frame, headers: FrameHeaders) {
        let links = switching::Links {
            project: &self.project,
            copper: &self.neighbors,
            fiber: &self.fiber_peers,
        };
        let admission = self.switching.admit(
            links,
            switching::Ingress {
                at,
                source: frame.from,
                tag: frame.vlan.map_or(VlanTag::Untagged, VlanTag::Dot1q),
                now: self.engine.snapshot().now,
                arp_sender: matches!(frame.kind, Protocol::ArpRequest | Protocol::ArpReply)
                    .then_some(frame.source),
                dhcp_server_reply: match frame.kind {
                    Protocol::Udp {
                        source,
                        destination,
                    } if source == DHCP_SERVER_PORT => {
                        destination == DHCP_CLIENT_PORT
                            || (destination == DHCP_SERVER_PORT && frame.data.first() == Some(&2))
                    }
                    _ => false,
                },
            },
        );
        if admission.learned {
            self.log(Action::Learned { at });
        }
        let (vlan, ingress) = match admission.result {
            Ok(value) => value,
            Err(reason) => {
                if let Some(reason) = reason {
                    self.frame_drop(at, reason)
                };
                return;
            }
        };
        if ingress == aggregation::Attachment::Port(at) {
            self.observe_switch_dhcp(at, vlan, &frame);
        }
        let interface = svi::InterfaceId {
            switch: at.node,
            vlan,
        };
        self.reply_to_switch_interface_arp(interface, ingress, &frame);
        if self.accept_switch_interface_frame(interface, at, &frame, headers) {
            return;
        }
        self.forward_switch_vlan(interface, Some(ingress), frame);
    }

    fn observe_switch_dhcp(
        &mut self,
        at: Endpoint,
        vlan: netlab_topology::vlan::Id,
        frame: &Frame,
    ) {
        use dhcp::Message::{Ack, Renew, Request};
        let Some(exchange) = self.dhcp_exchange.as_mut() else {
            return;
        };
        if frame.vlan.is_some() || !matches!(exchange.expected, Request | Renew | Ack) {
            return;
        }
        let Some(policy) = self
            .project
            .dhcp_snooping(at.node, false)
            .and_then(|policy| policy.vlan(vlan))
        else {
            return;
        };
        let directly_connected = self.neighbors.get(&at).map(|peer| peer.0);
        let trusted = policy.trusted.binary_search(&at.port).is_ok();
        let Some(expected) = dhcp_relay::client_switch_frame(exchange) else {
            return;
        };
        let trusted_peer = exchange
            .relay
            .map_or(exchange.receiver, |path| path.ingress);
        match exchange.expected {
            Request | Renew
                if !trusted
                    && directly_connected == Some(self.source)
                    && matches!(
                        self.project.switch_vlan(at.node, false).map_or_else(
                            netlab_topology::vlan::Port::default,
                            |config| config.port(at.port),
                        ),
                        netlab_topology::vlan::Port::Access { id } if id == vlan
                    )
                    && dhcp_relay::exact(frame, &expected) =>
            {
                exchange.client_ingress = Some((at, vlan));
            }
            Ack if trusted
                && directly_connected == Some(trusted_peer)
                && exchange
                    .client_ingress
                    .is_some_and(|(port, vid)| port.node == at.node && vid == vlan)
                && dhcp_relay::exact(frame, &expected) =>
            {
                exchange.trusted_ack = Some(at);
            }
            _ => {}
        }
    }

    fn forward_switch_vlan(
        &mut self,
        id: svi::InterfaceId,
        ingress: Option<aggregation::Attachment>,
        frame: Frame,
    ) {
        let links = switching::Links {
            project: &self.project,
            copper: &self.neighbors,
            fiber: &self.fiber_peers,
        };
        let egress = self.switching.forward(
            links,
            switching::Egress {
                id,
                ingress,
                source: frame.from,
                destination: frame.to,
                now: self.engine.snapshot().now,
            },
        );
        for (port, tag) in egress {
            self.emit_switched(port, frame.clone(), tag);
        }
    }

    fn logical_egress(
        &self,
        path: aggregation::Attachment,
        flow: aggregation::Flow,
    ) -> Option<(Endpoint, VlanTag)> {
        self.switching
            .logical_egress(self.switch_links(), path, flow)
    }

    fn host(&mut self, at: Endpoint, record: HostState, frame: Frame) {
        let address = record.host.address;
        if frame.target != address
            && !matches!(&self.probe, Probe::Tcp(flow) if flow.accepts_external(at, &frame))
        {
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
                    (routing::Lane::untagged(at), frame.source),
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
                if let (Probe::Echo(size), Some((sent, identity))) =
                    (&self.probe, self.echo_sent_at)
                    && wire::quote_matches_echo(
                        &frame.data,
                        address,
                        self.destination,
                        *size,
                        identity,
                    )
                {
                    self.expired_at =
                        Some((frame.source, Tick(self.engine.snapshot().now.0 - sent.0)));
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
            Protocol::Tcp(header) => self.receive_tcp(at, frame, header),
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
mod isolation_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn switch_frame(lab: &mut Lab<'_>, at: Endpoint, frame: Frame) {
        let headers = wire::headers(&wire::encode(&frame).unwrap()).unwrap();
        lab.switch(at, frame, headers);
    }

    #[test]
    fn port_security_admits_fixed_and_learned_hosts_but_isolates_a_rejected_station() {
        use netlab_topology::port_security::{Config, Port, Violation};
        let (mut project, [a, b]) = training_topology().unwrap();
        let access = project
            .links()
            .find_map(|(_, link)| {
                if link.ends[0] == a.port {
                    Some(link.ends[1])
                } else if link.ends[1] == a.port {
                    Some(link.ends[0])
                } else {
                    None
                }
            })
            .unwrap();
        let a_mac = Mac::for_node(a.port.node).unwrap().0;
        let b_mac = Mac::for_node(b.port.node).unwrap().0;
        let mut cfg = Config::default();
        for (maximum, fixed, dynamic) in [(1, vec![a_mac], false), (2, vec![b_mac], true)] {
            cfg.set_port(
                access.port,
                Some(Port::new(maximum, Violation::Restrict, fixed).unwrap()),
            );
            project
                .set_running_port_security(access.node, cfg.clone())
                .unwrap();
            let report = run_echo(&project, &[a, b], a.port, b.address).unwrap();
            assert!(report.rtt.is_some());
            assert_eq!(
                report
                    .port_security
                    .status(access)
                    .is_some_and(|s| s.learned.contains(&a_mac)),
                dynamic
            );
        }
        for mode in [Violation::Protect, Violation::Restrict, Violation::Shutdown] {
            cfg.set_port(access.port, Some(Port::new(1, mode, vec![b_mac]).unwrap()));
            project
                .set_running_port_security(access.node, cfg.clone())
                .unwrap();
            let report = run_echo(&project, &[a, b], a.port, b.address).unwrap();
            assert!(report.rtt.is_none());
            assert!(
                !report
                    .trace
                    .iter()
                    .any(|e| e.action == Action::Learned { at: access })
            );
            let status = report.port_security.status(access).unwrap();
            assert!(status.learned.is_empty());
            assert_eq!(status.disabled, mode == Violation::Shutdown);
            assert_eq!(status.violations == 0, mode == Violation::Protect);
            assert_eq!(
                report.trace.iter().any(|e| e.action
                    == Action::Dropped {
                        at: access,
                        reason: Drop::PortSecurityViolation,
                    }),
                mode != Violation::Protect
            );
            assert!(
                project
                    .port_security(access.node, false)
                    .unwrap()
                    .port(access.port)
                    .is_some()
            );
        }
    }

    #[test]
    fn protected_access_port_recovers_between_pdu_probes_without_editing_settings() {
        use netlab_topology::{
            Applied, Command, Position,
            port_security::{Config, Port, Violation},
        };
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
                panic!("expected virtual node");
            };
            node
        };
        let a = add(Profile::Computer, "Allowed station");
        let b = add(Profile::Computer, "Destination");
        let c = add(Profile::Computer, "Replacement station");
        let edge = add(Profile::Switch, "Access");
        let downstream = add(Profile::Switch, "Training");
        let end = |node, port| Endpoint { node, port };
        for (left, right) in [
            (end(a, 0), end(downstream, 0)),
            (end(c, 0), end(downstream, 1)),
            (end(downstream, 2), end(edge, 0)),
            (end(b, 0), end(edge, 1)),
        ] {
            project
                .apply(Command::Connect {
                    a: left,
                    b: right,
                    cable: None,
                })
                .unwrap();
        }
        let [a_ip, b_ip, c_ip] = [10, 20, 30].map(|n| Ipv4Addr::new(192, 0, 2, n));
        for (host, address) in [(a, a_ip), (b, b_ip), (c, c_ip)] {
            project
                .set_running_host_ipv4(
                    host,
                    Some(netlab_topology::HostIpv4::new(address, 24).unwrap()),
                )
                .unwrap();
        }
        let access = end(edge, 0);
        let mut cfg = Config::default();
        cfg.set_port(
            access.port,
            Some(Port::new(1, Violation::Shutdown, vec![Mac::for_node(a).unwrap().0]).unwrap()),
        );
        project.set_running_port_security(edge, cfg).unwrap();
        let original = project.clone();
        let mut first = start_project_echo(&project, c, b_ip).unwrap();
        assert!(first.next_probe(a, b_ip).is_none());
        assert!(!first.recover_access_port(&project, access));
        while first.step() {}
        assert!(first.view().port_security.status(access).unwrap().disabled);
        assert!(first.view().rtt.is_none());
        let mut second = first.next_probe(a, b_ip).unwrap().unwrap();
        while second.step() {}
        assert!(second.view().rtt.is_none());
        assert_eq!(
            second
                .view()
                .port_security
                .status(access)
                .unwrap()
                .violations,
            1
        );
        let mut changed = project.clone();
        changed.set_power(c, false).unwrap();
        assert!(!second.recover_access_port(&changed, access));
        assert!(second.recover_access_port(&project, access));
        assert!(!second.recover_access_port(&project, access));
        let mut third = second.next_probe(a, b_ip).unwrap().unwrap();
        while third.step() {}
        assert!(third.view().rtt.is_some());
        assert_eq!(
            third
                .view()
                .port_security
                .status(access)
                .unwrap()
                .violations,
            1
        );
        assert_eq!(project, original);
    }

    #[test]
    fn shutdown_blocks_egress_for_the_probe_without_editing_the_virtual_port() {
        use netlab_topology::port_security::{Config, Port, Violation};
        let (mut project, [a, b]) = training_topology().unwrap();
        let access = project
            .links()
            .find_map(|(_, l)| {
                if l.ends[0] == a.port {
                    Some(l.ends[1])
                } else if l.ends[1] == a.port {
                    Some(l.ends[0])
                } else {
                    None
                }
            })
            .unwrap();
        let mut cfg = Config::default();
        cfg.set_port(
            access.port,
            Some(
                Port::new(
                    1,
                    Violation::Shutdown,
                    vec![Mac::for_node(b.port.node).unwrap().0],
                )
                .unwrap(),
            ),
        );
        project.set_running_port_security(access.node, cfg).unwrap();
        let mut lab =
            empty_lab(Cow::Borrowed(&project), a.port, b.address, Probe::Echo(32)).unwrap();
        assert_eq!(
            lab.switch_egress(access, VlanId::DEFAULT),
            Some(VlanTag::Untagged)
        );
        let policy = project
            .port_security(access.node, false)
            .unwrap()
            .port(access.port)
            .unwrap();
        assert!(
            lab.switching
                .security
                .admit(access, policy, Mac::for_node(a.port.node).unwrap().0)
                == port_security::Decision::Violation
        );
        assert!(lab.switch_egress(access, VlanId::DEFAULT).is_none());
        let next = empty_lab(Cow::Borrowed(&project), a.port, b.address, Probe::Echo(32)).unwrap();
        assert_eq!(
            next.switch_egress(access, VlanId::DEFAULT),
            Some(VlanTag::Untagged)
        );
    }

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
        switch_frame(&mut lab, ports[0], shared.clone());
        switch_frame(&mut lab, ports[1], shared.clone());
        assert_eq!(
            lab.switching
                .learned
                .lookup((switch, VlanId::DEFAULT, shared.from), Tick(0)),
            Some(aggregation::Attachment::Port(ports[0]))
        );
        assert_eq!(
            lab.switching
                .learned
                .lookup((switch, two, shared.from), Tick(0)),
            Some(aggregation::Attachment::Port(ports[1]))
        );
        let mut tagged = shared;
        tagged.vlan = Some(two);
        switch_frame(&mut lab, ports[0], tagged);
        assert!(matches!(lab.trace.last().unwrap().action,
            Action::Dropped { at, reason: Drop::VlanFiltered } if at == ports[0]));
        assert_eq!(lab.switching.learned.len(), 2);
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
    fn virtual_switch_admits_only_dhcp_service_on_its_designated_access_port() {
        use netlab_topology::{
            dhcp_snooping::{Config, VlanPolicy},
            vlan,
        };
        let (mut project, source, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let switch = project
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        let server_port = Endpoint {
            node: switch,
            port: 2,
        };
        let pool = dhcp::Pool::new(Ipv4Addr::new(192, 168, 10, 2), 24, 8, None, None, &[]).unwrap();
        let vlan_10 = vlan::Id::new(10).unwrap();
        let mut vlans = vlan::SwitchConfig::default();
        vlans
            .registry_mut()
            .configure(vlan_10, "other".into())
            .unwrap();
        vlans.set_port(3, vlan::Port::Access { id: vlan_10 });
        project.set_running_switch_vlan(switch, vlans).unwrap();
        for (policy, allowed) in [
            (None, true),
            (Some((vlan_10, 3)), true),
            (Some((vlan::Id::DEFAULT, 2)), true),
            (Some((vlan::Id::DEFAULT, 0)), false),
        ] {
            project
                .set_running_dhcp_snooping(
                    switch,
                    policy.map(|(vlan, trusted)| {
                        Config::new(vec![VlanPolicy {
                            vlan,
                            trusted: vec![trusted],
                            check_arp: false,
                        }])
                        .unwrap()
                    }),
                )
                .unwrap();
            let mut service = DhcpSession::new(&project, server, pool.clone()).unwrap();
            let report = service.acquire(source, 32).unwrap();
            assert_eq!(report.address.is_some(), allowed);
            assert_eq!(
                service.switch_leases().count(),
                usize::from(policy == Some((vlan::Id::DEFAULT, 2)))
            );
            let rejected = report.trace.iter().any(|event| matches!(event.action,
                Action::Dropped { at, reason: Drop::DhcpUntrustedServerPort } if at == server_port
            ));
            assert_eq!(rejected, !allowed);
            if !allowed {
                assert!(!report.trace.iter().any(|event| matches!(event.action,
                    Action::Learned { at } if at == server_port
                )));
                assert!(report.trace.iter().any(|event| matches!(event.action,
                    Action::DhcpMessage { at, message: dhcp::Message::Discover } if at == server
                )));
            }
        }
    }

    #[test]
    fn switch_dhcp_observation_renews_releases_and_expires_on_virtual_clock() {
        use netlab_topology::{
            dhcp_snooping::{Config, VlanPolicy},
            vlan,
        };
        let (mut project, source, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let switch = project
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        // Keep real protocol session entry points available on the same
        // topology. The extra router is a passive participant on this LAN.
        let netlab_topology::Applied::NodeAdded(router) = project
            .apply(netlab_topology::Command::Add {
                profile: Profile::Router,
                name: "Dynamic route participant".into(),
                position: netlab_topology::Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        let routed = Endpoint {
            node: router,
            port: 0,
        };
        project
            .apply(netlab_topology::Command::Connect {
                a: routed,
                b: Endpoint {
                    node: switch,
                    port: 3,
                },
                cable: None,
            })
            .unwrap();
        project
            .set_running_interface_ipv4(
                routed,
                Some(HostIpv4::new(Ipv4Addr::new(192, 168, 10, 254), 24).unwrap()),
            )
            .unwrap();
        project
            .set_running_rip_config(
                router,
                netlab_topology::rip::Config::new(
                    vec![
                        netlab_topology::routing::Network::containing(
                            Ipv4Addr::new(192, 168, 10, 0),
                            24,
                        )
                        .unwrap(),
                    ],
                    vec![0],
                ),
            )
            .unwrap();
        project
            .set_running_ospf_interface(
                routed,
                netlab_topology::ospf::Version::V2,
                Some(netlab_topology::ospf::Interface {
                    area: 0,
                    cost: NonZeroU16::new(1).unwrap(),
                    mode: netlab_topology::ospf::Mode::Passive,
                }),
            )
            .unwrap();
        project
            .set_running_eigrp_interface(
                routed,
                Some(netlab_topology::eigrp::Interface {
                    asn: NonZeroU16::new(1).unwrap(),
                    mode: netlab_topology::eigrp::Mode::Passive,
                    bandwidth_kbps: std::num::NonZeroU32::new(100_000).unwrap(),
                    delay_tens_us: std::num::NonZeroU32::new(100).unwrap(),
                }),
            )
            .unwrap();
        let vlan = vlan::Id::DEFAULT;
        project
            .set_running_dhcp_snooping(
                switch,
                Some(
                    Config::new(vec![VlanPolicy {
                        vlan,
                        trusted: vec![2],
                        check_arp: true,
                    }])
                    .unwrap(),
                ),
            )
            .unwrap();
        let pool = dhcp::Pool::new(Ipv4Addr::new(192, 168, 10, 2), 24, 8, None, None, &[]).unwrap();
        let mut service = DhcpSession::new(&project, server, pool).unwrap();
        assert_eq!(service.switch_leases().count(), 0);
        let initial = service.acquire(source, 32).unwrap().address.unwrap().lease;
        assert_eq!(
            service.switch_leases().collect::<Vec<_>>(),
            [SwitchDhcpLease {
                vlan,
                client_port: Endpoint {
                    node: switch,
                    port: 0
                },
                server_port: Endpoint {
                    node: switch,
                    port: 2
                },
                client: dhcp::ClientId(Mac::for_node(source.node).unwrap().0),
                lease: initial,
            }]
        );
        service
            .advance(Tick(service.time().0 + TICKS_PER_SECOND))
            .unwrap();
        let server_ip = service.server;
        let rip = rip::Session::new(&project).unwrap();
        let ospf = ospf::Session::new(&project, netlab_topology::ospf::Version::V2).unwrap();
        let eigrp = eigrp::Session::new(&project).unwrap();
        assert!(
            rip.echo_with_dhcp(source.node, server_ip, Some(&service))
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(
            ospf.echo_v4_with_sources(source.node, server_ip, Some(&rip), Some(&service))
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(
            eigrp
                .echo_with_sources(
                    source.node,
                    server_ip,
                    eigrp::ProbeSources {
                        rip: Some(&rip),
                        ospf: Some(&ospf),
                        dhcp: Some(&service)
                    }
                )
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(
            service
                .trace_route(source, server_ip, NonZeroU16::new(2).unwrap())
                .unwrap()
                .iter()
                .any(|hop| matches!(hop.outcome, TraceOutcome::Reached { .. }))
        );
        let echo = service.echo(source, server_ip).unwrap();
        assert!(echo.rtt.is_some(), "{:?}", echo.trace);
        let mut echo = service.start_echo(source, server_ip).unwrap();
        while echo.step() {}
        assert!(echo.0.rtt.is_some());
        let renewed = service.renew(source, 33).unwrap().address.unwrap().lease;
        assert!(renewed.expires > initial.expires);
        assert_eq!(
            service
                .switch_leases()
                .map(|row| row.lease)
                .collect::<Vec<_>>(),
            [renewed]
        );
        service.advance(initial.expires).unwrap();
        assert_eq!(service.switch_leases().count(), 1);
        assert!(service.release(source, 34).unwrap().released);
        assert_eq!(service.switch_leases().count(), 0);
        let again = service.acquire(source, 35).unwrap().address.unwrap().lease;
        service.advance(Tick(again.expires.0 - 1)).unwrap();
        assert_eq!(service.switch_leases().count(), 1);
        let stale_during_transit = service.echo(source, server_ip).unwrap();
        assert!(stale_during_transit.rtt.is_none());
        assert!(stale_during_transit.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DhcpArpBindingMismatch,
                ..
            }
        )));
        // All ICMP entry points must respect the same genuinely observed
        // binding, including expiry while the first ARP frame is in flight.
        let hops = service
            .trace_route(source, server_ip, NonZeroU16::new(2).unwrap())
            .unwrap();
        assert!(
            hops.iter()
                .all(|hop| matches!(hop.outcome, TraceOutcome::NoResponse))
        );
        let routed = rip
            .echo_with_dhcp(source.node, server_ip, Some(&service))
            .unwrap();
        assert!(routed.rtt.is_none());
        assert!(routed.trace.iter().any(|entry| matches!(
            entry.action,
            Action::Dropped {
                reason: Drop::DhcpArpBindingMismatch,
                ..
            }
        )));
        let routed = ospf
            .echo_v4_with_sources(source.node, server_ip, Some(&rip), Some(&service))
            .unwrap();
        assert!(routed.rtt.is_none());
        let routed = eigrp
            .echo_with_sources(
                source.node,
                server_ip,
                eigrp::ProbeSources {
                    rip: Some(&rip),
                    ospf: Some(&ospf),
                    dhcp: Some(&service),
                },
            )
            .unwrap();
        assert!(routed.rtt.is_none());
        service.advance(again.expires).unwrap();
        assert_eq!(service.switch_leases().count(), 0);
        assert_eq!(service.address(source), None);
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
            assert_eq!(result.tftp_server, None);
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
    fn configured_dhcp_reservation_is_observed_on_virtual_packets_only_for_its_owner() {
        let (mut project, owner, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let other = Endpoint {
            node: project
                .nodes()
                .find(|&(id, node)| id != owner.node && node.profile == Profile::Computer)
                .unwrap()
                .0,
            port: 0,
        };
        let ip = |last| Ipv4Addr::new(192, 168, 10, last);
        let pool = dhcp::Pool::new(ip(10), 24, 2, None, None, &[])
            .unwrap()
            .with_reservations(&[netlab_topology::DhcpReservation {
                client_mac: Mac::for_node(owner.node).unwrap().0,
                address: ip(10),
            }])
            .unwrap();
        for host in [owner, other] {
            project.set_running_dhcp_client(host.node, true).unwrap();
        }
        project.set_running_dhcp_pool(server, Some(pool)).unwrap();
        let mut session = DhcpSession::configured(&project, server).unwrap();
        let dora = |report: &DhcpReport, client, address| {
            assert_eq!(report.address.unwrap().lease.address, address);
            let observations: Vec<_> = report
                .trace
                .iter()
                .filter_map(|entry| match entry.action {
                    Action::DhcpMessage { at, message } => Some((at, message)),
                    _ => None,
                })
                .collect();
            assert_eq!(
                observations,
                [
                    (server, dhcp::Message::Discover),
                    (client, dhcp::Message::Offer),
                    (server, dhcp::Message::Request),
                    (client, dhcp::Message::Ack),
                ]
            );
        };
        dora(&session.acquire(other, 1).unwrap(), other, ip(11));
        dora(&session.acquire(owner, 2).unwrap(), owner, ip(10));
        let before = session.address(owner).unwrap().lease;
        let renewed = session.renew(owner, 3).unwrap();
        assert_eq!(renewed.address.unwrap().lease.address, ip(10));
        assert!(renewed.address.unwrap().lease.expires > before.expires);
        assert!(session.release(owner, 4).unwrap().released);
        assert!(session.address(owner).is_none());
        dora(&session.acquire(owner, 5).unwrap(), owner, ip(10));
        assert_eq!(session.address(other).unwrap().lease.address, ip(11));
        assert!(project.host_ipv4(owner.node, false).is_none());

        // Conflict known from the offline topology: don't offer another slot.
        let mut taken = project.clone();
        taken.set_running_dhcp_client(other.node, false).unwrap();
        taken
            .set_running_host_ipv4(other.node, Some(HostIpv4::new(ip(10), 24).unwrap()))
            .unwrap();
        let report = DhcpSession::configured(&taken, server)
            .unwrap()
            .acquire(owner, 8)
            .unwrap();
        assert!(report.address.is_none());
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::DhcpMessage { at, message: dhcp::Message::Discover } if at == server)));
        assert!(!report.trace.iter().any(|entry| matches!(
            entry.action,
            Action::DhcpMessage {
                message: dhcp::Message::Offer,
                ..
            }
        )));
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
        let switch = project
            .nodes()
            .find_map(|(id, node)| (node.profile == Profile::Switch).then_some(id))
            .unwrap();
        let policy = netlab_topology::dhcp_snooping::Config::new(vec![
            netlab_topology::dhcp_snooping::VlanPolicy {
                vlan: VlanId::DEFAULT,
                trusted: vec![2],
                check_arp: true,
            },
        ])
        .unwrap();
        project
            .set_running_dhcp_snooping(switch, Some(policy))
            .unwrap();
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
    fn service_projection_retains_dai_lease_expiry() {
        use netlab_topology::http::{Config, Path};
        let (mut project, client, server) = discovery_fixture(Profile::Server);
        configure_dhcp_server(&mut project, server, Profile::Server);
        let ip = Ipv4Addr::new(192, 168, 10, 2);
        let switch = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Switch)
            .unwrap()
            .0;
        project
            .set_running_dhcp_snooping(
                switch,
                Some(
                    netlab_topology::dhcp_snooping::Config::new(vec![
                        netlab_topology::dhcp_snooping::VlanPolicy {
                            vlan: VlanId::DEFAULT,
                            trusted: vec![2],
                            check_arp: true,
                        },
                    ])
                    .unwrap(),
                ),
            )
            .unwrap();
        let name = dns::Name::parse("lab.test").unwrap();
        let mut zone = dns::Zone::default();
        assert!(zone.put(
            name.clone(),
            dns::Record {
                address: ip,
                ttl: 30
            }
        ));
        project
            .set_running_dns_config(
                server.node,
                Some(netlab_topology::DnsConfig {
                    enabled: true,
                    zone,
                }),
            )
            .unwrap();
        let mut site = Config {
            enabled: true,
            ..Config::default()
        };
        site.files
            .put(Path::parse("/index.html").unwrap(), "<h1>DAI</h1>".into())
            .unwrap();
        project
            .set_running_http_config(server.node, Some(site))
            .unwrap();
        let pool =
            dhcp::Pool::new(Ipv4Addr::new(192, 168, 10, 10), 24, 2, None, Some(ip), &[]).unwrap();
        let mut session = DhcpSession::new(&project, server, pool).unwrap();
        let lease = session.acquire(client, 1).unwrap().address.unwrap();
        let url = http::Url::parse("lab.test").unwrap();
        assert_eq!(session.browse(client, &url).result.unwrap().status, 200);
        let valid = session.project_for_probes(&project);
        assert_eq!(
            http::browse_with_resolver(&valid, client, &url, Some(ip))
                .result
                .unwrap()
                .status,
            200
        );
        // A genuine static neighbour remains usable. Moving the bound client
        // or taking its IP from a different MAC must fail at switch ingress.
        let neighbour = Endpoint {
            node: valid
                .nodes()
                .find(|(node, device)| *node != client.node && device.profile == Profile::Computer)
                .unwrap()
                .0,
            port: 0,
        };
        let direct = http::Url::parse("192.168.10.2").unwrap();
        let mut spoof = valid.clone();
        spoof
            .set_running_host_ipv4(
                neighbour.node,
                Some(HostIpv4::new(Ipv4Addr::new(192, 168, 10, 50), 24).unwrap()),
            )
            .unwrap();
        assert_eq!(
            http::browse(&spoof, neighbour, &direct)
                .result
                .unwrap()
                .status,
            200
        );
        spoof.set_running_host_ipv4(client.node, None).unwrap();
        spoof
            .set_running_host_ipv4(neighbour.node, valid.host_ipv4(client.node, false))
            .unwrap();
        let mut moved = valid.clone();
        let cable = moved.link_at(client).unwrap().0;
        moved
            .apply(netlab_topology::Command::Disconnect(cable))
            .unwrap();
        moved
            .apply(netlab_topology::Command::Connect {
                a: client,
                b: Endpoint {
                    node: switch,
                    port: 3,
                },
                cable: None,
            })
            .unwrap();
        for (snapshot, source) in [(&spoof, neighbour), (&moved, client)] {
            let denied = http::browse(snapshot, source, &direct);
            assert!(denied.result.is_err());
            assert!(denied.tcp.unwrap().trace.iter().any(|row| matches!(
                row.action,
                Action::Dropped {
                    reason: Drop::DhcpArpBindingMismatch,
                    ..
                }
            )));
        }
        session.advance(Tick(lease.lease.expires.0 - 1)).unwrap();
        assert!(session.address(client).is_some());
        let live = session.browse(client, &url);
        assert!(
            live.result.is_err(),
            "live bound path must reject: {live:?}"
        );
        assert!(
            live.dns
                .as_ref()
                .is_some_and(|report| report.query.trace.iter().any(|row| matches!(
                    row.action,
                    Action::Dropped {
                        reason: Drop::DhcpArpBindingMismatch,
                        ..
                    }
                )))
        );
        let projected = session.project_for_probes(&project);
        assert_eq!(
            projected.host_ipv4(client.node, false).unwrap().address(),
            lease.lease.address
        );
        // Matches desktop's service_project + browse_with_resolver dispatch.
        let visit = http::browse_with_resolver(&projected, client, &url, Some(ip));
        assert!(
            visit.result.is_err(),
            "projected service path should preserve DAI failure; it returned {:?}",
            visit.result
        );
        assert_eq!(visit.dns, live.dns);
        let tcp = http::browse(&projected, client, &direct);
        assert!(tcp.result.is_err());
        assert!(tcp.tcp.unwrap().trace.iter().any(|row| matches!(
            row.action,
            Action::Dropped {
                reason: Drop::DhcpArpBindingMismatch,
                ..
            }
        )));
        session.advance(lease.lease.expires).unwrap();
        let expired = session.project_for_probes(&project);
        assert!(expired.host_ipv4(client.node, false).is_none());
        assert!(expired.probe_arp().is_empty());
        assert!(http::browse(&expired, client, &direct).result.is_err());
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
                    tftp_server: None,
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
        let pool = dhcp::Pool::new(ip, 24, 1, None, None, &[])
            .unwrap()
            .with_tftp_server(Some(server_ip))
            .unwrap();
        let mut service = DhcpSession::new(&project, server, pool).unwrap();
        let initial = service.acquire(first, 1).unwrap().address.unwrap();
        let after = service.renew(first, 2).unwrap();
        let renewed = after.address.unwrap();
        assert_eq!(initial.tftp_server, Some(server_ip));
        assert_eq!(renewed.tftp_server, Some(server_ip));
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
                && headers.macs().is_some_and(|(_, dst)| dst == Mac::for_node(server.node).unwrap().0)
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
    fn named_switch_forwards_on_high_ports_with_model_specific_negotiation() {
        use netlab_topology::{
            Applied as Changed, Command as Edit, CopperSettings, Duplex, EquipmentModel, Position,
        };
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let old = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Switch)
            .unwrap()
            .0;
        project.apply(Edit::Remove(old)).unwrap();
        let Changed::NodeAdded(node) = project
            .apply(Edit::AddModel {
                model: EquipmentModel::Switch2960,
                name: "Access".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("no switch")
        };
        let access = Endpoint { node, port: 23 };
        let uplink = Endpoint { node, port: 25 };
        for (port, switch) in [(a.port, access), (b.port, uplink)] {
            project
                .apply(Edit::Connect {
                    a: port,
                    b: switch,
                    cable: None,
                })
                .unwrap();
        }
        assert_eq!(
            project.negotiate_copper(a.port, access, CopperWiring::Auto),
            Some(Ok((100, Duplex::Full)))
        );
        assert_eq!(
            project.negotiate_copper(b.port, uplink, CopperWiring::Auto),
            Some(Ok((1000, Duplex::Full)))
        );
        assert_eq!(
            run_echo_with_size(&project, &hosts, a.port, b.address, 1472)
                .unwrap()
                .rtt,
            Some(Tick(6))
        );
        project
            .set_running_copper(
                a.port,
                CopperSettings {
                    speed_mbps: 1000,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            project.negotiate_copper(a.port, access, CopperWiring::Auto),
            Some(Err(netlab_topology::LinkState::SpeedMismatch))
        );
        assert!(
            run_echo(&project, &hosts, a.port, b.address)
                .unwrap()
                .rtt
                .is_none()
        );
    }

    #[test]
    fn copper_effects_change_virtual_rtt_and_report_delivery_loss() {
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let (link, peer) = project
            .links()
            .find_map(|(id, link)| {
                if !link.ends.contains(&a.port) {
                    return None;
                }
                Some((
                    id,
                    link.ends.into_iter().find(|&port| port != a.port).unwrap(),
                ))
            })
            .unwrap();
        let run = |project: &Project| {
            run_echo_with_size(project, &hosts, a.port, b.address, 1472).unwrap()
        };
        let change = |project: &mut Project, effects| {
            project
                .apply(netlab_topology::Command::SetLinkEffects { link, effects })
                .unwrap();
        };
        assert_eq!(run(&project).rtt, Some(Tick(4)));
        change(
            &mut project,
            LinkEffects {
                delay_ms: 2,
                ..Default::default()
            },
        );
        assert_eq!(run(&project).rtt, Some(Tick(44)));
        change(
            &mut project,
            LinkEffects {
                delay_ms: 2,
                rate_kbps: Some(1_000),
                ..Default::default()
            },
        );
        assert_eq!(run(&project).rtt, Some(Tick(286)));

        change(
            &mut project,
            LinkEffects {
                loss_per_mille: 1_000,
                seed: 42,
                ..Default::default()
            },
        );
        let result = run(&project);
        assert!(result.rtt.is_none());
        assert_eq!(result.ports[&peer].frames_received, 0);
        assert_eq!(result.ports[&peer].frame_drops, 3);
        assert!(
            matches!(result.trace[1].action, Action::Dropped { at, reason: Drop::LinkLoss } if at == peer)
        );
        assert_eq!(result.trace[1].time, Tick(1));
    }

    #[test]
    fn partial_copper_loss_is_reproducible_in_both_directions() {
        let (mut project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let (link, peer) = project
            .links()
            .find_map(|(id, link)| {
                if !link.ends.contains(&a.port) {
                    return None;
                }
                Some((
                    id,
                    link.ends.into_iter().find(|&port| port != a.port).unwrap(),
                ))
            })
            .unwrap();
        let settings = LinkEffects {
            loss_per_mille: 500,
            seed: 42,
            ..Default::default()
        };
        project
            .apply(netlab_topology::Command::SetLinkEffects {
                link,
                effects: settings,
            })
            .unwrap();
        let collect = |seed| {
            let mut project = project.clone();
            let effects = LinkEffects { seed, ..settings };
            project
                .apply(netlab_topology::Command::SetLinkEffects { link, effects })
                .unwrap();
            let mut lab =
                empty_lab(Cow::Borrowed(&project), a.port, b.address, Probe::Echo(32)).unwrap();
            // The test uses valid synthetic layer-two frames. They remain
            // in the bounded queue until virtual time advances.
            let frame = Frame::new(
                Mac::BROADCAST,
                Mac::BROADCAST,
                a.address,
                b.address,
                Protocol::ArpRequest,
            );
            for _ in 0..MAX_PENDING_TX + 1 {
                lab.emit(a.port, frame.clone());
                lab.emit(peer, frame.clone());
            }
            assert_eq!(lab.tx_pending[&a.port], MAX_PENDING_TX);
            assert_eq!(lab.tx_pending[&peer], MAX_PENDING_TX);
            assert_eq!(lab.pending.len(), usize::from(MAX_PENDING_TX) * 2);
            let sequence = |dir| {
                lab.pending
                    .values()
                    .filter(|d| d.from == dir)
                    .map(|d| d.lost)
                    .collect::<Vec<_>>()
            };
            (sequence(a.port), sequence(peer))
        };
        let baseline = collect(42);
        assert_eq!(collect(42), baseline);
        assert_ne!(collect(43), baseline);
        assert_ne!(baseline.0, baseline.1);
        for sequence in [&baseline.0, &baseline.1] {
            assert!(sequence.iter().any(|&lost| lost));
            assert!(sequence.iter().any(|&lost| !lost));
        }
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
        assert_eq!(entry.fresh(Tick(604), ARP_LIFETIME), Some(42));
        assert_eq!(entry.fresh(Tick(605), ARP_LIFETIME), None);
    }

    #[test]
    fn trace_quota_counts_omitted_events_without_changing_probe_result() {
        let (project, hosts) = training_topology().unwrap();
        let [a, b] = hosts;
        let fresh = || {
            start_probe(
                Cow::Borrowed(&project),
                &hosts,
                a.port,
                b.address,
                Probe::Echo(32),
            )
            .unwrap()
        };
        let mut baseline = fresh();
        let startup_entries = baseline.trace.len();
        while baseline.step() {}
        assert!(baseline.rtt.is_some());
        assert_eq!(baseline.trace_omitted, 0);
        let unrecorded_after_full = baseline.trace.len() - startup_entries;

        let mut full = fresh();
        while full.trace.len() < MAX_TRACE {
            full.log(Action::Learned { at: a.port });
        }
        let capacity = full.trace.capacity();
        let last = *full.trace.last().unwrap();
        let mut session = full;
        let entry = Action::Learned { at: b.port };
        for _ in 0..3 {
            session.log(entry);
        }
        while session.step() {}
        assert_eq!(session.trace.len(), MAX_TRACE);
        assert_eq!(session.trace.capacity(), capacity);
        assert_eq!(session.trace.last(), Some(&last));
        assert_eq!(session.trace_omitted, unrecorded_after_full + 3);
        assert_eq!(session.rtt, baseline.rtt);
        assert_eq!(session.counters, baseline.counters);
        let report = finish_probe(session).echo;
        assert!(report.trace_truncated);
        assert_eq!(report.view().trace_omitted, unrecorded_after_full + 3);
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
        lab.emit(a.port, packet.clone());
        assert_eq!(lab.pending.len(), usize::from(MAX_PENDING_TX));
        assert_eq!(
            lab.counters[&a.port].frames_sent,
            u32::from(MAX_PENDING_TX) + 1
        );

        while lab.trace.len() < MAX_TRACE {
            lab.log(Action::Learned { at: a.port });
        }
        let already_dropped = lab.counters[&a.port].frame_drops;
        for _ in 0..3 {
            lab.emit(a.port, packet.clone());
        }
        assert_eq!(lab.trace.len(), MAX_TRACE);
        assert_eq!(lab.trace_omitted, 3);
        assert_eq!(lab.counters[&a.port].frame_drops, already_dropped + 3);
        assert_eq!(lab.pending.len(), usize::from(MAX_PENDING_TX));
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
        switch_frame(&mut lab, ingress, frame.clone());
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
        lab.switching.learned.learn(
            (ingress.node, VlanId::DEFAULT, wrong_mac),
            aggregation::Attachment::Port(ingress),
            Tick(0),
        );
        lab.trace.clear();
        switch_frame(&mut lab, ingress, frame);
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
        assert!(lab.switching.learned.is_empty());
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
        let duplicate = [hosts[0], hosts[0]];
        assert_eq!(
            run_echo(&project, &duplicate, hosts[0].port, destination),
            Err(Error::DuplicateHost)
        );
        hosts[1].prefix = 33;
        assert_eq!(
            run_echo(&project, &hosts, hosts[0].port, destination),
            Err(Error::InvalidHost)
        );
    }
}
