//! An offline command interpreter. It only reads or changes a virtual project.
use crate::settings::SettingEditor as _;
use netlab_topology::vlan::Id as VlanId;
use netlab_topology::{Endpoint, HostIpv4, NodeId, Profile, Project};
use std::{fmt::Write as _, net::Ipv4Addr};

const MAX_LINE: usize = 512;
const MAX_TOKENS: usize = 12;

/// Read-only facts captured from the current offline simulation.
#[derive(Clone, Copy)]
pub struct SecurityView<'a> {
    pub acl_hits: &'a netlab_packet_core::observations::AclHits,
    pub sessions: &'a [netlab_packet_core::observations::InspectionSession],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    User,
    Privileged,
    Global,
    Interface(u16),
    Subinterface(netlab_topology::subinterface::Id),
    SwitchInterface(VlanId),
    Dhcp,
    Rip,
    OspfProcess(u32),
    EigrpProcess(std::num::NonZeroU16),
    Vlan(VlanId),
    Acl,
    Telephony,
    EphoneDn(u16),
    DialPeer(u16),
    Line(netlab_topology::management::LineKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    InputTooLong,
    TooManyTokens,
    InvalidCharacter,
    UnknownCommand,
    AmbiguousCommand,
    IncompleteCommand,
    UnexpectedArgument,
    InvalidHostname,
    InvalidVlan,
    InvalidAcl,
    InvalidInspection,
    InvalidIpv4,
    InvalidMask,
    UnsupportedInterface,
    InvalidInterface,
    DeviceNotSupported,
    DeviceUnpowered,
    ConfigurationRejected,
    InvalidPoolName,
    MissingDhcpNetwork,
    MissingSwitchInterfaceAddress,
    InvalidDhcpPool,
    InvalidDhcpExclusion,
    InvalidDhcpReservation,
    StaleDhcpDraft,
    DhcpRuntimeUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    /// One-based UTF-8 byte column.
    pub column: usize,
}

impl Error {
    const fn new(kind: ErrorKind, column: usize) -> Self {
        Self { kind, column }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub output: String,
}

/// Read-only state provided by the owning virtual runtime, not project configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhcpBinding {
    pub address: Ipv4Addr,
    pub client_mac: [u8; 6],
    pub expires_at_tick: u64,
}

/// A virtual RIP candidate supplied by the owning application's live runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RipRoute {
    pub destination: netlab_topology::routing::Network,
    pub next_hop: Ipv4Addr,
    pub port: u16,
    pub metric: u8,
}

/// Live state of the offline IPv6 routing clock.
#[derive(Clone, Copy, Default)]
pub enum RipngView<'a> {
    #[default]
    Idle,
    Advancing,
    Ready(&'a netlab_packet_core::ipv6::RipngSession),
}

/// Live state of one independent virtual OSPF instance.
#[derive(Clone, Copy, Default)]
pub enum OspfView<'a> {
    #[default]
    Idle,
    Advancing,
    Ready(&'a netlab_packet_core::ospf::Session),
}

/// Live state of the offline IPv4 EIGRP clock.
#[derive(Clone, Copy, Default)]
pub enum EigrpView<'a> {
    #[default]
    Idle,
    Advancing,
    Ready(&'a netlab_packet_core::eigrp::Session),
}

#[derive(Clone, Copy, Default)]
pub struct RuntimeView<'a> {
    pub bindings: Option<&'a [DhcpBinding]>,
    pub rip: Option<&'a [RipRoute]>,
    pub ripng: RipngView<'a>,
    pub ospfv2: OspfView<'a>,
    pub ospfv3: OspfView<'a>,
    pub eigrp: EigrpView<'a>,
    pub security: Option<SecurityView<'a>>,
    /// Runtime DHCP addresses, overlaid on a disposable project snapshot.
    pub diagnostics_project: Option<&'a Project>,
    pub diagnostics_rip: Option<&'a netlab_packet_core::rip::Session>,
    pub packet_trace: Option<&'a [netlab_packet_core::Entry]>,
}

#[derive(Clone, Debug, Default)]
pub struct Session {
    mode: Mode,
    dhcp: Option<dhcp::Draft>,
    acl: Option<(NodeId, String)>,
    dot1q: Option<(NodeId, netlab_topology::subinterface::Id)>,
    diagnostic_trace: Vec<netlab_packet_core::Entry>,
    interface_range: Vec<u16>,
    nat_draft: Option<(NodeId, nat_cli::Draft)>,
    auth_pending: Option<management_cli::Pending>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Management(management_cli::Operation),
    Enable,
    Disable,
    Configure,
    Interface,
    InterfaceRange,
    Hostname,
    Description(bool),
    Shutdown,
    EnablePort,
    ShowInterfaces,
    ShowInterfaceStatus,
    ShowInterfaceSwitchport,
    ShowInterfaceCounters,
    ShowControllers,
    ShowVersion,
    ShowRunningInterface,
    Speed(bool),
    Duplex(bool),
    Mtu(bool),
    Mdix(bool),
    ClockRate(bool),
    Ping,
    PingV6,
    Traceroute,
    TracerouteV6,
    ShowIpBrief,
    ShowIpv6Routes,
    Ipv6Address,
    ClearIpv6Address,
    Ipv6Route(bool),
    Ipv6Routing,
    StandbyIp(bool),
    ShowStandby,
    NatRole(netlab_topology::nat::Side, bool),
    NatStatic(bool),
    NatPool,
    NatPoolApply,
    NatDynamicPool,
    NatDynamicPat,
    NatDynamicClear,
    ShowNatTranslations,
    ShowNatStatistics,
    ShowIpv6Brief,
    ShowArp,
    ShowMacTable,
    ShowProtocols,
    OspfProcess,
    EigrpProcess,
    ProcessNetwork(bool),
    ProcessPassive(bool),
    ShowNeighbors(DiscoveryProtocol),
    AddRoute,
    RemoveRoute,
    ShowRoutes,
    ShowVlan,
    ShowTree,
    DiscoveryShow(DiscoveryProtocol),
    DiscoveryGlobal(DiscoveryProtocol, bool),
    DiscoveryCdpPort(bool),
    DiscoveryLldpTx(bool),
    DiscoveryLldpRx(bool),
    PortSecurityShow,
    PortSecurityEnable(bool),
    PortSecurityMaximum,
    PortSecurityMode,
    PortSecurityAddress(bool),
    ShowBundles,
    JoinBundle,
    LeaveBundle,
    TreeMode,
    TreeDisable,
    TreePriority,
    TreeDefaultPriority,
    TreeCost,
    TreeDefaultCost,
    ShowTrunk,
    VtpDomain,
    VtpClear,
    VtpMode(netlab_topology::vtp::Mode),
    VtpStatus,
    VtpVlans,
    CreateVlan,
    DeleteVlan,
    VlanName,
    SwitchAccess,
    SwitchTrunk,
    SwitchDynamic(netlab_topology::dtp::Mode),
    SwitchNegotiate(bool),
    SwitchAccessId,
    SwitchVoice(bool),
    SwitchNativeId,
    SwitchAllowSet,
    SwitchAllowAdd,
    SwitchAllowRemove,
    SwitchAllowAll,
    SwitchAllowNone,
    Address,
    ClearAddress,
    Dot1q,
    RemoveSubinterface,
    EnterSwitchInterface,
    RemoveSwitchInterface,
    Save,
    Reload,
    ShowRunning,
    ShowStartup,
    DhcpExclude,
    DhcpUnexclude,
    DhcpEnter,
    DhcpRemove,
    DhcpNetwork,
    DhcpRouter,
    DhcpDns,
    DhcpTftp,
    Cme(cme::Operation),
    DhcpReservation,
    DhcpUnreserve,
    ShowDhcpPools,
    ShowDhcpBindings,
    DhcpAbort,
    AclStandard,
    AclExtended,
    AclDelete,
    AclNumbered,
    AclDeleteNumbered,
    AclApply,
    AclUnapply,
    AclPermit,
    AclDeny,
    AclRemoveRule,
    AclShow,
    InspectSet,
    InspectRemove,
    InspectBind,
    InspectUnbind,
    InspectShow,
    InspectSessions,
    RipEnter,
    RipRemove,
    RipVersion,
    RipClassless,
    RipNetwork,
    RipUnnetwork,
    RipPassive,
    RipUnpassive,
    RipngMode(Option<netlab_topology::ripng::Mode>),
    RipngShow,
    DhcpRelay(bool),
    DhcpHelperRemove,
    ShowDhcpRelay,
    Ospf(ospf::Version, Option<ospf::Mode>),
    OspfShow(ospf::Version, ospf::Table),
    Eigrp(Option<eigrp::Mode>),
    EigrpShow(eigrp::Table),
    Exit,
    End,
}

#[derive(Clone, Copy)]
struct Spec {
    words: &'static [&'static str],
    op: Op,
    args: usize,
    modes: u16,
}

const U: u16 = 0b0001;
const P: u16 = 0b0010;
const G: u16 = 0b0100;
const I: u16 = 0b1000;
const D: u16 = 0b10000;
const R: u16 = 0b100000;

impl Spec {
    fn available(self, mode: Mode, profile: Profile) -> bool {
        self.modes & mode.flag() != 0
            && (!self.op.router_only() || profile == Profile::Router)
            && (!matches!(
                self.op,
                Op::EnterSwitchInterface
                    | Op::RemoveSwitchInterface
                    | Op::ShowMacTable
                    | Op::ShowInterfaceSwitchport
            ) || profile == Profile::Switch)
            && (!(self.op.is_vlan()
                || self.op.is_vtp()
                || self.op.is_tree()
                || self.op.is_bundle()
                || self.op.is_port_security())
                || profile == Profile::Switch)
    }

    fn max_args(self) -> usize {
        match self.op {
            Op::Management(operation) => operation.max_args(self.args),
            Op::Address => 2,
            Op::Description(true) => MAX_TOKENS - 1,
            Op::AclPermit | Op::AclDeny => 9,
            Op::AclShow => 1,
            Op::AclNumbered => 11,
            Op::InspectRemove => 2,
            Op::ShowInterfaceCounters
            | Op::ShowControllers
            | Op::ShowInterfaceSwitchport
            | Op::ShowRoutes
            | Op::ClearIpv6Address => 1,
            Op::ShowInterfaces => 2,
            Op::Ping | Op::PingV6 => 7,
            Op::Traceroute | Op::TracerouteV6 => 5,
            Op::Ipv6Route(_) => 3,
            Op::ProcessNetwork(_) => 4,
            Op::StandbyIp(_) => 3,
            Op::NatPoolApply => 4,
            Op::InterfaceRange => 3,
            Op::DhcpExclude | Op::DhcpUnexclude => self.args + 1,
            _ => self.args,
        }
    }
}

impl Op {
    fn router_only(self) -> bool {
        matches!(self, Self::AclApply | Self::AclUnapply)
            || self.is_inspection()
            || matches!(
                self,
                Self::DhcpExclude
                    | Self::DhcpUnexclude
                    | Self::DhcpEnter
                    | Self::DhcpRemove
                    | Self::DhcpNetwork
                    | Self::DhcpRouter
                    | Self::DhcpDns
                    | Self::DhcpTftp
                    | Self::Cme(..)
                    | Self::DhcpReservation
                    | Self::DhcpUnreserve
                    | Self::ShowDhcpPools
                    | Self::ShowDhcpBindings
                    | Self::DhcpAbort
                    | Self::AddRoute
                    | Self::RemoveRoute
                    | Self::ShowRoutes
                    | Self::ClockRate(_)
                    | Self::ShowControllers
                    | Self::ShowIpv6Routes
                    | Self::Ipv6Address
                    | Self::ClearIpv6Address
                    | Self::Ipv6Route(_)
                    | Self::Ipv6Routing
                    | Self::OspfProcess
                    | Self::EigrpProcess
                    | Self::ProcessNetwork(_)
                    | Self::ProcessPassive(_)
                    | Self::StandbyIp(_)
                    | Self::ShowStandby
                    | Self::NatRole(..)
                    | Self::NatStatic(_)
                    | Self::NatPool
                    | Self::NatPoolApply
                    | Self::NatDynamicPool
                    | Self::NatDynamicPat
                    | Self::NatDynamicClear
                    | Self::ShowNatTranslations
                    | Self::ShowNatStatistics
                    | Self::Dot1q
                    | Self::RemoveSubinterface
                    | Self::RipEnter
                    | Self::RipRemove
                    | Self::RipVersion
                    | Self::RipClassless
                    | Self::RipNetwork
                    | Self::RipUnnetwork
                    | Self::RipPassive
                    | Self::RipUnpassive
                    | Self::RipngMode(_)
                    | Self::RipngShow
                    | Self::DhcpRelay(_)
                    | Self::DhcpHelperRemove
                    | Self::ShowDhcpRelay
                    | Self::Ospf(..)
                    | Self::OspfShow(..)
                    | Self::Eigrp(..)
                    | Self::EigrpShow(..)
            )
    }
}

const V: u16 = 0b100_0000;
const A: u16 = 0b1000_0000;
const S: u16 = 0b1_0000_0000;
const W: u16 = 0b10_0000_0000;
const CME: u16 = 1 << 10;
const DN: u16 = 1 << 11;
const PEER: u16 = 1 << 12;
const LINE: u16 = 1 << 13;
const O: u16 = 1 << 14;
const E: u16 = 1 << 15;
const REGISTRY: &[Spec] = &[
    Spec {
        words: &["ping", "ipv6"],
        op: Op::PingV6,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["traceroute", "ipv6"],
        op: Op::TracerouteV6,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["tracert", "ipv6"],
        op: Op::TracerouteV6,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["show", "interfaces", "status"],
        op: Op::ShowInterfaceStatus,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "interfaces", "counters"],
        op: Op::ShowInterfaceCounters,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "interfaces", "switchport"],
        op: Op::ShowInterfaceSwitchport,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "controllers", "serial"],
        op: Op::ShowControllers,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "version"],
        op: Op::ShowVersion,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "running-config", "interface"],
        op: Op::ShowRunningInterface,
        args: 1,
        modes: P,
    },
    Spec {
        words: &["speed"],
        op: Op::Speed(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "speed"],
        op: Op::Speed(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["duplex"],
        op: Op::Duplex(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "duplex"],
        op: Op::Duplex(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["mtu"],
        op: Op::Mtu(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "mtu"],
        op: Op::Mtu(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["mdix", "auto"],
        op: Op::Mdix(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "mdix", "auto"],
        op: Op::Mdix(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["clock", "rate"],
        op: Op::ClockRate(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "clock", "rate"],
        op: Op::ClockRate(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "vlan"],
        op: Op::ShowVlan,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["write"],
        op: Op::Save,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["ip", "nat", "inside"],
        op: Op::NatRole(netlab_topology::nat::Side::Inside, true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ip", "nat", "outside"],
        op: Op::NatRole(netlab_topology::nat::Side::Outside, true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "nat", "inside"],
        op: Op::NatRole(netlab_topology::nat::Side::Inside, false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "nat", "outside"],
        op: Op::NatRole(netlab_topology::nat::Side::Outside, false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ip", "nat", "inside", "source", "static"],
        op: Op::NatStatic(true),
        args: 2,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "nat", "inside", "source", "static"],
        op: Op::NatStatic(false),
        args: 2,
        modes: G,
    },
    Spec {
        words: &["ip", "nat", "pool"],
        op: Op::NatPool,
        args: 5,
        modes: G,
    },
    Spec {
        words: &["ip", "nat", "inside", "source", "list"],
        op: Op::NatPoolApply,
        args: 3,
        modes: G,
    },
    Spec {
        words: &["ip", "nat", "dynamic", "pool"],
        op: Op::NatDynamicPool,
        args: 2,
        modes: G,
    },
    Spec {
        words: &["ip", "nat", "dynamic", "pat"],
        op: Op::NatDynamicPat,
        args: 4,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "nat", "dynamic"],
        op: Op::NatDynamicClear,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["show", "ip", "nat", "translations"],
        op: Op::ShowNatTranslations,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "nat", "statistics"],
        op: Op::ShowNatStatistics,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["router", "ospf"],
        op: Op::OspfProcess,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["router", "eigrp"],
        op: Op::EigrpProcess,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["network"],
        op: Op::ProcessNetwork(true),
        args: 1,
        modes: O | E,
    },
    Spec {
        words: &["no", "network"],
        op: Op::ProcessNetwork(false),
        args: 1,
        modes: O | E,
    },
    Spec {
        words: &["passive-interface"],
        op: Op::ProcessPassive(true),
        args: 1,
        modes: O | E,
    },
    Spec {
        words: &["no", "passive-interface"],
        op: Op::ProcessPassive(false),
        args: 1,
        modes: O | E,
    },
    Spec {
        words: &["standby"],
        op: Op::StandbyIp(true),
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "standby"],
        op: Op::StandbyIp(false),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["show", "standby"],
        op: Op::ShowStandby,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "standby", "brief"],
        op: Op::ShowStandby,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ipv6", "route"],
        op: Op::ShowIpv6Routes,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ipv6", "address"],
        op: Op::Ipv6Address,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "ipv6", "address"],
        op: Op::ClearIpv6Address,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ipv6", "route"],
        op: Op::Ipv6Route(true),
        args: 2,
        modes: G,
    },
    Spec {
        words: &["no", "ipv6", "route"],
        op: Op::Ipv6Route(false),
        args: 2,
        modes: G,
    },
    Spec {
        words: &["ipv6", "unicast-routing"],
        op: Op::Ipv6Routing,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["ip", "helper-address"],
        op: Op::DhcpRelay(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "helper-address"],
        op: Op::DhcpHelperRemove,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["ping"],
        op: Op::Ping,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["traceroute"],
        op: Op::Traceroute,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["tracert"],
        op: Op::Traceroute,
        args: 1,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "interface", "brief"],
        op: Op::ShowIpBrief,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ipv6", "interface", "brief"],
        op: Op::ShowIpv6Brief,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "arp"],
        op: Op::ShowArp,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "arp"],
        op: Op::ShowArp,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "mac", "address-table"],
        op: Op::ShowMacTable,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "protocols"],
        op: Op::ShowProtocols,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "cdp", "neighbors"],
        op: Op::ShowNeighbors(DiscoveryProtocol::Cdp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "cdp", "neighbors", "detail"],
        op: Op::ShowNeighbors(DiscoveryProtocol::Cdp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "lldp", "neighbors"],
        op: Op::ShowNeighbors(DiscoveryProtocol::Lldp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "lldp", "neighbors", "detail"],
        op: Op::ShowNeighbors(DiscoveryProtocol::Lldp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["telephony-service"],
        op: Op::Cme(cme::Operation::Enter),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["no", "telephony-service"],
        op: Op::Cme(cme::Operation::Remove),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["max-ephones"],
        op: Op::Cme(cme::Operation::MaxPhones),
        args: 1,
        modes: CME,
    },
    Spec {
        words: &["max-dn"],
        op: Op::Cme(cme::Operation::MaxDn),
        args: 1,
        modes: CME,
    },
    Spec {
        words: &["ip", "source-address"],
        op: Op::Cme(cme::Operation::Source),
        args: 3,
        modes: CME,
    },
    Spec {
        words: &["auto", "assign"],
        op: Op::Cme(cme::Operation::AutoAssign),
        args: 3,
        modes: CME,
    },
    Spec {
        words: &["create", "cnf-files"],
        op: Op::Cme(cme::Operation::Bootstrap),
        args: 0,
        modes: CME,
    },
    Spec {
        words: &["ephone-dn"],
        op: Op::Cme(cme::Operation::Dn),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["number"],
        op: Op::Cme(cme::Operation::Number),
        args: 1,
        modes: DN,
    },
    Spec {
        words: &["no", "ephone-dn"],
        op: Op::Cme(cme::Operation::RemoveDn),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["dial-peer", "voice"],
        op: Op::Cme(cme::Operation::Peer),
        args: 2,
        modes: G,
    },
    Spec {
        words: &["destination-pattern"],
        op: Op::Cme(cme::Operation::Pattern),
        args: 1,
        modes: PEER,
    },
    Spec {
        words: &["session", "target"],
        op: Op::Cme(cme::Operation::Target),
        args: 1,
        modes: PEER,
    },
    Spec {
        words: &["no", "dial-peer", "voice"],
        op: Op::Cme(cme::Operation::RemovePeer),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["show", "telephony-service"],
        op: Op::Cme(cme::Operation::Show),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["option", "150", "ip"],
        op: Op::DhcpTftp,
        args: 1,
        modes: D,
    },
    Spec {
        words: &["show", "ip", "eigrp", "neighbors"],
        op: Op::EigrpShow(eigrp::Table::Neighbors),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "route", "eigrp"],
        op: Op::EigrpShow(eigrp::Table::Route),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ip", "eigrp", "active"],
        op: Op::Eigrp(Some(eigrp::Mode::Active)),
        args: 3,
        modes: I,
    },
    Spec {
        words: &["ip", "eigrp", "passive"],
        op: Op::Eigrp(Some(eigrp::Mode::Passive)),
        args: 3,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "eigrp"],
        op: Op::Eigrp(None),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "ip", "ospf", "neighbor"],
        op: Op::OspfShow(ospf::Version::V2, ospf::Table::Neighbor),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "ospf", "database"],
        op: Op::OspfShow(ospf::Version::V2, ospf::Table::Database),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "route", "ospf"],
        op: Op::OspfShow(ospf::Version::V2, ospf::Table::Route),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ipv6", "ospf", "neighbor"],
        op: Op::OspfShow(ospf::Version::V3, ospf::Table::Neighbor),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ipv6", "ospf", "database"],
        op: Op::OspfShow(ospf::Version::V3, ospf::Table::Database),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ipv6", "route", "ospf"],
        op: Op::OspfShow(ospf::Version::V3, ospf::Table::Route),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ip", "ospf", "active"],
        op: Op::Ospf(ospf::Version::V2, Some(ospf::Mode::Active)),
        args: 2,
        modes: I,
    },
    Spec {
        words: &["ip", "ospf", "passive"],
        op: Op::Ospf(ospf::Version::V2, Some(ospf::Mode::Passive)),
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "ospf"],
        op: Op::Ospf(ospf::Version::V2, None),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ipv6", "ospf", "active"],
        op: Op::Ospf(ospf::Version::V3, Some(ospf::Mode::Active)),
        args: 2,
        modes: I,
    },
    Spec {
        words: &["ipv6", "ospf", "passive"],
        op: Op::Ospf(ospf::Version::V3, Some(ospf::Mode::Passive)),
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ipv6", "ospf"],
        op: Op::Ospf(ospf::Version::V3, None),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ip", "dhcp", "relay"],
        op: Op::DhcpRelay(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "dhcp", "relay"],
        op: Op::DhcpRelay(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "ip", "dhcp", "relay"],
        op: Op::ShowDhcpRelay,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ipv6", "ripng", "active"],
        op: Op::RipngMode(Some(netlab_topology::ripng::Mode::Active)),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["ipv6", "ripng", "passive"],
        op: Op::RipngMode(Some(netlab_topology::ripng::Mode::Passive)),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "ipv6", "ripng"],
        op: Op::RipngMode(None),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "ipv6", "route", "ripng"],
        op: Op::RipngShow,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ip", "inspect", "name"],
        op: Op::InspectSet,
        args: 2,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "inspect", "name"],
        op: Op::InspectRemove,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "inspect"],
        op: Op::InspectBind,
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "inspect"],
        op: Op::InspectUnbind,
        args: 2,
        modes: I,
    },
    Spec {
        words: &["show", "ip", "inspect", "sessions"],
        op: Op::InspectSessions,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "ip", "inspect", "config"],
        op: Op::InspectShow,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["access-list"],
        op: Op::AclNumbered,
        args: 3,
        modes: G,
    },
    Spec {
        words: &["no", "access-list"],
        op: Op::AclDeleteNumbered,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "access-list", "standard"],
        op: Op::AclStandard,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "access-list", "extended"],
        op: Op::AclExtended,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "access-list"],
        op: Op::AclDelete,
        args: 2,
        modes: G,
    },
    Spec {
        words: &["ip", "access-group"],
        op: Op::AclApply,
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "access-group"],
        op: Op::AclUnapply,
        args: 2,
        modes: I,
    },
    Spec {
        words: &["permit"],
        op: Op::AclPermit,
        args: 1,
        modes: A,
    },
    Spec {
        words: &["deny"],
        op: Op::AclDeny,
        args: 1,
        modes: A,
    },
    Spec {
        words: &["no"],
        op: Op::AclRemoveRule,
        args: 1,
        modes: A,
    },
    Spec {
        words: &["show", "access-lists"],
        op: Op::AclShow,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["router", "rip"],
        op: Op::RipEnter,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["no", "router", "rip"],
        op: Op::RipRemove,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["version"],
        op: Op::RipVersion,
        args: 1,
        modes: R,
    },
    Spec {
        words: &["no", "auto-summary"],
        op: Op::RipClassless,
        args: 0,
        modes: R,
    },
    Spec {
        words: &["network"],
        op: Op::RipNetwork,
        args: 1,
        modes: R,
    },
    Spec {
        words: &["no", "network"],
        op: Op::RipUnnetwork,
        args: 1,
        modes: R,
    },
    Spec {
        words: &["passive-interface"],
        op: Op::RipPassive,
        args: 1,
        modes: R,
    },
    Spec {
        words: &["no", "passive-interface"],
        op: Op::RipUnpassive,
        args: 1,
        modes: R,
    },
    Spec {
        words: &["abort"],
        op: Op::DhcpAbort,
        args: 0,
        modes: D,
    },
    Spec {
        words: &["ip", "dhcp", "excluded-address"],
        op: Op::DhcpExclude,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "dhcp", "excluded-address"],
        op: Op::DhcpUnexclude,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "dhcp", "pool"],
        op: Op::DhcpEnter,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "dhcp", "pool"],
        op: Op::DhcpRemove,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["network"],
        op: Op::DhcpNetwork,
        args: 2,
        modes: D,
    },
    Spec {
        words: &["default-router"],
        op: Op::DhcpRouter,
        args: 1,
        modes: D,
    },
    Spec {
        words: &["dns-server"],
        op: Op::DhcpDns,
        args: 1,
        modes: D,
    },
    Spec {
        words: &["reservation"],
        op: Op::DhcpReservation,
        args: 2,
        modes: D,
    },
    Spec {
        words: &["no", "reservation"],
        op: Op::DhcpUnreserve,
        args: 1,
        modes: D,
    },
    Spec {
        words: &["show", "ip", "dhcp", "binding"],
        op: Op::ShowDhcpBindings,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["show", "ip", "dhcp", "pool"],
        op: Op::ShowDhcpPools,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["ip", "route"],
        op: Op::AddRoute,
        args: 3,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "route"],
        op: Op::RemoveRoute,
        args: 3,
        modes: G,
    },
    Spec {
        words: &["show", "ip", "route"],
        op: Op::ShowRoutes,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["ip", "address"],
        op: Op::Address,
        args: 1,
        modes: I | S | W,
    },
    Spec {
        words: &["no", "ip", "address"],
        op: Op::ClearAddress,
        args: 0,
        modes: I | S | W,
    },
    Spec {
        words: &["encapsulation", "dot1q"],
        op: Op::Dot1q,
        args: 1,
        modes: S,
    },
    Spec {
        words: &["interface", "vlan"],
        op: Op::EnterSwitchInterface,
        args: 1,
        modes: G | I | W,
    },
    Spec {
        words: &["no", "interface", "vlan"],
        op: Op::RemoveSwitchInterface,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "interface"],
        op: Op::RemoveSubinterface,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["copy", "running-config", "startup-config"],
        op: Op::Save,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["write", "memory"],
        op: Op::Save,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["reload"],
        op: Op::Reload,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["show", "running-config"],
        op: Op::ShowRunning,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["show", "startup-config"],
        op: Op::ShowStartup,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["enable", "secret"],
        op: Op::Management(management_cli::Operation::EnableSecret(true)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["enable", "password"],
        op: Op::Management(management_cli::Operation::EnablePassword(true)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "enable", "secret"],
        op: Op::Management(management_cli::Operation::EnableSecret(false)),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["no", "enable", "password"],
        op: Op::Management(management_cli::Operation::EnablePassword(false)),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["username"],
        op: Op::Management(management_cli::Operation::Username(true)),
        args: 3,
        modes: G,
    },
    Spec {
        words: &["no", "username"],
        op: Op::Management(management_cli::Operation::Username(false)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["line", "console"],
        op: Op::Management(management_cli::Operation::Line(
            netlab_topology::management::LineKind::Console,
        )),
        args: 1,
        modes: G | LINE,
    },
    Spec {
        words: &["line", "aux"],
        op: Op::Management(management_cli::Operation::Line(
            netlab_topology::management::LineKind::Aux,
        )),
        args: 1,
        modes: G | LINE,
    },
    Spec {
        words: &["line", "vty"],
        op: Op::Management(management_cli::Operation::Line(
            netlab_topology::management::LineKind::Vty,
        )),
        args: 1,
        modes: G | LINE,
    },
    Spec {
        words: &["password"],
        op: Op::Management(management_cli::Operation::Password(true)),
        args: 1,
        modes: LINE,
    },
    Spec {
        words: &["no", "password"],
        op: Op::Management(management_cli::Operation::Password(false)),
        args: 0,
        modes: LINE,
    },
    Spec {
        words: &["login"],
        op: Op::Management(management_cli::Operation::Login(
            netlab_topology::management::Login::Password,
        )),
        args: 0,
        modes: LINE,
    },
    Spec {
        words: &["login", "local"],
        op: Op::Management(management_cli::Operation::Login(
            netlab_topology::management::Login::Local,
        )),
        args: 0,
        modes: LINE,
    },
    Spec {
        words: &["no", "login"],
        op: Op::Management(management_cli::Operation::Login(
            netlab_topology::management::Login::None,
        )),
        args: 0,
        modes: LINE,
    },
    Spec {
        words: &["transport", "input"],
        op: Op::Management(management_cli::Operation::Transport),
        args: 1,
        modes: LINE,
    },
    Spec {
        words: &["access-class"],
        op: Op::Management(management_cli::Operation::AccessClass(true)),
        args: 2,
        modes: LINE,
    },
    Spec {
        words: &["no", "access-class"],
        op: Op::Management(management_cli::Operation::AccessClass(false)),
        args: 2,
        modes: LINE,
    },
    Spec {
        words: &["ip", "domain-name"],
        op: Op::Management(management_cli::Operation::Domain(true)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "domain", "name"],
        op: Op::Management(management_cli::Operation::Domain(true)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "domain-name"],
        op: Op::Management(management_cli::Operation::Domain(false)),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["crypto", "key", "generate", "rsa"],
        op: Op::Management(management_cli::Operation::Rsa),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["crypto", "key", "zeroize", "rsa"],
        op: Op::Management(management_cli::Operation::RsaClear),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["ip", "ssh", "version"],
        op: Op::Management(management_cli::Operation::SshVersion),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["ip", "default-gateway"],
        op: Op::Management(management_cli::Operation::Gateway(true)),
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "ip", "default-gateway"],
        op: Op::Management(management_cli::Operation::Gateway(false)),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["service", "password-encryption"],
        op: Op::Management(management_cli::Operation::Encryption),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["show", "ip", "ssh"],
        op: Op::Management(management_cli::Operation::ShowSsh),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["enable"],
        op: Op::Enable,
        args: 0,
        modes: U,
    },
    Spec {
        words: &["disable"],
        op: Op::Disable,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["configure", "terminal"],
        op: Op::Configure,
        args: 0,
        modes: P,
    },
    Spec {
        words: &["interface", "range"],
        op: Op::InterfaceRange,
        args: 1,
        modes: G | I,
    },
    Spec {
        words: &["interface"],
        op: Op::Interface,
        args: 1,
        modes: G | I | S | W,
    },
    Spec {
        words: &["hostname"],
        op: Op::Hostname,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["description"],
        op: Op::Description(true),
        args: 1,
        modes: I | W,
    },
    Spec {
        words: &["no", "description"],
        op: Op::Description(false),
        args: 0,
        modes: I | W,
    },
    Spec {
        words: &["shutdown"],
        op: Op::Shutdown,
        args: 0,
        modes: I | W,
    },
    Spec {
        words: &["no", "shutdown"],
        op: Op::EnablePort,
        args: 0,
        modes: I | W,
    },
    Spec {
        words: &["show", "interfaces"],
        op: Op::ShowInterfaces,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "cdp"],
        op: Op::DiscoveryShow(DiscoveryProtocol::Cdp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["cdp", "run"],
        op: Op::DiscoveryGlobal(DiscoveryProtocol::Cdp, true),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["no", "cdp", "run"],
        op: Op::DiscoveryGlobal(DiscoveryProtocol::Cdp, false),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["show", "lldp"],
        op: Op::DiscoveryShow(DiscoveryProtocol::Lldp),
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["lldp", "run"],
        op: Op::DiscoveryGlobal(DiscoveryProtocol::Lldp, true),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["no", "lldp", "run"],
        op: Op::DiscoveryGlobal(DiscoveryProtocol::Lldp, false),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["cdp", "enable"],
        op: Op::DiscoveryCdpPort(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "cdp", "enable"],
        op: Op::DiscoveryCdpPort(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["lldp", "transmit"],
        op: Op::DiscoveryLldpTx(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "lldp", "transmit"],
        op: Op::DiscoveryLldpTx(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["lldp", "receive"],
        op: Op::DiscoveryLldpRx(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "lldp", "receive"],
        op: Op::DiscoveryLldpRx(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "port-security"],
        op: Op::PortSecurityShow,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["switchport", "port-security"],
        op: Op::PortSecurityEnable(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "switchport", "port-security"],
        op: Op::PortSecurityEnable(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "port-security", "maximum"],
        op: Op::PortSecurityMaximum,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "port-security", "violation"],
        op: Op::PortSecurityMode,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "port-security", "mac-address"],
        op: Op::PortSecurityAddress(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "switchport", "port-security", "mac-address"],
        op: Op::PortSecurityAddress(false),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["show", "etherchannel", "summary"],
        op: Op::ShowBundles,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["channel-group"],
        op: Op::JoinBundle,
        args: 3,
        modes: I,
    },
    Spec {
        words: &["no", "channel-group"],
        op: Op::LeaveBundle,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "spanning-tree"],
        op: Op::ShowTree,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["spanning-tree", "mode"],
        op: Op::TreeMode,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "spanning-tree"],
        op: Op::TreeDisable,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["spanning-tree", "priority"],
        op: Op::TreePriority,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "spanning-tree", "priority"],
        op: Op::TreeDefaultPriority,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["spanning-tree", "cost"],
        op: Op::TreeCost,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "spanning-tree", "cost"],
        op: Op::TreeDefaultCost,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "vlan", "brief"],
        op: Op::ShowVlan,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["vtp", "domain"],
        op: Op::VtpDomain,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["no", "vtp", "domain"],
        op: Op::VtpClear,
        args: 0,
        modes: G,
    },
    Spec {
        words: &["vtp", "mode", "off"],
        op: Op::VtpMode(netlab_topology::vtp::Mode::Off),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["vtp", "mode", "server"],
        op: Op::VtpMode(netlab_topology::vtp::Mode::Server),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["vtp", "mode", "client"],
        op: Op::VtpMode(netlab_topology::vtp::Mode::Client),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["vtp", "mode", "transparent"],
        op: Op::VtpMode(netlab_topology::vtp::Mode::Transparent),
        args: 0,
        modes: G,
    },
    Spec {
        words: &["show", "vtp", "status"],
        op: Op::VtpStatus,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "vtp", "vlan"],
        op: Op::VtpVlans,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "interfaces", "trunk"],
        op: Op::ShowTrunk,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["vlan"],
        op: Op::CreateVlan,
        args: 1,
        modes: G | V,
    },
    Spec {
        words: &["no", "vlan"],
        op: Op::DeleteVlan,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["name"],
        op: Op::VlanName,
        args: 1,
        modes: V,
    },
    Spec {
        words: &["switchport", "mode", "access"],
        op: Op::SwitchAccess,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "mode", "trunk"],
        op: Op::SwitchTrunk,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "mode", "dynamic", "auto"],
        op: Op::SwitchDynamic(netlab_topology::dtp::Mode::Auto),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "mode", "dynamic", "desirable"],
        op: Op::SwitchDynamic(netlab_topology::dtp::Mode::Desirable),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "nonegotiate"],
        op: Op::SwitchNegotiate(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "switchport", "nonegotiate"],
        op: Op::SwitchNegotiate(true),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "voice", "vlan"],
        op: Op::SwitchVoice(true),
        args: 1,
        modes: I,
    },
    Spec {
        words: &["no", "switchport", "voice", "vlan"],
        op: Op::SwitchVoice(false),
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "access", "vlan"],
        op: Op::SwitchAccessId,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "native", "vlan"],
        op: Op::SwitchNativeId,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "allowed", "vlan"],
        op: Op::SwitchAllowSet,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "allowed", "vlan", "add"],
        op: Op::SwitchAllowAdd,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "allowed", "vlan", "remove"],
        op: Op::SwitchAllowRemove,
        args: 1,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "allowed", "vlan", "all"],
        op: Op::SwitchAllowAll,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["switchport", "trunk", "allowed", "vlan", "none"],
        op: Op::SwitchAllowNone,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["exit"],
        op: Op::Exit,
        args: 0,
        modes: U | P | G | I | D | R | V | A | S | W | CME | DN | PEER | O | E | LINE,
    },
    Spec {
        words: &["end"],
        op: Op::End,
        args: 0,
        modes: G | I | D | R | V | A | S | W | CME | DN | PEER | O | E | LINE,
    },
];

impl Mode {
    fn flag(self) -> u16 {
        match self {
            Self::User => U,
            Self::Privileged => P,
            Self::Global => G,
            Self::Interface(_) => I,
            Self::Subinterface(_) => S,
            Self::SwitchInterface(_) => W,
            Self::Dhcp => D,
            Self::Rip => R,
            Self::OspfProcess(_) => O,
            Self::EigrpProcess(_) => E,
            Self::Vlan(_) => V,
            Self::Acl => A,
            Self::Telephony => CME,
            Self::EphoneDn(_) => DN,
            Self::DialPeer(_) => PEER,
            Self::Line(_) => LINE,
        }
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    column: usize,
}

fn do_tail(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let boundary = line.find(char::is_whitespace)?;
    line[..boundary]
        .eq_ignore_ascii_case("do")
        .then(|| line[boundary..].trim_start())
}

fn tokens(line: &str) -> Result<Vec<Token<'_>>, Error> {
    if line.len() > MAX_LINE {
        return Err(Error::new(ErrorKind::InputTooLong, MAX_LINE + 1));
    }
    if let Some((at, _)) = line
        .char_indices()
        .find(|&(_, c)| c.is_control() && c != '\t')
    {
        return Err(Error::new(ErrorKind::InvalidCharacter, at + 1));
    }
    let from = line.as_ptr() as usize;
    let mut result = Vec::new();
    for word in line.split_ascii_whitespace() {
        let column = word.as_ptr() as usize - from + 1;
        if result.len() >= MAX_TOKENS {
            return Err(Error::new(ErrorKind::TooManyTokens, column));
        }
        result.push(Token { text: word, column });
    }
    Ok(result)
}

fn parse<'a>(
    mode: Mode,
    profile: Profile,
    input: &'a [Token<'a>],
    end: usize,
) -> Result<(Op, &'a [Token<'a>]), Error> {
    let mut specs: Vec<_> = REGISTRY
        .iter()
        .filter(|spec| spec.available(mode, profile))
        .collect();
    let mut depth = 0;
    loop {
        let next_literal = input.get(depth).is_some_and(|token| {
            let word = token.text.to_ascii_lowercase();
            specs.iter().any(|spec| {
                spec.words
                    .get(depth)
                    .is_some_and(|literal| literal.starts_with(&word))
            })
        });
        if !next_literal && let Some(spec) = specs.iter().find(|spec| spec.words.len() == depth) {
            let count = depth + spec.args;
            if input.len() < count {
                return Err(Error::new(ErrorKind::IncompleteCommand, end));
            }
            let max = depth + spec.max_args();
            if input.len() > max {
                return Err(Error::new(ErrorKind::UnexpectedArgument, input[max].column));
            }
            return Ok((spec.op, &input[depth..]));
        }
        // A longer matching subcommand takes precedence over a completed prefix.
        specs.retain(|spec| spec.words.len() > depth);
        let token = input
            .get(depth)
            .ok_or(Error::new(ErrorKind::IncompleteCommand, end))?;
        let normalized = token.text.to_ascii_lowercase();
        let exact = specs.iter().any(|spec| spec.words[depth] == normalized);
        specs.retain(|spec| {
            let word = spec.words[depth];
            if exact {
                word == normalized
            } else {
                word.starts_with(&normalized)
            }
        });
        let Some(first) = specs.first() else {
            return Err(Error::new(ErrorKind::UnknownCommand, token.column));
        };
        if specs
            .iter()
            .any(|other| other.words[depth] != first.words[depth])
        {
            return Err(Error::new(ErrorKind::AmbiguousCommand, token.column));
        }
        depth += 1;
    }
}

fn interfaces(
    ports: netlab_topology::Ports,
) -> impl Iterator<Item = (u16, &'static netlab_topology::PortDescriptor)> {
    ports.iter().filter(|(_, port)| port.short.is_some())
}

fn descriptor_name(ports: netlab_topology::Ports, port: u16) -> Option<&'static str> {
    let descriptor = ports.get(port)?;
    descriptor.short.map(|_| descriptor.name)
}

pub fn interface_name(profile: Profile, port: u16) -> Option<String> {
    descriptor_name(profile.port_layout(), port).map(str::to_owned)
}

pub fn device_interface_name(project: &Project, device: NodeId, port: u16) -> Option<&'static str> {
    descriptor_name(project.node(device)?.ports(), port)
}

fn resolve_interface(ports: netlab_topology::Ports, input: &str) -> Option<u16> {
    interfaces(ports).find_map(|(id, port)| {
        std::iter::once(port.name)
            .chain(port.short)
            .chain(port.aliases.iter().copied())
            .any(|alias| input.eq_ignore_ascii_case(alias))
            .then_some(id)
    })
}

fn parse_ipv4(token: Token<'_>) -> Result<Ipv4Addr, Error> {
    token
        .text
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidIpv4, token.column))
}

fn parse_mask(mask: Token<'_>) -> Result<u8, Error> {
    let invalid_mask = || Error::new(ErrorKind::InvalidMask, mask.column);
    let bits = u32::from(mask.text.parse::<Ipv4Addr>().map_err(|_| invalid_mask())?);
    let prefix = bits.leading_ones();
    if bits.count_ones() != prefix {
        return Err(invalid_mask());
    }
    Ok(prefix as u8)
}

fn dotted_mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0))
}

fn parse_address(address: Token<'_>, mask: Token<'_>) -> Result<HostIpv4, Error> {
    HostIpv4::new(parse_ipv4(address)?, parse_mask(mask)?)
        .map_err(|_| Error::new(ErrorKind::InvalidIpv4, address.column))
}

fn parse_interface_address(argument: &[Token<'_>]) -> Result<HostIpv4, Error> {
    if let Some(mask) = argument.get(1) {
        return parse_address(argument[0], *mask);
    }
    let ip = parse_ipv4(argument[0])?;
    let prefix = match ip.octets()[0] {
        1..=126 => 8,
        128..=191 => 16,
        192..=223 => 24,
        _ => return Err(Error::new(ErrorKind::InvalidIpv4, argument[0].column)),
    };
    HostIpv4::new(ip, prefix).map_err(|_| Error::new(ErrorKind::InvalidIpv4, argument[0].column))
}

fn config_text(project: &Project, device: NodeId, startup: bool) -> String {
    let mut output = String::new();
    let Some(node) = project.node(device) else {
        return output;
    };
    let ports = node.ports();
    if let Some(name) = project.device_hostname(device, startup) {
        let _ = writeln!(output, "hostname {name}");
    }
    let tree = project.spanning_tree(device, startup);
    if let Some(tree) = tree {
        spanning_tree::write_tree(&mut output, tree);
    }
    let discovery = project.discovery(device, startup);
    if let Some(settings) = discovery {
        discovery::write_global(&mut output, settings);
    }
    let bundles = project.aggregation(device, startup);
    let security = project.port_security(device, startup);
    let vlan = project.switch_vlan(device, startup);
    if let Some(config) = vlan {
        vlan::write_vlans(&mut output, config);
    }
    if let Some(config) = project.vtp(device, startup) {
        vtp::write_config(&mut output, config);
    }
    let acl = project.acl(device, startup);
    if let Some(config) = acl {
        acl::write_lists(&mut output, config);
    }
    if let Some(management) = project.management(device, startup) {
        management_cli::write_config(&mut output, management);
    }
    let inspection = project.inspection(device, startup);
    if let Some(config) = inspection {
        inspection::write_policies(&mut output, config);
    }
    for (port, descriptor) in interfaces(ports) {
        let end = Endpoint { node: device, port };
        let _ = writeln!(output, "interface {}", descriptor.name);
        if let Some(description) = project.interface_description(end, startup) {
            let _ = writeln!(output, " description {description}");
        }
        // The interface may have been renumbered after the relay was saved.
        // Set the typed target before its IPv4 address to preserve that inactive
        // state through the existing, transactional config importer.
        if let Some(relay) = project.dhcp_relay(end, startup) {
            let _ = writeln!(output, " ip dhcp relay {}", relay.server());
        }
        if let Some(ip) = project.interface_ipv4(end, startup) {
            let _ = writeln!(
                output,
                " ip address {} {}",
                ip.address(),
                dotted_mask(ip.prefix())
            );
        }
        physical_cli::write_port(&mut output, project, end, startup);
        ipv6_cli::write_port(&mut output, project, end, startup);
        routing_cli::write_hsrp(&mut output, project, end, startup);
        nat_cli::write_port(&mut output, project, end, startup);
        if let Some(mode) = project.ripng_mode(end, startup) {
            let mode = match mode {
                netlab_topology::ripng::Mode::Active => "active",
                netlab_topology::ripng::Mode::Passive => "passive",
            };
            let _ = writeln!(output, " ipv6 ripng {mode}");
        }
        ospf::write_port(&mut output, project, end, startup);
        eigrp::write_port(&mut output, project, end, startup);
        if let Some(cost) = tree.and_then(|tree| tree.path_cost(port)) {
            let _ = writeln!(output, " spanning-tree cost {}", u32::from(cost));
        }
        if let Some(settings) = discovery {
            discovery::write_port(&mut output, settings.port(port));
        }
        if let Some(policy) = security.and_then(|config| config.port(port)) {
            port_security::write_port(&mut output, policy);
        }
        if let Some(group) = bundles.and_then(|config| config.member(port)) {
            aggregation::write_member(&mut output, group);
        }
        if let Some(config) = vlan {
            vlan::write_vlan_port(&mut output, config.port(port));
            if let Some(voice) = config.voice_vlan(port) {
                let _ = writeln!(output, " switchport voice vlan {}", u16::from(voice));
            }
        }
        if let Some(policy) = project.dtp(device, startup).and_then(|cfg| cfg.port(port)) {
            vlan::write_dtp_port(&mut output, policy);
        }
        if let Some(config) = acl {
            acl::write_bindings(&mut output, config, port);
        }
        if let Some(config) = inspection {
            inspection::write_bindings(&mut output, config, port);
        }
        let status = if project.enabled(end, startup) == Some(true) {
            "no shutdown"
        } else {
            "shutdown"
        };
        let _ = writeln!(output, " {status}\n exit");
    }
    if let Some(config) = project.subinterfaces(device, startup) {
        subinterface::write_config(&mut output, ports, config);
    }
    if let Some(config) = project.switch_interfaces(device, startup) {
        svi::write_config(&mut output, config);
    }
    for (vlan, description) in project.svi_descriptions(device, startup) {
        let _ = writeln!(
            output,
            "interface vlan {}\n description {description}\n exit",
            u16::from(vlan)
        );
    }
    if let Some(routes) = project.static_routes(device, startup) {
        for route in routes.iter() {
            let _ = writeln!(
                output,
                "ip route {} {} {}",
                route.destination.address(),
                dotted_mask(route.destination.prefix()),
                route.next_hop
            );
        }
    }
    ipv6_cli::write_routes(&mut output, project, device, startup);
    nat_cli::write_rules(&mut output, project, device, startup);
    if let Some(model) = project.rip_config(device, startup) {
        rip::write_config(&mut output, ports, model);
    }
    if let Some(model) = project.router_dhcp(device, startup) {
        dhcp::write_config(&mut output, model);
    }
    if let Some(netlab_topology::voip::Config::Cme { settings }) = project.voip(device, startup) {
        cme::write_config(&mut output, settings);
    }
    output
}

mod acl;
mod aggregation;
mod cme;
mod config;
pub mod console;
mod dhcp;
mod diagnostics;
mod discovery;
mod ipv6_cli;
mod management_cli;
mod nat_cli;
pub mod settings;
pub use management_cli::redact_command;
mod physical_cli;
mod port_security;
mod routing_cli;
use netlab_topology::discovery::Protocol as DiscoveryProtocol;
mod eigrp;
mod inspection;
mod ospf;
mod rip;
mod spanning_tree;
mod subinterface;
mod svi;
mod vlan;
mod vtp;
pub use vlan::{parse_vlan_list, vlan_list_text};

pub use config::{ConfigError, ConfigPlan, export_config, preflight_config};

impl Session {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn console(project: &Project, device: NodeId) -> Self {
        Self {
            auth_pending: management_cli::pending_console(project, device),
            ..Self::default()
        }
    }

    pub fn remote(privilege: u8) -> Self {
        Self {
            mode: if privilege == 15 {
                Mode::Privileged
            } else {
                Mode::User
            },
            ..Self::default()
        }
    }

    pub fn secret_input(&self) -> bool {
        self.auth_pending
            .as_ref()
            .is_some_and(management_cli::Pending::secret)
    }
    pub fn authentication_pending(&self) -> bool {
        self.auth_pending.is_some()
    }

    pub fn prompt(&self, project: &Project, device: NodeId) -> Option<String> {
        if let Some(pending) = &self.auth_pending {
            return Some(pending.prompt().to_owned());
        }
        let node = project.node(device)?;
        let name = project.device_hostname(device, false).unwrap_or(&node.name);
        let suffix = match self.mode {
            Mode::User => ">",
            Mode::Privileged => "#",
            Mode::Global => "(config)#",
            Mode::Interface(_) if !self.interface_range.is_empty() => "(config-if-range)#",
            Mode::Interface(_) => "(config-if)#",
            Mode::Subinterface(_) => "(config-subif)#",
            Mode::SwitchInterface(_) => "(config-if-vlan)#",
            Mode::Dhcp => "(dhcp-config)#",
            Mode::Rip | Mode::OspfProcess(_) | Mode::EigrpProcess(_) => "(config-router)#",
            Mode::Vlan(_) => "(config-vlan)#",
            Mode::Acl => "(config-acl)#",
            Mode::Telephony => "(config-telephony)#",
            Mode::EphoneDn(_) => "(config-ephone-dn)#",
            Mode::DialPeer(_) => "(config-dial-peer)#",
            Mode::Line(_) => "(config-line)#",
        };
        Some(format!("{name}{suffix}"))
    }

    /// Context-sensitive choices from the same registry used to execute commands.
    /// No state is changed; placeholders are displayed but never completed.
    pub fn suggestions(&self, project: &Project, device: NodeId, line: &str) -> Vec<String> {
        if self.auth_pending.is_some() {
            return Vec::new();
        }
        if !matches!(self.mode, Mode::User | Mode::Privileged)
            && let Some(rest) = do_tail(line)
        {
            let mut shadow = self.clone();
            shadow.mode = Mode::Privileged;
            let choices = shadow.suggestions(project, device, rest);
            let command = rest
                .split_ascii_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let allowed = ["show", "ping", "traceroute", "tracert"];
            if rest.split_ascii_whitespace().count() == 0 || !rest.contains(char::is_whitespace) {
                return choices
                    .into_iter()
                    .filter(|choice| allowed.contains(&choice.as_str()))
                    .collect();
            }
            if allowed
                .iter()
                .any(|candidate| candidate.starts_with(&command))
            {
                return choices;
            }
            return Vec::new();
        }
        let Some(node) = project.node(device) else {
            return Vec::new();
        };
        if project.powered(device) != Some(true) {
            return Vec::new();
        }
        let managed = matches!(node.profile, Profile::Router | Profile::Switch);
        let extension = settings::suggestions(
            line,
            !managed || matches!(self.mode, Mode::Privileged | Mode::Global),
        );
        if settings::is_command(line) || !managed {
            return extension;
        }
        let Ok(mut input) = tokens(line) else {
            return Vec::new();
        };
        let partial = if line
            .as_bytes()
            .last()
            .is_some_and(|b| !b.is_ascii_whitespace())
        {
            input.pop().map(|token| token.text)
        } else {
            None
        };
        let mut specs: Vec<_> = REGISTRY
            .iter()
            .filter(|spec| spec.available(self.mode, node.profile))
            .filter(|spec| {
                !matches!(
                    spec.op,
                    Op::EnterSwitchInterface | Op::RemoveSwitchInterface
                ) || node.supports_management_svi()
            })
            .collect();
        let depth = input.len();
        let mut matches = Vec::new();
        for (index, token) in input.iter().enumerate() {
            let word = token.text.to_ascii_lowercase();
            if specs.iter().any(|spec| spec.words.len() == index)
                && !specs.iter().any(|spec| {
                    spec.words
                        .get(index)
                        .is_some_and(|literal| literal.starts_with(&word))
                })
            {
                break;
            }
            let exact = specs
                .iter()
                .any(|spec| spec.words.get(index) == Some(&word.as_str()));
            specs.retain(|spec| {
                spec.words.get(index).is_some_and(|candidate| {
                    if exact {
                        *candidate == word
                    } else {
                        candidate.starts_with(&word)
                    }
                })
            });
            if !specs.first().is_some_and(|first| {
                specs
                    .iter()
                    .all(|other| other.words[index] == first.words[index])
            }) {
                return matches;
            }
        }
        for spec in specs {
            if let Some(word) = spec.words.get(depth) {
                matches.push((*word).to_owned());
            } else {
                match (spec.op, depth - spec.words.len()) {
                    (Op::Ping | Op::Traceroute, 0) => matches.push("<IPv4|IPv6>".into()),
                    (Op::PingV6 | Op::TracerouteV6, 0) => matches.push("<IPv6>".into()),
                    (Op::Ping | Op::PingV6, 1 | 3 | 5) => {
                        matches.extend(["repeat".into(), "size".into(), "source".into()])
                    }
                    (Op::Traceroute | Op::TracerouteV6, 1 | 3) => {
                        matches.extend(["max-hops".into(), "source".into()])
                    }
                    (
                        Op::ShowInterfaces
                        | Op::ShowInterfaceSwitchport
                        | Op::ShowInterfaceCounters
                        | Op::ShowRunningInterface
                        | Op::ShowControllers,
                        0,
                    ) => {
                        matches.extend(
                            interfaces(node.ports())
                                .filter(|(_, desc)| {
                                    spec.op != Op::ShowControllers
                                        || desc.medium == netlab_topology::Medium::Serial
                                })
                                .filter_map(|(_, desc)| desc.short.map(str::to_owned)),
                        );
                    }
                    (Op::Speed(true), 0) => {
                        matches.extend(["auto".into(), "10".into(), "100".into(), "1000".into()])
                    }
                    (Op::Duplex(true), 0) => {
                        matches.extend(["auto".into(), "half".into(), "full".into()])
                    }
                    (Op::Mtu(true), 0) => matches.push("<68-1500>".into()),
                    (Op::ClockRate(true), 0) => matches.extend(
                        netlab_topology::SERIAL_CLOCK_RATES
                            .iter()
                            .map(ToString::to_string),
                    ),
                    (Op::ShowRoutes, 0) => matches.push("<IPv4 destination>".into()),
                    (
                        Op::AclStandard
                        | Op::AclExtended
                        | Op::AclApply
                        | Op::AclUnapply
                        | Op::AclShow,
                        0,
                    )
                    | (Op::AclDelete, 1) => {
                        if let Some(config) = project.acl(device, false) {
                            matches.extend(config.lists().map(|(name, _)| name.to_owned()));
                        }
                        if partial.is_none() && matches!(spec.op, Op::AclStandard | Op::AclExtended)
                        {
                            matches.push("<list name>".into());
                        }
                    }
                    (
                        Op::InspectSet | Op::InspectRemove | Op::InspectBind | Op::InspectUnbind,
                        0,
                    ) => {
                        if let Some(config) = project.inspection(device, false) {
                            matches.extend(config.policies().map(|(name, _)| name.to_owned()));
                        }
                        if partial.is_none() && spec.op == Op::InspectSet {
                            matches.push("<policy name>".into());
                        }
                    }
                    (Op::InspectSet | Op::InspectRemove, 1) => {
                        matches.extend(["tcp".into(), "icmp".into()])
                    }
                    (Op::InspectBind | Op::InspectUnbind, 1) => {
                        matches.extend(["in".into(), "out".into()])
                    }
                    (Op::AclNumbered | Op::AclDeleteNumbered, 0) => {
                        if let Some(config) = project.acl(device, false) {
                            matches.extend(
                                config
                                    .lists()
                                    .filter(|(name, list)| {
                                        acl::number_kind(name) == Some(list.kind())
                                    })
                                    .map(|(name, _)| name.to_owned()),
                            );
                        }
                        if partial.is_none() && spec.op == Op::AclNumbered {
                            matches.push("<list number>".into());
                        }
                    }
                    (Op::AclNumbered, 1) => matches.extend(["permit".into(), "deny".into()]),
                    (Op::AclDelete, 0) => matches.extend(["standard".into(), "extended".into()]),
                    (Op::AclApply | Op::AclUnapply, 1) => {
                        matches.extend(["in".into(), "out".into()])
                    }
                    (Op::AclPermit | Op::AclDeny, 0) => {
                        use netlab_topology::acl::Kind;
                        let kind = self
                            .acl
                            .as_ref()
                            .filter(|(owner, _)| *owner == device)
                            .and_then(|(_, name)| project.acl(device, false)?.list(name))
                            .map(|list| list.kind());
                        if kind == Some(Kind::Extended) {
                            matches.extend([
                                "ip".into(),
                                "tcp".into(),
                                "udp".into(),
                                "icmp".into(),
                            ]);
                        } else {
                            matches.extend(["any".into(), "host".into()]);
                            if partial.is_none() {
                                matches.push("<address wildcard>".into());
                            }
                        }
                    }
                    (Op::EnterSwitchInterface | Op::RemoveSwitchInterface, 0) => {
                        if let Some(config) = project.switch_interfaces(device, false) {
                            matches.extend(
                                config
                                    .interfaces()
                                    .iter()
                                    .map(|entry| u16::from(entry.vlan).to_string()),
                            );
                        }
                        if partial.is_none() && spec.op == Op::EnterSwitchInterface {
                            matches.push("<VLAN 1-4094>".into());
                        }
                    }
                    (Op::Interface | Op::RemoveSubinterface, 0) => {
                        if let Some(config) = project.subinterfaces(device, false) {
                            for entry in config.interfaces() {
                                if let Some(name) = node.ports().get(entry.id.parent) {
                                    let alias = name.short.filter(|alias| {
                                        partial.is_some_and(|p| {
                                            p.starts_with(&alias.to_ascii_lowercase())
                                        })
                                    });
                                    matches.push(format!(
                                        "{}.{}",
                                        alias.unwrap_or(name.name),
                                        u16::from(entry.id.vlan)
                                    ));
                                }
                            }
                        }
                        if spec.op == Op::Interface {
                            for (_, port) in interfaces(node.ports()) {
                                let alias = port.short.filter(|alias| {
                                    partial
                                        .is_some_and(|p| alias.starts_with(&p.to_ascii_lowercase()))
                                });
                                matches.push(alias.unwrap_or(port.name).into());
                            }
                        }
                    }
                    (Op::Dot1q, 0) => {
                        if let Mode::Subinterface(id) = self.mode {
                            matches.push(u16::from(id.vlan).to_string());
                        }
                    }
                    (Op::RipPassive | Op::RipUnpassive, 0) => {
                        for (_, port) in interfaces(node.ports()) {
                            let alias = port.short.filter(|alias| {
                                partial.is_some_and(|p| alias.starts_with(&p.to_ascii_lowercase()))
                            });
                            matches.push(alias.unwrap_or(port.name).into());
                        }
                    }
                    (
                        Op::CreateVlan | Op::DeleteVlan | Op::SwitchAccessId | Op::SwitchNativeId,
                        0,
                    ) if partial.is_none() => matches.push("<VLAN 1-4094>".into()),
                    (Op::SwitchAllowSet | Op::SwitchAllowAdd | Op::SwitchAllowRemove, 0)
                        if partial.is_none() =>
                    {
                        matches.push("<VLAN list>".into())
                    }
                    (Op::VlanName, 0) if partial.is_none() => matches.push("<name>".into()),
                    (Op::Hostname, 0) if partial.is_none() => matches.push("<hostname>".into()),
                    (Op::DhcpEnter | Op::DhcpRemove, 0) => {
                        if let Some(model) = project.router_dhcp(device, false) {
                            matches.extend(model.pools().map(|(name, _)| name.to_owned()));
                        }
                        if partial.is_none() && spec.op == Op::DhcpEnter {
                            matches.push("<pool name>".into());
                        }
                    }
                    (
                        Op::DhcpExclude
                        | Op::DhcpUnexclude
                        | Op::DhcpRouter
                        | Op::DhcpDns
                        | Op::DhcpTftp,
                        0,
                    ) if partial.is_none() => matches.push("<IPv4 address>".into()),
                    (Op::DhcpExclude | Op::DhcpUnexclude, 1)
                        if partial.is_none()
                            && input.last().is_some_and(|arg| parse_ipv4(*arg).is_ok()) =>
                    {
                        matches.push("<end IPv4 address (optional)>".into())
                    }
                    (Op::PortSecurityMaximum, 0) if partial.is_none() => {
                        matches.push("<1..32>".into())
                    }
                    (Op::PortSecurityMode, 0) => {
                        matches.extend(port_security::modes().map(str::to_owned))
                    }
                    (Op::PortSecurityAddress(_), 0) if partial.is_none() => {
                        matches.push("<hhhh.hhhh.hhhh>".into())
                    }
                    (Op::JoinBundle, 0) if partial.is_none() => matches.push("<1..16>".into()),
                    (Op::JoinBundle, 1) => matches.push("mode".into()),
                    (Op::JoinBundle, 2) => {
                        matches.extend(aggregation::mode_names().map(str::to_string))
                    }
                    (Op::TreeMode, 0) => matches.extend(["stp".into(), "rstp".into()]),
                    (Op::TreePriority, 0) if partial.is_none() => {
                        matches.push("<0..61440, step 4096>".into())
                    }
                    (Op::TreeCost, 0) if partial.is_none() => matches.push("<1..200000000>".into()),
                    (Op::RipVersion, 0) => matches.push("2".into()),
                    (Op::RipNetwork | Op::RipUnnetwork, 0) if partial.is_none() => {
                        matches.push("<network IPv4 or CIDR>".into());
                    }
                    (Op::DhcpReservation | Op::DhcpUnreserve, 0) if partial.is_none() => {
                        matches.push("<hhhh.hhhh.hhhh>".into());
                    }
                    (Op::DhcpReservation, 1)
                        if partial.is_none()
                            && input
                                .last()
                                .is_some_and(|arg| port_security::address(arg.text).is_some()) =>
                    {
                        matches.push("<reserved IPv4>".into());
                    }
                    (Op::DhcpNetwork, 0) if partial.is_none() => {
                        matches.push("<network IPv4>".into())
                    }
                    (Op::AddRoute | Op::RemoveRoute, field @ 0..=2) if partial.is_none() => {
                        matches.push(
                            ["<network IPv4>", "<subnet mask>", "<next-hop IPv4>"][field].into(),
                        );
                    }
                    (Op::Address, 0) if partial.is_none() => matches.push("<IPv4 address>".into()),
                    (Op::Address | Op::DhcpNetwork, 1)
                        if partial.is_none()
                            && input
                                .last()
                                .is_some_and(|arg| arg.text.parse::<Ipv4Addr>().is_ok()) =>
                    {
                        matches.push("<subnet mask>".into());
                    }
                    _ => {}
                }
            }
        }
        if depth == 0 {
            matches.extend(extension);
        }
        if depth == 0 && !matches!(self.mode, Mode::User | Mode::Privileged) {
            matches.push("do".into());
        }
        if let Some(prefix) = partial {
            let prefix = prefix.to_ascii_lowercase();
            matches.retain(|word| word.to_ascii_lowercase().starts_with(&prefix));
        }
        matches.sort_unstable();
        matches.dedup();
        matches
    }

    pub fn complete(&self, project: &Project, device: NodeId, line: &str) -> Option<String> {
        let start = line
            .rfind(|c: char| c.is_ascii_whitespace())
            .map_or(0, |i| i + 1);
        let matches = self.suggestions(project, device, line);
        let choice = matches
            .iter()
            .find(|word| word.eq_ignore_ascii_case(&line[start..]))
            .or_else(|| {
                if matches.len() == 1 {
                    matches.first()
                } else {
                    None
                }
            })?;
        (!choice.starts_with('<')).then(|| format!("{}{choice} ", &line[..start]))
    }

    pub fn execute(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
    ) -> Result<Reply, Error> {
        self.execute_with_bindings(project, device, line, None)
    }

    /// The caller supplies authoritative bindings for this device only.
    /// None means this interpreter is not attached to a simulated runtime.
    pub fn execute_with_bindings(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
        bindings: Option<&[DhcpBinding]>,
    ) -> Result<Reply, Error> {
        self.execute_with_runtime(project, device, line, bindings, None)
    }

    pub fn execute_with_runtime(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
        bindings: Option<&[DhcpBinding]>,
        rip: Option<&[RipRoute]>,
    ) -> Result<Reply, Error> {
        self.execute_with_observations(project, device, line, bindings, rip, None)
    }

    pub fn execute_with_observations(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
        bindings: Option<&[DhcpBinding]>,
        rip: Option<&[RipRoute]>,
        security: Option<SecurityView<'_>>,
    ) -> Result<Reply, Error> {
        self.execute_with_view(
            project,
            device,
            line,
            RuntimeView {
                bindings,
                rip,
                security,
                ..RuntimeView::default()
            },
        )
    }

    pub fn execute_with_view(
        &mut self,
        project: &mut Project,
        device: NodeId,
        line: &str,
        view: RuntimeView<'_>,
    ) -> Result<Reply, Error> {
        if self.auth_pending.is_some() {
            if project.powered(device) != Some(true) {
                return Err(Error::new(ErrorKind::DeviceUnpowered, 1));
            }
            if let Some(reply) = management_cli::prompt_input(self, project, device, line)? {
                return Ok(reply);
            }
        }
        if settings::is_command(line) {
            let node = project
                .node(device)
                .ok_or(Error::new(ErrorKind::DeviceNotSupported, 1))?;
            let managed = matches!(node.profile, Profile::Router | Profile::Switch);
            let can_edit = !managed || matches!(self.mode, Mode::Privileged | Mode::Global);
            let output = settings::execute(project, device, line, can_edit).map_err(|error| {
                Error::new(
                    match error {
                        settings::Problem::DeviceOff => ErrorKind::DeviceUnpowered,
                        settings::Problem::Permission => ErrorKind::UnknownCommand,
                        settings::Problem::UnknownSetting | settings::Problem::Syntax => {
                            ErrorKind::UnknownCommand
                        }
                        settings::Problem::InvalidValue | settings::Problem::Rejected => {
                            ErrorKind::ConfigurationRejected
                        }
                    },
                    1,
                )
            })?;
            return Ok(Reply { output });
        }
        if !matches!(self.mode, Mode::User | Mode::Privileged)
            && let Some(rest) = do_tail(line)
        {
            let mut shadow = self.clone();
            shadow.mode = Mode::Privileged;
            shadow.interface_range.clear();
            // Bound and validate the entire line, including the prefix.
            tokens(line)?;
            if rest.trim_end().ends_with('?') {
                let prefix = line.trim_end().strip_suffix('?').unwrap_or("");
                let choices = self.suggestions(project, device, prefix);
                return Ok(Reply {
                    output: format!("{}\n", choices.join("\n")),
                });
            }
            let words = tokens(rest)?;
            let profile = project
                .node(device)
                .ok_or(Error::new(ErrorKind::DeviceNotSupported, 1))?
                .profile;
            let (operation, _) = parse(Mode::Privileged, profile, &words, rest.len() + 1)?;
            if !words
                .first()
                .is_some_and(|word| "show".starts_with(&word.text.to_ascii_lowercase()))
                && !matches!(
                    operation,
                    Op::Ping | Op::Traceroute | Op::PingV6 | Op::TracerouteV6
                )
            {
                return Err(Error::new(ErrorKind::UnknownCommand, 1));
            }
            let reply = shadow.execute_with_view(project, device, rest, view)?;
            self.diagnostic_trace = shadow.diagnostic_trace;
            return Ok(reply);
        }
        let RuntimeView {
            bindings,
            rip,
            ripng,
            ospfv2,
            ospfv3,
            eigrp,
            security,
            diagnostics_project: _,
            diagnostics_rip: _,
            packet_trace: _,
        } = view;
        let Some(node) = project.node(device) else {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        };
        let supports_svi = node.supports_management_svi();
        let profile = node.profile;
        let ports = node.ports();
        if !matches!(profile, Profile::Router | Profile::Switch)
            && (line.trim().eq_ignore_ascii_case("help") || line.trim() == "?")
        {
            return Ok(Reply {
                output: settings::help(),
            });
        }
        if !matches!(profile, Profile::Router | Profile::Switch) {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        }
        if project.powered(device) == Some(false) {
            return Err(Error::new(ErrorKind::DeviceUnpowered, 1));
        }
        if line.trim().eq_ignore_ascii_case("help") || line.trim_end().ends_with('?') {
            let prefix = if line.trim().eq_ignore_ascii_case("help") {
                ""
            } else {
                line.trim_end().strip_suffix('?').unwrap_or("")
            };
            tokens(line)?;
            let choices = self.suggestions(project, device, prefix);

            let output = if choices.is_empty() {
                "No available completion.
"
                .into()
            } else {
                format!(
                    "{}
",
                    choices.join(
                        "
"
                    )
                )
            };
            return Ok(Reply { output });
        }
        let input = tokens(line)?;
        if input.is_empty() {
            return Ok(Reply::default());
        }
        let (op, argument) = parse(self.mode, profile, &input, line.len() + 1)?;
        let mut reply = Reply::default();
        if let Op::Management(operation) = op {
            // Validate and apply management independently of interface ranges.
            self.interface_range.clear();
            return management_cli::execute(
                self,
                project,
                device,
                operation,
                argument,
                input[0].column,
            );
        }
        if op == Op::InterfaceRange {
            let selection = diagnostics::parse_interface_range(ports, argument)?;
            self.mode = Mode::Interface(selection[0]);
            self.interface_range = selection;
            self.dot1q = None;
            return Ok(reply);
        }
        if !self.interface_range.is_empty() {
            if matches!(op, Op::NatRole(..)) {
                return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
            }
            if matches!(
                op,
                Op::Exit | Op::End | Op::Interface | Op::EnterSwitchInterface
            ) {
                self.interface_range.clear();
            } else {
                // A range command is one transaction: never leave partially
                // configured ports if validation of a later member fails.
                let mut staged = project.clone();
                for port in self.interface_range.iter().copied() {
                    let mut child = self.clone();
                    child.interface_range.clear();
                    child.mode = Mode::Interface(port);
                    let result = child.execute_with_view(&mut staged, device, line, view)?;
                    if child.mode != Mode::Interface(port) {
                        return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                    }
                    reply.output.push_str(&result.output);
                }
                *project = staged;
                return Ok(reply);
            }
        }
        if op.is_physical_command() {
            return self.execute_physical(project, device, op, argument, view);
        }
        if op.is_nat_command() {
            return self.execute_nat(project, device, op, argument, view);
        }
        if op.is_routing_config() {
            return self.execute_routing_config(project, device, op, argument);
        }
        if op.is_ipv6_config() {
            return self.execute_ipv6_config(project, device, op, argument);
        }
        if op.is_diagnostic() {
            return self.execute_diagnostics(project, device, op, argument, view);
        }
        if op.is_discovery() {
            return self.execute_discovery(project, device, op, input[0].column);
        }
        if op.is_port_security() {
            return self.execute_port_security(project, device, op, argument, input[0].column);
        }
        if op.is_bundle() {
            return self.execute_bundle(project, device, op, argument, input[0].column);
        }
        if op.is_tree() {
            return self.execute_tree(project, device, op, argument, input[0].column);
        }
        if op.is_vtp() {
            return self.execute_vtp(project, device, op, argument, input[0].column);
        }
        if op.is_vlan() {
            return self.execute_vlan(project, device, profile, op, argument, input[0].column);
        }
        if op.is_acl() {
            return self.execute_acl(project, device, op, argument, input[0].column, security);
        }
        if op.is_inspection() {
            return self.execute_inspection(
                project,
                device,
                op,
                argument,
                input[0].column,
                security,
            );
        }
        if matches!(self.mode, Mode::Subinterface(_)) && matches!(op, Op::Exit | Op::End) {
            self.dot1q = None;
        }
        if self.mode == Mode::Acl && matches!(op, Op::Exit | Op::End) {
            self.acl = None;
        }
        if self.mode == Mode::Dhcp && matches!(op, Op::Exit | Op::End) {
            self.commit_dhcp(project, device, input[0].column)?;
        }
        match op {
            Op::Cme(operation) => self.execute_cme(
                project,
                device,
                operation,
                argument,
                &mut reply,
                input[0].column,
            )?,
            Op::EigrpShow(table) => eigrp::show(&mut reply.output, project, device, table, eigrp),
            Op::Eigrp(mode) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                };
                eigrp::configure(
                    project,
                    Endpoint { node: device, port },
                    mode,
                    argument,
                    input[0].column,
                )?;
            }
            Op::OspfShow(version, table) => {
                let state = match version {
                    ospf::Version::V2 => ospfv2,
                    ospf::Version::V3 => ospfv3,
                };
                ospf::show(&mut reply.output, project, device, version, table, state);
            }
            Op::Ospf(version, mode) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                };
                ospf::configure(
                    project,
                    Endpoint { node: device, port },
                    version,
                    mode,
                    argument,
                    input[0].column,
                )?;
            }
            Op::RipngMode(mode) => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                };
                let at = Endpoint { node: device, port };
                if !project.permits_ripng(at) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                }
                project
                    .cli_set_running_ripng_mode(at, mode)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::DhcpRelay(_) | Op::DhcpHelperRemove => {
                let enable = op == Op::DhcpRelay(true);
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                };
                let at = Endpoint { node: device, port };
                if !project.permits_dhcp_relay(at) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                }
                let relay = if enable {
                    Some(
                        netlab_topology::dhcp_relay::Relay::new(parse_ipv4(argument[0])?)
                            .ok_or_else(|| {
                                Error::new(ErrorKind::ConfigurationRejected, argument[0].column)
                            })?,
                    )
                } else {
                    if let Some(token) = argument.first()
                        && project.dhcp_relay(at, false).map(|r| r.server())
                            != Some(parse_ipv4(*token)?)
                    {
                        return Err(Error::new(ErrorKind::ConfigurationRejected, token.column));
                    }
                    None
                };
                project
                    .cli_set_running_dhcp_relay(at, relay)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::ShowDhcpRelay => {
                let mut configured = false;
                for (port, descriptor) in interfaces(ports) {
                    let at = Endpoint { node: device, port };
                    let Some(relay) = project.dhcp_relay(at, false) else {
                        continue;
                    };
                    let status = if project.active_dhcp_relay(at).is_some() {
                        "interface ready"
                    } else {
                        "inactive"
                    };
                    let _ = writeln!(
                        reply.output,
                        "{}  {}  {status}",
                        descriptor.name,
                        relay.server()
                    );
                    configured = true;
                }
                if !configured {
                    reply.output.push_str("No virtual DHCP relay configured.\n");
                }
            }
            Op::RipngShow => match ripng {
                RipngView::Idle => reply
                    .output
                    .push_str("Virtual RIPng clock has not started.\n"),
                RipngView::Advancing => {
                    reply.output.push_str("Virtual RIPng clock is advancing.\n")
                }
                RipngView::Ready(session) => {
                    let _ = writeln!(
                        reply.output,
                        "RIPng tick {}: R = learned, R! = withdrawn",
                        session.time().0
                    );
                    let mut count = 0;
                    for row in session.routes(device) {
                        let Some(interface) = descriptor_name(ports, row.interface.port) else {
                            continue;
                        };
                        let flag = if row.metric == netlab_packet_core::ripng::UNREACHABLE {
                            "R!"
                        } else {
                            "R "
                        };
                        let _ = writeln!(
                            reply.output,
                            "{flag} {}/{} [120/{}] via {}, {interface}",
                            row.network.address(),
                            row.network.prefix(),
                            row.metric,
                            row.next_hop,
                        );
                        count += 1;
                    }
                    if count == 0 {
                        reply.output.push_str("No learned RIPng routes.\n");
                    }
                }
            },
            Op::RipEnter
            | Op::RipRemove
            | Op::RipVersion
            | Op::RipClassless
            | Op::RipNetwork
            | Op::RipUnnetwork
            | Op::RipPassive
            | Op::RipUnpassive => {
                self.execute_rip(project, device, op, argument, input[0].column)?;
            }
            Op::DhcpEnter
            | Op::DhcpRemove
            | Op::DhcpExclude
            | Op::DhcpUnexclude
            | Op::DhcpNetwork
            | Op::DhcpRouter
            | Op::DhcpDns
            | Op::DhcpTftp
            | Op::DhcpReservation
            | Op::DhcpUnreserve
            | Op::ShowDhcpPools => self.execute_dhcp(project, device, op, argument, &mut reply)?,
            Op::ShowDhcpBindings => {
                let rows = bindings.ok_or(Error::new(
                    ErrorKind::DhcpRuntimeUnavailable,
                    input[0].column,
                ))?;
                let _ = writeln!(
                    reply.output,
                    "IP address       Client ID           Expiry tick"
                );
                for row in rows {
                    let [a, b, c, d, e, f] = row.client_mac;
                    let _ = writeln!(
                        reply.output,
                        "{:<16} {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}   {}",
                        row.address, row.expires_at_tick
                    );
                }
            }
            Op::DhcpAbort => {
                self.dhcp = None;
                self.mode = Mode::Global;
            }
            Op::Enable => {
                if project
                    .management(device, false)
                    .is_some_and(|config| config.enable_credential().is_some())
                {
                    self.auth_pending = Some(management_cli::Pending::Enable);
                } else {
                    self.mode = Mode::Privileged;
                }
            }
            Op::End => self.mode = Mode::Privileged,
            Op::Management(_) => unreachable!(),
            Op::Disable => self.mode = Mode::User,
            Op::Configure => self.mode = Mode::Global,
            Op::Exit => {
                self.mode = match self.mode {
                    Mode::User | Mode::Privileged => Mode::User,
                    Mode::Global => Mode::Privileged,
                    Mode::Interface(_)
                    | Mode::Subinterface(_)
                    | Mode::SwitchInterface(_)
                    | Mode::Dhcp
                    | Mode::Rip
                    | Mode::OspfProcess(_)
                    | Mode::EigrpProcess(_)
                    | Mode::Vlan(_)
                    | Mode::Acl
                    | Mode::Telephony
                    | Mode::EphoneDn(_)
                    | Mode::DialPeer(_)
                    | Mode::Line(_) => Mode::Global,
                }
            }
            Op::Interface => {
                let arg = argument[0];
                let mode = if supports_svi
                    && arg
                        .text
                        .get(..4)
                        .is_some_and(|p| p.eq_ignore_ascii_case("vlan"))
                    && arg.text.len() > 4
                {
                    Mode::SwitchInterface(svi::parse_id(Token {
                        text: &arg.text[4..],
                        column: arg.column + 4,
                    })?)
                } else if arg.text.contains('.') {
                    Mode::Subinterface(subinterface::parse_id(ports, profile, arg)?)
                } else {
                    let port = resolve_interface(ports, arg.text)
                        .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))?;
                    Mode::Interface(port)
                };
                self.dot1q = None;
                self.mode = mode;
            }
            Op::EnterSwitchInterface | Op::RemoveSwitchInterface => {
                let arg = argument[0];
                if !supports_svi {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, arg.column));
                }
                let id = svi::parse_id(arg)?;
                if op == Op::EnterSwitchInterface {
                    self.mode = Mode::SwitchInterface(id);
                    self.dot1q = None;
                } else {
                    svi::edit(project, device, id, svi::Edit::Address(None), arg.column)?;
                    project
                        .set_running_svi_description(device, id, None)
                        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
                }
            }
            Op::Dot1q => self.configure_dot1q(project, device, argument[0])?,
            Op::RemoveSubinterface => {
                let arg = argument[0];
                if supports_svi
                    && arg
                        .text
                        .get(..4)
                        .is_some_and(|p| p.eq_ignore_ascii_case("vlan"))
                    && arg.text.len() > 4
                {
                    let vlan = svi::parse_id(Token {
                        text: &arg.text[4..],
                        column: arg.column + 4,
                    })?;
                    svi::edit(project, device, vlan, svi::Edit::Address(None), arg.column)?;
                    project
                        .set_running_svi_description(device, vlan, None)
                        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
                } else {
                    let id = subinterface::parse_id(ports, profile, arg)?;
                    subinterface::set_address(project, device, id, None, arg.column)?;
                }
            }
            Op::Hostname => {
                let arg = argument[0];
                if !Project::valid_device_hostname(arg.text) {
                    return Err(Error::new(ErrorKind::InvalidHostname, arg.column));
                }
                project
                    .cli_set_running_hostname(device, Some(arg.text.into()))
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
            }
            Op::Description(set) => {
                let value = set.then(|| {
                    argument
                        .iter()
                        .map(|token| token.text)
                        .collect::<Vec<_>>()
                        .join(" ")
                });
                let result = match self.mode {
                    Mode::Interface(port) => project
                        .set_running_interface_description(Endpoint { node: device, port }, value),
                    Mode::SwitchInterface(vlan) => {
                        project.set_running_svi_description(device, vlan, value)
                    }
                    _ => return Err(Error::new(ErrorKind::UnknownCommand, input[0].column)),
                };
                result
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::Address | Op::ClearAddress => {
                if let Mode::SwitchInterface(id) = self.mode {
                    let address = if op == Op::Address {
                        Some(parse_interface_address(argument)?)
                    } else {
                        None
                    };
                    svi::edit(
                        project,
                        device,
                        id,
                        svi::Edit::Address(address),
                        input[0].column,
                    )?;
                    return Ok(reply);
                }
                if let Mode::Subinterface(id) = self.mode {
                    self.subinterface_address(project, device, id, op, argument, input[0].column)?;
                    return Ok(reply);
                }
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                let end = Endpoint { node: device, port };
                if !project.permits_interface_ipv4(end) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                }
                let value = if op == Op::Address {
                    Some(parse_interface_address(argument)?)
                } else {
                    None
                };
                project
                    .cli_set_running_interface_ipv4(end, value)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::AddRoute | Op::RemoveRoute => {
                use netlab_topology::routing::{Network, Static};
                let destination = Network::new(parse_ipv4(argument[0])?, parse_mask(argument[1])?)
                    .ok_or(Error::new(ErrorKind::InvalidIpv4, argument[0].column))?;
                let next_hop = parse_ipv4(argument[2])?;
                if !HostIpv4::valid_address(next_hop) {
                    return Err(Error::new(ErrorKind::InvalidIpv4, argument[2].column));
                }
                let mut table = project
                    .static_routes(device, false)
                    .cloned()
                    .unwrap_or_default();
                let route = Static {
                    destination,
                    next_hop,
                };
                let rejected = |_| Error::new(ErrorKind::ConfigurationRejected, input[0].column);
                if op == Op::AddRoute {
                    table.put(route).map_err(rejected)?;
                } else if table.iter().any(|&r| r == route) {
                    table.remove(destination);
                }
                project
                    .cli_set_running_static_routes(device, table)
                    .map_err(rejected)?;
            }
            Op::ShowRoutes => {
                if let Some(arg) = argument.first() {
                    return physical_cli::route_lookup(project, device, *arg, view);
                }
                use netlab_topology::routing::{Network, resolve_next_hop};
                let links = project.active_routed_links(device);
                reply
                    .output
                    .push_str("C = connected, S = static, ! = unresolved\n");
                for &(endpoint, ip) in &links {
                    let Some(net) = Network::containing(ip.address(), ip.prefix()) else {
                        continue;
                    };
                    let intf = descriptor_name(ports, endpoint.port).unwrap_or_default();
                    let _ = writeln!(
                        reply.output,
                        "C  {}/{} via {intf}",
                        net.address(),
                        net.prefix()
                    );
                }
                if let Some(routes) = project.static_routes(device, false) {
                    for route in routes.iter() {
                        let intf = resolve_next_hop(&links, route.next_hop)
                            .and_then(|endpoint| descriptor_name(ports, endpoint.port));
                        let mark = if intf.is_some() { "S " } else { "S!" };
                        let _ = write!(
                            reply.output,
                            "{mark} {}/{} via {}",
                            route.destination.address(),
                            route.destination.prefix(),
                            route.next_hop
                        );
                        if let Some(intf) = intf {
                            let _ = write!(reply.output, ", {intf}");
                        }
                        reply.output.push('\n');
                    }
                }
                if let Some(config) = project.rip_config(device, false) {
                    if let Some(rows) = rip {
                        reply.output.push_str("R = RIP candidate, R! = withdrawn\n");
                        for row in rows.iter().take(512) {
                            if !(1..=16).contains(&row.metric) {
                                continue;
                            }
                            let Some(interface) = descriptor_name(ports, row.port) else {
                                continue;
                            };
                            let mark = if row.metric == 16 { "R!" } else { "R " };
                            let _ = writeln!(
                                reply.output,
                                "{mark} {}/{} [120/{}] via {}, {interface}",
                                row.destination.address(),
                                row.destination.prefix(),
                                row.metric,
                                row.next_hop,
                            );
                        }
                    } else {
                        reply.output.push_str(match config.version() {
                            netlab_topology::rip::Version::V1 => {
                                "RIPv1 enabled; virtual RIP clock has not started.\n"
                            }
                            netlab_topology::rip::Version::V2 => {
                                "RIPv2 enabled; virtual RIP clock has not started.\n"
                            }
                        });
                    }
                }
                if interfaces(ports).any(|(port, _)| {
                    project
                        .ospf_interface(Endpoint { node: device, port }, ospf::Version::V2, false)
                        .is_some()
                }) {
                    ospf::show(
                        &mut reply.output,
                        project,
                        device,
                        ospf::Version::V2,
                        ospf::Table::Route,
                        ospfv2,
                    );
                }
                if interfaces(ports).any(|(port, _)| {
                    project
                        .eigrp_interface(Endpoint { node: device, port }, false)
                        .is_some()
                }) {
                    eigrp::show(
                        &mut reply.output,
                        project,
                        device,
                        eigrp::Table::Route,
                        eigrp,
                    );
                }
            }
            Op::Save => project
                .cli_copy_running_to_startup(device)
                .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?,
            Op::Reload => {
                project
                    .cli_restore_startup(device)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
                self.mode = Mode::User;
                self.nat_draft = None;
            }
            Op::ShowRunning | Op::ShowStartup => {
                reply.output = config_text(project, device, op == Op::ShowStartup);
            }
            Op::Shutdown | Op::EnablePort => {
                if let Mode::SwitchInterface(id) = self.mode {
                    svi::edit(
                        project,
                        device,
                        id,
                        svi::Edit::Enabled(op == Op::EnablePort),
                        input[0].column,
                    )?;
                    return Ok(reply);
                }
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                project
                    .cli_set_running_port(Endpoint { node: device, port }, op == Op::EnablePort)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::ShowInterfaces => {
                let selected = argument
                    .first()
                    .map(|token| {
                        resolve_interface(ports, token.text)
                            .ok_or(Error::new(ErrorKind::UnexpectedArgument, token.column))
                    })
                    .transpose()?;
                if let Some(token) = argument.get(1) {
                    if profile == Profile::Switch && token.text.eq_ignore_ascii_case("switchport") {
                        return self.execute_physical(
                            project,
                            device,
                            Op::ShowInterfaceSwitchport,
                            &argument[..1],
                            view,
                        );
                    }
                    return Err(Error::new(ErrorKind::UnexpectedArgument, token.column));
                }
                if selected.is_none()
                    && let Some(config) = project.switch_interfaces(device, false)
                {
                    svi::write_summary(&mut reply.output, config);
                }
                for (port, descriptor) in interfaces(ports)
                    .filter(|(port, _)| selected.is_none_or(|selected| selected == *port))
                {
                    let endpoint = Endpoint { node: device, port };
                    let admin = if project.enabled(endpoint, false) == Some(true) {
                        "up"
                    } else {
                        "down"
                    };
                    let oper = project.link_state(endpoint);
                    let _ = writeln!(
                        reply.output,
                        "{} admin {admin} oper {oper:?}",
                        descriptor.name
                    );
                    if selected.is_some() {
                        physical_cli::write_details(
                            &mut reply.output,
                            project,
                            endpoint,
                            view.packet_trace.or(Some(&self.diagnostic_trace)),
                        );
                    }
                }
                if let Some(config) = project.subinterfaces(device, false) {
                    for entry in config
                        .interfaces()
                        .iter()
                        .filter(|entry| selected.is_none_or(|selected| selected == entry.id.parent))
                    {
                        if let Some(name) = ports.get(entry.id.parent) {
                            let _ = writeln!(
                                reply.output,
                                "{}.{} dot1Q IPv4 {}/{} parent oper {:?}",
                                name.name,
                                u16::from(entry.id.vlan),
                                entry.ipv4.address(),
                                entry.ipv4.prefix(),
                                project.link_state(Endpoint {
                                    node: device,
                                    port: entry.id.parent
                                })
                            );
                        }
                    }
                }
            }
            _ => return Err(Error::new(ErrorKind::UnknownCommand, input[0].column)),
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn catalog_keeps_interface_indices_aliases_and_console_separate() {
        for profile in [
            Profile::Computer,
            Profile::Server,
            Profile::Router,
            Profile::Switch,
        ] {
            for (index, descriptor) in profile.port_descriptors().iter().enumerate() {
                let idx = index as u16;
                assert_eq!(profile.ports()[index], descriptor.medium);
                if let Some(short) = descriptor.short {
                    assert_eq!(
                        interface_name(profile, idx).as_deref(),
                        Some(descriptor.name)
                    );
                    for name in std::iter::once(descriptor.name)
                        .chain(std::iter::once(short))
                        .chain(descriptor.aliases.iter().copied())
                    {
                        assert_eq!(
                            resolve_interface(profile.port_layout(), &name.to_ascii_uppercase()),
                            Some(idx)
                        );
                    }
                } else {
                    assert!(interface_name(profile, idx).is_none());
                    assert!(resolve_interface(profile.port_layout(), descriptor.name).is_none());
                }
            }
        }
        assert_eq!(
            resolve_interface(Profile::Router.port_layout(), "s0/0"),
            Some(2)
        );
        assert_eq!(
            resolve_interface(Profile::Switch.port_layout(), "fa0/7"),
            Some(7)
        );
        assert_eq!(
            resolve_interface(Profile::Switch.port_layout(), "fa0/8"),
            None
        );
        assert_eq!(
            resolve_interface(Profile::Router.port_layout(), "fa0/1"),
            None
        );
    }

    use super::*;
    use netlab_topology::{Applied, Command, Position};

    pub(crate) fn add(project: &mut Project, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = project
            .apply(Command::Add {
                profile,
                name: "Router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device")
        };
        id
    }

    #[test]
    fn eigrp_console_validates_and_round_trips_only_running_configuration() {
        let mut project = Project::default();
        let r = add(&mut project, Profile::Router);
        let other = add(&mut project, Profile::Router);
        let sw = add(&mut project, Profile::Switch);
        let a = Endpoint { node: r, port: 0 };
        let b = Endpoint { node: r, port: 1 };
        let mut cli = Session {
            mode: Mode::Interface(0),
            ..Session::default()
        };
        for (port, line) in [
            (0, "ip eigrp active 65535 100000 10"),
            (1, "ip eigrp passive 65535 10000 20"),
        ] {
            cli.mode = Mode::Interface(port);
            cli.execute(&mut project, r, line).unwrap();
        }
        let active = project.eigrp_interface(a, false).unwrap();
        let passive = project.eigrp_interface(b, false).unwrap();
        let before = project.clone();
        assert_eq!(project.eigrp_interface(a, true), None);
        for line in [
            "ip eigrp active 0 100000 10",
            "ip eigrp active 65536 100000 10",
            "ip eigrp active 65535 0 10",
            "ip eigrp active 65535 4294967296 10",
            "ip eigrp passive 65535 10000 +20",
            "ip eigrp passive 65535 10000 0",
            "ip eigrp passive 65535 10000",
            "ip eigrp passive 7 10000 10",
        ] {
            assert!(cli.execute(&mut project, r, line).is_err(), "{line}");
            assert_eq!(project, before);
        }
        cli.mode = Mode::Interface(2);
        assert!(
            cli.execute(&mut project, r, "ip eigrp active 65535 10000 20")
                .is_err()
        );
        cli.mode = Mode::Interface(0);
        assert!(
            cli.execute(&mut project, sw, "ip eigrp active 65535 10000 20")
                .is_err()
        );
        assert_eq!(project, before);
        cli.execute(&mut project, r, "end").unwrap();
        cli.execute(&mut project, r, "write memory").unwrap();
        let saved = export_config(&project, r, true).unwrap();
        assert!(saved.contains(" ip eigrp active 65535 100000 10"));
        assert!(saved.contains(" ip eigrp passive 65535 10000 20"));
        preflight_config(&project, other, &saved)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        let ports = [
            Endpoint {
                node: other,
                port: 0,
            },
            Endpoint {
                node: other,
                port: 1,
            },
        ];
        assert_eq!(
            [
                project.eigrp_interface(ports[0], false),
                project.eigrp_interface(ports[1], false)
            ],
            [Some(active), Some(passive)]
        );
        assert_eq!(project.eigrp_interface(ports[0], true), None);
        assert!(
            preflight_config(
                &project,
                other,
                "interface g0/0\n ip eigrp active 7 100 1\ninterface g0/1\n ip eigrp active 8 100 1"
            )
            .is_err()
        );
        assert_eq!(project.eigrp_interface(ports[0], false), Some(active));
        preflight_config(&project, other, "hostname Clear")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert!(
            ports
                .into_iter()
                .all(|port| project.eigrp_interface(port, false).is_none())
        );
        cli.mode = Mode::Interface(0);
        cli.execute(&mut project, r, "no ip eigrp").unwrap();
        assert_eq!(project.eigrp_interface(a, false), None);
        assert_eq!(project.eigrp_interface(a, true), Some(active));
        cli.execute(&mut project, r, "end").unwrap();
        cli.execute(&mut project, r, "reload").unwrap();
        assert_eq!(project.eigrp_interface(a, false), Some(active));
    }

    #[test]
    fn eigrp_show_rejects_foreign_state_and_displays_only_received_routes() {
        use netlab_topology::eigrp::{Interface, Mode as LinkMode};
        let mut project = Project::default();
        let left = add(&mut project, Profile::Router);
        let right = add(&mut project, Profile::Router);
        let pc = add(&mut project, Profile::Computer);
        let a = Endpoint {
            node: left,
            port: 0,
        };
        let b = Endpoint {
            node: right,
            port: 0,
        };
        let lan = Endpoint {
            node: right,
            port: 1,
        };
        for (a, b) in [(a, b), (lan, Endpoint { node: pc, port: 0 })] {
            project
                .apply(Command::Connect { a, b, cable: None })
                .unwrap();
        }
        for (port, address, mode) in [
            (a, "192.0.2.1", LinkMode::Active),
            (b, "192.0.2.2", LinkMode::Active),
            (lan, "198.51.100.1", LinkMode::Passive),
        ] {
            project
                .set_running_interface_ipv4(port, HostIpv4::new(address.parse().unwrap(), 24).ok())
                .unwrap();
            project
                .set_running_eigrp_interface(
                    port,
                    Some(Interface {
                        asn: 7.try_into().unwrap(),
                        mode,
                        bandwidth_kbps: 100_000.try_into().unwrap(),
                        delay_tens_us: 10.try_into().unwrap(),
                    }),
                )
                .unwrap();
        }
        let before = project.clone();
        let mut cli = Session::default();
        let mut run = |view, line| {
            cli.execute_with_view(
                &mut project,
                left,
                line,
                RuntimeView {
                    eigrp: view,
                    ..RuntimeView::default()
                },
            )
            .unwrap()
            .output
        };
        let mut empty = before.clone();
        empty.set_running_eigrp_interface(a, None).unwrap();
        let foreign = netlab_packet_core::eigrp::Session::new(&empty).unwrap();
        let mut live = netlab_packet_core::eigrp::Session::new(&before).unwrap();
        assert!(run(EigrpView::Ready(&foreign), "show ip route eigrp").contains("has not started"));
        assert!(run(EigrpView::Advancing, "show ip eigrp neighbors").contains("advancing"));
        assert!(
            run(EigrpView::Ready(&live), "show ip eigrp neighbors").contains("No EIGRP neighbors")
        );
        for tick in [10_000, 60_000] {
            let mut target = live.now();
            target.0 = tick;
            live.advance(target).unwrap();
            let mut query = |line| {
                cli.execute_with_view(
                    &mut project,
                    left,
                    line,
                    RuntimeView {
                        eigrp: EigrpView::Ready(&live),
                        ..RuntimeView::default()
                    },
                )
                .unwrap()
                .output
            };
            assert!(
                query("show ip eigrp neighbors")
                    .contains("192.0.2.2 AS 7 mutual, GigabitEthernet0/0")
            );
            let routes = query("show ip route eigrp");
            if tick == 10_000 {
                assert!(routes.contains("No learned EIGRP routes"));
            } else {
                assert!(routes.contains("D 198.51.100.0/24 metric 30720 via 192.0.2.2, GigabitEthernet0/0, hops 1, MTU 1500"));
            }
            assert_eq!(live.now().0, tick);
        }
        assert_eq!(project, before);
    }

    #[test]
    fn ospf_show_reads_only_delivered_state_for_the_requested_family() {
        use netlab_topology::{
            Command,
            ipv6::{Address, Interface},
            ospf::{Interface as OspfInterface, Mode as LinkMode, Version},
        };
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let peer = add(&mut project, Profile::Router);
        let a = Endpoint {
            node: router,
            port: 0,
        };
        let b = Endpoint {
            node: peer,
            port: 0,
        };
        let stub = Endpoint {
            node: peer,
            port: 1,
        };
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
        let host = Endpoint {
            node: add(&mut project, Profile::Computer),
            port: 0,
        };
        project
            .apply(Command::Connect {
                a: stub,
                b: host,
                cable: None,
            })
            .unwrap();
        for (port, v4, global, local, mode) in [
            (a, "192.0.2.1", "2001:db8:2::1", "fe80::a", LinkMode::Active),
            (b, "192.0.2.2", "2001:db8:2::2", "fe80::b", LinkMode::Active),
            (
                stub,
                "198.51.100.1",
                "2001:db8:4::1",
                "fe80::c",
                LinkMode::Passive,
            ),
        ] {
            project
                .set_running_interface_ipv4(port, HostIpv4::new(v4.parse().unwrap(), 24).ok())
                .unwrap();
            project
                .set_running_interface_ipv6(
                    port,
                    Interface::new(
                        Address::new(global.parse().unwrap(), 64),
                        Address::new(local.parse().unwrap(), 64),
                    ),
                )
                .unwrap();
            for version in [Version::V2, Version::V3] {
                project
                    .set_running_ospf_interface(
                        port,
                        version,
                        Some(OspfInterface {
                            area: 7,
                            cost: 10.try_into().unwrap(),
                            mode,
                        }),
                    )
                    .unwrap();
            }
        }
        let mut cli = Session::default();
        let before = project.clone();
        let mut run = |view: RuntimeView<'_>, line: &str| {
            cli.execute_with_view(&mut project, router, line, view)
                .unwrap()
                .output
        };
        let mut v2 = netlab_packet_core::ospf::Session::new(&before, Version::V2).unwrap();
        let mut v3 = netlab_packet_core::ospf::Session::new(&before, Version::V3).unwrap();
        assert!(run(RuntimeView::default(), "show ipv6 route ospf").contains("has not started"));
        assert!(
            run(
                RuntimeView {
                    ospfv2: OspfView::Advancing,
                    ..RuntimeView::default()
                },
                "show ip ospf neighbor"
            )
            .contains("advancing")
        );
        assert!(
            run(
                RuntimeView {
                    ospfv3: OspfView::Ready(&v2),
                    ..RuntimeView::default()
                },
                "show ipv6 route ospf"
            )
            .contains("has not started")
        );
        for loop_index in 0..3 {
            let at = match loop_index {
                0 => 20_000,
                1 => 110_000,
                _ => 210_000,
            };
            let mut tick = v2.now();
            tick.0 = at;
            v2.advance(tick).unwrap();
            v3.advance(tick).unwrap();
            let view = RuntimeView {
                ospfv2: OspfView::Ready(&v2),
                ospfv3: OspfView::Ready(&v3),
                ..RuntimeView::default()
            };
            for (family, source, route) in [
                ("ip", "192.0.2.2", "198.51.100.0/24"),
                ("ipv6", "fe80::b", "2001:db8:4::/64"),
            ] {
                let peers = run(
                    view,
                    if family == "ip" {
                        "show ip ospf neighbor"
                    } else {
                        "show ipv6 ospf neighbor"
                    },
                );
                assert!(
                    peers.contains(if loop_index == 0 { "Init" } else { "TwoWay" }),
                    "{peers}"
                );
                assert!(
                    peers.contains(source) && peers.contains("GigabitEthernet0/0"),
                    "{peers}"
                );
                let db = run(
                    view,
                    if family == "ip" {
                        "show ip ospf database"
                    } else {
                        "show ipv6 ospf database"
                    },
                );
                let routes = run(
                    view,
                    if family == "ip" {
                        "show ip route ospf"
                    } else {
                        "show ipv6 route ospf"
                    },
                );
                assert_eq!(db.contains("Area 7 Router-LSA"), loop_index == 2, "{db}");
                assert_eq!(
                    db.contains("Intra-Area-Prefix-LSA"),
                    family == "ipv6" && loop_index == 2,
                    "{db}"
                );
                assert_eq!(routes.contains(route), loop_index == 2, "{routes}");
                if loop_index == 2 {
                    assert!(
                        routes.contains(&format!("cost 20 via {source}, GigabitEthernet0/0")),
                        "{routes}"
                    );
                }
            }
            assert_eq!(v2.now(), tick);
            assert_eq!(v3.now(), tick);
        }
        assert_eq!(project, before);
    }

    #[test]
    fn ospf_console_keeps_protocol_versions_and_startup_independent() {
        use ospf::{Mode as OspfMode, Version};
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let peer = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let a = Endpoint {
            node: router,
            port: 0,
        };
        let b = Endpoint {
            node: peer,
            port: 0,
        };
        let mut cli = Session::default();
        let run = |cli: &mut Session, project: &mut Project, line: &str| {
            cli.execute(project, router, line)
                .unwrap_or_else(|error| panic!("{line}: {error:?}"));
        };
        for line in [
            "enable",
            "conf t",
            "interface g0/0",
            "ip address 192.0.2.1 255.255.255.0",
            "ip ospf active 0 65535",
            "ipv6 ospf passive 4294967295 1",
        ] {
            run(&mut cli, &mut project, line);
        }
        let v2 = project.ospf_interface(a, Version::V2, false).unwrap();
        let v3 = project.ospf_interface(a, Version::V3, false).unwrap();
        assert_eq!(
            (v2.mode, v2.area, v2.cost.get()),
            (OspfMode::Active, 0, 65535)
        );
        assert_eq!(
            (v3.mode, v3.area, v3.cost.get()),
            (OspfMode::Passive, u32::MAX, 1)
        );
        assert_eq!(project.ospf_interface(a, Version::V3, true), None);
        let previous = project.clone();
        for line in [
            "ip ospf active 4294967296 1",
            "ip ospf passive 0 0",
            "ip ospf active 0 65536",
            "ipv6 ospf active +0 1",
            "ipv6 ospf passive 0",
        ] {
            assert!(cli.execute(&mut project, router, line).is_err(), "{line}");
            assert_eq!(project, previous);
        }
        assert!(
            preflight_config(
                &project,
                peer,
                "interface g0/0
 ip ospf active 0 0"
            )
            .is_err()
        );
        assert_eq!(project, previous);
        for line in ["exit", "interface s0/0"] {
            run(&mut cli, &mut project, line);
        }
        assert_eq!(
            cli.execute(&mut project, router, "ip ospf active 0 1")
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedInterface
        );
        let mut forbidden = Session {
            mode: Mode::Interface(0),
            ..Session::default()
        };
        assert!(
            forbidden
                .execute(&mut project, switch, "ipv6 ospf passive 0 1")
                .is_err()
        );

        for line in ["end", "write memory"] {
            run(&mut cli, &mut project, line);
        }
        let saved = export_config(&project, router, true).unwrap();
        assert!(saved.contains(
            " ip ospf active 0 65535
"
        ));
        assert!(saved.contains(
            " ipv6 ospf passive 4294967295 1
"
        ));
        preflight_config(&project, peer, &saved)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.ospf_interface(b, Version::V2, false), Some(v2));
        assert_eq!(project.ospf_interface(b, Version::V3, false), Some(v3));
        assert_eq!(
            project.interface_ipv4(b, false),
            project.interface_ipv4(a, false)
        );
        assert_eq!(project.ospf_interface(b, Version::V2, true), None);
        preflight_config(&project, peer, "hostname Clean")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.ospf_interface(b, Version::V2, false), None);
        assert_eq!(project.ospf_interface(b, Version::V3, false), None);

        for line in ["conf t", "interface g0/0", "no ip ospf", "end"] {
            run(&mut cli, &mut project, line);
        }
        assert_eq!(project.ospf_interface(a, Version::V2, false), None);
        assert_eq!(project.ospf_interface(a, Version::V2, true), Some(v2));
        assert_eq!(project.ospf_interface(a, Version::V3, false), Some(v3));
        run(&mut cli, &mut project, "reload");
        assert_eq!(project.ospf_interface(a, Version::V2, false), Some(v2));
    }

    #[test]
    fn dhcp_relay_console_preserves_running_startup_and_suspended_exports() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let peer = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let a = Endpoint {
            node: router,
            port: 0,
        };
        let b = Endpoint {
            node: peer,
            port: 0,
        };
        project
            .apply(netlab_topology::Command::Connect {
                a,
                b: Endpoint {
                    node: switch,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        let mut cli = Session::default();
        for line in [
            "enable",
            "conf t",
            "interface g0/0",
            "ip address 192.0.2.1 255.255.255.0",
            "ip dhcp relay 198.51.100.2",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        let relay = project.dhcp_relay(a, false).unwrap();
        assert_eq!(relay.server().to_string(), "198.51.100.2");
        assert_eq!(project.dhcp_relay(a, true), None);
        let previous = project.clone();
        for line in [
            "ip dhcp relay",
            "ip dhcp relay 255.255.255.255",
            "ip dhcp relay 192.0.2.2",
            "no ip dhcp relay 198.51.100.2",
        ] {
            assert!(cli.execute(&mut project, router, line).is_err(), "{line}");
            assert_eq!(project, previous);
        }
        cli.execute(&mut project, router, "end").unwrap();
        let before = cli
            .execute(&mut project, router, "show ip dhcp relay")
            .unwrap()
            .output;
        assert!(before.contains("198.51.100.2  interface ready"), "{before}");
        cli.execute(&mut project, router, "write memory").unwrap();
        assert_eq!(project.dhcp_relay(a, true), Some(relay));
        for line in ["conf t", "interface s0/0"] {
            cli.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(
            cli.execute(&mut project, router, "ip dhcp relay 198.51.100.2")
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedInterface
        );
        for line in [
            "exit",
            "interface g0/0",
            "ip address 198.51.100.1 255.255.255.0",
            "end",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        let after = cli
            .execute(&mut project, router, "show ip dhcp relay")
            .unwrap()
            .output;
        assert!(after.contains("198.51.100.2  inactive"), "{after}");
        assert_eq!(project.dhcp_relay(a, false), Some(relay));
        let running = export_config(&project, router, false).unwrap();
        assert!(running.contains(" ip dhcp relay 198.51.100.2\n ip address 198.51.100.1"));
        preflight_config(&project, peer, &running)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.dhcp_relay(b, false), Some(relay));
        assert_eq!(
            project.interface_ipv4(b, false),
            project.interface_ipv4(a, false)
        );
        assert_eq!(project.dhcp_relay(b, true), None);
        assert!(preflight_config(&project, peer, "show ip dhcp relay").is_err());
        assert!(
            preflight_config(
                &project,
                switch,
                "interface fa0/1\n ip dhcp relay 198.51.100.2"
            )
            .is_err()
        );
        preflight_config(&project, peer, "hostname Clean")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.dhcp_relay(b, false), None);
        for line in ["conf t", "interface g0/0", "no ip dhcp relay", "end"] {
            cli.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(project.dhcp_relay(a, false), None);
        assert_eq!(project.dhcp_relay(a, true), Some(relay));
        cli.execute(&mut project, router, "reload").unwrap();
        assert_eq!(project.dhcp_relay(a, false), Some(relay));
        assert!(project.active_dhcp_relay(a).is_some());
    }

    #[test]
    fn ripng_console_modes_round_trip_and_reject_nonrouter_or_serial_ports() {
        use netlab_topology::ripng::Mode as RipngMode;
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let peer = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let pc = add(&mut project, Profile::Computer);
        let mut cli = Session::default();
        let run = |cli: &mut Session, project: &mut Project, line: &str| {
            cli.execute(project, router, line)
                .unwrap_or_else(|error| panic!("{line}: {error:?}"))
        };
        let a = Endpoint {
            node: router,
            port: 0,
        };
        let b = Endpoint {
            node: router,
            port: 1,
        };
        assert!(
            run(&mut cli, &mut project, "show ipv6 route ripng")
                .output
                .contains("has not started")
        );
        for line in [
            "enable",
            "conf t",
            "interface g0/0",
            "ipv6 ripng active",
            "exit",
            "interface g0/1",
            "ipv6 ripng passive",
        ] {
            run(&mut cli, &mut project, line);
        }
        assert_eq!(project.ripng_mode(a, false), Some(RipngMode::Active));
        assert_eq!(project.ripng_mode(b, false), Some(RipngMode::Passive));
        assert_eq!(project.ripng_mode(a, true), None);
        run(&mut cli, &mut project, "exit");
        run(&mut cli, &mut project, "interface s0/0");
        assert_eq!(
            cli.execute(&mut project, router, "ipv6 ripng active")
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedInterface,
        );
        run(&mut cli, &mut project, "end");
        run(&mut cli, &mut project, "write memory");
        let text = export_config(&project, router, true).unwrap();
        assert_eq!(project.ripng_mode(a, true), Some(RipngMode::Active));
        assert!(text.contains(" ipv6 ripng active\n"));
        assert!(text.contains(" ipv6 ripng passive\n"));
        preflight_config(&project, peer, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        let other = Endpoint {
            node: peer,
            port: 0,
        };
        assert_eq!(project.ripng_mode(other, false), Some(RipngMode::Active));
        assert_eq!(project.ripng_mode(other, true), None);
        let stale = preflight_config(&project, peer, "hostname Pending").unwrap();
        project
            .set_running_ripng_mode(other, Some(RipngMode::Passive))
            .unwrap();
        assert_eq!(
            stale.apply(&mut project).unwrap_err(),
            ConfigError::StalePreview
        );
        preflight_config(&project, peer, "hostname Clean")
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.ripng_mode(other, false), None);
        for line in ["conf t", "interface g0/0", "no ipv6 ripng", "end"] {
            run(&mut cli, &mut project, line);
        }
        assert_eq!(project.ripng_mode(a, false), None);
        run(&mut cli, &mut project, "reload");
        assert_eq!(project.ripng_mode(a, false), Some(RipngMode::Active));
        for device in [pc, switch] {
            assert!(
                Session::default()
                    .execute(&mut project, device, "show ipv6 route ripng")
                    .is_err()
            );
        }
        let mut forbidden = Session {
            mode: super::Mode::Interface(0),
            ..Session::default()
        };
        assert!(
            forbidden
                .execute(&mut project, switch, "ipv6 ripng active")
                .is_err()
        );
    }

    #[test]
    fn named_switch_cli_targets_real_ports_and_round_trips_config() {
        let mut project = Project::default();
        let Applied::NodeAdded(named) = project
            .apply(Command::AddModel {
                model: netlab_topology::EquipmentModel::Switch2960,
                name: "Study switch".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("no model")
        };
        let generic = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "vlan 20",
            "name study_lab",
            "exit",
        ] {
            cli.execute(&mut project, named, line).unwrap();
        }
        assert_eq!(
            cli.complete(&project, named, "int fa0/24").as_deref(),
            Some("int fa0/24 ")
        );
        for line in [
            "interface FA0/24",
            "switchport access vlan 20",
            "shutdown",
            "exit",
            "interface Gi0/2",
            "switchport mode trunk",
            "switchport trunk allowed vlan none",
            "switchport trunk allowed vlan add 20",
            "end",
        ] {
            cli.execute(&mut project, named, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let access = Endpoint {
            node: named,
            port: 23,
        };
        assert_eq!(project.enabled(access, false), Some(false));
        let brief = cli
            .execute(&mut project, named, "show vlan brief")
            .unwrap()
            .output;
        assert!(
            brief
                .lines()
                .any(|row| row.contains("study_lab") && row.contains("FastEthernet0/24"))
        );
        let trunk = cli
            .execute(&mut project, named, "show interfaces trunk")
            .unwrap()
            .output;
        assert!(
            trunk
                .lines()
                .any(|row| row.contains("GigabitEthernet0/2") && row.ends_with("20"))
        );
        let text = export_config(&project, named, false).unwrap();
        assert_eq!(
            text.lines()
                .filter(|line| line.starts_with("interface "))
                .count(),
            26
        );
        assert!(text.contains("interface FastEthernet0/24\n"));
        assert!(!text.contains("interface Console"));
        let before = project.clone();
        assert!(preflight_config(&project, generic, &text).is_err());
        assert_eq!(project, before);
        cli.execute(&mut project, named, "configure terminal")
            .unwrap();
        assert_eq!(
            cli.execute(&mut project, named, "int fa0/25")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInterface
        );
        assert_eq!(
            cli.execute(&mut project, named, "int Console")
                .unwrap_err()
                .kind,
            ErrorKind::InvalidInterface
        );
        cli.execute(&mut project, named, "int fa0/24").unwrap();
        cli.execute(&mut project, named, "no shutdown").unwrap();
        assert_eq!(project.enabled(access, false), Some(true));
        preflight_config(&project, named, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, before);
    }

    #[test]
    fn named_router_console_only_targets_populated_module_bays() {
        use netlab_topology::{EquipmentModel, NimModule, NimSlot};
        let mut project = Project::default();
        let Applied::NodeAdded(router) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Router4331,
                name: "Study router".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("missing router");
        };
        let other = add(&mut project, Profile::Router);
        project.set_power(router, false).unwrap();
        project
            .set_nim_module(router, NimSlot::Two, Some(NimModule::Serial2T))
            .unwrap();
        project.set_power(router, true).unwrap();

        let mut session = Session::default();
        for line in ["enable", "configure terminal"] {
            session.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(
            session.complete(&project, router, "int s0/2/1").as_deref(),
            Some("int s0/2/1 ")
        );
        assert!(session.complete(&project, router, "int s0/1/1").is_none());
        for command in ["int s0/1/1", "int g0/0/3", "int Console"] {
            assert_eq!(
                session
                    .execute(&mut project, router, command)
                    .unwrap_err()
                    .kind,
                ErrorKind::InvalidInterface
            );
        }
        assert_eq!(
            session.complete(&project, router, "int g0/0/2").as_deref(),
            Some("int g0/0/2 ")
        );
        for line in [
            "interface g0/0/2",
            "ip address 198.51.100.1 255.255.255.0",
            "shutdown",
            "exit",
            "interface Se0/2/1",
            "ip address 192.0.2.1 255.255.255.252",
            "shutdown",
            "end",
        ] {
            session.execute(&mut project, router, line).unwrap();
        }
        let end = Endpoint {
            node: router,
            port: 6,
        };
        assert_eq!(project.enabled(end, false), Some(false));
        assert_eq!(
            device_interface_name(&project, router, 6),
            Some("Serial0/2/1")
        );
        assert_eq!(device_interface_name(&project, router, 4), None);
        assert_eq!(
            device_interface_name(&project, router, 7),
            Some("GigabitEthernet0/0/2")
        );
        assert_eq!(
            project
                .interface_ipv4(
                    Endpoint {
                        node: router,
                        port: 7
                    },
                    false
                )
                .unwrap()
                .address(),
            "198.51.100.1".parse::<Ipv4Addr>().unwrap()
        );
        let text = export_config(&project, router, false).unwrap();
        assert!(
            text.contains(
                "interface Serial0/2/1\n ip address 192.0.2.1 255.255.255.252\n shutdown"
            )
        );
        assert!(!text.contains("Serial0/1/"));
        let before = project.clone();
        assert!(preflight_config(&project, other, &text).is_err());
        assert_eq!(project, before);
        preflight_config(&project, router, &text)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project, before);
    }

    #[test]
    fn completion_uses_mode_and_registry_without_executing() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let mut session = Session::default();
        assert_eq!(
            session.complete(&project, device, "EN").as_deref(),
            Some("enable ")
        );
        assert!(
            session
                .suggestions(&project, device, "configure ")
                .is_empty()
        );
        session.execute(&mut project, device, "enable").unwrap();
        assert!(session.complete(&project, device, "co").is_none());
        assert_eq!(
            session.suggestions(&project, device, "sh "),
            [
                "access-lists",
                "arp",
                "cdp",
                "controllers",
                "interfaces",
                "ip",
                "ipv6",
                "lldp",
                "running-config",
                "standby",
                "startup-config",
                "telephony-service",
                "version"
            ]
        );
        session.execute(&mut project, device, "conf t").unwrap();
        assert_eq!(session.suggestions(&project, device, "lldp "), ["run"]);
        assert_eq!(
            session.suggestions(&project, device, "int G0/"),
            ["g0/0", "g0/1"]
        );
        assert_eq!(
            session.complete(&project, device, "int G0/0").as_deref(),
            Some("int g0/0 ")
        );
        assert_eq!(
            session.suggestions(&project, device, "hostname "),
            ["<hostname>"]
        );
        assert!(session.complete(&project, device, "hostname ").is_none());
        session.execute(&mut project, device, "int G0/0").unwrap();
        assert_eq!(
            session.suggestions(&project, device, "lldp "),
            ["receive", "transmit"]
        );
        assert_eq!(
            session.suggestions(&project, device, "ip add 10.1.1.1 "),
            ["<subnet mask>"]
        );
        assert!(
            session
                .suggestions(&project, device, "ip add nope ")
                .is_empty()
        );
        assert_eq!(project.device_hostname(device, false), None);
    }

    #[test]
    fn aliases_case_modes_and_port_state_use_one_project() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut session = Session::default();
        for line in ["EN", "conf t", "hostname Edge-1", "int G0/0", "shutdown"] {
            session.execute(&mut project, router, line).unwrap();
        }
        let port = Endpoint {
            node: router,
            port: 0,
        };
        assert_eq!(session.mode(), Mode::Interface(0));
        assert_eq!(
            session.prompt(&project, router).as_deref(),
            Some("Edge-1(config-if)#")
        );
        assert_eq!(project.enabled(port, false), Some(false));
        session.execute(&mut project, router, "no shut").unwrap();
        session.execute(&mut project, router, "end").unwrap();
        assert_eq!(project.enabled(port, false), Some(true));
        project.set_running_port(port, false).unwrap();
        let reply = session
            .execute(&mut project, router, "sh int")
            .unwrap()
            .output;
        assert!(reply.contains("GigabitEthernet0/0 admin down"));
        assert!(reply.contains("Serial0/0 admin up"));
    }

    #[test]
    fn invalid_commands_identify_the_column_and_do_not_apply_partial_changes() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Switch);
        let mut session = Session::default();
        let snapshot = project.clone();
        let cases = [
            (" e", ErrorKind::AmbiguousCommand, 2),
            ("show", ErrorKind::IncompleteCommand, 5),
            ("show interfaces extra", ErrorKind::UnexpectedArgument, 17),
            ("hostname Edge", ErrorKind::UnknownCommand, 1),
            ("show\u{001b}", ErrorKind::InvalidCharacter, 5),
        ];
        for (command, kind, column) in cases {
            assert_eq!(
                session.execute(&mut project, device, command),
                Err(Error { kind, column })
            );
            assert_eq!(session.mode(), Mode::User);
            assert_eq!(project, snapshot);
        }
        for line in ["enable", "configure terminal"] {
            session.execute(&mut project, device, line).unwrap();
        }
        assert_eq!(
            session.execute(&mut project, device, "  interface s0/0"),
            Err(Error {
                kind: ErrorKind::InvalidInterface,
                column: 13
            })
        );
        assert_eq!(
            session.execute(&mut project, device, "hostname bad_name"),
            Err(Error {
                kind: ErrorKind::InvalidHostname,
                column: 10
            })
        );
        assert_eq!(session.mode(), Mode::Global);
        assert_eq!(project, snapshot);
    }

    #[test]
    fn router_address_hostname_and_port_restore_together_from_startup() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut session = Session::default();
        for line in [
            "enable",
            "conf t",
            "hostname Edge-A",
            "int g0/0",
            "ip add 10.1.2.3 255.255.255.0",
            "shutdown",
            "end",
            "copy run start",
        ] {
            session.execute(&mut project, router, line).unwrap();
        }
        let port = Endpoint {
            node: router,
            port: 0,
        };
        let startup = session.execute(&mut project, router, "show start").unwrap();
        assert!(startup.output.contains("hostname Edge-A\n"));
        assert!(
            startup
                .output
                .contains(" ip address 10.1.2.3 255.255.255.0\n shutdown")
        );
        for line in ["conf t", "hostname Edge-B", "int g0/0"] {
            session.execute(&mut project, router, line).unwrap();
        }
        let before = project.clone();
        let error = session
            .execute(&mut project, router, "ip address 10.2.3.4 255.0.255.0")
            .unwrap_err();
        assert_eq!(
            error,
            Error {
                kind: ErrorKind::InvalidMask,
                column: 21
            }
        );
        assert_eq!(before, project);
        for line in ["no ip address", "no shutdown", "end", "reload"] {
            session.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(session.mode(), Mode::User);
        assert_eq!(session.prompt(&project, router).as_deref(), Some("Edge-A>"));
        assert_eq!(project.node(router).unwrap().name, "Router");
        assert_eq!(
            project.interface_ipv4(port, false),
            project.interface_ipv4(port, true)
        );
        assert_eq!(project.enabled(port, false), Some(false));
    }

    #[test]
    fn sessions_are_independent_and_power_and_device_kind_are_enforced() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let pc = add(&mut project, Profile::Computer);
        let mut one = Session::default();
        let mut two = Session::default();
        one.execute(&mut project, router, "enable").unwrap();
        assert_eq!(two.mode(), Mode::User);
        assert_eq!(
            two.execute(&mut project, pc, "enable").unwrap_err().kind,
            ErrorKind::DeviceNotSupported
        );
        project.set_power(router, false).unwrap();
        assert_eq!(
            one.execute(&mut project, router, "conf t")
                .unwrap_err()
                .kind,
            ErrorKind::DeviceUnpowered
        );
        assert_eq!(one.mode(), Mode::Privileged);
    }

    #[test]
    fn input_is_bounded_and_host_shell_syntax_is_not_a_command() {
        let mut project = Project::default();
        let device = add(&mut project, Profile::Router);
        let mut session = Session::default();
        let snapshot = project.clone();
        assert_eq!(
            session
                .execute(&mut project, device, &"x".repeat(513))
                .unwrap_err()
                .kind,
            ErrorKind::InputTooLong
        );
        assert_eq!(
            session
                .execute(&mut project, device, &"x ".repeat(13))
                .unwrap_err()
                .kind,
            ErrorKind::TooManyTokens
        );
        assert_eq!(
            session
                .execute(&mut project, device, "show interfaces | wc")
                .unwrap_err()
                .kind,
            ErrorKind::UnexpectedArgument
        );
        assert_eq!(project, snapshot);
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use netlab_topology::Command;

    #[test]
    fn router_cli_persists_routes_and_reports_operational_next_hop() {
        let mut p = Project::default();
        let r = tests::add(&mut p, Profile::Router);
        let peer = tests::add(&mut p, Profile::Router);
        let e = Endpoint { node: r, port: 0 };
        p.apply(Command::Connect {
            a: e,
            b: Endpoint {
                node: peer,
                port: 0,
            },
            cable: None,
        })
        .unwrap();
        let mut s = Session::default();
        let cmd = "ip route 192.168.2.0 255.255.255.0 10.0.0.2";
        for line in [
            "enable",
            "conf t",
            "interface g0/0",
            "ip address 10.0.0.1 255.255.255.252",
            "exit",
            cmd,
            "end",
        ] {
            s.execute(&mut p, r, line).unwrap();
        }
        let show =
            |s: &mut Session, p: &mut Project| s.execute(p, r, "show ip route").unwrap().output;
        let output = show(&mut s, &mut p);
        assert!(
            output.contains("C  10.0.0.0/30 via GigabitEthernet0/0"),
            "{output}"
        );
        assert!(
            output.contains("S  192.168.2.0/24 via 10.0.0.2, GigabitEthernet0/0"),
            "{output}"
        );
        p.set_running_port(e, false).unwrap();
        assert!(show(&mut s, &mut p).contains("S! 192.168.2.0/24"));
        p.set_running_port(e, true).unwrap();
        s.execute(&mut p, r, "write memory").unwrap();
        s.execute(&mut p, r, "conf t").unwrap();
        assert!(
            s.execute(&mut p, r, "ip route 192.168.2.1 255.255.255.0 10.0.0.2")
                .is_err()
        );
        s.execute(&mut p, r, "no ip route 192.168.2.0 255.255.255.0 10.0.0.3")
            .unwrap();
        assert!(p.static_routes(r, false).is_some());
        s.execute(&mut p, r, &format!("no {cmd}")).unwrap();
        assert!(p.static_routes(r, false).is_none());
        s.execute(&mut p, r, "end").unwrap();
        s.execute(&mut p, r, "reload").unwrap();
        assert!(show(&mut s, &mut p).contains("S  192.168.2.0/24"));
        let saved = export_config(&p, r, false).unwrap();
        assert!(saved.lines().any(|line| line == cmd));
        preflight_config(&p, peer, &saved)
            .unwrap()
            .apply(&mut p)
            .unwrap();
        assert_eq!(p.static_routes(peer, false), p.static_routes(r, false));
        preflight_config(&p, peer, "hostname Clean")
            .unwrap()
            .apply(&mut p)
            .unwrap();
        assert!(p.static_routes(peer, false).is_none());
        let switch = tests::add(&mut p, Profile::Switch);
        assert!(
            Session::default()
                .execute(&mut p, switch, "show ip route")
                .is_err()
        );
    }
}
