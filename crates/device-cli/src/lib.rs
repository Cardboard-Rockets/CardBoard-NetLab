//! An offline command interpreter. It only reads or changes a virtual project.
use netlab_topology::vlan::Id as VlanId;
use netlab_topology::{Endpoint, HostIpv4, Medium, NodeId, Profile, Project};
use std::{fmt::Write as _, net::Ipv4Addr};

const MAX_LINE: usize = 512;
const MAX_TOKENS: usize = 12;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    User,
    Privileged,
    Global,
    Interface(u16),
    Dhcp,
    Rip,
    Vlan(VlanId),
    Acl,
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
    InvalidIpv4,
    InvalidMask,
    UnsupportedInterface,
    InvalidInterface,
    DeviceNotSupported,
    DeviceUnpowered,
    ConfigurationRejected,
    InvalidPoolName,
    MissingDhcpNetwork,
    InvalidDhcpPool,
    InvalidDhcpExclusion,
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

#[derive(Clone, Debug, Default)]
pub struct Session {
    mode: Mode,
    dhcp: Option<dhcp::Draft>,
    acl: Option<(NodeId, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Enable,
    Disable,
    Configure,
    Interface,
    Hostname,
    Shutdown,
    EnablePort,
    ShowInterfaces,
    AddRoute,
    RemoveRoute,
    ShowRoutes,
    ShowVlan,
    ShowTrunk,
    CreateVlan,
    DeleteVlan,
    VlanName,
    SwitchAccess,
    SwitchTrunk,
    SwitchAccessId,
    SwitchNativeId,
    SwitchAllowAdd,
    SwitchAllowRemove,
    SwitchAllowAll,
    SwitchAllowNone,
    Address,
    ClearAddress,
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
    ShowDhcpPools,
    ShowDhcpBindings,
    DhcpAbort,
    AclStandard,
    AclExtended,
    AclDelete,
    AclApply,
    AclUnapply,
    AclPermit,
    AclDeny,
    AclRemoveRule,
    AclShow,
    RipEnter,
    RipRemove,
    RipVersion,
    RipClassless,
    RipNetwork,
    RipUnnetwork,
    RipPassive,
    RipUnpassive,
    Exit,
    End,
}

#[derive(Clone, Copy)]
struct Spec {
    words: &'static [&'static str],
    op: Op,
    args: usize,
    modes: u8,
}

const U: u8 = 0b0001;
const P: u8 = 0b0010;
const G: u8 = 0b0100;
const I: u8 = 0b1000;
const D: u8 = 0b10000;
const R: u8 = 0b100000;

impl Spec {
    fn available(self, mode: Mode, profile: Profile) -> bool {
        self.modes & mode.flag() != 0
            && (!self.op.router_only() || profile == Profile::Router)
            && (!self.op.is_vlan() || profile == Profile::Switch)
    }

    fn max_args(self) -> usize {
        match self.op {
            Op::AclPermit | Op::AclDeny => 9,
            Op::AclShow => 1,
            Op::DhcpExclude | Op::DhcpUnexclude => self.args + 1,
            _ => self.args,
        }
    }
}

impl Op {
    fn router_only(self) -> bool {
        self.is_acl()
            || matches!(
                self,
                Self::DhcpExclude
                    | Self::DhcpUnexclude
                    | Self::DhcpEnter
                    | Self::DhcpRemove
                    | Self::DhcpNetwork
                    | Self::DhcpRouter
                    | Self::DhcpDns
                    | Self::ShowDhcpPools
                    | Self::ShowDhcpBindings
                    | Self::DhcpAbort
                    | Self::AddRoute
                    | Self::RemoveRoute
                    | Self::ShowRoutes
                    | Self::RipEnter
                    | Self::RipRemove
                    | Self::RipVersion
                    | Self::RipClassless
                    | Self::RipNetwork
                    | Self::RipUnnetwork
                    | Self::RipPassive
                    | Self::RipUnpassive
            )
    }
}

const V: u8 = 0b100_0000;
const A: u8 = 0b1000_0000;
const REGISTRY: &[Spec] = &[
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
        args: 2,
        modes: I,
    },
    Spec {
        words: &["no", "ip", "address"],
        op: Op::ClearAddress,
        args: 0,
        modes: I,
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
        words: &["interface"],
        op: Op::Interface,
        args: 1,
        modes: G | I,
    },
    Spec {
        words: &["hostname"],
        op: Op::Hostname,
        args: 1,
        modes: G,
    },
    Spec {
        words: &["shutdown"],
        op: Op::Shutdown,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["no", "shutdown"],
        op: Op::EnablePort,
        args: 0,
        modes: I,
    },
    Spec {
        words: &["show", "interfaces"],
        op: Op::ShowInterfaces,
        args: 0,
        modes: U | P,
    },
    Spec {
        words: &["show", "vlan", "brief"],
        op: Op::ShowVlan,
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
        modes: U | P | G | I | D | R | V | A,
    },
    Spec {
        words: &["end"],
        op: Op::End,
        args: 0,
        modes: G | I | D | R | V | A,
    },
];

impl Mode {
    fn flag(self) -> u8 {
        match self {
            Self::User => U,
            Self::Privileged => P,
            Self::Global => G,
            Self::Interface(_) => I,
            Self::Dhcp => D,
            Self::Rip => R,
            Self::Vlan(_) => V,
            Self::Acl => A,
        }
    }
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    column: usize,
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

fn interfaces(profile: Profile) -> impl Iterator<Item = (u16, &'static str, &'static str, usize)> {
    let mut copper = 0;
    let mut serial = 0;
    profile
        .ports()
        .iter()
        .enumerate()
        .filter_map(move |(port, medium)| {
            let (prefix, short, index) = match medium {
                Medium::Copper => {
                    let idx = copper;
                    copper += 1;
                    ("GigabitEthernet", "g", idx)
                }
                Medium::Serial => {
                    let idx = serial;
                    serial += 1;
                    ("Serial", "s", idx)
                }
                Medium::Console => return None,
            };
            Some((port as u16, prefix, short, index))
        })
}

pub fn interface_name(profile: Profile, port: u16) -> Option<String> {
    interfaces(profile)
        .find(|entry| entry.0 == port)
        .map(|(_, prefix, _, index)| format!("{prefix}0/{index}"))
}

fn resolve_interface(profile: Profile, input: &str) -> Option<u16> {
    interfaces(profile).find_map(|(id, prefix, short, index)| {
        (input.eq_ignore_ascii_case(&format!("{prefix}0/{index}"))
            || input.eq_ignore_ascii_case(&format!("{short}0/{index}"))
            || (profile == Profile::Switch
                && (input.eq_ignore_ascii_case(&format!("FastEthernet0/{index}"))
                    || input.eq_ignore_ascii_case(&format!("Fa0/{index}")))))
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

fn config_text(project: &Project, device: NodeId, profile: Profile, startup: bool) -> String {
    let mut output = String::new();
    if let Some(name) = project.device_hostname(device, startup) {
        let _ = writeln!(output, "hostname {name}");
    }
    let vlan = project.switch_vlan(device, startup);
    if let Some(config) = vlan {
        vlan::write_vlans(&mut output, config);
    }
    let acl = project.acl(device, startup);
    if let Some(config) = acl {
        acl::write_lists(&mut output, config);
    }
    for (port, prefix, _, index) in interfaces(profile) {
        let end = Endpoint { node: device, port };
        let _ = writeln!(output, "interface {prefix}0/{index}");
        if let Some(ip) = project.interface_ipv4(end, startup) {
            let _ = writeln!(
                output,
                " ip address {} {}",
                ip.address(),
                dotted_mask(ip.prefix())
            );
        }
        if let Some(config) = vlan {
            vlan::write_vlan_port(&mut output, config.port(port));
        }
        if let Some(config) = acl {
            acl::write_bindings(&mut output, config, port);
        }
        let status = if project.enabled(end, startup) == Some(true) {
            "no shutdown"
        } else {
            "shutdown"
        };
        let _ = writeln!(output, " {status}\n exit");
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
    if let Some(model) = project.rip_config(device, startup) {
        rip::write_config(&mut output, profile, model);
    }
    if let Some(model) = project.router_dhcp(device, startup) {
        dhcp::write_config(&mut output, model);
    }
    output
}

mod acl;
mod config;
mod dhcp;
mod rip;
mod vlan;
pub use vlan::{parse_vlan_list, vlan_list_text};

pub use config::{ConfigError, ConfigPlan, export_config, preflight_config};

impl Session {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn prompt(&self, project: &Project, device: NodeId) -> Option<String> {
        let node = project.node(device)?;
        let name = project.device_hostname(device, false).unwrap_or(&node.name);
        let suffix = match self.mode {
            Mode::User => ">",
            Mode::Privileged => "#",
            Mode::Global => "(config)#",
            Mode::Interface(_) => "(config-if)#",
            Mode::Dhcp => "(dhcp-config)#",
            Mode::Rip => "(config-router)#",
            Mode::Vlan(_) => "(config-vlan)#",
            Mode::Acl => "(config-acl)#",
        };
        Some(format!("{name}{suffix}"))
    }

    /// Context-sensitive choices from the same registry used to execute commands.
    /// No state is changed; placeholders are displayed but never completed.
    pub fn suggestions(&self, project: &Project, device: NodeId, line: &str) -> Vec<String> {
        let Some(node) = project.node(device) else {
            return Vec::new();
        };
        if !matches!(node.profile, Profile::Router | Profile::Switch)
            || project.powered(device) != Some(true)
        {
            return Vec::new();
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
                    (Op::Interface | Op::RipPassive | Op::RipUnpassive, 0) => {
                        for (port, _, short, number) in interfaces(node.profile) {
                            let name = interface_name(node.profile, port).unwrap_or_default();
                            let alias = format!("{short}0/{number}");
                            if partial.is_some_and(|p| alias.starts_with(&p.to_ascii_lowercase())) {
                                matches.push(alias);
                            } else {
                                matches.push(name);
                            }
                        }
                    }
                    (
                        Op::CreateVlan | Op::DeleteVlan | Op::SwitchAccessId | Op::SwitchNativeId,
                        0,
                    ) if partial.is_none() => matches.push("<VLAN 1-4094>".into()),
                    (Op::SwitchAllowAdd | Op::SwitchAllowRemove, 0) if partial.is_none() => {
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
                    (Op::DhcpExclude | Op::DhcpUnexclude | Op::DhcpRouter | Op::DhcpDns, 0)
                        if partial.is_none() =>
                    {
                        matches.push("<IPv4 address>".into())
                    }
                    (Op::DhcpExclude | Op::DhcpUnexclude, 1)
                        if partial.is_none()
                            && input.last().is_some_and(|arg| parse_ipv4(*arg).is_ok()) =>
                    {
                        matches.push("<end IPv4 address (optional)>".into())
                    }
                    (Op::RipVersion, 0) => matches.push("2".into()),
                    (Op::RipNetwork | Op::RipUnnetwork, 0) if partial.is_none() => {
                        matches.push("<network IPv4 or CIDR>".into());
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
        let Some(node) = project.node(device) else {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        };
        let profile = node.profile;
        if !matches!(profile, Profile::Router | Profile::Switch) {
            return Err(Error::new(ErrorKind::DeviceNotSupported, 1));
        }
        if project.powered(device) == Some(false) {
            return Err(Error::new(ErrorKind::DeviceUnpowered, 1));
        }
        let input = tokens(line)?;
        if input.is_empty() {
            return Ok(Reply::default());
        }
        let (op, argument) = parse(self.mode, profile, &input, line.len() + 1)?;
        let mut reply = Reply::default();
        if op.is_vlan() {
            return self.execute_vlan(project, device, profile, op, argument, input[0].column);
        }
        if op.is_acl() {
            return self.execute_acl(project, device, op, argument, input[0].column);
        }
        if self.mode == Mode::Acl && matches!(op, Op::Exit | Op::End) {
            self.acl = None;
        }
        if self.mode == Mode::Dhcp && matches!(op, Op::Exit | Op::End) {
            self.commit_dhcp(project, device, input[0].column)?;
        }
        match op {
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
            Op::Enable | Op::End => self.mode = Mode::Privileged,
            Op::Disable => self.mode = Mode::User,
            Op::Configure => self.mode = Mode::Global,
            Op::Exit => {
                self.mode = match self.mode {
                    Mode::User | Mode::Privileged => Mode::User,
                    Mode::Global => Mode::Privileged,
                    Mode::Interface(_) | Mode::Dhcp | Mode::Rip | Mode::Vlan(_) | Mode::Acl => {
                        Mode::Global
                    }
                }
            }
            Op::Interface => {
                let arg = argument[0];
                let port = resolve_interface(profile, arg.text)
                    .ok_or(Error::new(ErrorKind::InvalidInterface, arg.column))?;
                self.mode = Mode::Interface(port);
            }
            Op::Hostname => {
                let arg = argument[0];
                if !Project::valid_device_hostname(arg.text) {
                    return Err(Error::new(ErrorKind::InvalidHostname, arg.column));
                }
                project
                    .set_running_hostname(device, Some(arg.text.into()))
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, arg.column))?;
            }
            Op::Address | Op::ClearAddress => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                let end = Endpoint { node: device, port };
                if !project.permits_interface_ipv4(end) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, input[0].column));
                }
                let value = if op == Op::Address {
                    Some(parse_address(argument[0], argument[1])?)
                } else {
                    None
                };
                project
                    .set_running_interface_ipv4(end, value)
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
                    .set_running_static_routes(device, table)
                    .map_err(rejected)?;
            }
            Op::ShowRoutes => {
                use netlab_topology::routing::{Network, resolve_next_hop};
                let links = project.active_routed_links(device);
                reply
                    .output
                    .push_str("C = connected, S = static, ! = unresolved\n");
                for &(endpoint, ip) in &links {
                    let Some(net) = Network::containing(ip.address(), ip.prefix()) else {
                        continue;
                    };
                    let intf = interface_name(profile, endpoint.port).unwrap_or_default();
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
                            .and_then(|endpoint| interface_name(profile, endpoint.port));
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
                if project.rip_config(device, false).is_some() {
                    if let Some(rows) = rip {
                        reply.output.push_str("R = RIP candidate, R! = withdrawn\n");
                        for row in rows.iter().take(512) {
                            if !(1..=16).contains(&row.metric) {
                                continue;
                            }
                            let Some(interface) = interface_name(profile, row.port) else {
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
                        reply
                            .output
                            .push_str("RIPv2 enabled; virtual RIP clock has not started.\n");
                    }
                }
            }
            Op::Save => project
                .copy_running_to_startup(device)
                .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?,
            Op::Reload => {
                project
                    .restore_startup(device)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
                self.mode = Mode::User;
            }
            Op::ShowRunning | Op::ShowStartup => {
                reply.output = config_text(project, device, profile, op == Op::ShowStartup);
            }
            Op::Shutdown | Op::EnablePort => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, input[0].column));
                };
                project
                    .set_running_port(Endpoint { node: device, port }, op == Op::EnablePort)
                    .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, input[0].column))?;
            }
            Op::ShowInterfaces => {
                for (port, prefix, _, index) in interfaces(profile) {
                    let endpoint = Endpoint { node: device, port };
                    let admin = if project.enabled(endpoint, false) == Some(true) {
                        "up"
                    } else {
                        "down"
                    };
                    let oper = project.link_state(endpoint);
                    let _ = writeln!(
                        reply.output,
                        "{prefix}0/{index} admin {admin} oper {oper:?}"
                    );
                }
            }
            _ => return Err(Error::new(ErrorKind::UnknownCommand, input[0].column)),
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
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
                "interfaces",
                "ip",
                "running-config",
                "startup-config"
            ]
        );
        session.execute(&mut project, device, "conf t").unwrap();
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
