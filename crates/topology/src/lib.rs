//! Offline topology commands. IDs are stable and independent from display names.
pub mod aaa;
pub mod acl;
mod dhcp;
pub mod dhcp_relay;
mod dhcp_router;
pub mod dhcp_snooping;
pub mod dns;
pub mod firewall;
pub mod ftp;
pub mod http;
pub mod inspect;
pub mod ipv6;
pub mod lease_hints;
pub mod mail;
pub mod management;
pub mod nat;
pub mod ntp;
pub mod ospf;
mod project;
pub mod remote_console;
pub mod rip;
pub mod ripng;
pub mod routing;
pub mod snmp;
pub mod syslog;
pub mod tftp;
pub mod wireless;
pub use dhcp::{Pool as DhcpPool, PoolError as DhcpPoolError, Reservation as DhcpReservation};
pub use dhcp_router::{RouterDhcp, RouterDhcpError, RouterSubnet};
pub use dns::{Config as DnsConfig, Name as DnsName, Record as DnsRecord, Zone as DnsZone};
pub mod aggregation;
pub mod discovery;
pub mod dtp;
pub mod eigrp;
pub mod hsrp;
pub mod port_security;
pub mod spanning_tree;
pub mod subinterface;
pub mod svi;
pub mod vfs;
pub mod vlan;
pub mod voip;
pub mod vtp;
pub use project::{
    COPPER_SPEEDS, ConfigurationSnapshot, CopperSettings, Duplex, HostIpv4, LinkState, Project,
    SERIAL_CLOCK_RATES, SchematicClipboard, SerialRole, SerialStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NodeId(u64);

impl NodeId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Canonical locally administered identity of a virtual node. Shared by
/// the packet engine and persisted MAC-reference remapping during paste.
pub fn virtual_mac_address(node: NodeId) -> Option<[u8; 6]> {
    let bytes = node.get().to_be_bytes();
    (bytes[..3] == [0; 3]).then_some([2, bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct LinkId(u64);

impl LinkId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NoteId(u64);

impl NoteId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Display-only annotation, never interpreted as a command or markup.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanvasNote {
    pub position: Position,
    pub text: String,
}

pub const MAX_NOTES: usize = 256;
pub const MAX_NOTE_CHARS: usize = 512;
pub const MAX_NOTE_LINES: usize = 12;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Endpoint {
    pub node: NodeId,
    /// Zero-based index in the profile's ordered port manifest.
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Medium {
    Copper,
    Fiber,
    Serial,
    Console,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Profile {
    Computer,
    Server,
    Router,
    Switch,
    Hub,
    Repeater,
    Bridge,
}

/// Ordered manifest entry. Indices in this manifest are persisted in projects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortDescriptor {
    pub medium: Medium,
    pub name: &'static str,
    /// Primary CLI abbreviation, absent on console connectors.
    pub short: Option<&'static str>,
    /// Additional accepted spellings for compatibility with existing labs.
    pub aliases: &'static [&'static str],
}

/// The two integrated NIM bays of the simulated ISR4331.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NimSlot {
    One,
    Two,
}

impl NimSlot {
    const fn index(self) -> usize {
        match self {
            Self::One => 0,
            Self::Two => 1,
        }
    }

    const fn first_port(self) -> u16 {
        3 + self.index() as u16 * 2
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NimModule {
    #[serde(rename = "NIM-2T")]
    Serial2T,
}

type NimModules = [Option<NimModule>; 2];
const NO_NIM_MODULES: NimModules = [None; 2];

fn nim_modules_empty(modules: &NimModules) -> bool {
    *modules == NO_NIM_MODULES
}

const NIM_SERIAL_PORTS: [[PortDescriptor; 2]; 2] = [
    [
        port(Medium::Serial, "Serial0/1/0", Some("s0/1/0"), &["se0/1/0"]),
        port(Medium::Serial, "Serial0/1/1", Some("s0/1/1"), &["se0/1/1"]),
    ],
    [
        port(Medium::Serial, "Serial0/2/0", Some("s0/2/0"), &["se0/2/0"]),
        port(Medium::Serial, "Serial0/2/1", Some("s0/2/1"), &["se0/2/1"]),
    ],
];

/// A snapshot of the device's currently available physical connectors.
#[derive(Clone, Copy, Debug)]
pub struct Ports {
    base: &'static [PortDescriptor],
    modules: NimModules,
    custom: Option<(Profile, CustomLayout)>,
    is_4331: bool,
}

// Endpoint IDs 2 (console) and 3–6 (NIM bays) already exist in CNL files.
// Put the third integrated GE at the next unused stable ID.
const ISR4331_THIRD_GE_ID: u16 = 7;
const ISR4331_THIRD_GE: PortDescriptor = port(
    Medium::Copper,
    "GigabitEthernet0/0/2",
    Some("g0/0/2"),
    &["gi0/0/2"],
);

impl Ports {
    pub fn get(self, id: u16) -> Option<&'static PortDescriptor> {
        if let Some((profile, layout)) = self.custom {
            return layout.descriptor(profile, id);
        }
        if self.is_4331 && id == ISR4331_THIRD_GE_ID {
            return Some(&ISR4331_THIRD_GE);
        }
        if let Some(port) = self.base.get(usize::from(id)) {
            return Some(port);
        }
        let offset = usize::from(id).checked_sub(usize::from(NimSlot::One.first_port()))?;
        let slot = offset / 2;
        match self.modules.get(slot).copied().flatten()? {
            NimModule::Serial2T => NIM_SERIAL_PORTS.get(slot)?.get(offset % 2),
        }
    }

    /// The ID is the endpoint index in a project, not the item's position in this iterator.
    pub fn iter(self) -> impl Iterator<Item = (u16, &'static PortDescriptor)> {
        let span = if self.custom.is_some() {
            CustomLayout::FIRST_FAST + u16::from(CustomLayout::MAX_FAST)
        } else if self.is_4331 {
            ISR4331_THIRD_GE_ID + 1
        } else if nim_modules_empty(&self.modules) {
            self.base.len() as u16
        } else {
            NimSlot::Two.first_port() + 2
        };
        (0..span).filter_map(move |id| self.get(id).map(|port| (id, port)))
    }
}

const fn port(
    medium: Medium,
    name: &'static str,
    short: Option<&'static str>,
    aliases: &'static [&'static str],
) -> PortDescriptor {
    PortDescriptor {
        medium,
        name,
        short,
        aliases,
    }
}

macro_rules! ge {
    ($index:literal) => {
        port(
            Medium::Copper,
            concat!("GigabitEthernet0/", $index),
            Some(concat!("g0/", $index)),
            &[concat!("gi0/", $index)],
        )
    };
    (switch $index:literal) => {
        port(
            Medium::Copper,
            concat!("GigabitEthernet0/", $index),
            Some(concat!("g0/", $index)),
            &[
                concat!("gi0/", $index),
                concat!("FastEthernet0/", $index),
                concat!("Fa0/", $index),
            ],
        )
    };
}
macro_rules! serial {
    ($index:literal) => {
        port(
            Medium::Serial,
            concat!("Serial0/", $index),
            Some(concat!("s0/", $index)),
            &[],
        )
    };
}
const CONSOLE: PortDescriptor = port(Medium::Console, "Console", None, &[]);
const ROUTER: [PortDescriptor; 5] = [ge!(0), ge!(1), serial!(0), serial!(1), CONSOLE];
const COMPUTER: [PortDescriptor; 2] = [ge!(0), CONSOLE];
const SERVER: [PortDescriptor; 1] = [ge!(0)];
const REPEATER: [PortDescriptor; 2] = [HUB[0], HUB[1]];
const BRIDGE: [PortDescriptor; 2] = [ge!(switch 0), ge!(switch 1)];
const HUB: [PortDescriptor; 4] = [
    port(Medium::Copper, "Ethernet0/1", Some("e0/1"), &[]),
    port(Medium::Copper, "Ethernet0/2", Some("e0/2"), &[]),
    port(Medium::Copper, "Ethernet0/3", Some("e0/3"), &[]),
    port(Medium::Copper, "Ethernet0/4", Some("e0/4"), &[]),
];
const SWITCH: [PortDescriptor; 9] = [
    ge!(switch 0),
    ge!(switch 1),
    ge!(switch 2),
    ge!(switch 3),
    ge!(switch 4),
    ge!(switch 5),
    ge!(switch 6),
    ge!(switch 7),
    CONSOLE,
];

const fn media<const N: usize>(ports: [PortDescriptor; N]) -> [Medium; N] {
    let mut result = [Medium::Copper; N];
    let mut at = 0;
    while at < N {
        result[at] = ports[at].medium;
        at += 1;
    }
    result
}

impl Profile {
    pub fn repeats_copper(self) -> bool {
        matches!(self, Self::Hub | Self::Repeater)
    }

    pub fn port_descriptors(self) -> &'static [PortDescriptor] {
        match self {
            Self::Computer => &COMPUTER,
            Self::Server => &SERVER,
            Self::Router => &ROUTER,
            Self::Switch => &SWITCH,
            Self::Hub => &HUB,
            Self::Repeater => &REPEATER,
            Self::Bridge => &BRIDGE,
        }
    }

    pub fn port_layout(self) -> Ports {
        Ports {
            base: self.port_descriptors(),
            modules: NO_NIM_MODULES,
            custom: None,
            is_4331: false,
        }
    }

    pub fn ports(self) -> &'static [Medium] {
        match self {
            Self::Computer => &const { media(COMPUTER) },
            Self::Server => &const { media(SERVER) },
            Self::Router => &const { media(ROUTER) },
            Self::Switch => &const { media(SWITCH) },
            Self::Hub => &const { media(HUB) },
            Self::Repeater => &const { media(REPEATER) },
            Self::Bridge => &const { media(BRIDGE) },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub x: i32,
    pub y: i32,
}

/// A named physical layout layered on a generic device role.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EquipmentModel {
    #[serde(rename = "2960-24TT-L")]
    Switch2960,
    #[serde(rename = "ISR4331")]
    Router4331,
    #[serde(rename = "2811-2T")]
    Router2811,
    #[serde(rename = "netlab-internet-cloud")]
    InternetCloud,
    #[serde(rename = "netlab-l3-switch")]
    GenericL3Switch,
    #[serde(rename = "netlab-fiber-switch")]
    GenericFiberSwitch,
    #[serde(rename = "netlab-ip-phone")]
    IpPhone,
    #[serde(rename = "netlab-poe-switch")]
    GenericPoeSwitch,
    #[serde(rename = "netlab-access-point")]
    WirelessAccessPoint,
    #[serde(rename = "netlab-laptop")]
    Laptop,
    #[serde(rename = "netlab-smartphone")]
    Smartphone,
}

// Port 0 retains its persisted index and legacy aliases.
const ACCESS_POINT: [PortDescriptor; 1] = [port(
    Medium::Copper,
    "FastEthernet0",
    Some("fa0"),
    &["Port0"],
)];
const LAPTOP: [PortDescriptor; 2] = [ge!(0), port(Medium::Console, "RS232", None, &["Console"])];
const IP_PHONE: [PortDescriptor; 2] = [
    port(Medium::Copper, "Switch", Some("eth0"), &["Network"]),
    port(Medium::Copper, "PC", Some("eth1"), &[]),
];

const SWITCH_2960: [PortDescriptor; 27] = [
    port(Medium::Copper, "FastEthernet0/1", Some("fa0/1"), &[]),
    port(Medium::Copper, "FastEthernet0/2", Some("fa0/2"), &[]),
    port(Medium::Copper, "FastEthernet0/3", Some("fa0/3"), &[]),
    port(Medium::Copper, "FastEthernet0/4", Some("fa0/4"), &[]),
    port(Medium::Copper, "FastEthernet0/5", Some("fa0/5"), &[]),
    port(Medium::Copper, "FastEthernet0/6", Some("fa0/6"), &[]),
    port(Medium::Copper, "FastEthernet0/7", Some("fa0/7"), &[]),
    port(Medium::Copper, "FastEthernet0/8", Some("fa0/8"), &[]),
    port(Medium::Copper, "FastEthernet0/9", Some("fa0/9"), &[]),
    port(Medium::Copper, "FastEthernet0/10", Some("fa0/10"), &[]),
    port(Medium::Copper, "FastEthernet0/11", Some("fa0/11"), &[]),
    port(Medium::Copper, "FastEthernet0/12", Some("fa0/12"), &[]),
    port(Medium::Copper, "FastEthernet0/13", Some("fa0/13"), &[]),
    port(Medium::Copper, "FastEthernet0/14", Some("fa0/14"), &[]),
    port(Medium::Copper, "FastEthernet0/15", Some("fa0/15"), &[]),
    port(Medium::Copper, "FastEthernet0/16", Some("fa0/16"), &[]),
    port(Medium::Copper, "FastEthernet0/17", Some("fa0/17"), &[]),
    port(Medium::Copper, "FastEthernet0/18", Some("fa0/18"), &[]),
    port(Medium::Copper, "FastEthernet0/19", Some("fa0/19"), &[]),
    port(Medium::Copper, "FastEthernet0/20", Some("fa0/20"), &[]),
    port(Medium::Copper, "FastEthernet0/21", Some("fa0/21"), &[]),
    port(Medium::Copper, "FastEthernet0/22", Some("fa0/22"), &[]),
    port(Medium::Copper, "FastEthernet0/23", Some("fa0/23"), &[]),
    port(Medium::Copper, "FastEthernet0/24", Some("fa0/24"), &[]),
    port(
        Medium::Copper,
        "GigabitEthernet0/1",
        Some("g0/1"),
        &["gi0/1"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/2",
        Some("g0/2"),
        &["gi0/2"],
    ),
    CONSOLE,
];

// A classroom 2811 layout with two FastEthernet ports and a preinstalled two-port serial module.
const ROUTER_2811: [PortDescriptor; 5] = [
    port(Medium::Copper, "FastEthernet0/0", Some("fa0/0"), &[]),
    port(Medium::Copper, "FastEthernet0/1", Some("fa0/1"), &[]),
    port(Medium::Serial, "Serial0/0/0", Some("s0/0/0"), &["se0/0/0"]),
    port(Medium::Serial, "Serial0/0/1", Some("s0/0/1"), &["se0/0/1"]),
    CONSOLE,
];

// The unpopulated chassis exposes its simulated RJ-45 data connectors and console.
const ROUTER_4331: [PortDescriptor; 3] = [
    port(
        Medium::Copper,
        "GigabitEthernet0/0/0",
        Some("g0/0/0"),
        &["gi0/0/0"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/0/1",
        Some("g0/0/1"),
        &["gi0/0/1"],
    ),
    CONSOLE,
];

const GENERIC_L3_SWITCH: [PortDescriptor; 9] = [
    port(
        Medium::Copper,
        "GigabitEthernet0/1",
        Some("g0/1"),
        &["gi0/1"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/2",
        Some("g0/2"),
        &["gi0/2"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/3",
        Some("g0/3"),
        &["gi0/3"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/4",
        Some("g0/4"),
        &["gi0/4"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/5",
        Some("g0/5"),
        &["gi0/5"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/6",
        Some("g0/6"),
        &["gi0/6"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/7",
        Some("g0/7"),
        &["gi0/7"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/8",
        Some("g0/8"),
        &["gi0/8"],
    ),
    CONSOLE,
];

const GENERIC_FIBER_SWITCH: [PortDescriptor; 4] = [
    port(Medium::Copper, "GigabitEthernet0/1", Some("gi0/1"), &[]),
    port(Medium::Copper, "GigabitEthernet0/2", Some("gi0/2"), &[]),
    port(Medium::Fiber, "Fiber0/1", Some("fi0/1"), &[]),
    CONSOLE,
];

const GENERIC_POE_SWITCH: [PortDescriptor; 6] = [
    port(
        Medium::Copper,
        "GigabitEthernet0/1",
        Some("gi0/1"),
        &["g0/1", "poe1"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/2",
        Some("gi0/2"),
        &["g0/2", "poe2"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/3",
        Some("gi0/3"),
        &["g0/3", "poe3"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/4",
        Some("gi0/4"),
        &["g0/4", "poe4"],
    ),
    port(
        Medium::Copper,
        "GigabitEthernet0/5",
        Some("gi0/5"),
        &["g0/5", "uplink"],
    ),
    CONSOLE,
];

impl EquipmentModel {
    pub fn supplies_poe(self, port: u16) -> bool {
        self == Self::GenericPoeSwitch && port < 4
    }

    pub fn supports_svi(self) -> bool {
        self == Self::GenericL3Switch
    }

    pub fn is_mobile_client(self) -> bool {
        matches!(self, Self::Laptop | Self::Smartphone)
    }

    pub fn profile(self) -> Profile {
        match self {
            Self::Switch2960
            | Self::GenericL3Switch
            | Self::GenericFiberSwitch
            | Self::GenericPoeSwitch => Profile::Switch,
            Self::Router4331 | Self::Router2811 => Profile::Router,
            Self::WirelessAccessPoint => Profile::Bridge,
            Self::IpPhone | Self::Laptop | Self::Smartphone => Profile::Computer,
            Self::InternetCloud => Profile::Server,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Switch2960 => "2960-24TT-L",
            Self::GenericL3Switch => "NetLab L3",
            Self::GenericFiberSwitch => "NetLab Fiber",
            Self::Router4331 => "ISR4331",
            Self::Router2811 => "2811 (2T)",
            Self::WirelessAccessPoint => "Access Point",
            Self::IpPhone => "IP Phone",
            Self::Laptop => "Laptop",
            Self::Smartphone => "Smartphone",
            Self::InternetCloud => "Internet Cloud",
            Self::GenericPoeSwitch => "NetLab PoE",
        }
    }

    pub fn port_descriptors(self) -> &'static [PortDescriptor] {
        match self {
            Self::Switch2960 => &SWITCH_2960,
            Self::GenericL3Switch => &GENERIC_L3_SWITCH,
            Self::GenericFiberSwitch => &GENERIC_FIBER_SWITCH,
            Self::Router4331 => &ROUTER_4331,
            Self::Router2811 => &ROUTER_2811,
            Self::WirelessAccessPoint => &ACCESS_POINT,
            Self::IpPhone => &IP_PHONE,
            Self::Laptop => &LAPTOP,
            Self::Smartphone => &[],
            Self::InternetCloud => &SERVER,
            Self::GenericPoeSwitch => &GENERIC_POE_SWITCH,
        }
    }
}

/// Port counts for generic chassis; endpoint numbers are independent of counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomLayout {
    /// Number of GigabitEthernet ports (legacy field name retained for archive compatibility).
    pub copper: u8,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub fast_ethernet: u8,
    /// Serial for a router, fiber for a switch.
    pub uplink: u8,
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

macro_rules! fe {
    ($index:literal) => {
        port(
            Medium::Copper,
            concat!("FastEthernet0/", $index),
            Some(concat!("fa0/", $index)),
            &[],
        )
    };
}
const CUSTOM_FAST: [PortDescriptor; 8] = [
    fe!(0),
    fe!(1),
    fe!(2),
    fe!(3),
    fe!(4),
    fe!(5),
    fe!(6),
    fe!(7),
];

const CUSTOM_ROUTER_COPPER: [PortDescriptor; 8] = [
    ge!(0),
    ge!(1),
    ge!(2),
    ge!(3),
    ge!(4),
    ge!(5),
    ge!(6),
    ge!(7),
];
const CUSTOM_SERIAL: [PortDescriptor; 4] = [serial!(0), serial!(1), serial!(2), serial!(3)];
const CUSTOM_FIBER: [PortDescriptor; 4] = [
    port(Medium::Fiber, "Fiber0/1", Some("fi0/1"), &[]),
    port(Medium::Fiber, "Fiber0/2", Some("fi0/2"), &[]),
    port(Medium::Fiber, "Fiber0/3", Some("fi0/3"), &[]),
    port(Medium::Fiber, "Fiber0/4", Some("fi0/4"), &[]),
];

impl CustomLayout {
    pub const MAX_COPPER: u8 = 8;
    pub const MAX_UPLINK: u8 = 4;
    pub const FIRST_UPLINK: u16 = 8;
    pub const FIRST_FAST: u16 = 13;
    pub const MAX_FAST: u8 = 8;
    const CONSOLE: u16 = 12;

    pub fn valid_for(self, profile: Profile) -> bool {
        matches!(profile, Profile::Router | Profile::Switch)
            && self.copper <= Self::MAX_COPPER
            && self.uplink <= Self::MAX_UPLINK
            && self.fast_ethernet <= Self::MAX_FAST
            && (self.copper > 0 || self.uplink > 0 || self.fast_ethernet > 0)
    }

    fn descriptor(self, profile: Profile, id: u16) -> Option<&'static PortDescriptor> {
        let copper = if profile == Profile::Router || self.fast_ethernet > 0 {
            &CUSTOM_ROUTER_COPPER[..]
        } else {
            &SWITCH[..8]
        };
        let uplink = if profile == Profile::Router {
            &CUSTOM_SERIAL
        } else {
            &CUSTOM_FIBER
        };
        if id < u16::from(self.copper) {
            copper.get(usize::from(id))
        } else if id == Self::CONSOLE {
            Some(&CONSOLE)
        } else if id >= Self::FIRST_FAST {
            let at = id - Self::FIRST_FAST;
            (at < u16::from(self.fast_ethernet)).then_some(())?;
            CUSTOM_FAST.get(usize::from(at))
        } else {
            let at = id.checked_sub(Self::FIRST_UPLINK)?;
            (at < u16::from(self.uplink)).then_some(())?;
            uplink.get(usize::from(at))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub name: String,
    pub profile: Profile,
    pub position: Position,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<EquipmentModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    custom_layout: Option<CustomLayout>,
    #[serde(default, skip_serializing_if = "nim_modules_empty")]
    modules: NimModules,
}

impl Node {
    pub fn ports(&self) -> Ports {
        Ports {
            base: self.model.map_or_else(
                || self.profile.port_descriptors(),
                EquipmentModel::port_descriptors,
            ),
            modules: self.modules,
            custom: self.custom_layout.map(|layout| (self.profile, layout)),
            is_4331: self.model == Some(EquipmentModel::Router4331),
        }
    }

    pub fn custom_layout(&self) -> Option<CustomLayout> {
        self.custom_layout
    }

    pub fn supports_svi(&self) -> bool {
        self.model.is_some_and(EquipmentModel::supports_svi)
    }

    pub fn supports_management_svi(&self) -> bool {
        self.profile == Profile::Switch
    }

    pub fn nim_module(&self, slot: NimSlot) -> Option<NimModule> {
        self.modules[slot.index()]
    }

    pub fn has_nim_modules(&self) -> bool {
        !nim_modules_empty(&self.modules)
    }

    pub fn port(&self, port: u16) -> Option<&'static PortDescriptor> {
        self.ports().get(port)
    }

    pub fn max_copper_speed(&self, port: u16) -> Option<u16> {
        (self.port(port)?.medium == Medium::Copper).then_some(if self.profile.repeats_copper() {
            10
        } else if self.port(port)?.name.starts_with("FastEthernet") {
            100
        } else {
            1000
        })
    }
}

/// Pin pairing of a virtual copper Ethernet cable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum CopperWiring {
    #[default]
    Auto,
    StraightThrough,
    Crossover,
}

impl CopperWiring {
    fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
}

/// Artificial impairments for virtual copper only. An idle cable has none.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LinkEffects {
    pub delay_ms: u16,
    pub loss_per_mille: u16,
    pub seed: u32,
    pub rate_kbps: Option<u32>,
}

impl LinkEffects {
    pub fn is_disabled(&self) -> bool {
        *self == Self::default()
    }

    fn validate(self) -> Result<(), Error> {
        if self.delay_ms > 10_000
            || self.loss_per_mille > 1_000
            || (self.loss_per_mille == 0 && self.seed != 0)
            || self
                .rate_kbps
                .is_some_and(|rate| !(1..=1_000_000).contains(&rate))
        {
            return Err(Error::InvalidLinkEffects);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub ends: [Endpoint; 2],
    pub medium: Medium,
    #[serde(default, skip_serializing_if = "CopperWiring::is_auto")]
    pub copper_wiring: CopperWiring,
    #[serde(default, skip_serializing_if = "LinkEffects::is_disabled")]
    pub copper_effects: LinkEffects,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    IdExhausted,
    InvalidIpv4,
    InvalidIpv6,
    InvalidDhcpEndpoint,
    InvalidDnsEndpoint,
    InvalidHttpEndpoint,
    HttpProjectStorageFull,
    InvalidTftpEndpoint,
    InvalidFtpEndpoint,
    InvalidNtpEndpoint,
    InvalidSnmpEndpoint,
    InvalidAaaEndpoint,
    InvalidRemoteConsoleEndpoint,
    InvalidVoiceRole,
    InvalidPhonePower,
    InvalidWirelessRole,
    InvalidSyslogEndpoint,
    InvalidMailEndpoint,
    TftpProjectStorageFull,
    FtpProjectStorageFull,
    InvalidRoute,
    InvalidCopperSettings,
    InvalidLinkEffects,
    InvalidSwitchVlan,
    InvalidSpanningTree,
    InvalidAggregation,
    InvalidDiscovery,
    InvalidDtp,
    InvalidVtp,
    InvalidPortSecurity,
    InvalidSubinterface,
    InvalidSwitchInterface,
    InvalidAcl,
    InvalidInspection,
    InvalidNat,
    InvalidFirewall,
    InvalidDhcpSnooping,

    InvalidSerialClock,
    UnsupportedNimSlot,
    NimRequiresPowerOff,
    NimPortConfigured,
    InvalidCustomLayout,
    CustomLayoutRequiresPowerOff,
    CustomPortInUse,
    InvalidName,
    InvalidHostname,
    UnknownNode,
    UnknownPort,
    UnknownLink,
    SelfLink,
    IncompatiblePorts,
    WrongCable,
    PortOccupied,
    InvalidConsolePair,
    InvalidSnapshot,
    InvalidNote,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Add {
        profile: Profile,
        name: String,
        position: Position,
    },
    AddModel {
        model: EquipmentModel,
        name: String,
        position: Position,
    },
    AddCustom {
        profile: Profile,
        layout: CustomLayout,
        name: String,
        position: Position,
    },
    Move {
        node: NodeId,
        position: Position,
    },
    Rename {
        node: NodeId,
        name: String,
    },
    Remove(NodeId),
    Connect {
        a: Endpoint,
        b: Endpoint,
        cable: Option<Medium>,
    },
    SetCopperWiring {
        link: LinkId,
        wiring: CopperWiring,
    },
    SetLinkEffects {
        link: LinkId,
        effects: LinkEffects,
    },
    Disconnect(LinkId),
    AddNote {
        position: Position,
        text: String,
    },
    EditNote {
        note: NoteId,
        position: Position,
        text: String,
    },
    RemoveNote(NoteId),
    SetCableBend {
        link: LinkId,
        bend: Option<Position>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    NodeAdded(NodeId),
    LinkAdded(LinkId),
    NoteAdded(NoteId),
    Updated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Topology {
    next_node: u64,
    next_link: u64,
    nodes: BTreeMap<NodeId, Node>,
    links: BTreeMap<LinkId, Link>,
    occupied: BTreeMap<Endpoint, LinkId>,
    next_note: u64,
    notes: BTreeMap<NoteId, CanvasNote>,
    bends: BTreeMap<LinkId, Position>,
}

impl Default for Topology {
    fn default() -> Self {
        Self {
            next_node: 1,
            next_link: 1,
            nodes: BTreeMap::new(),
            links: BTreeMap::new(),
            occupied: BTreeMap::new(),
            next_note: 1,
            notes: BTreeMap::new(),
            bends: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologySnapshot {
    next_node: u64,
    next_link: u64,
    nodes: Vec<(NodeId, Node)>,
    links: Vec<(LinkId, Link)>,
    #[serde(
        default = "first_annotation_id",
        skip_serializing_if = "is_first_annotation_id"
    )]
    next_note: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    notes: Vec<(NoteId, CanvasNote)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bends: Vec<(LinkId, Position)>,
}

fn first_annotation_id() -> u64 {
    1
}
fn is_first_annotation_id(value: &u64) -> bool {
    *value == 1
}

pub const MAX_NODES: usize = 4096;
pub const MAX_LINKS: usize = 16384;

impl Topology {
    /// Adopt a previous editor state without recycling identifiers from its future.
    pub fn historical(mut self, current: &Self) -> Self {
        self.next_node = self.next_node.max(current.next_node);
        self.next_link = self.next_link.max(current.next_link);
        self.next_note = self.next_note.max(current.next_note);
        self
    }

    fn same_graph(&self, other: &Self) -> bool {
        self.nodes == other.nodes
            && self.links == other.links
            && self.occupied == other.occupied
            && self.notes == other.notes
            && self.bends == other.bends
    }

    pub fn snapshot(&self) -> TopologySnapshot {
        TopologySnapshot {
            next_node: self.next_node,
            next_link: self.next_link,
            nodes: self.nodes().map(|(id, node)| (id, node.clone())).collect(),
            links: self.links().map(|(id, link)| (id, *link)).collect(),
            next_note: self.next_note,
            notes: self.notes().map(|(id, note)| (id, note.clone())).collect(),
            bends: self
                .bends
                .iter()
                .map(|(&id, &position)| (id, position))
                .collect(),
        }
    }

    pub fn restore(snapshot: TopologySnapshot) -> Result<Self, Error> {
        if snapshot.nodes.len() > MAX_NODES
            || snapshot.links.len() > MAX_LINKS
            || snapshot.next_node == 0
            || snapshot.next_link == 0
            || snapshot.next_note == 0
            || snapshot.notes.len() > MAX_NOTES
            || snapshot.bends.len() > MAX_LINKS
        {
            return Err(Error::InvalidSnapshot);
        }
        let mut topology = Self {
            next_node: snapshot.next_node,
            next_link: 1,
            ..Self::default()
        };
        for (id, node) in snapshot.nodes {
            if id.0 == 0
                || id.0 >= snapshot.next_node
                || node
                    .model
                    .is_some_and(|model| model.profile() != node.profile)
                || (node.has_nim_modules() && node.model != Some(EquipmentModel::Router4331))
                || node
                    .custom_layout
                    .is_some_and(|layout| node.model.is_some() || !layout.valid_for(node.profile))
                || Self::name(node.name.clone())? != node.name
                || topology.nodes.insert(id, node).is_some()
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        for (id, link) in snapshot.links {
            if id.0 == 0 || id.0 >= snapshot.next_link || topology.links.contains_key(&id) {
                return Err(Error::InvalidSnapshot);
            }
            topology.next_link = id.0;
            topology.apply(Command::Connect {
                a: link.ends[0],
                b: link.ends[1],
                cable: Some(link.medium),
            })?;
            if !link.copper_wiring.is_auto() {
                topology.apply(Command::SetCopperWiring {
                    link: id,
                    wiring: link.copper_wiring,
                })?;
            }
            if !link.copper_effects.is_disabled() {
                topology.apply(Command::SetLinkEffects {
                    link: id,
                    effects: link.copper_effects,
                })?;
            }
        }
        topology.next_link = snapshot.next_link;
        topology.next_note = snapshot.next_note;
        for (id, note) in snapshot.notes {
            if id.0 == 0
                || id.0 >= topology.next_note
                || Self::note_text(note.text.clone())? != note.text
                || topology.notes.insert(id, note).is_some()
            {
                return Err(Error::InvalidSnapshot);
            }
        }
        for (id, position) in snapshot.bends {
            if !topology.links.contains_key(&id) || topology.bends.insert(id, position).is_some() {
                return Err(Error::InvalidSnapshot);
            }
        }
        Ok(topology)
    }

    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub fn is_port_free(&self, endpoint: Endpoint) -> bool {
        self.port(endpoint).is_ok() && !self.occupied.contains_key(&endpoint)
    }

    /// Resolve an occupied endpoint without scanning every cable.
    pub fn link_at(&self, endpoint: Endpoint) -> Option<(LinkId, &Link)> {
        let id = *self.occupied.get(&endpoint)?;
        Some((id, self.links.get(&id)?))
    }

    pub fn nodes(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().map(|(&id, node)| (id, node))
    }

    pub fn links(&self) -> impl Iterator<Item = (LinkId, &Link)> {
        self.links.iter().map(|(&id, link)| (id, link))
    }

    pub fn notes(&self) -> impl Iterator<Item = (NoteId, &CanvasNote)> {
        self.notes.iter().map(|(&id, note)| (id, note))
    }

    pub fn note(&self, id: NoteId) -> Option<&CanvasNote> {
        self.notes.get(&id)
    }

    pub fn cable_bend(&self, id: LinkId) -> Option<Position> {
        self.bends.get(&id).copied()
    }

    fn note_text(text: String) -> Result<String, Error> {
        let text = text.trim();
        if text.is_empty()
            || text.chars().count() > MAX_NOTE_CHARS
            || text.lines().count() > MAX_NOTE_LINES
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(Error::InvalidNote);
        }
        Ok(text.to_owned())
    }

    fn name(name: String) -> Result<String, Error> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 64
            || trimmed.chars().any(char::is_control)
        {
            return Err(Error::InvalidName);
        }
        Ok(trimmed.to_owned())
    }

    fn port(&self, end: Endpoint) -> Result<(Profile, Medium), Error> {
        let node = self.nodes.get(&end.node).ok_or(Error::UnknownNode)?;
        let medium = node.port(end.port).ok_or(Error::UnknownPort)?.medium;
        Ok((node.profile, medium))
    }

    fn remove_link(&mut self, id: LinkId) -> Result<(), Error> {
        let link = self.links.remove(&id).ok_or(Error::UnknownLink)?;
        self.bends.remove(&id);
        for end in link.ends {
            self.occupied.remove(&end);
        }
        Ok(())
    }

    fn add(
        &mut self,
        profile: Profile,
        name: String,
        position: Position,
        model: Option<EquipmentModel>,
    ) -> Result<Applied, Error> {
        if self.nodes.len() >= MAX_NODES {
            return Err(Error::IdExhausted);
        }
        let name = Self::name(name)?;
        let id = NodeId(self.next_node);
        self.next_node = self.next_node.checked_add(1).ok_or(Error::IdExhausted)?;
        self.nodes.insert(
            id,
            Node {
                name,
                profile,
                position,
                model,
                custom_layout: None,
                modules: NO_NIM_MODULES,
            },
        );
        Ok(Applied::NodeAdded(id))
    }

    fn set_nim_module(
        &mut self,
        node: NodeId,
        slot: NimSlot,
        module: Option<NimModule>,
    ) -> Result<(), Error> {
        let device = self.nodes.get_mut(&node).ok_or(Error::UnknownNode)?;
        if device.model != Some(EquipmentModel::Router4331) {
            return Err(Error::UnsupportedNimSlot);
        }
        if device.nim_module(slot) == module {
            return Ok(());
        }
        let first = slot.first_port();
        if (first..first + 2).any(|port| self.occupied.contains_key(&Endpoint { node, port })) {
            return Err(Error::PortOccupied);
        }
        device.modules[slot.index()] = module;
        Ok(())
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        match command {
            Command::Add {
                profile,
                name,
                position,
            } => self.add(profile, name, position, None),
            Command::AddModel {
                model,
                name,
                position,
            } => self.add(model.profile(), name, position, Some(model)),
            Command::AddCustom {
                profile,
                layout,
                name,
                position,
            } => {
                if !layout.valid_for(profile) {
                    return Err(Error::InvalidCustomLayout);
                }
                let Applied::NodeAdded(node) = self.add(profile, name, position, None)? else {
                    return Err(Error::InvalidSnapshot);
                };
                self.nodes
                    .get_mut(&node)
                    .ok_or(Error::UnknownNode)?
                    .custom_layout = Some(layout);
                Ok(Applied::NodeAdded(node))
            }
            Command::Move { node, position } => {
                self.nodes
                    .get_mut(&node)
                    .ok_or(Error::UnknownNode)?
                    .position = position;
                Ok(Applied::Updated)
            }
            Command::Rename { node, name } => {
                let name = Self::name(name)?;
                self.nodes.get_mut(&node).ok_or(Error::UnknownNode)?.name = name;
                Ok(Applied::Updated)
            }
            Command::Remove(node) => {
                if self.nodes.remove(&node).is_none() {
                    return Err(Error::UnknownNode);
                }
                self.links.retain(|_, link| {
                    let remove = link.ends.iter().any(|end| end.node == node);
                    if remove {
                        for end in link.ends {
                            self.occupied.remove(&end);
                        }
                    }
                    !remove
                });
                self.bends.retain(|id, _| self.links.contains_key(id));
                Ok(Applied::Updated)
            }
            Command::Connect { a, b, cable } => {
                if a.node == b.node {
                    return Err(Error::SelfLink);
                }
                let (profile_a, medium) = self.port(a)?;
                let (profile_b, other) = self.port(b)?;
                if medium != other {
                    return Err(Error::IncompatiblePorts);
                }
                if cable.is_some_and(|cable| cable != medium) {
                    return Err(Error::WrongCable);
                }
                if medium == Medium::Console
                    && ((profile_a == Profile::Computer) == (profile_b == Profile::Computer))
                {
                    return Err(Error::InvalidConsolePair);
                }
                if self.occupied.contains_key(&a) || self.occupied.contains_key(&b) {
                    return Err(Error::PortOccupied);
                }
                if self.links.len() >= MAX_LINKS {
                    return Err(Error::IdExhausted);
                }
                let id = LinkId(self.next_link);
                self.next_link = self.next_link.checked_add(1).ok_or(Error::IdExhausted)?;
                let mut ends = [a, b];
                ends.sort_unstable();
                self.links.insert(
                    id,
                    Link {
                        ends,
                        medium,
                        copper_wiring: CopperWiring::Auto,
                        copper_effects: LinkEffects::default(),
                    },
                );
                self.occupied.extend(ends.map(|end| (end, id)));
                Ok(Applied::LinkAdded(id))
            }
            Command::SetCopperWiring { link, wiring } => {
                let link = self.links.get_mut(&link).ok_or(Error::UnknownLink)?;
                if link.medium != Medium::Copper {
                    return Err(Error::WrongCable);
                }
                link.copper_wiring = wiring;
                Ok(Applied::Updated)
            }
            Command::SetLinkEffects { link, effects } => {
                let link = self.links.get_mut(&link).ok_or(Error::UnknownLink)?;
                if link.medium != Medium::Copper {
                    return Err(Error::WrongCable);
                }
                effects.validate()?;
                link.copper_effects = effects;
                Ok(Applied::Updated)
            }
            Command::Disconnect(id) => {
                self.remove_link(id)?;
                Ok(Applied::Updated)
            }
            Command::AddNote { position, text } => {
                if self.notes.len() >= MAX_NOTES {
                    return Err(Error::IdExhausted);
                }
                let text = Self::note_text(text)?;
                let id = NoteId(self.next_note);
                self.next_note = self.next_note.checked_add(1).ok_or(Error::IdExhausted)?;
                self.notes.insert(id, CanvasNote { position, text });
                Ok(Applied::NoteAdded(id))
            }
            Command::EditNote {
                note,
                position,
                text,
            } => {
                let text = Self::note_text(text)?;
                *self.notes.get_mut(&note).ok_or(Error::InvalidNote)? =
                    CanvasNote { position, text };
                Ok(Applied::Updated)
            }
            Command::RemoveNote(note) => {
                self.notes.remove(&note).ok_or(Error::InvalidNote)?;
                Ok(Applied::Updated)
            }
            Command::SetCableBend { link, bend } => {
                if !self.links.contains_key(&link) {
                    return Err(Error::UnknownLink);
                }
                if let Some(position) = bend {
                    self.bends.insert(link, position);
                } else {
                    self.bends.remove(&link);
                }
                Ok(Applied::Updated)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn add(t: &mut Topology, profile: Profile) -> NodeId {
        let Applied::NodeAdded(id) = t
            .apply(Command::Add {
                profile,
                name: "Node".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("node");
        };
        id
    }
    fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }

    #[test]
    fn annotation_snapshot_is_bounded_and_dangling_bends_rejected() {
        let mut t = Topology::default();
        let a = add(&mut t, Profile::Computer);
        let b = add(&mut t, Profile::Switch);
        let Applied::LinkAdded(link) = t
            .apply(Command::Connect {
                a: end(a, 0),
                b: end(b, 0),
                cable: Some(Medium::Copper),
            })
            .unwrap()
        else {
            panic!("link")
        };
        let position = Position { x: -23, y: 40 };
        let before = t.clone();
        assert_eq!(
            t.apply(Command::AddNote {
                position,
                text: "x".repeat(MAX_NOTE_CHARS + 1)
            }),
            Err(Error::InvalidNote)
        );
        assert_eq!(t, before);
        assert!(
            t.apply(Command::AddNote {
                position,
                text: "  ".into()
            })
            .is_err()
        );
        let Applied::NoteAdded(note) = t
            .apply(Command::AddNote {
                position,
                text: "LAN\nтекст".into(),
            })
            .unwrap()
        else {
            panic!("note")
        };
        assert_eq!(t.note(note).unwrap().text, "LAN\nтекст");
        t.apply(Command::SetCableBend {
            link,
            bend: Some(position),
        })
        .unwrap();
        let mut snapshot = t.snapshot();
        snapshot.bends.push((link, position));
        assert_eq!(Topology::restore(snapshot), Err(Error::InvalidSnapshot));
        let mut snapshot = t.snapshot();
        snapshot.bends[0].0 = LinkId(99999);
        assert_eq!(Topology::restore(snapshot), Err(Error::InvalidSnapshot));
        let mut snapshot = t.snapshot();
        snapshot.notes[0].1.text = "\0bad".into();
        assert!(Topology::restore(snapshot).is_err());
        t.apply(Command::Disconnect(link)).unwrap();
        assert_eq!(t.cable_bend(link), None);
        t.apply(Command::RemoveNote(note)).unwrap();
        assert_eq!(t.notes().count(), 0);
        let restored = Topology::restore(t.snapshot()).unwrap();
        assert_eq!(restored, t);
        // Old archives do not need any annotation fields.
        let old_json = serde_json::to_value(before.snapshot()).unwrap();
        assert!(old_json.get("notes").is_none());
        assert!(old_json.get("bends").is_none());
        assert_eq!(
            Topology::restore(serde_json::from_value(old_json).unwrap()).unwrap(),
            before
        );
    }

    #[test]
    fn poe_only_phone_tracks_indexed_copper_links_and_the_exact_supply() {
        use voip::{PowerSource, PowerStatus};
        let mut p = Project::default();
        let mut add = |model, name: &str| {
            let Applied::NodeAdded(id) = p
                .apply(Command::AddModel {
                    model,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            id
        };
        let phone = add(EquipmentModel::IpPhone, "Phone");
        let standard = add(EquipmentModel::Switch2960, "2960");
        let supplier = add(EquipmentModel::GenericPoeSwitch, "PoE");
        let handset = end(phone, 0);
        assert_eq!(p.phone_power_status(phone), Some(PowerStatus::Local));
        assert_eq!(
            p.set_phone_power_source(standard, PowerSource::PoeOnly),
            Err(Error::InvalidPhonePower)
        );
        p.set_phone_power_source(phone, PowerSource::PoeOnly)
            .unwrap();
        assert_eq!(p.phone_power_status(phone), Some(PowerStatus::NoCable));
        for endpoint in [end(standard, 0), end(supplier, 4)] {
            let Applied::LinkAdded(id) = p
                .apply(Command::Connect {
                    a: handset,
                    b: endpoint,
                    cable: None,
                })
                .unwrap()
            else {
                unreachable!()
            };
            assert_eq!(p.link_at(handset).unwrap().0, id);
            assert_eq!(p.link_at(endpoint).unwrap().0, id);
            assert_eq!(p.phone_power_status(phone), Some(PowerStatus::NotPoePort));
            p.apply(Command::Disconnect(id)).unwrap();
            assert!(p.link_at(handset).is_none() && p.link_at(endpoint).is_none());
        }
        let power_port = end(supplier, 3);
        p.apply(Command::Connect {
            a: handset,
            b: power_port,
            cable: None,
        })
        .unwrap();
        assert_eq!(
            p.phone_power_status(phone),
            Some(PowerStatus::Poe {
                supplier: power_port
            })
        );
        assert_eq!(p.link_state(handset), Some(LinkState::Up));
        let fresh = Project::from_topology(Topology::restore(p.snapshot()).unwrap())
            .with_configuration(p.configuration_snapshot())
            .unwrap();
        assert_eq!(fresh, p);
        for device in [supplier, phone] {
            p.set_power(device, false).unwrap();
            assert_eq!(p.powered(phone), Some(false));
            p.set_power(device, true).unwrap();
            assert_eq!(p.powered(phone), Some(true));
        }
        p.set_running_port(power_port, false).unwrap();
        assert_eq!(p.phone_power_status(phone), Some(PowerStatus::SupplyOff));
        assert_eq!(p.link_state(handset), Some(LinkState::PowerOff));
        p.apply(Command::Remove(supplier)).unwrap();
        assert!(p.link_at(handset).is_none());
        assert_eq!(p.phone_power_status(phone), Some(PowerStatus::NoCable));
        p.set_phone_power_source(phone, PowerSource::Local).unwrap();
        assert!(!p.has_phone_power_settings());
        assert_eq!(p.powered(phone), Some(true));
    }

    #[test]
    fn ip_phone_has_uplink_and_pc_ports_and_rejects_a_forged_profile() {
        let mut project = Project::default();
        let Applied::NodeAdded(phone) = project
            .apply(Command::AddModel {
                model: EquipmentModel::IpPhone,
                name: "Phone".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected phone");
        };
        let node = project.node(phone).unwrap();
        assert_eq!(node.profile, Profile::Computer);
        assert_eq!(node.port(0).unwrap().medium, Medium::Copper);
        assert_eq!(node.ports().iter().count(), 2);
        assert_eq!(node.port(0).unwrap().name, "Switch");
        assert_eq!(node.port(1).unwrap().name, "PC");
        assert!(!project.permits_interface_ipv6(end(phone, 1)));
        assert!(
            project
                .set_running_wireless(
                    phone,
                    Some(wireless::Config {
                        role: wireless::Role::Client,
                        network: wireless::NetworkName::new("lab").unwrap(),
                        lesson: wireless::Lesson::Open,
                        passphrase: None,
                        ipv4: None,
                    })
                )
                .is_err()
        );
        let mut snapshot = project.snapshot();
        snapshot.nodes[0].1.profile = Profile::Switch;
        assert!(matches!(
            Topology::restore(snapshot),
            Err(Error::InvalidSnapshot)
        ));
    }

    #[test]
    fn unpopulated_4331_routes_only_through_its_data_ports() {
        let mut project = Project::default();
        let Applied::NodeAdded(router) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Router4331,
                name: "R1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router");
        };
        let node = project.node(router).unwrap();
        assert_eq!(node.profile, Profile::Router);
        assert_eq!(node.port(0).unwrap().name, "GigabitEthernet0/0/0");
        assert_eq!(node.port(1).unwrap().name, "GigabitEthernet0/0/1");
        assert_eq!(node.port(2).unwrap().medium, Medium::Console);
        assert!(node.port(3).is_none());
        assert_eq!(node.port(7).unwrap().name, "GigabitEthernet0/0/2");
        assert_eq!(node.max_copper_speed(7), Some(1000));
        assert_eq!(node.max_copper_speed(0), Some(1000));
        assert_eq!(node.max_copper_speed(2), None);
        assert!(project.permits_interface_ipv4(end(router, 1)));
        assert!(!project.permits_interface_ipv4(end(router, 2)));
        assert!(!project.permits_interface_ipv4(end(router, 3)));
    }

    #[test]
    fn link_state_tracks_both_ends_and_physical_connection() {
        let mut project = Project::default();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected node")
            };
            id
        };
        let a = end(add(Profile::Computer, "PC A"), 0);
        let b = end(add(Profile::Router, "Router B"), 0);
        let c = end(add(Profile::Router, "Router C"), 2);
        let b_serial = Endpoint { port: 2, ..b };
        assert_eq!(project.link_state(a), Some(LinkState::Disconnected));
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            panic!("expected link")
        };
        assert_eq!(project.link_state(a), Some(LinkState::Up));
        assert_eq!(project.link_state(b), Some(LinkState::Up));
        project.set_running_port(b, false).unwrap();
        assert_eq!(project.link_state(a), Some(LinkState::PeerAdminDown));
        assert_eq!(project.link_state(b), Some(LinkState::AdminDown));
        project.apply(Command::Disconnect(link)).unwrap();
        assert_eq!(project.link_state(a), Some(LinkState::Disconnected));
        assert_eq!(project.link_state(Endpoint { port: 1, ..a }), None);
        project
            .apply(Command::Connect {
                a: b_serial,
                b: c,
                cable: None,
            })
            .unwrap();
        assert_eq!(project.link_state(c), Some(LinkState::SerialNeedsClock));
    }

    #[test]
    fn rename_move_and_delete_leave_stable_identity() {
        let mut t = Topology::default();
        let pc = add(&mut t, Profile::Computer);
        let switch = add(&mut t, Profile::Switch);
        let a = end(pc, 0);
        let b = end(switch, 0);
        t.apply(Command::Connect { a, b, cable: None }).unwrap();
        t.apply(Command::Rename {
            node: pc,
            name: "  ПК 01  ".into(),
        })
        .unwrap();
        t.apply(Command::Move {
            node: pc,
            position: Position { x: -40, y: 90 },
        })
        .unwrap();
        assert_eq!(t.nodes().next().unwrap().1.name, "ПК 01");
        assert_eq!(t.links().next().unwrap().1.ends, [a, b]);
        t.apply(Command::Remove(pc)).unwrap();
        let new_pc = add(&mut t, Profile::Computer);
        assert!(new_pc > pc);
        assert_eq!(t.links().count(), 0);
        assert!(
            t.apply(Command::Connect {
                a: end(new_pc, 0),
                b,
                cable: None
            })
            .is_ok()
        );
    }

    #[test]
    fn invalid_commands_are_atomic_and_occupied_ports_are_reusable() {
        let mut t = Topology::default();
        let a = add(&mut t, Profile::Router);
        let b = add(&mut t, Profile::Router);
        let valid_a = end(a, 2);
        let valid_b = end(b, 2);
        for (command, expected) in [
            (
                Command::Connect {
                    a: valid_a,
                    b: end(a, 3),
                    cable: None,
                },
                Error::SelfLink,
            ),
            (
                Command::Connect {
                    a: valid_a,
                    b: end(b, 41),
                    cable: None,
                },
                Error::UnknownPort,
            ),
            (
                Command::Connect {
                    a: valid_a,
                    b: end(b, 0),
                    cable: None,
                },
                Error::IncompatiblePorts,
            ),
            (
                Command::Connect {
                    a: valid_a,
                    b: valid_b,
                    cable: Some(Medium::Copper),
                },
                Error::WrongCable,
            ),
            (
                Command::Connect {
                    a: end(a, 4),
                    b: end(b, 4),
                    cable: None,
                },
                Error::InvalidConsolePair,
            ),
            (
                Command::Rename {
                    node: b,
                    name: "\t".into(),
                },
                Error::InvalidName,
            ),
        ] {
            let previous = t.clone();
            assert_eq!(t.apply(command), Err(expected));
            assert_eq!(t, previous);
        }
        let Applied::LinkAdded(id) = t
            .apply(Command::Connect {
                a: valid_a,
                b: valid_b,
                cable: None,
            })
            .unwrap()
        else {
            panic!("link");
        };
        let previous = t.clone();
        assert_eq!(
            t.apply(Command::Connect {
                a: valid_a,
                b: end(b, 3),
                cable: None
            }),
            Err(Error::PortOccupied)
        );
        assert_eq!(t, previous);
        t.apply(Command::Disconnect(id)).unwrap();
        assert!(
            t.apply(Command::Connect {
                a: valid_a,
                b: end(b, 3),
                cable: None
            })
            .is_ok()
        );
    }
}
