//! Offline topology commands. IDs are stable and independent from display names.
pub mod acl;
mod dhcp;
mod dhcp_router;
mod dns;
pub mod http;
pub mod inspect;
mod project;
pub mod rip;
pub mod routing;
pub use dhcp::{Pool as DhcpPool, PoolError as DhcpPoolError};
pub use dhcp_router::{RouterDhcp, RouterDhcpError, RouterSubnet};
pub use dns::{Config as DnsConfig, Name as DnsName, Record as DnsRecord, Zone as DnsZone};
pub mod vlan;
pub use project::{
    COPPER_SPEEDS, ConfigurationSnapshot, CopperSettings, Duplex, HostIpv4, LinkState, Project,
    SERIAL_CLOCK_RATES, SerialRole, SerialStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NodeId(u64);

impl NodeId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct LinkId(u64);

impl LinkId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct Endpoint {
    pub node: NodeId,
    /// Zero-based index in the profile's ordered port manifest.
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Medium {
    Copper,
    Serial,
    Console,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Profile {
    Computer,
    Server,
    Router,
    Switch,
}

const ROUTER: &[Medium] = &[
    Medium::Copper,
    Medium::Copper,
    Medium::Serial,
    Medium::Serial,
    Medium::Console,
];
const COMPUTER: &[Medium] = &[Medium::Copper, Medium::Console];
const SWITCH: &[Medium] = &[
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Copper,
    Medium::Console,
];

impl Profile {
    pub fn ports(self) -> &'static [Medium] {
        match self {
            Self::Computer => COMPUTER,
            Self::Server => &COMPUTER[..1],
            Self::Router => ROUTER,
            Self::Switch => SWITCH,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Position {
    pub x: i32,
    pub y: i32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub profile: Profile,
    pub position: Position,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub ends: [Endpoint; 2],
    pub medium: Medium,
    #[serde(default, skip_serializing_if = "CopperWiring::is_auto")]
    pub copper_wiring: CopperWiring,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    IdExhausted,
    InvalidIpv4,
    InvalidDhcpEndpoint,
    InvalidDnsEndpoint,
    InvalidHttpEndpoint,
    InvalidRoute,
    InvalidCopperSettings,
    InvalidSwitchVlan,
    InvalidAcl,
    InvalidInspection,

    InvalidSerialClock,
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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Command {
    Add {
        profile: Profile,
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
    Disconnect(LinkId),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    NodeAdded(NodeId),
    LinkAdded(LinkId),
    Updated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Topology {
    next_node: u64,
    next_link: u64,
    nodes: BTreeMap<NodeId, Node>,
    links: BTreeMap<LinkId, Link>,
    occupied: BTreeSet<Endpoint>,
}

impl Default for Topology {
    fn default() -> Self {
        Self {
            next_node: 1,
            next_link: 1,
            nodes: BTreeMap::new(),
            links: BTreeMap::new(),
            occupied: BTreeSet::new(),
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
}

pub const MAX_NODES: usize = 4096;
pub const MAX_LINKS: usize = 16384;

impl Topology {
    /// Adopt a previous editor state without recycling identifiers from its future.
    pub fn historical(mut self, current: &Self) -> Self {
        self.next_node = self.next_node.max(current.next_node);
        self.next_link = self.next_link.max(current.next_link);
        self
    }

    pub fn snapshot(&self) -> TopologySnapshot {
        TopologySnapshot {
            next_node: self.next_node,
            next_link: self.next_link,
            nodes: self.nodes().map(|(id, node)| (id, node.clone())).collect(),
            links: self.links().map(|(id, link)| (id, *link)).collect(),
        }
    }

    pub fn restore(snapshot: TopologySnapshot) -> Result<Self, Error> {
        if snapshot.nodes.len() > MAX_NODES
            || snapshot.links.len() > MAX_LINKS
            || snapshot.next_node == 0
            || snapshot.next_link == 0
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
        }
        topology.next_link = snapshot.next_link;
        Ok(topology)
    }

    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.get(&id)
    }

    pub fn is_port_free(&self, endpoint: Endpoint) -> bool {
        self.port(endpoint).is_ok() && !self.occupied.contains(&endpoint)
    }

    pub fn nodes(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().map(|(&id, node)| (id, node))
    }

    pub fn links(&self) -> impl Iterator<Item = (LinkId, &Link)> {
        self.links.iter().map(|(&id, link)| (id, link))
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
        let medium = *node
            .profile
            .ports()
            .get(usize::from(end.port))
            .ok_or(Error::UnknownPort)?;
        Ok((node.profile, medium))
    }

    fn remove_link(&mut self, id: LinkId) -> Result<(), Error> {
        let link = self.links.remove(&id).ok_or(Error::UnknownLink)?;
        for end in link.ends {
            self.occupied.remove(&end);
        }
        Ok(())
    }

    pub fn apply(&mut self, command: Command) -> Result<Applied, Error> {
        match command {
            Command::Add {
                profile,
                name,
                position,
            } => {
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
                    },
                );
                Ok(Applied::NodeAdded(id))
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
                if self.occupied.contains(&a) || self.occupied.contains(&b) {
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
                    },
                );
                self.occupied.extend(ends);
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
            Command::Disconnect(id) => {
                self.remove_link(id)?;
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
