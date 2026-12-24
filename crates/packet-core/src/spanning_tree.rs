//! Single-tree bridge state machine for the virtual network only.
//! Advertisements are internal messages, not external BPDU bytes.

use crate::TICKS_PER_SECOND;
use netlab_simulation_core::Tick;
use netlab_topology::{
    Endpoint, NodeId,
    spanning_tree::{Config, Mode, PathCost, Priority},
};
use std::collections::BTreeMap;

pub const HELLO_TICKS: u64 = 2 * TICKS_PER_SECOND;
pub const FORWARD_DELAY_TICKS: u64 = 15 * TICKS_PER_SECOND;
const MAX_AGE_TICKS: u64 = 20 * TICKS_PER_SECOND;
const MAX_BRIDGE_HOPS: u8 = 32;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BridgeId {
    pub priority: Priority,
    pub node: NodeId,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Path {
    root: BridgeId,
    cost: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    path: Path,
    sender: BridgeId,
    port: u16,
    originated: Tick,
    hops: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attachment {
    /// An actual host/router endpoint, not an unknown or unmanaged bridge.
    HostEdge,
    Peer {
        endpoint: Endpoint,
        cost: PathCost,
    },
    /// A link to a switch that is not participating in this tree.
    UnmanagedBridge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Edge,
    Root,
    Designated,
    Alternate,
    Unmanaged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Discarding,
    Listening,
    Learning,
    Forwarding,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortView {
    pub role: Role,
    pub phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Selection {
    path: Path,
    sender: BridgeId,
    sender_port: u16,
    receiver_port: u16,
}

// Epoch distinguishes a retired proposal from the current designation even
// when the switch returns to the same path or the cable is reattached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Proposal {
    epoch: u64,
    path: Path,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rapid {
    None,
    Proposal(Proposal),
    Agreement(Proposal),
}

#[derive(Clone, Copy)]
struct Port {
    link: Attachment,
    observed: Option<Advertisement>,
    role: Role,
    role_since: Tick,
    rapid: Rapid,
    agreed: bool,
}

pub struct Bridge {
    id: BridgeId,
    mode: Mode,
    now: Tick,
    via: Option<Selection>,
    epoch: u64,
    known_forest: bool,
    ports: BTreeMap<u16, Port>,
}

impl Bridge {
    pub fn new(node: NodeId, config: &Config, now: Tick) -> Self {
        Self {
            id: BridgeId {
                priority: config.priority,
                node,
            },
            mode: config.mode,
            now,
            via: None,
            epoch: 0,
            known_forest: false,
            ports: BTreeMap::new(),
        }
    }

    pub fn id(&self) -> BridgeId {
        self.id
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn path(&self) -> Path {
        self.via.map_or(
            Path {
                root: self.id,
                cost: 0,
            },
            |selection| selection.path,
        )
    }

    pub fn root(&self) -> (BridgeId, u64) {
        let path = self.path();
        (path.root, path.cost)
    }

    pub fn set_link(&mut self, port: u16, link: Option<Attachment>) {
        if self.ports.get(&port).map(|p| p.link) == link {
            return;
        }
        self.invalidate_rapid();
        if let Some(link) = link {
            self.ports.insert(
                port,
                Port {
                    link,
                    observed: None,
                    role: match link {
                        Attachment::HostEdge => Role::Edge,
                        Attachment::Peer { .. } => Role::Designated,
                        Attachment::UnmanagedBridge => Role::Unmanaged,
                    },
                    role_since: self.now,
                    rapid: Rapid::None,
                    agreed: false,
                },
            );
        } else {
            self.ports.remove(&port);
        }
        self.recompute();
    }

    pub fn advance(&mut self, now: Tick) {
        if now <= self.now {
            return;
        }
        self.now = now;
        let mut expired = false;
        for port in self.ports.values_mut() {
            if port.observed.is_some_and(|adv| !Self::fresh(now, adv)) {
                expired = true;
                port.observed = None;
                port.role_since = self.now;
            }
        }
        if expired {
            self.invalidate_rapid();
        }
        self.recompute();
    }

    fn invalidate_rapid(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        for info in self.ports.values_mut() {
            if info.agreed {
                info.role_since = self.now;
            }
            info.agreed = false;
            info.rapid = Rapid::None;
        }
    }

    // A validated physical tree has no redundant L2 path to synchronize.
    // In other components retain the conservative leaf rule.
    fn can_agree_rapidly(&self) -> bool {
        self.known_forest
            || self
                .ports
                .values()
                .filter(|p| p.link != Attachment::HostEdge)
                .count()
                == 1
    }

    fn rapid_message(&self, port: u16) -> Rapid {
        let Some(info) = self.ports.get(&port) else {
            return Rapid::None;
        };
        match info.role {
            Role::Designated => Rapid::Proposal(Proposal {
                epoch: self.epoch,
                path: self.path(),
            }),
            Role::Root if self.can_agree_rapidly() => info.rapid,
            _ => Rapid::None,
        }
    }

    fn receive_rapid(&mut self, port: u16, adv: Advertisement, rapid: Rapid) {
        let synchronized = self.can_agree_rapidly();
        let own = self.rapid_message(port);
        let Some(info) = self.ports.get_mut(&port) else {
            return;
        };
        match rapid {
            Rapid::Proposal(proposal)
                if info.role == Role::Root && synchronized && proposal.path == adv.path =>
            {
                info.rapid = Rapid::Agreement(proposal);
                info.agreed = true;
            }
            Rapid::Agreement(proposal)
                if own == Rapid::Proposal(proposal)
                    && adv.path.root == proposal.path.root
                    && adv.path.cost > proposal.path.cost =>
            {
                info.agreed = true;
            }
            _ => {}
        }
    }

    fn fresh(now: Tick, adv: Advertisement) -> bool {
        adv.originated <= now
            && now.0 - adv.originated.0 < MAX_AGE_TICKS
            && adv.hops < MAX_BRIDGE_HOPS
    }

    /// The caller delivers this over an operational virtual inter-switch link.
    pub fn advertisement(&self, port: u16) -> Option<Advertisement> {
        if !matches!(self.ports.get(&port)?.link, Attachment::Peer { .. }) {
            return None;
        }
        let (originated, hops) = match self.via {
            Some(selection) => {
                let upstream = self.ports.get(&selection.receiver_port)?.observed?;
                (upstream.originated, upstream.hops + 1)
            }
            None => (self.now, 0),
        };
        let adv = Advertisement {
            path: self.path(),
            sender: self.id,
            port,
            originated,
            hops,
        };
        Self::fresh(self.now, adv).then_some(adv)
    }

    pub fn observe(&mut self, port: u16, adv: Advertisement) -> bool {
        if !Self::fresh(self.now, adv) || adv.sender.node == self.id.node {
            return false;
        }
        let Some(local) = self.ports.get_mut(&port) else {
            return false;
        };
        if !matches!(local.link, Attachment::Peer {endpoint, ..}
            if endpoint.node == adv.sender.node && endpoint.port == adv.port)
        {
            return false;
        }
        if local.observed.is_none() {
            local.role_since = self.now;
        }
        local.observed = Some(adv);
        self.recompute();
        true
    }

    fn recompute(&mut self) {
        let prior = self.via;
        self.via = self
            .ports
            .iter()
            .filter_map(|(&port, info)| {
                let Attachment::Peer { cost, .. } = info.link else {
                    return None;
                };
                let adv = info.observed?;
                (adv.path.root < self.id).then_some(Selection {
                    path: Path {
                        root: adv.path.root,
                        cost: adv.path.cost.saturating_add(u64::from(u32::from(cost))),
                    },
                    sender: adv.sender,
                    sender_port: adv.port,
                    receiver_port: port,
                })
            })
            .min();
        let path = self.path();
        let mut changed = self.via != prior;
        for (&port, info) in &mut self.ports {
            let role = match info.link {
                Attachment::HostEdge => Role::Edge,
                Attachment::UnmanagedBridge => Role::Unmanaged,
                Attachment::Peer { .. }
                    if self.via.is_some_and(|via| via.receiver_port == port) =>
                {
                    Role::Root
                }
                Attachment::Peer { .. }
                    if info.observed.is_some_and(|peer| {
                        (peer.path, peer.sender, peer.port) < (path, self.id, port)
                    }) =>
                {
                    Role::Alternate
                }
                Attachment::Peer { .. } => Role::Designated,
            };
            if info.role != role || self.via != prior {
                changed = true;
                info.role = role;
                info.role_since = self.now;
            }
        }
        if changed {
            self.invalidate_rapid();
        }
    }

    pub fn port(&self, port: u16) -> Option<PortView> {
        let info = self.ports.get(&port)?;
        let phase = match info.role {
            Role::Edge => Phase::Forwarding,
            Role::Alternate | Role::Unmanaged => Phase::Discarding,
            Role::Root | Role::Designated if info.observed.is_none() => Phase::Discarding,
            Role::Root | Role::Designated if info.agreed => Phase::Forwarding,
            Role::Root | Role::Designated => match self.now.0 - info.role_since.0 {
                ticks if ticks < FORWARD_DELAY_TICKS => Phase::Listening,
                ticks if ticks < 2 * FORWARD_DELAY_TICKS => Phase::Learning,
                _ => Phase::Forwarding,
            },
        };
        Some(PortView {
            role: info.role,
            phase,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, Position, Profile, Project};

    fn bridge_ids() -> [NodeId; 3] {
        let mut project = Project::default();
        std::array::from_fn(|i| {
            let Applied::NodeAdded(id) = project
                .apply(Command::Add {
                    profile: Profile::Switch,
                    name: format!("S{i}"),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected switch");
            };
            id
        })
    }

    fn peer(node: NodeId, port: u16, value: u32) -> Option<Attachment> {
        Some(Attachment::Peer {
            endpoint: Endpoint { node, port },
            cost: PathCost::new(value).unwrap(),
        })
    }

    #[test]
    fn only_observed_peers_win_root_selection_and_information_ages() {
        let [a, b, c] = bridge_ids();
        let config = Config::new(Mode::Stp);
        let mut root = Bridge::new(a, &config, Tick(0));
        let mut bridge = Bridge::new(b, &config, Tick(0));
        let mut wrong = Bridge::new(c, &config, Tick(0));
        root.set_link(0, peer(b, 5, 6));
        wrong.set_link(0, peer(b, 5, 6));
        bridge.set_link(5, peer(a, 0, 7));
        bridge.set_link(6, Some(Attachment::UnmanagedBridge));
        bridge.set_link(7, Some(Attachment::HostEdge));
        assert_eq!(bridge.root(), (bridge.id(), 0));
        assert_eq!(bridge.port(5).unwrap().phase, Phase::Discarding);
        assert_eq!(bridge.port(6).unwrap().phase, Phase::Discarding);
        assert_eq!(bridge.port(7).unwrap().phase, Phase::Forwarding);
        assert!(!bridge.observe(5, wrong.advertisement(0).unwrap()));
        assert!(bridge.observe(5, root.advertisement(0).unwrap()));
        assert_eq!(bridge.root(), (root.id(), 7));
        assert_eq!(
            bridge.port(5).unwrap(),
            PortView {
                role: Role::Root,
                phase: Phase::Listening
            }
        );
        bridge.advance(Tick(FORWARD_DELAY_TICKS));
        assert_eq!(bridge.port(5).unwrap().phase, Phase::Learning);
        root.advance(Tick(FORWARD_DELAY_TICKS));
        assert!(bridge.observe(5, root.advertisement(0).unwrap()));
        bridge.advance(Tick(2 * FORWARD_DELAY_TICKS));
        assert_eq!(bridge.port(5).unwrap().phase, Phase::Forwarding);
        bridge.advance(Tick(FORWARD_DELAY_TICKS + MAX_AGE_TICKS));
        assert_eq!(bridge.port(5).unwrap().phase, Phase::Discarding);
        assert_eq!(bridge.root(), (bridge.id(), 0));
        assert!(!bridge.observe(5, root.advertisement(0).unwrap()));
    }

    #[test]
    fn retired_proposal_cannot_open_an_unchanged_designated_path() {
        let [a, b, _] = bridge_ids();
        let cfg = Config::new(Mode::Rstp);
        let mut root = Bridge::new(a, &cfg, Tick(0));
        let mut leaf = Bridge::new(b, &cfg, Tick(0));
        root.set_link(0, peer(b, 0, 7));
        leaf.set_link(0, peer(a, 0, 7));
        let adv = root.advertisement(0).unwrap();
        assert!(leaf.observe(0, adv));
        leaf.receive_rapid(0, adv, root.rapid_message(0));
        let retired = leaf.rapid_message(0);
        let adv = leaf.advertisement(0).unwrap();
        root.set_link(0, None);
        root.set_link(0, peer(b, 0, 7));
        assert!(root.observe(0, adv));
        root.receive_rapid(0, adv, retired);
        assert_eq!(root.port(0).unwrap().phase, Phase::Listening);
        let current = root.advertisement(0).unwrap();
        assert!(leaf.observe(0, current));
        leaf.receive_rapid(0, current, root.rapid_message(0));
        root.receive_rapid(0, adv, leaf.rapid_message(0));
        assert_eq!(root.port(0).unwrap().phase, Phase::Forwarding);
    }

    #[test]
    fn triangle_chooses_root_by_priority_then_cost_and_reacts_to_link_removal() {
        let [a, b, c] = bridge_ids();
        let config = Config::new(Mode::Stp);
        let mut low = config.clone();
        low.priority = Priority::new(4096).unwrap();
        let mut bridges = [
            Bridge::new(a, &config, Tick(0)),
            Bridge::new(b, &low, Tick(0)),
            Bridge::new(c, &config, Tick(0)),
        ];
        let ab = ((0, 0), (1, 0));
        let bc = ((1, 1), (2, 0));
        let ac = ((0, 1), (2, 1));
        for ((x, p), (y, q)) in [ab, bc, ac] {
            let cost = if ((x, p), (y, q)) == bc { 40 } else { 10 };
            let (left, right) = (bridges[x].id.node, bridges[y].id.node);
            bridges[x].set_link(p, peer(right, q, cost));
            bridges[y].set_link(q, peer(left, p, cost));
        }
        type BridgePort = (usize, u16);
        let deliver = |bridges: &mut [Bridge; 3], links: &[(BridgePort, BridgePort)]| {
            for _ in 0..3 {
                let messages: Vec<_> = links
                    .iter()
                    .flat_map(|&((x, p), (y, q))| {
                        [
                            (y, q, bridges[x].advertisement(p).unwrap()),
                            (x, p, bridges[y].advertisement(q).unwrap()),
                        ]
                    })
                    .collect();
                for (bridge, port, adv) in messages {
                    assert!(bridges[bridge].observe(port, adv));
                }
            }
        };
        deliver(&mut bridges, &[ab, bc, ac]);
        assert_eq!(bridges[2].root(), (bridges[1].id(), 20));
        assert_eq!(bridges[2].port(1).unwrap().role, Role::Root);
        assert_eq!(bridges[2].port(0).unwrap().role, Role::Alternate);
        bridges[1].set_link(0, None);
        bridges[0].set_link(0, None);
        deliver(&mut bridges, &[bc, ac]);
        assert_eq!(bridges[2].root(), (bridges[1].id(), 40));
        assert_eq!(bridges[0].root(), (bridges[1].id(), 50));
        assert_eq!(bridges[2].port(0).unwrap().role, Role::Root);
    }
}

mod session;
pub use session::{Entry, Error, Event, Session};
