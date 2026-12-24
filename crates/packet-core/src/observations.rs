//! Runtime-only observations; never serialized with a project.
use crate::{Endpoint, NodeId, Tick, nat};
use netlab_topology::acl::Direction;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleHits {
    pub permitted: u32,
    pub denied: u32,
    /// The rule would deny this packet, but a matching inspection state admitted it.
    pub inspection_returns: u32,
}

/// Indexed by the ACL attachment and the one-based rule number, or implicit deny.
pub type AclHits = BTreeMap<(Endpoint, Direction, Option<usize>), RuleHits>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Icmp,
    Tcp {
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        phase: TcpPhase,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpPhase {
    Opening,
    Established,
    Closing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneSessionKind {
    Echo {
        identifier: u16,
        sequence: u16,
    },
    Udp {
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
    },
    Tcp {
        source_port: NonZeroU16,
        destination_port: NonZeroU16,
        phase: TcpPhase,
    },
}

pub type ZoneSession = InspectionSession<ZoneSessionKind>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InspectionSession<K = SessionKind> {
    /// Policy direction follows the flow from ingress to egress.
    pub ingress: Endpoint,
    pub egress: Endpoint,
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub kind: K,
    pub expires_at: Tick,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatCounts {
    pub outbound: u32,
    pub inbound: u32,
    /// A configured alias or allocation was unavailable. ACL and link drops
    /// belong to their own counters, even if a NAT preview had been computed.
    pub unavailable: u32,
}

pub type NatHits = BTreeMap<NodeId, NatCounts>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatDirection {
    Outbound,
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatTranslation {
    pub direction: NatDirection,
    pub transport: nat::Transport,
    pub before: nat::Socket,
    pub after: nat::Socket,
}
