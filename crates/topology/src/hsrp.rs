//! Saved settings for the offline IPv4 first-hop redundancy lab.
use crate::{HostIpv4, routing::Network};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// The model supports one explicitly configured group on a physical LAN port.
/// The elected role, timers and learned state are never serialized.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "InterfaceData")]
pub struct Interface {
    pub group: u8,
    virtual_ip: Ipv4Addr,
    pub priority: u8,
    pub preempt: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterfaceData {
    group: u8,
    virtual_ip: Ipv4Addr,
    priority: u8,
    preempt: bool,
}

impl TryFrom<InterfaceData> for Interface {
    type Error = &'static str;

    fn try_from(data: InterfaceData) -> Result<Self, Self::Error> {
        Self::new(data.group, data.virtual_ip, data.priority, data.preempt)
            .ok_or("invalid virtual IPv4 gateway")
    }
}

impl Interface {
    pub fn new(group: u8, virtual_ip: Ipv4Addr, priority: u8, preempt: bool) -> Option<Self> {
        (HostIpv4::valid_address(virtual_ip) && !virtual_ip.is_link_local()).then_some(Self {
            group,
            virtual_ip,
            priority,
            preempt,
        })
    }

    pub fn virtual_ip(self) -> Ipv4Addr {
        self.virtual_ip
    }

    /// The lab models ordinary shared LANs, not point-to-point /31 addressing.
    pub fn matches(self, physical: HostIpv4) -> bool {
        let local = physical.address();
        let prefix = physical.prefix();
        prefix <= 30
            && !local.is_link_local()
            && local != self.virtual_ip
            && Network::containing(local, prefix)
                .is_some_and(|net| net.contains_host(local) && net.contains_host(self.virtual_ip))
    }
}
