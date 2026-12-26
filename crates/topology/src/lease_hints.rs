//! Saved DHCP address preferences, not active network state. The desktop
//! must reacquire and verify them through virtual packets on every open.
use crate::{Endpoint, HostIpv4};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, Ipv6Addr},
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4Hint {
    pub client: Endpoint,
    pub service: Endpoint,
    pub relay: Option<Endpoint>,
    pub address: Ipv4Addr,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Hint {
    pub client: Endpoint,
    pub service: Endpoint,
    pub address: Ipv6Addr,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseHints {
    pub ipv4: Vec<Ipv4Hint>,
    pub ipv6: Vec<Ipv6Hint>,
}

impl LeaseHints {
    /// Structural checks only. Missing/stale topology endpoints are discarded
    /// on replay rather than preventing a valid configuration from opening.
    pub fn valid(&self) -> bool {
        if self.ipv4.len() > crate::MAX_NODES || self.ipv6.len() > crate::MAX_NODES {
            return false;
        }
        let mut v4 = BTreeSet::new();
        let mut v6 = BTreeSet::new();
        self.ipv4.iter().all(|hint| {
            hint.client.port == 0
                && hint.client != hint.service
                && hint.client.node.get() != 0
                && hint.service.node.get() != 0
                && hint.relay.is_none_or(|relay| relay.node.get() != 0)
                && HostIpv4::valid_address(hint.address)
                && v4.insert(hint.client)
        }) && self.ipv6.iter().all(|hint| {
            hint.client != hint.service
                && hint.client.node.get() != 0
                && hint.service.node.get() != 0
                && !hint.address.is_multicast()
                && !hint.address.is_unspecified()
                && !hint.address.is_loopback()
                && !hint.address.is_unicast_link_local()
                && v6.insert(hint.client)
        })
    }
}
