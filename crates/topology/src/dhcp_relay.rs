//! Saved, opt-in DHCPv4 relay settings. These are addresses in a virtual project.
use crate::{HostIpv4, routing::Network};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(try_from = "Settings")]
pub struct Relay {
    server: Ipv4Addr,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    server: Ipv4Addr,
}

impl TryFrom<Settings> for Relay {
    type Error = &'static str;

    fn try_from(settings: Settings) -> Result<Self, Self::Error> {
        Self::new(settings.server).ok_or("invalid virtual DHCP relay server")
    }
}

impl Relay {
    pub fn new(server: Ipv4Addr) -> Option<Self> {
        (HostIpv4::valid_address(server) && !server.is_link_local()).then_some(Self { server })
    }

    pub fn server(self) -> Ipv4Addr {
        self.server
    }

    /// The first implementation models one remote server on a different
    /// subnet. The client LAN address becomes giaddr, not pool option 3.
    pub fn matches(self, ingress: HostIpv4) -> bool {
        ingress.prefix() <= 30
            && !ingress.address().is_link_local()
            && Network::containing(ingress.address(), ingress.prefix()).is_some_and(|network| {
                network.contains_host(ingress.address()) && !network.contains(self.server)
            })
    }
}
