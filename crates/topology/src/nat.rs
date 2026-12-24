//! Data-only address translation settings for a simulated IPv4 router.
use crate::{HostIpv4, routing::Network};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr, num::NonZeroU16};

pub const MAX_ROLE_PORTS: usize = 16;
pub const MAX_STATIC: usize = 16;
pub const MAX_POOL: usize = 16;
pub const MAX_PAT_PORTS: u32 = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    Inside,
    Outside,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub inside: Ipv4Addr,
    pub translated: Ipv4Addr,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum Dynamic {
    Pool {
        source: Network,
        addresses: Vec<Ipv4Addr>,
    },
    Pat {
        source: Network,
        address: Ipv4Addr,
        first_port: NonZeroU16,
        last_port: NonZeroU16,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConfigData")]
pub struct Config {
    inside: Vec<u16>,
    outside: Vec<u16>,
    static_maps: Vec<Mapping>,
    dynamic: Option<Dynamic>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigData {
    inside: Vec<u16>,
    outside: Vec<u16>,
    static_maps: Vec<Mapping>,
    dynamic: Option<Dynamic>,
}

impl TryFrom<ConfigData> for Config {
    type Error = Error;
    fn try_from(data: ConfigData) -> Result<Self, Error> {
        Self::new(data.inside, data.outside, data.static_maps, data.dynamic)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Roles,
    Static,
    Pool,
    Pat,
    Collision,
    NoRules,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Roles => "distinct inside and outside port roles required",
            Self::Static => "invalid or duplicate static translation",
            Self::Pool => "invalid or duplicate dynamic pool address",
            Self::Pat => "invalid PAT address or port range",
            Self::Collision => "translation addresses overlap",
            Self::NoRules => "no translation rule specified",
        })
    }
}

fn valid_ip(address: Ipv4Addr) -> bool {
    HostIpv4::valid_address(address) && matches!(address.octets()[0], 1..=223)
}

impl Config {
    pub fn new(
        mut inside: Vec<u16>,
        mut outside: Vec<u16>,
        mut static_maps: Vec<Mapping>,
        mut dynamic: Option<Dynamic>,
    ) -> Result<Self, Error> {
        if inside.is_empty() || outside.is_empty() || inside.len() + outside.len() > MAX_ROLE_PORTS
        {
            return Err(Error::Roles);
        }
        inside.sort_unstable();
        outside.sort_unstable();
        if inside.windows(2).any(|r| r[0] == r[1])
            || outside.windows(2).any(|r| r[0] == r[1])
            || inside
                .iter()
                .any(|port| outside.binary_search(port).is_ok())
        {
            return Err(Error::Roles);
        }
        if static_maps.is_empty() && dynamic.is_none() {
            return Err(Error::NoRules);
        }
        if static_maps.len() > MAX_STATIC {
            return Err(Error::Static);
        }
        let mut locals = BTreeSet::new();
        let mut translations = BTreeSet::new();
        for entry in &static_maps {
            if !valid_ip(entry.inside)
                || !valid_ip(entry.translated)
                || entry.inside == entry.translated
                || !locals.insert(entry.inside)
                || !translations.insert(entry.translated)
            {
                return Err(Error::Static);
            }
        }
        if translations.iter().any(|ip| locals.contains(ip)) {
            return Err(Error::Collision);
        }

        match &mut dynamic {
            Some(Dynamic::Pool { source, addresses }) => {
                if addresses.is_empty() || addresses.len() > MAX_POOL {
                    return Err(Error::Pool);
                }
                addresses.sort_unstable();
                if addresses.windows(2).any(|r| r[0] == r[1])
                    || addresses.iter().any(|&ip| !valid_ip(ip))
                {
                    return Err(Error::Pool);
                }
                if addresses.iter().any(|&ip| {
                    source.contains(ip) || translations.contains(&ip) || locals.contains(&ip)
                }) || translations.iter().any(|&ip| source.contains(ip))
                {
                    return Err(Error::Collision);
                }
            }
            Some(Dynamic::Pat {
                source,
                address,
                first_port,
                last_port,
            }) => {
                let start = u32::from(first_port.get());
                let end = u32::from(last_port.get());
                if !valid_ip(*address)
                    || start < 1024
                    || end < start
                    || end - start + 1 > MAX_PAT_PORTS
                {
                    return Err(Error::Pat);
                }
                if source.contains(*address)
                    || translations.contains(address)
                    || locals.contains(address)
                    || translations.iter().any(|&ip| source.contains(ip))
                {
                    return Err(Error::Collision);
                }
            }
            None => {}
        }
        static_maps.sort_unstable_by_key(|map| map.inside);
        Ok(Self {
            inside,
            outside,
            static_maps,
            dynamic,
        })
    }

    pub fn side(&self, port: u16) -> Option<Side> {
        if self.inside.binary_search(&port).is_ok() {
            Some(Side::Inside)
        } else if self.outside.binary_search(&port).is_ok() {
            Some(Side::Outside)
        } else {
            None
        }
    }

    pub fn ports(&self) -> impl Iterator<Item = (u16, Side)> + '_ {
        self.inside
            .iter()
            .map(|&port| (port, Side::Inside))
            .chain(self.outside.iter().map(|&port| (port, Side::Outside)))
    }

    pub fn static_maps(&self) -> &[Mapping] {
        &self.static_maps
    }
    pub(crate) fn translates_address(&self, address: Ipv4Addr) -> bool {
        self.static_maps
            .iter()
            .any(|mapping| mapping.translated == address)
            || match &self.dynamic {
                Some(Dynamic::Pool { addresses, .. }) => addresses.binary_search(&address).is_ok(),
                Some(Dynamic::Pat { address: pat, .. }) => *pat == address,
                None => false,
            }
    }

    pub fn dynamic(&self) -> Option<&Dynamic> {
        self.dynamic.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Mapping {
        Mapping {
            inside: [192, 0, 2, 9].into(),
            translated: [203, 0, 113, 9].into(),
        }
    }

    fn source() -> Network {
        Network::new([192, 0, 2, 0].into(), 24).unwrap()
    }

    #[test]
    fn configuration_sorts_without_allowing_ambiguous_roles_or_static_entries() {
        let map = sample();
        let config = Config::new(vec![4, 1], vec![3, 2], vec![map], None).unwrap();
        assert_eq!(
            config.ports().collect::<Vec<_>>(),
            [
                (1, Side::Inside),
                (4, Side::Inside),
                (2, Side::Outside),
                (3, Side::Outside)
            ]
        );
        assert_eq!(config.side(3), Some(Side::Outside));
        assert_eq!(config.side(0), None);
        assert_eq!(
            Config::new(vec![1], vec![1], vec![map], None),
            Err(Error::Roles)
        );
        assert_eq!(
            Config::new(vec![1, 1], vec![2], vec![map], None),
            Err(Error::Roles)
        );
        assert_eq!(
            Config::new(vec![1], vec![], vec![map], None),
            Err(Error::Roles)
        );
        assert_eq!(
            Config::new(vec![1], vec![2], vec![map, map], None),
            Err(Error::Static)
        );
        let overlaps = Mapping {
            inside: map.translated,
            translated: [203, 0, 113, 11].into(),
        };
        assert_eq!(
            Config::new(vec![1], vec![2], vec![map, overlaps], None),
            Err(Error::Collision)
        );
        assert_eq!(
            Config::new(vec![1], vec![2], vec![], None),
            Err(Error::NoRules)
        );
    }

    #[test]
    fn dynamic_edges_reject_invalid_pools_conflicts_and_well_known_ports() {
        let map = sample();
        let pool = |addresses| {
            Some(Dynamic::Pool {
                source: source(),
                addresses,
            })
        };
        let new = |dynamic| Config::new(vec![1], vec![2], vec![map], dynamic);
        assert_eq!(new(pool(vec![])), Err(Error::Pool));
        assert_eq!(new(pool(vec![map.inside])), Err(Error::Collision));
        assert_eq!(new(pool(vec![map.translated])), Err(Error::Collision));
        assert_eq!(new(pool(vec![[240, 0, 0, 1].into()])), Err(Error::Pool));
        assert!(
            new(pool(vec![
                [203, 0, 113, 11].into(),
                [203, 0, 113, 10].into()
            ]))
            .is_ok()
        );
        let pat = |first: u16, last: u16| {
            Some(Dynamic::Pat {
                source: source(),
                address: [203, 0, 113, 19].into(),
                first_port: NonZeroU16::new(first).unwrap(),
                last_port: NonZeroU16::new(last).unwrap(),
            })
        };
        assert_eq!(new(pat(1, 80)), Err(Error::Pat));
        assert_eq!(new(pat(3001, 3000)), Err(Error::Pat));
        assert_eq!(new(pat(3000, 3256)), Err(Error::Pat));
        assert!(new(pat(3000, 3255)).is_ok());
    }
}
