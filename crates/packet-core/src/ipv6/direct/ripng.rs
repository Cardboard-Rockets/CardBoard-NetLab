use super::{DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Project, Wire, mac};
use crate::{
    Mac,
    ipv6::{multicast_link_address, udp},
    ripng::{self, Entry, Route},
};
use netlab_topology::{NodeId, ipv6::Network, ripng::Mode};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv6Addr,
};

mod session;
pub use session::{RipngCandidate, RipngSession};

const HOP_LIMIT: u8 = 255;
const MAX_ACTIVE_PORTS: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngReceived {
    pub at: Endpoint,
    pub sender: Ipv6Addr,
    pub routes: Vec<Route>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RipngExchange {
    pub receipts: Vec<RipngReceived>,
    pub exchanges: Vec<Exchange>,
}

type Advertisements = BTreeMap<Endpoint, BTreeMap<Network, Route>>;
type Interfaces = BTreeMap<Endpoint, Ipv6Addr>;

/// Send one triggered RIPng response containing each router's enabled connected
/// prefixes. Packets travel only through the project's virtual Ethernet.
pub fn exchange_connected_ripng(project: &Project) -> Result<RipngExchange, DirectError> {
    let (active, connected) = enabled_ports(project)?;
    let advertisements = active
        .keys()
        .map(|&port| (port, connected.get(&port.node).cloned().unwrap_or_default()))
        .collect();
    exchange(project, &active, &advertisements)
}

type Connected = BTreeMap<NodeId, BTreeMap<Network, Route>>;

fn enabled_ports(project: &Project) -> Result<(Interfaces, Connected), DirectError> {
    let mut active = Interfaces::new();
    let mut connected = Connected::new();
    for (node, device) in project.nodes() {
        for (port, _) in device.ports().iter() {
            let at = Endpoint { node, port };
            let Some(mode) = project.ripng_mode(at, false) else {
                continue;
            };
            if project.link_state(at) != Some(LinkState::Up) {
                continue;
            }
            let Some(interface) = project.interface_ipv6(at, false) else {
                continue;
            };
            if let Some(ip) = interface.unicast() {
                let network = ip.network();
                if ripng::is_advertisable(network) {
                    connected.entry(node).or_default().insert(
                        network,
                        Route {
                            network,
                            tag: 0,
                            metric: 1,
                        },
                    );
                }
            }
            if mode == Mode::Active
                && let Some(local) = interface.link_local()
            {
                if active.len() == MAX_ACTIVE_PORTS {
                    return Err(DirectError::Scheduler);
                }
                active.insert(at, local.address());
            }
        }
    }
    Ok((active, connected))
}

fn exchange(
    project: &Project,
    active: &Interfaces,
    advertisements: &Advertisements,
) -> Result<RipngExchange, DirectError> {
    let mut wire = Wire::new(project)?;
    let group = Mac(multicast_link_address(ripng::MULTICAST).expect("fixed RIPng group"));
    let senders: BTreeSet<_> = active
        .iter()
        .map(|(&at, &source)| Ok((mac(at)?.0, source)))
        .collect::<Result<_, DirectError>>()?;
    for (&from, &source) in active {
        let Some(routes) = advertisements.get(&from) else {
            continue;
        };
        let entries: Vec<_> = routes.values().copied().map(Entry::Route).collect();
        for batch in entries.chunks(ripng::MAX_ENTRIES) {
            let bytes = encode_update(source, batch)?;
            match wire.send_payload(from, group, ExchangeKind::RipngUpdate, &bytes) {
                Ok(())
                | Err(
                    DirectError::Link(_)
                    | DirectError::MtuExceeded
                    | DirectError::UnsupportedEndpoint,
                ) => {}
                Err(error) => return Err(error),
            }
        }
    }
    let mut receipts = Vec::new();
    while let Some(delivery) = wire.next_receiver(true)? {
        let at = delivery.at;
        let Some(&local) = active.get(&at) else {
            continue;
        };
        if delivery.kind != ExchangeKind::RipngUpdate
            || delivery.header.to != group
            || delivery.header.from == mac(at)?
        {
            continue;
        }
        let Some((sender, routes)) = decode_update(&delivery.payload) else {
            continue;
        };
        if sender == local || !senders.contains(&(delivery.header.from.0, sender)) {
            continue;
        }
        receipts.push(RipngReceived { at, sender, routes });
    }
    Ok(RipngExchange {
        receipts,
        exchanges: wire.exchanges,
    })
}

fn encode_update(source: Ipv6Addr, entries: &[Entry]) -> Result<Vec<u8>, DirectError> {
    let data = ripng::encode_response(entries).map_err(|_| DirectError::Frame)?;
    udp::Datagram {
        source,
        destination: ripng::MULTICAST,
        hop_limit: HOP_LIMIT,
        source_port: ripng::PORT.get(),
        destination_port: ripng::PORT.get(),
        data: &data,
    }
    .encode()
    .map_err(|_| DirectError::Frame)
}

fn decode_update(bytes: &[u8]) -> Option<(Ipv6Addr, Vec<Route>)> {
    let message = udp::decode(bytes).ok()?;
    if !message.source.is_unicast_link_local()
        || message.destination != ripng::MULTICAST
        || message.hop_limit != HOP_LIMIT
        || message.source_port != ripng::PORT.get()
        || message.destination_port != ripng::PORT.get()
    {
        return None;
    }
    // A next hop marker is advisory; this lab always uses the scoped sender.
    let routes: Vec<_> = ripng::decode_response(message.data)
        .ok()?
        .into_iter()
        .filter_map(|entry| match entry {
            Entry::Route(route) => Some(route),
            Entry::NextHop(_) => None,
        })
        .collect();
    (!routes.is_empty()).then_some((message.source, routes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, Position, Profile,
        ipv6::{Address, Interface},
        vlan::{Id, Port, SwitchConfig},
    };

    pub(super) fn add(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: name.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual device")
        };
        Endpoint { node, port: 0 }
    }

    pub(super) fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    pub(super) fn lan(s: &str) -> Network {
        Network::new(ip(s), 64).unwrap()
    }

    pub(super) fn configured(
        project: &mut Project,
        at: Endpoint,
        global: Option<&str>,
        local: &str,
        mode: Mode,
    ) {
        let address = |s| Address::new(ip(s), 64).unwrap();
        let interface = Interface::new(global.map(address), Some(address(local))).unwrap();
        project
            .set_running_interface_ipv6(at, Some(interface))
            .unwrap();
        project.set_running_ripng_mode(at, Some(mode)).unwrap();
    }

    #[test]
    fn validates_udp_scope_ports_and_mandatory_checksum() {
        let sender = ip("fe80::a");
        let route = Route {
            network: lan("2001:db8:20::"),
            tag: 0,
            metric: 1,
        };
        let valid = encode_update(sender, &[Entry::Route(route)]).unwrap();
        assert_eq!(decode_update(&valid), Some((sender, vec![route])));
        let baseline = udp::decode(&valid).unwrap();
        for bad in [
            udp::Datagram {
                source: ip("2001:db8::a"),
                ..baseline
            },
            udp::Datagram {
                destination: ip("ff02::1"),
                ..baseline
            },
            udp::Datagram {
                hop_limit: 254,
                ..baseline
            },
            udp::Datagram {
                source_port: 520,
                ..baseline
            },
            udp::Datagram {
                destination_port: 520,
                ..baseline
            },
        ] {
            assert_eq!(decode_update(&bad.encode().unwrap()), None);
        }
        let mut bad = valid;
        bad[46..48].fill(0);
        assert_eq!(decode_update(&bad), None);
    }

    #[test]
    fn exchanges_passive_prefixes_through_switch_but_not_across_vlans() {
        let mut project = Project::default();
        let a = add(&mut project, Profile::Router, "A");
        let b = add(&mut project, Profile::Router, "B");
        let switch = add(&mut project, Profile::Switch, "Campus");
        let host = add(&mut project, Profile::Computer, "PC");
        let passive = Endpoint { port: 1, ..a };
        let switch_b = Endpoint { port: 1, ..switch };
        configured(&mut project, a, None, "fe80::a", Mode::Active);
        configured(
            &mut project,
            b,
            Some("2001:db8:30::1"),
            "fe80::b",
            Mode::Active,
        );
        configured(
            &mut project,
            passive,
            Some("2001:db8:20::1"),
            "fe80::1",
            Mode::Passive,
        );
        for (left, right) in [(a, switch), (b, switch_b), (passive, host)] {
            project
                .apply(Command::Connect {
                    a: left,
                    b: right,
                    cable: None,
                })
                .unwrap();
        }

        let report = exchange_connected_ripng(&project).unwrap();
        assert_eq!(report.exchanges.len(), 4);
        assert!(
            report
                .exchanges
                .iter()
                .all(|e| e.from != passive && e.to != passive)
        );
        assert_eq!(report.receipts.len(), 2);
        assert!(report.receipts.iter().any(|receipt| receipt.at == b
            && receipt.sender == ip("fe80::a")
            && receipt.routes
                == [Route {
                    network: lan("2001:db8:20::"),
                    metric: 1,
                    tag: 0
                }]));
        assert!(report.receipts.iter().any(|receipt| receipt.at == a
            && receipt.sender == ip("fe80::b")
            && receipt.routes[0].network == lan("2001:db8:30::")));

        let mut config = SwitchConfig::default();
        let id = Id::new(10).unwrap();
        config
            .registry_mut()
            .configure(id, "isolated".into())
            .unwrap();
        config.set_port(switch_b.port, Port::Access { id });
        project
            .set_running_switch_vlan(switch.node, config)
            .unwrap();
        assert!(
            exchange_connected_ripng(&project)
                .unwrap()
                .receipts
                .is_empty()
        );
    }
}
