//! EIGRP Hello delivery over direct copper links in a private virtual topology.
use super::{DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Project, Wire, mac};
use crate::{Mac, eigrp, wire::internet_checksum};
use netlab_simulation_core::Tick;
use netlab_topology::{HostIpv4, Medium, eigrp::Mode, routing::Network};
use std::{collections::BTreeMap, net::Ipv4Addr, num::NonZeroU16};

mod forwarding;
pub use forwarding::{ProbeSources, Route};
mod session;
pub use session::{Candidate, Neighbor, Session};
mod updates;
pub use updates::{UpdateExchange, UpdateReceipt};

const GROUP: Mac = Mac([0x01, 0, 0x5e, 0, 0, 10]);
const KIND: ExchangeKind = ExchangeKind::EigrpHello;
const HOLD: NonZeroU16 = NonZeroU16::new(15).unwrap();
const IPV4_BYTES: usize = 20;
const MAX_SENDERS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub at: Endpoint,
    pub from: Endpoint,
    pub source: Ipv4Addr,
    pub arrived: Tick,
    pub hello: eigrp::Hello,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HelloExchange {
    pub receipts: Vec<Receipt>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Copy)]
struct Sender {
    peer: Endpoint,
    address: HostIpv4,
    asn: NonZeroU16,
}

fn senders(project: &Project) -> Result<BTreeMap<Endpoint, Sender>, DirectError> {
    let mut result = BTreeMap::new();
    for (_, link) in project.links() {
        let [a, b] = link.ends;
        if link.medium != Medium::Copper || a.node == b.node {
            continue;
        }
        for (port, peer) in [(a, b), (b, a)] {
            if project.connected_state(link, port) != Some(LinkState::Up) {
                continue;
            }
            let Some(cfg) = project.eigrp_interface(port, false) else {
                continue;
            };
            let Some(address) = project.interface_ipv4(port, false) else {
                continue;
            };
            if cfg.mode != Mode::Active {
                continue;
            }
            if result.len() >= MAX_SENDERS {
                return Err(DirectError::Scheduler);
            }
            result.insert(
                port,
                Sender {
                    peer,
                    address,
                    asn: cfg.asn,
                },
            );
        }
    }
    Ok(result)
}

fn packet(source: Ipv4Addr, body: &[u8]) -> Result<Vec<u8>, DirectError> {
    let len = IPV4_BYTES
        .checked_add(body.len())
        .ok_or(DirectError::Frame)?;
    let length = u16::try_from(len).map_err(|_| DirectError::Frame)?;
    let mut bytes = vec![0; len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&length.to_be_bytes());
    bytes[8..10].copy_from_slice(&[1, eigrp::PROTOCOL]);
    bytes[12..16].copy_from_slice(&source.octets());
    bytes[16..20].copy_from_slice(&eigrp::ALL_ROUTERS.octets());
    let sum = internet_checksum(&bytes[..IPV4_BYTES]);
    bytes[10..12].copy_from_slice(&sum.to_be_bytes());
    bytes[20..].copy_from_slice(body);
    Ok(bytes)
}

fn read_payload(local: Sender, remote: Sender, bytes: &[u8]) -> Option<&[u8]> {
    if local.address.address() == remote.address.address()
        || !Network::containing(local.address.address(), local.address.prefix())?
            .contains(remote.address.address())
        || bytes.len() < IPV4_BYTES
        || bytes[0] != 0x45
        || bytes[6..8] != [0, 0]
        || bytes[8..10] != [1, eigrp::PROTOCOL]
        || bytes[12..16] != remote.address.address().octets()
        || bytes[16..20] != eigrp::ALL_ROUTERS.octets()
        || usize::from(u16::from_be_bytes(bytes[2..4].try_into().ok()?)) != bytes.len()
        || internet_checksum(&bytes[..IPV4_BYTES]) != 0
    {
        return None;
    }
    Some(&bytes[IPV4_BYTES..])
}

fn read(local: Sender, remote: Sender, bytes: &[u8]) -> Option<eigrp::Hello> {
    let hello = eigrp::Hello::decode(read_payload(local, remote, bytes)?)?;
    (hello.asn == local.asn && hello.asn == remote.asn).then_some(hello)
}

/// One finite exchange. A receipt proves physical delivery in this private
/// topology; it is not itself an installed route or a persistent adjacency.
pub fn exchange_initial_hellos(project: &Project) -> Result<HelloExchange, DirectError> {
    exchange(project, &mut BTreeMap::new())
}

pub(super) fn exchange(
    project: &Project,
    loss: &mut BTreeMap<Endpoint, u64>,
) -> Result<HelloExchange, DirectError> {
    let active = senders(project)?;
    if active.is_empty() {
        return Ok(HelloExchange::default());
    }
    let mut wire = Wire::for_family(project, super::transport::Family::Ipv4)?;
    let mut previous_loss = loss.clone();
    wire.swap_loss_state(&mut previous_loss);
    for (&at, sender) in &active {
        let hello = eigrp::Hello {
            asn: sender.asn,
            hold_seconds: HOLD,
        };
        match wire.send_payload(
            at,
            GROUP,
            KIND,
            &packet(sender.address.address(), &hello.encode())?,
        ) {
            Ok(())
            | Err(
                DirectError::Link(_) | DirectError::MtuExceeded | DirectError::UnsupportedEndpoint,
            ) => {}
            Err(error) => return Err(error),
        }
    }
    let mut receipts = Vec::new();
    while let Some(delivery) = wire.next_receiver(true)? {
        let Some(&local) = active.get(&delivery.at) else {
            continue;
        };
        let from = local.peer;
        let Some(&remote) = active.get(&from) else {
            continue;
        };
        if delivery.kind != KIND
            || delivery.header.to != GROUP
            || delivery.header.from != mac(from)?
        {
            continue;
        }
        let Some(hello) = read(local, remote, &delivery.payload) else {
            continue;
        };
        receipts.push(Receipt {
            at: delivery.at,
            from,
            source: remote.address.address(),
            arrived: wire.now(),
            hello,
        });
    }
    wire.swap_loss_state(loss);
    Ok(HelloExchange {
        receipts,
        exchanges: wire.exchanges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, LinkId, Position, Profile, eigrp::Interface,
    };

    pub(super) fn settings(asn: u16, mode: Mode) -> Interface {
        Interface {
            asn: asn.try_into().unwrap(),
            mode,
            bandwidth_kbps: 100_000.try_into().unwrap(),
            delay_tens_us: 10.try_into().unwrap(),
        }
    }

    pub(super) fn set_address(project: &mut Project, end: Endpoint, text: &str) {
        project
            .set_running_interface_ipv4(end, HostIpv4::new(text.parse().unwrap(), 24).ok())
            .unwrap();
    }

    pub(super) fn pair() -> (Project, Endpoint, Endpoint, LinkId) {
        let mut project = Project::default();
        let mut add = |name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile: Profile::Router,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!("router")
            };
            Endpoint { node, port: 0 }
        };
        let (a, b) = (add("R0"), add("R1"));
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap()
        else {
            unreachable!("link")
        };
        for (end, addr) in [(a, "192.0.2.1"), (b, "192.0.2.2")] {
            set_address(&mut project, end, addr);
            project
                .set_running_eigrp_interface(end, Some(settings(7, Mode::Active)))
                .unwrap();
        }
        (project, a, b, link)
    }

    #[test]
    fn hellos_traverse_virtual_copper_in_both_directions_with_timing() {
        let (mut project, a, b, link) = pair();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 50,
                    ..LinkEffects::default()
                },
            })
            .unwrap();
        let result = exchange_initial_hellos(&project).unwrap();
        assert_eq!(result.receipts.len(), 2);
        assert_eq!(result.exchanges.len(), 2);
        for (from, to, source) in [(a, b, "192.0.2.1"), (b, a, "192.0.2.2")] {
            let receipt = result.receipts.iter().find(|row| row.at == to).unwrap();
            let frame = result
                .exchanges
                .iter()
                .find(|row| row.from == from)
                .unwrap();
            assert_eq!(receipt.from, from);
            assert_eq!(receipt.source, source.parse::<Ipv4Addr>().unwrap());
            assert_eq!(receipt.hello.asn.get(), 7);
            assert_eq!(receipt.hello.hold_seconds.get(), 15);
            assert_eq!((frame.to, frame.kind, frame.wire_bytes), (to, KIND, 70));
            assert_eq!(receipt.arrived, frame.arrived);
            assert!(
                (frame.arrived.0 - frame.sent.0) * netlab_simulation_core::MICROS_PER_TICK
                    >= 50_000
            );
        }
    }

    #[test]
    fn split_as_subnet_and_passive_configs_do_not_accept_hellos() {
        let (mut project, a, b, _) = pair();
        project
            .set_running_eigrp_interface(b, Some(settings(8, Mode::Active)))
            .unwrap();
        let other_as = exchange_initial_hellos(&project).unwrap();
        assert_eq!(other_as.exchanges.len(), 2);
        assert!(other_as.receipts.is_empty());
        project
            .set_running_eigrp_interface(b, Some(settings(7, Mode::Active)))
            .unwrap();
        for addr in ["192.0.2.1", "198.51.100.2"] {
            set_address(&mut project, b, addr);
            let mismatch = exchange_initial_hellos(&project).unwrap();
            assert_eq!(mismatch.exchanges.len(), 2);
            assert!(mismatch.receipts.is_empty());
        }
        set_address(&mut project, b, "192.0.2.2");
        project
            .set_running_eigrp_interface(b, Some(settings(7, Mode::Passive)))
            .unwrap();
        let passive = exchange_initial_hellos(&project).unwrap();
        assert_eq!(passive.exchanges.len(), 1);
        assert_eq!(passive.exchanges[0].from, a);
        assert!(passive.receipts.is_empty());
        project
            .set_running_eigrp_interface(b, Some(settings(7, Mode::Active)))
            .unwrap();
        project.set_running_port(a, false).unwrap();
        assert_eq!(
            exchange_initial_hellos(&project).unwrap(),
            HelloExchange::default()
        );
    }

    #[test]
    fn one_way_loss_keeps_directional_receipts_separate() {
        let (mut project, a, b, link) = pair();
        for (rate, expected) in [(500, 1), (1000, 0), (0, 2)] {
            project
                .apply(Command::SetLinkEffects {
                    link,
                    effects: LinkEffects {
                        loss_per_mille: rate,
                        seed: if rate == 0 { 0 } else { 2 },
                        ..LinkEffects::default()
                    },
                })
                .unwrap();
            let report = exchange_initial_hellos(&project).unwrap();
            assert_eq!(report.exchanges.len(), expected);
            assert_eq!(report.receipts.len(), expected);
            if rate == 500 {
                assert_eq!((report.receipts[0].from, report.receipts[0].at), (a, b));
            }
        }
    }

    #[test]
    fn malformed_ip_cannot_be_a_valid_hello() {
        let (project, a, b, _) = pair();
        let senders = senders(&project).unwrap();
        let (local, remote) = (senders[&b], senders[&a]);
        let hello = eigrp::Hello {
            asn: remote.asn,
            hold_seconds: HOLD,
        };
        let bytes = packet(remote.address.address(), &hello.encode()).unwrap();
        assert_eq!(read(local, remote, &bytes), Some(hello));
        for (index, replacement) in [(3, 51), (6, 32), (8, 2), (9, 89), (12, 0), (19, 5)] {
            let mut mutated = bytes.clone();
            mutated[index] = replacement;
            mutated[10..12].fill(0);
            let sum = internet_checksum(&mutated[..IPV4_BYTES]);
            mutated[10..12].copy_from_slice(&sum.to_be_bytes());
            assert_eq!(read(local, remote, &mutated), None);
        }
    }
}
