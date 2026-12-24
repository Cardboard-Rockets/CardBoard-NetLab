//! Deliver private teaching Hellos over NetLab Ethernet, never system sockets.
use super::{
    DirectError, Endpoint, Exchange, ExchangeKind, Project, Tick, mac,
    transport::{Family, Wire},
};
use crate::{Mac, wire::internet_checksum};
use netlab_topology::{HostIpv4, hsrp::Interface, routing::Network};
use std::{collections::BTreeMap, net::Ipv4Addr};

mod session;
pub use session::{Observation, Session};

const MAX_SENDERS: usize = 32;
const GROUP: Mac = Mac([0x01, 0x00, 0x5e, 0x7f, 0, 0x0d]);
const MULTICAST: [u8; 4] = [239, 255, 0, 13];
const KIND: ExchangeKind = ExchangeKind::HsrpHello;
const HEADER: usize = 20;
const PACKET_LEN: u16 = 48;
const LAB_PROTO: u8 = 253;
const MARKER: [u8; 4] = *b"NLH1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Listening,
    Standby,
    Active,
}

impl Role {
    fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Listening),
            1 => Some(Self::Standby),
            2 => Some(Self::Active),
            _ => None,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Listening => 0,
            Self::Standby => 1,
            Self::Active => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub at: Endpoint,
    pub from: Endpoint,
    pub source: Ipv4Addr,
    pub arrived: Tick,
    pub group: u8,
    pub virtual_ip: Ipv4Addr,
    pub priority: u8,
    pub role: Role,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HelloExchange {
    pub receipts: Vec<Receipt>,
    pub exchanges: Vec<Exchange>,
}

#[derive(Clone, Copy)]
struct Sender {
    address: HostIpv4,
    cfg: Interface,
}

impl Sender {
    fn network(self) -> Option<Network> {
        Network::containing(self.address.address(), self.address.prefix())
    }

    fn peer(self, other: Self) -> bool {
        self.address.address() != other.address.address()
            && self.network() == other.network()
            && self.cfg.group == other.cfg.group
            && self.cfg.virtual_ip() == other.cfg.virtual_ip()
    }

    fn packet(self, role: Role) -> [u8; PACKET_LEN as usize] {
        let mut bytes = [0; PACKET_LEN as usize];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&PACKET_LEN.to_be_bytes());
        bytes[8..10].copy_from_slice(&[1, LAB_PROTO]);
        bytes[12..16].copy_from_slice(&self.address.address().octets());
        bytes[16..20].copy_from_slice(&MULTICAST);
        let sum = internet_checksum(&bytes[..HEADER]);
        bytes[10..12].copy_from_slice(&sum.to_be_bytes());
        bytes[20..24].copy_from_slice(&MARKER);
        bytes[24] = self.cfg.group;
        bytes[25] = self.cfg.priority;
        bytes[26..30].copy_from_slice(&self.cfg.virtual_ip().octets());
        bytes[30] = role.code();
        bytes
    }
}

fn sender_ip(bytes: &[u8]) -> Option<Ipv4Addr> {
    if bytes.len() != usize::from(PACKET_LEN)
        || bytes[0] != 0x45
        || bytes[2..4] != PACKET_LEN.to_be_bytes()
        || bytes[6..8] != [0, 0]
        || bytes[8..10] != [1, LAB_PROTO]
        || bytes[16..20] != MULTICAST
        || internet_checksum(&bytes[..HEADER]) != 0
        || bytes[20..24] != MARKER
        || Role::decode(bytes[30]).is_none()
        || bytes[31..].iter().any(|&octet| octet != 0)
    {
        return None;
    }
    Some(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?))
}

/// One bounded round over a snapshot. Receipt does not imply election.
pub fn exchange_initial_hellos(project: &Project) -> Result<HelloExchange, DirectError> {
    exchange(project, &BTreeMap::new(), &mut BTreeMap::new())
}

fn senders(project: &Project) -> Result<BTreeMap<Endpoint, Sender>, DirectError> {
    let mut active = BTreeMap::new();
    for (_, link) in project.links() {
        for end in link.ends {
            let Some((address, cfg)) = project.active_hsrp_interface(end) else {
                continue;
            };
            if active.len() >= MAX_SENDERS {
                return Err(DirectError::Scheduler);
            }
            active.insert(end, Sender { address, cfg });
        }
    }
    Ok(active)
}

fn exchange(
    project: &Project,
    roles: &BTreeMap<Endpoint, Role>,
    link_loss: &mut BTreeMap<Endpoint, u64>,
) -> Result<HelloExchange, DirectError> {
    let active = senders(project)?;
    let role = |end: Endpoint| roles.get(&end).copied().unwrap_or(Role::Listening);
    let mut origins = BTreeMap::new();
    for (&end, sender) in &active {
        origins
            .entry((mac(end)?, sender.address.address()))
            .and_modify(|candidate| *candidate = None)
            .or_insert(Some(end));
    }
    if active.is_empty() {
        return Ok(HelloExchange::default());
    }

    let mut wire = Wire::for_family(project, Family::Ipv4)?;
    let mut previous_loss = link_loss.clone();
    wire.swap_loss_state(&mut previous_loss);
    for (&at, &sender) in &active {
        match wire.send_payload(at, GROUP, KIND, &sender.packet(role(at))) {
            Ok(()) | Err(DirectError::Link(_) | DirectError::MtuExceeded) => {}
            Err(error) => return Err(error),
        }
    }
    let mut received = BTreeMap::new();
    while let Some(delivery) = wire.next_receiver(true)? {
        let at = delivery.at;
        let Some(&local) = active.get(&at) else {
            continue;
        };
        if delivery.kind != KIND || delivery.header.to != GROUP {
            continue;
        }
        let Some(source) = sender_ip(&delivery.payload) else {
            continue;
        };
        let Some(&Some(from)) = origins.get(&(delivery.header.from, source)) else {
            continue;
        };
        let remote = active[&from];
        if at.node == from.node
            || !local.peer(remote)
            || remote.packet(role(from))[HEADER..] != delivery.payload[HEADER..]
        {
            continue;
        }
        received.entry((at, from)).or_insert(Receipt {
            at,
            from,
            source,
            arrived: wire.now(),
            group: remote.cfg.group,
            virtual_ip: remote.cfg.virtual_ip(),
            priority: remote.cfg.priority,
            role: role(from),
        });
    }
    wire.swap_loss_state(link_loss);
    Ok(HelloExchange {
        receipts: received.into_values().collect(),
        exchanges: wire.exchanges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, LinkId, Position, Profile,
        vlan::{Id, Port, SwitchConfig},
    };

    pub(super) fn endpoint(project: &mut Project, profile: Profile, label: &str) -> Endpoint {
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile,
                name: label.into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        Endpoint { node, port: 0 }
    }

    pub(super) fn settings(group: u8, host: u8, priority: u8) -> Interface {
        Interface::new(group, Ipv4Addr::new(192, 0, 2, host), priority, false).unwrap()
    }

    pub(super) fn lab() -> (Project, Endpoint, Endpoint, Endpoint, LinkId) {
        let mut project = Project::default();
        let a = endpoint(&mut project, Profile::Router, "A");
        let b = endpoint(&mut project, Profile::Router, "B");
        let sw = endpoint(&mut project, Profile::Switch, "LAN");
        let pc = endpoint(&mut project, Profile::Computer, "PC");
        let Applied::LinkAdded(link) = project
            .apply(Command::Connect {
                a,
                b: sw,
                cable: None,
            })
            .unwrap()
        else {
            unreachable!()
        };
        for (src, port) in [(b, 1), (pc, 2)] {
            project
                .apply(Command::Connect {
                    a: src,
                    b: Endpoint { port, ..sw },
                    cable: None,
                })
                .unwrap();
        }
        for (end, physical, priority) in [(a, 2, 120), (b, 3, 100)] {
            project
                .set_running_interface_ipv4(
                    end,
                    HostIpv4::new(Ipv4Addr::new(192, 0, 2, physical), 24).ok(),
                )
                .unwrap();
            project
                .set_running_hsrp_interface(end, Some(settings(7, 1, priority)))
                .unwrap();
        }
        (project, a, b, sw, link)
    }

    #[test]
    fn hellos_arrive_only_through_the_shared_virtual_lan() {
        let (mut project, a, b, sw, link) = lab();
        let received = exchange_initial_hellos(&project).unwrap();
        assert_eq!(received.receipts.len(), 2);
        for (at, from, priority) in [(a, b, 100), (b, a, 120)] {
            let receipt = received.receipts.iter().find(|r| r.at == at).unwrap();
            assert_eq!((receipt.from, receipt.priority), (from, priority));
            assert_eq!(receipt.virtual_ip, Ipv4Addr::new(192, 0, 2, 1));
            assert!(received.exchanges.iter().any(|x| x.from.node == sw.node
                && x.to == at
                && x.arrived == receipt.arrived
                && x.wire_bytes == 66));
        }

        let mismatch_group = settings(8, 1, 100);
        let mismatch_ip = settings(7, 9, 100);
        for cfg in [mismatch_group, mismatch_ip] {
            project.set_running_hsrp_interface(b, Some(cfg)).unwrap();
            let exchange = exchange_initial_hellos(&project).unwrap();
            assert!(!exchange.exchanges.is_empty());
            assert!(exchange.receipts.is_empty());
        }
        project
            .set_running_hsrp_interface(b, Some(settings(7, 1, 100)))
            .unwrap();

        let mut vlans = SwitchConfig::default();
        let id = Id::new(10).unwrap();
        vlans
            .registry_mut()
            .configure(id, "isolated".into())
            .unwrap();
        vlans.set_port(1, Port::Access { id });
        project.set_running_switch_vlan(sw.node, vlans).unwrap();
        assert!(
            exchange_initial_hellos(&project)
                .unwrap()
                .receipts
                .is_empty()
        );
        project
            .set_running_switch_vlan(sw.node, SwitchConfig::default())
            .unwrap();

        project.set_running_port(a, false).unwrap();
        assert!(
            exchange_initial_hellos(&project)
                .unwrap()
                .receipts
                .is_empty()
        );
        project.set_running_port(a, true).unwrap();
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    loss_per_mille: 1000,
                    ..Default::default()
                },
            })
            .unwrap();
        assert!(
            exchange_initial_hellos(&project)
                .unwrap()
                .receipts
                .is_empty()
        );
        project
            .apply(Command::SetLinkEffects {
                link,
                effects: LinkEffects {
                    delay_ms: 20,
                    ..Default::default()
                },
            })
            .unwrap();
        let delayed = exchange_initial_hellos(&project).unwrap();
        assert_eq!(delayed.receipts.len(), 2);
        assert!(delayed.receipts.iter().all(|r| r.arrived >= Tick(200)));
    }

    #[test]
    fn private_hello_requires_exact_header_and_payload_bounds() {
        let physical = Ipv4Addr::new(192, 0, 2, 2);
        let sender = Sender {
            address: HostIpv4::new(physical, 24).unwrap(),
            cfg: settings(7, 1, 120),
        };
        let bytes = sender.packet(Role::Standby);
        assert_eq!(sender_ip(&bytes), Some(physical));
        assert_eq!(sender_ip(&bytes[..bytes.len() - 1]), None);
        for index in [0, 4, 8, 16, 20, 31] {
            let mut corrupted = bytes;
            corrupted[index] ^= 1;
            assert_eq!(sender_ip(&corrupted), None);
        }
    }
}
