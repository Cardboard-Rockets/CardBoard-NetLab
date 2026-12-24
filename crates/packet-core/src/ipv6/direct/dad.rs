use super::{
    DirectError, Endpoint, Exchange, ExchangeKind, LinkState, Project, Wire, host_port, mac,
};
use crate::{
    Mac, TICKS_PER_SECOND,
    ipv6::{ALL_NODES, Message, Packet, decode, multicast_link_address, solicited_node},
};
use netlab_simulation_core::Tick;
use netlab_topology::{
    Profile,
    ipv6::{Discovery, is_unicast},
};
use std::{collections::BTreeSet, net::Ipv6Addr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DadOutcome {
    /// No conflict observed in this one-probe window, not a uniqueness guarantee.
    NoConflictObserved,
    Duplicate {
        owner_ethernet: [u8; 6],
    },
    Inconclusive,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DadReport {
    pub candidate: Ipv6Addr,
    pub outcome: DadOutcome,
    pub completed: Tick,
    pub exchanges: Vec<Exchange>,
}

fn has_address(project: &Project, end: Endpoint, address: Ipv6Addr) -> bool {
    project
        .interface_ipv6(end, false)
        .is_some_and(|settings| settings.addresses().any(|entry| entry.address() == address))
}

/// Check a tentative address against already-assigned virtual neighbors, once,
/// on an opted-in host's active copper interface. No address is assigned here.
pub fn check_address(
    project: &Project,
    host: Endpoint,
    candidate: Ipv6Addr,
) -> Result<DadReport, DirectError> {
    if project.ipv6_discovery(host, false) != Some(Discovery::Automatic {}) {
        return Err(DirectError::UnsupportedEndpoint);
    }
    probe_tentative_address(project, host, candidate)
}

pub(super) fn probe_tentative_address(
    project: &Project,
    host: Endpoint,
    candidate: Ipv6Addr,
) -> Result<DadReport, DirectError> {
    if !host_port(project, host) {
        return Err(DirectError::UnsupportedEndpoint);
    }
    if !is_unicast(candidate) || has_address(project, host, candidate) {
        return Err(DirectError::InvalidAddress);
    }
    let link = project
        .link_state(host)
        .ok_or(DirectError::UnsupportedEndpoint)?;
    if link != LinkState::Up {
        return Err(DirectError::Link(link));
    }
    let host_mac = mac(host)?;
    let group = solicited_node(candidate);
    let probe_mac = Mac(multicast_link_address(group).expect("solicited-node group"));
    let all_nodes = Mac(multicast_link_address(ALL_NODES).expect("all-nodes group"));
    let mut wire = Wire::new(project)?;
    let deadline = Tick(TICKS_PER_SECOND);
    wire.send(
        host,
        probe_mac,
        ExchangeKind::DadProbe,
        Packet {
            source: Ipv6Addr::UNSPECIFIED,
            destination: group,
            hop_limit: 255,
            message: Message::DadProbe { target: candidate },
        },
    )?;
    let mut owners = BTreeSet::new();
    let mut uncertain = false;
    while let Some(delivery) = wire.next_receiver_before(true, Some(deadline))? {
        let packet = decode(&delivery.payload).map_err(|_| DirectError::Frame)?;
        match (delivery.kind, packet.message) {
            (ExchangeKind::DadProbe, Message::DadProbe { target })
                if target == candidate
                    && delivery.at != host
                    && delivery.header.from == host_mac
                    && delivery.header.to == probe_mac
                    && has_address(project, delivery.at, candidate)
                    && owners.insert(delivery.at) =>
            {
                let owner = mac(delivery.at)?;
                let router = project
                    .node(delivery.at.node)
                    .is_some_and(|node| node.profile == Profile::Router);
                match wire.send(
                    delivery.at,
                    all_nodes,
                    ExchangeKind::DadReply,
                    Packet {
                        source: candidate,
                        destination: ALL_NODES,
                        hop_limit: 255,
                        message: Message::DadReply {
                            target: candidate,
                            link_address: owner.0,
                            router,
                        },
                    },
                ) {
                    Ok(()) => {}
                    Err(DirectError::Link(_) | DirectError::MtuExceeded) => uncertain = true,
                    Err(error) => return Err(error),
                }
            }
            (
                ExchangeKind::DadReply,
                Message::DadReply {
                    target,
                    link_address,
                    ..
                },
            ) if target == candidate
                && delivery.at == host
                && delivery.header.to == all_nodes
                && delivery.header.from.0 == link_address =>
            {
                return Ok(DadReport {
                    candidate,
                    outcome: DadOutcome::Duplicate {
                        owner_ethernet: link_address,
                    },
                    completed: wire.now(),
                    exchanges: wire.exchanges,
                });
            }
            _ => {}
        }
    }
    let pending = wire.wait_until(deadline)?;
    Ok(DadReport {
        candidate,
        outcome: if uncertain || wire.had_loss || pending {
            DadOutcome::Inconclusive
        } else {
            DadOutcome::NoConflictObserved
        },
        completed: wire.now(),
        exchanges: wire.exchanges,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{
        Applied, Command, LinkEffects, Position,
        ipv6::{Address, Interface},
        vlan::{Id, Port, SwitchConfig},
    };

    fn add(project: &mut Project, profile: Profile, name: &str) -> Endpoint {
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

    fn set_addr(project: &mut Project, end: Endpoint, address: Ipv6Addr) {
        let ip = Address::new(address, 64);
        let interface = if address.is_unicast_link_local() {
            Interface::new(None, ip)
        } else {
            Interface::new(ip, None)
        };
        project.set_running_interface_ipv6(end, interface).unwrap();
    }

    fn connect(project: &mut Project, a: Endpoint, b: Endpoint) {
        project
            .apply(Command::Connect { a, b, cable: None })
            .unwrap();
    }

    #[test]
    fn actual_reply_from_a_router_proves_a_duplicate_and_never_assigns_the_ip() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Computer, "PC");
        let router = add(&mut project, Profile::Router, "R1");
        let candidate = "2001:db8:20::1234".parse().unwrap();
        connect(&mut project, host, router);
        assert_eq!(
            check_address(&project, host, candidate),
            Err(DirectError::UnsupportedEndpoint)
        );
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        set_addr(&mut project, router, candidate);
        let before = project.clone();
        let result = check_address(&project, host, candidate).unwrap();
        assert_eq!(
            result.outcome,
            DadOutcome::Duplicate {
                owner_ethernet: mac(router).unwrap().0
            }
        );
        assert_eq!(result.completed, Tick(2));
        assert_eq!(
            result
                .exchanges
                .iter()
                .map(|e| (e.from, e.to, e.kind, e.wire_bytes))
                .collect::<Vec<_>>(),
            [
                (host, router, ExchangeKind::DadProbe, 82),
                (router, host, ExchangeKind::DadReply, 90)
            ],
        );
        assert_eq!(project, before);
        assert_eq!(project.interface_ipv6(host, false), None);
        let group_collision = "2001:db8:30::1234".parse().unwrap();
        assert_eq!(solicited_node(candidate), solicited_node(group_collision));
        let quiet = check_address(&project, host, group_collision).unwrap();
        assert_eq!(quiet.outcome, DadOutcome::NoConflictObserved);
        assert_eq!(quiet.completed, Tick(TICKS_PER_SECOND));
        project.set_running_port(router, false).unwrap();
        assert_eq!(
            check_address(&project, host, candidate),
            Err(DirectError::Link(LinkState::PeerAdminDown))
        );
    }

    #[test]
    fn scoped_duplicate_checks_distinguish_vlan_isolation_from_loss_and_timeout() {
        let mut project = Project::default();
        let host = add(&mut project, Profile::Computer, "PC");
        let owner = add(&mut project, Profile::Server, "Owner");
        let s0 = add(&mut project, Profile::Switch, "SW1");
        let p1 = Endpoint {
            node: s0.node,
            port: 1,
        };
        connect(&mut project, host, s0);
        connect(&mut project, owner, p1);
        let candidate = "fe80::a".parse().unwrap();
        set_addr(&mut project, owner, candidate);
        project
            .set_running_ipv6_discovery(host, Some(Discovery::Automatic {}))
            .unwrap();
        let same = check_address(&project, host, candidate).unwrap();
        assert_eq!(
            same.outcome,
            DadOutcome::Duplicate {
                owner_ethernet: mac(owner).unwrap().0
            }
        );
        let mut config = SwitchConfig::default();
        let id = Id::try_from(9).unwrap();
        config
            .registry_mut()
            .configure(id, "Separate".into())
            .unwrap();
        config.set_port(1, Port::Access { id });
        project.set_running_switch_vlan(s0.node, config).unwrap();
        let isolated = check_address(&project, host, candidate).unwrap();
        assert_eq!(isolated.outcome, DadOutcome::NoConflictObserved);
        assert_eq!(isolated.exchanges.len(), 1);
        project
            .set_running_switch_vlan(s0.node, SwitchConfig::default())
            .unwrap();
        let link = project
            .links()
            .find(|(_, link)| link.ends.contains(&owner))
            .unwrap()
            .0;
        for effects in [
            LinkEffects {
                loss_per_mille: 1000,
                ..Default::default()
            },
            LinkEffects {
                delay_ms: 1100,
                ..Default::default()
            },
        ] {
            project
                .apply(Command::SetLinkEffects { link, effects })
                .unwrap();
            let interrupted = check_address(&project, host, candidate).unwrap();
            assert_eq!(interrupted.outcome, DadOutcome::Inconclusive);
            assert_eq!(interrupted.completed, Tick(TICKS_PER_SECOND));
            assert_eq!(interrupted.exchanges.len(), 1);
        }
    }
}
