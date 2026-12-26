//! A two-port IP phone is a small Ethernet switch with an internal host NIC.
use super::{Endpoint, Mac, Project, VlanId};
use netlab_topology::{EquipmentModel, vlan::Port};

pub(super) fn is_phone(project: &Project, at: Endpoint) -> bool {
    project
        .node(at.node)
        .is_some_and(|n| n.model == Some(EquipmentModel::IpPhone))
}

/// A distinct voice VLAN is signalled by the adjacent access switch.
pub(super) fn voice_tag(project: &Project, at: Endpoint) -> Option<VlanId> {
    if at.port != 0 || !is_phone(project, at) {
        return None;
    }
    let (_, cable) = project.link_at(at)?;
    let peer = cable.ends.iter().find(|end| **end != at)?;
    let cfg = project.switch_vlan(peer.node, false)?;
    let Port::Access { id } = cfg.port(peer.port) else {
        return None;
    };
    let voice = cfg.voice_vlan(peer.port)?;
    (voice != id).then_some(voice)
}

pub(super) struct Delivery {
    pub(super) local: bool,
    pub(super) forward: Option<Endpoint>,
}

/// Never let a PC port inject tagged voice traffic. A tagged voice frame
/// terminates at the internal handset; an access frame bridges unmodified.
pub(super) fn classify(project: &Project, at: Endpoint, to: Mac, vlan: Option<VlanId>) -> Delivery {
    let uplink = Endpoint {
        node: at.node,
        port: 0,
    };
    let voice = voice_tag(project, uplink);
    let own = Mac::for_node(at.node).is_ok_and(|mac| mac == to);
    let multicast = to.0[0] & 1 != 0;
    let local_address = own || multicast;
    let (local, forward) = match (at.port, vlan, voice) {
        (0, Some(tag), Some(voice)) if tag == voice => (local_address, false),
        (0, None, None) | (1, None, None) => (local_address, !own),
        (0 | 1, None, Some(_)) => (false, true),
        _ => (false, false),
    };
    let forward = forward
        .then(|| Endpoint {
            node: at.node,
            port: 1 - at.port,
        })
        .filter(|port| project.link_at(*port).is_some());
    Delivery { local, forward }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DhcpSession, UdpBinding, dns,
        voip::{Directory, Phase},
    };
    use netlab_topology::{
        Applied, Command, DhcpPool, HostIpv4, NodeId, Position, Profile, RouterDhcp, RouterSubnet,
        voip::{Cme, Config, ControllerAddress, Extension},
    };
    use std::{net::Ipv4Addr, num::NonZeroU16};

    fn add(p: &mut Project, profile: Profile, model: Option<EquipmentModel>, name: &str) -> NodeId {
        let position = Position { x: 0, y: 0 };
        let name = name.to_string();
        let command = match model {
            Some(model) => Command::AddModel {
                model,
                name,
                position,
            },
            None => Command::Add {
                profile,
                name,
                position,
            },
        };
        let Applied::NodeAdded(node) = p.apply(command).unwrap() else {
            panic!()
        };
        node
    }
    fn end(node: NodeId, port: u16) -> Endpoint {
        Endpoint { node, port }
    }
    fn connect(p: &mut Project, a: Endpoint, b: Endpoint) {
        p.apply(Command::Connect { a, b, cable: None }).unwrap();
    }
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    // Worksheet 9b: router with DHCP and CME; DNS on separate routed LAN;
    // three handsets, each with a PC using its second Ethernet jack.
    #[test]
    fn three_phones_and_pass_through_pcs_dhcp_dns_and_calls() {
        let mut p = Project::default();
        let r = add(
            &mut p,
            Profile::Router,
            Some(EquipmentModel::Router2811),
            "Router",
        );
        let s = add(
            &mut p,
            Profile::Switch,
            Some(EquipmentModel::Switch2960),
            "LAN",
        );
        let dns_server = add(&mut p, Profile::Server, None, "DNS");
        connect(&mut p, end(r, 0), end(s, 0));
        connect(&mut p, end(r, 1), end(dns_server, 0));
        let phones = std::array::from_fn::<_, 3, _>(|i| {
            add(
                &mut p,
                Profile::Computer,
                Some(EquipmentModel::IpPhone),
                &format!("Phone {i}"),
            )
        });
        let pcs = std::array::from_fn::<_, 3, _>(|i| {
            add(&mut p, Profile::Computer, None, &format!("PC {i}"))
        });
        for i in 0..3 {
            connect(&mut p, end(s, 1 + i as u16), end(phones[i], 0));
            connect(&mut p, end(phones[i], 1), end(pcs[i], 0));
            p.set_running_dhcp_client(phones[i], true).unwrap();
            p.set_running_dhcp_client(pcs[i], true).unwrap();
        }
        let gw = ip("192.168.9.1");
        let dns_ip = ip("8.8.8.8");
        p.set_running_interface_ipv4(end(r, 0), Some(HostIpv4::new(gw, 24).unwrap()))
            .unwrap();
        p.set_running_interface_ipv4(end(r, 1), Some(HostIpv4::new(ip("8.0.0.1"), 8).unwrap()))
            .unwrap();
        p.set_running_host_ipv4(dns_server, Some(HostIpv4::new(dns_ip, 8).unwrap()))
            .unwrap();
        p.set_running_host_gateway(dns_server, Some(ip("8.0.0.1")))
            .unwrap();
        let mut config = netlab_topology::dns::Config {
            enabled: true,
            ..Default::default()
        };
        let name = dns::Name::parse("lab.example").unwrap();
        assert!(config.zone.put(
            name.clone(),
            netlab_topology::dns::Record {
                address: dns_ip,
                ttl: 60
            }
        ));
        p.set_running_dns_config(dns_server, Some(config)).unwrap();
        let mut pools = RouterDhcp::default();
        pools
            .set_pool(
                "lan",
                RouterSubnet {
                    network: ip("192.168.9.0"),
                    prefix: 24,
                    gateway: Some(gw),
                    dns: Some(dns_ip),
                    tftp_server: Some(gw),
                },
            )
            .unwrap();
        p.set_running_router_dhcp(r, pools).unwrap();
        let numbers = ["100", "404", "506"];
        p.set_running_voip(
            r,
            Some(Config::Cme {
                settings: Cme {
                    source: ControllerAddress::new(gw),
                    max_ephones: 3,
                    max_dn: 3,
                    auto_assign: Some((1, 3)),
                    numbers: numbers
                        .iter()
                        .enumerate()
                        .map(|(i, n)| (i as u16 + 1, Extension::new(n).unwrap()))
                        .collect(),
                    ..Default::default()
                },
            }),
        )
        .unwrap();

        let mut runtime = DhcpSession::configured(&p, end(r, 0)).unwrap();
        for (i, node) in phones.into_iter().chain(pcs).enumerate() {
            let lease = runtime
                .request_with_retry(end(node, 0), i as u32 + 1, false)
                .unwrap()
                .address
                .expect("DORA over actual Ethernet links");
            assert_eq!(lease.dns, Some(dns_ip));
        }
        let mut directory = Directory::new(p.clone());
        for (phone, number) in phones.into_iter().zip(numbers) {
            assert_eq!(
                directory
                    .register_provisioned(phone, &runtime)
                    .unwrap()
                    .extension
                    .as_str(),
                number
            );
        }
        for i in 0..3 {
            let next = (i + 1) % 3;
            assert!(
                runtime
                    .echo(
                        end(pcs[i], 0),
                        runtime.address(end(pcs[next], 0)).unwrap().lease.address
                    )
                    .unwrap()
                    .rtt
                    .is_some()
            );
            assert!(runtime.echo(end(pcs[i], 0), dns_ip).unwrap().rtt.is_some());
            let response = runtime
                .resolve(
                    UdpBinding {
                        host: end(pcs[i], 0),
                        port: NonZeroU16::new(49152).unwrap(),
                    },
                    &name,
                    i as u16,
                )
                .unwrap();
            assert!(
                matches!(response.outcome, dns::Outcome::Address(record) if record.address == dns_ip)
            );
            let call = directory
                .dial(phones[i], &Extension::new(numbers[next]).unwrap())
                .unwrap();
            assert_eq!(
                directory.answer(phones[next], call.id).unwrap().phase,
                Phase::Connected
            );
            directory.probe_media(phones[i], call.id).unwrap();
            directory.hangup(phones[i], call.id).unwrap();
        }
        let mut off = p.clone();
        off.set_power(phones[0], false).unwrap();
        let mut broken = DhcpSession::configured(&off, end(r, 0)).unwrap();
        assert!(
            broken
                .acquire(end(pcs[0], 0), 40)
                .unwrap()
                .address
                .is_none()
        );
        assert!(
            broken
                .acquire(end(pcs[1], 0), 41)
                .unwrap()
                .address
                .is_some()
        );
    }

    #[test]
    fn distinct_voice_and_data_vlans_keep_pc_and_handset_separate() {
        let mut p = Project::default();
        let s = add(&mut p, Profile::Switch, None, "Switch");
        let phone = add(
            &mut p,
            Profile::Computer,
            Some(EquipmentModel::IpPhone),
            "Phone",
        );
        let pc = add(&mut p, Profile::Computer, None, "PC");
        let data = add(&mut p, Profile::Server, None, "Data DHCP");
        let voice = add(&mut p, Profile::Server, None, "Voice DHCP");
        for (a, b) in [
            (end(s, 0), end(phone, 0)),
            (end(phone, 1), end(pc, 0)),
            (end(s, 1), end(data, 0)),
            (end(s, 2), end(voice, 0)),
        ] {
            connect(&mut p, a, b);
        }
        let vlan = VlanId::new(20).unwrap();
        let mut cfg = netlab_topology::vlan::SwitchConfig::default();
        cfg.registry_mut().configure(vlan, "Voice".into()).unwrap();
        cfg.set_voice_vlan(0, Some(vlan));
        cfg.set_port(2, Port::Access { id: vlan });
        p.set_running_switch_vlan(s, cfg).unwrap();
        for (server, address, start) in [
            (data, "192.168.1.1", "192.168.1.10"),
            (voice, "192.168.20.1", "192.168.20.10"),
        ] {
            p.set_running_host_ipv4(server, Some(HostIpv4::new(ip(address), 24).unwrap()))
                .unwrap();
            p.set_running_dhcp_pool(
                end(server, 0),
                Some(DhcpPool::new(ip(start), 24, 10, None, None, &[]).unwrap()),
            )
            .unwrap();
        }
        for client in [phone, pc] {
            p.set_running_dhcp_client(client, true).unwrap();
        }
        let mut dhcp_data = DhcpSession::configured(&p, end(data, 0)).unwrap();
        let mut dhcp_voice = DhcpSession::configured(&p, end(voice, 0)).unwrap();
        assert!(
            dhcp_data
                .acquire(end(phone, 0), 1)
                .unwrap()
                .address
                .is_none()
        );
        assert!(dhcp_voice.acquire(end(pc, 0), 2).unwrap().address.is_none());
        assert_eq!(
            dhcp_data
                .acquire(end(pc, 0), 3)
                .unwrap()
                .address
                .unwrap()
                .lease
                .address,
            ip("192.168.1.10")
        );
        assert_eq!(
            dhcp_voice
                .acquire(end(phone, 0), 4)
                .unwrap()
                .address
                .unwrap()
                .lease
                .address,
            ip("192.168.20.10")
        );
        assert!(
            dhcp_data
                .echo(end(pc, 0), ip("192.168.1.1"))
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(
            dhcp_voice
                .echo(end(phone, 0), ip("192.168.20.1"))
                .unwrap()
                .rtt
                .is_some()
        );
    }
}
