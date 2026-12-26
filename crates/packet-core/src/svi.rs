//! Operational state of configured VLAN interfaces in the virtual data plane.
use crate::{Drop, Frame, FrameHeaders, Lab, Mac, Protocol, aggregation, routing::Lane, wire};
use netlab_topology::{Endpoint, Medium, NodeId, vlan};

/// Stable logical identity, not a physical port or cable endpoint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct InterfaceId {
    pub switch: NodeId,
    pub vlan: vlan::Id,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    AdministrativelyDown,
    DeviceOff,
    VlanMissing,
    NoForwardingMember,
    Up,
}

impl Lab<'_> {
    pub(crate) fn reply_to_switch_interface_arp(
        &mut self,
        id: InterfaceId,
        ingress: aggregation::Attachment,
        request: &Frame,
    ) {
        if request.kind != Protocol::ArpRequest
            || request.to != Mac::BROADCAST
            || request.from.0[0] & 1 != 0
            || request.from.0 == [0; 6]
        {
            return;
        }
        let Some(interface) = self
            .project
            .switch_interfaces(id.switch, false)
            .and_then(|config| config.get(id.vlan))
        else {
            return;
        };
        let address = interface.ipv4.address();
        if request.target != address
            || request.source == address
            || !interface
                .network()
                .is_some_and(|net| net.contains_host(request.source))
            || self.switch_interface_state(id) != Some(State::Up)
        {
            return;
        }
        let Ok(mac) = Mac::for_node(id.switch) else {
            return;
        };
        let flow = aggregation::Flow {
            source: mac.0,
            destination: request.from.0,
            vlan: id.vlan,
        };
        if let Some((port, tag)) = self.logical_egress(ingress, flow) {
            self.emit_switched(
                port,
                Frame::new(
                    mac,
                    request.from,
                    address,
                    request.source,
                    Protocol::ArpReply,
                ),
                tag,
            );
        }
    }

    pub(crate) fn accept_switch_interface_frame(
        &mut self,
        id: InterfaceId,
        arrival: Endpoint,
        frame: &Frame,
        headers: FrameHeaders,
    ) -> bool {
        let Some(config) = self.project.switch_interfaces(id.switch, false) else {
            return false;
        };
        let Ok(mac) = Mac::for_node(id.switch) else {
            return false;
        };
        if frame.to != mac {
            return false;
        }
        // A frame addressed to this device is never an unknown L2 unicast.
        let Some(interface) = config
            .get(id.vlan)
            .filter(|_| self.switch_interface_state(id) == Some(State::Up))
        else {
            self.frame_drop(arrival, Drop::VlanFiltered);
            return true;
        };
        let address = interface.ipv4.address();
        let valid_source = frame.source != address
            && interface
                .network()
                .is_some_and(|net| net.contains_host(frame.source));
        if frame.target == address && self.accept_device_echo(arrival, frame) {
            return true;
        }
        if frame.target == address
            && self.receive_management_tcp(crate::management::endpoint(id), frame.clone())
        {
            return true;
        }
        if frame.kind == Protocol::ArpReply && frame.target == address && valid_source {
            self.accept_neighbor_on(Lane::Switch(id), frame);
        } else if frame.target == address && frame.kind == Protocol::EchoRequest && valid_source {
            let mut reply = Frame::new(mac, frame.from, address, frame.source, Protocol::EchoReply);
            reply.echo_id_sequence = frame.echo_id_sequence;
            reply.data = frame.data.clone();
            self.forward_switch_vlan(id, None, reply);
        } else if frame.target != address && frame.kind != Protocol::ArpReply {
            if valid_source
                && self
                    .project
                    .node(id.switch)
                    .is_some_and(|node| node.supports_svi())
                && matches!(
                    frame.kind,
                    Protocol::EchoRequest
                        | Protocol::EchoReply
                        | Protocol::Udp { .. }
                        | Protocol::Tcp(_)
                )
            {
                self.forward_switch_interface_ipv4(id, arrival, address, mac, frame, headers);
            } else {
                self.frame_drop(arrival, Drop::NoRoute);
            }
        }
        true
    }

    fn forward_switch_interface_ipv4(
        &mut self,
        inbound: InterfaceId,
        arrival: Endpoint,
        ingress_address: std::net::Ipv4Addr,
        mac: Mac,
        frame: &Frame,
        headers: FrameHeaders,
    ) {
        let egress = self
            .project
            .switch_interfaces(inbound.switch, false)
            .and_then(|config| {
                config.interfaces().iter().find(|entry| {
                    entry.vlan != inbound.vlan
                        && entry.ipv4.address() != frame.target
                        && entry
                            .network()
                            .is_some_and(|net| net.contains_host(frame.target))
                })
            })
            .copied()
            .map(|entry| {
                (
                    InterfaceId {
                        switch: inbound.switch,
                        vlan: entry.vlan,
                    },
                    entry.ipv4.address(),
                )
            });
        let Some((id, gateway)) =
            egress.filter(|(id, _)| self.switch_interface_state(*id) == Some(State::Up))
        else {
            self.frame_drop(arrival, Drop::NoRoute);
            return;
        };
        if frame.ttl <= 1 {
            self.frame_drop(arrival, Drop::TtlExpired);
            if frame.kind == Protocol::EchoRequest {
                let mut reply = Frame::new(
                    mac,
                    Mac::BROADCAST,
                    ingress_address,
                    frame.source,
                    Protocol::TimeExceeded,
                );
                reply.data = wire::icmp_quote(headers);
                self.send_on(
                    Lane::Switch(inbound),
                    arrival,
                    ingress_address,
                    mac,
                    frame.source,
                    reply,
                );
            }
            return;
        }
        let mut routed = frame.clone();
        routed.ttl -= 1;
        routed.router_ingress = None;
        self.send_on(
            Lane::Switch(id),
            arrival,
            gateway,
            mac,
            frame.target,
            routed,
        );
    }

    pub(crate) fn switch_interface_state(&self, id: InterfaceId) -> Option<State> {
        let interface = self
            .project
            .switch_interfaces(id.switch, false)?
            .get(id.vlan)?;
        if self.project.powered(id.switch) != Some(true) {
            return Some(State::DeviceOff);
        }
        if !interface.enabled {
            return Some(State::AdministrativelyDown);
        }
        if !self.effective_vlan_registry(id.switch).contains(id.vlan) {
            return Some(State::VlanMissing);
        }
        let device = self.project.node(id.switch)?;
        let ready = device.ports().iter().any(|(port, descriptor)| {
            if descriptor.medium != Medium::Copper {
                return false;
            }
            let at = Endpoint {
                node: id.switch,
                port,
            };
            let Some(&(peer, wiring, _)) = self.neighbors.get(&at) else {
                return false;
            };
            self.project.enabled(at, false) == Some(true)
                && self.project.enabled(peer, false) == Some(true)
                && self.project.powered(peer.node) == Some(true)
                && self
                    .project
                    .negotiate_copper(at, peer, wiring)
                    .is_some_and(|link| link.is_ok())
                && self.switch_attachment(at).is_some()
                && self.switch_attachment(peer).is_some()
                && self.switch_egress(at, id.vlan).is_some()
        });
        Some(if ready {
            State::Up
        } else {
            State::NoForwardingMember
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, project_echo};
    use netlab_topology::{
        Applied, Command, EquipmentModel, HostIpv4, Position, Profile, Project,
        svi::{Config, Interface},
        vlan::{Id, Port, SwitchConfig},
    };
    use std::net::Ipv4Addr;

    #[test]
    fn virtual_gateway_replies_only_on_its_active_vlan_without_routing() {
        let mut project = Project::default();
        let Applied::NodeAdded(switch) = project
            .apply(Command::AddModel {
                model: EquipmentModel::GenericL3Switch,
                name: "MLS1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual switch");
        };
        let gateway = Ipv4Addr::new(192, 0, 2, 1);
        let remote = Ipv4Addr::new(198, 51, 100, 8);
        let [a, b] = [0, 1].map(|port| {
            let Applied::NodeAdded(host) = project
                .apply(Command::Add {
                    profile: Profile::Computer,
                    name: format!("PC{port}"),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual PC");
            };
            let addr = Ipv4Addr::new(192, 0, 2, 10 + port as u8);
            project
                .set_running_host_ipv4(host, Some(HostIpv4::new(addr, 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(host, Some(gateway))
                .unwrap();
            project
                .apply(Command::Connect {
                    a: Endpoint {
                        node: host,
                        port: 0,
                    },
                    b: Endpoint { node: switch, port },
                    cable: Some(Medium::Copper),
                })
                .unwrap();
            (host, addr)
        });
        let vid = Id::new(10).unwrap();
        let mut vlan = SwitchConfig::default();
        vlan.registry_mut().configure(vid, "LAN10".into()).unwrap();
        vlan.set_port(0, Port::Access { id: vid });
        vlan.set_port(1, Port::Access { id: vid });
        project
            .set_running_switch_vlan(switch, vlan.clone())
            .unwrap();
        let mut iface = Interface {
            vlan: vid,
            ipv4: HostIpv4::new(gateway, 24).unwrap(),
            enabled: true,
        };
        let configure = |p: &mut Project, entry| {
            p.set_running_switch_interfaces(switch, Config::try_from(vec![entry]).unwrap())
                .unwrap();
        };
        configure(&mut project, iface);
        let report = project_echo(&project, a.0, remote).unwrap();
        let mac = Mac::for_node(switch).unwrap().0;
        assert_eq!(report.neighbor, Some((gateway, mac)));
        assert!(report.rtt.is_none());
        let replies: Vec<_> = report
            .trace
            .iter()
            .filter_map(|entry| match entry.action {
                Action::Sent {
                    from,
                    to,
                    protocol: Protocol::ArpReply,
                    headers,
                } if from.node == switch => {
                    Some((from.port, to.node, headers.vlan(), headers.addresses()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(replies, vec![(0, a.0, None, (gateway, a.1))]);
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::Received { at, protocol: Protocol::EchoRequest, headers }
                if at.node == switch && headers.macs().is_some_and(|(_, dst)| dst == mac)
        )));
        // A different-VLAN destination is still unavailable, but the
        // gateway itself is a proper host on its local VLAN.
        let local = project_echo(&project, a.0, gateway).unwrap();
        assert!(local.rtt.is_some());
        assert!(local.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::EchoReply, headers }
                if from.node == switch && from.port == 0 && to.node == a.0
                    && headers.addresses() == (gateway, a.1)
        )));
        assert!(!local.trace.iter().any(|entry| matches!(entry.action,
            Action::Sent { from, to, protocol: Protocol::EchoReply, .. }
                if from.node == switch && to.node == b.0
        )));
        assert!(report.trace.iter().any(|entry| matches!(entry.action,
            Action::Dropped { at, reason: Drop::NoRoute } if at.node == switch
        )));
        assert!(project_echo(&project, a.0, b.1).unwrap().rtt.is_some());

        iface.enabled = false;
        configure(&mut project, iface);
        assert!(
            project_echo(&project, a.0, remote)
                .unwrap()
                .neighbor
                .is_none()
        );
        iface.enabled = true;
        configure(&mut project, iface);
        vlan.set_port(0, Port::default());
        project.set_running_switch_vlan(switch, vlan).unwrap();
        assert!(
            project_echo(&project, a.0, remote)
                .unwrap()
                .neighbor
                .is_none()
        );
        assert_eq!(
            project_echo(&project, b.0, remote).unwrap().neighbor,
            Some((gateway, mac))
        );
    }

    #[test]
    fn switch_routes_echo_between_two_connected_vlans_without_leaking_arp() {
        let mut project = Project::default();
        let Applied::NodeAdded(switch) = project
            .apply(Command::AddModel {
                model: EquipmentModel::GenericL3Switch,
                name: "MLS1".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual switch");
        };
        let mut vlan = SwitchConfig::default();
        let mut svi = Config::default();
        let [a, b] = [10, 20].map(|subnet| {
            let port = if subnet == 10 { 0 } else { 1 };
            let id = Id::new(subnet as u16).unwrap();
            let gateway = Ipv4Addr::new(192, 0, subnet, 1);
            let host_ip = Ipv4Addr::new(192, 0, subnet, 10);
            let Applied::NodeAdded(host) = project
                .apply(Command::Add {
                    profile: Profile::Computer,
                    name: format!("PC{port}"),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual PC");
            };
            project
                .set_running_host_ipv4(host, Some(HostIpv4::new(host_ip, 24).unwrap()))
                .unwrap();
            project
                .set_running_host_gateway(host, Some(gateway))
                .unwrap();
            project
                .apply(Command::Connect {
                    a: Endpoint {
                        node: host,
                        port: 0,
                    },
                    b: Endpoint { node: switch, port },
                    cable: Some(Medium::Copper),
                })
                .unwrap();
            vlan.registry_mut()
                .configure(id, format!("LAN{subnet}"))
                .unwrap();
            vlan.set_port(port, Port::Access { id });
            svi.set(Interface {
                vlan: id,
                ipv4: HostIpv4::new(gateway, 24).unwrap(),
                enabled: true,
            })
            .unwrap();
            (host, host_ip, gateway, port, id)
        });
        project
            .set_running_switch_vlan(switch, vlan.clone())
            .unwrap();
        project
            .set_running_switch_interfaces(switch, svi.clone())
            .unwrap();

        for (src, dst) in [(a, b), (b, a)] {
            let report = project_echo(&project, src.0, dst.1).unwrap();
            assert!(report.rtt.is_some());
            let ttl = |node, port| {
                report
                    .trace
                    .iter()
                    .find_map(|e| match e.action {
                        Action::Sent {
                            from,
                            protocol: Protocol::EchoRequest,
                            headers,
                            ..
                        } if from == (Endpoint { node, port })
                            && headers.addresses() == (src.1, dst.1) =>
                        {
                            headers.ipv4().map(|(ttl, _)| ttl)
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(ttl(switch, dst.3) + 1, ttl(src.0, 0));
            let ports: Vec<_> = report
                .trace
                .iter()
                .filter_map(|e| match e.action {
                    Action::Sent {
                        from,
                        protocol: Protocol::ArpRequest,
                        headers,
                        ..
                    } if from.node == switch && headers.addresses() == (dst.2, dst.1) => {
                        Some(from.port)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(ports, vec![dst.3]);
        }
        let mut pruned = vlan.clone();
        let mut allowed = netlab_topology::vlan::Allowed::default();
        allowed.set(b.4, false);
        pruned.set_port(
            b.3,
            Port::Trunk {
                native: b.4,
                allowed,
            },
        );
        project.set_running_switch_vlan(switch, pruned).unwrap();
        assert!(project_echo(&project, a.0, b.1).unwrap().rtt.is_none());
        assert!(project_echo(&project, a.0, a.2).unwrap().rtt.is_some());
        project.set_running_switch_vlan(switch, vlan).unwrap();
        let off = Interface {
            enabled: false,
            ..svi.get(b.4).unwrap()
        };
        svi.set(off).unwrap();
        project.set_running_switch_interfaces(switch, svi).unwrap();
        assert!(project_echo(&project, a.0, b.1).unwrap().rtt.is_none());
        assert!(project_echo(&project, b.0, a.1).unwrap().rtt.is_none());
        assert!(project_echo(&project, a.0, a.2).unwrap().rtt.is_some());
    }
}
