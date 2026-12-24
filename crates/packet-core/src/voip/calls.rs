//! Offline call state with fixed synthetic UDP signals, not SIP, SCCP or RTP.
use super::{Directory, Extension, NodeId};
use crate::{Endpoint, Host, Probe, UdpBinding, UdpSend, finish_probe, start_probe_with_gateways};
use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    num::NonZeroU16,
};

const SIGNAL_PORT: NonZeroU16 = NonZeroU16::new(39060).unwrap();
const MEDIA_PORT: NonZeroU16 = NonZeroU16::new(39061).unwrap();

#[repr(u8)]
#[derive(Clone, Copy)]
enum Signal {
    Invite = 1,
    Answer = 2,
    MediaProbe = 3,
}

pub const RING_SECONDS: u64 = 30;
pub const MAX_RECENT_EVENTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CallId(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Ringing { expires_at: u64 },
    Connected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Call {
    pub id: CallId,
    pub caller: NodeId,
    pub callee: NodeId,
    pub phase: Phase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndReason {
    Cancelled,
    Rejected,
    Hangup,
    NoAnswer,
    TopologyChanged,
    Unregistered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Ringing(Call),
    Connected(Call),
    Ended { call: Call, reason: EndReason },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallError {
    NotRegistered,
    UnknownExtension,
    SelfDial,
    Busy,
    UnknownCall,
    NotParticipant,
    NotCallee,
    NotRinging,
    NotConnected,
    Undelivered,
    ClockLimit,
    IdentifierLimit,
}

#[derive(Default)]
pub(super) struct State {
    time: u64,
    last_id: u64,
    calls: BTreeMap<CallId, Call>,
    journal: VecDeque<Event>,
}

impl State {
    pub(super) fn for_phone(&self, phone: NodeId) -> Option<Call> {
        self.calls
            .values()
            .find(|c| c.caller == phone || c.callee == phone)
            .copied()
    }

    fn record(&mut self, event: Event) {
        if self.journal.len() == MAX_RECENT_EVENTS {
            self.journal.pop_front();
        }
        self.journal.push_back(event);
    }

    pub(super) fn finish(&mut self, id: CallId, reason: EndReason) {
        if let Some(call) = self.calls.remove(&id) {
            self.record(Event::Ended { call, reason });
        }
    }

    pub(super) fn end_all(&mut self, reason: EndReason) {
        while let Some(&id) = self.calls.keys().next() {
            self.finish(id, reason);
        }
    }

    fn get(&self, actor: NodeId, id: CallId) -> Result<Call, CallError> {
        let call = *self.calls.get(&id).ok_or(CallError::UnknownCall)?;
        if actor != call.caller && actor != call.callee {
            return Err(CallError::NotParticipant);
        }
        Ok(call)
    }

    fn incoming(&self, actor: NodeId, id: CallId) -> Result<Call, CallError> {
        let call = self.get(actor, id)?;
        if call.callee != actor {
            return Err(CallError::NotCallee);
        }
        if !matches!(call.phase, Phase::Ringing { .. }) {
            return Err(CallError::NotRinging);
        }
        Ok(call)
    }
}

impl Directory {
    /// Teaching time, advanced explicitly rather than using the system clock.
    pub fn call_time(&self) -> u64 {
        self.calls.time
    }

    pub fn active_call(&self, phone: NodeId) -> Option<Call> {
        self.calls.for_phone(phone)
    }

    pub fn recent_calls(&self) -> impl DoubleEndedIterator<Item = Event> + '_ {
        self.calls.journal.iter().copied()
    }

    pub fn dial(&mut self, caller: NodeId, extension: &Extension) -> Result<Call, CallError> {
        let source = self.registration(caller).ok_or(CallError::NotRegistered)?;
        let callee = self
            .resolve_target(source.controller.node, extension)
            .ok_or(CallError::UnknownExtension)?;
        if caller == callee {
            return Err(CallError::SelfDial);
        }
        if self.active_call(caller).is_some() || self.active_call(callee).is_some() {
            return Err(CallError::Busy);
        }
        let expires_at = self
            .calls
            .time
            .checked_add(RING_SECONDS)
            .ok_or(CallError::ClockLimit)?;
        let id = self
            .calls
            .last_id
            .checked_add(1)
            .ok_or(CallError::IdentifierLimit)?;
        let call = Call {
            id: CallId(id),
            caller,
            callee,
            phase: Phase::Ringing { expires_at },
        };
        self.deliver(caller, callee, call.id, Signal::Invite)?;
        self.calls.last_id = id;
        self.calls.calls.insert(call.id, call);
        self.calls.record(Event::Ringing(call));
        Ok(call)
    }

    pub fn answer(&mut self, actor: NodeId, id: CallId) -> Result<Call, CallError> {
        let mut call = self.calls.incoming(actor, id)?;
        self.deliver(actor, call.caller, id, Signal::Answer)?;
        call.phase = Phase::Connected;
        self.calls.calls.insert(id, call);
        self.calls.record(Event::Connected(call));
        Ok(call)
    }

    /// Send one fixed, silent teaching marker, not an audio frame or a stream.
    pub fn probe_media(&self, actor: NodeId, id: CallId) -> Result<(), CallError> {
        let call = self.calls.get(actor, id)?;
        if call.phase != Phase::Connected {
            return Err(CallError::NotConnected);
        }
        let receiver = if actor == call.caller {
            call.callee
        } else {
            call.caller
        };
        self.deliver(actor, receiver, id, Signal::MediaProbe)
    }

    fn deliver(
        &self,
        sender: NodeId,
        receiver: NodeId,
        call: CallId,
        signal: Signal,
    ) -> Result<(), CallError> {
        let host = |node| {
            let entry = self.registration(node).ok_or(CallError::NotRegistered)?;
            let ip = self.phone_ipv4(node).ok_or(CallError::Undelivered)?;
            if ip.address() != entry.phone_address {
                return Err(CallError::Undelivered);
            }
            Ok(Host {
                port: Endpoint { node, port: 0 },
                address: entry.phone_address,
                prefix: ip.prefix(),
            })
        };
        let sender = host(sender)?;
        let receiver = host(receiver)?;
        let port = match signal {
            Signal::Invite | Signal::Answer => SIGNAL_PORT,
            Signal::MediaProbe => MEDIA_PORT,
        };
        let from = UdpBinding {
            host: sender.port,
            port,
        };
        let to = UdpBinding {
            host: receiver.port,
            port,
        };
        let mut marker = *b"CNLV\x00\x00\x00\x00\x00\x00\x00\x00\x00";
        marker[4] = signal as u8;
        marker[5..].copy_from_slice(&call.0.to_be_bytes());
        let gateways = self
            .provisioned
            .iter()
            .filter_map(|(&node, lease)| Some((Endpoint { node, port: 0 }, lease.router?)))
            .collect();
        let lab = start_probe_with_gateways(
            Cow::Borrowed(&self.project),
            &[sender, receiver],
            sender.port,
            receiver.address,
            Probe::Udp {
                send: UdpSend {
                    from,
                    destination: receiver.address,
                    port,
                    data: &marker,
                },
                bindings: [from, to].into_iter().collect(),
            },
            gateways,
        )
        .map_err(|_| CallError::Undelivered)?;
        let report = finish_probe(lab);
        if report.datagram.is_some_and(|packet| {
            packet.from == (sender.address, port) && packet.to == to && packet.data == marker
        }) {
            Ok(())
        } else {
            Err(CallError::Undelivered)
        }
    }

    pub fn reject(&mut self, actor: NodeId, id: CallId) -> Result<(), CallError> {
        self.calls.incoming(actor, id)?;
        self.calls.finish(id, EndReason::Rejected);
        Ok(())
    }

    /// While ringing, the caller cancels and the callee rejects.
    pub fn hangup(&mut self, actor: NodeId, id: CallId) -> Result<(), CallError> {
        let call = self.calls.get(actor, id)?;
        let reason = match call.phase {
            Phase::Connected => EndReason::Hangup,
            Phase::Ringing { .. } if actor == call.caller => EndReason::Cancelled,
            Phase::Ringing { .. } => EndReason::Rejected,
        };
        self.calls.finish(id, reason);
        Ok(())
    }

    pub fn advance_calls(&mut self, seconds: u64) -> Result<(), CallError> {
        let time = self
            .calls
            .time
            .checked_add(seconds)
            .ok_or(CallError::ClockLimit)?;
        let expired: Vec<_> = self
            .calls
            .calls
            .values()
            .filter_map(|c| {
                matches!(c.phase, Phase::Ringing { expires_at } if expires_at <= time)
                    .then_some(c.id)
            })
            .collect();
        self.calls.time = time;
        for id in expired {
            self.calls.finish(id, EndReason::NoAnswer);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{add, end, phone};
    use super::*;
    use netlab_topology::{
        Command, HostIpv4, Profile, Project,
        voip::{Config, Lesson},
    };
    use std::net::Ipv4Addr;

    fn desk_with_prefix(asymmetric: bool) -> (Directory, [NodeId; 4]) {
        let mut p = Project::default();
        let controller = add(&mut p, "router", Profile::Router);
        let second = add(&mut p, "other router", Profile::Router);
        let sw_a = add(&mut p, "switch-a", Profile::Switch);
        let sw_b = add(&mut p, "switch-b", Profile::Switch);
        let phones = std::array::from_fn(|i| add(&mut p, &format!("desk-{i}"), Profile::Computer));
        for (router, switch, addr) in [(controller, sw_a, "192.0.2.1"), (second, sw_b, "192.0.2.2")]
        {
            p.apply(Command::Connect {
                a: end(router, 0),
                b: end(switch, 0),
                cable: None,
            })
            .unwrap();
            p.set_running_interface_ipv4(
                end(router, 0),
                Some(HostIpv4::new(addr.parse().unwrap(), 24).unwrap()),
            )
            .unwrap();
            p.set_running_voip(
                router,
                Some(Config::Controller {
                    lesson: Lesson::Sip,
                }),
            )
            .unwrap();
        }
        for (i, node) in phones.into_iter().enumerate() {
            let (sw, port, controller) = if i < 3 {
                (sw_a, i as u16 + 1, "192.0.2.1")
            } else {
                (sw_b, 1, "192.0.2.2")
            };
            let addr = if asymmetric && i == 0 {
                129
            } else {
                10 + i as u8
            };
            let prefix = if asymmetric && i == 1 { 25 } else { 24 };
            p.apply(Command::Connect {
                a: end(node, 0),
                b: end(sw, port),
                cable: None,
            })
            .unwrap();
            p.set_running_host_ipv4(
                node,
                Some(HostIpv4::new(Ipv4Addr::new(192, 0, 2, addr), prefix).unwrap()),
            )
            .unwrap();
            phone(
                &mut p,
                node,
                &format!("00{}", i + 1),
                controller,
                Lesson::Sip,
            );
        }
        let mut d = Directory::new(p);
        for phone in phones {
            d.register(phone).unwrap();
        }
        (d, phones)
    }

    fn desk() -> (Directory, [NodeId; 4]) {
        desk_with_prefix(false)
    }

    fn number(value: &str) -> Extension {
        Extension::new(value).unwrap()
    }

    #[test]
    fn dial_answer_hangup_busy_and_controller_isolation() {
        let (mut d, [a, b, c, other]) = desk();
        assert_eq!(d.dial(a, &number("004")), Err(CallError::UnknownExtension));
        assert_eq!(d.dial(a, &number("001")), Err(CallError::SelfDial));
        let call = d.dial(a, &number("002")).unwrap();
        assert_eq!(
            call.phase,
            Phase::Ringing {
                expires_at: RING_SECONDS
            }
        );
        assert_eq!(d.active_call(b), Some(call));
        assert_eq!(d.probe_media(a, call.id), Err(CallError::NotConnected));
        assert_eq!(d.dial(c, &number("002")), Err(CallError::Busy));
        assert_eq!(d.dial(b, &number("003")), Err(CallError::Busy));
        assert_eq!(d.answer(a, call.id), Err(CallError::NotCallee));
        assert_eq!(d.answer(other, call.id), Err(CallError::NotParticipant));
        assert_eq!(d.answer(b, call.id).unwrap().phase, Phase::Connected);
        assert_eq!(d.probe_media(a, call.id), Ok(()));
        assert_eq!(d.probe_media(b, call.id), Ok(()));
        assert_eq!(
            d.probe_media(other, call.id),
            Err(CallError::NotParticipant)
        );
        assert_eq!(d.reject(b, call.id), Err(CallError::NotRinging));
        d.advance_calls(RING_SECONDS * 2).unwrap();
        assert!(d.active_call(b).is_some());
        d.hangup(b, call.id).unwrap();
        assert_eq!(d.active_call(a), None);
        assert_eq!(d.probe_media(a, call.id), Err(CallError::UnknownCall));
        let again = d.dial(c, &number("002")).unwrap();
        assert_ne!(again.id, call.id);
        assert_eq!(d.answer(b, call.id), Err(CallError::UnknownCall));
        d.reject(b, again.id).unwrap();
        assert!(matches!(
            d.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::Rejected,
                ..
            })
        ));
    }

    #[test]
    fn failed_virtual_delivery_never_fabricates_a_ring_or_connected_media() {
        let (mut d, [wide, narrow, _, _]) = desk_with_prefix(true);
        assert_eq!(d.dial(narrow, &number("001")), Err(CallError::Undelivered));
        assert!(d.active_call(wide).is_none());
        assert_eq!(d.recent_calls().count(), 0);
        let call = d.dial(wide, &number("002")).unwrap();
        assert_eq!(d.answer(narrow, call.id), Err(CallError::Undelivered));
        assert_eq!(d.active_call(wide), Some(call));
        assert_eq!(d.probe_media(narrow, call.id), Err(CallError::NotConnected));
        d.advance_calls(RING_SECONDS).unwrap();
        assert!(d.active_call(wide).is_none());
    }

    #[test]
    fn deterministic_time_and_membership_changes_clear_calls() {
        let (mut d, [a, b, _, _]) = desk();
        let call = d.dial(a, &number("002")).unwrap();
        d.advance_calls(RING_SECONDS - 1).unwrap();
        assert_eq!(d.active_call(b), Some(call));
        d.advance_calls(1).unwrap();
        assert!(matches!(
            d.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::NoAnswer,
                ..
            })
        ));
        let call = d.dial(a, &number("002")).unwrap();
        d.hangup(a, call.id).unwrap();
        assert!(matches!(
            d.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::Cancelled,
                ..
            })
        ));
        d.dial(a, &number("002")).unwrap();
        assert!(d.unregister(b));
        assert_eq!(d.active_call(a), None);
        assert_eq!(d.dial(b, &number("001")), Err(CallError::NotRegistered));
        assert!(matches!(
            d.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::Unregistered,
                ..
            })
        ));
        let call = d.dial(a, &number("003")).unwrap();
        d.replace_project(&Project::default());
        assert_eq!(d.active_call(a), None);
        assert_eq!(d.answer(a, call.id), Err(CallError::UnknownCall));
        assert!(matches!(
            d.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::TopologyChanged,
                ..
            })
        ));
    }

    #[test]
    fn pr85_two_controller_numbers_route_only_via_valid_dial_peers_and_packets() {
        use netlab_topology::{
            Applied, DhcpPool, EquipmentModel, Position,
            routing::{Network, Static, Table},
            voip::{Cme, ControllerAddress, DialPeer},
        };
        let mut p = Project::default();
        let a = add(&mut p, "CME A", Profile::Router);
        let b = add(&mut p, "CME B", Profile::Router);
        let sa = add(&mut p, "Switch A", Profile::Switch);
        let sb = add(&mut p, "Switch B", Profile::Switch);
        let da = add(&mut p, "DHCP A", Profile::Server);
        let mut phones = Vec::new();
        for name in ["Desk A", "Desk B"] {
            let Applied::NodeAdded(phone) = p
                .apply(Command::AddModel {
                    model: EquipmentModel::IpPhone,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!()
            };
            phones.push(phone);
        }
        let [pa, pb] = [phones[0], phones[1]];
        for (x, y) in [
            (end(a, 0), end(sa, 0)),
            (end(b, 0), end(sb, 0)),
            (end(a, 1), end(b, 1)),
            (end(pa, 0), end(sa, 1)),
            (end(pb, 0), end(sb, 1)),
            (end(da, 0), end(sa, 2)),
        ] {
            p.apply(Command::Connect {
                a: x,
                b: y,
                cable: None,
            })
            .unwrap();
        }
        let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        let addr = |s: &str, prefix| HostIpv4::new(ip(s), prefix).unwrap();
        for (router, lan, transit, target, peer, own, remote) in [
            (
                a,
                "10.0.0.1",
                "192.168.0.1",
                "20.0.0.0",
                "192.168.0.2",
                "6000",
                "7000",
            ),
            (
                b,
                "20.0.0.1",
                "192.168.0.2",
                "10.0.0.0",
                "192.168.0.1",
                "7000",
                "6000",
            ),
        ] {
            p.set_running_interface_ipv4(end(router, 0), Some(addr(lan, 8)))
                .unwrap();
            p.set_running_interface_ipv4(end(router, 1), Some(addr(transit, 24)))
                .unwrap();
            let mut table = Table::default();
            table
                .put(Static {
                    destination: Network::containing(ip(target), 8).unwrap(),
                    next_hop: ip(peer),
                })
                .unwrap();
            p.set_running_static_routes(router, table).unwrap();
            let cme = Cme {
                source: ControllerAddress::new(ip(lan)),
                max_ephones: 5,
                max_dn: 5,
                auto_assign: Some((1, 1)),
                numbers: [(1, number(own))].into_iter().collect(),
                peers: [(
                    1,
                    DialPeer {
                        pattern: Some(remote.into()),
                        target: ControllerAddress::new(ip(peer)),
                    },
                )]
                .into_iter()
                .collect(),
                ..Cme::default()
            };
            p.set_running_voip(router, Some(Config::Cme { settings: cme }))
                .unwrap();
        }
        // A dedicated voice VLAN must carry the phone even when its access
        // data VLAN is 1. DHCP service and router-facing ports belong to VLAN 2.
        let voice = netlab_topology::vlan::Id::new(2).unwrap();
        for (switch, left) in [(sa, true), (sb, false)] {
            let mut cfg = netlab_topology::vlan::SwitchConfig::default();
            cfg.registry_mut().configure(voice, "Voice".into()).unwrap();
            cfg.set_port(0, netlab_topology::vlan::Port::Access { id: voice });
            cfg.set_voice_vlan(1, Some(voice));
            if left {
                cfg.set_port(2, netlab_topology::vlan::Port::Access { id: voice });
            }
            p.set_running_switch_vlan(switch, cfg).unwrap();
        }
        p.set_running_host_ipv4(da, Some(addr("10.0.0.2", 8)))
            .unwrap();
        p.set_running_dhcp_pool(
            end(da, 0),
            Some(
                DhcpPool::new(ip("10.0.0.10"), 8, 2, Some(ip("10.0.0.1")), None, &[])
                    .unwrap()
                    .with_tftp_server(Some(ip("10.0.0.1")))
                    .unwrap(),
            ),
        )
        .unwrap();
        p.set_running_dhcp_client(pa, true).unwrap();
        p.set_running_host_ipv4(pb, Some(addr("20.0.0.10", 8)))
            .unwrap();
        p.set_running_host_gateway(pb, Some(ip("20.0.0.1")))
            .unwrap();
        phone(&mut p, pb, "7000", "20.0.0.1", Lesson::Sccp);
        let registered = |p: &Project| {
            let mut d = Directory::new(p.clone());
            let mut dhcp = crate::DhcpSession::configured(p, end(da, 0)).unwrap();
            let report = dhcp.acquire(end(pa, 0), 9).unwrap();
            assert_eq!(report.address.unwrap().tftp_server, Some(ip("10.0.0.1")));
            assert_eq!(
                d.register_provisioned(pa, &dhcp)
                    .unwrap()
                    .extension
                    .as_str(),
                "6000"
            );
            d.register(pb).unwrap();
            d
        };
        let mut d = registered(&p);
        for (from, to, number) in [(pa, pb, "7000"), (pb, pa, "6000")] {
            let call = d.dial(from, &Extension::new(number).unwrap()).unwrap();
            assert_eq!(call.callee, to);
            assert_eq!(d.answer(to, call.id).unwrap().phase, Phase::Connected);
            assert!(d.probe_media(from, call.id).is_ok());
            assert!(d.probe_media(to, call.id).is_ok());
            d.hangup(from, call.id).unwrap();
        }
        let mut missing_route = p.clone();
        missing_route
            .set_running_static_routes(a, Table::default())
            .unwrap();
        assert_eq!(
            registered(&missing_route).dial(pa, &number("7000")),
            Err(CallError::Undelivered)
        );
        let Some(Config::Cme { mut settings }) = p.voip(a, false).cloned() else {
            panic!()
        };
        settings.peers.get_mut(&1).unwrap().target = ControllerAddress::new(ip("192.168.0.77"));
        p.set_running_voip(a, Some(Config::Cme { settings }))
            .unwrap();
        assert_eq!(
            registered(&p).dial(pa, &number("7000")),
            Err(CallError::UnknownExtension)
        );
    }

    #[test]
    fn retains_only_a_bounded_recent_journal() {
        let (mut d, [a, b, _, _]) = desk();
        for _ in 0..MAX_RECENT_EVENTS {
            let call = d.dial(a, &number("002")).unwrap();
            d.reject(b, call.id).unwrap();
        }
        assert_eq!(d.recent_calls().count(), MAX_RECENT_EVENTS);
        assert_eq!(d.active_call(a), None);
    }
}
