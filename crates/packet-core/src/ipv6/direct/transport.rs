//! Virtual Ethernet transport for IPv6 probes and point-to-point IPv4 control.
use super::{DirectError, Endpoint, Exchange, ExchangeKind, Packet, Project, host_port, mac};
use crate::{ControlView, Mac, VlanTag, link_timing, svi, switching, wire};
use netlab_simulation_core::{Applied, Command, DeviceId, Engine, EventId, Limits, Step, Tick};
use netlab_topology::{Duplex, LinkEffects, LinkState, Medium, NodeId, Profile};
use std::{collections::BTreeMap, num::NonZeroUsize};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    fn ether_type(self) -> u16 {
        match self {
            Self::Ipv4 => 0x0800,
            Self::Ipv6 => 0x86dd,
        }
    }

    fn minimum_mtu(self) -> usize {
        match self {
            Self::Ipv4 => 68,
            Self::Ipv6 => MIN_IPV6_MTU,
        }
    }

    fn accepts_multicast(self, mac: Mac) -> bool {
        match self {
            Self::Ipv4 => mac.0[..3] == [0x01, 0x00, 0x5e] && mac.0[3] < 128,
            Self::Ipv6 => mac.0[..2] == [0x33, 0x33],
        }
    }
}
use crate::ipv6::MIN_IPV6_MTU;
const MAX_PENDING: NonZeroUsize = NonZeroUsize::new(256).unwrap();
const MAX_TRANSMISSIONS: usize = 1024;
const MAX_SWITCH_HOPS: u8 = 32;

struct Delivery {
    from: Endpoint,
    to: Endpoint,
    sent: Tick,
    bytes: Vec<u8>,
    kind: ExchangeKind,
    remaining: u8,
    effects: LinkEffects,
}

pub(super) struct HostDelivery {
    pub(super) at: Endpoint,
    pub(super) header: wire::EthernetHeader,
    pub(super) payload: Vec<u8>,
    pub(super) kind: ExchangeKind,
}

pub(super) struct Wire<'a> {
    project: &'a Project,
    family: Family,
    engine: Engine,
    devices: BTreeMap<NodeId, DeviceId>,
    copper: switching::CopperPeers,
    no_fiber: BTreeMap<Endpoint, Endpoint>,
    switching: switching::Runtime,
    pending: BTreeMap<EventId, Delivery>,
    tx_free: BTreeMap<Endpoint, Tick>,
    loss: BTreeMap<Endpoint, u64>,
    pub(super) exchanges: Vec<Exchange>,
    pub(super) initial_loss: Option<ExchangeKind>,
    pub(super) had_loss: bool,
    remaining: usize,
}

impl<'a> Wire<'a> {
    pub(super) fn now(&self) -> Tick {
        self.engine.snapshot().now
    }

    pub(super) fn swap_loss_state(&mut self, state: &mut BTreeMap<Endpoint, u64>) {
        std::mem::swap(&mut self.loss, state);
    }

    pub(super) fn wait_until(&mut self, deadline: Tick) -> Result<bool, DirectError> {
        if !self.engine.advance_idle(deadline) {
            return Err(DirectError::Scheduler);
        }
        Ok(!self.pending.is_empty())
    }

    pub(super) fn new(project: &'a Project) -> Result<Self, DirectError> {
        Self::for_family(project, Family::Ipv6)
    }

    pub(super) fn for_family(project: &'a Project, family: Family) -> Result<Self, DirectError> {
        let mut engine = Engine::new(Limits {
            queue: MAX_PENDING,
            per_tick: MAX_PENDING,
        });
        let mut devices = BTreeMap::new();
        for (node, _) in project.nodes() {
            let Applied::Device(sim) = engine
                .apply(Command::AddDevice)
                .map_err(|_| DirectError::Scheduler)?
            else {
                return Err(DirectError::Scheduler);
            };
            devices.insert(node, sim);
        }
        let mut copper = switching::CopperPeers::new();
        for (_, link) in project.links().filter(|(_, l)| l.medium == Medium::Copper) {
            let [a, b] = link.ends;
            copper.insert(a, (b, link.copper_wiring, link.copper_effects));
            copper.insert(b, (a, link.copper_wiring, link.copper_effects));
        }
        Ok(Self {
            project,
            family,
            engine,
            devices,
            copper,
            no_fiber: BTreeMap::new(),
            switching: switching::Runtime::new(project, ControlView::Warm)
                .map_err(|_| DirectError::Scheduler)?,
            pending: BTreeMap::new(),
            tx_free: BTreeMap::new(),
            loss: BTreeMap::new(),
            exchanges: Vec::new(),
            initial_loss: None,
            had_loss: false,
            remaining: MAX_TRANSMISSIONS,
        })
    }

    pub(super) fn send(
        &mut self,
        from: Endpoint,
        to: Mac,
        kind: ExchangeKind,
        packet: Packet<'_>,
    ) -> Result<(), DirectError> {
        let payload = packet.encode().map_err(|_| DirectError::Frame)?;
        self.send_payload(from, to, kind, &payload)
    }

    pub(super) fn send_payload(
        &mut self,
        from: Endpoint,
        to: Mac,
        kind: ExchangeKind,
        payload: &[u8],
    ) -> Result<(), DirectError> {
        let source = mac(from)?;
        self.emit(
            from,
            wire::EthernetHeader {
                from: source,
                to,
                vlan: crate::phone_switch::voice_tag(self.project, from),
                ether_type: self.family.ether_type(),
            },
            payload,
            kind,
            MAX_SWITCH_HOPS,
        )
    }

    pub(super) fn link_mtu(&self, port: Endpoint) -> Option<usize> {
        let (peer, _, _) = *self.copper.get(&port)?;
        Some(
            [port, peer]
                .into_iter()
                .filter_map(|at| self.project.copper_settings(at, false))
                .map(|config| usize::from(config.mtu))
                .fold(wire::MTU, usize::min),
        )
    }

    fn emit(
        &mut self,
        from: Endpoint,
        header: wire::EthernetHeader,
        ip: &[u8],
        kind: ExchangeKind,
        remaining: u8,
    ) -> Result<(), DirectError> {
        let (to, wiring, effects) = *self
            .copper
            .get(&from)
            .ok_or(DirectError::UnsupportedEndpoint)?;
        let state = self
            .project
            .link_state(from)
            .ok_or(DirectError::UnsupportedEndpoint)?;
        if state != LinkState::Up {
            return Err(DirectError::Link(state));
        }
        let links = switching::Links {
            project: self.project,
            copper: &self.copper,
            fiber: &self.no_fiber,
        };
        if self.switching.attachment(links, from).is_none()
            || self.switching.attachment(links, to).is_none()
        {
            return Err(DirectError::UnsupportedEndpoint);
        }
        let (speed, duplex) = self
            .project
            .negotiate_copper(from, to, wiring)
            .ok_or(DirectError::UnsupportedEndpoint)?
            .map_err(DirectError::Link)?;
        let mtu = self
            .link_mtu(from)
            .ok_or(DirectError::UnsupportedEndpoint)?;
        if mtu < self.family.minimum_mtu() || ip.len() > mtu {
            return Err(DirectError::MtuExceeded);
        }
        let bytes = header
            .encode(ip.len(), |body| {
                body.copy_from_slice(ip);
                Ok(())
            })
            .map_err(|_| DirectError::Frame)?;
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(DirectError::Scheduler)?;
        let now = self.engine.snapshot().now;
        let mut sent = now.max(self.tx_free.get(&from).copied().unwrap_or(now));
        if duplex == Duplex::Half {
            sent = sent.max(self.tx_free.get(&to).copied().unwrap_or(now));
        }
        let serialized = Tick(
            sent.0
                + link_timing::serialization(bytes.len(), link_timing::copper_rate(speed, effects)),
        );
        let delay = Tick(serialized.0 - now.0 + link_timing::propagation(effects));
        let target = *self.devices.get(&to.node).ok_or(DirectError::Scheduler)?;
        let Applied::Timer(id) = self
            .engine
            .apply(Command::Schedule {
                target,
                delay,
                tag: 0,
            })
            .map_err(|_| DirectError::Scheduler)?
        else {
            return Err(DirectError::Scheduler);
        };
        self.tx_free.insert(from, serialized);
        if duplex == Duplex::Half {
            self.tx_free.insert(to, serialized);
        }
        self.pending.insert(
            id,
            Delivery {
                from,
                to,
                sent,
                bytes,
                kind,
                remaining,
                effects,
            },
        );
        Ok(())
    }

    pub(super) fn next_host(&mut self) -> Result<Option<HostDelivery>, DirectError> {
        self.next_receiver(false)
    }

    pub(super) fn next_receiver(
        &mut self,
        routers: bool,
    ) -> Result<Option<HostDelivery>, DirectError> {
        self.next_receiver_before(routers, None)
    }

    pub(super) fn next_receiver_before(
        &mut self,
        routers: bool,
        deadline: Option<Tick>,
    ) -> Result<Option<HostDelivery>, DirectError> {
        loop {
            if deadline.is_some_and(|stop| self.engine.next_due().is_some_and(|at| at > stop)) {
                return Ok(None);
            }
            let Step::Event(event) = self.engine.step() else {
                if !self.pending.is_empty() {
                    return Err(DirectError::Scheduler);
                }
                return Ok(None);
            };
            let Delivery {
                from,
                mut to,
                sent,
                bytes,
                kind,
                remaining,
                effects,
            } = self
                .pending
                .remove(&event.id)
                .ok_or(DirectError::Scheduler)?;
            if self.devices.get(&to.node) != Some(&event.target) {
                return Err(DirectError::Scheduler);
            }
            if link_timing::sample_loss(&mut self.loss, from, to, effects) {
                self.had_loss = true;
                if remaining == MAX_SWITCH_HOPS {
                    self.initial_loss.get_or_insert(kind);
                }
                continue;
            }
            let wire::Ethernet { mut header, body } =
                wire::ethernet(&bytes).map_err(|_| DirectError::Frame)?;
            if header.ether_type != self.family.ether_type() {
                return Err(DirectError::Frame);
            }
            let now = self.engine.snapshot().now;
            self.exchanges.push(Exchange {
                from,
                to,
                sent,
                arrived: now,
                kind,
                wire_bytes: bytes.len(),
            });
            if crate::phone_switch::is_phone(self.project, to) {
                let path = crate::phone_switch::classify(self.project, to, header.to, header.vlan);
                if let Some(port) = path.forward
                    && remaining > 0
                    && let Err(DirectError::Scheduler) =
                        self.emit(port, header, body, kind, remaining - 1)
                {
                    return Err(DirectError::Scheduler);
                }
                if !path.local {
                    continue;
                }
                to.port = 0;
                header.vlan = None;
            }
            let profile = self
                .project
                .node(to.node)
                .ok_or(DirectError::UnsupportedEndpoint)?
                .profile;
            if profile == Profile::Switch {
                if remaining == 0 {
                    continue;
                }
                let links = switching::Links {
                    project: self.project,
                    copper: &self.copper,
                    fiber: &self.no_fiber,
                };
                let input = switching::Ingress {
                    at: to,
                    source: header.from,
                    now,
                    tag: header.vlan.map_or(VlanTag::Untagged, VlanTag::Dot1q),
                    dhcp_server_reply: false,
                    arp_sender: None,
                };
                let Ok((vlan, ingress)) = self.switching.admit(links, input).result else {
                    continue;
                };
                let out = self.switching.forward(
                    links,
                    switching::Egress {
                        id: svi::InterfaceId {
                            switch: to.node,
                            vlan,
                        },
                        ingress: Some(ingress),
                        source: header.from,
                        destination: header.to,
                        now,
                    },
                );
                for (port, tag) in out {
                    let vlan = match tag {
                        VlanTag::Untagged => None,
                        VlanTag::Dot1q(id) => Some(id),
                    };
                    let outgoing = wire::EthernetHeader { vlan, ..header };
                    // A blocked or broken egress does not abort simultaneous
                    // transmissions on other ports of the same VLAN.
                    if let Err(DirectError::Scheduler) =
                        self.emit(port, outgoing, body, kind, remaining - 1)
                    {
                        return Err(DirectError::Scheduler);
                    }
                }
            } else if (host_port(self.project, to)
                || (routers
                    && profile == Profile::Router
                    && match self.family {
                        Family::Ipv4 => self.project.interface_ipv4(to, false).is_some(),
                        Family::Ipv6 => self.project.interface_ipv6(to, false).is_some(),
                    }))
                && header.vlan.is_none()
                && (header.to == mac(to)? || self.family.accepts_multicast(header.to))
            {
                return Ok(Some(HostDelivery {
                    at: to,
                    header,
                    payload: body.to_vec(),
                    kind,
                }));
            }
        }
    }
}
