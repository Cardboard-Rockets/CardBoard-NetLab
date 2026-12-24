//! Attach UDP and TCP translation to physical virtual router boundaries only.
use super::{Decision, Flow, Socket, Table, Tick, Transport};
use crate::{
    Action, Frame, Lab, Protocol,
    observations::{NatDirection, NatTranslation},
    routing::Lane,
};
use netlab_topology::{Endpoint, NodeId, nat::Side};
use std::collections::btree_map::Entry;

#[derive(Clone, Copy)]
pub(crate) struct Forward {
    ingress: u16,
    flow: Flow,
    alias: Socket,
}

fn transport_flow(frame: &Frame, inbound: bool) -> Option<Flow> {
    let (transport, source, destination) = match frame.kind {
        Protocol::Udp {
            source,
            destination,
        } if ![source.get(), destination.get()]
            .iter()
            .any(|&port| matches!(port, 67 | 68)) =>
        {
            (Transport::Udp, source, destination)
        }
        Protocol::Tcp(header) => (Transport::Tcp, header.source, header.destination),
        _ => return None,
    };
    let left = Socket {
        address: frame.source,
        port: source,
    };
    let right = Socket {
        address: frame.target,
        port: destination,
    };
    let (local, remote) = if inbound {
        (right, left)
    } else {
        (left, right)
    };
    Some(Flow {
        transport,
        local,
        remote,
    })
}

pub(crate) fn set_source(frame: &mut Frame, source: Socket) {
    frame.source = source.address;
    match &mut frame.kind {
        Protocol::Tcp(header) => header.source = source.port,
        Protocol::Udp { source: port, .. } => *port = source.port,
        _ => {}
    }
}

pub(crate) fn set_target(frame: &mut Frame, target: Socket) {
    frame.target = target.address;
    match &mut frame.kind {
        Protocol::Tcp(header) => header.destination = target.port,
        Protocol::Udp { destination, .. } => *destination = target.port,
        _ => {}
    }
}

pub(crate) fn reverse_observation(frame: &Frame) -> Option<NatTranslation> {
    let before = frame.nat_original_target?;
    let flow = transport_flow(frame, true)?;
    Some(NatTranslation {
        before,
        after: flow.local,
        direction: NatDirection::Inbound,
        transport: flow.transport,
    })
}

impl Forward {
    pub(crate) fn flow(self) -> Flow {
        self.flow
    }

    pub(crate) fn translation(self) -> NatTranslation {
        NatTranslation {
            direction: NatDirection::Outbound,
            transport: self.flow.transport,
            before: self.flow.local,
            after: self.alias,
        }
    }

    pub(crate) fn logical_for_inspection(self, frame: &Frame) -> Frame {
        let mut logical = frame.clone();
        set_source(&mut logical, self.flow.local);
        logical
    }
}

impl Lab<'_> {
    pub(crate) fn record_nat_translation(&mut self, at: Endpoint, translation: NatTranslation) {
        let row = self.nat_hits.entry(at.node).or_default();
        let count = match translation.direction {
            NatDirection::Outbound => &mut row.outbound,
            NatDirection::Inbound => &mut row.inbound,
        };
        *count = count.saturating_add(1);
        self.log(Action::NatTranslated { at, translation });
    }

    fn nat_table(&mut self, node: NodeId) -> Option<&mut Table> {
        let config = self.project.nat(node, false)?;
        Some(match self.nat_tables.entry(node) {
            Entry::Occupied(mut slot) => {
                if slot.get().config != *config {
                    slot.get_mut().set_config(config.clone());
                }
                slot.into_mut()
            }
            Entry::Vacant(slot) => slot.insert(Table::new(config.clone())),
        })
    }

    pub(crate) fn nat_is_inside_lane(&self, node: NodeId, lane: Lane) -> bool {
        matches!(lane, Lane::Physical { endpoint, vlan: None }
            if endpoint.node == node && self.project.nat(node, false)
                .and_then(|config| config.side(endpoint.port)) == Some(Side::Inside))
    }

    pub(crate) fn reverse_nat(&mut self, at: Endpoint, frame: &mut Frame) -> Result<bool, ()> {
        if frame.vlan.is_some()
            || self
                .project
                .nat(at.node, false)
                .and_then(|config| config.side(at.port))
                != Some(Side::Outside)
        {
            return Ok(false);
        }
        let Some(flow) = transport_flow(frame, true) else {
            return Ok(false);
        };
        let now = self.engine.snapshot().now;
        let Some(table) = self.nat_table(at.node) else {
            return Ok(false);
        };
        match table.inbound(now, at.port, flow) {
            Decision::Unchanged => Ok(false),
            Decision::Unavailable => Err(()),
            Decision::Translate(local) => {
                frame.nat_original_target = Some(flow.local);
                set_target(frame, local);
                Ok(true)
            }
        }
    }

    pub(crate) fn plan_nat_forward(
        &mut self,
        out: Endpoint,
        frame: &mut Frame,
    ) -> Result<Option<Forward>, ()> {
        if frame.vlan.is_some() {
            return Ok(None);
        }
        let Some(ingress) = frame.router_ingress else {
            return Ok(None);
        };
        if !self.project.nat(out.node, false).is_some_and(|config| {
            config.side(ingress) == Some(Side::Inside)
                && config.side(out.port) == Some(Side::Outside)
        }) {
            return Ok(None);
        }
        let Some(flow) = transport_flow(frame, false) else {
            return Ok(None);
        };
        let now = self.engine.snapshot().now;
        let Some(table) = self.nat_table(out.node) else {
            return Ok(None);
        };
        match table.outbound(now, ingress, out.port, flow, |_| false) {
            Decision::Unchanged => Ok(None),
            Decision::Unavailable => Err(()),
            Decision::Translate(alias) => {
                set_source(frame, alias);
                Ok(Some(Forward {
                    ingress,
                    flow,
                    alias,
                }))
            }
        }
    }

    pub(crate) fn commit_nat_forward(&mut self, out: Endpoint, now: Tick, plan: Forward) {
        // The single-threaded scheduler does not process any other packet between
        // preview and commit. The check also prevents committing a stale preview.
        if let Some(table) = self.nat_table(out.node) {
            table.outbound(now, plan.ingress, out.port, plan.flow, |decision| {
                decision == Decision::Translate(plan.alias)
            });
        }
    }
}
