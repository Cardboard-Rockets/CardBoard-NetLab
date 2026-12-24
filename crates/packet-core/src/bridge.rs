//! Small transparent bridge; forwarding stays inside the virtual packet engine.
use super::learning::{MAC_LIFETIME, MAX_LEARNED_MACS};
use super::{Action, Endpoint, Frame, Lab, Mac, NodeId, Timed, VlanId};
use std::collections::BTreeMap;

pub(crate) type Learned = BTreeMap<(NodeId, Option<VlanId>, Mac), Timed<Endpoint>>;

impl Lab<'_> {
    pub(crate) fn bridge(&mut self, ingress: Endpoint, frame: Frame) {
        let now = self.engine.snapshot().now;
        let key = |mac| (ingress.node, frame.vlan, mac);
        let source_key = key(frame.from);
        if frame.from.0[0] & 1 == 0 && frame.from.0 != [0; 6] {
            if self.bridge_learned.len() >= MAX_LEARNED_MACS
                && !self.bridge_learned.contains_key(&source_key)
            {
                self.bridge_learned
                    .retain(|_, entry| entry.fresh(now, MAC_LIFETIME).is_some());
            }
            if self.bridge_learned.len() < MAX_LEARNED_MACS
                || self.bridge_learned.contains_key(&source_key)
            {
                let previous = self.bridge_learned.insert(
                    source_key,
                    Timed {
                        seen: now,
                        value: ingress,
                    },
                );
                if previous.and_then(|entry| entry.fresh(now, MAC_LIFETIME)) != Some(ingress) {
                    self.log(Action::Learned { at: ingress });
                }
            }
        }
        let destination = self
            .bridge_learned
            .get(&key(frame.to))
            .and_then(|entry| entry.fresh(now, MAC_LIFETIME))
            .filter(|port| {
                self.neighbors.contains_key(port)
                    && self.project.enabled(*port, false) == Some(true)
            });
        match destination {
            Some(port) if port == ingress => {}
            Some(port) => self.emit(port, frame),
            None => self.repeat_copper(ingress, frame),
        }
    }
}
