//! Logical switch attachments for a snapshot of active virtual bundles.
use super::{GroupKey, Session};
use netlab_topology::{Endpoint, LinkId, vlan};
use std::collections::BTreeMap;

/// Stable identity for learning and split horizon, independent of which
/// physical member currently carries a frame.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Attachment {
    Port(Endpoint),
    Bundle(GroupKey),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    pub source: [u8; 6],
    pub destination: [u8; 6],
    pub vlan: vlan::Id,
}

impl Flow {
    fn seed(self) -> u64 {
        // Non-cryptographic, reproducible flow affinity within the same lab.
        self.source
            .into_iter()
            .chain(self.destination)
            .chain(u16::from(self.vlan).to_be_bytes())
            .fold(0xcbf2_9ce4_8422_2325, |seed, byte| {
                (seed ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
            })
    }
}

/// A snapshot does not transmit or enforce VLAN/STP. The switching caller
/// must filter ingress and supply its forwarding eligibility at selection.
#[derive(Clone, Default)]
pub struct Forwarding {
    ports: BTreeMap<Endpoint, Option<GroupKey>>,
    members: BTreeMap<GroupKey, Vec<(LinkId, Endpoint)>>,
}

impl Forwarding {
    pub(super) fn from_session(session: &Session) -> Self {
        let mut result = Self::default();
        for endpoint in session.controlled_ports() {
            result.ports.insert(endpoint, None);
        }
        // Both directions use the same physical link ID ordering.
        for candidate in session.active_members() {
            for (endpoint, group) in candidate.ports.into_iter().zip(candidate.groups) {
                result.ports.insert(endpoint, Some(group));
                result
                    .members
                    .entry(group)
                    .or_default()
                    .push((candidate.link, endpoint));
            }
        }
        result
    }

    /// Returns None for controlled but blocked or negotiating ports, including
    /// the unconfigured peer of a mismatched physical member.
    pub fn ingress(&self, port: Endpoint) -> Option<Attachment> {
        match self.ports.get(&port) {
            None => Some(Attachment::Port(port)),
            Some(None) => None,
            Some(Some(group)) => Some(Attachment::Bundle(*group)),
        }
    }

    /// One physical link for logical control, identical at both ends.
    pub fn representative(&self, group: GroupKey) -> Option<Endpoint> {
        self.members
            .get(&group)?
            .first()
            .map(|&(_, endpoint)| endpoint)
    }

    /// Select at most one eligible egress for this logical attachment. If a
    /// member disappears, flows using other members keep their preference.
    pub fn select(
        &self,
        attachment: Attachment,
        flow: Flow,
        mut eligible: impl FnMut(Endpoint) -> bool,
    ) -> Option<Endpoint> {
        match attachment {
            Attachment::Port(port) => {
                (self.ingress(port) == Some(attachment) && eligible(port)).then_some(port)
            }
            Attachment::Bundle(group) => {
                let seed = flow.seed();
                self.members
                    .get(&group)?
                    .iter()
                    .filter(|&&(_, endpoint)| eligible(endpoint))
                    .max_by_key(|&&(id, _)| (mix(seed ^ id.get()), id))
                    .map(|&(_, endpoint)| endpoint)
            }
        }
    }
}

fn mix(value: u64) -> u64 {
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}
