//! Bounded automatic hardware-phone bootstrap independent of open UI windows.
use crate::{NodeId, Workspace, services::DhcpProblem};
use netlab_packet_core::voip::{Directory, ProvisionedRegistrationError};
use netlab_topology::{Endpoint, EquipmentModel, LinkState, voip::Config};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
pub(super) enum Outcome {
    Acquired,
    DhcpFailed(DhcpProblem),
    ProvisioningFailed(ProvisionedRegistrationError),
}

#[derive(Default)]
pub(super) struct Runtime {
    revision: Option<u64>,
    attempted: BTreeMap<NodeId, Outcome>,
}
impl Runtime {
    pub(super) fn outcome(&self, revision: u64, phone: NodeId) -> Option<Outcome> {
        (self.revision == Some(revision))
            .then(|| self.attempted.get(&phone).copied())
            .flatten()
    }
}

impl Workspace {
    /// One attempt per connected hardware DHCP phone and network revision. Opening
    /// a window is unnecessary; manual Release/Unregister is respected until a
    /// genuine topology/configuration change or an explicit retry by the user.
    pub(super) fn tick_phone_boot(&mut self) -> bool {
        if self.phone_boot.revision != Some(self.revision) {
            self.phone_boot = Runtime {
                revision: Some(self.revision),
                ..Runtime::default()
            };
        }
        let candidate = self.topology.nodes().find_map(|(phone, device)| {
            (device.model == Some(EquipmentModel::IpPhone)
                && self.topology.dhcp_client(phone, false)
                && self.topology.powered(phone) == Some(true)
                && self.topology.link_state(Endpoint {
                    node: phone,
                    port: 0,
                }) == Some(LinkState::Up)
                && !self.phone_boot.attempted.contains_key(&phone))
            .then_some(phone)
        });
        let Some(phone) = candidate else {
            return false;
        };
        let outcome = self.boot_phone(phone);
        self.phone_boot.attempted.insert(phone, outcome);
        true
    }

    fn boot_phone(&mut self, phone: NodeId) -> Outcome {
        if self.dhcp_address(phone).is_none()
            && let Err(error) = self.acquire_ipv4(phone)
        {
            return Outcome::DhcpFailed(error);
        }
        let Some(lease) = self.dhcp_address(phone) else {
            return Outcome::DhcpFailed(DhcpProblem::NoLease);
        };
        let Some(target) = lease.tftp_server else {
            return Outcome::Acquired;
        };
        // Generic TFTP lessons retain explicit registration; a DHCP option 150
        // referencing a configured CME behaves like a bootable classroom phone.
        if !self.topology.nodes().any(|(id, _)| matches!(self.topology.voip(id, false),
            Some(Config::Cme { settings }) if settings.source.is_some_and(|source| source.get() == target))) {
            return Outcome::Acquired;
        }
        let Some((_, session)) = self.dhcp.as_ref() else {
            return Outcome::DhcpFailed(DhcpProblem::NoLease);
        };
        let voice = self
            .voice
            .get_or_insert_with(|| Directory::new(self.topology.clone()));
        if voice.registration(phone).is_some() {
            return Outcome::Acquired;
        }
        match voice.register_provisioned(phone, session) {
            Ok(_) => Outcome::Acquired,
            Err(error) => Outcome::ProvisioningFailed(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn phones_boot_and_call_without_opening_windows_and_manual_release_is_respected() {
        let original = netlab_project_format::read_from(Cursor::new(include_bytes!(
            "../../../practicals/PR8.5-IP-Telephony.cnl"
        )))
        .unwrap()
        .project;
        let mut ws = Workspace::with_topology(original.clone()).unwrap();
        let phones: Vec<_> = ws
            .topology
            .nodes()
            .filter_map(|(id, node)| (node.model == Some(EquipmentModel::IpPhone)).then_some(id))
            .collect();
        assert_eq!(phones.len(), 2);
        assert!(ws.tick_phone_boot());
        // Cosmetic edits do not reset registration or invalidate the DHCP snapshot.
        assert!(ws.change(netlab_topology::Command::Rename {
            node: phones[1],
            name: "Moved phone".into()
        }));
        assert!(ws.tick_phone_boot());
        assert!(!ws.tick_phone_boot());
        assert!(ws.topology.same_network_configuration(&original));
        assert!(ws.dirty);
        let voice = ws.voice.as_mut().unwrap();
        let caller = phones[0];
        let callee = phones[1];
        let extension = voice.registration(callee).unwrap().extension.clone();
        assert!(voice.registration(caller).is_some());
        let call = voice.dial(caller, &extension).unwrap();
        assert_eq!(call.callee, callee);
        voice.unregister(callee);
        assert!(!ws.tick_phone_boot());
        assert!(ws.voice.as_ref().unwrap().registration(callee).is_none());
        assert!(ws.release_ipv4(caller).unwrap());
        assert!(!ws.tick_phone_boot());
        assert!(ws.dhcp_address(caller).is_none());
    }
}
