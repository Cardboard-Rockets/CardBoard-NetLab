//! Read-only classroom phone bootstrap across the simulated LAN.
use crate::{DhcpSession, Endpoint, UdpBinding, same_network, tftp};
use netlab_topology::{
    Profile,
    voip::{ControllerAddress, Extension, Lesson},
};
use std::{net::Ipv4Addr, num::NonZeroU16};

pub const PROVISIONING_FILE: &str = "netlab-phone.cfg";
const MAX_CONFIG_BYTES: usize = 96;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProvisionedPhone {
    pub controller: ControllerAddress,
    pub extension: Extension,
    pub lesson: Lesson,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisioningError {
    PhoneUnavailable,
    NoActiveLease,
    NoServerOption,
    ServerMissing,
    ServerAmbiguous,
    ServerOutsideLan,
    Transfer(tftp::TransferError),
    Denied(tftp::ErrorCode),
    TimedOut(tftp::Phase),
    InvalidConfig,
}

fn decode(bytes: &[u8]) -> Option<ProvisionedPhone> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return None;
    }
    let mut lines = std::str::from_utf8(bytes)
        .ok()?
        .strip_suffix('\n')?
        .split('\n');
    if lines.next()? != "netlab-phone-v1" {
        return None;
    }
    let address: Ipv4Addr = lines.next()?.strip_prefix("controller=")?.parse().ok()?;
    let controller = ControllerAddress::new(address)?;
    let extension = Extension::new(lines.next()?.strip_prefix("extension=")?)?;
    let lesson = match lines.next()?.strip_prefix("lesson=")? {
        "sip" => Lesson::Sip,
        "sccp" => Lesson::Sccp,
        _ => return None,
    };
    lines.next().is_none().then_some(ProvisionedPhone {
        controller,
        extension,
        lesson,
    })
}

impl DhcpSession<'_> {
    /// Fetch and validate the fixed lesson file from the virtual server supplied
    /// in a live ACK. Does not register a phone or modify any project setting.
    pub fn provision_phone(&self, phone: Endpoint) -> Result<ProvisionedPhone, ProvisioningError> {
        use ProvisioningError::*;
        let project = self.project.as_ref();
        if phone.port != 0
            || !project
                .phone_power_status(phone.node)
                .is_some_and(|status| status.is_powered())
            || project.enabled(phone, false) != Some(true)
        {
            return Err(PhoneUnavailable);
        }
        let lease = self
            .address(phone)
            .filter(|address| address.lease.expires > self.time())
            .ok_or(NoActiveLease)?;
        let destination = lease.tftp_server.ok_or(NoServerOption)?;
        let hosts = self.leased_hosts();
        let mut matches = hosts
            .iter()
            .copied()
            .filter(|host| host.address == destination);
        let server = matches.next().ok_or(ServerMissing)?;
        if matches.next().is_some() {
            return Err(ServerAmbiguous);
        }
        if !project
            .node(server.port.node)
            .is_some_and(|node| node.profile == Profile::Server)
        {
            return Err(ServerMissing);
        }
        if !same_network(lease.lease.address, destination, lease.prefix)
            || !same_network(lease.lease.address, destination, server.prefix)
        {
            return Err(ServerOutsideLan);
        }
        let report = tftp::download(
            project,
            &hosts,
            tftp::Request {
                client: UdpBinding {
                    host: phone,
                    port: NonZeroU16::new(49152).unwrap(),
                },
                server,
                transfer_port: NonZeroU16::new(49153).unwrap(),
                name: tftp::FileName::parse(PROVISIONING_FILE).unwrap(),
            },
        )
        .map_err(Transfer)?;
        match report.outcome {
            tftp::Outcome::Received(data) => decode(&data).ok_or(InvalidConfig),
            tftp::Outcome::Denied(error) => Err(Denied(error)),
            tftp::Outcome::TimedOut(phase) => Err(TimedOut(phase)),
            tftp::Outcome::Stored(_) => Err(Transfer(tftp::TransferError::UnexpectedPacket)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Tick;
    use netlab_topology::{
        Applied, Command, DhcpPool, EquipmentModel, HostIpv4, Position, Project, tftp::Config,
    };

    const GOOD: &[u8] = b"netlab-phone-v1\ncontroller=192.0.2.1\nextension=0042\nlesson=sccp\n";

    fn lab(
        data: Option<&[u8]>,
        option: bool,
        enabled: bool,
        cable: bool,
    ) -> (Project, [Endpoint; 3]) {
        let mut project = Project::default();
        let mut add = |command| {
            let Applied::NodeAdded(node) = project.apply(command).unwrap() else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pos = Position { x: 0, y: 0 };
        let phone = add(Command::AddModel {
            model: EquipmentModel::IpPhone,
            name: "Phone".into(),
            position: pos,
        });
        let dhcp = add(Command::Add {
            profile: Profile::Server,
            name: "DHCP".into(),
            position: pos,
        });
        let files = add(Command::Add {
            profile: Profile::Server,
            name: "TFTP".into(),
            position: pos,
        });
        let switch = add(Command::AddModel {
            model: EquipmentModel::Switch2960,
            name: "Switch".into(),
            position: pos,
        });
        for (port, endpoint) in [phone, dhcp, files].into_iter().enumerate() {
            if port != 2 || cable {
                project
                    .apply(Command::Connect {
                        a: endpoint,
                        b: Endpoint {
                            port: port as u16,
                            ..switch
                        },
                        cable: None,
                    })
                    .unwrap();
            }
        }
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        for (end, address) in [(dhcp, ip(2)), (files, ip(3))] {
            project
                .set_running_host_ipv4(end.node, Some(HostIpv4::new(address, 24).unwrap()))
                .unwrap();
        }
        project.set_running_dhcp_client(phone.node, true).unwrap();
        let pool = DhcpPool::new(ip(40), 24, 1, None, None, &[])
            .unwrap()
            .with_tftp_server(option.then_some(ip(3)))
            .unwrap();
        project.set_running_dhcp_pool(dhcp, Some(pool)).unwrap();
        let mut config = Config {
            enabled,
            ..Default::default()
        };
        if let Some(data) = data {
            config
                .files
                .insert(
                    tftp::FileName::parse(PROVISIONING_FILE).unwrap(),
                    data.to_vec(),
                )
                .unwrap();
        }
        project
            .set_running_tftp_config(files.node, Some(config))
            .unwrap();
        (project, [phone, dhcp, files])
    }

    #[test]
    fn bootstrap_uses_live_ack_and_virtual_tftp_without_editing_project() {
        let (project, [phone, dhcp, files]) = lab(Some(GOOD), true, true, true);
        let original = project.clone();
        let mut session = DhcpSession::configured(&project, dhcp).unwrap();
        assert_eq!(
            session.provision_phone(phone),
            Err(ProvisioningError::NoActiveLease)
        );
        assert_eq!(
            session.provision_phone(files),
            Err(ProvisioningError::PhoneUnavailable)
        );
        let lease = session.acquire(phone, 42).unwrap().address.unwrap().lease;
        let config = session.provision_phone(phone).unwrap();
        assert_eq!(config.controller.get(), Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(config.extension.as_str(), "0042");
        assert_eq!(config.lesson, Lesson::Sccp);
        assert_eq!(project, original);
        assert_eq!(project.host_ipv4(phone.node, false), None);
        assert_eq!(project.voip(phone.node, false), None);
        session.advance(Tick(lease.expires.0 + 1)).unwrap();
        assert_eq!(
            session.provision_phone(phone),
            Err(ProvisioningError::NoActiveLease)
        );
    }

    #[test]
    fn bootstrap_does_not_fall_back_to_files_or_inactive_services() {
        use ProvisioningError::*;
        for (data, option, enabled, cable, expected) in [
            (Some(GOOD), false, true, true, NoServerOption),
            (None, true, true, true, Denied(tftp::ErrorCode::NotFound)),
            (Some(b"invalid".as_slice()), true, true, true, InvalidConfig),
            (Some(GOOD), true, false, true, TimedOut(tftp::Phase::Read)),
            (Some(GOOD), true, true, false, TimedOut(tftp::Phase::Read)),
        ] {
            let (project, [phone, dhcp, _]) = lab(data, option, enabled, cable);
            let mut service = DhcpSession::configured(&project, dhcp).unwrap();
            assert!(service.acquire(phone, 8).unwrap().address.is_some());
            assert_eq!(service.provision_phone(phone), Err(expected));
        }
    }

    #[test]
    fn provisioned_phone_calls_manual_peer_and_loses_registration_on_release() {
        use crate::voip::{Directory, EndReason, Event, ProvisionedRegistrationError};
        use netlab_topology::voip::Config as VoiceConfig;
        let (mut project, [phone, dhcp, _]) = lab(Some(GOOD), true, true, true);
        let switch = project
            .nodes()
            .find(|(_, node)| node.profile == Profile::Switch)
            .unwrap()
            .0;
        let mut add = |profile, name: &str, port| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            let end = Endpoint { node, port: 0 };
            project
                .apply(Command::Connect {
                    a: end,
                    b: Endpoint { node: switch, port },
                    cable: None,
                })
                .unwrap();
            end
        };
        let router = add(Profile::Router, "Controller", 3);
        let peer = add(Profile::Computer, "Manual phone", 4);
        let ip = |last| Ipv4Addr::new(192, 0, 2, last);
        project
            .set_running_interface_ipv4(router, Some(HostIpv4::new(ip(1), 24).unwrap()))
            .unwrap();
        project
            .set_running_voip(
                router.node,
                Some(VoiceConfig::Controller {
                    lesson: Lesson::Sccp,
                }),
            )
            .unwrap();
        project
            .set_running_host_ipv4(peer.node, Some(HostIpv4::new(ip(9), 24).unwrap()))
            .unwrap();
        let other = Extension::new("0043").unwrap();
        project
            .set_running_voip(
                peer.node,
                Some(VoiceConfig::Phone {
                    controller: ControllerAddress::new(ip(1)).unwrap(),
                    extension: other.clone(),
                    lesson: Lesson::Sccp,
                }),
            )
            .unwrap();
        let mut directory = Directory::new(project.clone());
        let stale_project = lab(Some(GOOD), true, true, true).0;
        let stale = DhcpSession::configured(&stale_project, dhcp).unwrap();
        assert_eq!(
            directory.register_provisioned(phone.node, &stale),
            Err(ProvisionedRegistrationError::StaleSession)
        );
        let mut session = DhcpSession::configured(&project, dhcp).unwrap();
        assert!(directory.register(phone.node).is_err());
        assert_eq!(
            directory.register_provisioned(phone.node, &session),
            Err(ProvisionedRegistrationError::Fetch(
                ProvisioningError::NoActiveLease
            ))
        );
        session.acquire(phone, 77).unwrap();
        assert_eq!(
            directory
                .register_provisioned(phone.node, &session)
                .unwrap()
                .extension
                .as_str(),
            "0042"
        );
        assert_eq!(directory.register(peer.node).unwrap().extension, other);
        let call = directory.dial(phone.node, &other).unwrap();
        directory.answer(peer.node, call.id).unwrap();
        directory.probe_media(peer.node, call.id).unwrap();
        directory.probe_media(phone.node, call.id).unwrap();
        assert!(session.renew(phone, 78).unwrap().address.is_some());
        directory.reconcile_provisioning(Some(&session));
        assert!(directory.active_call(peer.node).is_some());
        assert!(session.release(phone, 79).unwrap().released);
        directory.reconcile_provisioning(Some(&session));
        assert!(directory.registration(phone.node).is_none());
        assert!(directory.active_call(peer.node).is_none());
        assert!(directory.registration(peer.node).is_some());
        assert!(directory.recent_calls().any(|e| matches!(
            e,
            Event::Ended {
                reason: EndReason::Unregistered,
                ..
            }
        )));
        assert!(project.host_ipv4(phone.node, false).is_none());
        assert!(project.voip(phone.node, false).is_none());
    }

    #[test]
    fn parser_rejects_extra_fields_and_untyped_values() {
        for invalid in [
            "netlab-phone-v1\ncontroller=192.0.2.1\nextension=0042\nlesson=sip\nunknown=x\n",
            "netlab-phone-v1\ncontroller=127.0.0.1\nextension=0042\nlesson=sip\n",
            "netlab-phone-v1\ncontroller=192.0.2.1\nextension=ABC\nlesson=sip\n",
            "netlab-phone-v1\ncontroller=192.0.2.1\nextension=0042\nlesson=webrtc\n",
        ] {
            assert!(decode(invalid.as_bytes()).is_none());
        }
        assert!(decode(&[0xff; 97]).is_none());
    }
}
