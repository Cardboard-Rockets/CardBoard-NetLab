//! Preview and apply the supported subset of a virtual device configuration.
use super::{Error, ErrorKind, Mode, Op, Session, config_text, interfaces, parse, tokens};
use crate::settings::SettingEditor as _;
use netlab_topology::{Endpoint, NodeId, Profile, Project};

const MAX_CONFIG_BYTES: usize = 512 * 1024;
// Canonical output can include 256 static routes in addition to
// 256 DHCP exclusions, 16 five-line pools, 64 RIP selectors, interfaces,
// 32 named lists each containing up to 128 rules, and inspection policies and bindings.
const MAX_CONFIG_LINES: usize = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    TooLarge,
    TooManyLines,
    Empty,
    Device(ErrorKind),
    Line { number: usize, error: Error },
    NonConfigurationCommand { number: usize, column: usize },
    StalePreview,
}

/// A read-only before/after preview. Applying replaces the supported running
/// fields of just this device; it never changes the saved startup configuration.
#[derive(Debug)]
pub struct ConfigPlan {
    device: NodeId,
    profile: Profile,
    before: String,
    after: String,
}

fn profile(project: &Project, device: NodeId) -> Result<Profile, ConfigError> {
    project
        .node(device)
        .map(|node| node.profile)
        .filter(|kind| matches!(kind, Profile::Router | Profile::Switch))
        .ok_or(ConfigError::Device(ErrorKind::DeviceNotSupported))
}

pub fn export_config(
    project: &Project,
    device: NodeId,
    startup: bool,
) -> Result<String, ConfigError> {
    profile(project, device)?;
    let result = config_text(project, device, startup);
    validate_size(&result)?;
    Ok(result)
}

pub fn preflight_config(
    project: &Project,
    device: NodeId,
    input: &str,
) -> Result<ConfigPlan, ConfigError> {
    let kind = profile(project, device)?;
    let preview = stage(project, device, kind, input)?;
    let after = config_text(&preview, device, false);
    validate_size(&after)?;
    Ok(ConfigPlan {
        device,
        profile: kind,
        before: config_text(project, device, false),
        after,
    })
}

impl ConfigPlan {
    pub fn before(&self) -> &str {
        &self.before
    }

    pub fn after(&self) -> &str {
        &self.after
    }

    /// Reject a changed target; unrelated workspace edits are preserved.
    pub fn apply(self, project: &mut Project) -> Result<(), ConfigError> {
        if profile(project, self.device)? != self.profile
            || config_text(project, self.device, false) != self.before
        {
            return Err(ConfigError::StalePreview);
        }
        let next = stage(project, self.device, self.profile, &self.after)?;
        *project = next;
        Ok(())
    }
}

fn validate_size(source: &str) -> Result<(), ConfigError> {
    if source.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge);
    }
    if source.lines().count() > MAX_CONFIG_LINES {
        return Err(ConfigError::TooManyLines);
    }
    Ok(())
}

fn stage(
    project: &Project,
    device: NodeId,
    kind: Profile,
    source: &str,
) -> Result<Project, ConfigError> {
    validate_size(source)?;
    if project.powered(device) != Some(true) {
        return Err(ConfigError::Device(ErrorKind::DeviceUnpowered));
    }
    let rejected = |_| ConfigError::Device(ErrorKind::ConfigurationRejected);
    let mut next = project.clone();
    next.cli_set_running_hostname(device, None)
        .map_err(rejected)?;
    next.cli_set_running_management(device, Default::default())
        .map_err(rejected)?;
    next.cli_set_running_discovery(device, Default::default())
        .map_err(rejected)?;
    if project
        .node(device)
        .is_some_and(|node| node.supports_management_svi())
    {
        next.cli_set_running_switch_interfaces(device, Default::default())
            .map_err(rejected)?;
        let descriptions: Vec<_> = next
            .svi_descriptions(device, false)
            .map(|(id, _)| id)
            .collect();
        for vlan in descriptions {
            next.set_running_svi_description(device, vlan, None)
                .map_err(rejected)?;
        }
    }
    if kind == Profile::Switch {
        next.cli_set_running_vtp(device, None).map_err(rejected)?;
        next.cli_set_running_port_security(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_dtp(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_switch_vlan(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_spanning_tree(device, None)
            .map_err(rejected)?;
        next.cli_set_running_aggregation(device, Default::default())
            .map_err(rejected)?;
    }
    if kind == Profile::Router {
        next.cli_set_running_nat(device, None).map_err(rejected)?;
    }
    let ports = project
        .node(device)
        .ok_or(ConfigError::Device(ErrorKind::DeviceNotSupported))?
        .ports();
    for (port, ..) in interfaces(ports) {
        let endpoint = Endpoint { node: device, port };
        next.set_running_interface_description(endpoint, None)
            .map_err(rejected)?;
        next.cli_set_running_port(endpoint, true)
            .map_err(rejected)?;
        if next.copper_settings(endpoint, false).is_some() {
            next.cli_set_running_copper(endpoint, Default::default())
                .map_err(rejected)?;
        }
        // Preserve previously configured clocks on unplugged ports until a
        // cable establishes which endpoint is DCE.
        if next
            .serial_status(endpoint)
            .is_some_and(|status| status.role == netlab_topology::SerialRole::Dce)
        {
            next.cli_set_running_clock(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_eigrp(endpoint) {
            next.cli_set_running_eigrp_interface(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_ospf(endpoint) {
            for version in [super::ospf::Version::V2, super::ospf::Version::V3] {
                next.cli_set_running_ospf_interface(endpoint, version, None)
                    .map_err(rejected)?;
            }
        }
        if next.permits_ripng(endpoint) {
            next.cli_set_running_ripng_mode(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_hsrp(endpoint) {
            next.cli_set_running_hsrp_interface(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_dhcp_relay(endpoint) {
            next.cli_set_running_dhcp_relay(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_interface_ipv6(endpoint) {
            next.cli_set_running_interface_ipv6(endpoint, None)
                .map_err(rejected)?;
        }
        if next.permits_interface_ipv4(endpoint) {
            next.cli_set_running_interface_ipv4(endpoint, None)
                .map_err(rejected)?;
        }
    }
    next.cli_set_running_acl(device, Default::default())
        .map_err(rejected)?;
    if kind == Profile::Router {
        next.cli_set_running_subinterfaces(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_inspection(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_ipv6_routes(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_static_routes(device, Default::default())
            .map_err(rejected)?;
        next.cli_set_running_rip_config(device, None)
            .map_err(rejected)?;
        if matches!(
            next.voip(device, false),
            Some(netlab_topology::voip::Config::Cme { .. })
        ) {
            next.cli_set_running_voip(device, None).map_err(rejected)?;
        }
        next.cli_set_running_router_dhcp(device, Default::default())
            .map_err(rejected)?;
    }
    let mut session = Session {
        mode: Mode::Global,
        ..Session::default()
    };
    let incomplete_switch_interface = |session: &Session, candidate: &Project| {
        matches!(session.mode, Mode::SwitchInterface(vlan) if candidate
            .switch_interfaces(device, false).and_then(|cfg| cfg.get(vlan)).is_none()
            && candidate.svi_description(device,vlan,false).is_none())
    };
    let mut configured = false;
    for (offset, line) in source.lines().enumerate() {
        let number = offset + 1;
        if line.trim_start_matches([' ', '\t']).starts_with('!') {
            continue;
        }
        let err = |error| ConfigError::Line { number, error };
        let args = tokens(line).map_err(err)?;
        if args.is_empty() {
            continue;
        }
        // A submode exit returns to global config. Never
        // accept operational, persistence or session-changing commands here.
        let (op, _) = parse(session.mode, kind, &args, line.len() + 1).map_err(err)?;
        if matches!(op, Op::Exit | Op::Interface | Op::EnterSwitchInterface)
            && (session.incomplete_subinterface(&next, device)
                || incomplete_switch_interface(&session, &next))
        {
            return Err(err(Error::new(
                ErrorKind::IncompleteCommand,
                args[0].column,
            )));
        }
        match op {
            Op::Exit
                if matches!(
                    session.mode,
                    Mode::Interface(_)
                        | Mode::Subinterface(_)
                        | Mode::SwitchInterface(_)
                        | Mode::Dhcp
                        | Mode::Rip
                        | Mode::OspfProcess(_)
                        | Mode::EigrpProcess(_)
                        | Mode::Vlan(_)
                        | Mode::Acl
                        | Mode::Telephony
                        | Mode::EphoneDn(_)
                        | Mode::DialPeer(_)
                        | Mode::Line(_)
                ) => {}
            Op::Management(operation) if operation != super::management_cli::Operation::ShowSsh => {
            }
            Op::DhcpEnter
            | Op::DhcpRemove
            | Op::DhcpExclude
            | Op::DhcpUnexclude
            | Op::DhcpNetwork
            | Op::DhcpRouter
            | Op::DhcpDns
            | Op::DhcpTftp
            | Op::Cme(
                crate::cme::Operation::Enter
                | crate::cme::Operation::Remove
                | crate::cme::Operation::MaxPhones
                | crate::cme::Operation::MaxDn
                | crate::cme::Operation::Source
                | crate::cme::Operation::AutoAssign
                | crate::cme::Operation::Bootstrap
                | crate::cme::Operation::Dn
                | crate::cme::Operation::Number
                | crate::cme::Operation::RemoveDn
                | crate::cme::Operation::Peer
                | crate::cme::Operation::Pattern
                | crate::cme::Operation::Target
                | crate::cme::Operation::RemovePeer,
            )
            | Op::DhcpReservation
            | Op::DhcpUnreserve
            | Op::Interface
            | Op::InterfaceRange
            | Op::Speed(_)
            | Op::Duplex(_)
            | Op::Mtu(_)
            | Op::Mdix(_)
            | Op::ClockRate(_)
            | Op::Ipv6Address
            | Op::ClearIpv6Address
            | Op::Ipv6Route(_)
            | Op::Ipv6Routing
            | Op::OspfProcess
            | Op::EigrpProcess
            | Op::ProcessNetwork(_)
            | Op::ProcessPassive(_)
            | Op::StandbyIp(_)
            | Op::NatRole(..)
            | Op::NatStatic(_)
            | Op::NatPool
            | Op::NatPoolApply
            | Op::NatDynamicPool
            | Op::NatDynamicPat
            | Op::NatDynamicClear
            | Op::EnterSwitchInterface
            | Op::RemoveSwitchInterface
            | Op::Hostname
            | Op::Description(_)
            | Op::Address
            | Op::ClearAddress
            | Op::Dot1q
            | Op::RemoveSubinterface
            | Op::AddRoute
            | Op::RemoveRoute
            | Op::RipEnter
            | Op::RipRemove
            | Op::RipVersion
            | Op::RipClassless
            | Op::RipNetwork
            | Op::RipUnnetwork
            | Op::RipPassive
            | Op::RipUnpassive
            | Op::RipngMode(_)
            | Op::DhcpRelay(_)
            | Op::DhcpHelperRemove
            | Op::Ospf(..)
            | Op::Eigrp(..)
            | Op::Shutdown
            | Op::EnablePort
            | Op::TreeMode
            | Op::TreeDisable
            | Op::TreePriority
            | Op::TreeDefaultPriority
            | Op::TreeCost
            | Op::TreeDefaultCost
            | Op::DiscoveryGlobal(..)
            | Op::DiscoveryCdpPort(_)
            | Op::DiscoveryLldpTx(_)
            | Op::DiscoveryLldpRx(_)
            | Op::PortSecurityEnable(_)
            | Op::PortSecurityMaximum
            | Op::PortSecurityMode
            | Op::PortSecurityAddress(_)
            | Op::JoinBundle
            | Op::LeaveBundle
            | Op::VtpDomain
            | Op::VtpClear
            | Op::VtpMode(_)
            | Op::CreateVlan
            | Op::DeleteVlan
            | Op::VlanName
            | Op::SwitchAccess
            | Op::SwitchTrunk
            | Op::SwitchDynamic(_)
            | Op::SwitchNegotiate(_)
            | Op::SwitchAccessId
            | Op::SwitchVoice(..)
            | Op::SwitchNativeId
            | Op::SwitchAllowSet
            | Op::SwitchAllowAdd
            | Op::SwitchAllowRemove
            | Op::SwitchAllowAll
            | Op::SwitchAllowNone
            | Op::AclStandard
            | Op::AclExtended
            | Op::AclDelete
            | Op::AclNumbered
            | Op::AclDeleteNumbered
            | Op::AclPermit
            | Op::AclDeny
            | Op::AclRemoveRule
            | Op::AclApply
            | Op::AclUnapply
            | Op::InspectSet
            | Op::InspectRemove
            | Op::InspectBind
            | Op::InspectUnbind => configured = true,
            _ => {
                return Err(ConfigError::NonConfigurationCommand {
                    number,
                    column: args[0].column,
                });
            }
        }
        session.execute(&mut next, device, line).map_err(err)?;
    }
    if session.mode == Mode::Dhcp
        || session.incomplete_subinterface(&next, device)
        || incomplete_switch_interface(&session, &next)
    {
        return Err(ConfigError::Line {
            number: source.lines().count() + 1,
            error: Error::new(ErrorKind::IncompleteCommand, 1),
        });
    }
    if !configured {
        return Err(ConfigError::Empty);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::add;

    #[test]
    fn dtp_console_and_canonical_config_preserve_fallback_and_startup() {
        use netlab_topology::{
            dtp,
            vlan::{Allowed, Id, Port},
        };
        let mut project = Project::default();
        let switch = add(&mut project, Profile::Switch);
        let port = |name| {
            super::super::resolve_interface(project.node(switch).unwrap().ports(), name).unwrap()
        };
        let access = port("Fa0/1");
        let trunk = port("Fa0/2");
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "vlan 7",
            "name fallback",
            "exit",
            "interface Fa0/1",
            "switchport access vlan 7",
            "switchport mode dynamic auto",
            "switchport trunk native vlan 7",
            "switchport trunk allowed vlan none",
            "switchport trunk allowed vlan add 7,9",
            "switchport mode dynamic desirable",
            "exit",
            "interface Fa0/2",
            "switchport mode trunk",
            "no switchport nonegotiate",
        ] {
            cli.execute(&mut project, switch, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let v = |id| Id::new(id).unwrap();
        let expected = project.dtp(switch, false).unwrap().clone();
        assert_eq!(
            expected.port(access),
            Some(&dtp::Port::Dynamic {
                mode: dtp::Mode::Desirable,
                native: v(7),
                allowed: Allowed::Only([v(7), v(9)].into()),
            })
        );
        assert_eq!(expected.port(trunk), Some(&dtp::Port::OfferTrunk));
        let before = project.clone();
        assert!(
            cli.execute(&mut project, switch, "switchport mode dynamic auto")
                .is_err()
        );
        assert_eq!(project, before);
        cli.execute(&mut project, switch, "end").unwrap();
        let show = cli
            .execute(&mut project, switch, "show interfaces trunk")
            .unwrap()
            .output;
        assert!(show.contains("7,9 [dynamic desirable, configured only]"));
        let canonical = export_config(&project, switch, false).unwrap();
        assert!(
            !export_config(&project, switch, true)
                .unwrap()
                .contains("nonegotiate")
        );
        project.copy_running_to_startup(switch).unwrap();
        let mut empty = Project::default();
        let target = add(&mut empty, Profile::Switch);
        let blank = export_config(&empty, target, false).unwrap();
        preflight_config(&project, switch, &blank)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert!(project.dtp(switch, false).is_none());
        assert_eq!(project.dtp(switch, true), Some(&expected));
        let plan = preflight_config(&project, switch, &canonical).unwrap();
        assert_eq!(plan.after(), canonical);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.dtp(switch, false), Some(&expected));
        assert_eq!(
            project.switch_vlan(switch, false).unwrap().port(access),
            Port::Access { id: v(7) }
        );
        for line in [
            "configure terminal",
            "interface Fa0/1",
            "switchport mode access",
        ] {
            cli.execute(&mut project, switch, line).unwrap();
        }
        assert!(project.dtp(switch, false).unwrap().port(access).is_none());
        assert_eq!(
            project.switch_vlan(switch, false).unwrap().port(access),
            Port::Access { id: v(7) }
        );
        assert_eq!(project.dtp(switch, true), Some(&expected));
    }

    #[test]
    fn vlan_export_import_preserves_both_allowed_forms_and_startup() {
        use netlab_topology::vlan::{Allowed, Id, Port, SwitchConfig};
        let mut project = Project::default();
        let switch = add(&mut project, Profile::Switch);
        let id = |n| Id::new(n).unwrap();
        let mut existing = SwitchConfig::default();
        existing
            .registry_mut()
            .configure(id(2), "old".into())
            .unwrap();
        project
            .set_running_switch_vlan(switch, existing.clone())
            .unwrap();
        project.copy_running_to_startup(switch).unwrap();
        let mut desired = SwitchConfig::default();
        desired
            .registry_mut()
            .configure(id(1), "native_campus".into())
            .unwrap();
        desired
            .registry_mut()
            .configure(id(3), "student".into())
            .unwrap();
        desired.set_port(
            0,
            Port::Trunk {
                native: id(3),
                allowed: Allowed::Except([id(4), id(5)].into()),
            },
        );
        desired.set_port(
            1,
            Port::Trunk {
                native: id(1),
                allowed: Allowed::Only([id(1), id(3)].into()),
            },
        );
        desired.set_port(2, Port::Access { id: id(3) });
        let mut source = project.clone();
        source
            .set_running_switch_vlan(switch, desired.clone())
            .unwrap();
        let text = export_config(&source, switch, false).unwrap();
        assert!(text.contains("switchport trunk allowed vlan remove 4-5"));
        assert!(text.contains("switchport trunk allowed vlan none"));
        let plan = preflight_config(&project, switch, &text).unwrap();
        assert_eq!(plan.after(), text);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.switch_vlan(switch, false), Some(&desired));
        assert_eq!(project.switch_vlan(switch, true), Some(&existing));
        let unchanged = project.clone();
        let bad = text.replace("vlan add 1,3", "vlan add 1,4095");
        assert!(preflight_config(&project, switch, &bad).is_err());
        assert_eq!(project, unchanged);
    }

    #[test]
    fn preview_replaces_only_supported_running_fields_and_round_trips() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let other = add(&mut project, Profile::Router);
        let port = Endpoint {
            node: router,
            port: 0,
        };
        project
            .set_running_hostname(router, Some("Old".into()))
            .unwrap();
        project.set_running_port(port, false).unwrap();
        project.copy_running_to_startup(router).unwrap();
        let saved = export_config(&project, router, true).unwrap();
        let plan = preflight_config(
            &project,
            router,
            "! replacement\r\ninterface G0/0\r\n ip address 10.1.2.3 255.255.255.0\r\n",
        )
        .unwrap();
        assert_eq!(project.device_hostname(router, false), Some("Old"));
        assert!(plan.before().starts_with("hostname Old\n"));
        assert!(!plan.after().starts_with("hostname "));
        assert!(
            plan.after()
                .contains(" ip address 10.1.2.3 255.255.255.0\n no shutdown\n")
        );
        project
            .set_running_hostname(other, Some("Unrelated".into()))
            .unwrap();
        plan.apply(&mut project).unwrap();
        assert_eq!(project.device_hostname(router, false), None);
        assert_eq!(project.enabled(port, false), Some(true));
        assert_eq!(project.device_hostname(other, false), Some("Unrelated"));
        assert_eq!(export_config(&project, router, true).unwrap(), saved);
        let running = export_config(&project, router, false).unwrap();
        let reimport = preflight_config(&project, router, &running).unwrap();
        assert_eq!(reimport.before(), reimport.after());
        let before = project.clone();
        reimport.apply(&mut project).unwrap();
        assert_eq!(project, before);
    }

    #[test]
    fn invalid_line_and_stale_target_never_mutate_project() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let original = project.clone();
        assert_eq!(
            preflight_config(
                &project,
                router,
                "hostname Pending\ninterface g0/0\n  ip address 10.0.0.3 255.0.255.0\n"
            )
            .unwrap_err(),
            ConfigError::Line {
                number: 3,
                error: Error {
                    kind: ErrorKind::InvalidMask,
                    column: 23
                }
            }
        );
        assert_eq!(project, original);
        assert_eq!(
            preflight_config(&project, router, " ! comment\n\n").unwrap_err(),
            ConfigError::Empty
        );
        assert_eq!(
            preflight_config(&project, router, &" ".repeat(MAX_CONFIG_BYTES + 1)).unwrap_err(),
            ConfigError::TooLarge
        );
        assert_eq!(
            preflight_config(&project, router, &"\n".repeat(MAX_CONFIG_LINES + 1)).unwrap_err(),
            ConfigError::TooManyLines
        );
        let plan = preflight_config(&project, router, "hostname Pending").unwrap();
        project
            .set_running_hostname(router, Some("Newer".into()))
            .unwrap();
        let newer = project.clone();
        assert_eq!(plan.apply(&mut project), Err(ConfigError::StalePreview));
        assert_eq!(project, newer);
    }
}
