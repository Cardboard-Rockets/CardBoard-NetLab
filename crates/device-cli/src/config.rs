//! Preview and apply the supported subset of a virtual device configuration.
use super::{Error, ErrorKind, Mode, Op, Session, config_text, interfaces, parse, tokens};
use netlab_topology::{Endpoint, NodeId, Profile, Project};

const MAX_CONFIG_BYTES: usize = 512 * 1024;
// Canonical output can include 256 static routes in addition to
// 256 DHCP exclusions, 16 five-line pools, 64 RIP selectors, interfaces,
// and 32 named lists each containing up to 128 rules.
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
    let result = config_text(project, device, profile(project, device)?, startup);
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
    let after = config_text(&preview, device, kind, false);
    validate_size(&after)?;
    Ok(ConfigPlan {
        device,
        profile: kind,
        before: config_text(project, device, kind, false),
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
            || config_text(project, self.device, self.profile, false) != self.before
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
    next.set_running_hostname(device, None).map_err(rejected)?;
    if kind == Profile::Switch {
        next.set_running_switch_vlan(device, Default::default())
            .map_err(rejected)?;
    }
    for (port, ..) in interfaces(kind) {
        let endpoint = Endpoint { node: device, port };
        next.set_running_port(endpoint, true).map_err(rejected)?;
        if next.permits_interface_ipv4(endpoint) {
            next.set_running_interface_ipv4(endpoint, None)
                .map_err(rejected)?;
        }
    }
    if kind == Profile::Router {
        next.set_running_acl(device, Default::default())
            .map_err(rejected)?;
        next.set_running_static_routes(device, Default::default())
            .map_err(rejected)?;
        next.set_running_rip_config(device, None)
            .map_err(rejected)?;
        next.set_running_router_dhcp(device, Default::default())
            .map_err(rejected)?;
    }
    let mut session = Session {
        mode: Mode::Global,
        ..Session::default()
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
        match op {
            Op::Exit
                if matches!(
                    session.mode,
                    Mode::Interface(_) | Mode::Dhcp | Mode::Rip | Mode::Vlan(_) | Mode::Acl
                ) => {}
            Op::DhcpEnter
            | Op::DhcpRemove
            | Op::DhcpExclude
            | Op::DhcpUnexclude
            | Op::DhcpNetwork
            | Op::DhcpRouter
            | Op::DhcpDns
            | Op::Interface
            | Op::Hostname
            | Op::Address
            | Op::ClearAddress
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
            | Op::Shutdown
            | Op::EnablePort
            | Op::CreateVlan
            | Op::DeleteVlan
            | Op::VlanName
            | Op::SwitchAccess
            | Op::SwitchTrunk
            | Op::SwitchAccessId
            | Op::SwitchNativeId
            | Op::SwitchAllowAdd
            | Op::SwitchAllowRemove
            | Op::SwitchAllowAll
            | Op::SwitchAllowNone
            | Op::AclStandard
            | Op::AclExtended
            | Op::AclDelete
            | Op::AclPermit
            | Op::AclDeny
            | Op::AclRemoveRule
            | Op::AclApply
            | Op::AclUnapply => configured = true,
            _ => {
                return Err(ConfigError::NonConfigurationCommand {
                    number,
                    column: args[0].column,
                });
            }
        }
        session.execute(&mut next, device, line).map_err(err)?;
    }
    if session.mode == Mode::Dhcp {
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
