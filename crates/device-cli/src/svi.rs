//! Addressed switch VLAN interfaces for the bounded offline console.
use super::*;
use netlab_topology::svi::{Config, Interface};

pub(super) fn parse_id(token: Token<'_>) -> Result<VlanId, Error> {
    token
        .text
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| token.text.parse::<u16>().ok().and_then(VlanId::new))
        .flatten()
        .ok_or(Error::new(ErrorKind::InvalidVlan, token.column))
}

pub(super) enum Edit {
    Address(Option<HostIpv4>),
    Enabled(bool),
}

pub(super) fn edit(
    project: &mut Project,
    device: NodeId,
    vlan: VlanId,
    edit: Edit,
    column: usize,
) -> Result<(), Error> {
    if !project.node(device).is_some_and(|node| node.supports_svi()) {
        return Err(Error::new(ErrorKind::UnsupportedInterface, column));
    }
    let mut config = project
        .switch_interfaces(device, false)
        .cloned()
        .unwrap_or_default();
    let rejected = |_| Error::new(ErrorKind::ConfigurationRejected, column);
    match edit {
        Edit::Address(Some(ipv4)) => {
            let enabled = config.get(vlan).is_some_and(|previous| previous.enabled);
            config
                .set(Interface {
                    vlan,
                    ipv4,
                    enabled,
                })
                .map_err(rejected)?;
        }
        Edit::Address(None) => {
            config.remove(vlan);
        }
        Edit::Enabled(enabled) => {
            let previous = config
                .get(vlan)
                .ok_or(Error::new(ErrorKind::MissingSwitchInterfaceAddress, column))?;
            config
                .set(Interface {
                    enabled,
                    ..previous
                })
                .map_err(rejected)?;
        }
    }
    project
        .set_running_switch_interfaces(device, config)
        .map_err(|_| Error::new(ErrorKind::ConfigurationRejected, column))
}

pub(super) fn write_summary(output: &mut String, config: &Config) {
    for entry in config.interfaces() {
        let _ = writeln!(
            output,
            "Vlan{} IPv4 {}/{} admin {} (oper not measured)",
            u16::from(entry.vlan),
            entry.ipv4.address(),
            entry.ipv4.prefix(),
            if entry.enabled { "up" } else { "down" }
        );
    }
}

pub(super) fn write_config(output: &mut String, config: &Config) {
    for entry in config.interfaces() {
        let _ = writeln!(
            output,
            "interface vlan {}\n ip address {} {}\n {}\n exit",
            u16::from(entry.vlan),
            entry.ipv4.address(),
            dotted_mask(entry.ipv4.prefix()),
            if entry.enabled {
                "no shutdown"
            } else {
                "shutdown"
            }
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, EquipmentModel, Position};

    #[test]
    fn switch_gateway_console_validation_startup_and_config_round_trip() {
        let mut project = Project::default();
        let mut add = |model, name: &str| {
            let Applied::NodeAdded(node) = project
                .apply(Command::AddModel {
                    model,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("expected virtual device");
            };
            node
        };
        let switch = add(EquipmentModel::GenericL3Switch, "MLS1");
        let layer2 = add(EquipmentModel::Switch2960, "SW1");
        let mut cli = Session::default();
        let exec = |cli: &mut Session, p: &mut Project, line| cli.execute(p, switch, line);
        for cmd in ["enable", "configure terminal", "interface vlan 10"] {
            exec(&mut cli, &mut project, cmd).unwrap();
        }
        let vid = VlanId::new(10).unwrap();
        assert_eq!(cli.mode(), Mode::SwitchInterface(vid));
        assert!(project.switch_interfaces(switch, false).is_none());
        assert_eq!(
            exec(&mut cli, &mut project, "no shutdown")
                .unwrap_err()
                .kind,
            ErrorKind::MissingSwitchInterfaceAddress
        );
        exec(&mut cli, &mut project, "ip address 192.0.2.1 255.255.255.0").unwrap();
        assert!(
            !project
                .switch_interfaces(switch, false)
                .unwrap()
                .get(vid)
                .unwrap()
                .enabled
        );
        exec(&mut cli, &mut project, "no shutdown").unwrap();
        exec(&mut cli, &mut project, "interface vlan 20").unwrap();
        let before_invalid = project.clone();
        assert_eq!(
            exec(
                &mut cli,
                &mut project,
                "ip address 192.0.2.2 255.255.255.128"
            )
            .unwrap_err()
            .kind,
            ErrorKind::ConfigurationRejected
        );
        assert_eq!(project, before_invalid);
        for cmd in [
            "ip address 198.51.100.1 255.255.255.0",
            "end",
            "write memory",
        ] {
            exec(&mut cli, &mut project, cmd).unwrap();
        }
        let line = exec(&mut cli, &mut project, "show interfaces")
            .unwrap()
            .output;
        assert!(line.contains("Vlan10 IPv4 192.0.2.1/24 admin up (oper not measured)"));
        assert!(line.contains("Vlan20 IPv4 198.51.100.1/24 admin down (oper not measured)"));
        let saved = project.switch_interfaces(switch, true).unwrap().clone();
        let canonical = export_config(&project, switch, false).unwrap();
        exec(&mut cli, &mut project, "configure terminal").unwrap();
        assert!(
            cli.suggestions(&project, switch, "interface vlan ")
                .contains(&"20".into())
        );
        assert!(
            !cli.suggestions(&project, layer2, "interface ")
                .contains(&"vlan".into())
        );
        assert_eq!(
            cli.execute(&mut project, layer2, "interface vlan 10")
                .unwrap_err()
                .kind,
            ErrorKind::UnsupportedInterface
        );
        for cmd in ["no interface vlan 10", "end"] {
            exec(&mut cli, &mut project, cmd).unwrap();
        }
        assert!(
            project
                .switch_interfaces(switch, false)
                .unwrap()
                .get(vid)
                .is_none()
        );
        assert_eq!(project.switch_interfaces(switch, true), Some(&saved));
        let plan = preflight_config(&project, switch, &canonical).unwrap();
        assert_eq!(plan.after(), canonical);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.switch_interfaces(switch, false), Some(&saved));
        assert!(preflight_config(&project, layer2, &canonical).is_err());
        let original = project.clone();
        let incomplete = "hostname UNFINISHED\ninterface vlan 30\n exit";
        assert!(matches!(
            preflight_config(&project, switch, incomplete),
            Err(ConfigError::Line {
                error: Error {
                    kind: ErrorKind::IncompleteCommand,
                    ..
                },
                ..
            })
        ));
        assert_eq!(project, original);
        for cmd in [
            "configure terminal",
            "interface vlan 10",
            "no ip address",
            "end",
            "reload",
            "enable",
        ] {
            exec(&mut cli, &mut project, cmd).unwrap();
        }
        assert_eq!(project.switch_interfaces(switch, false), Some(&saved));
    }
}
