//! Offline switch configuration through the same typed settings as the inspector.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, Token, interface_name};
use netlab_topology::{
    Medium, NodeId, Profile, Project,
    vlan::{Allowed, Id, Port},
};
use std::fmt::Write as _;

impl Op {
    pub(super) fn is_vlan(self) -> bool {
        matches!(
            self,
            Self::ShowVlan
                | Self::ShowTrunk
                | Self::CreateVlan
                | Self::DeleteVlan
                | Self::VlanName
                | Self::SwitchAccess
                | Self::SwitchTrunk
                | Self::SwitchAccessId
                | Self::SwitchNativeId
                | Self::SwitchAllowAdd
                | Self::SwitchAllowRemove
                | Self::SwitchAllowAll
                | Self::SwitchAllowNone
        )
    }
}

fn parse_id(text: &str, column: usize) -> Result<Id, Error> {
    text.parse::<u16>()
        .ok()
        .and_then(Id::new)
        .ok_or(Error::new(ErrorKind::InvalidVlan, column))
}

/// Parse the same VLAN list grammar used in the virtual switch CLI.
pub fn parse_vlan_list(text: &str) -> Result<Vec<Id>, Error> {
    if text.len() > super::MAX_LINE {
        return Err(Error::new(ErrorKind::InputTooLong, super::MAX_LINE + 1));
    }
    parse_list(Token { text, column: 1 })
}

/// Format sorted VLAN IDs as comma-separated individual IDs or inclusive ranges.
pub fn vlan_list_text(ids: &std::collections::BTreeSet<Id>) -> String {
    spans(ids.iter().copied()).join(",")
}

/// Iterator over tested, bounded individual IDs or inclusive ranges.
fn parse_list(token: Token<'_>) -> Result<Vec<Id>, Error> {
    let mut ids = [false; Id::MAX as usize + 1];
    let mut offset = token.column;
    for part in token.text.split(',') {
        let (first, last) = match part.split_once('-') {
            Some((lo, hi)) => (
                u16::from(parse_id(lo, offset)?),
                u16::from(parse_id(hi, offset + lo.len() + 1)?),
            ),
            None => {
                let one = u16::from(parse_id(part, offset)?);
                (one, one)
            }
        };
        if first > last {
            return Err(Error::new(ErrorKind::InvalidVlan, offset));
        }
        ids[usize::from(first)..=usize::from(last)].fill(true);
        offset += part.len() + 1;
    }
    Ok(ids
        .into_iter()
        .enumerate()
        .filter(|(_, included)| *included)
        .filter_map(|(id, _)| Id::new(id as u16))
        .collect())
}

pub(super) fn spans(ids: impl IntoIterator<Item = Id>) -> Vec<String> {
    let mut values = ids.into_iter().map(u16::from).peekable();
    let mut result = Vec::new();
    while let Some(first) = values.next() {
        let mut last = first;
        while values.peek() == Some(&(last + 1)) {
            last = values.next().unwrap_or(last);
        }
        result.push(if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        });
    }
    result
}

pub(super) fn write_vlans(output: &mut String, config: &netlab_topology::vlan::SwitchConfig) {
    for (id, name) in config.registry().entries() {
        if id != Id::DEFAULT || name != "default" {
            let _ = writeln!(output, "vlan {}\n name {name}\n exit", u16::from(id));
        }
    }
}

pub(super) fn write_vlan_port(output: &mut String, port: Port) {
    match port {
        Port::Access { id } if id != Id::DEFAULT => {
            let _ = writeln!(
                output,
                " switchport mode access\n switchport access vlan {}",
                u16::from(id)
            );
        }
        Port::Access { .. } => {}
        Port::Trunk { native, allowed } => {
            let _ = writeln!(
                output,
                " switchport mode trunk\n switchport trunk native vlan {}",
                u16::from(native)
            );
            let (verb, ids) = match allowed {
                Allowed::Only(ids) => {
                    let _ = writeln!(output, " switchport trunk allowed vlan none");
                    ("add", ids)
                }
                Allowed::Except(ids) => ("remove", ids),
            };
            let mut list = String::new();
            for range in spans(ids) {
                if list.len() + 1 + range.len() > 450 {
                    let _ = writeln!(output, " switchport trunk allowed vlan {verb} {list}");
                    list.clear();
                }
                if !list.is_empty() {
                    list.push(',');
                }
                list.push_str(&range);
            }
            if !list.is_empty() {
                let _ = writeln!(output, " switchport trunk allowed vlan {verb} {list}");
            }
        }
    }
}

impl Session {
    pub(super) fn execute_vlan(
        &mut self,
        project: &mut Project,
        device: NodeId,
        profile: Profile,
        op: Op,
        args: &[Token<'_>],
        col: usize,
    ) -> Result<Reply, Error> {
        if profile != Profile::Switch {
            return Err(Error::new(ErrorKind::UnsupportedInterface, col));
        }
        let mut settings = project
            .switch_vlan(device, false)
            .cloned()
            .unwrap_or_default();
        let mut output = String::new();
        let rejected = || Error::new(ErrorKind::ConfigurationRejected, col);
        let mut mode = self.mode;
        let copper = || {
            profile
                .ports()
                .iter()
                .enumerate()
                .filter_map(|(index, medium)| {
                    (*medium == Medium::Copper)
                        .then(|| {
                            interface_name(profile, index as u16).map(|name| (index as u16, name))
                        })
                        .flatten()
                })
        };
        match op {
            Op::ShowVlan => {
                let _ = writeln!(output, "VLAN Name                             Ports");
                for (id, name) in settings.registry().entries() {
                    let ports = copper()
                        .filter_map(|(port, name)| {
                            (settings.port(port) == Port::Access { id }).then_some(name)
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = writeln!(output, "{:4} {name:32} {ports}", u16::from(id));
                }
                return Ok(Reply { output });
            }
            Op::ShowTrunk => {
                let _ = writeln!(output, "Port                Native  Allowed VLANs");
                for (port, name) in copper() {
                    if let Port::Trunk { native, allowed } = settings.port(port) {
                        let description = match allowed {
                            Allowed::Only(ids) if ids.is_empty() => "none".into(),
                            Allowed::Only(ids) => spans(ids).join(","),
                            Allowed::Except(ids) if ids.is_empty() => "all".into(),
                            Allowed::Except(ids) => format!("all except {}", spans(ids).join(",")),
                        };
                        let _ =
                            writeln!(output, "{name:20} {:4}    {description}", u16::from(native));
                    }
                }
                return Ok(Reply { output });
            }
            Op::CreateVlan => {
                let id = parse_id(args[0].text, args[0].column)?;
                if !settings.registry().contains(id) {
                    settings
                        .registry_mut()
                        .configure(id, format!("VLAN{:04}", u16::from(id)))
                        .map_err(|_| rejected())?;
                }
                mode = Mode::Vlan(id);
            }
            Op::DeleteVlan => {
                let id = parse_id(args[0].text, args[0].column)?;
                settings
                    .registry_mut()
                    .remove(id)
                    .map_err(|_| Error::new(ErrorKind::InvalidVlan, args[0].column))?;
            }
            Op::VlanName => {
                let Mode::Vlan(id) = self.mode else {
                    return Err(rejected());
                };
                settings
                    .registry_mut()
                    .configure(id, args[0].text.into())
                    .map_err(|_| Error::new(ErrorKind::InvalidVlan, args[0].column))?;
            }
            _ => {
                let Mode::Interface(port) = self.mode else {
                    return Err(rejected());
                };
                if profile.ports().get(usize::from(port)) != Some(&Medium::Copper) {
                    return Err(Error::new(ErrorKind::UnsupportedInterface, col));
                }
                let current = settings.port(port);
                let next = match (op, current) {
                    (Op::SwitchTrunk, port @ Port::Trunk { .. })
                    | (Op::SwitchAccess, port @ Port::Access { .. }) => port,
                    (Op::SwitchAccess, _) => Port::default(),
                    (Op::SwitchTrunk, _) => Port::Trunk {
                        native: Id::DEFAULT,
                        allowed: Allowed::default(),
                    },
                    (Op::SwitchAccessId, Port::Access { .. }) => Port::Access {
                        id: parse_id(args[0].text, args[0].column)?,
                    },
                    (Op::SwitchNativeId, Port::Trunk { allowed, .. }) => Port::Trunk {
                        native: parse_id(args[0].text, args[0].column)?,
                        allowed,
                    },
                    (Op::SwitchAllowAll, Port::Trunk { native, .. }) => Port::Trunk {
                        native,
                        allowed: Allowed::default(),
                    },
                    (Op::SwitchAllowNone, Port::Trunk { native, .. }) => Port::Trunk {
                        native,
                        allowed: Allowed::Only(Default::default()),
                    },
                    (
                        Op::SwitchAllowAdd | Op::SwitchAllowRemove,
                        Port::Trunk {
                            native,
                            mut allowed,
                        },
                    ) => {
                        for id in parse_list(args[0])? {
                            allowed.set(id, op == Op::SwitchAllowAdd);
                        }
                        Port::Trunk { native, allowed }
                    }
                    _ => return Err(rejected()),
                };
                settings.set_port(port, next);
            }
        }
        project
            .set_running_switch_vlan(device, settings)
            .map_err(|_| rejected())?;
        self.mode = mode;
        Ok(Reply { output })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::add;

    #[test]
    fn switch_cli_configures_vlan_and_trunk_atomically() {
        let mut project = Project::default();
        let switch = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "vlan 2",
            "name student",
            "vlan 3",
            "name staff",
            "exit",
            "interface Fa0/1",
            "switchport access vlan 2",
            "exit",
            "interface G0/0",
            "switchport mode trunk",
            "switchport trunk native vlan 2",
            "switchport trunk allowed vlan none",
            "switchport trunk allowed vlan add 2-3,5",
        ] {
            cli.execute(&mut project, switch, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let before = project.clone();
        let err = cli
            .execute(
                &mut project,
                switch,
                "switchport trunk allowed vlan remove 2,7-4",
            )
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidVlan);
        assert_eq!(before, project);
        cli.execute(&mut project, switch, "end").unwrap();
        let trunk = cli
            .execute(&mut project, switch, "show interfaces trunk")
            .unwrap()
            .output;
        assert!(trunk.contains("2-3,5"));
        assert!(
            cli.execute(&mut project, switch, "show interfaces")
                .unwrap()
                .output
                .contains("admin up")
        );
        let vlans = cli
            .execute(&mut project, switch, "show vlan brief")
            .unwrap()
            .output;
        assert!(
            vlans
                .lines()
                .any(|line| line.contains("student") && line.contains("GigabitEthernet0/1"))
        );
        assert!(
            cli.suggestions(&project, switch, "show interfaces ")
                .contains(&"trunk".into())
        );
        let router = add(&mut project, Profile::Router);
        assert!(
            !cli.suggestions(&project, router, "show interfaces ")
                .contains(&"trunk".into())
        );
        assert!(
            cli.execute(&mut project, router, "show interfaces trunk")
                .is_err()
        );
    }
}
