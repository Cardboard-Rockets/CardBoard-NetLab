//! Configuration-only console for the simulated access-port policy.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Medium, NodeId, Project,
    port_security::{Port, Violation},
};
use std::fmt::Write as _;

const MODES: [(&str, Violation); 3] = [
    ("protect", Violation::Protect),
    ("restrict", Violation::Restrict),
    ("shutdown", Violation::Shutdown),
];

pub(super) fn modes() -> impl Iterator<Item = &'static str> {
    MODES.into_iter().map(|(name, _)| name)
}

fn label(mode: Violation) -> &'static str {
    match mode {
        Violation::Protect => "protect",
        Violation::Restrict => "restrict",
        Violation::Shutdown => "shutdown",
    }
}

pub(super) fn address(text: &str) -> Option<[u8; 6]> {
    let chunks: Vec<_> = text.split('.').collect();
    let mut result = [0; 6];
    if chunks.len() != 3 {
        return None;
    }
    let (pairs, _) = result.as_chunks_mut::<2>();
    for (chunk, bytes) in chunks.into_iter().zip(pairs) {
        if chunk.len() != 4 || !chunk.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *bytes = u16::from_str_radix(chunk, 16).ok()?.to_be_bytes();
    }
    (result != [0; 6] && result[0] & 1 == 0).then_some(result)
}

pub(super) fn format_address([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}{b:02x}.{c:02x}{d:02x}.{e:02x}{f:02x}")
}

fn write_address(out: &mut String, prefix: &str, a: [u8; 6]) {
    let _ = writeln!(out, "{prefix}{}", format_address(a));
}

pub(super) fn write_port(out: &mut String, policy: &Port) {
    out.push_str(" switchport port-security\n");
    if policy.maximum() != 1 {
        let _ = writeln!(
            out,
            " switchport port-security maximum {}",
            policy.maximum()
        );
    }
    if policy.violation() != Violation::Shutdown {
        let _ = writeln!(
            out,
            " switchport port-security violation {}",
            label(policy.violation())
        );
    }
    for &a in policy.addresses() {
        write_address(out, " switchport port-security mac-address ", a);
    }
}

impl Op {
    pub(super) fn is_port_security(self) -> bool {
        matches!(
            self,
            Self::PortSecurityShow
                | Self::PortSecurityEnable(_)
                | Self::PortSecurityMaximum
                | Self::PortSecurityMode
                | Self::PortSecurityAddress(_)
        )
    }
}

impl Session {
    pub(super) fn execute_port_security(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<Reply, Error> {
        let rejected = Error::new(ErrorKind::ConfigurationRejected, column);
        let ports = project.node(device).ok_or(rejected)?.ports();
        let current = project.port_security(device, false);
        if op == Op::PortSecurityShow {
            let mut output = String::from("Port security configuration (live state not shown)\n");
            let Some(current) = current else {
                output.push_str("No protected access ports.\n");
                return Ok(Reply { output });
            };
            for (id, policy) in current.ports() {
                let name = ports.get(id).ok_or(rejected)?.name;
                let _ = writeln!(
                    output,
                    "{name}: maximum {} / {} / {} fixed",
                    policy.maximum(),
                    label(policy.violation()),
                    policy.addresses().len()
                );
                for &a in policy.addresses() {
                    write_address(&mut output, "  ", a);
                }
            }
            return Ok(Reply { output });
        }
        let Mode::Interface(id) = self.mode else {
            return Err(rejected);
        };
        if !ports.get(id).is_some_and(|p| p.medium == Medium::Copper) {
            return Err(Error::new(ErrorKind::UnsupportedInterface, column));
        }
        let mut next = current.cloned().unwrap_or_default();
        let existing = next.port(id);
        let setting = match op {
            Op::PortSecurityEnable(false) => None,
            Op::PortSecurityEnable(true) => Some(existing.cloned().unwrap_or_else(|| {
                Port::new(1, Violation::Shutdown, vec![]).expect("fixed default policy")
            })),
            _ => {
                let previous = existing.ok_or(rejected)?;
                let [arg] = args else { return Err(rejected) };
                let invalid = Error::new(ErrorKind::ConfigurationRejected, arg.column);
                let mut maximum = previous.maximum();
                let mut mode = previous.violation();
                let mut addresses = previous.addresses().clone();
                match op {
                    Op::PortSecurityMaximum => maximum = arg.text.parse().map_err(|_| invalid)?,
                    Op::PortSecurityMode => {
                        mode = MODES
                            .into_iter()
                            .find(|(name, _)| arg.text.eq_ignore_ascii_case(name))
                            .map(|(_, mode)| mode)
                            .ok_or(invalid)?;
                    }
                    Op::PortSecurityAddress(add) => {
                        let a = address(arg.text).ok_or(invalid)?;
                        if add {
                            addresses.insert(a);
                        } else {
                            addresses.remove(&a);
                        }
                    }
                    _ => return Err(rejected),
                }
                Some(
                    Port::new(maximum, mode, addresses.into_iter().collect())
                        .map_err(|_| invalid)?,
                )
            }
        };
        next.set_port(id, setting);
        project
            .cli_set_running_port_security(device, next)
            .map_err(|_| rejected)?;
        Ok(Reply::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::Profile;

    #[test]
    fn switch_policy_console_keeps_startup_and_validates_replacement() {
        let mut project = Project::default();
        let node = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        let legacy = export_config(&project, node, false).unwrap();
        for line in [
            "enable",
            "configure terminal",
            "interface Fa0/1",
            "switchport port-security",
            "switchport port-security maximum 2",
            "switchport port-security violation RESTRICT",
            "switchport port-security mac-address 0200.0000.0002",
            "switchport port-security mac-address 0200.0000.0001",
        ] {
            cli.execute(&mut project, node, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let saved = project.clone();
        for line in [
            "switchport port-security maximum 1",
            "switchport port-security mac-address ffff.ffff.ffff",
            "switchport mode trunk",
            "channel-group 1 mode on",
        ] {
            assert!(cli.execute(&mut project, node, line).is_err(), "{line}");
            assert_eq!(project, saved);
        }
        let conf = export_config(&project, node, false).unwrap();
        assert!(
            conf.contains("0200.0000.0001\n switchport port-security mac-address 0200.0000.0002\n")
        );
        assert!(
            !export_config(&project, node, true)
                .unwrap()
                .contains("port-security")
        );
        project.copy_running_to_startup(node).unwrap();
        preflight_config(&project, node, &legacy)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert!(project.port_security(node, false).is_none());
        assert!(project.port_security(node, true).is_some());
        assert!(
            preflight_config(&project, node, &conf.replace("maximum 2", "maximum 33")).is_err()
        );
        let plan = preflight_config(&project, node, &conf).unwrap();
        assert_eq!(plan.after(), conf);
        plan.apply(&mut project).unwrap();
        cli.execute(&mut project, node, "end").unwrap();
        assert!(
            cli.execute(&mut project, node, "show port-security")
                .unwrap()
                .output
                .contains("live state not shown")
        );
        for line in [
            "configure terminal",
            "interface Fa0/1",
            "no switchport port-security mac-address 0200.0000.0002",
            "no switchport port-security",
            "end",
            "reload",
        ] {
            cli.execute(&mut project, node, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        assert_eq!(export_config(&project, node, false).unwrap(), conf);
        let router = add(&mut project, Profile::Router);
        assert!(
            Session::default()
                .execute(&mut project, router, "show port-security")
                .is_err()
        );
    }
}
