//! Commands for the offline classroom VLAN distribution model.
use super::{Error, ErrorKind, Op, Reply, Session, Token};
use crate::settings::SettingEditor as _;
use netlab_packet_core::vtp::{Preview, State};
use netlab_topology::{
    NodeId, Project,
    vtp::{Config, Mode},
};
use std::fmt::Write as _;

const MAX_DISPLAYED_VLANS: usize = 64;

impl Op {
    pub(super) fn is_vtp(self) -> bool {
        matches!(
            self,
            Self::VtpDomain | Self::VtpClear | Self::VtpMode(_) | Self::VtpStatus | Self::VtpVlans
        )
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Server => "server",
        Mode::Client => "client",
        Mode::Transparent => "transparent",
    }
}

pub(super) fn write_config(output: &mut String, config: &Config) {
    let _ = writeln!(output, "vtp domain {}", config.domain());
    if config.mode() != Mode::Off {
        let _ = writeln!(output, "vtp mode {}", mode_name(config.mode()));
    }
}

impl Session {
    pub(super) fn execute_vtp(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<Reply, Error> {
        let reject = || Error::new(ErrorKind::ConfigurationRejected, column);
        let current = project.vtp(device, false);
        match op {
            Op::VtpStatus | Op::VtpVlans => {
                let mode = current.map_or(Mode::Off, Config::mode);
                let mut output = format!(
                    "VTP configured mode: {}; domain: {}\n",
                    mode_name(mode),
                    current.map_or("—", Config::domain),
                );
                let preview = match Preview::new(project) {
                    Ok(value) => value,
                    Err(_) => {
                        output.push_str("Virtual exchange: unavailable\n");
                        return Ok(Reply { output });
                    }
                };
                let name = |id| project.node(id).map_or("—", |node| node.name.as_str());
                match preview.state(device) {
                    State::Off => output.push_str("Virtual exchange: off\n"),
                    State::NoServer => {
                        output.push_str("Virtual exchange: no reachable server; local directory\n")
                    }
                    State::MultipleServers => output.push_str(
                        "Virtual exchange: multiple reachable servers; local directory\n",
                    ),
                    State::Origin => output.push_str("Virtual exchange: origin\n"),
                    State::Relays { server } => {
                        let _ = writeln!(
                            output,
                            "Virtual exchange: relaying for {}; local directory",
                            name(server)
                        );
                    }
                    State::Learns { server } => {
                        let _ = writeln!(output, "Virtual exchange: learned from {}", name(server));
                    }
                };
                if op == Op::VtpVlans {
                    if let Some(registry) = preview.learned(device) {
                        output.push_str("Learned VLANs (not saved):\n");
                        for (id, name) in registry.entries().take(MAX_DISPLAYED_VLANS) {
                            let _ = writeln!(output, "{:4} {name}", u16::from(id));
                        }
                        let remaining = registry
                            .entries()
                            .count()
                            .saturating_sub(MAX_DISPLAYED_VLANS);
                        if remaining != 0 {
                            let _ = writeln!(output, "… {remaining} more VLANs");
                        }
                    } else {
                        output.push_str("No learned VLAN directory\n");
                    }
                }
                Ok(Reply { output })
            }
            _ => {
                let next =
                    match op {
                        Op::VtpDomain => {
                            let token = args[0];
                            let mode = current.map_or(Mode::Off, Config::mode);
                            Some(Config::new(token.text.to_owned(), mode).ok_or(Error::new(
                                ErrorKind::ConfigurationRejected,
                                token.column,
                            ))?)
                        }
                        Op::VtpMode(mode) => match current {
                            Some(config) => Some(
                                Config::new(config.domain().to_owned(), mode).ok_or_else(reject)?,
                            ),
                            None if mode == Mode::Off => None,
                            None => return Err(reject()),
                        },
                        Op::VtpClear => None,
                        _ => return Err(reject()),
                    };
                project
                    .cli_set_running_vtp(device, next)
                    .map_err(|_| reject())?;
                Ok(Reply::default())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::{
        Command, Endpoint, Profile,
        vlan::{Allowed, Id, Port, SwitchConfig},
    };

    #[test]
    fn vtp_console_keeps_observed_vlans_out_of_running_and_startup_text() {
        let mut project = Project::default();
        let server = add(&mut project, Profile::Switch);
        let client = add(&mut project, Profile::Switch);
        let router = add(&mut project, Profile::Router);
        let left = Endpoint {
            node: server,
            port: 0,
        };
        let right = Endpoint {
            node: client,
            port: 0,
        };
        project
            .apply(Command::Connect {
                a: left,
                b: right,
                cable: None,
            })
            .unwrap();
        let mut server_config = SwitchConfig::default();
        server_config.set_port(
            0,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Allowed::default(),
            },
        );
        project
            .set_running_switch_vlan(client, server_config.clone())
            .unwrap();
        server_config
            .registry_mut()
            .configure(Id::new(10).unwrap(), "TermLab".into())
            .unwrap();
        project
            .set_running_switch_vlan(server, server_config)
            .unwrap();

        let mut one = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "vtp domain Campus",
            "vtp mode server",
            "end",
        ] {
            one.execute(&mut project, server, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let mut two = Session::default();
        for line in ["enable", "configure terminal"] {
            two.execute(&mut project, client, line).unwrap();
        }
        assert!(
            two.execute(&mut project, client, "vtp mode client")
                .is_err()
        );
        assert!(project.vtp(client, false).is_none());
        two.execute(&mut project, client, "vtp domain Campus")
            .unwrap();
        two.execute(&mut project, client, "vtp mode client")
            .unwrap();
        let before = project.clone();
        assert!(
            two.execute(&mut project, client, "vtp domain ../wrong")
                .is_err()
        );
        assert_eq!(project, before);
        two.execute(&mut project, client, "end").unwrap();
        let show = two
            .execute(&mut project, client, "show vtp vlan")
            .unwrap()
            .output;
        assert!(show.contains("configured mode: client; domain: Campus"));
        assert!(show.contains("learned from"));
        assert!(show.contains("TermLab"));
        let running = export_config(&project, client, false).unwrap();
        assert!(running.contains("vtp domain Campus\nvtp mode client"));
        assert!(!running.contains("TermLab"));
        assert!(
            !export_config(&project, client, true)
                .unwrap()
                .contains("vtp domain")
        );
        project.copy_running_to_startup(client).unwrap();

        let disabled = running.replace("vtp mode client\n", "");
        preflight_config(&project, client, &disabled)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(export_config(&project, client, false).unwrap(), disabled);
        assert!(
            two.execute(&mut project, client, "show vtp status")
                .unwrap()
                .output
                .contains("Virtual exchange: off")
        );
        assert_eq!(export_config(&project, client, true).unwrap(), running);
        let plan = preflight_config(&project, client, &running).unwrap();
        assert_eq!(plan.after(), running);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.vtp(client, false).unwrap().mode(), Mode::Client);
        assert!(
            two.execute(&mut project, client, "show vtp status")
                .unwrap()
                .output
                .contains("learned from")
        );

        assert!(
            Session::default()
                .execute(&mut project, router, "show vtp status")
                .is_err()
        );
        for line in ["configure terminal", "no vtp domain", "end"] {
            two.execute(&mut project, client, line).unwrap();
        }
        assert!(project.vtp(client, false).is_none());
        assert!(project.vtp(client, true).is_some());
        assert!(
            !project
                .switch_vlan(client, false)
                .unwrap()
                .registry()
                .contains(Id::new(10).unwrap())
        );
    }
}
