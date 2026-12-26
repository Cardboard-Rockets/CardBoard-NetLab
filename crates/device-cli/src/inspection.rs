//! Management of configured policies on the offline virtual router.
use super::{Error, ErrorKind, Mode, Op, Reply, SecurityView, Session, Token, interfaces};
use crate::settings::SettingEditor as _;
use netlab_packet_core::observations::{SessionKind, TcpPhase};
use netlab_topology::{
    NodeId, Project,
    acl::Direction,
    inspect::{Config, Protocols},
};
use std::fmt::Write as _;

impl Op {
    pub(super) fn is_inspection(self) -> bool {
        matches!(
            self,
            Self::InspectSet
                | Self::InspectRemove
                | Self::InspectBind
                | Self::InspectUnbind
                | Self::InspectShow
                | Self::InspectSessions
        )
    }
}

fn directions() -> [(Direction, &'static str); 2] {
    [(Direction::In, "in"), (Direction::Out, "out")]
}

pub(super) fn write_policies(output: &mut String, config: &Config) {
    for (name, policy) in config.policies() {
        for (enabled, protocol) in [(policy.icmp, "icmp"), (policy.tcp, "tcp")] {
            if enabled {
                let _ = writeln!(output, "ip inspect name {name} {protocol}");
            }
        }
    }
}

pub(super) fn write_bindings(output: &mut String, config: &Config, port: u16) {
    for (dir, label) in directions() {
        if let Some((name, _)) = config.binding(port, dir) {
            let _ = writeln!(output, " ip inspect {name} {label}");
        }
    }
}

impl Session {
    pub(super) fn execute_inspection(
        &mut self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
        security: Option<SecurityView<'_>>,
    ) -> Result<Reply, Error> {
        let ports = project
            .node(device)
            .ok_or_else(|| Error::new(ErrorKind::DeviceNotSupported, column))?
            .ports();
        let mut reply = Reply::default();
        if op == Op::InspectSessions {
            let Some(security) = security else {
                reply
                    .output
                    .push_str("Sessions unavailable without a current simulation probe.\n");
                return Ok(reply);
            };
            let interface = |port| {
                interfaces(ports)
                    .find(|(p, ..)| *p == port)
                    .map(|(_, descriptor)| descriptor.name)
            };
            for session in security
                .sessions
                .iter()
                .filter(|s| s.ingress.node == device && s.egress.node == device)
            {
                let (Some(ingress), Some(egress)) = (
                    interface(session.ingress.port),
                    interface(session.egress.port),
                ) else {
                    continue;
                };
                let flow = match session.kind {
                    SessionKind::Icmp => {
                        format!("ICMP {} -> {}", session.source, session.destination)
                    }
                    SessionKind::Tcp {
                        source_port,
                        destination_port,
                        phase,
                    } => {
                        let state = match phase {
                            TcpPhase::Opening => "opening",
                            TcpPhase::Established => "established",
                            TcpPhase::Closing => "closing",
                        };
                        format!(
                            "TCP {}:{source_port} -> {}:{destination_port} ({state})",
                            session.source, session.destination
                        )
                    }
                };
                let _ = writeln!(
                    reply.output,
                    " {flow} {ingress} -> {egress}, expires at tick {}",
                    session.expires_at.0
                );
            }
            if reply.output.is_empty() {
                reply.output.push_str("No active sessions in this probe.\n");
            }
            return Ok(reply);
        }
        if op == Op::InspectShow {
            if let Some(config) = project.inspection(device, false) {
                write_policies(&mut reply.output, config);
                for (port, descriptor) in interfaces(ports) {
                    let mut lines = String::new();
                    write_bindings(&mut lines, config, port);
                    if !lines.is_empty() {
                        let _ = writeln!(reply.output, "interface {}", descriptor.name);
                        reply.output.push_str(&lines);
                    }
                }
            }
            if reply.output.is_empty() {
                reply
                    .output
                    .push_str("No inspection policies configured.\n");
            }
            return Ok(reply);
        }

        let name = args[0];
        let invalid = || Error::new(ErrorKind::InvalidInspection, name.column);
        let mut config = project
            .inspection(device, false)
            .cloned()
            .unwrap_or_default();
        match op {
            Op::InspectSet | Op::InspectRemove => {
                if let Some(protocol) = args.get(1) {
                    let setting = op == Op::InspectSet;
                    let mut spec = if setting {
                        config.policy(name.text).unwrap_or_default()
                    } else {
                        config.policy(name.text).ok_or_else(invalid)?
                    };
                    if protocol.text.eq_ignore_ascii_case("icmp") {
                        spec.icmp = setting;
                    } else if protocol.text.eq_ignore_ascii_case("tcp") {
                        spec.tcp = setting;
                    } else {
                        return Err(Error::new(ErrorKind::InvalidInspection, protocol.column));
                    }
                    if spec == Protocols::default() {
                        config.remove_policy(name.text).map_err(|_| invalid())?;
                    } else {
                        config
                            .set_policy(name.text.into(), spec)
                            .map_err(|_| invalid())?;
                    }
                } else if !config.remove_policy(name.text).map_err(|_| invalid())? {
                    return Err(invalid());
                }
            }
            Op::InspectBind | Op::InspectUnbind => {
                let Mode::Interface(port) = self.mode else {
                    return Err(Error::new(ErrorKind::UnknownCommand, column));
                };
                let direction = directions()
                    .into_iter()
                    .find(|(_, label)| label.eq_ignore_ascii_case(args[1].text))
                    .map(|(dir, _)| dir)
                    .ok_or(Error::new(ErrorKind::InvalidInspection, args[1].column))?;
                let binding = if op == Op::InspectBind {
                    Some(name.text)
                } else {
                    if config.binding(port, direction).map(|(bound, _)| bound) != Some(name.text) {
                        return Err(invalid());
                    }
                    None
                };
                config
                    .bind(port, direction, binding)
                    .map_err(|_| invalid())?;
            }
            _ => return Err(Error::new(ErrorKind::UnknownCommand, column)),
        }
        project
            .cli_set_running_inspection(device, config)
            .map_err(|_| invalid())?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::Profile;

    #[test]
    fn router_inspection_console_shows_and_round_trips_configured_policies() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "ip inspect name Inside tcp",
            "ip inspect name Inside icmp",
            "interface G0/0",
            "ip inspect Inside in",
            "exit",
            "interface G0/1",
            "ip inspect Inside out",
            "end",
        ] {
            cli.execute(&mut project, router, line)
                .unwrap_or_else(|e| panic!("{line}: {e:?}"));
        }
        let output = cli
            .execute(&mut project, router, "show ip inspect config")
            .unwrap()
            .output;
        assert!(output.contains("ip inspect name Inside tcp"));
        assert!(output.contains("ip inspect name Inside icmp"));
        assert!(output.contains("GigabitEthernet0/0\n ip inspect Inside in"));
        assert!(output.contains("GigabitEthernet0/1\n ip inspect Inside out"));
        let canonical = export_config(&project, router, false).unwrap();
        assert!(
            canonical.find("ip inspect name Inside tcp").unwrap()
                < canonical.find(" ip inspect Inside in").unwrap()
        );
        let starting = export_config(&project, router, true).unwrap();
        let mut restored = project.clone();
        restored
            .set_running_inspection(router, Config::default())
            .unwrap();
        preflight_config(&restored, router, &canonical)
            .unwrap()
            .apply(&mut restored)
            .unwrap();
        assert_eq!(restored, project);
        assert_eq!(export_config(&restored, router, true).unwrap(), starting);
        assert!(
            preflight_config(&restored, router, "interface G0/0\n ip inspect Absent in").is_err()
        );
    }

    #[test]
    fn observations_distinguish_unavailable_empty_and_selected_router() {
        use netlab_packet_core::observations::{AclHits, InspectionSession, RuleHits, SessionKind};
        use netlab_topology::Endpoint;
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let another = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "ip access-list extended OUTSIDE_IN",
            "deny ip any 192.168.1.0 0.0.0.255",
            "exit",
            "interface G0/1",
            "ip access-group OUTSIDE_IN in",
            "end",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        let no_data = cli
            .execute(&mut project, router, "show ip inspect sessions")
            .unwrap();
        assert!(no_data.output.contains("unavailable"));
        let selected = Endpoint {
            node: router,
            port: 1,
        };
        let report = AclHits::from([
            (
                (selected, Direction::In, Some(1)),
                RuleHits {
                    inspection_returns: 4,
                    ..Default::default()
                },
            ),
            (
                (
                    Endpoint {
                        node: another,
                        port: 1,
                    },
                    Direction::In,
                    Some(1),
                ),
                RuleHits {
                    denied: 7,
                    ..Default::default()
                },
            ),
        ]);
        let rows = [InspectionSession {
            ingress: Endpoint {
                node: router,
                port: 0,
            },
            egress: selected,
            source: "192.168.1.20".parse().unwrap(),
            destination: "192.0.2.20".parse().unwrap(),
            kind: SessionKind::Icmp,
            expires_at: Default::default(),
        }];
        let view = SecurityView {
            acl_hits: &report,
            sessions: &rows,
        };
        let before = project.clone();
        let sessions = cli
            .execute_with_observations(
                &mut project,
                router,
                "show ip inspect sessions",
                None,
                None,
                Some(view),
            )
            .unwrap();
        assert!(sessions.output.contains("192.168.1.20 -> 192.0.2.20"));
        let no_sessions = cli
            .execute_with_observations(
                &mut project,
                another,
                "show ip inspect sessions",
                None,
                None,
                Some(view),
            )
            .unwrap();
        assert!(no_sessions.output.contains("No active sessions"));
        let counters = cli
            .execute_with_observations(
                &mut project,
                router,
                "show access-lists OUTSIDE_IN",
                None,
                None,
                Some(view),
            )
            .unwrap();
        assert!(
            counters
                .output
                .contains("GigabitEthernet0/1 in, rule 1: permit 0, deny 0, inspected return 4")
        );
        assert!(!counters.output.contains("deny 7"));
        assert_eq!(
            project, before,
            "observation commands must not edit configuration"
        );
    }

    #[test]
    fn removal_preserves_bound_policies_and_switch_cannot_configure_inspection() {
        let mut project = Project::default();
        let router = add(&mut project, Profile::Router);
        let switch = add(&mut project, Profile::Switch);
        let mut cli = Session::default();
        for line in [
            "enable",
            "configure terminal",
            "ip inspect name Inside tcp",
            "ip inspect name Inside icmp",
            "interface G0/0",
            "ip inspect Inside in",
            "exit",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        assert_eq!(
            cli.complete(&project, router, "no ip inspect name Ins")
                .as_deref(),
            Some("no ip inspect name Inside ")
        );
        let before = project.clone();
        assert!(
            cli.execute(&mut project, router, "no ip inspect name Inside")
                .is_err()
        );
        assert_eq!(project, before);
        cli.execute(&mut project, router, "no ip inspect name Inside icmp")
            .unwrap();
        assert!(
            cli.execute(&mut project, router, "no ip inspect name Inside tcp")
                .is_err()
        );
        assert_eq!(
            project.inspection(router, false).unwrap().policy("Inside"),
            Some(Protocols {
                icmp: false,
                tcp: true
            })
        );
        for line in [
            "interface G0/0",
            "no ip inspect Inside in",
            "exit",
            "no ip inspect name Inside",
        ] {
            cli.execute(&mut project, router, line).unwrap();
        }
        assert!(project.inspection(router, false).is_none());
        let mut cli = Session::default();
        cli.execute(&mut project, switch, "enable").unwrap();
        cli.execute(&mut project, switch, "configure terminal")
            .unwrap();
        assert!(
            cli.execute(&mut project, switch, "ip inspect name Inside tcp")
                .is_err()
        );
    }
}
