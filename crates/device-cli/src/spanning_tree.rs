//! Common spanning tree configuration for virtual switches.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, Token, interfaces};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Medium, NodeId, Project,
    spanning_tree::{Config, Mode as TreeMode, PathCost, Priority},
};
use std::fmt::Write as _;

impl Op {
    pub(super) fn is_tree(self) -> bool {
        matches!(
            self,
            Self::ShowTree
                | Self::TreeMode
                | Self::TreeDisable
                | Self::TreePriority
                | Self::TreeDefaultPriority
                | Self::TreeCost
                | Self::TreeDefaultCost
        )
    }
}

fn label(mode: TreeMode) -> &'static str {
    match mode {
        TreeMode::Stp => "stp",
        TreeMode::Rstp => "rstp",
    }
}

pub(super) fn write_tree(out: &mut String, tree: &Config) {
    let _ = writeln!(out, "spanning-tree mode {}", label(tree.mode));
    let _ = writeln!(out, "spanning-tree priority {}", u16::from(tree.priority));
}

impl Session {
    pub(super) fn execute_tree(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<Reply, Error> {
        let rejected = Error::new(ErrorKind::ConfigurationRejected, column);
        let mut current = project.spanning_tree(device, false).cloned();
        if op == Op::ShowTree {
            let Some(tree) = current else {
                return Ok(Reply {
                    output: "Common spanning tree is disabled.\n".into(),
                });
            };
            let mut output =
                String::from("Common spanning tree configuration (no live root or port state)\n");
            write_tree(&mut output, &tree);
            let ports = project.node(device).ok_or(rejected)?.ports();
            for (id, desc) in interfaces(ports).filter(|(_, desc)| desc.medium == Medium::Copper) {
                if let Some(cost) = tree.path_cost(id) {
                    let _ = writeln!(output, "{} cost {}", desc.name, u32::from(cost));
                } else {
                    let _ = writeln!(output, "{} cost auto", desc.name);
                }
            }
            return Ok(Reply { output });
        }
        if op == Op::TreeMode {
            let arg = args[0];
            let mode = if arg.text.eq_ignore_ascii_case("stp") {
                TreeMode::Stp
            } else if arg.text.eq_ignore_ascii_case("rstp") {
                TreeMode::Rstp
            } else {
                return Err(Error::new(ErrorKind::UnexpectedArgument, arg.column));
            };
            current.get_or_insert_with(|| Config::new(mode)).mode = mode;
        } else if op == Op::TreeDisable {
            current = None;
        } else {
            let config = current.as_mut().ok_or(rejected)?;
            match op {
                Op::TreePriority | Op::TreeDefaultPriority => {
                    config.priority = if op == Op::TreeDefaultPriority {
                        Priority::DEFAULT
                    } else {
                        let arg = args[0];
                        arg.text
                            .parse()
                            .ok()
                            .and_then(Priority::new)
                            .ok_or(Error::new(ErrorKind::UnexpectedArgument, arg.column))?
                    };
                }
                Op::TreeCost | Op::TreeDefaultCost => {
                    let Mode::Interface(port) = self.mode else {
                        return Err(rejected);
                    };
                    if !project
                        .node(device)
                        .and_then(|n| n.ports().get(port))
                        .is_some_and(|p| p.medium == Medium::Copper)
                    {
                        return Err(Error::new(ErrorKind::UnsupportedInterface, column));
                    }
                    let cost = if op == Op::TreeDefaultCost {
                        None
                    } else {
                        let arg = args[0];
                        Some(
                            arg.text
                                .parse()
                                .ok()
                                .and_then(PathCost::new)
                                .ok_or(Error::new(ErrorKind::UnexpectedArgument, arg.column))?,
                        )
                    };
                    config.set_path_cost(port, cost);
                }
                _ => return Err(rejected),
            }
        }
        project
            .cli_set_running_spanning_tree(device, current)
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
    fn switch_commands_validate_and_reload_without_changing_startup() {
        let mut project = Project::default();
        let switch = add(&mut project, Profile::Switch);
        let router = add(&mut project, Profile::Router);
        let mut cli = Session::default();
        assert!(
            cli.execute(&mut project, router, "show spanning-tree")
                .is_err()
        );
        assert!(
            cli.execute(&mut project, switch, "show spanning-tree")
                .unwrap()
                .output
                .contains("disabled")
        );
        for command in ["enable", "configure terminal"] {
            cli.execute(&mut project, switch, command).unwrap();
        }
        assert_eq!(
            cli.suggestions(&project, switch, "spanning-tree mode "),
            vec!["rstp", "stp"]
        );
        for command in [
            "spanning-tree mode stp",
            "spanning-tree priority 4096",
            "interface G0/0",
            "spanning-tree cost 15000",
            "exit",
            "spanning-tree mode rstp",
        ] {
            cli.execute(&mut project, switch, command).unwrap();
        }
        let desired = project.spanning_tree(switch, false).unwrap().clone();
        assert_eq!(desired.mode, TreeMode::Rstp);
        assert_eq!(desired.priority, Priority::new(4096).unwrap());
        assert_eq!(desired.path_cost(0), PathCost::new(15000));
        assert_eq!(project.spanning_tree(switch, true), None);
        let baseline = project.clone();
        let invalid = cli
            .execute(&mut project, switch, "spanning-tree priority 4097")
            .unwrap_err();
        assert_eq!(invalid.kind, ErrorKind::UnexpectedArgument);
        assert_eq!(invalid.column, 24);
        assert_eq!(project, baseline);

        for command in [
            "end",
            "write memory",
            "configure terminal",
            "interface G0/0",
        ] {
            cli.execute(&mut project, switch, command).unwrap();
        }
        assert!(
            cli.execute(&mut project, switch, "spanning-tree cost 0")
                .is_err()
        );
        cli.execute(&mut project, switch, "no spanning-tree cost")
            .unwrap();
        cli.execute(&mut project, switch, "exit").unwrap();
        cli.execute(&mut project, switch, "no spanning-tree priority")
            .unwrap();
        let changed = project.spanning_tree(switch, false).unwrap();
        assert_eq!(changed.priority, Priority::DEFAULT);
        assert_eq!(changed.path_cost(0), None);
        cli.execute(&mut project, switch, "no spanning-tree")
            .unwrap();
        assert_eq!(project.spanning_tree(switch, false), None);
        cli.execute(&mut project, switch, "end").unwrap();
        cli.execute(&mut project, switch, "reload").unwrap();
        let view = cli
            .execute(&mut project, switch, "show spanning-tree")
            .unwrap()
            .output;
        assert!(view.contains("no live root or port state"));
        assert!(view.contains("GigabitEthernet0/0 cost 15000"));
        assert_eq!(project.spanning_tree(switch, false), Some(&desired));
        assert_eq!(project.spanning_tree(switch, true), Some(&desired));
    }

    #[test]
    fn text_preview_replaces_tree_only_after_validation_and_keeps_startup() {
        let mut project = Project::default();
        let switch = add(&mut project, Profile::Switch);
        let startup = Config::new(TreeMode::Stp);
        project
            .set_running_spanning_tree(switch, Some(startup.clone()))
            .unwrap();
        project.copy_running_to_startup(switch).unwrap();
        let mut source = project.clone();
        let mut desired = Config::new(TreeMode::Rstp);
        desired.priority = Priority::new(8192).unwrap();
        desired.set_path_cost(0, PathCost::new(35));
        source
            .set_running_spanning_tree(switch, Some(desired.clone()))
            .unwrap();
        let txt = export_config(&source, switch, false).unwrap();
        assert!(txt.contains("spanning-tree mode rstp\nspanning-tree priority 8192"));
        let original = project.clone();
        assert!(
            preflight_config(&project, switch, &txt.replace("cost 35", "cost 300000000")).is_err()
        );
        assert_eq!(project, original);
        let plan = preflight_config(&project, switch, &txt).unwrap();
        assert_eq!(plan.after(), txt);
        plan.apply(&mut project).unwrap();
        assert_eq!(project.spanning_tree(switch, false), Some(&desired));
        source.set_running_spanning_tree(switch, None).unwrap();
        let legacy = export_config(&source, switch, false).unwrap();
        preflight_config(&project, switch, &legacy)
            .unwrap()
            .apply(&mut project)
            .unwrap();
        assert_eq!(project.spanning_tree(switch, false), None);
        assert_eq!(project.spanning_tree(switch, true), Some(&startup));
    }
}
