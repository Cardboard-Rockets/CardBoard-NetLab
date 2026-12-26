//! Saved EtherChannel settings for virtual switch copper interfaces.
use super::{Error, ErrorKind, Mode, Op, Reply, Session, Token};
use crate::settings::SettingEditor as _;
use netlab_topology::{
    Medium, NodeId, Project,
    aggregation::{Group, Id, Mode as BundleMode},
};
use std::fmt::Write as _;

const MODES: [(&str, BundleMode); 5] = [
    ("active", BundleMode::LacpActive),
    ("auto", BundleMode::PagpAuto),
    ("desirable", BundleMode::PagpDesirable),
    ("on", BundleMode::On),
    ("passive", BundleMode::LacpPassive),
];

impl Op {
    pub(super) fn is_bundle(self) -> bool {
        matches!(
            self,
            Self::ShowBundles | Self::JoinBundle | Self::LeaveBundle
        )
    }
}

pub(super) fn mode_names() -> impl Iterator<Item = &'static str> {
    MODES.into_iter().map(|(name, _)| name)
}

fn label(mode: BundleMode) -> &'static str {
    match mode {
        BundleMode::LacpActive => "active",
        BundleMode::LacpPassive => "passive",
        BundleMode::PagpDesirable => "desirable",
        BundleMode::PagpAuto => "auto",
        BundleMode::On => "on",
    }
}

pub(super) fn write_member(out: &mut String, group: &Group) {
    let _ = writeln!(
        out,
        " channel-group {} mode {}",
        u8::from(group.id()),
        label(group.mode())
    );
}

impl Session {
    pub(super) fn execute_bundle(
        &self,
        project: &mut Project,
        device: NodeId,
        op: Op,
        args: &[Token<'_>],
        column: usize,
    ) -> Result<Reply, Error> {
        let rejected = Error::new(ErrorKind::ConfigurationRejected, column);
        let ports = project.node(device).ok_or(rejected)?.ports();
        let current = project.aggregation(device, false);
        if op == Op::ShowBundles {
            let mut output =
                String::from("EtherChannel configuration (negotiated state not shown)\n");
            let Some(current) = current else {
                output.push_str("No configured groups.\n");
                return Ok(Reply { output });
            };
            for group in current.groups() {
                let _ = write!(
                    output,
                    "Po{} mode {}:",
                    u8::from(group.id()),
                    label(group.mode())
                );
                for &port in group.members() {
                    let descriptor = ports.get(port).ok_or(rejected)?;
                    let _ = write!(output, " {}", descriptor.name);
                }
                output.push('\n');
            }
            return Ok(Reply { output });
        }

        let Mode::Interface(port) = self.mode else {
            return Err(rejected);
        };
        if !ports.get(port).is_some_and(|p| p.medium == Medium::Copper) {
            return Err(Error::new(ErrorKind::UnsupportedInterface, column));
        }
        let mut next = current.cloned().unwrap_or_default();
        match op {
            Op::JoinBundle => {
                let [number, keyword, requested] = args else {
                    return Err(rejected);
                };
                let group_id = number
                    .text
                    .parse()
                    .ok()
                    .and_then(Id::new)
                    .ok_or(Error::new(ErrorKind::UnexpectedArgument, number.column))?;
                if !keyword.text.eq_ignore_ascii_case("mode") {
                    return Err(Error::new(ErrorKind::UnexpectedArgument, keyword.column));
                }
                let mode = MODES
                    .into_iter()
                    .find_map(|(name, mode)| {
                        requested.text.eq_ignore_ascii_case(name).then_some(mode)
                    })
                    .ok_or(Error::new(ErrorKind::UnexpectedArgument, requested.column))?;
                if next
                    .member(port)
                    .is_some_and(|group| group.id() != group_id)
                {
                    return Err(rejected);
                }
                let mut members = next
                    .group(group_id)
                    .map_or_else(Vec::new, |group| group.members().to_vec());
                if next
                    .group(group_id)
                    .is_some_and(|group| group.mode() != mode)
                    && members.as_slice() != [port]
                {
                    return Err(Error::new(
                        ErrorKind::ConfigurationRejected,
                        requested.column,
                    ));
                }
                if !members.contains(&port) {
                    members.push(port);
                }
                next.set(Group::new(group_id, mode, members).map_err(|_| rejected)?)
                    .map_err(|_| rejected)?;
            }
            Op::LeaveBundle => {
                let Some(group) = next.member(port) else {
                    return Ok(Reply::default());
                };
                let id = group.id();
                let mode = group.mode();
                let members: Vec<_> = group
                    .members()
                    .iter()
                    .copied()
                    .filter(|&p| p != port)
                    .collect();
                if members.is_empty() {
                    next.remove(id);
                } else {
                    next.set(Group::new(id, mode, members).map_err(|_| rejected)?)
                        .map_err(|_| rejected)?;
                }
            }
            _ => return Err(rejected),
        }
        project
            .cli_set_running_aggregation(device, next)
            .map_err(|_| rejected)?;
        Ok(Reply::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{export_config, preflight_config, tests::add};
    use netlab_topology::{Applied, Command, EquipmentModel, Position, Profile};

    fn named_switch(project: &mut Project) -> NodeId {
        let Applied::NodeAdded(node) = project
            .apply(Command::AddModel {
                model: EquipmentModel::Switch2960,
                name: "Study switch".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected virtual switch")
        };
        node
    }

    fn execute(cli: &mut Session, project: &mut Project, node: NodeId, lines: &[&str]) {
        for line in lines {
            cli.execute(project, node, line)
                .unwrap_or_else(|error| panic!("{line}: {error:?}"));
        }
    }

    #[test]
    fn switch_bundle_commands_validate_and_remove_members_without_changing_startup() {
        let mut p = Project::default();
        let switch = named_switch(&mut p);
        let router = add(&mut p, Profile::Router);
        let mut router_cli = Session::default();
        assert!(
            router_cli
                .execute(&mut p, router, "show etherchannel summary")
                .is_err()
        );
        execute(
            &mut router_cli,
            &mut p,
            router,
            &["enable", "configure terminal", "interface G0/0"],
        );
        assert!(
            router_cli
                .execute(&mut p, router, "channel-group 1 mode on")
                .is_err()
        );

        let mut cli = Session::default();
        let empty = cli
            .execute(&mut p, switch, "show etherchannel summary")
            .unwrap()
            .output;
        assert!(
            empty.contains("negotiated state not shown") && empty.contains("No configured groups")
        );
        execute(
            &mut cli,
            &mut p,
            switch,
            &["enable", "configure terminal", "interface Fa0/1"],
        );
        assert_eq!(cli.suggestions(&p, switch, "channel-group "), ["<1..16>"]);
        assert_eq!(cli.suggestions(&p, switch, "channel-group 1 "), ["mode"]);
        assert_eq!(
            cli.suggestions(&p, switch, "channel-group 1 mode "),
            ["active", "auto", "desirable", "on", "passive"]
        );
        for (line, column) in [
            ("channel-group 17 mode on", 15),
            ("channel-group 1 wrong on", 17),
            ("channel-group 1 mode wrong", 22),
        ] {
            let error = cli.execute(&mut p, switch, line).unwrap_err();
            assert_eq!(error.kind, ErrorKind::UnexpectedArgument);
            assert_eq!(error.column, column);
        }
        execute(
            &mut cli,
            &mut p,
            switch,
            &["channel-group 1 mode active", "exit", "interface Fa0/2"],
        );
        let unchanged = p.clone();
        assert!(
            cli.execute(&mut p, switch, "channel-group 1 mode passive")
                .is_err()
        );
        assert_eq!(p, unchanged);
        execute(&mut cli, &mut p, switch, &["channel-group 1 mode active"]);
        let unchanged = p.clone();
        assert!(
            cli.execute(&mut p, switch, "channel-group 2 mode on")
                .is_err()
        );
        assert_eq!(p, unchanged);
        assert!(p.aggregation(switch, true).is_none());
        execute(&mut cli, &mut p, switch, &["end", "write memory"]);
        let saved = p.aggregation(switch, false).unwrap().clone();
        assert_eq!(saved.groups()[0].members(), [0, 1]);
        let text = cli
            .execute(&mut p, switch, "show etherchannel summary")
            .unwrap()
            .output;
        assert!(text.contains("Po1 mode active: FastEthernet0/1 FastEthernet0/2"));
        execute(
            &mut cli,
            &mut p,
            switch,
            &[
                "configure terminal",
                "interface Fa0/2",
                "no channel-group",
                "no channel-group",
                "exit",
                "interface Fa0/1",
                "no channel-group",
                "end",
            ],
        );
        assert!(p.aggregation(switch, false).is_none());
        assert_eq!(p.aggregation(switch, true), Some(&saved));
        execute(&mut cli, &mut p, switch, &["reload"]);
        assert_eq!(p.aggregation(switch, false), Some(&saved));
    }

    #[test]
    fn bundle_config_preview_roundtrips_and_rejects_excess_members() {
        let mut target = Project::default();
        let switch = named_switch(&mut target);
        let legacy = export_config(&target, switch, false).unwrap();
        let mut config = target.clone();
        let mut cli = Session::default();
        execute(
            &mut cli,
            &mut config,
            switch,
            &["enable", "configure terminal"],
        );
        for port in 1..=8 {
            execute(
                &mut cli,
                &mut config,
                switch,
                &[
                    &format!("interface Fa0/{port}"),
                    "channel-group 16 mode desirable",
                    "exit",
                ],
            );
        }
        execute(&mut cli, &mut config, switch, &["interface Fa0/9"]);
        let eight = config.clone();
        assert!(
            cli.execute(&mut config, switch, "channel-group 16 mode desirable")
                .is_err()
        );
        assert_eq!(config, eight);
        let parsed = export_config(&config, switch, false).unwrap();
        assert_eq!(
            parsed.matches(" channel-group 16 mode desirable\n").count(),
            8
        );
        let bad = parsed.replacen("mode desirable", "mode auto", 1);
        assert!(preflight_config(&target, switch, &bad).is_err());
        assert!(target.aggregation(switch, false).is_none());
        let plan = preflight_config(&target, switch, &parsed).unwrap();
        assert_eq!(plan.after(), parsed);
        plan.apply(&mut target).unwrap();
        assert_eq!(
            target.aggregation(switch, false),
            config.aggregation(switch, false)
        );
        target.copy_running_to_startup(switch).unwrap();
        preflight_config(&target, switch, &legacy)
            .unwrap()
            .apply(&mut target)
            .unwrap();
        assert!(target.aggregation(switch, false).is_none());
        assert_eq!(
            target.aggregation(switch, true),
            config.aggregation(switch, false)
        );
    }
}
