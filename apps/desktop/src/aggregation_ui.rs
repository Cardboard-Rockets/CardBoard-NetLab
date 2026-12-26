use super::{Locale, Text, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Medium, NodeId,
    aggregation::{Config, Group, Id, MAX_GROUPS, MAX_MEMBERS, Mode},
};

fn mode_name(mode: Mode, locale: Locale) -> &'static str {
    match mode {
        Mode::On => locale.get(Text::AggStatic),
        Mode::LacpActive => "LACP · active",
        Mode::LacpPassive => "LACP · passive",
        Mode::PagpDesirable => "PAgP · desirable",
        Mode::PagpAuto => "PAgP · auto",
    }
}

pub(super) struct Draft {
    pub(super) open: bool,
    base: Config,
    id: Id,
    mode: Mode,
    members: Vec<u16>,
    pick: Option<u16>,
    rejected: bool,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            open: false,
            base: Config::default(),
            id: Id::try_from(1).expect("group 1 is valid"),
            mode: Mode::LacpActive,
            members: Vec::new(),
            pick: None,
            rejected: false,
        }
    }
}

impl Draft {
    fn load(&mut self, current: Config, id: Id) {
        self.base = current;
        self.id = id;
        self.mode = self.base.group(id).map_or(Mode::LacpActive, Group::mode);
        self.members = self
            .base
            .group(id)
            .map_or_else(Vec::new, |group| group.members().to_vec());
        self.pick = None;
        self.rejected = false;
    }

    fn dirty(&self) -> bool {
        self.base
            .group(self.id)
            .map_or(!self.members.is_empty(), |group| {
                group.mode() != self.mode || group.members() != self.members
            })
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> bool {
        if workspace.topology.powered(node) != Some(true)
            || workspace
                .topology
                .aggregation(node, false)
                .cloned()
                .unwrap_or_default()
                != self.base
        {
            return false;
        }
        let mut next = self.base.clone();
        if self.members.is_empty() {
            next.remove(self.id);
        } else {
            let Ok(group) = Group::new(self.id, self.mode, self.members.clone()) else {
                return false;
            };
            if next.set(group).is_err() {
                return false;
            }
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_aggregation(node, next.clone())
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(next, self.id);
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |key| locale.get(key);
        let current = workspace
            .topology
            .aggregation(node, false)
            .cloned()
            .unwrap_or_default();
        if !self.dirty() && current != self.base {
            let id = current
                .group(self.id)
                .map(Group::id)
                .or_else(|| current.groups().first().map(Group::id))
                .unwrap_or(self.id);
            self.load(current.clone(), id);
        }
        let stale = self.base != current;
        let powered = workspace.topology.powered(node) == Some(true);
        let ports = workspace.topology.node(node).map(|d| d.ports());
        ui.push_id(("etherchannel", node.get()), |ui| {
            ui.label(tr(Text::AggInfo));
            ui.label(format!(
                "{}: {}",
                tr(Text::AggStartup),
                workspace
                    .topology
                    .aggregation(node, true)
                    .map_or(0, |cfg| cfg.groups().len())
            ));
            ui.separator();
            ui.strong(tr(Text::VlanCurrent));
            if !powered {
                ui.label(locale.get(Text::TreePoweredOff));
            }
            if stale {
                ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
            }
            ui.add_enabled_ui(powered && !stale, |ui| {
                let mut id = self.id;
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(Text::AggGroup));
                    ui.add_enabled_ui(!self.dirty(), |ui| {
                        egui::ComboBox::from_id_salt("group")
                            .selected_text(format!("Po{}", u8::from(id)))
                            .show_ui(ui, |ui| {
                                for choice in (1..=MAX_GROUPS).filter_map(Id::new) {
                                    let mark = if self.base.group(choice).is_some() {
                                        " ✓"
                                    } else {
                                        ""
                                    };
                                    ui.selectable_value(
                                        &mut id,
                                        choice,
                                        format!("Po{}{mark}", u8::from(choice)),
                                    );
                                }
                            });
                    });
                    egui::ComboBox::from_id_salt("mode")
                        .selected_text(mode_name(self.mode, locale))
                        .show_ui(ui, |ui| {
                            for mode in [
                                Mode::LacpActive,
                                Mode::LacpPassive,
                                Mode::PagpDesirable,
                                Mode::PagpAuto,
                                Mode::On,
                            ] {
                                ui.selectable_value(&mut self.mode, mode, mode_name(mode, locale));
                            }
                        });
                });
                if id != self.id {
                    self.load(current.clone(), id);
                }
                if let Some(ports) = ports {
                    ui.label(format!(
                        "{} ({}/{MAX_MEMBERS})",
                        tr(Text::AggMembers),
                        self.members.len()
                    ));
                    let mut remove = None;
                    for &port in &self.members {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(ports.get(port).map_or("—", |port| port.name));
                            if ui.small_button(tr(Text::AggRemove)).clicked() {
                                remove = Some(port);
                            }
                        });
                    }
                    if let Some(port) = remove {
                        self.members.retain(|&id| id != port);
                    }
                    let available: Vec<_> = ports
                        .iter()
                        .filter(|(id, port)| {
                            port.medium == Medium::Copper
                                && !self.members.contains(id)
                                && self.base.member(*id).is_none_or(|g| g.id() == self.id)
                        })
                        .collect();
                    if !available.iter().any(|(id, _)| Some(*id) == self.pick) {
                        self.pick = available.first().map(|(id, _)| *id);
                    }
                    ui.add_enabled_ui(
                        self.members.len() < MAX_MEMBERS && self.pick.is_some(),
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                let mut pick = self.pick;
                                egui::ComboBox::from_id_salt("port")
                                    .selected_text(
                                        pick.and_then(|id| ports.get(id))
                                            .map_or(tr(Text::AggUnavailable), |port| port.name),
                                    )
                                    .show_ui(ui, |ui| {
                                        for &(id, port) in &available {
                                            ui.selectable_value(&mut pick, Some(id), port.name);
                                        }
                                    });
                                self.pick = pick;
                                if ui.button(tr(Text::AggAdd)).clicked()
                                    && let Some(id) = self.pick
                                {
                                    self.members.push(id);
                                    self.members.sort_unstable();
                                }
                            });
                        },
                    );
                }
            });
            let deleting = self.members.is_empty() && self.base.group(self.id).is_some();
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        powered && !stale && self.dirty(),
                        egui::Button::new(if deleting {
                            tr(Text::AggDelete)
                        } else {
                            locale.get(Text::ConfigApply)
                        }),
                    )
                    .clicked()
                {
                    self.rejected = !self.apply(workspace, node);
                }
                if ui
                    .add_enabled(
                        self.dirty() || stale,
                        egui::Button::new(tr(Text::AggDiscard)),
                    )
                    .clicked()
                {
                    self.load(current, self.id);
                }
            });
            if self.rejected {
                ui.colored_label(ui.visuals().error_fg_color, locale.get(Text::ConfigInvalid));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EquipmentModel;
    use netlab_device_cli::Session as Cli;
    use std::io::Cursor;

    fn group(members: Vec<u16>, mode: Mode) -> Config {
        let mut cfg = Config::default();
        cfg.set(Group::new(Id::new(1).unwrap(), mode, members).unwrap())
            .unwrap();
        cfg
    }

    fn render(draft: &mut Draft, ws: &mut Workspace, node: NodeId, locale: Locale) {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.set_width(300.0);
                draft.show(ui, ws, node, locale);
            });
        });
    }

    #[test]
    fn membership_edit_writes_running_only_and_reopens_after_undo_redo() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let initial = group(vec![0], Mode::On);
        ws.topology
            .set_running_aggregation(node, initial.clone())
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();
        let mut draft = Draft::default();
        render(&mut draft, &mut ws, node, Locale::En);
        assert_eq!(draft.members, vec![0]);
        draft.mode = Mode::LacpActive;
        draft.members.push(25);
        let before = ws.undo.len();
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), before + 1);
        assert!(!draft.dirty());
        let output = Cli::default()
            .execute(&mut ws.topology, node, "show etherchannel summary")
            .unwrap()
            .output;
        assert!(output.contains("GigabitEthernet0/2"));
        assert!(ws.history(false));
        assert_eq!(ws.topology.aggregation(node, false), Some(&initial));
        assert!(ws.history(true));
        let expected = group(vec![0, 25], Mode::LacpActive);
        let mut bytes =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        bytes.set_position(0);
        let reopened = netlab_project_format::read_from(bytes).unwrap();
        assert_eq!(reopened.project.aggregation(node, false), Some(&expected));
        assert_eq!(reopened.project.aggregation(node, true), Some(&initial));
        draft.members.clear();
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.topology.aggregation(node, false), None);
        assert_eq!(ws.topology.aggregation(node, true), Some(&initial));
    }

    #[test]
    fn external_change_keeps_draft_but_blocks_writes_until_discarded() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let mut draft = Draft {
            members: vec![0],
            ..Draft::default()
        };
        let mut cli = Cli::default();
        for line in [
            "enable",
            "configure terminal",
            "interface FastEthernet0/2",
            "channel-group 1 mode passive",
        ] {
            cli.execute(&mut ws.topology, node, line).unwrap();
        }
        let external = group(vec![1], Mode::LacpPassive);
        assert!(!draft.apply(&mut ws, node));
        render(&mut draft, &mut ws, node, Locale::Ru);
        assert_eq!(draft.members, vec![0]);
        draft.load(external.clone(), draft.id);
        draft.members.push(2);
        ws.topology.set_power(node, false).unwrap();
        assert!(!draft.apply(&mut ws, node));
        render(&mut draft, &mut ws, node, Locale::En);
        assert_eq!(ws.topology.aggregation(node, false), Some(&external));
    }
}
