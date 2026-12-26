use super::{Locale, Text, Workspace, format_ipv4, link_state_label, parse_ipv4};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, Medium, NodeId, Profile, Project,
    subinterface::{Config, Id, Interface, MAX_SUBINTERFACES},
    vlan,
};

#[derive(Default)]
pub(super) struct Draft {
    pub(super) open: bool,
    base: Config,
    candidate: Config,
    // Invalid raw input stays here and never leaks into the project or list.
    form: Option<Form>,
    rejected: bool,
}

struct Form {
    previous: Option<Id>,
    parent: u16,
    vlan: String,
    ipv4: String,
    error: Option<Text>,
}

fn running(project: &Project, node: NodeId) -> Config {
    project
        .subinterfaces(node, false)
        .cloned()
        .unwrap_or_default()
}

impl Draft {
    fn reset(&mut self, current: Config) {
        self.base = current.clone();
        self.candidate = current;
        self.form = None;
        self.rejected = false;
    }

    fn dirty(&self) -> bool {
        self.base != self.candidate
    }

    fn available(&self, workspace: &Workspace, node: NodeId) -> bool {
        workspace.topology.powered(node) == Some(true)
            && workspace
                .topology
                .node(node)
                .is_some_and(|n| n.profile == Profile::Router)
            && running(&workspace.topology, node) == self.base
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> bool {
        if self.form.is_some() || !self.dirty() || !self.available(workspace, node) {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_subinterfaces(node, self.candidate.clone())
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.base = self.candidate.clone();
        self.rejected = false;
        true
    }

    fn stage(&self, workspace: &Workspace, node: NodeId, form: &Form) -> Result<Config, Text> {
        if !self.available(workspace, node) {
            return Err(Text::AggStale);
        }
        let vlan = form
            .vlan
            .trim()
            .parse::<u16>()
            .ok()
            .and_then(vlan::Id::new)
            .ok_or(Text::SubifInvalidVlan)?;
        let ipv4 = parse_ipv4(&form.ipv4)
            .ok()
            .flatten()
            .ok_or(Text::SubifInvalidIp)?;
        let id = Id {
            parent: form.parent,
            vlan,
        };
        let row = Interface { id, ipv4 };
        if row.network().is_none() {
            return Err(Text::SubifInvalidIp);
        }
        let mut next = self.candidate.clone();
        if let Some(previous) = form.previous {
            next.remove(previous);
        }
        if next.get(id).is_some() {
            return Err(Text::SubifDuplicate);
        }
        next.set(row).map_err(|_| Text::SubifConflict)?;
        let mut proposed = netlab_device_cli::console::Draft::preview(&workspace.topology);
        proposed
            .cli_set_running_subinterfaces(node, next.clone())
            .map_err(|_| Text::SubifConflict)?;
        Ok(next)
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |key| locale.get(key);
        let current = running(&workspace.topology, node);
        if !self.dirty() && self.form.is_none() && self.base != current {
            self.reset(current.clone());
        }
        let stale = self.base != current;
        let powered = workspace.topology.powered(node) == Some(true);
        let enabled = powered && !stale;
        let Some(ports) = workspace
            .topology
            .node(node)
            .filter(|n| n.profile == Profile::Router)
            .map(|d| d.ports())
        else {
            return;
        };
        let copper = || {
            ports
                .iter()
                .filter(|(_, port)| port.medium == Medium::Copper)
        };
        let describe = |entry: Interface| {
            let name = ports.get(entry.id.parent).map_or("—", |port| port.name);
            format!(
                "{name}.{}  ·  {}",
                u16::from(entry.id.vlan),
                format_ipv4(Some(entry.ipv4))
            )
        };

        ui.push_id(("vlan-gateways", node.get()), |ui| {
            ui.weak(tr(Text::SubifHint));
            ui.add_space(6.0);
            ui.strong(tr(if self.dirty() {
                Text::SubifDraft
            } else {
                Text::VlanCurrent
            }));
            if !powered {
                ui.label(tr(Text::DiscoveryDeviceOff));
            }
            if stale {
                ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
            }
            if self.candidate.is_empty() {
                ui.label(tr(Text::SubifEmpty));
            }
            let mut action = None;
            let controls = enabled && self.form.is_none();
            for entry in self.candidate.interfaces().iter().copied() {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(describe(entry));
                    if let Some(state) = workspace.topology.link_state(Endpoint {
                        node,
                        port: entry.id.parent,
                    }) {
                        ui.weak(tr(link_state_label(state)));
                    }
                    if ui
                        .add_enabled(controls, egui::Button::new(tr(Text::SubifEdit)))
                        .clicked()
                    {
                        action = Some((entry, true));
                    }
                    if ui
                        .add_enabled(controls, egui::Button::new(tr(Text::SubifRemove)))
                        .clicked()
                    {
                        action = Some((entry, false));
                    }
                });
            }
            if let Some((entry, edit)) = action {
                if edit {
                    self.form = Some(Form {
                        previous: Some(entry.id),
                        parent: entry.id.parent,
                        vlan: u16::from(entry.id.vlan).to_string(),
                        ipv4: format_ipv4(Some(entry.ipv4)),
                        error: None,
                    });
                } else {
                    self.candidate.remove(entry.id);
                    self.rejected = false;
                }
            }
            if let Some((parent, _)) = copper().next()
                && ui
                    .add_enabled(
                        controls && self.candidate.interfaces().len() < MAX_SUBINTERFACES,
                        egui::Button::new(tr(Text::SubifAdd)),
                    )
                    .clicked()
            {
                self.form = Some(Form {
                    previous: None,
                    parent,
                    vlan: String::new(),
                    ipv4: String::new(),
                    error: None,
                });
            }
            if let Some(mut form) = self.form.take() {
                let mut save = false;
                let mut cancel = false;
                ui.group(|ui| {
                    ui.add_enabled_ui(enabled, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(tr(Text::VlanPort));
                            egui::ComboBox::from_id_salt("gateway-parent")
                                .selected_text(ports.get(form.parent).map_or("—", |p| p.name))
                                .show_ui(ui, |ui| {
                                    for (port, desc) in copper() {
                                        if ui
                                            .selectable_value(&mut form.parent, port, desc.name)
                                            .changed()
                                        {
                                            form.error = None;
                                        }
                                    }
                                });
                        });
                        egui::Grid::new("gateway-inputs")
                            .num_columns(1)
                            .show(ui, |ui| {
                                ui.label(tr(Text::VlanId));
                                ui.end_row();
                                if ui
                                    .add(
                                        egui::TextEdit::singleline(&mut form.vlan)
                                            .char_limit(4)
                                            .desired_width(80.0),
                                    )
                                    .changed()
                                {
                                    form.error = None;
                                }
                                ui.end_row();
                                ui.label(tr(Text::SubifIp));
                                ui.end_row();
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut form.ipv4)
                                        .char_limit(32)
                                        .hint_text("192.0.2.1/24")
                                        .desired_width(154.0),
                                );
                                if response.changed() {
                                    form.error = None;
                                }
                                if response.lost_focus() {
                                    crate::autofill_ipv4_prefix(&mut form.ipv4);
                                }
                                ui.end_row();
                            });
                        save = ui.button(tr(Text::SubifStage)).clicked();
                    });
                    cancel = ui.button(tr(Text::SubifCancel)).clicked();
                    if save {
                        match self.stage(workspace, node, &form) {
                            Ok(next) => {
                                self.candidate = next;
                                self.rejected = false;
                                cancel = true;
                            }
                            Err(error) => form.error = Some(error),
                        }
                    }
                    if let Some(error) = form.error {
                        ui.colored_label(ui.visuals().error_fg_color, tr(error));
                    }
                });
                if !cancel {
                    self.form = Some(form);
                }
            }
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        enabled && self.dirty() && self.form.is_none(),
                        egui::Button::new(tr(Text::ConfigApply)),
                    )
                    .clicked()
                {
                    self.rejected = !self.apply(workspace, node);
                }
                if ui
                    .add_enabled(
                        stale || self.dirty() || self.form.is_some(),
                        egui::Button::new(tr(Text::AggDiscard)),
                    )
                    .clicked()
                {
                    self.reset(current);
                }
            });
            if self.rejected {
                ui.colored_label(ui.visuals().error_fg_color, tr(Text::SubifConflict));
            }
            ui.separator();
            ui.collapsing(tr(Text::TreeStartup), |ui| {
                if let Some(config) = workspace.topology.subinterfaces(node, true) {
                    for entry in config.interfaces().iter().copied() {
                        ui.monospace(describe(entry));
                    }
                } else {
                    ui.weak(tr(Text::SubifEmpty));
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_device_cli::Session;
    use netlab_topology::{EquipmentModel, HostIpv4};
    use std::net::Ipv4Addr;

    fn form(vid: &str, ipv4: &str) -> Form {
        Form {
            previous: None,
            parent: 0,
            vlan: vid.into(),
            ipv4: ipv4.into(),
            error: None,
        }
    }

    #[test]
    fn editor_applies_one_undo_unit_and_matches_the_virtual_console() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Router4331));
        let node = ws.selected.unwrap();
        let mut draft = Draft::default();
        assert!(matches!(
            draft.stage(&ws, node, &form("0", "192.0.2.1/24")),
            Err(Text::SubifInvalidVlan)
        ));
        assert!(matches!(
            draft.stage(&ws, node, &form("10", "192.0.2.255/24")),
            Err(Text::SubifInvalidIp)
        ));
        draft.candidate = draft
            .stage(&ws, node, &form("10", "192.0.2.1/24"))
            .ok()
            .unwrap();
        assert!(matches!(
            draft.stage(&ws, node, &form("10", "198.51.100.1/24")),
            Err(Text::SubifDuplicate)
        ));
        assert!(matches!(
            draft.stage(&ws, node, &form("20", "192.0.2.2/24")),
            Err(Text::SubifConflict)
        ));
        assert!(ws.topology.subinterfaces(node, false).is_none());
        let undo = ws.undo.len();
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), undo + 1);
        assert!(ws.topology.subinterfaces(node, true).is_none());
        let report = Session::default()
            .execute(&mut ws.topology, node, "show interfaces")
            .unwrap()
            .output;
        assert!(report.contains("GigabitEthernet0/0/0.10 dot1Q IPv4 192.0.2.1/24"));
        let id = draft.candidate.interfaces()[0].id;
        let mut update = form("15", "198.51.100.1/24");
        update.previous = Some(id);
        draft.candidate = draft.stage(&ws, node, &update).ok().unwrap();
        assert!(draft.candidate.get(id).is_none());
        assert_eq!(draft.candidate.interfaces().len(), 1);
        assert!(ws.history(false));
        // Preserve the draft, but do not apply on top of unseen external changes.
        assert!(!draft.apply(&mut ws, node));
        assert!(ws.topology.subinterfaces(node, false).is_none());
        assert!(ws.history(true));
        assert!(draft.apply(&mut ws, node));
        assert!(running(&ws.topology, node).get(id).is_none());
    }

    #[test]
    fn form_renders_narrow_in_both_languages_and_does_not_mutate_configuration() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Router4331));
        let node = ws.selected.unwrap();
        let mut draft = Draft {
            form: Some(form("10", "192.0.2.1/24")),
            ..Draft::default()
        };
        let original = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(300.0, 360.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .show(ui, |ui| draft.show(ui, &mut ws, node, locale));
                });
            });
            assert!(!output.shapes.is_empty());
            assert_eq!(ws.topology, original);
        }
        let form = draft.form.take().unwrap();
        draft.candidate = draft.stage(&ws, node, &form).ok().unwrap();
        ws.topology.set_power(node, false).unwrap();
        assert!(!draft.apply(&mut ws, node));
        ws.topology.set_power(node, true).unwrap();
        let port = Endpoint { node, port: 0 };
        ws.topology
            .set_running_interface_ipv4(
                port,
                Some(HostIpv4::new(Ipv4Addr::new(192, 0, 2, 5), 24).unwrap()),
            )
            .unwrap();
        assert!(!draft.apply(&mut ws, node));
        assert!(ws.topology.subinterfaces(node, false).is_none());
    }
}
