use super::{Locale, Text, Workspace, format_ipv4, parse_ipv4};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    EchoSession,
    svi::{InterfaceId, State},
};
use netlab_topology::{
    NodeId, Project,
    svi::{Config, Interface, MAX_INTERFACES},
    vlan,
};

#[derive(Default)]
pub(super) struct Draft {
    pub(super) open: bool,
    base: Config,
    candidate: Config,
    form: Option<Form>,
}

#[derive(Default)]
struct Form {
    previous: Option<vlan::Id>,
    vlan: String,
    address: String,
    enabled: bool,
    error: Option<Text>,
}

fn running(project: &Project, node: NodeId) -> Config {
    project
        .switch_interfaces(node, false)
        .cloned()
        .unwrap_or_default()
}

impl Draft {
    fn reset(&mut self, current: Config) {
        self.base = current.clone();
        self.candidate = current;
        self.form = None;
    }

    fn dirty(&self) -> bool {
        self.candidate != self.base
    }

    fn editable(&self, ws: &Workspace, node: NodeId) -> bool {
        ws.topology.powered(node) == Some(true)
            && ws
                .topology
                .node(node)
                .is_some_and(|node| node.supports_management_svi())
            && running(&ws.topology, node) == self.base
    }

    fn stage(&self, form: &Form) -> Result<Config, Text> {
        let vlan = form
            .vlan
            .trim()
            .parse()
            .ok()
            .and_then(vlan::Id::new)
            .ok_or(Text::SubifInvalidVlan)?;
        let ipv4 = parse_ipv4(&form.address)
            .ok()
            .flatten()
            .ok_or(Text::SubifInvalidIp)?;
        let row = Interface {
            vlan,
            ipv4,
            enabled: form.enabled,
        };
        if row.network().is_none() {
            return Err(Text::SubifInvalidIp);
        }
        let mut next = self.candidate.clone();
        if let Some(previous) = form.previous {
            next.remove(previous);
        }
        if next.get(vlan).is_some() {
            return Err(Text::SviDuplicate);
        }
        next.set(row).map_err(|_| Text::SviConflict)?;
        Ok(next)
    }

    fn apply(&mut self, ws: &mut Workspace, node: NodeId) -> bool {
        if self.form.is_some() || !self.dirty() || !self.editable(ws, node) {
            return false;
        }
        let previous = ws.topology.clone();
        if ws
            .gui_console()
            .cli_set_running_switch_interfaces(node, self.candidate.clone())
            .is_err()
        {
            return false;
        }
        ws.record_if_changed(previous);
        self.base = self.candidate.clone();
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
        probe: Option<&EchoSession>,
    ) {
        let tr = |key| locale.get(key);
        let current = running(&ws.topology, node);
        if !self.dirty() && self.form.is_none() && self.base != current {
            self.reset(current.clone());
        }
        let stale = self.base != current;
        let editable = self.editable(ws, node);
        let describe = |entry: Interface| {
            format!(
                "VLAN {}  ·  {}",
                u16::from(entry.vlan),
                format_ipv4(Some(entry.ipv4))
            )
        };
        let admin = |entry: Interface| {
            tr(if entry.enabled {
                Text::SviEnabled
            } else {
                Text::SviDisabled
            })
        };
        ui.push_id(("switch-vlan-gateways", node.get()), |ui| {
            ui.weak(tr(Text::SviHint));
            ui.strong(tr(if self.dirty() {
                Text::SubifDraft
            } else {
                Text::VlanCurrent
            }));
            if ws.topology.powered(node) != Some(true) {
                ui.label(tr(Text::VlanPoweredOff));
            }
            if stale {
                ui.colored_label(ui.visuals().warn_fg_color, tr(Text::AggStale));
            }
            if self.candidate.is_empty() {
                ui.label(tr(Text::SubifEmpty));
            }
            let can_edit = editable && self.form.is_none();
            let mut action = None;
            let probe = probe.filter(|p| p.matches_project(&ws.topology));
            for entry in self.candidate.interfaces().iter().copied() {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(describe(entry));
                    ui.weak(admin(entry));
                    let state = (current.get(entry.vlan) == Some(entry))
                        .then(|| {
                            probe.and_then(|p| {
                                p.switch_interface_state(InterfaceId {
                                    switch: node,
                                    vlan: entry.vlan,
                                })
                            })
                        })
                        .flatten();
                    ui.weak(tr(match state {
                        Some(State::Up) => Text::SviUp,
                        Some(State::AdministrativelyDown) => Text::SviDisabled,
                        Some(State::DeviceOff) => Text::VlanPoweredOff,
                        Some(State::VlanMissing) => Text::SviMissing,
                        Some(State::NoForwardingMember) => Text::SviNoPort,
                        None => Text::SviUnchecked,
                    }));
                    if ui
                        .add_enabled(can_edit, egui::Button::new(tr(Text::SubifEdit)))
                        .clicked()
                    {
                        action = Some((entry, true));
                    }
                    if ui
                        .add_enabled(can_edit, egui::Button::new(tr(Text::SubifRemove)))
                        .clicked()
                    {
                        action = Some((entry, false));
                    }
                });
            }
            if let Some((entry, edit)) = action {
                if edit {
                    self.form = Some(Form {
                        previous: Some(entry.vlan),
                        vlan: u16::from(entry.vlan).to_string(),
                        address: format_ipv4(Some(entry.ipv4)),
                        enabled: entry.enabled,
                        error: None,
                    });
                } else {
                    self.candidate.remove(entry.vlan);
                }
            }
            if ui
                .add_enabled(
                    can_edit
                        && self.form.is_none()
                        && self.candidate.interfaces().len() < MAX_INTERFACES,
                    egui::Button::new(tr(Text::SubifAdd)),
                )
                .clicked()
            {
                self.form = Some(Form::default());
            }
            if let Some(mut form) = self.form.take() {
                let mut save = false;
                let mut cancel = false;
                ui.group(|ui| {
                    ui.add_enabled_ui(editable, |ui| {
                        ui.label(tr(Text::VlanId));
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
                        ui.label(tr(Text::SubifIp));
                        let response = ui.add(
                            egui::TextEdit::singleline(&mut form.address)
                                .char_limit(32)
                                .hint_text("192.0.2.1/24")
                                .desired_width(154.0),
                        );
                        if response.changed() {
                            form.error = None;
                        }
                        if response.lost_focus() {
                            crate::autofill_ipv4_prefix(&mut form.address);
                        }
                        ui.checkbox(&mut form.enabled, tr(Text::SviEnable));
                        save = ui.button(tr(Text::SubifStage)).clicked();
                    });
                    cancel = ui.button(tr(Text::SubifCancel)).clicked();
                    if save {
                        match self.stage(&form) {
                            Ok(next) => {
                                self.candidate = next;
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
                        editable && self.dirty() && self.form.is_none(),
                        egui::Button::new(tr(Text::ConfigApply)),
                    )
                    .clicked()
                    && !self.apply(ws, node)
                {
                    ui.colored_label(ui.visuals().error_fg_color, tr(Text::SviConflict));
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
            ui.separator();
            ui.collapsing(tr(Text::TreeStartup), |ui| {
                if let Some(config) = ws.topology.switch_interfaces(node, true) {
                    for &entry in config.interfaces() {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(describe(entry));
                            ui.weak(admin(entry));
                        });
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
    use netlab_topology::EquipmentModel;
    use std::io::Cursor;

    fn form(vid: &str, address: &str) -> Form {
        Form {
            vlan: vid.into(),
            address: address.into(),
            ..Default::default()
        }
    }

    #[test]
    fn staged_switch_gateways_apply_together_and_keep_startup_separate() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::GenericL3Switch));
        let node = ws.selected.unwrap();
        let mut draft = Draft::default();
        assert!(matches!(
            draft.stage(&form("4095", "192.0.2.1/24")),
            Err(Text::SubifInvalidVlan)
        ));
        assert!(matches!(
            draft.stage(&form("10", "192.0.2.255/24")),
            Err(Text::SubifInvalidIp)
        ));
        let enabled = Form {
            enabled: true,
            ..form("10", "192.0.2.1/24")
        };
        draft.candidate = draft.stage(&enabled).ok().unwrap();
        assert!(matches!(
            draft.stage(&form("10", "198.51.100.1/24")),
            Err(Text::SviDuplicate)
        ));
        assert!(matches!(
            draft.stage(&form("20", "192.0.2.129/25")),
            Err(Text::SviConflict)
        ));
        draft.candidate = draft.stage(&form("20", "198.51.100.1/24")).ok().unwrap();
        assert!(ws.topology.switch_interfaces(node, false).is_none());
        let before = ws.undo.len();
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), before + 1);
        assert!(ws.history(false));
        assert!(ws.topology.switch_interfaces(node, false).is_none());
        assert!(ws.history(true));
        let mut cli = Session::default();
        let summary = cli
            .execute(&mut ws.topology, node, "show interfaces")
            .unwrap()
            .output;
        assert!(summary.contains("Vlan10 IPv4 192.0.2.1/24 admin up"));
        assert!(summary.contains("Vlan20 IPv4 198.51.100.1/24 admin down"));
        assert!(ws.topology.switch_interfaces(node, true).is_none());
        cli.execute(&mut ws.topology, node, "enable").unwrap();
        cli.execute(&mut ws.topology, node, "write memory").unwrap();

        let vid = vlan::Id::new(10).unwrap();
        let update = Form {
            previous: Some(vid),
            ..form("30", "203.0.113.1/24")
        };
        draft.candidate = draft.stage(&update).ok().unwrap();
        assert!(draft.apply(&mut ws, node));
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        let running = reopened.switch_interfaces(node, false).unwrap();
        assert!(running.get(vid).is_none());
        assert!(!running.get(vlan::Id::new(30).unwrap()).unwrap().enabled);
        assert!(
            reopened
                .switch_interfaces(node, true)
                .unwrap()
                .get(vid)
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn narrow_form_does_not_apply_until_requested_and_blocks_stale_drafts() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::GenericL3Switch));
        let node = ws.selected.unwrap();
        let mut draft = Draft {
            form: Some(form("10", "192.0.2.1/24")),
            ..Default::default()
        };
        let original = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(272.0, 360.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .show(ui, |ui| draft.show(ui, &mut ws, node, locale, None));
                });
            });
            assert!(!output.shapes.is_empty());
            assert_eq!(ws.topology, original);
        }
        let form = draft.form.take().unwrap();
        draft.candidate = draft.stage(&form).ok().unwrap();
        ws.topology.set_power(node, false).unwrap();
        assert!(!draft.apply(&mut ws, node));
        ws.topology.set_power(node, true).unwrap();
        let other = draft
            .stage(&self::form("20", "198.51.100.1/24"))
            .ok()
            .unwrap();
        ws.topology
            .set_running_switch_interfaces(node, other.clone())
            .unwrap();
        assert!(!draft.apply(&mut ws, node));
        assert_eq!(running(&ws.topology, node), other);
        assert!(draft.dirty());
        draft.reset(other);
        assert!(!draft.dirty());
        assert!(ws.add_model(EquipmentModel::Switch2960));
        assert!(!draft.editable(&ws, ws.selected.unwrap()));
    }
}
