use super::{Locale, Text, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, Medium, NodeId,
    vlan::{Allowed, Id, Port, SwitchConfig},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Admit {
    #[default]
    All,
    Only,
    Except,
}

pub(super) struct Draft {
    pub(super) open: bool,
    registry_id: u16,
    registry_name: String,
    registry_error: bool,
    port: u16,
    model: Option<Port>,
    trunk: bool,
    membership_id: u16,
    admit: Admit,
    ids: String,
    port_error: bool,
    negotiation: super::dtp_ui::Draft,
    distribution: super::vtp_ui::Draft,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            open: false,
            registry_id: 2,
            registry_name: String::new(),
            registry_error: false,
            port: 0,
            model: None,
            trunk: false,
            membership_id: 1,
            admit: Admit::All,
            ids: String::new(),
            port_error: false,
            negotiation: Default::default(),
            distribution: Default::default(),
        }
    }
}

fn save(workspace: &mut Workspace, switch: NodeId, config: SwitchConfig) -> bool {
    let previous = workspace.topology.clone();
    if workspace
        .gui_console()
        .cli_set_running_switch_vlan(switch, config)
        .is_err()
    {
        return false;
    }
    workspace.record_if_changed(previous);
    true
}

pub(super) fn parse_allowed(admit: Admit, text: &str) -> Option<Allowed> {
    let parse = || {
        if text.trim().is_empty() {
            Some(Default::default())
        } else {
            netlab_device_cli::parse_vlan_list(text.trim())
                .ok()
                .map(|ids| ids.into_iter().collect())
        }
    };
    Some(match admit {
        Admit::All => Allowed::default(),
        Admit::Only => Allowed::Only(parse()?),
        Admit::Except => Allowed::Except(parse()?),
    })
}

impl Draft {
    fn follow(&mut self, port: Port) {
        if self.model.as_ref() == Some(&port) {
            return;
        }
        self.model = Some(port.clone());
        self.port_error = false;
        match port {
            Port::Access { id } => {
                self.trunk = false;
                self.membership_id = id.into();
                self.admit = Admit::All;
                self.ids.clear();
            }
            Port::Trunk { native, allowed } => {
                self.trunk = true;
                self.membership_id = native.into();
                match allowed {
                    Allowed::Only(ids) => {
                        self.admit = Admit::Only;
                        self.ids = netlab_device_cli::vlan_list_text(&ids);
                    }
                    Allowed::Except(ids) => {
                        self.admit = if ids.is_empty() {
                            Admit::All
                        } else {
                            Admit::Except
                        };
                        self.ids = netlab_device_cli::vlan_list_text(&ids);
                    }
                }
            }
        }
    }

    fn port_setting(&self) -> Option<Port> {
        let id = Id::new(self.membership_id)?;
        if !self.trunk {
            return Some(Port::Access { id });
        }
        let allowed = parse_allowed(self.admit, &self.ids)?;
        Some(Port::Trunk {
            native: id,
            allowed,
        })
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        switch: NodeId,
        locale: Locale,
    ) {
        let Some(node) = workspace.topology.node(switch) else {
            return;
        };
        let ports = node.ports();
        let tr = |key| locale.get(key);
        let mut current = workspace
            .topology
            .switch_vlan(switch, false)
            .cloned()
            .unwrap_or_default();
        let powered = workspace.topology.powered(switch) == Some(true);
        ui.label(tr(Text::VlanCurrent));
        if !powered {
            ui.label(tr(Text::VlanPoweredOff));
        }
        self.distribution.show(ui, workspace, switch, locale);
        ui.add_enabled_ui(powered, |ui| {
            ui.collapsing(tr(Text::VtpLocal), |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("vlan-directory")
                    .max_height(112.0)
                    .show(ui, |ui| {
                        for (id, name) in current.registry().entries() {
                            let value = u16::from(id);
                            if ui
                                .selectable_label(
                                    value == self.registry_id,
                                    format!("{value:>4} · {name}"),
                                )
                                .clicked()
                            {
                                self.registry_id = value;
                                self.registry_name = name.into();
                                self.registry_error = false;
                            }
                        }
                    });
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(Text::VlanId));
                    ui.add(egui::DragValue::new(&mut self.registry_id).range(1..=Id::MAX));
                    ui.label(tr(Text::VlanName));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.registry_name)
                            .desired_width(136.0)
                            .char_limit(32),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    let Some(id) = Id::new(self.registry_id) else {
                        return;
                    };
                    if ui.button(tr(Text::VlanSave)).clicked() {
                        let name = self.registry_name.trim();
                        let name = if name.is_empty() {
                            format!("VLAN{:04}", self.registry_id)
                        } else {
                            name.into()
                        };
                        let mut next = current.clone();
                        self.registry_error = next.registry_mut().configure(id, name).is_err()
                            || !save(workspace, switch, next.clone());
                        if !self.registry_error {
                            current = next;
                        }
                    }
                    if ui
                        .add_enabled(
                            id != Id::DEFAULT && current.registry().contains(id),
                            egui::Button::new(tr(Text::VlanDelete)),
                        )
                        .clicked()
                    {
                        let mut next = current.clone();
                        self.registry_error = next.registry_mut().remove(id).is_err()
                            || !save(workspace, switch, next.clone());
                        if !self.registry_error {
                            current = next;
                        }
                    }
                });
                if self.registry_error {
                    ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
                }
            });
            ui.separator();
            let port_name = |port: u16| ports.get(port).map_or("", |entry| entry.name);
            if ports
                .get(self.port)
                .is_none_or(|p| p.medium != Medium::Copper)
            {
                self.port = ports
                    .iter()
                    .find_map(|(id, p)| (p.medium == Medium::Copper).then_some(id))
                    .unwrap_or_default();
                self.model = None;
            }
            let previous_port = self.port;
            ui.horizontal_wrapped(|ui| {
                ui.label(tr(Text::VlanPort));
                egui::ComboBox::from_id_salt("vlan-copper-port")
                    .selected_text(port_name(self.port))
                    .show_ui(ui, |ui| {
                        for (port, descriptor) in ports.iter() {
                            if descriptor.medium == Medium::Copper {
                                ui.selectable_value(&mut self.port, port, port_name(port));
                            }
                        }
                    });
            });
            if previous_port != self.port {
                self.model = None;
            }
            self.follow(current.port(self.port));
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.trunk, false, tr(Text::VlanAccess));
                ui.selectable_value(&mut self.trunk, true, tr(Text::VlanTrunk));
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(tr(if self.trunk {
                    Text::VlanNative
                } else {
                    Text::VlanAccessId
                }));
                ui.add(egui::DragValue::new(&mut self.membership_id).range(1..=Id::MAX));
            });
            if Id::new(self.membership_id).is_some_and(|id| !current.registry().contains(id)) {
                ui.label(tr(Text::VlanInactive));
            }
            if self.trunk {
                ui.horizontal_wrapped(|ui| {
                    ui.label(tr(Text::VlanAllowed));
                    for (mode, key) in [
                        (Admit::All, Text::VlanAll),
                        (Admit::Only, Text::VlanOnly),
                        (Admit::Except, Text::VlanExcept),
                    ] {
                        ui.selectable_value(&mut self.admit, mode, tr(key));
                    }
                });
                if self.admit != Admit::All {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ids)
                            .hint_text(tr(Text::VlanListHint))
                            .char_limit(512),
                    );
                }
                let port = Endpoint {
                    node: switch,
                    port: self.port,
                };
                let peer = workspace.topology.links().find_map(|(_, l)| {
                    if l.ends[0] == port {
                        Some(l.ends[1])
                    } else if l.ends[1] == port {
                        Some(l.ends[0])
                    } else {
                        None
                    }
                });
                if let Some(peer) = peer
                    && let Some(config) = workspace.topology.switch_vlan(peer.node, false)
                    && let Port::Trunk { native, .. } = config.port(peer.port)
                    && u16::from(native) != self.membership_id
                {
                    ui.label(tr(Text::VlanMismatch));
                }
            }
            if ui.button(tr(Text::ConfigApply)).clicked() {
                self.port_error = !self.port_setting().is_some_and(|setting| {
                    let mut next = current.clone();
                    next.set_port(self.port, setting);
                    save(workspace, switch, next)
                });
            }
            if self.port_error {
                ui.colored_label(ui.visuals().error_fg_color, tr(Text::ConfigInvalid));
            }
        });
        if ports
            .get(self.port)
            .is_some_and(|port| port.medium == Medium::Copper)
        {
            self.negotiation.show(
                ui,
                workspace,
                Endpoint {
                    node: switch,
                    port: self.port,
                },
                locale,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn vlan_panel_edits_share_cli_and_workspace_undo() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Switch));
        let id = workspace.selected.unwrap();
        let mut draft = Draft {
            trunk: true,
            membership_id: 2,
            admit: Admit::Only,
            ids: "2,3-4".into(),
            ..Default::default()
        };
        let mut config = SwitchConfig::default();
        config
            .registry_mut()
            .configure(Id::new(2).unwrap(), "two".into())
            .unwrap();
        config.set_port(0, draft.port_setting().unwrap());
        assert!(save(&mut workspace, id, config.clone()));
        let mut cli = netlab_device_cli::Session::default();
        let output = cli
            .execute(&mut workspace.topology, id, "show interfaces trunk")
            .unwrap()
            .output;
        assert!(output.contains("2-4"));
        draft.ids = "2,5-4".into();
        assert!(draft.port_setting().is_none());
        assert_eq!(workspace.topology.switch_vlan(id, false), Some(&config));
        assert!(workspace.history(false));
        assert!(workspace.topology.switch_vlan(id, false).is_none());
        assert!(workspace.history(true));
        assert_eq!(workspace.topology.switch_vlan(id, false), Some(&config));
    }
}
