use super::{Locale, Text, Workspace};
use eframe::egui;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::EchoSession;
use netlab_topology::{
    Endpoint, Medium, NodeId,
    port_security::{Config, MAX_ADDRESSES, Port, Violation},
    vlan,
};

#[derive(Default)]
pub(super) struct Draft {
    pub(super) open: bool,
    base: Config,
    next: Config,
    selected: Option<u16>,
    input: String,
    bad_address: bool,
    failed: bool,
}

impl Draft {
    fn reset(&mut self, current: Config) {
        self.base = current.clone();
        self.next = current;
        self.input.clear();
        self.bad_address = false;
        self.failed = false;
    }

    fn apply(&mut self, ws: &mut Workspace, node: NodeId) -> bool {
        if ws.topology.powered(node) != Some(true)
            || ws
                .topology
                .port_security(node, false)
                .cloned()
                .unwrap_or_default()
                != self.base
        {
            return false;
        }
        let previous = ws.topology.clone();
        if ws
            .gui_console()
            .cli_set_running_port_security(node, self.next.clone())
            .is_err()
        {
            return false;
        }
        ws.record_if_changed(previous);
        self.base = self.next.clone();
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
        probe: Option<&mut EchoSession>,
    ) {
        let tr = |key| locale.get(key);
        let mode_name = |mode| {
            tr(match mode {
                Violation::Protect => Text::PortSecProtect,
                Violation::Restrict => Text::PortSecRestrict,
                Violation::Shutdown => Text::PortSecShutdown,
            })
        };
        let current = ws
            .topology
            .port_security(node, false)
            .cloned()
            .unwrap_or_default();
        if self.base == self.next && current != self.base {
            self.reset(current.clone());
        }
        let stale = self.base != current;
        let powered = ws.topology.powered(node) == Some(true);
        let Some(ports) = ws.topology.node(node).map(|d| d.ports()) else {
            return;
        };
        let selectable: Vec<_> = ports
            .iter()
            .filter(|(port, desc)| {
                desc.medium == Medium::Copper
                    && (self.next.port(*port).is_some()
                        || (ws.topology.switch_vlan(node, false).is_none_or(|cfg| {
                            matches!(cfg.port(*port), vlan::Port::Access { .. })
                        }) && ws
                            .topology
                            .aggregation(node, false)
                            .is_none_or(|cfg| cfg.member(*port).is_none())))
            })
            .collect();

        ui.weak(tr(Text::PortSecOnlyAccess));
        if stale {
            ui.colored_label(ui.visuals().warn_fg_color, tr(Text::PortSecStale));
        }
        if !powered {
            ui.weak(tr(Text::PortSecOff));
        }
        if self
            .selected
            .is_none_or(|id| !selectable.iter().any(|(port, _)| *port == id))
        {
            self.selected = selectable.first().map(|(port, _)| *port);
            self.bad_address = false;
            self.input.clear();
        }
        let Some(id) = self.selected else {
            ui.label(tr(Text::PortSecNoPort));
            if stale && ui.button(tr(Text::AggDiscard)).clicked() {
                self.reset(current);
            }
            return;
        };
        let caption = ports.get(id).map_or("—", |port| port.name);
        egui::ComboBox::from_id_salt(("security-port", node.get()))
            .selected_text(caption)
            .show_ui(ui, |ui| {
                for (port, desc) in selectable {
                    if ui
                        .selectable_value(&mut self.selected, Some(port), desc.name)
                        .changed()
                    {
                        self.bad_address = false;
                        self.input.clear();
                    }
                }
            });
        let id = self.selected.unwrap_or(id);
        if let Some(policy) = ws
            .topology
            .port_security(node, true)
            .and_then(|cfg| cfg.port(id))
        {
            ui.weak(format!(
                "{}: {} · {} · {} {}",
                tr(Text::TreeStartup),
                mode_name(policy.violation()),
                policy.maximum(),
                policy.addresses().len(),
                tr(Text::PortSecFixed),
            ));
        } else {
            ui.weak(format!(
                "{}: {}",
                tr(Text::TreeStartup),
                tr(Text::DiscoveryOff)
            ));
        }

        ui.add_enabled_ui(powered && !stale, |ui| {
            let previous = self.next.port(id).cloned();
            let mut active = previous.is_some();
            ui.checkbox(&mut active, tr(Text::PortSecEnable));
            if !active {
                self.next.set_port(id, None);
                return;
            }
            let mut max = previous.as_ref().map_or(1, Port::maximum);
            let mut mode = previous
                .as_ref()
                .map_or(Violation::Shutdown, Port::violation);
            let mut addresses = previous
                .as_ref()
                .map_or_else(Vec::new, |p| p.addresses().iter().copied().collect());
            ui.horizontal_wrapped(|ui| {
                ui.label(tr(Text::PortSecMaximum));
                ui.add(
                    egui::DragValue::new(&mut max)
                        .range((addresses.len().max(1) as u8)..=MAX_ADDRESSES),
                );
            });
            egui::ComboBox::from_id_salt(("security-mode", node.get()))
                .selected_text(mode_name(mode))
                .show_ui(ui, |ui| {
                    for mode_value in [Violation::Protect, Violation::Restrict, Violation::Shutdown]
                    {
                        ui.selectable_value(&mut mode, mode_value, mode_name(mode_value));
                    }
                });
            ui.strong(tr(Text::PortSecFixed));
            addresses.retain(|a| {
                !ui.horizontal_wrapped(|ui| {
                    ui.monospace(mac_text(*a));
                    ui.button(tr(Text::PortSecRemove)).clicked()
                })
                .inner
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.input)
                            .desired_width(135.0)
                            .char_limit(24)
                            .hint_text("0200.0000.0001"),
                    )
                    .changed()
                {
                    self.bad_address = false;
                }
                if ui
                    .add_enabled(
                        addresses.len() < usize::from(max),
                        egui::Button::new(tr(Text::PortSecAdd)),
                    )
                    .clicked()
                {
                    match parse_address(self.input.trim()) {
                        Some(a) if !addresses.contains(&a) => {
                            addresses.push(a);
                            self.input.clear();
                            self.bad_address = false;
                        }
                        _ => self.bad_address = true,
                    }
                }
            });
            if self.bad_address {
                ui.colored_label(ui.visuals().error_fg_color, tr(Text::PortSecInvalid));
            }
            if let Ok(policy) = Port::new(max, mode, addresses) {
                self.next.set_port(id, Some(policy));
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    powered && !stale && self.next != self.base,
                    egui::Button::new(tr(Text::PortSecApply)),
                )
                .clicked()
            {
                self.failed = !self.apply(ws, node);
            }
            if ui
                .add_enabled(
                    stale || self.next != self.base,
                    egui::Button::new(tr(Text::AggDiscard)),
                )
                .clicked()
            {
                self.reset(current);
            }
        });
        if self.failed {
            ui.colored_label(ui.visuals().error_fg_color, tr(Text::PortSecFailed));
        }

        ui.separator();
        ui.strong(tr(Text::PortSecProbe));
        let end = Endpoint { node, port: id };
        if let Some(probe) = probe.filter(|p| p.matches_project(&ws.topology)) {
            let mut recover = false;
            if let Some(status) = probe.view().port_security.status(end) {
                ui.label(format!(
                    "{}: {}",
                    tr(Text::PortSecViolations),
                    status.violations
                ));
                if status.disabled {
                    ui.strong(tr(Text::PortSecDisabled));
                    recover = ui
                        .add_enabled(
                            probe.is_complete(),
                            egui::Button::new(tr(Text::PortSecRecover)),
                        )
                        .clicked();
                }
                if !status.learned.is_empty() {
                    ui.label(tr(Text::PortSecLearned));
                    for &a in &status.learned {
                        ui.monospace(mac_text(a));
                    }
                }
            } else {
                ui.weak(tr(Text::PortSecUnobserved));
            }
            if recover && probe.recover_access_port(&ws.topology, end) {
                ui.label(tr(Text::PortSecRecovered));
            }
        } else {
            ui.weak(tr(Text::PortSecNoProbe));
        }
    }
}

fn mac_text([a, b, c, d, e, f]: [u8; 6]) -> String {
    format!("{a:02x}{b:02x}.{c:02x}{d:02x}.{e:02x}{f:02x}")
}

fn parse_address(s: &str) -> Option<[u8; 6]> {
    let chunks: Vec<_> = s.split('.').collect();
    let mut result = [0; 6];
    let (pairs, _) = result.as_chunks_mut::<2>();
    if chunks.len() != 3 {
        return None;
    }
    for (chunk, bytes) in chunks.into_iter().zip(pairs) {
        if chunk.len() != 4 || !chunk.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *bytes = u16::from_str_radix(chunk, 16).ok()?.to_be_bytes();
    }
    (result != [0; 6] && result[0] & 1 == 0).then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Change, EquipmentModel, Kind};
    use netlab_topology::HostIpv4;

    #[test]
    fn panel_apply_is_undoable_and_console_sees_policy() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let mut draft = Draft::default();
        let address = parse_address("0200.0000.0001").unwrap();
        assert_eq!(mac_text(address), "0200.0000.0001");
        assert!(parse_address("ffff.ffff.ffff").is_none());
        draft.next.set_port(
            0,
            Some(Port::new(1, Violation::Restrict, vec![address]).unwrap()),
        );
        let count = ws.undo.len();
        assert!(draft.apply(&mut ws, node));
        assert_eq!(ws.undo.len(), count + 1);
        assert!(ws.topology.port_security(node, true).is_none());
        let reply = netlab_device_cli::Session::default()
            .execute(&mut ws.topology, node, "show port-security")
            .unwrap();
        assert!(
            reply
                .output
                .contains("FastEthernet0/1: maximum 1 / restrict / 1 fixed")
        );
        draft.next.set_port(
            0,
            Some(Port::new(2, Violation::Shutdown, vec![address]).unwrap()),
        );
        assert!(ws.history(false));
        assert!(!draft.apply(&mut ws, node));
        assert!(!ws.topology.has_port_security());
        draft.reset(Config::default());
        draft
            .next
            .set_port(0, Some(Port::new(1, Violation::Protect, vec![]).unwrap()));
        ws.topology.set_power(node, false).unwrap();
        assert!(!draft.apply(&mut ws, node));
    }

    #[test]
    fn panel_renders_actual_violation_and_ignores_outdated_probe() {
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let node = ws.selected.unwrap();
        let mut hosts = Vec::new();
        for index in 0..2 {
            assert!(ws.add(Kind::Pc));
            let pc = ws.selected.unwrap();
            let ip = std::net::Ipv4Addr::new(192, 0, 2, 10 + index);
            ws.topology
                .set_running_host_ipv4(pc, Some(HostIpv4::new(ip, 24).unwrap()))
                .unwrap();
            assert!(ws.change(Change::Connect {
                a: Endpoint { node: pc, port: 0 },
                b: Endpoint {
                    node,
                    port: u16::from(index)
                },
                cable: None,
            }));
            hosts.push((pc, ip));
        }
        let mut draft = Draft::default();
        draft.next.set_port(
            0,
            Some(Port::new(1, Violation::Shutdown, vec![[2, 0, 0, 0, 0, 99]]).unwrap()),
        );
        assert!(draft.apply(&mut ws, node));
        let mut probe =
            netlab_packet_core::start_project_echo(&ws.topology, hosts[0].0, hosts[1].1).unwrap();
        while probe.step() {}
        let end = Endpoint { node, port: 0 };
        let status = probe.view().port_security.status(end).unwrap();
        assert_eq!(status.violations, 1);
        assert!(status.disabled);
        let mut render = |ws: &mut Workspace, locale: Locale, probe: &mut EchoSession| {
            let ctx = egui::Context::default();
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_width(290.0);
                    draft.show(ui, ws, node, locale, Some(probe));
                });
            });
        };
        assert!(probe.matches_project(&ws.topology));
        let previous = ws.topology.clone();
        render(&mut ws, Locale::En, &mut probe);
        assert_eq!(ws.topology, previous);
        let mut current = Some(probe);
        let mut cached = None;
        crate::archive_completed_pdu(&mut current, &mut cached);
        assert!(current.is_none() && cached.is_some());
        let mut next =
            netlab_packet_core::start_project_echo(&ws.topology, hosts[0].0, hosts[1].1).unwrap();
        assert!(next.inherit_access_security(cached.as_ref().unwrap()));
        assert!(next.view().port_security.status(end).unwrap().disabled);
        assert!(!next.recover_access_port(&ws.topology, end));
        while next.step() {}
        assert!(next.recover_access_port(&ws.topology, end));
        assert_eq!(next.view().port_security.status(end).unwrap().violations, 1);
        assert!(!next.view().port_security.status(end).unwrap().disabled);
        assert_eq!(ws.topology, previous);
        let mut probe = next;
        assert!(ws.history(false));
        assert!(!probe.matches_project(&ws.topology));
        render(&mut ws, Locale::Ru, &mut probe);
        assert!(!ws.topology.has_port_security());
    }
}
