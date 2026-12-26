//! Device-window configuration uses the same typed project as the console.
mod controller;
mod dhcp;

use crate::{Endpoint, Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{HostIpv4, LinkState, Profile};
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum Page {
    #[default]
    Interfaces,
    Static,
    Rip,
    Voice,
    Dhcp,
    Wan,
    Advanced,
}

pub(super) fn parse_mask(value: &str) -> Option<u8> {
    let value = value.trim().trim_start_matches('/');
    if let Ok(bits) = value.parse::<u8>() {
        return (bits <= 32).then_some(bits);
    }
    let mask = u32::from(value.parse::<Ipv4Addr>().ok()?);
    let bits = mask.leading_ones();
    (mask == u32::MAX.checked_shl(32 - bits).unwrap_or_default()).then_some(bits as u8)
}

pub(super) fn mask_text(bits: u8) -> String {
    Ipv4Addr::from(
        u32::MAX
            .checked_shl(32 - u32::from(bits))
            .unwrap_or_default(),
    )
    .to_string()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplyError {
    Address,
    Mask,
    Stale,
    Rejected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct InterfaceDraft {
    original: (Option<HostIpv4>, bool),
    address: String,
    mask: String,
    mask_automatic: bool,
    enabled: bool,
    issue: Option<ApplyError>,
}

impl InterfaceDraft {
    fn snapshot(ws: &Workspace, at: Endpoint) -> (Option<HostIpv4>, bool) {
        (
            ws.topology.interface_ipv4(at, false),
            ws.topology.enabled(at, false).unwrap_or_default(),
        )
    }

    fn load(ws: &Workspace, at: Endpoint) -> Self {
        let original = Self::snapshot(ws, at);
        Self {
            original,
            address: original
                .0
                .map_or_else(String::new, |ip| ip.address().to_string()),
            mask: original
                .0
                .map_or_else(String::new, |ip| mask_text(ip.prefix())),
            mask_automatic: false,
            enabled: original.1,
            issue: None,
        }
    }

    fn changed(&self) -> bool {
        self.enabled != self.original.1
            || self.address
                != self
                    .original
                    .0
                    .map_or_else(String::new, |ip| ip.address().to_string())
            || self.mask
                != self
                    .original
                    .0
                    .map_or_else(String::new, |ip| mask_text(ip.prefix()))
    }

    fn parse(&self) -> Result<Option<HostIpv4>, ApplyError> {
        if self.address.trim().is_empty() && self.mask.trim().is_empty() {
            return Ok(None);
        }
        let ip = self
            .address
            .trim()
            .parse()
            .map_err(|_| ApplyError::Address)?;
        let bits = if self.mask.trim().is_empty() {
            crate::classful_prefix(ip)
        } else {
            parse_mask(&self.mask)
        }
        .ok_or(ApplyError::Mask)?;
        HostIpv4::new(ip, bits)
            .map(Some)
            .map_err(|_| ApplyError::Address)
    }

    fn autofill_mask(&mut self) {
        if (self.mask.trim().is_empty() || self.mask_automatic)
            && let Ok(address) = self.address.trim().parse()
            && let Some(prefix) = crate::classful_prefix(address)
        {
            self.mask = mask_text(prefix);
            self.mask_automatic = true;
        }
    }

    fn apply(&mut self, ws: &mut Workspace, at: Endpoint) -> Result<(), ApplyError> {
        if Self::snapshot(ws, at) != self.original {
            return Err(ApplyError::Stale);
        }
        let value = self.parse()?;
        let before = ws.topology.clone();
        let mut next = ws.console_draft();
        next.cli_set_running_interface_ipv4(at, value)
            .map_err(|_| ApplyError::Rejected)?;
        next.cli_set_running_port(at, self.enabled)
            .map_err(|_| ApplyError::Rejected)?;
        ws.commit_console_draft(next);
        ws.record_if_changed(before);
        *self = Self::load(ws, at);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Advanced {
    #[default]
    Protocols,
    Subinterfaces,
    Discovery,
    Files,
}

#[derive(Default)]
pub(super) struct Editor {
    pub page: Page,
    selected_port: Option<u16>,
    ports: BTreeMap<u16, InterfaceDraft>,
    hostname: crate::ConfigDraft,
    routes: crate::route_ui::Draft,
    rip: crate::rip_ui::Draft,
    voice: controller::Editor,
    dhcp: dhcp::Editor,
    relay: crate::dhcp_relay_ui::Draft,
    pub advanced: Advanced,
    ospf: crate::ospf_ui::Draft,
    eigrp: crate::eigrp_ui::Draft,
    hsrp: crate::hsrp_ui::Draft,
    ipv6: crate::ipv6_ui::Draft,
    nat: crate::nat_ui::Draft,
    firewall: crate::firewall_ui::Draft,
    saved: Option<u64>,
}

impl Editor {
    pub(super) fn navigation(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(5)
            .inner_margin(egui::Margin::symmetric(9, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (page, title) in [
                        (Page::Interfaces, tr("Interfaces", "Интерфейсы")),
                        (Page::Static, tr("Static routes", "Статические маршруты")),
                        (Page::Rip, "RIP"),
                        (Page::Voice, tr("Telephony", "Телефония")),
                        (Page::Dhcp, "DHCP"),
                        (Page::Wan, "WAN / Internet"),
                        (Page::Advanced, tr("Advanced", "Дополнительно")),
                    ] {
                        ui.selectable_value(&mut self.page, page, title);
                    }
                });
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(tr("Save to startup", "Сохранить в startup"))
                        .on_hover_text(tr(
                            "Copy all current device configuration to startup.",
                            "Скопировать всю текущую конфигурацию устройства в startup.",
                        ))
                        .clicked()
                    {
                        let before = ws.topology.clone();
                        if ws.gui_console().cli_copy_running_to_startup(node).is_ok() {
                            ws.record_if_changed(before);
                            self.saved = Some(ws.revision);
                        }
                    }
                    if self.saved == Some(ws.revision) {
                        ui.label(tr("Saved", "Сохранено"));
                    }
                    ui.weak(tr(
                        "Changes also appear in CLI.",
                        "Изменения сразу видны в CLI.",
                    ));
                });
            });
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::ScrollArea::vertical()
            .id_salt(("router-config", node.get()))
            .show(ui, |ui| match self.page {
                Page::Interfaces => self.interfaces(ui, ws, node, locale),
                Page::Static => {
                    ui.heading(tr("Static routing", "Статическая маршрутизация"));
                    self.routes.show_expanded(ui, ws, node, locale);
                }
                Page::Rip => {
                    ui.heading(tr("Routing Information Protocol", "Маршрутизация RIP"));
                    self.rip.show_expanded(ui, ws, node, locale);
                }
                Page::Voice => self.voice.show(ui, ws, node, locale),
                Page::Dhcp => {
                    ui.heading(tr("Router DHCP service", "DHCP маршрутизатора"));
                    self.dhcp.show(ui, ws, node, locale);
                    self.relay.show(ui, ws, node, locale);
                }
                Page::Wan => {
                    crate::wan::router_panel(ui, ws, node, locale);
                    ui.separator();
                    self.nat.show(ui, ws, node, locale);
                }
                Page::Advanced => {
                    self.ipv6.show(ui, ws, node, locale);
                    crate::ospf_ui::show(ui, ws, node, locale, &mut self.ospf);
                    crate::eigrp_ui::show(ui, ws, node, locale, &mut self.eigrp);
                    crate::hsrp_ui::show(ui, ws, node, locale, &mut self.hsrp);
                    self.nat.show(ui, ws, node, locale);
                    self.firewall.show(ui, ws, node, locale);
                }
            });
    }

    pub(super) fn show_voice(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        self.voice.show(ui, ws, node, locale);
    }

    pub(super) fn advanced_navigation(&mut self, ui: &mut egui::Ui, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        ui.horizontal_wrapped(|ui| {
            for (page, title) in [
                (
                    Advanced::Protocols,
                    tr("Network protocols", "Протоколы сети"),
                ),
                (
                    Advanced::Subinterfaces,
                    tr("Subinterfaces", "Подинтерфейсы"),
                ),
                (Advanced::Discovery, tr("Discovery", "Обнаружение")),
                (
                    Advanced::Files,
                    tr("Configuration files", "Файлы конфигурации"),
                ),
            ] {
                ui.selectable_value(&mut self.advanced, page, title);
            }
        });
        ui.separator();
    }

    fn interfaces(&mut self, ui: &mut egui::Ui, ws: &mut Workspace, node: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        let Some(router) = ws
            .topology
            .node(node)
            .filter(|node| node.profile == Profile::Router)
        else {
            return;
        };
        let ports: Vec<_> = router
            .ports()
            .iter()
            .filter(|(port, _)| {
                ws.topology
                    .permits_interface_ipv4(Endpoint { node, port: *port })
            })
            .collect();
        self.ports
            .retain(|key, _| ports.iter().any(|(id, _)| id == key));
        ui.heading(tr("Router interfaces", "Интерфейсы маршрутизатора"));
        ui.collapsing(
            tr("General settings / hostname", "Основное / имя устройства"),
            |ui| {
                self.hostname.update(
                    ws.topology
                        .device_hostname(node, false)
                        .unwrap_or_default()
                        .into(),
                );
                if self
                    .hostname
                    .show(ui, locale, crate::Text::DeviceHostname, 63)
                {
                    let previous = ws.topology.clone();
                    let text = self.hostname.input.trim();
                    self.hostname.invalid = ws
                        .gui_console()
                        .cli_set_running_hostname(node, (!text.is_empty()).then(|| text.to_owned()))
                        .is_err();
                    if !self.hostname.invalid {
                        ws.record_if_changed(previous);
                    }
                }
            },
        );
        ui.add_space(5.0);
        let Some(&(first, _)) = ports.first() else {
            ui.weak(tr(
                "No configurable interfaces.",
                "Нет настраиваемых интерфейсов.",
            ));
            return;
        };
        let selected = self
            .selected_port
            .filter(|port| ports.iter().any(|(p, _)| p == port))
            .unwrap_or(first);
        let mut selected_now = selected;
        if ui.available_width() >= 500.0 {
            ui.columns(2, |columns| {
                Self::interface_list(
                    &mut columns[0],
                    ws,
                    node,
                    &ports,
                    &mut selected_now,
                    locale,
                    false,
                );
                self.interface_fields(&mut columns[1], ws, node, selected_now, locale);
            });
        } else {
            Self::interface_list(ui, ws, node, &ports, &mut selected_now, locale, true);
            ui.separator();
            self.interface_fields(ui, ws, node, selected_now, locale);
        }
        self.selected_port = Some(selected_now);
    }

    fn interface_list(
        ui: &mut egui::Ui,
        ws: &Workspace,
        node: NodeId,
        ports: &[(u16, &'static netlab_topology::PortDescriptor)],
        selected_now: &mut u16,
        locale: Locale,
        stacked: bool,
    ) {
        ui.group(|ui| {
            egui::ScrollArea::vertical()
                .id_salt(("router-interface-list", node.get()))
                .max_height(if stacked { 138.0 } else { 300.0 })
                .show(ui, |ui| {
                    for (index, &(port, descriptor)) in ports.iter().enumerate() {
                        if index > 0 {
                            ui.separator();
                        }
                        let at = Endpoint { node, port };
                        let name =
                            netlab_device_cli::device_interface_name(&ws.topology, node, port)
                                .unwrap_or(descriptor.name);
                        let ip = ws.topology.interface_ipv4(at, false).map_or_else(
                            || "—".into(),
                            |ip| format!("{}/{}", ip.address(), ip.prefix()),
                        );
                        let state = ws.topology.link_state(at);
                        let color = if state == Some(LinkState::Up) {
                            egui::Color32::from_rgb(80, 180, 128)
                        } else {
                            ui.visuals().warn_fg_color
                        };
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .selectable_label(
                                    *selected_now == port,
                                    egui::RichText::new(name).strong(),
                                )
                                .clicked()
                            {
                                *selected_now = port;
                            }
                            ui.monospace(ip);
                            ui.colored_label(
                                color,
                                locale.get(state.map_or(
                                    crate::Text::OperDisconnected,
                                    crate::link_state_label,
                                )),
                            );
                        });
                    }
                });
        });
    }

    fn interface_fields(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        selected_now: u16,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let at = Endpoint {
            node,
            port: selected_now,
        };
        let current = InterfaceDraft::snapshot(ws, at);
        let draft = self
            .ports
            .entry(selected_now)
            .or_insert_with(|| InterfaceDraft::load(ws, at));
        if draft.original != current && !draft.changed() {
            *draft = InterfaceDraft::load(ws, at);
        }
        let stale = draft.original != current;
        let name = netlab_device_cli::device_interface_name(&ws.topology, node, selected_now)
            .unwrap_or_default();
        ui.strong(format!("{name} · IPv4"));
        let state = ws.topology.link_state(at);
        ui.label(format!(
            "{}: {}",
            tr("Link", "Линк"),
            locale.get(state.map_or(crate::Text::OperDisconnected, crate::link_state_label))
        ));
        let startup = ws.topology.interface_ipv4(at, true).map_or_else(
            || "—".into(),
            |ip| format!("{}/{}", ip.address(), ip.prefix()),
        );
        ui.weak(format!(
            "Startup: {startup} · {}",
            if ws.topology.enabled(at, true) == Some(true) {
                tr("enabled", "вкл.")
            } else {
                tr("disabled", "выкл.")
            }
        ));
        if stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr(
                    "CLI or another panel has changed this interface. Reload before applying.",
                    "Интерфейс изменён в CLI или другой панели. Обновите форму.",
                ),
            );
        }
        ui.checkbox(
            &mut draft.enabled,
            tr("Port enabled (no shutdown)", "Порт включён (no shutdown)"),
        );
        egui::Grid::new(("router-ipv4-fields", node.get(), selected_now))
            .num_columns(2)
            .spacing([10.0, 8.0])
            .show(ui, |ui| {
                ui.label(tr("IPv4 address", "IPv4-адрес"));
                let response = ui.add(
                    egui::TextEdit::singleline(&mut draft.address)
                        .desired_width(140.0)
                        .char_limit(15)
                        .hint_text("192.168.1.1"),
                );
                if response.changed() {
                    draft.issue = None;
                }
                if response.lost_focus() {
                    draft.autofill_mask();
                }
                ui.end_row();
                ui.label(tr("Subnet mask", "Маска подсети"));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut draft.mask)
                            .desired_width(140.0)
                            .char_limit(15)
                            .hint_text("255.255.255.0"),
                    )
                    .changed()
                {
                    draft.mask_automatic = false;
                    draft.issue = None;
                }
                ui.end_row();
            });
        if let Some(ip) = draft.parse().ok().flatten()
            && let Some(network) =
                netlab_topology::routing::Network::containing(ip.address(), ip.prefix())
        {
            ui.monospace(format!(
                "{}: {}/{}",
                tr("Network", "Сеть"),
                network.address(),
                network.prefix()
            ));
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !stale && draft.changed(),
                    egui::Button::new(tr("Apply changes", "Применить")),
                )
                .clicked()
            {
                draft.issue = draft.apply(ws, at).err();
            }
            if ui.button(tr("Clear IPv4", "Очистить IPv4")).clicked() {
                draft.address.clear();
                draft.mask.clear();
                draft.mask_automatic = false;
                draft.issue = None;
            }
            if ui.button(tr("Reload", "Обновить")).clicked() {
                *draft = InterfaceDraft::load(ws, at);
            }
        });
        if let Some(issue) = draft.issue {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match issue {
                    ApplyError::Address => tr(
                        "Enter a valid host IPv4 address, or leave both fields blank.",
                        "Укажите допустимый IPv4-адрес либо оставьте оба поля пустыми.",
                    ),
                    ApplyError::Mask => tr(
                        "Use a contiguous mask or /0…/32 prefix.",
                        "Укажите непрерывную маску или префикс /0…/32.",
                    ),
                    ApplyError::Stale => tr(
                        "Reload the interface before applying.",
                        "Обновите интерфейс перед применением.",
                    ),
                    ApplyError::Rejected => tr(
                        "Interface configuration rejected. Check routes, NAT and subinterfaces.",
                        "Настройка отклонена. Проверьте маршруты, NAT и подинтерфейсы.",
                    ),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    #[test]
    fn config_pages_render_at_device_window_sizes_without_changing_topology() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let original = ws.topology.clone();
        let mut editor = Editor::default();
        for locale in [Locale::En, Locale::Ru] {
            for size in [egui::vec2(355.0, 500.0), egui::vec2(650.0, 500.0)] {
                for page in [
                    Page::Interfaces,
                    Page::Static,
                    Page::Rip,
                    Page::Voice,
                    Page::Dhcp,
                    Page::Wan,
                ] {
                    editor.page = page;
                    let ctx = egui::Context::default();
                    let output = ctx.run(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                editor.navigation(ui, &mut ws, node, locale);
                                editor.show(ui, &mut ws, node, locale);
                                assert!(
                                    ui.min_rect().right() <= size.x,
                                    "page {page:?}, right {} width {}",
                                    ui.min_rect().right(),
                                    size.x
                                );
                            });
                        },
                    );
                    assert!(!output.shapes.is_empty());
                }
            }
        }
        assert_eq!(ws.topology, original);
    }

    #[test]
    fn classful_interface_mask_autofills_only_when_omitted() {
        let mut ws = Workspace::new();
        assert!(ws.add(crate::Kind::Router));
        let at = Endpoint {
            node: ws.selected.unwrap(),
            port: 0,
        };
        let mut draft = InterfaceDraft::load(&ws, at);
        draft.address = "10.1.2.3".into();
        draft.autofill_mask();
        assert_eq!(draft.mask, "255.0.0.0");
        draft.address = "172.16.0.1".into();
        draft.autofill_mask();
        assert_eq!(draft.mask, "255.255.0.0");
        draft.mask = "255.255.255.224".into();
        draft.mask_automatic = false;
        draft.address = "192.168.0.1".into();
        draft.autofill_mask();
        assert_eq!(draft.parse().unwrap().unwrap().prefix(), 27);
        draft.mask.clear();
        assert_eq!(draft.parse().unwrap().unwrap().prefix(), 24);
        draft.mask = "255.0.255.0".into();
        assert_eq!(draft.parse(), Err(ApplyError::Mask));
    }

    #[test]
    fn ipv4_form_updates_real_cli_and_rejects_stale_or_invalid_mask_atomically() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        let before = ws.topology.clone();
        let mut edit = InterfaceDraft::load(&ws, at);
        edit.address = "10.0.0.1".into();
        edit.mask = "255.0.0.0".into();
        edit.enabled = false;
        edit.apply(&mut ws, at).unwrap();
        // Exercise the same GUI handler and actual visible local terminal tab.
        // Replaying the parser's ordinary history manually produces identical
        // text, prompt transitions and network configuration.
        let mut book = ws.local_console.clone();
        let entries = book.drain(node);
        assert!(
            entries
                .iter()
                .any(|entry| entry.display == "ip address 10.0.0.1 255.0.0.0")
        );
        let mut manual = Workspace::with_topology(before).unwrap();
        let mut typed = crate::DeviceTerminal::default();
        for entry in entries {
            typed.input = entry.remember.unwrap();
            typed.execute(&mut manual, node, Locale::En, None);
        }
        let mut shown = crate::DeviceTerminal::default();
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                shown.local_prompt_ui(ui, &mut ws, node, Locale::En, None);
            });
        });
        assert_eq!(shown.transcript, typed.transcript);
        assert_eq!(ws.topology, manual.topology);
        assert_eq!(shown.session.mode(), typed.session.mode());
        assert_eq!(ws.topology.interface_ipv4(at, false).unwrap().prefix(), 8);
        let mut cli = netlab_device_cli::Session::default();
        cli.execute(&mut ws.topology, node, "enable").unwrap();
        let output = cli
            .execute(&mut ws.topology, node, "show running-config")
            .unwrap()
            .output;
        assert!(output.contains("ip address 10.0.0.1 255.0.0.0"));
        assert!(output.contains("shutdown"));
        edit.mask = "255.0.255.0".into();
        let original = ws.topology.clone();
        assert_eq!(edit.apply(&mut ws, at), Err(ApplyError::Mask));
        assert_eq!(ws.topology, original);
        ws.topology.set_running_port(at, true).unwrap();
        assert_eq!(edit.apply(&mut ws, at), Err(ApplyError::Stale));
        assert_eq!(parse_mask("0.0.0.0"), Some(0));
        assert_eq!(parse_mask("255.255.255.255"), Some(32));
    }
}
