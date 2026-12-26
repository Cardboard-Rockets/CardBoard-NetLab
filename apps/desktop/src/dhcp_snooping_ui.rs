//! Draft settings for one offline virtual switch.
use crate::{Locale, NodeId, Workspace, egui, port_label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Medium, Profile, Project,
    dhcp_snooping::{self, Config, VlanPolicy},
    vlan::{Id, Port},
};
use std::collections::{BTreeMap, BTreeSet};

type Policies = BTreeMap<Id, Policy>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Policy {
    trusted: BTreeSet<u16>,
    check_arp: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Stale,
    Ports,
    Vlans,
}

fn tr(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if locale == Locale::Ru { ru } else { en }
}

fn eligible(project: &Project, node: NodeId) -> BTreeMap<Id, Vec<(u16, String)>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    let Some(device) = project
        .node(node)
        .filter(|node| node.profile == Profile::Switch)
    else {
        return result;
    };
    let defaults = netlab_topology::vlan::SwitchConfig::default();
    let vlan = project.switch_vlan(node, false).unwrap_or(&defaults);
    let dynamic = project.dtp(node, false);
    let aggregation = project.aggregation(node, false);
    for (port, desc) in device.ports().iter() {
        if desc.medium != Medium::Copper
            || dynamic.is_some_and(|settings| settings.port(port).is_some())
            || aggregation.is_some_and(|settings| settings.member(port).is_some())
        {
            continue;
        }
        if let Port::Access { id } = vlan.port(port)
            && vlan.registry().contains(id)
        {
            result
                .entry(id)
                .or_default()
                .push((port, port_label(device.model.is_some(), port, desc)));
        }
    }
    result
}

#[derive(Default)]
pub(super) struct Draft {
    revision: Option<u64>,
    base: Policies,
    fields: Policies,
    problem: Option<Problem>,
}

impl Draft {
    fn load(&mut self, workspace: &Workspace, node: NodeId) {
        let fields: Policies = workspace
            .topology
            .dhcp_snooping(node, false)
            .into_iter()
            .flat_map(Config::vlans)
            .map(|cfg| {
                (
                    cfg.vlan,
                    Policy {
                        trusted: cfg.trusted.iter().copied().collect(),
                        check_arp: cfg.check_arp,
                    },
                )
            })
            .collect();
        self.revision = Some(workspace.revision);
        self.base = fields.clone();
        self.fields = fields;
        self.problem = None;
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> Result<(), Problem> {
        if self.revision != Some(workspace.revision) {
            return Err(Problem::Stale);
        }
        let candidate = if self.fields.is_empty() {
            None
        } else {
            Some(
                Config::new(
                    self.fields
                        .iter()
                        .map(|(&vlan, cfg)| VlanPolicy {
                            vlan,
                            trusted: cfg.trusted.iter().copied().collect(),
                            check_arp: cfg.check_arp,
                        })
                        .collect(),
                )
                .map_err(|err| match err {
                    dhcp_snooping::Error::Vlans => Problem::Vlans,
                    dhcp_snooping::Error::TrustedPorts => Problem::Ports,
                })?,
            )
        };
        let previous = workspace.topology.clone();
        workspace
            .gui_console()
            .cli_set_running_dhcp_snooping(node, candidate)
            .map_err(|_| Problem::Ports)?;
        workspace.record_if_changed(previous);
        self.load(workspace, node);
        Ok(())
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        if self.revision.is_none()
            || (self.revision != Some(workspace.revision) && self.fields == self.base)
        {
            self.load(workspace, node);
        }
        let t = |en, ru| tr(locale, en, ru);
        egui::CollapsingHeader::new(t("DHCP snooping", "Контроль DHCP"))
            .id_salt(("dhcp-snooping", node.get()))
            .show(ui, |ui| {
                ui.weak(t(
                    "Accept DHCP replies only on the trusted ports you choose for each VLAN.",
                    "Ответы DHCP принимаются только на доверенных портах, выбранных для каждой VLAN."
                ));
                let stale = self.revision != Some(workspace.revision);
                let old = self.fields.clone();
                ui.add_enabled_ui(!stale, |ui| self.form(ui, &workspace.topology, node, locale));
                if old != self.fields { self.problem = None; }
                let dirty = self.fields != self.base;
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(dirty && !stale, egui::Button::new(t("Apply DHCP settings", "Применить настройки DHCP"))).clicked() {
                        self.problem = self.apply(workspace, node).err();
                    }
                    if ui.add_enabled(dirty || stale, egui::Button::new(t("Reload settings", "Загрузить заново"))).clicked() {
                        self.load(workspace, node);
                    }
                });
                if let Some(problem) = if stale { Some(Problem::Stale) } else { self.problem } {
                    ui.colored_label(ui.visuals().error_fg_color, match problem {
                        Problem::Stale => t("The project changed. Reload before applying.", "Проект изменился. Загрузите настройки заново."),
                        Problem::Ports => t("Select 1–8 eligible access ports per VLAN.", "Для каждой VLAN выберите от 1 до 8 подходящих портов доступа."),
                        Problem::Vlans => t("Choose at most 16 VLANs.", "Выберите не более 16 VLAN."),
                    });
                }
                ui.weak(t("Apply updates running settings only. Save startup separately.", "Применение меняет только текущие настройки. Стартовую конфигурацию сохраните отдельно."));
            });
    }

    fn form(&mut self, ui: &mut egui::Ui, project: &Project, node: NodeId, locale: Locale) {
        let t = |en, ru| tr(locale, en, ru);
        let options = eligible(project, node);
        if options.is_empty() && self.fields.is_empty() {
            ui.weak(t(
                "No eligible copper access ports.",
                "Нет подходящих медных портов доступа.",
            ));
            return;
        }
        let mut remove = None;
        for (&vlan, cfg) in &mut self.fields {
            ui.push_id(u16::from(vlan), |ui| {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.strong(format!("VLAN {}", u16::from(vlan)));
                    if ui.small_button(t("Remove VLAN", "Убрать VLAN")).clicked() {
                        remove = Some(vlan);
                    }
                });
                ui.label(t("Trusted ports", "Доверенные порты"));
                ui.horizontal_wrapped(|ui| {
                    for (port, label) in options.get(&vlan).into_iter().flatten() {
                        let mut selected = cfg.trusted.contains(port);
                        let enabled = selected || cfg.trusted.len() < dhcp_snooping::MAX_TRUSTED;
                        if ui
                            .add_enabled(enabled, egui::Checkbox::new(&mut selected, label))
                            .changed()
                        {
                            if selected {
                                cfg.trusted.insert(*port);
                            } else {
                                cfg.trusted.remove(port);
                            }
                        }
                    }
                });
                if cfg.trusted.is_empty() {
                    ui.weak(t(
                        "Choose at least one trusted port.",
                        "Выберите хотя бы один доверенный порт.",
                    ));
                }
                ui.checkbox(
                    &mut cfg.check_arp,
                    t(
                        "Check ARP against observed DHCP leases",
                        "Сверять ARP с подтверждёнными DHCP-арендами",
                    ),
                );
            });
        }
        if let Some(vlan) = remove {
            self.fields.remove(&vlan);
        }
        let mut add = None;
        if self.fields.len() < dhcp_snooping::MAX_VLANS
            && options.keys().any(|id| !self.fields.contains_key(id))
        {
            egui::ComboBox::from_id_salt("add-vlan")
                .selected_text(t("Add VLAN", "Добавить VLAN"))
                .show_ui(ui, |ui| {
                    for vlan in options.keys().filter(|id| !self.fields.contains_key(id)) {
                        ui.selectable_value(
                            &mut add,
                            Some(*vlan),
                            format!("VLAN {}", u16::from(*vlan)),
                        );
                    }
                });
        }
        if let Some(vlan) = add {
            self.fields.entry(vlan).or_default();
        }
    }
}

fn live_rows(
    node: NodeId,
    now: crate::Tick,
    rows: impl Iterator<Item = netlab_packet_core::SwitchDhcpLease>,
) -> impl Iterator<Item = netlab_packet_core::SwitchDhcpLease> {
    rows.filter(move |row| row.client_port.node == node && row.lease.expires > now)
}

fn remaining_seconds(now: crate::Tick, expires: crate::Tick) -> u64 {
    u128::from(expires.0.saturating_sub(now.0))
        .saturating_mul(u128::from(crate::MICROS_PER_TICK))
        .div_ceil(1_000_000) as u64
}

pub(super) fn show_leases(ui: &mut egui::Ui, workspace: &Workspace, node: NodeId, locale: Locale) {
    if workspace.topology.dhcp_snooping(node, false).is_none() {
        return;
    }
    let t = |en, ru| tr(locale, en, ru);
    egui::CollapsingHeader::new(t("Observed DHCP leases", "Подтверждённые DHCP-аренды"))
        .id_salt(("dhcp-bindings", node.get()))
        .show(ui, |ui| {
            let Some((_, runtime)) = workspace
                .dhcp
                .as_ref()
                .filter(|(revision, _)| *revision == workspace.revision)
            else {
                ui.weak(t(
                    "Request a DHCP address from a virtual PC to see its lease.",
                    "Запросите DHCP-адрес на виртуальном ПК, чтобы увидеть аренду.",
                ));
                return;
            };
            let now = runtime.time();
            let mut current = live_rows(node, now, runtime.switch_leases()).peekable();
            if current.peek().is_none() {
                ui.weak(t(
                    "No active leases observed on this switch.",
                    "На этом коммутаторе нет активных подтверждённых аренд.",
                ));
                return;
            }
            ui.weak(t(
                "Leases follow simulation time and are not saved in the project.",
                "Аренды идут по времени симуляции и не сохраняются в проекте.",
            ));
            let name = |endpoint: netlab_topology::Endpoint| {
                workspace
                    .topology
                    .node(endpoint.node)
                    .and_then(|device| {
                        Some(port_label(
                            device.model.is_some(),
                            endpoint.port,
                            device.port(endpoint.port)?,
                        ))
                    })
                    .unwrap_or_else(|| endpoint.port.to_string())
            };
            for row in current {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.strong(row.lease.address.to_string());
                    ui.label(format!("VLAN {}", u16::from(row.vlan)));
                });
                let [a, b, c, d, e, f] = row.client.0;
                ui.monospace(format!("{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}"));
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "{}: {}",
                        t("Client port", "Порт клиента"),
                        name(row.client_port)
                    ));
                    ui.label(format!(
                        "{}: {}",
                        t("Server port", "Порт сервера"),
                        name(row.server_port)
                    ));
                });
                ui.weak(format!(
                    "{}: {} {}",
                    t("Time left", "Осталось"),
                    remaining_seconds(now, row.lease.expires),
                    t("s", "с")
                ));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use netlab_topology::{dtp, vlan::SwitchConfig};
    use std::io::Cursor;

    fn workspace() -> (Workspace, NodeId, Id) {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Switch));
        let id = workspace.selected.unwrap();
        let isolated = Id::new(10).unwrap();
        let mut config = SwitchConfig::default();
        config
            .registry_mut()
            .configure(isolated, "test".into())
            .unwrap();
        config.set_port(0, Port::Access { id: isolated });
        config.set_port(
            1,
            Port::Trunk {
                native: Id::DEFAULT,
                allowed: Default::default(),
            },
        );
        workspace
            .topology
            .set_running_switch_vlan(id, config)
            .unwrap();
        let mut dynamic = dtp::Config::default();
        dynamic.set_port(
            2,
            Some(dtp::Port::Dynamic {
                mode: dtp::Mode::Auto,
                native: Id::DEFAULT,
                allowed: Default::default(),
            }),
        );
        workspace.topology.set_running_dtp(id, dynamic).unwrap();
        (workspace, id, isolated)
    }

    #[test]
    fn lists_only_fixed_copper_access_ports_in_each_vlan() {
        let (ws, id, isolated) = workspace();
        let options = eligible(&ws.topology, id);
        assert_eq!(
            options[&isolated]
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            [0]
        );
        let defaults = &options[&Id::DEFAULT];
        assert!(!defaults.iter().any(|entry| matches!(entry.0, 0..=2)));
        assert!(defaults.iter().any(|entry| entry.0 == 3));
    }

    #[test]
    fn applies_valid_settings_undoes_reloads_and_keeps_separate_startup() {
        let (mut ws, id, isolated) = workspace();
        let mut draft = Draft::default();
        draft.load(&ws, id);
        draft.fields.insert(isolated, Policy::default());
        assert_eq!(draft.apply(&mut ws, id), Err(Problem::Ports));
        draft.fields.get_mut(&isolated).unwrap().trusted.insert(1);
        assert_eq!(draft.apply(&mut ws, id), Err(Problem::Ports));
        assert!(ws.topology.dhcp_snooping(id, false).is_none());

        draft.fields.get_mut(&isolated).unwrap().trusted = [0].into();
        draft.apply(&mut ws, id).unwrap();
        assert!(ws.history(false));
        assert!(ws.topology.dhcp_snooping(id, false).is_none());
        assert_eq!(draft.apply(&mut ws, id), Err(Problem::Stale));
        assert!(ws.history(true));
        ws.topology.copy_running_to_startup(id).unwrap();
        draft.load(&ws, id);
        draft.fields.get_mut(&isolated).unwrap().check_arp = true;
        draft.apply(&mut ws, id).unwrap();

        let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let mut opened = netlab_project_format::read_from(Cursor::new(data))
            .unwrap()
            .project;
        assert!(
            opened
                .dhcp_snooping(id, false)
                .unwrap()
                .vlan(isolated)
                .unwrap()
                .check_arp
        );
        assert!(
            !opened
                .dhcp_snooping(id, true)
                .unwrap()
                .vlan(isolated)
                .unwrap()
                .check_arp
        );
        opened.restore_startup(id).unwrap();
        assert_eq!(
            opened.dhcp_snooping(id, false),
            opened.dhcp_snooping(id, true)
        );
        draft.fields.clear();
        draft.apply(&mut ws, id).unwrap();
        assert!(ws.topology.dhcp_snooping(id, false).is_none());
        assert!(ws.topology.dhcp_snooping(id, true).is_some());
    }

    #[test]
    fn rows_are_scoped_to_one_switch_and_end_at_virtual_expiry() {
        use netlab_packet_core::{
            SwitchDhcpLease,
            dhcp::{ClientId, Lease},
        };
        use netlab_topology::Endpoint;
        use std::net::Ipv4Addr;
        let (mut ws, node, vlan) = workspace();
        assert!(ws.add(Kind::Switch));
        let other = ws.selected.unwrap();
        let now = crate::Tick(20);
        let row = |node, end| SwitchDhcpLease {
            vlan,
            client_port: Endpoint { node, port: 0 },
            server_port: Endpoint { node, port: 1 },
            client: ClientId([2, 0, 0, 0, 0, 1]),
            lease: Lease {
                address: Ipv4Addr::new(192, 0, 2, 20),
                expires: crate::Tick(end),
            },
        };
        assert_eq!(
            live_rows(
                node,
                now,
                [row(node, 21), row(other, 23), row(node, 20)].into_iter()
            )
            .collect::<Vec<_>>(),
            [row(node, 21)]
        );
        assert_eq!(remaining_seconds(now, crate::Tick(21)), 1);
        assert_eq!(remaining_seconds(now, crate::Tick(20)), 0);
    }

    #[test]
    fn narrow_bilingual_panel_does_not_apply_unconfirmed_draft() {
        let (mut ws, id, isolated) = workspace();
        for locale in [Locale::En, Locale::Ru] {
            let mut draft = Draft::default();
            draft.load(&ws, id);
            draft.fields.insert(
                isolated,
                Policy {
                    trusted: [0].into(),
                    check_arp: true,
                },
            );
            let output = egui::Context::default().run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 500.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        draft.form(ui, &ws.topology, id, locale);
                        draft.show(ui, &mut ws, id, locale);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
            assert!(ws.topology.dhcp_snooping(id, false).is_none());
            assert!(draft.fields[&isolated].check_arp);
        }
    }
}
