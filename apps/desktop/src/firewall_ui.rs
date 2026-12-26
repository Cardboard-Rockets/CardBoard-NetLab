//! Explicitly applied draft for a virtual router's IPv4 transit zones.
use crate::{Locale, NodeId, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, Medium, Project,
    firewall::{self, Action, Config, Member, Protocol, Rule, Zone},
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Fields {
    enabled: bool,
    members: BTreeMap<u16, Zone>,
    rules: Vec<Rule>,
}

impl Fields {
    fn from_config(config: Option<&Config>) -> Self {
        config.map_or_else(Self::default, |config| Self {
            enabled: true,
            members: config.members().iter().map(|m| (m.port, m.zone)).collect(),
            rules: config.rules().to_vec(),
        })
    }

    fn zones(&self) -> BTreeSet<Zone> {
        self.members.values().copied().collect()
    }

    fn addable_rule(&self, zones: &BTreeSet<Zone>) -> Option<Rule> {
        if self.rules.len() >= firewall::MAX_RULES {
            return None;
        }
        for &from in zones {
            for &to in zones.iter().filter(|&&to| to != from) {
                for protocol in PROTOCOLS {
                    if !self
                        .rules
                        .iter()
                        .any(|r| (r.from, r.to, r.protocol) == (from, to, protocol))
                    {
                        return Some(Rule {
                            from,
                            to,
                            protocol,
                            action: Action::Drop,
                        });
                    }
                }
            }
        }
        None
    }

    fn config(&self) -> Result<Option<Config>, Problem> {
        if !self.enabled {
            return Ok(None);
        }
        let members = self
            .members
            .iter()
            .map(|(&port, &zone)| Member { port, zone })
            .collect();
        Config::new(members, self.rules.clone())
            .map(Some)
            .map_err(Problem::Invalid)
    }
}

const PROTOCOLS: [Protocol; 3] = [Protocol::Tcp, Protocol::Udp, Protocol::Echo];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    Invalid(firewall::Error),
    Interface,
    Stale,
}

impl Problem {
    fn label(self, locale: Locale) -> &'static str {
        let t = |en, ru| tr(locale, en, ru);
        match self {
            Self::Invalid(firewall::Error::Zones | firewall::Error::Members) => t(
                "Assign 2–16 interfaces to at least two different zones.",
                "Распределите от 2 до 16 интерфейсов хотя бы между двумя зонами.",
            ),
            Self::Invalid(firewall::Error::Rules) => t(
                "Each rule needs two different assigned zones. Do not repeat a direction and protocol.",
                "Для правила нужны две разные назначенные зоны. Направление и протокол не должны повторяться.",
            ),
            Self::Interface => t(
                "Each member must be an untagged copper interface with IPv4 configured.",
                "Каждой зоне назначаются только медные интерфейсы с IPv4 без VLAN-подинтерфейсов.",
            ),
            Self::Stale => t(
                "The project changed. Reload the firewall settings before applying.",
                "Проект изменился. Загрузите настройки экрана заново перед применением.",
            ),
        }
    }
}

fn tr(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if locale == Locale::Ru { ru } else { en }
}

fn eligible_address(project: &Project, end: Endpoint) -> Option<netlab_topology::HostIpv4> {
    if project.node(end.node)?.port(end.port)?.medium != Medium::Copper
        || project
            .subinterfaces(end.node, false)
            .is_some_and(|cfg| cfg.uses_parent(end.port))
    {
        return None;
    }
    project.interface_ipv4(end, false)
}

#[derive(Default)]
pub(super) struct Draft {
    owner: Option<NodeId>,
    revision: u64,
    base: Fields,
    fields: Fields,
    problem: Option<Problem>,
}

impl Draft {
    fn load(&mut self, workspace: &Workspace, node: NodeId) {
        let fields = Fields::from_config(workspace.topology.firewall(node, false));
        *self = Self {
            owner: Some(node),
            revision: workspace.revision,
            base: fields.clone(),
            fields,
            problem: None,
        };
    }

    fn sync(&mut self, workspace: &Workspace, node: NodeId) {
        if self.owner != Some(node)
            || (self.revision != workspace.revision && self.base == self.fields)
        {
            self.load(workspace, node);
        }
    }

    fn apply(&mut self, workspace: &mut Workspace, node: NodeId) -> Result<(), Problem> {
        if self.owner != Some(node) || self.revision != workspace.revision {
            return Err(Problem::Stale);
        }
        let candidate = self.fields.config()?;
        let previous = workspace.topology.clone();
        workspace
            .gui_console()
            .cli_set_running_firewall(node, candidate)
            .map_err(|_| Problem::Interface)?;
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
        self.sync(workspace, node);
        let t = |en, ru| tr(locale, en, ru);
        ui.push_id(("firewall-editor", node.get()), |ui| {
            ui.collapsing(t("IPv4 zone firewall", "Зональный экран IPv4"), |ui| {
                ui.weak(t(
                    "Applies to routed IPv4. Unassigned interfaces and new cross-zone traffic without a rule are blocked.",
                    "Для транзитного IPv4. Трафик через интерфейс без зоны и новые обмены между зонами без правила блокируются.",
                ));
                let stale = self.revision != workspace.revision;
                let before = self.fields.clone();
                ui.add_enabled_ui(!stale, |ui| self.form(ui, &workspace.topology, node, locale));
                if self.fields != before { self.problem = None; }
                let dirty = self.fields != self.base;
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(dirty && !stale, egui::Button::new(t("Apply firewall", "Применить правила"))).clicked() {
                        self.problem = self.apply(workspace, node).err();
                    }
                    if ui.add_enabled(dirty || stale, egui::Button::new(t("Reload settings", "Загрузить заново"))).clicked() {
                        self.load(workspace, node);
                    }
                });
                if let Some(problem) = if stale { Some(Problem::Stale) } else { self.problem } {
                    ui.colored_label(ui.visuals().error_fg_color, problem.label(locale));
                }
                ui.weak(if workspace.topology.firewall(node, true).is_some() {
                    t("A separate startup policy is saved. Apply does not overwrite it.", "Есть отдельная стартовая конфигурация. Применение её не перезаписывает.")
                } else {
                    t("No saved startup policy. Apply changes the running configuration only.", "Стартовая конфигурация не сохранена. Применение меняет только текущие настройки.")
                });
            });
        });
    }

    fn form(&mut self, ui: &mut egui::Ui, project: &Project, node: NodeId, locale: Locale) {
        let t = |en, ru| tr(locale, en, ru);
        ui.checkbox(
            &mut self.fields.enabled,
            t("Enable zone firewall", "Включить зональный экран"),
        );
        if !self.fields.enabled {
            return;
        }
        ui.strong(t("Interface zones", "Зоны интерфейсов"));
        let no_zone = t("Not assigned", "Без зоны");
        let mut count = 0;
        if let Some(device) = project.node(node) {
            for (port, descriptor) in device.ports().iter() {
                let address = eligible_address(project, Endpoint { node, port });
                let mut value = self.fields.members.get(&port).copied();
                if address.is_none() && value.is_none() {
                    continue;
                }
                count += usize::from(address.is_some());
                let can_assign = address.is_some()
                    && (value.is_some() || self.fields.members.len() < firewall::MAX_MEMBERS);
                ui.horizontal_wrapped(|ui| {
                    ui.label(address.map_or_else(
                        || descriptor.name.to_owned(),
                        |ip| format!("{} · {}/{}", descriptor.name, ip.address(), ip.prefix()),
                    ));
                    egui::ComboBox::from_id_salt(("zone", port))
                        .selected_text(
                            value
                                .map_or_else(|| no_zone.to_owned(), |zone| zone_name(locale, zone)),
                        )
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut value, None, no_zone);
                            if can_assign {
                                for zone in (1..=firewall::MAX_ZONES)
                                    .filter_map(|id| Zone::try_from(id).ok())
                                {
                                    ui.selectable_value(
                                        &mut value,
                                        Some(zone),
                                        zone_name(locale, zone),
                                    );
                                }
                            }
                        });
                });
                if let Some(zone) = value {
                    self.fields.members.insert(port, zone);
                } else {
                    self.fields.members.remove(&port);
                }
            }
        }
        if count < 2 {
            ui.weak(t("Configure IPv4 on at least two untagged copper interfaces first.", "Сначала настройте IPv4 хотя бы на двух медных интерфейсах без VLAN-подинтерфейсов."));
        }
        ui.separator();
        ui.strong(t("Directional rules", "Правила по направлениям"));
        ui.weak(t(
            "Inspect allows matching replies. A reverse Block rule still wins.",
            "Инспекция пропускает подходящие ответы. Явный запрет в обратном направлении важнее.",
        ));
        let zones = self.fields.zones();
        let mut remove = None;
        for (index, rule) in self.fields.rules.iter_mut().enumerate() {
            ui.push_id(index, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(t("From", "Из"));
                    zone_combo(ui, "from", &mut rule.from, &zones, locale);
                    ui.label(t("To", "В"));
                    zone_combo(ui, "to", &mut rule.to, &zones, locale);
                });
                ui.horizontal_wrapped(|ui| {
                    egui::ComboBox::from_id_salt("protocol")
                        .selected_text(protocol_name(rule.protocol))
                        .show_ui(ui, |ui| {
                            for protocol in PROTOCOLS {
                                ui.selectable_value(
                                    &mut rule.protocol,
                                    protocol,
                                    protocol_name(protocol),
                                );
                            }
                        });
                    egui::ComboBox::from_id_salt("action")
                        .selected_text(action_name(locale, rule.action))
                        .show_ui(ui, |ui| {
                            for action in [Action::Drop, Action::Pass, Action::Inspect] {
                                ui.selectable_value(
                                    &mut rule.action,
                                    action,
                                    action_name(locale, action),
                                );
                            }
                        });
                    if ui.small_button(t("Remove", "Удалить")).clicked() {
                        remove = Some(index);
                    }
                });
                ui.separator();
            });
        }
        if let Some(index) = remove {
            self.fields.rules.remove(index);
        }
        let candidate = self.fields.addable_rule(&zones);
        if ui
            .add_enabled(
                candidate.is_some(),
                egui::Button::new(t("Add rule", "Добавить правило")),
            )
            .clicked()
            && let Some(rule) = candidate
        {
            self.fields.rules.push(rule);
        }
    }
}

fn zone_name(locale: Locale, zone: Zone) -> String {
    format!("{} {}", tr(locale, "Zone", "Зона"), u8::from(zone))
}

fn zone_combo(
    ui: &mut egui::Ui,
    id: &'static str,
    value: &mut Zone,
    zones: &BTreeSet<Zone>,
    locale: Locale,
) {
    egui::ComboBox::from_id_salt(id)
        .selected_text(zone_name(locale, *value))
        .show_ui(ui, |ui| {
            for &zone in zones {
                ui.selectable_value(value, zone, zone_name(locale, zone));
            }
        });
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "TCP",
        Protocol::Udp => "UDP",
        Protocol::Echo => "ICMP Echo",
    }
}

fn action_name(locale: Locale, action: Action) -> &'static str {
    match action {
        Action::Drop => tr(locale, "Block", "Блокировать"),
        Action::Pass => tr(locale, "Allow", "Разрешить"),
        Action::Inspect => tr(locale, "Inspect", "Инспекция"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position, Profile};
    use std::io::Cursor;

    fn router() -> (Workspace, NodeId) {
        let mut project = Project::default();
        let Applied::NodeAdded(node) = project
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Zone lab".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!("expected router")
        };
        for (port, ip) in [(0, [192, 0, 2, 1]), (1, [198, 51, 100, 1])] {
            project
                .set_running_interface_ipv4(
                    Endpoint { node, port },
                    Some(HostIpv4::new(ip.into(), 24).unwrap()),
                )
                .unwrap();
        }
        (Workspace::with_topology(project).unwrap(), node)
    }

    fn example() -> Fields {
        let (from, to) = (Zone::try_from(1).unwrap(), Zone::try_from(2).unwrap());
        Fields {
            enabled: true,
            members: [(0, from), (1, to)].into(),
            rules: vec![Rule {
                from,
                to,
                protocol: Protocol::Tcp,
                action: Action::Inspect,
            }],
        }
    }

    #[test]
    fn unique_conservative_defaults_and_inline_validation() {
        let mut fields = example();
        let valid = fields.config().unwrap().unwrap();
        assert_eq!(Fields::from_config(Some(&valid)), fields);
        let zones = fields.zones();
        while let Some(rule) = fields.addable_rule(&zones) {
            assert_eq!(rule.action, Action::Drop);
            fields.rules.push(rule);
        }
        assert_eq!(fields.rules.len(), 6);
        assert!(fields.config().is_ok());
        fields.rules.push(fields.rules[0]);
        assert_eq!(
            fields.config(),
            Err(Problem::Invalid(firewall::Error::Rules))
        );
        fields.members.remove(&1);
        assert_eq!(
            fields.config(),
            Err(Problem::Invalid(firewall::Error::Members))
        );
    }

    #[test]
    fn stale_or_ineligible_changes_do_not_touch_running_policy_and_undo_restores() {
        let (mut workspace, node) = router();
        let mut draft = Draft::default();
        draft.sync(&workspace, node);
        draft.fields = example();
        let zone = *draft.fields.members.get(&1).unwrap();
        draft.fields.members.insert(99, zone);
        assert_eq!(draft.apply(&mut workspace, node), Err(Problem::Interface));
        assert!(workspace.topology.firewall(node, false).is_none());
        draft.fields.members.remove(&99);
        draft.apply(&mut workspace, node).unwrap();
        assert!(workspace.topology.firewall(node, false).is_some());
        draft.fields.enabled = false;
        assert!(workspace.history(false));
        draft.sync(&workspace, node);
        assert_eq!(draft.apply(&mut workspace, node), Err(Problem::Stale));
        assert!(workspace.topology.firewall(node, false).is_none());
        assert!(workspace.history(true));
        draft.load(&workspace, node);
        assert!(draft.fields.enabled);
        draft.fields.enabled = false;
        draft.apply(&mut workspace, node).unwrap();
        assert!(workspace.topology.firewall(node, false).is_none());
        assert!(workspace.history(false));
        assert!(workspace.topology.firewall(node, false).is_some());
    }

    #[test]
    fn archived_running_configuration_keeps_separate_startup_policy() {
        let (mut workspace, node) = router();
        let mut draft = Draft::default();
        draft.load(&workspace, node);
        draft.fields = example();
        draft.apply(&mut workspace, node).unwrap();
        workspace.topology.copy_running_to_startup(node).unwrap();
        draft.fields.rules[0].action = Action::Drop;
        draft.apply(&mut workspace, node).unwrap();
        let original = example().config().unwrap().unwrap();
        let current = workspace.topology.firewall(node, false).cloned().unwrap();
        assert_ne!(current, original);
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &workspace.topology)
            .unwrap()
            .into_inner();
        let mut reopened = netlab_project_format::read_from(Cursor::new(bytes))
            .unwrap()
            .project;
        assert_eq!(reopened.firewall(node, false), Some(&current));
        assert_eq!(reopened.firewall(node, true), Some(&original));
        reopened.restore_startup(node).unwrap();
        assert_eq!(reopened.firewall(node, false), Some(&original));
    }

    #[test]
    fn bilingual_form_renders_in_narrow_inspector_without_applying() {
        let (mut workspace, node) = router();
        for locale in [Locale::En, Locale::Ru] {
            let ctx = egui::Context::default();
            let mut draft = Draft::default();
            draft.load(&workspace, node);
            draft.fields = example();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 720.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        draft.form(ui, &workspace.topology, node, locale);
                        draft.show(ui, &mut workspace, node, locale);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
            assert_eq!(draft.fields, example());
            assert!(workspace.topology.firewall(node, false).is_none());
        }
    }
}
