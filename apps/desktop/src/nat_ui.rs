use crate::{Locale, NodeId, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, Medium, Project,
    nat::{self, Config, Dynamic, Mapping, Side},
    routing::Network,
};
use std::{collections::BTreeMap, net::Ipv4Addr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    StaticOnly,
    Pool,
    Pat,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Fields {
    enabled: bool,
    roles: BTreeMap<u16, Side>,
    mappings: Vec<(String, String)>,
    mode: Mode,
    source: String,
    aliases: String,
    pat_address: String,
    first_port: String,
    last_port: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    Mapping,
    Source,
    Pool,
    Pat,
    Conflicting(nat::Error),
    Interface,
    Stale,
}

fn tr(locale: Locale, en: &'static str, ru: &'static str) -> &'static str {
    if locale == Locale::Ru { ru } else { en }
}

impl Problem {
    fn label(self, locale: Locale) -> &'static str {
        let t = |en, ru| tr(locale, en, ru);
        match self {
            Self::Mapping | Self::Conflicting(nat::Error::Static) => t(
                "Enter two distinct IPv4 addresses per mapping. Do not repeat addresses.",
                "Укажите два разных IPv4-адреса для каждой пары. Адреса не должны повторяться.",
            ),
            Self::Source => t(
                "Enter the inside network in CIDR notation, e.g. 192.0.2.0/24.",
                "Укажите внутреннюю сеть в формате CIDR, например 192.0.2.0/24.",
            ),
            Self::Pool | Self::Conflicting(nat::Error::Pool) => t(
                "List 1–16 distinct IPv4 aliases separated by commas.",
                "Укажите от 1 до 16 разных IPv4-адресов через запятую.",
            ),
            Self::Pat | Self::Conflicting(nat::Error::Pat) => t(
                "Enter an IPv4 alias and an ordered range of up to 256 ports starting at 1024 or higher.",
                "Укажите IPv4-адрес и диапазон до 256 портов, начиная с порта 1024 или выше.",
            ),
            Self::Conflicting(nat::Error::Roles) => t(
                "Select distinct inside and outside interfaces (up to 16 total).",
                "Выберите разные внутренние и внешние интерфейсы (до 16 всего).",
            ),
            Self::Conflicting(nat::Error::Collision) => t(
                "A translated address overlaps an inside network or another alias.",
                "Внешний адрес пересекается с внутренней сетью или другим внешним адресом.",
            ),
            Self::Conflicting(nat::Error::NoRules) => t(
                "Add a static mapping, a pool, or PAT.",
                "Добавьте статическую пару, пул или PAT.",
            ),
            Self::Interface => t(
                "Check interface addresses and roles. An alias cannot be assigned to this router.",
                "Проверьте адреса и роли интерфейсов. Внешний адрес не должен принадлежать этому маршрутизатору.",
            ),
            Self::Stale => t(
                "The project changed. Reload the form before applying.",
                "Проект изменился. Загрузите настройки заново перед применением.",
            ),
        }
    }
}

fn cidr(text: &str) -> Option<Network> {
    let (ip, bits) = text.trim().split_once('/')?;
    Network::new(ip.parse().ok()?, bits.parse().ok()?)
}

impl Fields {
    fn from_config(config: Option<&Config>) -> Self {
        let mut fields = Self::default();
        if let Some(config) = config {
            fields.enabled = true;
            fields.roles = config.ports().collect();
            fields.mappings = config
                .static_maps()
                .iter()
                .map(|m| (m.inside.to_string(), m.translated.to_string()))
                .collect();
            let source = match config.dynamic() {
                Some(Dynamic::Pool { source, addresses }) => {
                    fields.mode = Mode::Pool;
                    fields.aliases = addresses
                        .iter()
                        .map(Ipv4Addr::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    Some(*source)
                }
                Some(Dynamic::Pat {
                    source,
                    address,
                    first_port,
                    last_port,
                }) => {
                    fields.mode = Mode::Pat;
                    fields.pat_address = address.to_string();
                    fields.first_port = first_port.to_string();
                    fields.last_port = last_port.to_string();
                    Some(*source)
                }
                None => None,
            };
            if let Some(source) = source {
                fields.source = format!("{}/{}", source.address(), source.prefix());
            }
        }
        fields
    }

    fn config(&self) -> Result<Option<Config>, Problem> {
        if !self.enabled {
            return Ok(None);
        }
        let roles = |side| {
            self.roles
                .iter()
                .filter_map(|(&port, &role)| (role == side).then_some(port))
                .collect()
        };
        let static_maps = self
            .mappings
            .iter()
            .map(|(inside, translated)| {
                Ok(Mapping {
                    inside: inside.trim().parse().map_err(|_| Problem::Mapping)?,
                    translated: translated.trim().parse().map_err(|_| Problem::Mapping)?,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let source = || cidr(&self.source).ok_or(Problem::Source);
        let dynamic = match self.mode {
            Mode::StaticOnly => None,
            Mode::Pool => Some(Dynamic::Pool {
                source: source()?,
                addresses: self
                    .aliases
                    .split(',')
                    .map(|t| t.trim().parse().map_err(|_| Problem::Pool))
                    .collect::<Result<Vec<_>, _>>()?,
            }),
            Mode::Pat => Some(Dynamic::Pat {
                source: source()?,
                address: self.pat_address.trim().parse().map_err(|_| Problem::Pat)?,
                first_port: self.first_port.trim().parse().map_err(|_| Problem::Pat)?,
                last_port: self.last_port.trim().parse().map_err(|_| Problem::Pat)?,
            }),
        };
        Config::new(
            roles(Side::Inside),
            roles(Side::Outside),
            static_maps,
            dynamic,
        )
        .map(Some)
        .map_err(Problem::Conflicting)
    }
}

fn copper_address(project: &Project, node: NodeId, port: u16) -> Option<netlab_topology::HostIpv4> {
    let descriptor = project.node(node)?.port(port)?;
    if descriptor.medium != Medium::Copper
        || project
            .subinterfaces(node, false)
            .is_some_and(|items| items.uses_parent(port))
    {
        return None;
    }
    project.interface_ipv4(Endpoint { node, port }, false)
}

#[derive(Default)]
pub(super) struct Draft {
    for_node: Option<NodeId>,
    revision: u64,
    base: Fields,
    fields: Fields,
    failure: Option<Problem>,
}

impl Draft {
    fn reload(&mut self, ws: &Workspace, node: NodeId) {
        let base = Fields::from_config(ws.topology.nat(node, false));
        *self = Self {
            for_node: Some(node),
            revision: ws.revision,
            fields: base.clone(),
            base,
            failure: None,
        };
    }

    fn sync(&mut self, ws: &Workspace, node: NodeId) {
        if self.for_node != Some(node) || (self.base == self.fields && self.revision != ws.revision)
        {
            self.reload(ws, node);
        }
    }

    fn apply(&mut self, ws: &mut Workspace, node: NodeId) -> Result<(), Problem> {
        if self.for_node != Some(node) || self.revision != ws.revision {
            return Err(Problem::Stale);
        }
        let candidate = self.fields.config()?;
        if candidate.as_ref().is_some_and(|cfg| {
            cfg.ports().any(|(port, _)| {
                copper_address(&ws.topology, node, port).is_none()
                    && self.base.roles.get(&port).copied() != cfg.side(port)
            })
        }) {
            return Err(Problem::Interface);
        }
        let previous = ws.topology.clone();
        ws.gui_console()
            .cli_set_running_nat(node, candidate)
            .map_err(|_| Problem::Interface)?;
        ws.record_if_changed(previous);
        self.reload(ws, node);
        Ok(())
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        self.sync(ws, node);
        let t = |en, ru| tr(locale, en, ru);
        ui.push_id(("nat-router", node.get()), |ui| {
            ui.collapsing(t("IPv4 NAT / PAT", "NAT / PAT для IPv4"), |ui| {
                ui.weak(t(
                    "Virtual TCP and UDP only. The outside router needs a return route to each translated address.",
                    "Только виртуальные TCP и UDP. Внешнему маршрутизатору нужен обратный маршрут до каждого адреса трансляции.",
                ));
                let stale = self.revision != ws.revision;
                let old = self.fields.clone();
                ui.add_enabled_ui(!stale, |ui| self.form(ui, &ws.topology, node, locale));
                if self.fields != old { self.failure = None; }
                let dirty = self.base != self.fields;
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(dirty && !stale, egui::Button::new(t("Apply NAT", "Применить NAT"))).clicked() {
                        self.failure = self.apply(ws, node).err();
                    }
                    if ui.add_enabled(dirty || stale, egui::Button::new(t("Reload settings", "Загрузить настройки заново"))).clicked() {
                        self.reload(ws, node);
                    }
                });
                if let Some(problem) = if stale { Some(Problem::Stale) } else { self.failure } {
                    ui.colored_label(ui.visuals().error_fg_color, problem.label(locale));
                }
                ui.weak(if ws.topology.nat(node, true).is_some() {
                    t("Startup NAT is configured separately.", "Стартовая конфигурация NAT хранится отдельно.")
                } else {
                    t("Startup NAT is not configured.", "В стартовой конфигурации NAT не настроен.")
                });
            });
        });
    }

    fn form(&mut self, ui: &mut egui::Ui, project: &Project, node: NodeId, locale: Locale) {
        let t = |en, ru| tr(locale, en, ru);
        ui.checkbox(&mut self.fields.enabled, t("Enable NAT", "Включить NAT"));
        if !self.fields.enabled {
            return;
        }
        let role_name = |role| match role {
            None => t("Not used", "Не используется"),
            Some(Side::Inside) => t("Inside", "Внутренний"),
            Some(Side::Outside) => t("Outside", "Внешний"),
        };
        ui.label(t("Interface roles", "Роли интерфейсов"));
        let mut available = 0;
        if let Some(device) = project.node(node) {
            for (port, descriptor) in device.ports().iter() {
                let address = copper_address(project, node, port);
                let mut role = self.fields.roles.get(&port).copied();
                if address.is_none() && role.is_none() {
                    continue;
                }
                available += usize::from(address.is_some());
                ui.horizontal_wrapped(|ui| {
                    let address = address
                        .map(|a| format!("{} {}", descriptor.name, a.address()))
                        .unwrap_or_else(|| descriptor.name.to_owned());
                    ui.label(address);
                    egui::ComboBox::from_id_salt(("role", port))
                        .selected_text(role_name(role))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut role, None, role_name(None));
                            if copper_address(project, node, port).is_some() {
                                for side in [Side::Inside, Side::Outside] {
                                    ui.selectable_value(
                                        &mut role,
                                        Some(side),
                                        role_name(Some(side)),
                                    );
                                }
                            }
                        });
                });
                if let Some(role) = role {
                    self.fields.roles.insert(port, role);
                } else {
                    self.fields.roles.remove(&port);
                }
            }
        }
        if available < 2 {
            ui.weak(t(
                "Configure IPv4 on two untagged copper interfaces first.",
                "Сначала настройте IPv4 на двух медных интерфейсах без VLAN-тегов.",
            ));
        }
        ui.separator();
        ui.label(t("Static mappings", "Статические пары"));
        let mut remove = None;
        for (i, (inside, alias)) in self.fields.mappings.iter_mut().enumerate() {
            ui.push_id(("mapping", i), |ui| {
                ui.horizontal_wrapped(|ui| {
                    input(ui, inside, t("Inside IPv4", "Внутренний IPv4"), 15);
                    input(ui, alias, t("Translated IPv4", "Внешний IPv4"), 15);
                    if ui.small_button(t("Remove", "Удалить")).clicked() {
                        remove = Some(i);
                    }
                });
            });
        }
        if let Some(i) = remove {
            self.fields.mappings.remove(i);
        }
        if ui
            .add_enabled(
                self.fields.mappings.len() < nat::MAX_STATIC,
                egui::Button::new(t("Add mapping", "Добавить пару")),
            )
            .clicked()
        {
            self.fields.mappings.push((String::new(), String::new()));
        }
        let mode_label = |mode| match mode {
            Mode::StaticOnly => t("No dynamic rule", "Без динамического правила"),
            Mode::Pool => t("Address pool", "Пул адресов"),
            Mode::Pat => "PAT",
        };
        ui.separator();
        egui::ComboBox::from_id_salt("nat-mode")
            .selected_text(mode_label(self.fields.mode))
            .show_ui(ui, |ui| {
                for mode in [Mode::StaticOnly, Mode::Pool, Mode::Pat] {
                    ui.selectable_value(&mut self.fields.mode, mode, mode_label(mode));
                }
            });
        if self.fields.mode != Mode::StaticOnly {
            input(
                ui,
                &mut self.fields.source,
                t("Inside CIDR", "Внутренняя сеть CIDR"),
                18,
            );
        }
        match self.fields.mode {
            Mode::StaticOnly => {}
            Mode::Pool => input(
                ui,
                &mut self.fields.aliases,
                t("Aliases, comma separated", "Внешние IPv4 через запятую"),
                272,
            ),
            Mode::Pat => {
                input(
                    ui,
                    &mut self.fields.pat_address,
                    t("Translated IPv4", "Внешний IPv4"),
                    15,
                );
                ui.horizontal_wrapped(|ui| {
                    input(
                        ui,
                        &mut self.fields.first_port,
                        t("First port", "Первый порт"),
                        5,
                    );
                    input(
                        ui,
                        &mut self.fields.last_port,
                        t("Last port", "Последний порт"),
                        5,
                    );
                });
            }
        }
    }
}

fn input(ui: &mut egui::Ui, value: &mut String, label: &'static str, limit: usize) {
    ui.vertical(|ui| {
        let caption = ui.label(label);
        ui.add(
            egui::TextEdit::singleline(value)
                .desired_width(140.0)
                .char_limit(limit),
        )
        .labelled_by(caption.id);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position, Profile};

    fn router() -> (Workspace, NodeId) {
        let mut ws = Workspace::new();
        let Applied::NodeAdded(node) = ws
            .topology
            .apply(Command::Add {
                profile: Profile::Router,
                name: "Router NAT".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        ws = Workspace::with_topology(ws.topology).unwrap();
        for (port, ip) in [(0, [192, 0, 2, 1]), (1, [198, 51, 100, 1])] {
            ws.topology
                .set_running_interface_ipv4(
                    Endpoint { node, port },
                    HostIpv4::new(ip.into(), 24).ok(),
                )
                .unwrap();
        }
        (ws, node)
    }

    fn pat() -> Fields {
        Fields {
            enabled: true,
            roles: [(0, Side::Inside), (1, Side::Outside)].into(),
            mode: Mode::Pat,
            source: "192.0.2.0/24".into(),
            pat_address: "203.0.113.42".into(),
            first_port: "4000".into(),
            last_port: "4003".into(),
            ..Default::default()
        }
    }

    #[test]
    fn editor_roundtrips_policies_and_reports_errors() {
        let mut fields = pat();
        for mode in [Mode::Pat, Mode::Pool, Mode::StaticOnly] {
            fields.mode = mode;
            fields.aliases = "203.0.113.44, 203.0.113.45".into();
            fields.mappings = vec![("192.0.2.21".into(), "203.0.113.51".into())];
            let config = fields.config().unwrap().unwrap();
            assert_eq!(
                Fields::from_config(Some(&config)).config(),
                Ok(Some(config))
            );
        }
        fields.mode = Mode::Pool;
        fields.aliases = "203.0.113.44, ".into();
        assert_eq!(fields.config(), Err(Problem::Pool));
        fields.source = "192.0.2.5/24".into();
        assert_eq!(fields.config(), Err(Problem::Source));
        fields.mappings[0].0 = "not an IP".into();
        assert_eq!(fields.config(), Err(Problem::Mapping));
    }

    #[test]
    fn apply_uses_undo_and_refuses_stale_changes() {
        let (mut ws, node) = router();
        let mut draft = Draft::default();
        draft.sync(&ws, node);
        draft.fields = pat();
        assert!(ws.topology.nat(node, false).is_none());
        draft.apply(&mut ws, node).unwrap();
        assert!(ws.topology.nat(node, false).is_some());
        assert!(ws.topology.nat(node, true).is_none());
        draft.fields.enabled = false;
        assert!(ws.history(false));
        assert_eq!(draft.apply(&mut ws, node), Err(Problem::Stale));
        assert!(ws.topology.nat(node, false).is_none());
        assert!(ws.history(true));
        draft.reload(&ws, node);
        draft.fields.enabled = false;
        draft.apply(&mut ws, node).unwrap();
        assert!(ws.topology.nat(node, false).is_none());
        assert!(ws.history(false));
        assert!(ws.topology.nat(node, false).is_some());
    }

    #[test]
    fn editing_running_config_preserves_startup_and_rejects_interface_aliases() {
        let (mut ws, node) = router();
        let original = pat().config().unwrap().unwrap();
        ws.topology
            .set_running_nat(node, Some(original.clone()))
            .unwrap();
        ws.topology.copy_running_to_startup(node).unwrap();
        let mut draft = Draft::default();
        draft.reload(&ws, node);
        draft.fields.pat_address = "198.51.100.1".into();
        assert_eq!(draft.apply(&mut ws, node), Err(Problem::Interface));
        assert_eq!(ws.topology.nat(node, false), Some(&original));
        draft.fields.pat_address = "203.0.113.46".into();
        draft.apply(&mut ws, node).unwrap();
        assert_ne!(ws.topology.nat(node, false), Some(&original));
        assert_eq!(ws.topology.nat(node, true), Some(&original));

        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let mut reopened = netlab_project_format::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        assert_eq!(reopened.nat(node, false), ws.topology.nat(node, false));
        reopened.restore_startup(node).unwrap();
        assert_eq!(reopened.nat(node, false), Some(&original));
    }

    #[test]
    fn narrow_bilingual_form_does_not_apply_a_draft() {
        let (mut ws, node) = router();
        for locale in [Locale::En, Locale::Ru] {
            let ctx = egui::Context::default();
            let mut draft = Draft::default();
            draft.reload(&ws, node);
            draft.fields = pat();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 760.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        draft.form(ui, &ws.topology, node, locale);
                        draft.show(ui, &mut ws, node, locale);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
            assert!(ws.topology.nat(node, false).is_none());
            assert_eq!(draft.fields, pat());
        }
    }
}
