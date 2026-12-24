use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_packet_core::{
    Protocol,
    wireless::{EchoError, EchoReport, ExampleProof, JoinError, Medium},
};
use netlab_topology::{
    Profile,
    wireless::{Config, Ipv4, Lesson, NetworkName, Role},
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigError {
    Name,
    Address,
    Stale,
    Device,
}

struct Draft {
    original: Option<Config>,
    enabled: bool,
    name: String,
    ipv4: String,
    lesson: Lesson,
}

impl Draft {
    fn load(ws: &Workspace, node: NodeId) -> Self {
        let original = ws.topology.wireless(node, false).cloned();
        Self {
            enabled: original.is_some(),
            name: original.as_ref().map_or("", |c| c.network.as_str()).into(),
            ipv4: original
                .as_ref()
                .and_then(|c| c.ipv4)
                .map_or_else(String::new, format_address),
            lesson: original.as_ref().map_or(Lesson::Open, |c| c.lesson),
            original,
        }
    }

    fn apply(&self, ws: &mut Workspace, node: NodeId, role: Role) -> Result<(), ConfigError> {
        if self.original.as_ref() != ws.topology.wireless(node, false) {
            return Err(ConfigError::Stale);
        }
        let desired = if self.enabled {
            Some(Config {
                role,
                network: NetworkName::new(&self.name).ok_or(ConfigError::Name)?,
                lesson: self.lesson,
                ipv4: parse_address(&self.ipv4)?,
            })
        } else {
            None
        };
        let before = ws.topology.clone();
        ws.topology
            .set_running_wireless(node, desired)
            .map_err(|_| ConfigError::Device)?;
        ws.record_if_changed(before);
        Ok(())
    }
}

fn format_address(ip: Ipv4) -> String {
    format!("{}/{}", ip.address(), ip.prefix())
}

fn parse_address(input: &str) -> Result<Option<Ipv4>, ConfigError> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(None);
    }
    let (address, prefix) = input.split_once('/').ok_or(ConfigError::Address)?;
    let address = address.parse().map_err(|_| ConfigError::Address)?;
    let prefix = prefix.parse().map_err(|_| ConfigError::Address)?;
    Ipv4::new(address, prefix)
        .map(Some)
        .map_err(|_| ConfigError::Address)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Revision(u64, u64);

impl Revision {
    fn current(ws: &Workspace) -> Self {
        Self(ws.revision, ws.wireless.revision())
    }
}

struct Observation {
    revision: Revision,
    result: Result<Box<EchoReport>, EchoError>,
}

#[derive(Default)]
struct Probe {
    target: String,
    observation: Option<Observation>,
    routed: Option<(Revision, String)>,
}

impl Probe {
    fn clear_stale(&mut self, ws: &Workspace) {
        if self
            .routed
            .as_ref()
            .is_some_and(|(rev, _)| *rev != Revision::current(ws))
        {
            self.routed = None;
        }
        if self
            .observation
            .as_ref()
            .is_some_and(|item| item.revision != Revision::current(ws))
        {
            self.observation = None;
        }
    }

    fn run(&mut self, ws: &Workspace, node: NodeId) {
        self.routed = None;
        let medium = Medium::new(&ws.topology, &ws.wireless);
        let result = self
            .target
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| EchoError::InvalidTarget)
            .and_then(|target| {
                let source = medium
                    .interface(node)
                    .ok_or(EchoError::SourceUnconfigured)?;
                medium.echo(source, target).map(Box::new)
            });
        self.observation = Some(Observation {
            revision: Revision::current(ws),
            result,
        });
    }

    fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &Workspace,
        node: NodeId,
        role: Role,
        locale: Locale,
    ) {
        self.clear_stale(ws);
        let tr = |en, ru| label(locale, en, ru);
        let ready = ws.topology.powered(node) == Some(true)
            && ws
                .topology
                .wireless(node, false)
                .and_then(|c| c.ipv4)
                .is_some()
            && (role == Role::AccessPoint
                || ws.wireless.access_point(&ws.topology, node).is_some());
        ui.separator();
        ui.label(tr(
            "Ping inside the access point",
            "Ping внутри точки доступа",
        ));
        if !ready {
            ui.label(tr(
                "Set a radio IPv4 address, power on and connect first.",
                "Сначала задайте IPv4 для Wi-Fi, включите устройство и подключите клиента.",
            ));
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.target)
                        .hint_text(tr("Target IPv4", "IPv4 получателя"))
                        .char_limit(15)
                        .desired_width(114.0),
                )
                .changed()
            {
                self.observation = None;
            }
            if ui
                .add_enabled(!self.target.trim().is_empty(), egui::Button::new("Ping"))
                .clicked()
            {
                self.run(ws, node);
            }
            if role == Role::Client && ui.add_enabled(!self.target.trim().is_empty(), egui::Button::new(tr("Routed ping", "Ping через роутер"))).on_hover_text(tr("Uses a free AP router port as the simulated static radio LAN; no physical links are added.", "Свободный порт роутера служит виртуальной радиосетью; в схему кабели не добавляются.")).clicked() {
                use netlab_packet_core::wireless::RoutedError;
                self.observation = None;
                let result = match self.target.trim().parse::<Ipv4Addr>() {
                    Err(_) => tr("Invalid IPv4 address", "Некорректный IPv4").into(),
                    Ok(target) => match ws.wireless.routed_cell(&ws.topology, node) {
                        Ok(cell) => match cell.echo(target) {
                            Ok(report) => match report.rtt {
                                Some(rtt) => format!("{} {target}: RTT {} t, {} {}", tr("Reply from", "Ответ от"), rtt.0, report.trace.len(), tr("packet events", "событий пакетов")),
                                None => format!("{} ({target}), {} {}", tr("No reply", "Нет ответа"), report.trace.len(), tr("packet events", "событий пакетов")),
                            },
                            Err(error) => format!("{}: {error:?}", tr("Probe failed", "Ошибка пробы")),
                        },
                        Err(error) => match error {
                            RoutedError::NotAssociated => tr("Connect to an access point first.", "Сначала подключитесь к точке доступа."),
                            RoutedError::MissingRadioAddress => tr("Set AP and client radio addresses in the same subnet.", "Задайте адреса Wi-Fi роутера и клиента в одной подсети."),
                            RoutedError::NoRadioAdapter => tr("A free enabled unconfigured AP copper port is required.", "Нужен свободный включённый порт роутера без IP."),
                            RoutedError::WiredClient => tr("Disconnect Ethernet to use the routed radio projection.", "Отключите Ethernet для маршрутизации через Wi-Fi."),
                            RoutedError::OverlappingRouterNetwork => tr("Radio and wired router networks must not overlap.", "Подсети Wi-Fi и проводные подсети роутера не должны пересекаться."),
                            RoutedError::InvalidTopology => tr("Could not construct a radio packet path.", "Не удалось построить путь пакета через Wi-Fi."),
                        }.into(),
                    }
                };
                self.routed = Some((Revision::current(ws), result));
            }
        });
        if let Some((_, result)) = &self.routed {
            ui.label(result);
        }
        if let Some(item) = &self.observation {
            match &item.result {
                Ok(report) => {
                    ui.label(format!(
                        "{}: {}",
                        tr("Reply from", "Ответ от"),
                        device_label(ws, report.responder.node())
                    ));
                    for frame in &report.frames {
                        ui.label(match frame.protocol {
                            Protocol::ArpRequest => tr("ARP request", "Запрос ARP"),
                            Protocol::ArpReply => tr("ARP reply", "Ответ ARP"),
                            Protocol::EchoRequest => tr("ICMP echo request", "Эхо-запрос ICMP"),
                            Protocol::EchoReply => tr("ICMP echo reply", "Эхо-ответ ICMP"),
                            _ => tr("Packet", "Пакет"),
                        });
                    }
                }
                Err(error) => {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        match error {
                            EchoError::SourceDisconnected => {
                                tr("The radio is not connected.", "Wi-Fi не подключён.")
                            }
                            EchoError::SourceUnconfigured => tr(
                                "Set an IPv4 address on the radio.",
                                "Задайте IPv4 для Wi-Fi.",
                            ),
                            EchoError::InvalidTarget => tr(
                                "Enter a different, valid unicast IPv4 address.",
                                "Введите корректный IPv4-адрес другого устройства.",
                            ),
                            EchoError::OffSubnet => tr(
                                "The target is outside the radio subnet.",
                                "Адрес получателя вне подсети Wi-Fi.",
                            ),
                            EchoError::ReplyOffSubnet => tr(
                                "The recipient subnet cannot reach this radio.",
                                "Подсеть получателя не включает адрес этого устройства.",
                            ),
                            EchoError::NoArpReply => tr(
                                "No ARP reply in this access point.",
                                "В этой точке доступа нет ответа ARP.",
                            ),
                            EchoError::DuplicateAddress => tr(
                                "Two radios share an IPv4 address.",
                                "У двух устройств совпадает IPv4-адрес.",
                            ),
                            EchoError::InvalidFrame => tr(
                                "Could not decode the simulated packet.",
                                "Не удалось разобрать виртуальный пакет.",
                            ),
                        },
                    );
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    configuration_error: Option<ConfigError>,
    target: Option<NodeId>,
    matching: bool,
    join_error: Option<JoinError>,
    probe: Probe,
}

impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let role = match ws.topology.node(node).map(|n| n.profile) {
            Some(Profile::Computer) => Role::Client,
            Some(Profile::Router) => Role::AccessPoint,
            _ => return,
        };
        let tr = |en, ru| label(locale, en, ru);
        egui::CollapsingHeader::new(wireless_header(locale))
            .id_salt(("wireless", node.get()))
            .default_open(true)
            .show(ui, |ui| {
                ui.label(tr(
                    "Offline lesson. No real radio or password.",
                    "Учебный режим. Без реальной сети и пароля.",
                ));
                ui.label(match role {
                    Role::Client => tr("Role: client", "Роль: клиент"),
                    Role::AccessPoint => tr("Role: access point", "Роль: точка доступа"),
                });
                if ws.topology.powered(node) == Some(false) {
                    ui.label(tr("Device is powered off.", "Устройство выключено."));
                }
                egui::ScrollArea::vertical()
                    .id_salt(("wireless-scroll", node.get()))
                    .max_height(245.0)
                    .show(ui, |ui| {
                        self.configuration(ui, ws, node, role, locale);
                        if role == Role::Client {
                            ui.separator();
                            self.connection(ui, ws, node, locale);
                        }
                        if ws.topology.wireless(node, false).is_some() {
                            self.probe.show(ui, ws, node, role, locale);
                        }
                    });
            });
    }

    fn configuration(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        role: Role,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let draft = self.draft.get_or_insert_with(|| Draft::load(ws, node));
        ui.label(format!(
            "{}: {}",
            tr("Running", "Текущая"),
            config_summary(ws.topology.wireless(node, false), locale)
        ));
        ui.label(format!(
            "{}: {}",
            tr("Startup", "Стартовая"),
            config_summary(ws.topology.wireless(node, true), locale)
        ));
        ui.checkbox(
            &mut draft.enabled,
            tr("Enable virtual Wi-Fi", "Включить виртуальный Wi-Fi"),
        );
        if draft.enabled {
            ui.label(tr(
                "Network name (1–32 UTF-8 bytes)",
                "Имя сети (1–32 байта UTF-8)",
            ));
            ui.add(
                egui::TextEdit::singleline(&mut draft.name)
                    .char_limit(32)
                    .desired_width(160.0),
            );
            ui.label(tr(
                "Radio IPv4/prefix (optional)",
                "IPv4/префикс Wi-Fi (необязательно)",
            ));
            ui.add(
                egui::TextEdit::singleline(&mut draft.ipv4)
                    .hint_text("192.0.2.11/24")
                    .char_limit(18)
                    .desired_width(160.0),
            );
            egui::ComboBox::from_id_salt(("wireless-mode", node.get()))
                .selected_text(lesson_name(draft.lesson, locale))
                .show_ui(ui, |ui| {
                    for lesson in [Lesson::Open, Lesson::Wpa, Lesson::Wpa2, Lesson::Wpa3] {
                        ui.selectable_value(&mut draft.lesson, lesson, lesson_name(lesson, locale));
                    }
                });
        }
        let mut reset = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Apply", "Применить")).clicked() {
                self.configuration_error = draft.apply(ws, node, role).err();
                reset = self.configuration_error.is_none();
            }
            if ui.button(tr("Reload settings", "Сбросить форму")).clicked() {
                self.configuration_error = None;
                reset = true;
            }
            if ui
                .button(tr(
                    "Save running as startup",
                    "Сохранить текущую как стартовую",
                ))
                .clicked()
            {
                let before = ws.topology.clone();
                self.configuration_error = ws
                    .topology
                    .copy_running_to_startup(node)
                    .err()
                    .map(|_| ConfigError::Device);
                ws.record_if_changed(before);
            }
        });
        if reset {
            self.draft = Some(Draft::load(ws, node));
        }
        if let Some(error) = self.configuration_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match error {
                    ConfigError::Name => tr(
                        "Enter a nonblank name up to 32 UTF-8 bytes, without control characters.",
                        "Введите непустое имя до 32 байт UTF-8 без управляющих символов.",
                    ),
                    ConfigError::Address => tr("Enter a host IPv4/prefix such as 192.0.2.11/24 or leave it blank.", "Введите IPv4 узла с префиксом, например 192.0.2.11/24, или оставьте поле пустым."),
                    ConfigError::Stale => tr(
                        "Running settings changed. Reload before applying.",
                        "Текущие настройки изменились. Сбросьте форму перед применением.",
                    ),
                    ConfigError::Device => tr(
                        "Could not save the device settings.",
                        "Не удалось сохранить настройки устройства.",
                    ),
                },
            );
        }
    }

    fn connection(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        client: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        if let Some(ap) = ws.wireless.access_point(&ws.topology, client) {
            ui.label(format!(
                "{}: {}",
                tr("Connected to", "Подключено к"),
                device_label(ws, ap)
            ));
            if ui.button(tr("Disconnect", "Отключиться")).clicked() {
                ws.wireless.disconnect(client);
            }
            return;
        }
        ui.label(tr("Not connected", "Нет подключения"));
        let Some(config) = ws.topology.wireless(client, false) else {
            return;
        };
        let lesson = config.lesson;
        let points: Vec<_> = ws
            .topology
            .nodes()
            .filter(|(id, _)| {
                ws.topology
                    .wireless(*id, false)
                    .is_some_and(|c| c.role == Role::AccessPoint)
            })
            .map(|(id, _)| id)
            .collect();
        if self.target.is_some_and(|id| !points.contains(&id)) {
            self.target = None;
            self.join_error = None;
        }
        if points.is_empty() {
            ui.label(tr(
                "Enable an access point on a virtual router first.",
                "Сначала включите точку доступа на виртуальном роутере.",
            ));
            return;
        }
        egui::ComboBox::from_id_salt(("wireless-ap", client.get()))
            .selected_text(self.target.map_or_else(
                || tr("Select an access point", "Выберите точку доступа").into(),
                |ap| device_label(ws, ap),
            ))
            .width(150.0)
            .show_ui(ui, |ui| {
                for ap in points {
                    if ui
                        .selectable_value(&mut self.target, Some(ap), device_label(ws, ap))
                        .changed()
                    {
                        self.join_error = None;
                        self.matching = false;
                    }
                }
            });
        if lesson != Lesson::Open
            && ui
                .checkbox(
                    &mut self.matching,
                    tr("Matching classroom example", "Совпадающий учебный пример"),
                )
                .changed()
        {
            self.join_error = None;
        }
        if ui
            .add_enabled(
                self.target.is_some(),
                egui::Button::new(tr("Connect", "Подключиться")),
            )
            .clicked()
            && let Some(ap) = self.target
        {
            let proof = match (lesson, self.matching) {
                (Lesson::Open, _) => ExampleProof::NotNeeded,
                (_, true) => ExampleProof::Matching,
                _ => ExampleProof::Incorrect,
            };
            self.join_error = ws.wireless.join(&ws.topology, client, ap, proof).err();
        }
        if let Some(error) = self.join_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match error {
                    JoinError::ClientUnavailable => {
                        tr("Client is unavailable.", "Клиент недоступен.")
                    }
                    JoinError::AccessPointUnavailable => {
                        tr("Access point is unavailable.", "Точка доступа недоступна.")
                    }
                    JoinError::NetworkMismatch => {
                        tr("Network names do not match.", "Имена сетей не совпадают.")
                    }
                    JoinError::LessonMismatch => tr(
                        "Teaching modes do not match.",
                        "Учебные режимы не совпадают.",
                    ),
                    JoinError::ExampleRejected => tr(
                        "The classroom example did not match.",
                        "Учебный пример не совпал.",
                    ),
                    JoinError::AlreadyAssociated => tr(
                        "Disconnect from the current access point first.",
                        "Сначала отключитесь от текущей точки.",
                    ),
                    JoinError::AccessPointFull => tr(
                        "Access point has eight clients.",
                        "К точке уже подключены восемь клиентов.",
                    ),
                    JoinError::WorkspaceFull => tr(
                        "Workspace has 32 connected clients.",
                        "В проекте уже подключены 32 клиента.",
                    ),
                },
            );
        }
    }
}

fn lesson_name(lesson: Lesson, locale: Locale) -> &'static str {
    match lesson {
        Lesson::Open => label(locale, "Open", "Открытая"),
        Lesson::Wpa => "WPA",
        Lesson::Wpa2 => "WPA2",
        Lesson::Wpa3 => "WPA3",
    }
}

fn config_summary(config: Option<&Config>, locale: Locale) -> String {
    config.map_or_else(
        || label(locale, "off", "выкл.").into(),
        |c| {
            let base = format!("{} · {}", c.network.as_str(), lesson_name(c.lesson, locale));
            match c.ipv4 {
                Some(ip) => format!("{base} · {}", format_address(ip)),
                None => base,
            }
        },
    )
}

fn device_label(ws: &Workspace, id: NodeId) -> String {
    ws.topology.node(id).map_or_else(
        || format!("#{}", id.get()),
        |node| {
            let mut name: String = node.name.chars().take(18).collect();
            if node.name.chars().nth(18).is_some() {
                name.push('…');
            }
            format!("{name} #{}", id.get())
        },
    )
}

fn wireless_header(locale: Locale) -> &'static str {
    label(locale, "Virtual Wi-Fi", "Виртуальный Wi-Fi")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireless_header_uses_supported_glyphs_in_both_locales() {
        let context = egui::Context::default();
        let _ = context.run(egui::RawInput::default(), |ctx| {
            for locale in [Locale::Ru, Locale::En] {
                assert!(ctx.fonts_mut(|fonts| {
                    fonts.has_glyphs(&egui::FontId::default(), wireless_header(locale))
                }));
            }
        });
    }
    use crate::Kind;

    fn configure(ws: &mut Workspace, node: NodeId, role: Role) {
        let mut draft = Draft::load(ws, node);
        draft.enabled = true;
        assert_eq!(draft.apply(ws, node, role), Err(ConfigError::Name));
        draft.name = "lab".into();
        draft.apply(ws, node, role).unwrap();
    }

    #[test]
    fn workspace_reconciles_wireless_across_edits_and_never_restores_volatile_state() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let client = ws.selected.unwrap();
        configure(&mut ws, ap, Role::AccessPoint);
        configure(&mut ws, client, Role::Client);
        let draft = Draft::load(&ws, client);
        let previous = ws.topology.clone();
        ws.topology.copy_running_to_startup(ap).unwrap();
        ws.record_if_changed(previous);
        assert_eq!(
            ws.topology.wireless(ap, false),
            ws.topology.wireless(ap, true)
        );
        ws.wireless
            .join(&ws.topology, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        let previous = ws.topology.clone();
        ws.topology.set_power(ap, false).unwrap();
        ws.record_if_changed(previous);
        assert_eq!(ws.wireless.access_point(&ws.topology, client), None);
        assert!(ws.history(false));
        assert_eq!(ws.wireless.access_point(&ws.topology, client), None);
        ws.wireless
            .join(&ws.topology, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let parsed = netlab_project_format::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        let reopened = Workspace::with_topology(parsed).unwrap();
        assert_eq!(
            reopened.topology.wireless(ap, true),
            ws.topology.wireless(ap, true)
        );
        assert_eq!(
            reopened.wireless.access_point(&reopened.topology, client),
            None
        );
        assert!(ws.history(true));
        assert_eq!(ws.wireless.access_point(&ws.topology, client), None);
        let previous = ws.topology.clone();
        ws.topology.set_running_wireless(client, None).unwrap();
        ws.record_if_changed(previous);
        assert_eq!(
            draft.apply(&mut ws, client, Role::Client),
            Err(ConfigError::Stale)
        );
    }
    #[test]
    fn bilingual_narrow_panels_render_without_mutating_settings() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let client = ws.selected.unwrap();
        configure(&mut ws, ap, Role::AccessPoint);
        configure(&mut ws, client, Role::Client);
        let mut draft = Draft::load(&ws, client);
        draft.ipv4 = "192.0.2.11/24".into();
        draft.apply(&mut ws, client, Role::Client).unwrap();
        ws.wireless
            .join(&ws.topology, client, ap, ExampleProof::NotNeeded)
            .unwrap();
        let before = ws.topology.clone();
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut ui = Editor {
                target: Some(ap),
                ..Default::default()
            };
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 550.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |panel| {
                        ui.configuration(panel, &mut ws, client, Role::Client, locale);
                        ui.connection(panel, &mut ws, client, locale);
                        ui.probe.show(panel, &ws, client, Role::Client, locale);
                        assert!(panel.min_rect().right() <= 250.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(ws.topology, before);
        assert_eq!(ws.wireless.access_point(&ws.topology, client), Some(ap));
    }

    #[test]
    fn radio_ping_uses_ap_and_clears_results_when_a_peer_leaves() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        for (id, role, address) in [
            (ap, Role::AccessPoint, "192.0.2.1/24"),
            (pc, Role::Client, "192.0.2.11/24"),
        ] {
            let mut draft = Draft::load(&ws, id);
            draft.enabled = true;
            draft.name = "school".into();
            draft.ipv4 = "192.0.2.1/48".into();
            assert_eq!(draft.apply(&mut ws, id, role), Err(ConfigError::Address));
            draft.ipv4 = address.into();
            draft.apply(&mut ws, id, role).unwrap();
            assert_eq!(Draft::load(&ws, id).ipv4, address);
        }
        let mut probe = Probe {
            target: "192.0.2.11".into(),
            ..Default::default()
        };
        ws.wireless
            .join(&ws.topology, pc, ap, ExampleProof::NotNeeded)
            .unwrap();
        probe.run(&ws, ap);
        assert_eq!(
            probe
                .observation
                .as_ref()
                .unwrap()
                .result
                .as_ref()
                .unwrap()
                .responder
                .node(),
            pc
        );
        let revision = ws.revision;
        ws.wireless.disconnect(pc);
        assert_eq!(ws.revision, revision);
        probe.clear_stale(&ws);
        assert!(probe.observation.is_none());
        probe.run(&ws, ap);
        assert_eq!(
            probe.observation.as_ref().unwrap().result,
            Err(EchoError::NoArpReply)
        );
        ws.wireless
            .join(&ws.topology, pc, ap, ExampleProof::NotNeeded)
            .unwrap();
        probe.clear_stale(&ws);
        assert!(probe.observation.is_none());
    }
}
