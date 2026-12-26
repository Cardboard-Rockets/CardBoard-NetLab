use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    Protocol,
    wireless::{EchoError, EchoReport, ExampleProof, JoinError, Medium},
};
use netlab_topology::{
    EquipmentModel, Profile,
    wireless::{Config, Ipv4, Lesson, NetworkName, Passphrase, Role},
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigError {
    Name,
    Address,
    Password,
    Stale,
    Device,
}

struct Draft {
    original: Option<Config>,
    enabled: bool,
    name: String,
    ipv4: String,
    lesson: Lesson,
    passphrase: String,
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
            passphrase: original
                .as_ref()
                .and_then(|c| c.passphrase.as_ref())
                .map_or("", Passphrase::as_str)
                .into(),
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
                passphrase: if self.lesson == Lesson::Open || self.passphrase.is_empty() {
                    if self.lesson != Lesson::Open
                        && ws
                            .topology
                            .node(node)
                            .is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint))
                    {
                        return Err(ConfigError::Password);
                    }
                    None
                } else {
                    Some(Passphrase::new(&self.passphrase).ok_or(ConfigError::Password)?)
                },
                ipv4: parse_address(&self.ipv4)?,
            })
        } else {
            None
        };
        let before = ws.topology.clone();
        ws.gui_console()
            .cli_set_running_wireless(node, desired)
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
    let (address, prefix) = input
        .split_once('/')
        .map_or((input, None), |(a, p)| (a, Some(p)));
    let address = address.parse().map_err(|_| ConfigError::Address)?;
    let prefix = prefix
        .map(str::parse)
        .transpose()
        .map_err(|_| ConfigError::Address)?
        .or_else(|| crate::classful_prefix(address))
        .ok_or(ConfigError::Address)?;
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
            && (ws
                .topology
                .wireless(node, false)
                .and_then(|c| c.ipv4)
                .is_some()
                || ws.dhcp_address(node).is_some()
                || ws.topology.host_ipv4(node, false).is_some())
            && (role == Role::AccessPoint
                || ws.wireless.access_point(&ws.topology, node).is_some());
        ui.separator();
        let bridged = ws
            .wireless
            .access_point(&ws.topology, node)
            .and_then(|ap| ws.topology.node(ap))
            .is_some_and(|ap| ap.model == Some(EquipmentModel::WirelessAccessPoint));
        ui.label(if bridged {
            tr("Network diagnostics", "Диагностика сети")
        } else {
            tr("Ping inside the access point", "Ping внутри точки доступа")
        });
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
            if !bridged && ui
                .add_enabled(!self.target.trim().is_empty(), egui::Button::new("Ping"))
                .clicked()
            {
                self.run(ws, node);
            }
            if role == Role::Client && ui.add_enabled(!self.target.trim().is_empty(), egui::Button::new(tr("Network ping", "Ping по сети"))).on_hover_text(tr("Uses the authenticated access point and packet pipeline; no physical links are added.", "Используется подключённая точка доступа и пакетный симулятор; кабели в схему не добавляются.")).clicked() {
                use netlab_packet_core::wireless::RoutedError;
                self.observation = None;
                let result = match self.target.trim().parse::<Ipv4Addr>() {
                    Err(_) => tr("Invalid IPv4 address", "Некорректный IPv4").into(),
                    Ok(target) => match ws.wireless.routed_cell(&ws.leased_project(), node) {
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
    dhcp_result: Option<String>,
    mobile_password: String,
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
            Some(Profile::Bridge)
                if ws
                    .topology
                    .node(node)
                    .is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint)) =>
            {
                Role::AccessPoint
            }
            Some(Profile::Computer) => Role::Client,
            Some(Profile::Router) => Role::AccessPoint,
            _ => return,
        };
        let tr = |en, ru| label(locale, en, ru);
        if ws
            .topology
            .node(node)
            .is_some_and(|n| n.model.is_some_and(EquipmentModel::is_mobile_client))
        {
            self.mobile_connection(ui, ws, node, locale);
            if ws.wireless.access_point(&ws.topology, node).is_some() {
                self.probe.show(ui, ws, node, Role::Client, locale);
            }
            return;
        }
        egui::CollapsingHeader::new(wireless_header(locale))
            .id_salt(("wireless", node.get()))
            .default_open(true)
            .show(ui, |ui| {
                ui.label(tr(
                    "Virtual Wi-Fi only. Use a lab-specific passphrase; it is saved in this project.",
                    "Только виртуальный Wi-Fi. Используйте учебный пароль: он сохраняется в проекте.",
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
                        } else if ws.topology.node(node).is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint)) {
                            ui.separator();
                            let associated = ws.topology.nodes().filter(|(client, _)| ws.wireless.access_point(&ws.topology, *client) == Some(node)).count();
                            ui.label(format!("{}: {associated}", tr("Associated clients", "Подключённые клиенты")));
                            ui.label(format!("{}: {}", tr("Ethernet uplink", "Проводной порт"), if ws.topology.link_state(netlab_topology::Endpoint { node, port: 0 }) == Some(netlab_topology::LinkState::Up) { tr("connected", "подключён") } else { tr("disconnected", "не подключён") }));
                        }
                        if ws.topology.wireless(node, false).is_some() && ws.topology.node(node).is_none_or(|n| n.model != Some(EquipmentModel::WirelessAccessPoint)) {
                            self.probe.show(ui, ws, node, role, locale);
                        }
                    });
            });
    }

    /// Scan existing virtual access points, configure just the selected
    /// network, and commit its credentials only on successful association.
    fn connect_mobile(
        ws: &mut Workspace,
        client: NodeId,
        ap: NodeId,
        password: &str,
    ) -> Result<(), JoinError> {
        let config = ws
            .topology
            .wireless(client, false)
            .ok_or(JoinError::ClientUnavailable)?;
        let network = ws
            .topology
            .wireless(ap, false)
            .ok_or(JoinError::AccessPointUnavailable)?;
        let proof = if network.lesson == Lesson::Open {
            ExampleProof::NotNeeded
        } else {
            ExampleProof::Incorrect
        };
        let passphrase = if network.lesson == Lesson::Open {
            None
        } else {
            Some(Passphrase::new(password).ok_or(JoinError::ExampleRejected)?)
        };
        let previous = ws.topology.clone();
        let mut candidate = ws.console_draft();
        candidate
            .cli_set_running_wireless(
                client,
                Some(Config {
                    role: Role::Client,
                    network: network.network.clone(),
                    lesson: network.lesson,
                    passphrase,
                    ipv4: config.ipv4,
                }),
            )
            .map_err(|_| JoinError::ClientUnavailable)?;
        ws.wireless.join(&candidate, client, ap, proof)?;
        ws.commit_console_draft(candidate);
        ws.record_if_changed(previous);
        ws.refresh_dhcp_runtime();
        Ok(())
    }

    fn mobile_connection(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        client: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.heading(tr("Wi-Fi networks", "Сети Wi-Fi"));
        ui.weak(tr(
            "Only virtual networks in this schematic. The lab password is saved in the project; do not use a real password.",
            "Только виртуальные сети этой схемы. Учебный пароль сохраняется в проекте; не используйте настоящий пароль.",
        ));
        if ws.topology.powered(client) != Some(true) {
            ui.label(tr("Device is powered off.", "Устройство выключено."));
            return;
        }
        let mut enabled = ws.topology.wireless(client, false).is_some();
        if ui
            .checkbox(&mut enabled, tr("Wi-Fi enabled", "Wi-Fi включён"))
            .changed()
        {
            let previous = ws.topology.clone();
            let config = if enabled {
                NetworkName::new("NetLab").map(|network| Config {
                    role: Role::Client,
                    network,
                    lesson: Lesson::Open,
                    passphrase: None,
                    ipv4: None,
                })
            } else {
                None
            };
            if ws
                .gui_console()
                .cli_set_running_wireless(client, config)
                .is_ok()
            {
                ws.record_if_changed(previous);
                self.join_error = None;
                self.dhcp_result = None;
            }
        }
        if !enabled {
            return;
        }
        if !ws.topology.wireless_client_available(client) {
            ui.label(tr(
                "Disconnect the Ethernet cable to use the radio.",
                "Отключите Ethernet-кабель, чтобы использовать Wi-Fi.",
            ));
            return;
        }
        if ws.wireless.access_point(&ws.topology, client).is_some() {
            self.connection(ui, ws, client, locale);
            return;
        }
        let points: Vec<_> = ws
            .topology
            .nodes()
            .filter_map(|(id, node)| {
                if ws.topology.powered(id) != Some(true) {
                    return None;
                }
                let cfg = ws.topology.wireless(id, false)?;
                (cfg.role == Role::AccessPoint).then(|| {
                    (
                        id,
                        format!(
                            "{} · {} · {}",
                            cfg.network.as_str(),
                            lesson_name(cfg.lesson, locale),
                            node.name
                        ),
                        cfg.network.clone(),
                        cfg.lesson,
                    )
                })
            })
            .collect();
        if self
            .target
            .is_some_and(|id| !points.iter().any(|(ap, _, _, _)| *ap == id))
        {
            self.target = None;
            self.mobile_password.clear();
            self.join_error = None;
        }
        if points.is_empty() {
            ui.label(tr(
                "No active access points. Configure and enable an AP on the schematic.",
                "Нет активных точек доступа. Настройте и включите точку доступа на схеме.",
            ));
            return;
        }
        egui::ComboBox::from_id_salt(("mobile-networks", client.get()))
            .selected_text(
                self.target
                    .and_then(|id| points.iter().find(|row| row.0 == id))
                    .map_or_else(
                        || tr("Select network", "Выберите сеть").into(),
                        |row| row.1.clone(),
                    ),
            )
            .width(230.0)
            .show_ui(ui, |ui| {
                for (id, caption, network, lesson) in &points {
                    if ui
                        .selectable_value(&mut self.target, Some(*id), caption)
                        .changed()
                    {
                        self.join_error = None;
                        self.mobile_password = ws
                            .topology
                            .wireless(client, false)
                            .filter(|cfg| cfg.network == *network && cfg.lesson == *lesson)
                            .and_then(|cfg| cfg.passphrase.as_ref())
                            .map_or("", Passphrase::as_str)
                            .to_owned();
                    }
                }
            });
        if let Some((ap, _, _, lesson)) = self
            .target
            .and_then(|id| points.iter().find(|row| row.0 == id))
        {
            if *lesson != Lesson::Open {
                ui.label(tr("Network password", "Пароль сети"));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.mobile_password)
                            .password(true)
                            .char_limit(63),
                    )
                    .changed()
                {
                    self.join_error = None;
                }
            }
            if ui.button(tr("Connect", "Подключиться")).clicked() {
                self.join_error =
                    Self::connect_mobile(ws, client, *ap, &self.mobile_password).err();
                self.dhcp_result = None;
                if self.join_error.is_none() && ws.topology.dhcp_client(client, false) {
                    self.dhcp_result = Some(
                        ws.acquire_ipv4(client)
                            .map(|_| tr("DHCP address received", "IP получен по DHCP").to_owned())
                            .unwrap_or_else(|e| e.message(locale)),
                    );
                }
            }
        }
        if let Some(error) = self.join_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match error {
                    JoinError::ExampleRejected => {
                        tr("Incorrect network password.", "Неверный пароль сети.")
                    }
                    JoinError::AccessPointUnavailable => {
                        tr("Access point unavailable.", "Точка доступа недоступна.")
                    }
                    JoinError::AccessPointFull | JoinError::WorkspaceFull => {
                        tr("Association limit reached.", "Достигнут лимит подключений.")
                    }
                    _ => tr(
                        "Cannot associate with this network.",
                        "Не удалось подключиться к этой сети.",
                    ),
                },
            );
        }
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
            if ws
                .topology
                .node(node)
                .is_none_or(|n| n.model != Some(EquipmentModel::WirelessAccessPoint))
            {
                ui.label(tr(
                    "Radio IPv4/prefix (optional)",
                    "IPv4/префикс Wi-Fi (необязательно)",
                ));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut draft.ipv4)
                            .hint_text("192.0.2.11/24")
                            .char_limit(18)
                            .desired_width(160.0),
                    )
                    .lost_focus()
                {
                    crate::autofill_ipv4_prefix(&mut draft.ipv4);
                }
            }
            egui::ComboBox::from_id_salt(("wireless-mode", node.get()))
                .selected_text(lesson_name(draft.lesson, locale))
                .show_ui(ui, |ui| {
                    for lesson in [Lesson::Open, Lesson::Wpa, Lesson::Wpa2, Lesson::Wpa3] {
                        ui.selectable_value(&mut draft.lesson, lesson, lesson_name(lesson, locale));
                    }
                });
            if draft.lesson != Lesson::Open {
                ui.label(tr(
                    "Lab passphrase (8–63 bytes)",
                    "Учебный пароль (8–63 байта)",
                ));
                ui.add(
                    egui::TextEdit::singleline(&mut draft.passphrase)
                        .password(true)
                        .char_limit(63)
                        .desired_width(160.0),
                );
            }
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
                    .gui_console()
                    .cli_copy_running_to_startup(node)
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
                    ConfigError::Password => tr("Enter a lab passphrase of 8–63 bytes.", "Введите учебный пароль от 8 до 63 байт."),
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
            if ws
                .topology
                .node(ap)
                .is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint))
            {
                if !ws.topology.wireless_client_available(client) {
                    ui.label(tr(
                        "Disconnect Ethernet to use Wi-Fi.",
                        "Отключите Ethernet, чтобы использовать Wi-Fi.",
                    ));
                } else {
                    if let Some(lease) = ws.dhcp_address(client) {
                        ui.label(format!(
                            "IPv4 (DHCP): {}/{}",
                            lease.lease.address, lease.prefix
                        ));
                    }
                    if ui
                        .button(tr(
                            "Obtain IP address automatically (DHCP)",
                            "Получить IP автоматически (DHCP)",
                        ))
                        .clicked()
                    {
                        self.dhcp_result = Some(if ws.auto_ipv4(client, true) {
                            ws.acquire_ipv4(client)
                                .map(|_| {
                                    tr("DHCP address received", "IP получен по DHCP").to_owned()
                                })
                                .unwrap_or_else(|e| e.message(locale))
                        } else {
                            tr("Cannot enable DHCP", "Не удалось включить DHCP").to_owned()
                        });
                    }
                    if let Some(result) = &self.dhcp_result {
                        ui.label(result);
                    }
                }
            }
            if ui.button(tr("Disconnect", "Отключиться")).clicked() {
                ws.wireless.disconnect(client);
                ws.refresh_dhcp_runtime();
                self.dhcp_result = None;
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
                "Add and enable an access point first.",
                "Сначала добавьте и включите точку доступа.",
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
                        .selectable_value(
                            &mut self.target,
                            Some(ap),
                            format!(
                                "{} · {}",
                                device_label(ws, ap),
                                ws.topology
                                    .wireless(ap, false)
                                    .map_or("", |cfg| cfg.network.as_str())
                            ),
                        )
                        .changed()
                    {
                        self.join_error = None;
                        self.matching = false;
                    }
                }
            });
        let dedicated = self
            .target
            .and_then(|id| ws.topology.node(id))
            .is_some_and(|n| n.model == Some(EquipmentModel::WirelessAccessPoint));
        if lesson != Lesson::Open
            && !dedicated
            && config.passphrase.is_none()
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
            if self.join_error.is_none() {
                ws.refresh_dhcp_runtime();
            }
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
                        "The passphrase or classroom example did not match.",
                        "Пароль или учебный пример не совпал.",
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
#[path = "../examples/support/bob_lab.rs"]
mod bob_lab;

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
    fn radio_lease_does_not_depend_on_which_client_joins_first() {
        use netlab_topology::{Command, DhcpPool, Endpoint, HostIpv4};
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Laptop));
        let laptop = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::Smartphone));
        let phone = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::WirelessAccessPoint));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        let end = |node| Endpoint { node, port: 0 };
        let before = ws.topology.clone();
        ws.topology
            .apply(Command::Connect {
                a: end(ap),
                b: end(server),
                cable: None,
            })
            .unwrap();
        let ip = |last| Ipv4Addr::new(192, 168, 44, last);
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new(ip(6), 24, 8, None, None, &[]).unwrap()),
            )
            .unwrap();
        ws.record_if_changed(before);
        let mut draft = Draft::load(&ws, ap);
        draft.enabled = true;
        draft.name = "Order lab".into();
        draft.apply(&mut ws, ap, Role::AccessPoint).unwrap();
        Editor::connect_mobile(&mut ws, phone, ap, "").unwrap();
        ws.acquire_ipv4(phone).unwrap();
        let old = ws.dhcp_address(phone).unwrap();
        Editor::connect_mobile(&mut ws, laptop, ap, "").unwrap();
        assert_eq!(ws.dhcp_address(phone), Some(old));
        ws.acquire_ipv4(laptop).unwrap();
        let second = ws.dhcp_address(laptop).unwrap();
        ws.wireless.disconnect(phone);
        ws.refresh_dhcp_runtime();
        assert!(ws.dhcp_address(phone).is_none());
        assert_eq!(ws.dhcp_address(laptop), Some(second));
        // Allocator high-water changes must not turn a live association into
        // a new radio session or invalidate a valid DORA path.
        assert!(ws.add(Kind::Pc));
        assert_eq!(ws.dhcp_address(laptop), Some(second));
        let (uplink, _) = ws.topology.link_at(end(ap)).unwrap();
        assert!(ws.change(Command::Disconnect(uplink)));
        assert!(ws.dhcp_address(laptop).is_none());
    }

    #[test]
    fn bob_lab_dhcp_never_leases_switch_management_svi_address() {
        use netlab_topology::{DhcpPool, Endpoint};
        let (mut project, [_, _, _, server, _, laptop, ..]) = bob_lab::build();
        let ip = |last| Ipv4Addr::new(192, 168, 44, last);
        project
            .set_running_dhcp_pool(
                Endpoint {
                    node: server,
                    port: 0,
                },
                Some(DhcpPool::new(ip(55), 24, 2, Some(ip(5)), Some(ip(2)), &[]).unwrap()),
            )
            .unwrap();
        let mut ws = Workspace::with_topology(project).unwrap();
        ws.acquire_ipv4(laptop).unwrap();
        assert_eq!(ws.dhcp_address(laptop).unwrap().lease.address, ip(56));
    }

    #[test]
    fn bob_lab_wired_and_wireless_dhcp_dns_http_icmp_and_acl() {
        use netlab_topology::acl;
        let (
            project,
            [
                router,
                _switch,
                internet_server,
                _local_server,
                admin,
                a,
                b,
                c,
                wireless_laptop,
                phone,
                console,
                ap,
            ],
        ) = bob_lab::build();
        let mut ws = Workspace::with_topology(project).unwrap();
        let wired = [a, b, c];
        let lan = |last| Ipv4Addr::new(192, 168, 44, last);
        let external = Ipv4Addr::new(8, 8, 8, 8);
        for client in wired {
            ws.acquire_ipv4(client).unwrap();
        }
        let wired_leases = wired.map(|client| ws.dhcp_address(client).unwrap().lease.address);
        assert_eq!(wired_leases, [lan(6), lan(7), lan(8)]);
        assert_eq!(
            Editor::connect_mobile(&mut ws, phone, ap, "wrong-password"),
            Err(JoinError::ExampleRejected)
        );
        assert!(ws.dhcp_address(phone).is_none());
        Editor::connect_mobile(&mut ws, wireless_laptop, ap, bob_lab::PASSWORD).unwrap();
        ws.acquire_ipv4(wireless_laptop).unwrap();
        Editor::connect_mobile(&mut ws, phone, ap, bob_lab::PASSWORD).unwrap();
        ws.acquire_ipv4(phone).unwrap();
        let wireless_ips =
            [wireless_laptop, phone].map(|client| ws.dhcp_address(client).unwrap().lease.address);
        assert_eq!(wireless_ips, [lan(9), lan(10)]);
        assert_eq!(
            wired.map(|client| ws.dhcp_address(client).unwrap().lease.address),
            wired_leases
        );
        assert_eq!(
            crate::canvas_ui::radio_links(&ws.topology, &ws.wireless),
            vec![(wireless_laptop, ap), (phone, ap)]
        );
        let url = netlab_packet_core::http::Url::parse("http://google").unwrap();
        for client in [admin, wired[0], wired[1], wired[2], wireless_laptop, phone] {
            let mut view = crate::pc::ComputerDesktop::default();
            let result = view.command(&mut ws, client, "ping -n 2 google", Locale::En);
            assert!(
                result.last().unwrap().contains("Received: 2"),
                "{client:?}: {result:?}"
            );
            let svi = view.command(&mut ws, client, "ping -n 2 sw0", Locale::En);
            assert!(
                svi.last().unwrap().contains("Received: 2"),
                "SVI {client:?}: {svi:?}"
            );
            let result = view.command(&mut ws, client, "tracert -h 4 google", Locale::En);
            assert!(
                result.iter().any(|line| line.contains("192.168.44.5")),
                "{result:?}"
            );
            assert!(
                result.iter().any(|line| line.contains("8.8.8.8")),
                "{result:?}"
            );
            for (name, ip) in [
                ("google", external),
                ("r0", lan(5)),
                ("server0", lan(2)),
                ("sw0", lan(55)),
            ] {
                let lines = view.command(&mut ws, client, &format!("nslookup {name}"), Locale::En);
                assert!(
                    lines.iter().any(|line| line.contains(&ip.to_string())),
                    "{lines:?}"
                );
            }
            let visit = ws.visit(client, &url);
            assert!(visit.dns.is_some() && visit.tcp.is_some(), "{visit:?}");
            assert_eq!(visit.result.unwrap().body, "<h1>Offline lab website</h1>");
        }
        for (source, target) in [
            (internet_server, wireless_ips[1]),
            (phone, external),
            (wired[0], wireless_ips[1]),
            (wireless_laptop, wired_leases[0]),
        ] {
            let mut probe = ws.start_pdu_ipv4(source, target).unwrap();
            while probe.step() {}
            assert!(probe.view().rtt.is_some(), "{source:?} -> {target}");
        }
        // Both GUI-browser and CLI traffic must honor the same real router ACL.
        let mut deny = acl::List::new(acl::Kind::Extended);
        for (verdict, source) in [
            (acl::Verdict::Deny, acl::Address::host(wireless_ips[1])),
            (acl::Verdict::Permit, acl::Address::ANY),
        ] {
            deny.append(acl::Rule {
                verdict,
                protocol: acl::Protocol::Ip,
                source,
                destination: acl::Address::ANY,
                source_port: acl::Port::Any,
                destination_port: acl::Port::Any,
            })
            .unwrap();
        }
        let mut config = acl::Config::default();
        config.set_list("BLOCK_PHONE".into(), deny).unwrap();
        config
            .assign(0, acl::Direction::In, Some("BLOCK_PHONE"))
            .unwrap();
        let before = ws.topology.clone();
        ws.topology.set_running_acl(router, config).unwrap();
        ws.record_if_changed(before);
        let mut view = crate::pc::ComputerDesktop::default();
        let denied = view.command(&mut ws, phone, "ping -n 2 google", Locale::En);
        assert!(denied.last().unwrap().contains("Received: 0"), "{denied:?}");
        assert!(ws.visit(phone, &url).result.is_err());
        assert_eq!(ws.visit(admin, &url).result.unwrap().status, 200);
        // No real WAN, synthetic AP ports or LAPTOP-Console IP path persisted.
        assert_eq!(ws.topology.links().count(), 9);
        assert_eq!(ws.topology.node(phone).unwrap().ports().iter().count(), 0);
        assert!(ws.topology.host_ipv4(phone, false).is_none());
        assert!(ws.dhcp_address(console).is_none());
        ws.wireless.disconnect(phone);
        ws.refresh_dhcp_runtime();
        assert_eq!(
            crate::canvas_ui::radio_links(&ws.topology, &ws.wireless),
            vec![(wireless_laptop, ap)]
        );
        assert!(ws.dhcp_address(phone).is_none());
    }

    #[test]
    fn mobile_clients_scan_authenticate_and_use_real_dhcp_dns_and_icmp() {
        use netlab_topology::{Command, DhcpPool, Endpoint, HostIpv4};
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Laptop));
        let laptop = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::Smartphone));
        let phone = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::WirelessAccessPoint));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        assert_eq!(ws.topology.node(laptop).unwrap().ports().iter().count(), 2);
        assert_eq!(ws.topology.node(phone).unwrap().ports().iter().count(), 0);
        let endpoint = |node| Endpoint { node, port: 0 };
        assert!(!ws.change(Command::Connect {
            a: endpoint(phone),
            b: endpoint(server),
            cable: None
        }));
        assert!(ws.change(Command::Connect {
            a: endpoint(ap),
            b: endpoint(server),
            cable: None
        }));
        for client in [laptop, phone] {
            assert!(ws.topology.dhcp_client(client, false));
            assert_eq!(
                ws.topology.wireless(client, false).unwrap().role,
                Role::Client
            );
            assert!(ws.wireless.access_point(&ws.topology, client).is_none());
        }
        let ip = |last| Ipv4Addr::new(192, 168, 71, last);
        let before = ws.topology.clone();
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                endpoint(server),
                Some(DhcpPool::new(ip(10), 24, 6, None, Some(ip(2)), &[]).unwrap()),
            )
            .unwrap();
        let name = netlab_topology::DnsName::parse("lab.test").unwrap();
        let record = netlab_topology::DnsRecord {
            address: ip(2),
            ttl: 30,
        };
        let mut dns = netlab_topology::DnsConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(dns.zone.put(name.clone(), record));
        ws.topology
            .set_running_dns_config(server, Some(dns))
            .unwrap();
        ws.record_if_changed(before);
        let mut draft = Draft::load(&ws, ap);
        draft.enabled = true;
        draft.name = "Lab Wi-Fi".into();
        draft.lesson = Lesson::Wpa2;
        draft.passphrase = "lab-password".into();
        draft.apply(&mut ws, ap, Role::AccessPoint).unwrap();
        assert!(ws.acquire_ipv4(phone).is_err());
        assert_eq!(
            ws.wireless
                .join(&ws.topology, phone, ap, ExampleProof::Matching),
            Err(JoinError::NetworkMismatch)
        );
        let before = ws.topology.clone();
        assert_eq!(
            Editor::connect_mobile(&mut ws, phone, ap, "bad-password"),
            Err(JoinError::ExampleRejected)
        );
        assert_eq!(before, ws.topology);
        Editor::connect_mobile(&mut ws, laptop, ap, "lab-password").unwrap();
        Editor::connect_mobile(&mut ws, phone, ap, "lab-password").unwrap();
        ws.acquire_ipv4(laptop).unwrap();
        ws.acquire_ipv4(phone).unwrap();
        let laptop_ip = ws.dhcp_address(laptop).unwrap().lease.address;
        let phone_ip = ws.dhcp_address(phone).unwrap().lease.address;
        assert_ne!(laptop_ip, phone_ip);
        for (client, peer) in [(laptop, phone_ip), (phone, laptop_ip)] {
            let mut pc = crate::pc::ComputerDesktop::default();
            let ping = pc.command(&mut ws, client, &format!("ping -n 2 {peer}"), Locale::En);
            assert!(ping.last().unwrap().contains("Received: 2"), "{ping:?}");
            let ping = pc.command(&mut ws, client, "ping -n 2 lab.test", Locale::En);
            assert!(ping.last().unwrap().contains("Received: 2"), "{ping:?}");
            let config = pc.command(&mut ws, client, "ipconfig /all", Locale::En);
            assert!(config.iter().any(|line| line.contains("Wi-Fi: associated")));
            let route = pc.command(&mut ws, client, "route print", Locale::En);
            assert!(route.iter().any(|line| line.contains("Wi-Fi")));
        }
        assert!(
            netlab_packet_core::project_echo(&ws.bridged_project(), server, phone_ip)
                .unwrap()
                .rtt
                .is_some()
        );
        // Projection never alters the editable model and connections.
        assert_eq!(
            ws.topology.node(phone).unwrap().model,
            Some(EquipmentModel::Smartphone)
        );
        assert_eq!(ws.topology.links().count(), 1);
        assert!(ws.topology.host_ipv4(phone, false).is_none());
        assert!(ws.wireless.disconnect(phone));
        ws.refresh_dhcp_runtime();
        assert!(ws.dhcp_address(phone).is_none());
        assert!(
            ws.wireless
                .routed_cell(&ws.leased_project(), phone)
                .is_err()
        );
        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let reopened = netlab_project_format::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        assert_eq!(reopened, ws.topology);
        let mut reopened = Workspace::with_topology(reopened).unwrap();
        assert!(
            reopened
                .wireless
                .access_point(&reopened.topology, laptop)
                .is_none()
        );
        assert!(
            reopened
                .topology
                .wireless(phone, false)
                .unwrap()
                .passphrase
                .is_some()
        );
        Editor::connect_mobile(&mut reopened, phone, ap, "lab-password").unwrap();
        reopened.acquire_ipv4(phone).unwrap();
        let response = crate::pc::ComputerDesktop::default().command(
            &mut reopened,
            phone,
            "ping -n 2 lab.test",
            Locale::En,
        );
        assert!(
            response.last().unwrap().contains("Received: 2"),
            "{response:?}"
        );
        // Optional wired laptop interface takes priority over its radio.
        assert!(reopened.add(Kind::Pc));
        let wired = reopened.selected.unwrap();
        Editor::connect_mobile(&mut reopened, laptop, ap, "lab-password").unwrap();
        assert!(reopened.change(Command::Connect {
            a: endpoint(laptop),
            b: endpoint(wired),
            cable: None
        }));
        assert!(
            reopened
                .wireless
                .access_point(&reopened.topology, laptop)
                .is_none()
        );
        assert_eq!(
            Editor::connect_mobile(&mut reopened, laptop, ap, "lab-password"),
            Err(JoinError::ClientUnavailable)
        );
    }

    #[test]
    fn static_smartphone_pdu_uses_radio_and_never_invents_ethernet() {
        use netlab_topology::{Command, Endpoint, HostIpv4};
        let mut ws = Workspace::new();
        assert!(ws.add_model(EquipmentModel::Smartphone));
        let phone = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::WirelessAccessPoint));
        let ap = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let wired = ws.selected.unwrap();
        let endpoint = |node| Endpoint { node, port: 0 };
        assert!(ws.change(Command::Connect {
            a: endpoint(ap),
            b: endpoint(wired),
            cable: None
        }));
        let before = ws.topology.clone();
        let ip = |last| Ipv4Addr::new(192, 168, 79, last);
        ws.topology
            .set_running_host_ipv4(wired, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_host_ipv4(phone, Some(HostIpv4::new(ip(3), 24).unwrap()))
            .unwrap();
        ws.record_if_changed(before);
        let mut draft = Draft::load(&ws, ap);
        draft.enabled = true;
        draft.name = "Static Lab".into();
        draft.apply(&mut ws, ap, Role::AccessPoint).unwrap();
        Editor::connect_mobile(&mut ws, phone, ap, "").unwrap();
        assert!(
            ws.dhcp.is_none(),
            "test must not accidentally use DHCP packet runtime"
        );
        for (source, dest) in [(phone, ip(2)), (wired, ip(3))] {
            let mut session = ws.start_pdu_ipv4(source, dest).unwrap();
            while session.step() {}
            assert!(session.view().rtt.is_some());
        }
        assert_eq!(ws.topology.node(phone).unwrap().ports().iter().count(), 0);
        ws.wireless.disconnect(phone);
        ws.refresh_dhcp_runtime();
        let result = ws.start_pdu_ipv4(wired, ip(3));
        if let Ok(mut session) = result {
            while session.step() {}
            assert_eq!(session.view().rtt, None);
        }
    }

    #[test]
    fn mobile_physical_config_desktop_panels_render_both_locales() {
        let mut ws = Workspace::new();
        let ctx = egui::Context::default();
        for model in [EquipmentModel::Laptop, EquipmentModel::Smartphone] {
            assert!(ws.add_model(model));
            let id = ws.selected.unwrap();
            for locale in [Locale::Ru, Locale::En] {
                let mut editor = Editor::default();
                let mut pc = crate::pc::ComputerDesktop::default();
                let mut voice = crate::voip_ui::Editor::default();
                for page in [0, 1, 2] {
                    let before = ws.topology.clone();
                    let output = ctx.run(egui::RawInput::default(), |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| match page {
                            0 => crate::physical_ui::show(ui, &mut ws, id, locale),
                            1 => pc.show(ui, &mut ws, id, locale, None, &mut voice, &mut editor),
                            _ => editor.show(ui, &mut ws, id, locale),
                        });
                    });
                    assert!(!output.shapes.is_empty());
                    assert_eq!(before, ws.topology);
                }
            }
        }
    }

    #[test]
    fn dedicated_ap_authentication_dhcp_and_bidirectional_packet_forwarding() {
        use netlab_topology::{Applied, Command, DhcpPool, Endpoint, HostIpv4, Position};
        let mut ws = Workspace::new();
        let Applied::NodeAdded(ap) = ws
            .topology
            .apply(Command::AddModel {
                model: EquipmentModel::WirelessAccessPoint,
                name: "Lab AP".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(ws.topology.node(ap).unwrap().ports().iter().count(), 1);
        assert!(ws.add(Kind::Pc));
        let client = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let rejected = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        let end = |node| Endpoint { node, port: 0 };
        ws.topology
            .apply(Command::Connect {
                a: end(ap),
                b: end(server),
                cable: None,
            })
            .unwrap();
        let ip = |last| Ipv4Addr::new(192, 168, 31, last);
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new(ip(10), 24, 5, None, Some(ip(2)), &[]).unwrap()),
            )
            .unwrap();
        let name = netlab_topology::DnsName::parse("lab.test").unwrap();
        let record = netlab_topology::DnsRecord {
            address: ip(2),
            ttl: 60,
        };
        let mut dns = netlab_topology::DnsConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(dns.zone.put(name.clone(), record));
        ws.topology
            .set_running_dns_config(server, Some(dns))
            .unwrap();
        for (id, role, ssid, password) in [
            (ap, Role::AccessPoint, "Lab", "lab-password"),
            (client, Role::Client, "Lab", "lab-password"),
            (rejected, Role::Client, "Other", "bad-password"),
        ] {
            let mut draft = Draft::load(&ws, id);
            draft.enabled = true;
            draft.name = ssid.into();
            draft.lesson = Lesson::Wpa2;
            draft.passphrase = password.into();
            draft.apply(&mut ws, id, role).unwrap();
        }
        assert!(ws.auto_ipv4(client, true));
        assert!(ws.auto_ipv4(rejected, true));
        assert_eq!(
            ws.wireless
                .join(&ws.topology, rejected, ap, ExampleProof::Matching),
            Err(JoinError::NetworkMismatch)
        );
        let mut draft = Draft::load(&ws, rejected);
        draft.name = "Lab".into();
        draft.apply(&mut ws, rejected, Role::Client).unwrap();
        assert_eq!(
            ws.wireless
                .join(&ws.topology, rejected, ap, ExampleProof::Matching),
            Err(JoinError::ExampleRejected)
        );
        ws.wireless
            .join(&ws.topology, client, ap, ExampleProof::Incorrect)
            .unwrap();
        ws.acquire_ipv4(client).unwrap();
        let lease = ws.dhcp_address(client).unwrap().lease.address;
        assert_eq!(lease, ip(10));
        assert_eq!(
            ws.lookup_dns(client, &name).unwrap(),
            netlab_packet_core::dns::Outcome::Address(record)
        );
        assert!(ws.acquire_ipv4(rejected).is_err());
        assert_eq!(ws.topology.links().count(), 1);
        assert!(ws.topology.host_ipv4(client, false).is_none());
        let cell = ws
            .wireless
            .routed_cell(&ws.leased_project(), client)
            .unwrap();
        assert!(cell.echo(ip(2)).unwrap().rtt.is_some());
        assert!(
            netlab_packet_core::project_echo(&ws.bridged_project(), server, lease)
                .unwrap()
                .rtt
                .is_some()
        );
        assert!(ws.wireless.disconnect(client));
        ws.refresh_dhcp_runtime();
        assert!(ws.dhcp_address(client).is_none());
        assert!(
            ws.wireless
                .routed_cell(&ws.leased_project(), client)
                .is_err()
        );
        ws.topology.copy_running_to_startup(ap).unwrap();
        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let reopened = netlab_project_format::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        assert_eq!(reopened, ws.topology);
        assert_eq!(
            reopened.node(ap).unwrap().model,
            Some(EquipmentModel::WirelessAccessPoint)
        );
        assert!(reopened.wireless(ap, true).unwrap().passphrase.is_some());
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor::default();
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| editor.show(ui, &mut ws, ap, locale));
            });
            assert!(!out.shapes.is_empty());
        }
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
