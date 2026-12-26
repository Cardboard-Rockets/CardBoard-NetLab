mod call;

use crate::{ConfigDraft, Locale, NodeId, Workspace, egui, pc, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Profile,
    voip::{
        Config, ControllerAddress, Extension, Lesson, MAX_EXTENSION_DIGITS, PowerSource,
        PowerStatus,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfigError {
    Address,
    Extension,
    Stale,
    Device,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Controller,
    Phone,
}

struct Draft {
    original: Option<Config>,
    enabled: bool,
    address: String,
    extension: String,
    lesson: Lesson,
}

impl Draft {
    fn load(ws: &Workspace, node: NodeId) -> Self {
        let original = ws.topology.voip(node, false).cloned();
        let (address, extension, lesson) = match &original {
            Some(Config::Phone {
                controller,
                extension,
                lesson,
            }) => (
                controller.get().to_string(),
                extension.as_str().to_owned(),
                *lesson,
            ),
            Some(Config::Controller { lesson }) => (String::new(), String::new(), *lesson),
            Some(Config::Cme { .. }) => (String::new(), String::new(), Lesson::Sccp),
            None => (String::new(), String::new(), Lesson::Sip),
        };
        Self {
            enabled: original.is_some(),
            original,
            address,
            extension,
            lesson,
        }
    }

    fn apply(&self, ws: &mut Workspace, node: NodeId, role: Role) -> Result<(), ConfigError> {
        if self.original.as_ref() != ws.topology.voip(node, false) {
            return Err(ConfigError::Stale);
        }
        let desired = match (self.enabled, role) {
            (false, _) => None,
            (true, Role::Controller) => Some(Config::Controller {
                lesson: self.lesson,
            }),
            (true, Role::Phone) => Some(Config::Phone {
                controller: self
                    .address
                    .trim()
                    .parse()
                    .ok()
                    .and_then(ControllerAddress::new)
                    .ok_or(ConfigError::Address)?,
                extension: Extension::new(self.extension.trim()).ok_or(ConfigError::Extension)?,
                lesson: self.lesson,
            }),
        };
        let before = ws.topology.clone();
        ws.topology
            .cli_set_running_voip(node, desired)
            .map_err(|_| ConfigError::Device)?;
        ws.record_if_changed(before);
        Ok(())
    }
}

fn mode(lesson: Lesson) -> &'static str {
    match lesson {
        Lesson::Sip => "SIP",
        Lesson::Sccp => "SCCP",
    }
}

fn summary(settings: Option<&Config>, locale: Locale) -> String {
    match settings {
        None => label(locale, "off", "выключено").to_owned(),
        Some(Config::Controller { lesson }) => mode(*lesson).to_owned(),
        Some(Config::Cme { settings }) => format!(
            "CME / SCCP · {} · {} DN",
            settings
                .source
                .map_or("-".into(), |ip| ip.get().to_string()),
            settings.numbers.len()
        ),
        Some(Config::Phone {
            controller,
            extension,
            lesson,
        }) => {
            format!(
                "{} · {} · {}",
                extension.as_str(),
                controller.get(),
                mode(*lesson)
            )
        }
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    error: Option<ConfigError>,
    call: call::Controls,
    phone_address: ConfigDraft,
    phone_gateway: ConfigDraft,
    phone_dhcp_error: Option<(u64, crate::services::DhcpProblem)>,
}

impl Editor {
    fn show_phone_network(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        use crate::services::DhcpProblem;
        let tr = |en, ru| label(locale, en, ru);
        let mut automatic = ws.topology.dhcp_client(node, false);
        if ui
            .checkbox(
                &mut automatic,
                tr("Automatic IPv4 (DHCP)", "Автоматический IPv4 (DHCP)"),
            )
            .changed()
        {
            ws.auto_ipv4(node, automatic);
            self.phone_dhcp_error = None;
        }
        if !ws.topology.dhcp_client(node, false) {
            pc::show_ip_config(
                ui,
                ws,
                node,
                &mut self.phone_address,
                &mut self.phone_gateway,
                locale,
            );
            return;
        }
        let active = ws.dhcp_address(node).is_some();
        let result = ui
            .horizontal_wrapped(|ui| {
                if !active {
                    return ui
                        .button(tr("Request IPv4", "Запросить IPv4"))
                        .clicked()
                        .then(|| ws.acquire_ipv4(node).map(|_| ()));
                }
                if ui.button(tr("Renew", "Продлить")).clicked() {
                    Some(ws.renew_ipv4(node).map(|_| ()))
                } else if ui.button(tr("Release", "Освободить")).clicked() {
                    Some(ws.release_ipv4(node).and_then(|sent| {
                        if sent {
                            Ok(())
                        } else {
                            Err(DhcpProblem::ReleaseNotDelivered)
                        }
                    }))
                } else {
                    None
                }
            })
            .inner;
        if let Some(result) = result {
            self.phone_dhcp_error = result.err().map(|error| (ws.revision, error));
        }
        if let Some(lease) = ws.dhcp_address(node) {
            ui.label(format!("IPv4: {}/{}", lease.lease.address, lease.prefix));
            if let Some(server) = lease.tftp_server {
                ui.label(format!("TFTP: {server}"));
            }
        } else {
            ui.label(tr("No active lease", "Нет активной аренды"));
        }
        if let Some((revision, error)) = self.phone_dhcp_error
            && revision == ws.revision
        {
            ui.colored_label(ui.visuals().error_fg_color, error.message(locale));
        } else if !active
            && let Some(crate::phone_boot::Outcome::DhcpFailed(error)) =
                ws.phone_boot.outcome(ws.revision, node)
        {
            ui.colored_label(ui.visuals().error_fg_color, error.message(locale));
        }
    }

    pub(super) fn show_phone(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::ScrollArea::vertical()
            .id_salt(("hardware-phone", node.get()))
            .show(ui, |ui| {
                ui.label(tr(
                    "Offline lesson. No real calls or microphone.",
                    "Учебный режим. Без реальных звонков и микрофона.",
                ));
                self.call.show(ui, ws, node, locale);
                ui.separator();
                let powered = ws.topology.powered(node) == Some(true);
                if ui
                    .button(if powered {
                        tr("Power off", "Выключить")
                    } else {
                        tr("Power on", "Включить")
                    })
                    .clicked()
                {
                    let before = ws.topology.clone();
                    if ws.topology.set_power(node, !powered).is_ok() {
                        ws.record_if_changed(before);
                    }
                }
                phone_power(ui, ws, node, locale);
                egui::CollapsingHeader::new(tr("Network settings", "Настройки сети"))
                    .id_salt(("phone-ipv4", node.get()))
                    .default_open(ws.topology.host_ipv4(node, false).is_none())
                    .show(ui, |ui| {
                        self.show_phone_network(ui, ws, node, locale);
                    });
                egui::CollapsingHeader::new(tr("Phone settings", "Настройки телефона"))
                    .id_salt(("phone-config", node.get()))
                    .default_open(ws.topology.voip(node, false).is_none())
                    .show(ui, |ui| {
                        self.configuration(ui, ws, node, Role::Phone, locale)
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
        let role = match ws.topology.node(node).map(|n| n.profile) {
            Some(Profile::Router) => Role::Controller,
            Some(Profile::Computer) => Role::Phone,
            _ => return,
        };
        let tr = |en, ru| label(locale, en, ru);
        egui::CollapsingHeader::new(tr("Virtual phone", "Учебная телефония"))
            .id_salt(("voip-panel", node.get()))
            .default_open(true)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("voip-scroll", node.get()))
                    .max_height(248.0)
                    .show(ui, |ui| {
                        ui.label(tr(
                            "Offline lesson. No real calls or microphone.",
                            "Учебный режим. Без реальных звонков и микрофона.",
                        ));
                        self.configuration(ui, ws, node, role, locale);
                        if role == Role::Phone {
                            self.call.show(ui, ws, node, locale);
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
        if let Some(Config::Cme { settings }) = ws.topology.voip(node, false) {
            ui.strong(tr("CME controller", "Контроллер CME"));
            ui.label(summary(ws.topology.voip(node, false), locale));
            ui.label(tr("Use telephony-service, ephone-dn and dial-peer voice in CLI to edit this controller.",
                "Для настройки используйте telephony-service, ephone-dn и dial-peer voice в CLI."));
            for (id, number) in &settings.numbers {
                ui.label(format!("DN {id}: {}", number.as_str()));
            }
            for (id, peer) in &settings.peers {
                ui.label(format!(
                    "Peer {id}: {} → {}",
                    peer.pattern.as_deref().unwrap_or("-"),
                    peer.target.map_or("-".into(), |ip| ip.get().to_string())
                ));
            }
            return;
        }
        let draft = self.draft.get_or_insert_with(|| Draft::load(ws, node));
        ui.strong(match role {
            Role::Controller => tr("Call controller", "Контроллер звонков"),
            Role::Phone => tr("Phone", "Телефон"),
        });
        for (is_startup, heading) in [
            (false, tr("Running", "Текущая")),
            (true, tr("Startup", "Стартовая")),
        ] {
            ui.label(format!(
                "{heading}: {}",
                summary(ws.topology.voip(node, is_startup), locale)
            ));
        }
        if ui
            .checkbox(
                &mut draft.enabled,
                tr("Enable the lesson", "Включить телефонию"),
            )
            .changed()
        {
            self.error = None;
        }
        if draft.enabled {
            ui.label(tr("Lesson mode", "Режим урока"));
            egui::ComboBox::from_id_salt(("voip-mode", node.get()))
                .selected_text(mode(draft.lesson))
                .show_ui(ui, |ui| {
                    for lesson in [Lesson::Sip, Lesson::Sccp] {
                        ui.selectable_value(&mut draft.lesson, lesson, mode(lesson));
                    }
                });
            if role == Role::Phone {
                ui.label(tr("Controller IPv4", "IPv4 контроллера"));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut draft.address)
                            .hint_text("192.0.2.1")
                            .char_limit(15)
                            .desired_width(130.0),
                    )
                    .changed()
                    && self.error == Some(ConfigError::Address)
                {
                    self.error = None;
                }
                ui.label(tr("Extension (2–6 digits)", "Внутренний номер (2–6 цифр)"));
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut draft.extension)
                            .hint_text("001")
                            .char_limit(MAX_EXTENSION_DIGITS)
                            .desired_width(95.0),
                    )
                    .changed()
                    && self.error == Some(ConfigError::Extension)
                {
                    self.error = None;
                }
            }
        }

        let mut reload = false;
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Apply", "Применить")).clicked() {
                self.error = draft.apply(ws, node, role).err();
                reload = self.error.is_none();
            }
            if ui.button(tr("Reload form", "Сбросить форму")).clicked() {
                self.error = None;
                reload = true;
            }
        });
        let startup_changed = ws.topology.voip(node, false) != ws.topology.voip(node, true);
        if ui
            .add_enabled(
                startup_changed,
                egui::Button::new(tr("Save device startup", "Сохранить стартовую")),
            )
            .on_hover_text(tr(
                "Copies all running device settings, not just the phone settings.",
                "Копирует все текущие настройки устройства, не только телефонию.",
            ))
            .clicked()
        {
            let before = ws.topology.clone();
            self.error = ws
                .topology
                .cli_copy_running_to_startup(node)
                .err()
                .map(|_| ConfigError::Device);
            ws.record_if_changed(before);
        }
        if reload {
            self.draft = Some(Draft::load(ws, node));
        }
        if let Some(error) = self.error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match error {
                    ConfigError::Address => {
                        tr("Enter a unicast IPv4 address.", "Введите IPv4-адрес узла.")
                    }
                    ConfigError::Extension => tr(
                        "Use 2–6 digits for the extension.",
                        "Введите от 2 до 6 цифр.",
                    ),
                    ConfigError::Stale => tr(
                        "Running settings changed. Reload the form.",
                        "Настройки изменились. Сбросьте форму.",
                    ),
                    ConfigError::Device => tr(
                        "Could not save these settings.",
                        "Не удалось сохранить настройки.",
                    ),
                },
            );
        }
    }
}

fn phone_power(ui: &mut egui::Ui, ws: &mut Workspace, phone: NodeId, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    let Some(old) = ws.topology.phone_power_source(phone) else {
        return;
    };
    let mut source = old;
    let name = |source| match source {
        PowerSource::Local => tr("Local supply", "От сети"),
        PowerSource::PoeOnly => tr("PoE only", "Только PoE"),
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Power source", "Источник питания"));
        egui::ComboBox::from_id_salt(("phone-power", phone.get()))
            .selected_text(name(source))
            .show_ui(ui, |ui| {
                for item in [PowerSource::Local, PowerSource::PoeOnly] {
                    ui.selectable_value(&mut source, item, name(item));
                }
            });
    });
    if source != old {
        let before = ws.topology.clone();
        if ws
            .topology
            .cli_set_phone_power_source(phone, source)
            .is_ok()
        {
            ws.record_if_changed(before);
        }
    }
    let status = match ws.topology.phone_power_status(phone) {
        Some(PowerStatus::Local) => tr("Local power on", "Питание от сети"),
        Some(PowerStatus::Off) => tr("Phone switched off", "Телефон выключен"),
        Some(PowerStatus::NoCable) => tr(
            "PoE: connect a copper cable",
            "PoE: подключите медный кабель",
        ),
        Some(PowerStatus::NotPoePort) => tr(
            "PoE: use ports 1–4 on NetLab PoE",
            "PoE: нужен порт 1–4 на NetLab PoE",
        ),
        Some(PowerStatus::SupplyOff) => tr(
            "PoE: switch or port is off",
            "PoE: коммутатор или порт выключен",
        ),
        Some(PowerStatus::Poe { supplier }) => {
            ui.label(format!(
                "{}: PoE{}",
                tr("Powered via", "Питание через"),
                supplier.port + 1
            ));
            return;
        }
        None => return,
    };
    ui.label(status);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    fn setup() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let router = ws.selected.unwrap();
        assert!(ws.add(Kind::Pc));
        let phone = ws.selected.unwrap();
        (ws, router, phone)
    }

    #[test]
    fn validates_and_restores_the_config_without_overwriting_stale_drafts() {
        let (mut ws, router, phone) = setup();
        let mut controller = Draft::load(&ws, router);
        controller.enabled = true;
        controller.lesson = Lesson::Sccp;
        controller.apply(&mut ws, router, Role::Controller).unwrap();
        assert_eq!(
            ws.topology.voip(router, false),
            Some(&Config::Controller {
                lesson: Lesson::Sccp
            })
        );
        let mut draft = Draft::load(&ws, phone);
        draft.enabled = true;
        draft.address = "255.255.255.255".into();
        draft.extension = "001".into();
        assert_eq!(
            draft.apply(&mut ws, phone, Role::Phone),
            Err(ConfigError::Address)
        );
        draft.address = "192.0.2.1".into();
        draft.extension = "0".into();
        assert_eq!(
            draft.apply(&mut ws, phone, Role::Phone),
            Err(ConfigError::Extension)
        );
        draft.extension = "001".into();
        draft.lesson = Lesson::Sccp;
        draft.apply(&mut ws, phone, Role::Phone).unwrap();
        assert_eq!(Draft::load(&ws, phone).extension, "001");
        assert_eq!(ws.topology.voip(phone, true), None);
        assert_eq!(
            draft.apply(&mut ws, phone, Role::Phone),
            Err(ConfigError::Stale)
        );
        assert!(ws.history(false));
        assert_eq!(ws.topology.voip(phone, false), None);
        assert!(ws.history(true));
        let before = ws.topology.clone();
        ws.topology.copy_running_to_startup(phone).unwrap();
        ws.record_if_changed(before);
        assert_eq!(
            ws.topology.voip(phone, true),
            ws.topology.voip(phone, false)
        );
    }

    #[test]
    fn bilingual_editor_fits_narrow_windows_without_changing_configuration() {
        let (mut ws, router, phone) = setup();
        let original = ws.topology.clone();
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 650.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        for (node, role) in [(router, Role::Controller), (phone, Role::Phone)] {
                            editor.draft = Some(Draft {
                                enabled: true,
                                ..Draft::load(&ws, node)
                            });
                            editor.configuration(ui, &mut ws, node, role, locale);
                            assert!(ui.min_rect().right() <= 250.0);
                        }
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(original, ws.topology);
    }
}
