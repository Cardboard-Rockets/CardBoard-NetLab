use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_packet_core::voip::{
    Call, CallError, Directory, EndReason, Event, Phase, ProvisionedRegistrationError,
    ProvisioningError, RegistrationError,
};
use netlab_topology::voip::Config;

#[derive(Clone, Copy)]
enum Status {
    Registration(RegistrationError),
    Provisioning(ProvisionedRegistrationError),
    Call(CallError),
    InvalidNumber,
    PulseDelivered,
}

#[derive(Default)]
pub(super) struct Controls {
    number: String,
    status: Option<Status>,
    revision: Option<u64>,
    last_call: Option<Call>,
}

impl Controls {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        phone: NodeId,
        locale: Locale,
    ) {
        if ws.topology.phone_power_source(phone).is_none() {
            self.show_controls(ui, ws, phone, locale);
            return;
        }
        let tr = |en, ru| label(locale, en, ru);
        ui.scope(|ui| {
            ui.visuals_mut().override_text_color = Some(egui::Color32::from_rgb(231, 237, 241));
            ui.visuals_mut().widgets.inactive.bg_fill = egui::Color32::from_rgb(59, 71, 82);
            ui.visuals_mut().widgets.inactive.weak_bg_fill = egui::Color32::from_rgb(59, 71, 82);
            ui.visuals_mut().widgets.hovered.bg_fill = egui::Color32::from_rgb(82, 102, 119);
            ui.visuals_mut().widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(82, 102, 119);
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(35, 44, 53))
                .stroke(egui::Stroke::new(
                    1.5_f32,
                    egui::Color32::from_rgb(92, 112, 129),
                ))
                .corner_radius(12)
                .inner_margin(10)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("NETLAB  •  IP DESK");
                        let alive = ws.topology.powered(phone) == Some(true);
                        let (indicator, painter) =
                            ui.allocate_painter(egui::vec2(12.0, 12.0), egui::Sense::hover());
                        painter.circle_filled(
                            indicator.rect.center(),
                            4.0,
                            if alive {
                                egui::Color32::from_rgb(85, 220, 151)
                            } else {
                                egui::Color32::DARK_GRAY
                            },
                        );
                        indicator.on_hover_text(if alive {
                            tr("Power on", "Питание включено")
                        } else {
                            tr("Power off", "Питание выключено")
                        });
                    });
                    if ui.available_width() >= 320.0 {
                        ui.horizontal_top(|ui| {
                            handset(ui);
                            ui.vertical(|ui| self.show_controls(ui, ws, phone, locale));
                        });
                    } else {
                        self.show_controls(ui, ws, phone, locale);
                    }
                });
        });
    }

    fn show_controls(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        phone: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let configured = matches!(ws.topology.voip(phone, false), Some(Config::Phone { .. }));
        let powered = ws.topology.powered(phone) == Some(true);
        let automatic = ws.topology.phone_power_source(phone).is_some()
            && ws.topology.dhcp_client(phone, false);
        ws.reconcile_phone_leases();
        let lease = ws.dhcp_address(phone);
        let has_lease = automatic && lease.is_some();
        let session = ws
            .dhcp
            .as_ref()
            .filter(|(rev, _)| *rev == ws.revision)
            .map(|(_, runtime)| runtime);
        let directory = ws
            .voice
            .get_or_insert_with(|| Directory::new(ws.topology.clone()));
        let before = directory.active_call(phone);
        if self.revision != Some(ws.revision) || self.last_call != before {
            self.status = None;
        }
        if has_lease
            && matches!(
                self.status,
                Some(Status::Provisioning(ProvisionedRegistrationError::Fetch(
                    ProvisioningError::NoActiveLease
                )))
            )
        {
            self.status = None;
        }
        self.revision = Some(ws.revision);
        if self.status.is_none()
            && directory.registration(phone).is_none()
            && let Some(crate::phone_boot::Outcome::ProvisioningFailed(error)) =
                ws.phone_boot.outcome(ws.revision, phone)
        {
            self.status = Some(Status::Provisioning(error));
        }

        let hardware = ws.topology.phone_power_source(phone).is_some();
        if hardware {
            let display = if !powered {
                tr("OFF", "ВЫКЛ").to_owned()
            } else if let Some(call) = before {
                let status = match call.phase {
                    Phase::Connected => tr("Connected", "Соединено"),
                    Phase::Ringing { .. } if call.caller == phone => tr("Calling…", "Вызов…"),
                    Phase::Ringing { .. } => tr("Incoming call", "Входящий"),
                };
                let other = if call.caller == phone {
                    call.callee
                } else {
                    call.caller
                };
                format!(
                    "{status}\n{}",
                    directory
                        .registration(other)
                        .map_or("—", |r| r.extension.as_str())
                )
            } else if let Some(reg) = directory.registration(phone) {
                format!("{}\n{}", reg.extension.as_str(), tr("Ready", "Готов"))
            } else {
                tr("Not registered", "Нет регистрации").to_owned()
            };
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(184, 216, 197))
                .corner_radius(4)
                .inner_margin(8)
                .show(ui, |ui| {
                    // Reserve all three LCD rows even before digits are entered;
                    // the keypad must never move while the user dials.
                    ui.set_min_height(70.0);
                    ui.set_min_width(ui.available_width().min(145.0));
                    ui.label(
                        egui::RichText::new(display)
                            .monospace()
                            .strong()
                            .size(16.0)
                            .color(egui::Color32::from_rgb(20, 56, 40)),
                    );
                    if !self.number.is_empty() && before.is_none() {
                        ui.label(
                            egui::RichText::new(&self.number)
                                .monospace()
                                .size(20.0)
                                .color(egui::Color32::from_rgb(20, 56, 40)),
                        );
                    }
                });
        } else {
            ui.separator();
            ui.strong(tr("Call controls", "Управление звонком"));
        }
        if !powered || (!configured && !automatic) {
            ui.label(if !powered {
                tr("The device is off.", "Устройство выключено.")
            } else {
                tr(
                    "Enable and apply the phone configuration first.",
                    "Сначала включите и примените настройки телефона.",
                )
            });
        } else if let Some(number) = directory
            .registration(phone)
            .map(|r| r.extension.as_str().to_owned())
        {
            ui.label(format!(
                "{}: {number}",
                tr("Registered extension", "Зарегистрирован номер")
            ));
            if let Some(call) = before {
                self.call(ui, directory, phone, call, locale);
            } else {
                if hardware {
                    let size = egui::vec2(
                        48.0_f32.min((ui.available_width() - 15.0) / 3.0).max(32.0),
                        28.0,
                    );
                    for row in [
                        ["1", "2", "3"],
                        ["4", "5", "6"],
                        ["7", "8", "9"],
                        ["DEL", "0", "×"],
                    ] {
                        ui.horizontal(|ui| {
                            for digit in row {
                                if ui
                                    .add_sized(
                                        size,
                                        egui::Button::new(
                                            egui::RichText::new(digit).size(16.0).strong(),
                                        ),
                                    )
                                    .clicked()
                                {
                                    self.status = None;
                                    match digit {
                                        "DEL" => {
                                            self.number.pop();
                                        }
                                        "×" => self.number.clear(),
                                        _ if self.number.len()
                                            < netlab_topology::voip::MAX_EXTENSION_DIGITS =>
                                        {
                                            self.number.push_str(digit)
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        });
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.number)
                                .hint_text(tr("Extension", "Номер"))
                                .char_limit(6)
                                .desired_width(105.0),
                        )
                        .changed()
                    {
                        self.status = None;
                    }
                    if ui
                        .add(
                            egui::Button::new(tr("Dial", "Позвонить"))
                                .fill(egui::Color32::from_rgb(25, 110, 77)),
                        )
                        .clicked()
                    {
                        self.status =
                            match netlab_topology::voip::Extension::new(self.number.trim()) {
                                Some(number) => {
                                    directory.dial(phone, &number).err().map(Status::Call)
                                }
                                None => Some(Status::InvalidNumber),
                            };
                    }
                    if ui.button(tr("Unregister", "Отключить")).clicked() {
                        directory.unregister(phone);
                        self.status = None;
                    }
                });
            }
        } else {
            ui.label(tr("Not registered", "Нет регистрации"));
            if automatic {
                if ui
                    .button(tr(
                        "Register via DHCP / TFTP",
                        "Регистрация через DHCP / TFTP",
                    ))
                    .clicked()
                {
                    let result = session
                        .ok_or(ProvisionedRegistrationError::Fetch(
                            ProvisioningError::NoActiveLease,
                        ))
                        .and_then(|runtime| directory.register_provisioned(phone, runtime));
                    self.status = result.err().map(Status::Provisioning);
                }
            } else if ui.button(tr("Register", "Зарегистрировать")).clicked() {
                self.status = directory.register(phone).err().map(Status::Registration);
            }
        }

        if let Some(status) = self.status {
            match status {
                Status::PulseDelivered => {
                    ui.label(tr(
                        "Test packet reached the other phone.",
                        "Проверочный пакет дошёл до второго телефона.",
                    ));
                }
                other => {
                    ui.colored_label(ui.visuals().error_fg_color, error_message(other, locale));
                }
            }
        }

        let latest = directory.recent_calls().rev().find(|event| match event {
            Event::Ringing(c) | Event::Connected(c) | Event::Ended { call: c, .. } => {
                c.caller == phone || c.callee == phone
            }
        });
        if let Some(Event::Ended { reason, .. }) = latest {
            ui.label(end_message(reason, locale));
        }
        self.last_call = directory.active_call(phone);
    }

    fn call(
        &mut self,
        ui: &mut egui::Ui,
        dir: &mut Directory,
        phone: NodeId,
        call: Call,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let peer = if call.caller == phone {
            call.callee
        } else {
            call.caller
        };
        if let Some(peer) = dir.registration(peer) {
            ui.label(format!(
                "{}: {}",
                tr("Other extension", "Номер собеседника"),
                peer.extension.as_str()
            ));
        }
        match call.phase {
            Phase::Ringing { expires_at } => {
                ui.label(if call.caller == phone {
                    tr("Calling…", "Вызов…")
                } else {
                    tr("Incoming call", "Входящий вызов")
                });
                let secs = expires_at.saturating_sub(dir.call_time());
                ui.label(format!(
                    "{}: {secs} {}",
                    tr("Simulation time left", "До отбоя"),
                    tr("s", "с")
                ));
                ui.horizontal_wrapped(|ui| {
                    if phone == call.callee
                        && ui
                            .add(
                                egui::Button::new(tr("Answer", "Ответить"))
                                    .fill(egui::Color32::from_rgb(25, 110, 77)),
                            )
                            .clicked()
                    {
                        self.status = dir.answer(phone, call.id).err().map(Status::Call);
                    }
                    if dir
                        .active_call(phone)
                        .is_some_and(|c| matches!(c.phase, Phase::Ringing { .. }))
                    {
                        if ui
                            .button(if phone == call.callee {
                                tr("Reject", "Отклонить")
                            } else {
                                tr("Cancel call", "Отменить вызов")
                            })
                            .clicked()
                        {
                            self.status = dir.hangup(phone, call.id).err().map(Status::Call);
                        } else if ui.button(tr("Advance 5 s", "Шаг 5 с")).clicked() {
                            self.status = dir.advance_calls(5).err().map(Status::Call);
                        }
                    }
                });
            }
            Phase::Connected => {
                ui.label(tr("Connected", "Звонок соединён"));
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(tr("Send test packet", "Послать тестовый пакет"))
                        .clicked()
                    {
                        self.status = Some(match dir.probe_media(phone, call.id) {
                            Ok(()) => Status::PulseDelivered,
                            Err(error) => Status::Call(error),
                        });
                    }
                    if ui
                        .add(
                            egui::Button::new(tr("Hang up", "Завершить"))
                                .fill(egui::Color32::from_rgb(143, 48, 48)),
                        )
                        .clicked()
                    {
                        self.status = dir.hangup(phone, call.id).err().map(Status::Call);
                    }
                });
            }
        }
    }
}

fn handset(ui: &mut egui::Ui) {
    let (response, painter) = ui.allocate_painter(egui::vec2(82.0, 244.0), egui::Sense::hover());
    let r = response.rect;
    let body = egui::Rect::from_center_size(r.center(), egui::vec2(54.0, 208.0));
    painter.rect_filled(
        body.translate(egui::vec2(2.0, 3.0)),
        21,
        egui::Color32::from_rgb(16, 22, 27),
    );
    painter.rect_filled(body, 21, egui::Color32::from_rgb(77, 91, 102));
    painter.rect_stroke(
        body,
        21,
        egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(129, 147, 159)),
        egui::StrokeKind::Inside,
    );
    for y in [body.top() + 28.0, body.bottom() - 28.0] {
        let cup =
            egui::Rect::from_center_size(egui::pos2(body.center().x, y), egui::vec2(62.0, 49.0));
        painter.rect_filled(cup, 16, egui::Color32::from_rgb(61, 73, 84));
        for n in -2..=2 {
            painter.line_segment(
                [
                    egui::pos2(cup.center().x - 10.0, y + n as f32 * 3.0),
                    egui::pos2(cup.center().x + 10.0, y + n as f32 * 3.0),
                ],
                egui::Stroke::new(1.3_f32, egui::Color32::from_rgb(24, 32, 40)),
            );
        }
    }
    let points = (0..40)
        .map(|n| {
            egui::pos2(
                r.left() + 11.0 + (n as f32 * 0.9).sin() * 5.0,
                r.bottom() - 24.0 + n as f32 * 0.55,
            )
        })
        .collect();
    painter.add(egui::Shape::line(
        points,
        egui::Stroke::new(2.0_f32, egui::Color32::from_rgb(14, 20, 27)),
    ));
}

fn end_message(reason: EndReason, locale: Locale) -> &'static str {
    let tr = |en, ru| label(locale, en, ru);
    match reason {
        EndReason::Cancelled => tr("Call cancelled.", "Вызов отменён."),
        EndReason::Rejected => tr("Call rejected.", "Вызов отклонён."),
        EndReason::Hangup => tr("Call ended.", "Звонок завершён."),
        EndReason::NoAnswer => tr("No answer.", "Нет ответа."),
        EndReason::TopologyChanged => tr(
            "Call ended: project changed.",
            "Звонок сброшен: схема изменилась.",
        ),
        EndReason::Unregistered => tr(
            "Call ended: a phone disconnected.",
            "Звонок сброшен: телефон отключён.",
        ),
    }
}

fn error_message(status: Status, locale: Locale) -> &'static str {
    let tr = |en, ru| label(locale, en, ru);
    match status {
        Status::InvalidNumber => tr("Enter 2–6 digits.", "Введите от 2 до 6 цифр."),
        Status::Registration(error) => match error {
            RegistrationError::PhoneUnavailable => tr(
                "Enable the virtual phone first.",
                "Сначала включите телефон.",
            ),
            RegistrationError::PhoneAddressMissing => tr(
                "Set the PC IPv4 address first.",
                "Сначала задайте IPv4 для ПК.",
            ),
            RegistrationError::ControllerMissing => tr(
                "No router has that IPv4 address.",
                "Нет роутера с таким IPv4.",
            ),
            RegistrationError::ControllerAmbiguous | RegistrationError::AddressConflict => {
                tr("IPv4 address conflict.", "Конфликт IPv4-адресов.")
            }
            RegistrationError::ControllerUnavailable => tr(
                "The controller or its port is off.",
                "Контроллер или его порт выключен.",
            ),
            RegistrationError::LessonMismatch => tr(
                "Choose the same mode on both devices.",
                "Выберите одинаковый режим.",
            ),
            RegistrationError::Unreachable => tr(
                "No virtual path to the controller. Check cables and subnet.",
                "Контроллер недоступен. Проверьте кабели и подсеть.",
            ),
            RegistrationError::NoDirectoryNumber => tr(
                "No assigned directory number. Configure ephone-dn and auto assign.",
                "Нет доступного номера. Настройте ephone-dn и auto assign.",
            ),
            RegistrationError::ExtensionInUse => {
                tr("That extension is in use.", "Номер уже занят.")
            }
            RegistrationError::ControllerFull | RegistrationError::WorkspaceFull => tr(
                "The registration limit was reached.",
                "Достигнут лимит регистраций.",
            ),
        },
        Status::Provisioning(error) => match error {
            ProvisionedRegistrationError::StaleSession => {
                tr("Request IPv4 again.", "Запросите IPv4 заново.")
            }
            ProvisionedRegistrationError::ManuallyRegistered => tr(
                "Disconnect the manual registration first.",
                "Сначала отключите ручную регистрацию.",
            ),
            ProvisionedRegistrationError::Register(error) => {
                error_message(Status::Registration(error), locale)
            }
            ProvisionedRegistrationError::Fetch(why) => match why {
                ProvisioningError::PhoneUnavailable => {
                    tr("Turn on the wired phone.", "Включите проводной телефон.")
                }
                ProvisioningError::NoActiveLease => tr(
                    "Request an IPv4 address first.",
                    "Сначала запросите IPv4-адрес.",
                ),
                ProvisioningError::NoServerOption => tr(
                    "DHCP did not specify a TFTP server.",
                    "DHCP не передал адрес сервера TFTP.",
                ),
                ProvisioningError::ServerMissing
                | ProvisioningError::ServerAmbiguous
                | ProvisioningError::ServerOutsideLan => tr(
                    "Use one TFTP server on the phone LAN.",
                    "Укажите один сервер TFTP в подсети телефона.",
                ),
                ProvisioningError::Denied(_) => tr(
                    "TFTP configuration file is missing or denied.",
                    "Файл настройки TFTP не найден или недоступен.",
                ),
                ProvisioningError::InvalidConfig => tr(
                    "Check the phone configuration file.",
                    "Проверьте содержимое файла настройки телефона.",
                ),
                ProvisioningError::TimedOut(_) | ProvisioningError::Transfer(_) => tr(
                    "TFTP request failed. Check the service and cables.",
                    "Нет ответа TFTP. Проверьте службу и кабели.",
                ),
            },
        },
        Status::Call(error) => match error {
            CallError::UnknownExtension => tr(
                "No local extension or matching remote dial-peer.",
                "Нет местного номера или подходящего dial-peer.",
            ),
            CallError::SelfDial => tr("Enter a different extension.", "Введите другой номер."),
            CallError::Busy => tr("The line is busy.", "Линия занята."),
            CallError::Undelivered => tr(
                "The packet did not arrive. Check both subnets and links.",
                "Пакет не дошёл. Проверьте обе подсети и соединения.",
            ),
            CallError::NotRegistered => tr(
                "Register the phone first.",
                "Сначала зарегистрируйте телефон.",
            ),
            CallError::ClockLimit | CallError::IdentifierLimit => {
                tr("Simulation limit reached.", "Достигнут предел симуляции.")
            }
            CallError::UnknownCall
            | CallError::NotParticipant
            | CallError::NotCallee
            | CallError::NotRinging
            | CallError::NotConnected => tr(
                "The call state has changed.",
                "Состояние звонка изменилось.",
            ),
        },
        Status::PulseDelivered => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use netlab_topology::{
        Endpoint, HostIpv4, Project,
        voip::{ControllerAddress, Extension, Lesson},
    };

    fn lab() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let router = add(Kind::Router);
        let sw = add(Kind::Switch);
        let a = add(Kind::Pc);
        let b = add(Kind::Pc);
        let ep = |node, port| Endpoint { node, port };
        let ip = |addr: &str| HostIpv4::new(addr.parse().unwrap(), 24).unwrap();
        for (n, port) in [(router, 0), (a, 1), (b, 2)] {
            ws.topology
                .apply(netlab_topology::Command::Connect {
                    a: ep(n, 0),
                    b: ep(sw, port),
                    cable: None,
                })
                .unwrap();
        }
        ws.topology
            .set_running_interface_ipv4(ep(router, 0), Some(ip("192.0.2.1")))
            .unwrap();
        ws.topology
            .set_running_voip(
                router,
                Some(Config::Controller {
                    lesson: Lesson::Sip,
                }),
            )
            .unwrap();
        for (n, addr, number) in [(a, "192.0.2.11", "001"), (b, "192.0.2.12", "002")] {
            ws.topology
                .set_running_host_ipv4(n, Some(ip(addr)))
                .unwrap();
            ws.topology
                .set_running_voip(
                    n,
                    Some(Config::Phone {
                        controller: ControllerAddress::new("192.0.2.1".parse().unwrap()).unwrap(),
                        extension: Extension::new(number).unwrap(),
                        lesson: Lesson::Sip,
                    }),
                )
                .unwrap();
        }
        let bytes = netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
            .unwrap()
            .into_inner();
        let project = netlab_project_format::read_from(std::io::Cursor::new(bytes))
            .unwrap()
            .project;
        (Workspace::with_topology(project).unwrap(), a, b)
    }

    fn ready(directory: &mut Directory, a: NodeId, b: NodeId) -> Call {
        directory.register(a).unwrap();
        directory.register(b).unwrap();
        directory.dial(a, &Extension::new("002").unwrap()).unwrap()
    }

    #[test]
    fn joined_wireless_and_wired_voice_reopen_together_without_live_state() {
        use netlab_packet_core::wireless::{ExampleProof, Medium};
        use netlab_topology::{Profile, wireless};
        let (mut ws, a, b) = lab();
        let ap = ws
            .topology
            .nodes()
            .find(|(_, n)| n.profile == Profile::Router)
            .unwrap()
            .0;
        let saved = |project: &Project| {
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), project)
                .unwrap()
                .into_inner()
        };
        let baseline = saved(&ws.topology);
        let network = wireless::NetworkName::new("Study room").unwrap();
        let radio = |role, address: &str| wireless::Config {
            role,
            network: network.clone(),
            lesson: wireless::Lesson::Open,
            passphrase: None,
            ipv4: Some(wireless::Ipv4::new(address.parse().unwrap(), 24).unwrap()),
        };
        let before = ws.topology.clone();
        ws.topology
            .set_running_wireless(ap, Some(radio(wireless::Role::AccessPoint, "198.51.100.1")))
            .unwrap();
        ws.topology
            .set_running_wireless(a, Some(radio(wireless::Role::Client, "198.51.100.11")))
            .unwrap();
        ws.record_if_changed(before);
        let effects = |ws: &mut Workspace| {
            ws.wireless
                .join(&ws.topology, a, ap, ExampleProof::NotNeeded)
                .unwrap();
            let medium = Medium::new(&ws.topology, &ws.wireless);
            let echo = medium
                .echo(
                    medium.interface(a).unwrap(),
                    "198.51.100.1".parse().unwrap(),
                )
                .unwrap();
            assert_eq!(echo.responder.node(), ap);
            let dir = ws.voice.insert(Directory::new(ws.topology.clone()));
            let call = ready(dir, a, b);
            dir.answer(b, call.id).unwrap();
            dir.probe_media(a, call.id).unwrap();
            assert_eq!(ws.wireless.access_point(&ws.topology, a), Some(ap));
        };
        effects(&mut ws);
        let archive = saved(&ws.topology);
        let project = netlab_project_format::read_from(std::io::Cursor::new(archive))
            .unwrap()
            .project;
        assert_eq!(project, ws.topology);
        let mut fresh = Workspace::with_topology(project).unwrap();
        assert!(fresh.voice.is_none());
        assert_eq!(fresh.wireless.access_point(&fresh.topology, a), None);
        effects(&mut fresh);
        let before = fresh.topology.clone();
        fresh.topology.set_power(ap, false).unwrap();
        fresh.record_if_changed(before);
        assert_eq!(fresh.wireless.access_point(&fresh.topology, a), None);
        assert!(fresh.voice.as_ref().unwrap().active_call(a).is_none());
        assert!(fresh.history(false));
        assert_eq!(fresh.wireless.access_point(&fresh.topology, a), None);
        assert!(fresh.voice.as_ref().unwrap().registration(a).is_none());
        for node in [a, ap] {
            fresh.topology.set_running_wireless(node, None).unwrap();
        }
        assert_eq!(saved(&fresh.topology), baseline);
    }

    #[test]
    fn workspace_invalidates_calls_on_power_edit_undo_and_reopen() {
        let (mut ws, a, b) = lab();
        assert!(ws.voice.is_none());
        let dir = ws.voice.insert(Directory::new(ws.topology.clone()));
        let call = ready(dir, a, b);
        assert_eq!(dir.answer(b, call.id).unwrap().phase, Phase::Connected);
        let prior = ws.topology.clone();
        ws.topology.set_power(b, false).unwrap();
        ws.record_if_changed(prior);
        let dir = ws.voice.as_ref().unwrap();
        assert!(dir.active_call(a).is_none());
        assert!(dir.registration(a).is_none());
        assert!(matches!(
            dir.recent_calls().next_back(),
            Some(Event::Ended {
                reason: EndReason::TopologyChanged,
                ..
            })
        ));
        assert!(ws.history(false));
        let dir = ws.voice.as_mut().unwrap();
        let second = ready(dir, a, b);
        assert_ne!(call.id, second.id);
        assert!(ws.history(true));
        assert!(ws.voice.as_ref().unwrap().active_call(b).is_none());
        assert!(
            Workspace::with_topology(ws.topology.clone())
                .unwrap()
                .voice
                .is_none()
        );
        assert!(
            Workspace::with_topology(Project::default())
                .unwrap()
                .voice
                .is_none()
        );
    }

    #[test]
    fn provisioned_phone_controls_fit_and_release_clears_live_registration() {
        use netlab_packet_core::voip::PROVISIONING_FILE;
        use netlab_topology::{
            Applied, Command, DhcpPool, EquipmentModel, Position, Profile, tftp,
        };
        let (mut ws, _, manual) = lab();
        let switch = ws
            .topology
            .nodes()
            .find(|(_, n)| n.profile == Profile::Switch)
            .unwrap()
            .0;
        let Applied::NodeAdded(phone) = ws
            .topology
            .apply(Command::AddModel {
                model: EquipmentModel::IpPhone,
                name: "Phone".into(),
                position: Position { x: 0, y: 0 },
            })
            .unwrap()
        else {
            unreachable!()
        };
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        for (port, node) in [(3, phone), (4, server)] {
            ws.topology
                .apply(Command::Connect {
                    a: Endpoint { node, port: 0 },
                    b: Endpoint { node: switch, port },
                    cable: None,
                })
                .unwrap();
        }
        let ip = |last| std::net::Ipv4Addr::new(192, 0, 2, last);
        ws.topology
            .set_running_host_ipv4(server, Some(HostIpv4::new(ip(2), 24).unwrap()))
            .unwrap();
        let pool = DhcpPool::new(ip(40), 24, 1, None, None, &[])
            .unwrap()
            .with_tftp_server(Some(ip(2)))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                Endpoint {
                    node: server,
                    port: 0,
                },
                Some(pool),
            )
            .unwrap();
        let mut files = tftp::Config {
            enabled: true,
            ..Default::default()
        };
        files
            .files
            .insert(
                tftp::FileName::parse(PROVISIONING_FILE).unwrap(),
                b"netlab-phone-v1\ncontroller=192.0.2.1\nextension=003\nlesson=sip\n".to_vec(),
            )
            .unwrap();
        ws.topology
            .set_running_tftp_config(server, Some(files))
            .unwrap();
        assert!(ws.auto_ipv4(phone, true));
        let mut controls = Controls {
            status: Some(Status::Provisioning(ProvisionedRegistrationError::Fetch(
                ProvisioningError::NoActiveLease,
            ))),
            revision: Some(ws.revision),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let show = |ws: &mut Workspace, controls: &mut Controls| {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    controls.show(ui, ws, phone, Locale::En);
                });
            });
        };
        show(&mut ws, &mut controls);
        assert!(controls.status.is_some());
        let revision = ws.revision;
        assert!(ws.acquire_ipv4(phone).is_ok());
        assert_eq!(ws.revision, revision);
        show(&mut ws, &mut controls);
        assert!(controls.status.is_none());
        let mut editor = super::super::Editor::default();
        for registered in [false, true] {
            if registered {
                let (_, runtime) = ws.dhcp.as_ref().unwrap();
                let voice = ws.voice.as_mut().unwrap();
                voice.register_provisioned(phone, runtime).unwrap();
                voice.register(manual).unwrap();
                voice.dial(phone, &Extension::new("002").unwrap()).unwrap();
            }
            for locale in [Locale::Ru, Locale::En] {
                let output = egui::Context::default().run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(250.0, 480.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            editor.show_phone(ui, &mut ws, phone, locale);
                            assert!(ui.min_rect().right() <= 250.0);
                        });
                    },
                );
                assert!(!output.shapes.is_empty());
            }
        }
        assert!(ws.release_ipv4(phone).unwrap());
        let voice = ws.voice.as_ref().unwrap();
        assert!(voice.registration(phone).is_none());
        assert!(voice.active_call(manual).is_none());
        assert!(voice.registration(manual).is_some());
    }

    #[test]
    fn both_phone_controls_render_in_ru_en_in_ringing_and_connected_states() {
        let (mut ws, a, b) = lab();
        let original = ws.topology.clone();
        let dir = ws.voice.insert(Directory::new(original.clone()));
        let call = ready(dir, a, b);
        let mut a_controls = Controls::default();
        let mut b_controls = Controls::default();
        for connected in [false, true] {
            if connected {
                ws.voice.as_mut().unwrap().answer(b, call.id).unwrap();
            }
            for locale in [Locale::Ru, Locale::En] {
                for (control, scenario) in [(&mut a_controls, a), (&mut b_controls, b)] {
                    let output = egui::Context::default().run(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(
                                egui::Pos2::ZERO,
                                egui::vec2(250.0, 420.0),
                            )),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                control.show(ui, &mut ws, scenario, locale);
                                assert!(ui.min_rect().right() <= 250.0);
                            });
                        },
                    );
                    assert!(!output.shapes.is_empty());
                    assert_eq!(control.last_call.map(|v| v.id), Some(call.id));
                }
            }
        }
        assert_eq!(ws.topology, original);
        assert_eq!(ws.voice.as_ref().unwrap().call_time(), 0);
    }
}
