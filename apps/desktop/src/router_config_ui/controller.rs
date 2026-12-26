//! A GUI for CME's existing typed configuration and live virtual directory.
use crate::{Endpoint, Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Profile,
    voip::{Cme, Config, ControllerAddress, DialPeer, Extension, Lesson, MAX_CME_ENTRIES},
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Mode {
    #[default]
    Off,
    Cme,
    Sip,
    Sccp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PeerDraft {
    id: u16,
    pattern: String,
    target: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Draft {
    original: Option<Config>,
    mode: Mode,
    source: String,
    port: u16,
    max_phones: u16,
    max_dn: u16,
    auto: bool,
    first: u16,
    last: u16,
    numbers: Vec<(u16, String)>,
    peers: Vec<PeerDraft>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Source,
    Dn,
    Peer,
    Range,
    Stale,
    Device,
}

impl Draft {
    fn load(ws: &Workspace, node: NodeId) -> Self {
        let original = ws.topology.voip(node, false).cloned();
        let mode = match original.as_ref() {
            Some(Config::Cme { .. }) => Mode::Cme,
            Some(Config::Controller {
                lesson: Lesson::Sip,
            }) => Mode::Sip,
            Some(Config::Controller {
                lesson: Lesson::Sccp,
            }) => Mode::Sccp,
            _ => Mode::Off,
        };
        let cme = match original.as_ref() {
            Some(Config::Cme { settings }) => settings.clone(),
            _ => Cme::default(),
        };
        Self {
            original,
            mode,
            source: cme
                .source
                .map_or_else(String::new, |ip| ip.get().to_string()),
            port: cme.port,
            max_phones: cme.max_ephones,
            max_dn: cme.max_dn,
            auto: cme.auto_assign.is_some() || mode != Mode::Cme,
            first: cme.auto_assign.map_or(1, |r| r.0),
            last: cme.auto_assign.map_or(1, |r| r.1),
            numbers: cme
                .numbers
                .iter()
                .map(|(&id, number)| (id, number.as_str().into()))
                .collect(),
            peers: cme
                .peers
                .iter()
                .map(|(&id, p)| PeerDraft {
                    id,
                    pattern: p.pattern.clone().unwrap_or_default(),
                    target: p.target.map_or_else(String::new, |ip| ip.get().to_string()),
                })
                .collect(),
        }
    }

    fn desired(&self) -> Result<Option<Config>, Problem> {
        match self.mode {
            Mode::Off => return Ok(None),
            Mode::Sip => {
                return Ok(Some(Config::Controller {
                    lesson: Lesson::Sip,
                }));
            }
            Mode::Sccp => {
                return Ok(Some(Config::Controller {
                    lesson: Lesson::Sccp,
                }));
            }
            Mode::Cme => {}
        }
        let source = if self.source.trim().is_empty() {
            None
        } else {
            Some(
                self.source
                    .trim()
                    .parse()
                    .ok()
                    .and_then(ControllerAddress::new)
                    .ok_or(Problem::Source)?,
            )
        };
        let mut numbers = BTreeMap::new();
        for (id, value) in &self.numbers {
            let number = Extension::new(value.trim()).ok_or(Problem::Dn)?;
            if numbers.values().any(|n| n == &number)
                || numbers.insert(*id, number).is_some()
                || *id == 0
                || *id > self.max_dn
            {
                return Err(Problem::Dn);
            }
        }
        let mut peers = BTreeMap::new();
        for row in &self.peers {
            let pattern = row.pattern.trim();
            if !pattern.is_empty() && !DialPeer::valid_pattern(pattern) {
                return Err(Problem::Peer);
            }
            let target = if row.target.trim().is_empty() {
                None
            } else {
                Some(
                    row.target
                        .trim()
                        .parse()
                        .ok()
                        .and_then(ControllerAddress::new)
                        .ok_or(Problem::Peer)?,
                )
            };
            if peers
                .insert(
                    row.id,
                    DialPeer {
                        pattern: (!pattern.is_empty()).then(|| pattern.to_owned()),
                        target,
                    },
                )
                .is_some()
            {
                return Err(Problem::Peer);
            }
        }
        let settings = Cme {
            source,
            port: self.port,
            max_ephones: self.max_phones,
            max_dn: self.max_dn,
            auto_assign: self.auto.then_some((self.first, self.last)),
            numbers,
            peers,
        };
        if !settings.valid() || self.auto && self.last > self.max_dn {
            return Err(Problem::Range);
        }
        Ok(Some(Config::Cme { settings }))
    }

    fn dirty(&self) -> bool {
        self.desired()
            .map_or(true, |desired| desired != self.original)
    }
    fn stale(&self, ws: &Workspace, node: NodeId) -> bool {
        self.original.as_ref() != ws.topology.voip(node, false)
    }
    fn commit(&self, ws: &mut Workspace, node: NodeId) -> Result<(), Problem> {
        if self.stale(ws, node) {
            return Err(Problem::Stale);
        }
        let value = self.desired()?;
        let before = ws.topology.clone();
        ws.gui_console()
            .cli_set_running_voip(node, value)
            .map_err(|_| Problem::Device)?;
        ws.record_if_changed(before);
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Editor {
    draft: Option<Draft>,
    problem: Option<Problem>,
    saved: bool,
}

impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let draft = self.draft.get_or_insert_with(|| Draft::load(ws, node));
        if draft.stale(ws, node) && !draft.dirty() {
            *draft = Draft::load(ws, node);
            self.problem = None;
            self.saved = false;
        }
        let stale = draft.stale(ws, node);
        ui.heading(tr("Call controller", "Контроллер телефонии"));
        ui.weak(tr(
            "Configure here or with telephony-service, ephone-dn and dial-peer in CLI.",
            "Настройте здесь или командами telephony-service, ephone-dn и dial-peer в CLI.",
        ));
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Mode", "Режим"));
            for (mode, name) in [
                (Mode::Off, tr("Off", "Выкл.")),
                (Mode::Cme, "CME / SCCP"),
                (Mode::Sip, tr("SIP (local)", "SIP (локально)")),
                (Mode::Sccp, tr("SCCP (local)", "SCCP (локально)")),
            ] {
                if ui.selectable_value(&mut draft.mode, mode, name).changed() {
                    self.problem = None;
                    self.saved = false;
                    if mode == Mode::Cme && draft.source.is_empty() {
                        let ips: Vec<_> = ws
                            .topology
                            .node(node)
                            .into_iter()
                            .flat_map(|r| r.ports().iter())
                            .filter_map(|(port, _)| {
                                ws.topology
                                    .interface_ipv4(Endpoint { node, port }, false)
                                    .map(|ip| ip.address())
                            })
                            .collect();
                        let suggested = ws
                            .topology
                            .router_dhcp(node, false)
                            .into_iter()
                            .flat_map(|p| p.pools())
                            .find_map(|(_, pool)| pool.tftp_server.filter(|ip| ips.contains(ip)));
                        if let Some(ip) = suggested.or_else(|| (ips.len() == 1).then(|| ips[0])) {
                            draft.source = ip.to_string();
                        }
                    }
                }
            }
        });
        if stale {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr(
                    "Configuration changed in CLI or another panel. Reload to continue.",
                    "Настройки изменены в CLI или другой панели. Обновите форму.",
                ),
            );
        }
        if draft.mode == Mode::Cme {
            settings(ui, ws, node, draft, locale);
            ui.add_space(8.0);
            numbers(ui, draft, locale);
            ui.add_space(8.0);
            peers(ui, draft, locale);
        } else if matches!(draft.mode, Mode::Sip | Mode::Sccp) {
            ui.label(tr("Local lesson mode: manually configured phones on this controller; no remote dial-peers.","Локальный учебный режим: ручная регистрация телефонов на этом контроллере, без удалённых dial-peer."));
        } else {
            ui.weak(tr(
                "Choose CME / SCCP to create directory numbers and link another router.",
                "Выберите CME / SCCP для добавления номеров и связи с другим маршрутизатором.",
            ));
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !stale && draft.dirty(),
                    egui::Button::new(tr("Apply changes", "Применить")),
                )
                .clicked()
            {
                self.problem = draft.commit(ws, node).err();
                self.saved = self.problem.is_none();
                if self.saved {
                    *draft = Draft::load(ws, node);
                }
            }
            if ui.button(tr("Reload", "Обновить")).clicked() {
                *draft = Draft::load(ws, node);
                self.problem = None;
                self.saved = false;
            }
            if ui
                .button(tr("Save to startup", "Сохранить в startup"))
                .clicked()
            {
                let before = ws.topology.clone();
                self.problem = ws
                    .gui_console()
                    .cli_copy_running_to_startup(node)
                    .err()
                    .map(|_| Problem::Device);
                if self.problem.is_none() {
                    ws.record_if_changed(before);
                    self.saved = true;
                }
            }
        });
        if let Some(issue) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color,match issue{
                Problem::Source=>tr("Choose a valid interface IPv4 address.","Выберите допустимый IPv4-адрес интерфейса."),
                Problem::Dn=>tr("Use unique directory IDs within max-dn and unique 2–6 digit numbers.","Укажите уникальные DN в пределах max-dn и уникальные номера из 2–6 цифр."),
                Problem::Peer=>tr("Each peer needs a unique ID, 2–6 digits or dots and a valid target IPv4.","Для каждого dial-peer укажите уникальный ID, 2–6 цифр или точек и допустимый IPv4 назначения."),
                Problem::Range=>tr("Check auto-assign range and limits.","Проверьте диапазон автоназначения и лимиты."),
                Problem::Stale=>tr("Reload before applying.","Обновите форму перед применением."),
                Problem::Device=>tr("Configuration rejected by router.","Маршрутизатор отклонил настройки."),
            });
        } else if self.saved && !draft.dirty() {
            ui.label(tr("Configuration applied.", "Настройка применена."));
        }
        ui.add_space(8.0);
        registrations(ui, ws, node, locale);
    }
}

fn settings(ui: &mut egui::Ui, ws: &Workspace, node: NodeId, draft: &mut Draft, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    ui.group(|ui| {
        ui.strong(tr(
            "1  •  Controller settings",
            "1  •  Настройки контроллера",
        ));
        ui.label(tr("Source interface IPv4", "IPv4 источника"));
        let interfaces: Vec<_> = ws
            .topology
            .node(node)
            .into_iter()
            .flat_map(|n| n.ports().iter())
            .filter_map(|(p, d)| {
                let ip = ws
                    .topology
                    .interface_ipv4(Endpoint { node, port: p }, false)?;
                Some((d.name, ip.address().to_string()))
            })
            .collect();
        egui::ComboBox::from_id_salt(("cme-source", node.get()))
            .selected_text(if draft.source.is_empty() {
                tr("Select an interface", "Выберите интерфейс")
            } else {
                &draft.source
            })
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut draft.source,
                    String::new(),
                    tr("Not assigned", "Не указан"),
                );
                for (name, ip) in &interfaces {
                    ui.selectable_value(&mut draft.source, ip.clone(), format!("{name} · {ip}"));
                }
            });
        if interfaces.is_empty() {
            ui.weak(tr(
                "First assign an IPv4 address on the Interfaces page.",
                "Сначала назначьте IPv4-адрес на вкладке «Интерфейсы».",
            ));
        } else if !draft.source.is_empty() && !interfaces.iter().any(|(_, ip)| ip == &draft.source)
        {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr(
                    "Selected address is not currently assigned to an interface.",
                    "Выбранный адрес сейчас не назначен интерфейсу.",
                ),
            );
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("SCCP port", "Порт SCCP"));
            ui.add(egui::DragValue::new(&mut draft.port).range(1..=u16::MAX));
            ui.label("max-ephones");
            ui.add(egui::DragValue::new(&mut draft.max_phones).range(1..=MAX_CME_ENTRIES));
            ui.label("max-dn");
            ui.add(egui::DragValue::new(&mut draft.max_dn).range(1..=MAX_CME_ENTRIES));
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(
                &mut draft.auto,
                tr("Auto assign directory numbers", "Автоназначение номеров"),
            );
            ui.add_enabled_ui(draft.auto, |ui| {
                ui.add(egui::DragValue::new(&mut draft.first).range(1..=MAX_CME_ENTRIES));
                ui.label(tr("to", "до"));
                ui.add(egui::DragValue::new(&mut draft.last).range(1..=MAX_CME_ENTRIES));
            });
        });
        if !draft.source.is_empty() {
            ui.weak(format!(
                "{}: option 150 ip {}",
                tr("Phone DHCP", "DHCP телефона"),
                draft.source
            ));
        }
    });
}
fn numbers(ui: &mut egui::Ui, draft: &mut Draft, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    ui.group(|ui| {
        ui.strong(tr(
            "2  •  Directory numbers (ephone-dn)",
            "2  •  Внутренние номера (ephone-dn)",
        ));
        if draft.numbers.is_empty() {
            ui.weak(tr(
                "No numbers yet. Add a number, e.g. 6000.",
                "Нет номеров. Добавьте, например, 6000.",
            ));
        }
        let mut remove = None;
        for (row, (id, number)) in draft.numbers.iter_mut().enumerate() {
            ui.push_id(("dn-row", row), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("DN");
                    ui.add(egui::DragValue::new(id).range(1..=MAX_CME_ENTRIES));
                    ui.add(
                        egui::TextEdit::singleline(number)
                            .desired_width(95.0)
                            .char_limit(6)
                            .hint_text("6000"),
                    );
                    if ui.small_button(tr("Remove", "Удалить")).clicked() {
                        remove = Some(row);
                    }
                });
            });
        }
        if let Some(row) = remove {
            draft.numbers.remove(row);
        }
        let free =
            (1..=draft.max_dn).find(|index| !draft.numbers.iter().any(|(id, _)| id == index));
        if ui
            .add_enabled(
                free.is_some(),
                egui::Button::new(tr("+ Add directory number", "+ Добавить номер")),
            )
            .clicked()
            && let Some(index) = free
        {
            draft.numbers.push((index, String::new()));
        }
    });
}
fn peers(ui: &mut egui::Ui, draft: &mut Draft, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    ui.group(|ui| {
        ui.strong(tr(
            "3  •  Remote routing (dial-peer)",
            "3  •  Удалённые вызовы (dial-peer)",
        ));
        ui.weak(tr(
            "Match a number or pattern (7...), target the remote router IPv4.",
            "Номер или маска (7...), IPv4 удалённого маршрутизатора.",
        ));
        if draft.peers.is_empty() {
            ui.weak(tr(
                "No remote routes; local numbers only.",
                "Нет удалённых маршрутов, только местные номера.",
            ));
        }
        let mut remove = None;
        for (index, row) in draft.peers.iter_mut().enumerate() {
            ui.push_id(("peer-row", index), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Peer");
                    ui.add(egui::DragValue::new(&mut row.id).range(1..=MAX_CME_ENTRIES));
                    ui.add(
                        egui::TextEdit::singleline(&mut row.pattern)
                            .desired_width(70.0)
                            .char_limit(6)
                            .hint_text("7000"),
                    );
                    ui.label("->");
                    ui.add(
                        egui::TextEdit::singleline(&mut row.target)
                            .desired_width(130.0)
                            .char_limit(15)
                            .hint_text("192.168.0.2"),
                    );
                    if ui.small_button(tr("Remove", "Удалить")).clicked() {
                        remove = Some(index);
                    }
                });
            });
        }
        if let Some(row) = remove {
            draft.peers.remove(row);
        }
        let free = (1..=MAX_CME_ENTRIES).find(|id| !draft.peers.iter().any(|p| p.id == *id));
        if ui
            .add_enabled(
                free.is_some(),
                egui::Button::new(tr("+ Add dial-peer", "+ Добавить dial-peer")),
            )
            .clicked()
            && let Some(id) = free
        {
            draft.peers.push(PeerDraft {
                id,
                pattern: String::new(),
                target: String::new(),
            });
        }
    });
}
fn registrations(ui: &mut egui::Ui, ws: &mut Workspace, node: NodeId, locale: Locale) {
    let tr = |en, ru| label(locale, en, ru);
    ws.reconcile_phone_leases();
    ui.group(|ui|{
        ui.strong(tr("Live phone registrations","Регистрация телефонов"));
        let addresses:Vec<_>=ws.topology.node(node).into_iter().flat_map(|n|n.ports().iter()).filter_map(|(p,_)|
            ws.topology.interface_ipv4(Endpoint{node,port:p},false).map(|ip|ip.address())).collect();
        let mut count=0;
        for (phone,device) in ws.topology.nodes().filter(|(_,d)|d.profile==Profile::Computer){
            let live=ws.voice.as_ref().and_then(|dir|dir.registration(phone)).filter(|r|r.controller.node==node);
            let planned=matches!(ws.topology.voip(phone,false),Some(Config::Phone{controller,..})if addresses.contains(&controller.get()))
                || ws.dhcp_address(phone).and_then(|lease|lease.tftp_server).is_some_and(|ip|addresses.contains(&ip));
            if live.is_none()&&!planned {continue;}
            count+=1;
            ui.horizontal_wrapped(|ui|{
                ui.strong(&device.name);
                if let Some(r)=live{
                    ui.monospace(r.extension.as_str());
                    ui.monospace(r.phone_address.to_string());
                    ui.colored_label(egui::Color32::from_rgb(80,180,128),tr("Registered","Зарегистрирован"));
                }else{
                    ui.colored_label(ui.visuals().warn_fg_color,tr("○ Not registered","○ Нет регистрации"));
                }
            });
        }
        if count==0 {
            ui.weak(tr("No phones registered. Connect and open a DHCP phone whose option 150 points to this controller.", "Нет зарегистрированных телефонов. Подключите и откройте DHCP-телефон с option 150 этого контроллера."));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    #[test]
    fn cme_dialog_writes_existing_project_models_visible_in_ios_and_rejects_stale_drafts() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let mut draft = Draft::load(&ws, node);
        draft.mode = Mode::Cme;
        draft.source = "10.0.0.1".into();
        draft.numbers.push((1, "6000".into()));
        draft.peers.push(PeerDraft {
            id: 1,
            pattern: "7000".into(),
            target: "192.168.0.2".into(),
        });
        draft.commit(&mut ws, node).unwrap();
        let output = netlab_device_cli::export_config(&ws.topology, node, false).unwrap();
        assert!(output.contains("number 6000"));
        assert!(output.contains("destination-pattern 7000"));
        assert!(output.contains("session target ipv4:192.168.0.2"));
        assert!(output.contains("ip source-address 10.0.0.1 port 2000"));
        let mut edit = Draft::load(&ws, node);
        edit.numbers.push((2, "6000".into()));
        let original = ws.topology.clone();
        assert_eq!(edit.commit(&mut ws, node), Err(Problem::Dn));
        assert_eq!(ws.topology, original);
        ws.topology.set_running_voip(node, None).unwrap();
        assert_eq!(edit.commit(&mut ws, node), Err(Problem::Stale));
    }

    #[test]
    fn cme_panel_renders_both_languages_at_minimum_device_size() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let mut draft = Draft::load(&ws, node);
        draft.mode = Mode::Cme;
        draft.source = "10.0.0.1".into();
        draft.numbers.push((1, "6000".into()));
        draft.commit(&mut ws, node).unwrap();
        let original = ws.topology.clone();
        for locale in [Locale::En, Locale::Ru] {
            let ctx = egui::Context::default();
            let mut editor = Editor::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(355.0, 500.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .show(ui, |ui| editor.show(ui, &mut ws, node, locale));
                        assert!(ui.min_rect().right() <= 355.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(ws.topology, original);
    }
}
