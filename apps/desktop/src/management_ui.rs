//! Router/switch access policy editor. Mutations are submitted to the same
//! local console parser as hand-typed CLI commands; no GUI policy bypass.
use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    acl,
    management::{self, Config, LineKind, Login, Secret, Transport, User},
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum TargetLine {
    Console,
    Aux,
    #[default]
    Vty,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ChangePassword {
    #[default]
    Keep,
    Set,
    Remove,
}
#[derive(Default)]
pub(super) struct Editor {
    line: TargetLine,
    first: u8,
    last: Option<u8>,
    line_login: Option<Login>,
    line_transport: Option<Transport>,
    line_acl: Option<Option<String>>,
    line_password_action: ChangePassword,
    line_password: String,
    enable_secret: bool,
    enable_password: String,
    user_name: String,
    user_password: String,
    user_privilege: Option<u8>,
    acl_name: String,
    acl_source: String,
    acl_wildcard: String,
    acl_deny: bool,
    domain: String,
    notice: Option<(bool, &'static str, &'static str)>,
}
fn login_name(locale: Locale, login: Login) -> &'static str {
    match login {
        Login::None => label(locale, "No login", "Без входа"),
        Login::Password => label(locale, "Line password", "Пароль линии"),
        Login::Local => label(locale, "Local users", "Локальные пользователи"),
    }
}
fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::None => "none",
        Transport::Telnet => "telnet",
        Transport::Ssh => "ssh",
        Transport::Both => "ssh telnet",
    }
}
fn configured(locale: Locale, value: bool) -> &'static str {
    if value {
        label(locale, "set", "установлен")
    } else {
        label(locale, "not set", "не установлен")
    }
}
impl Editor {
    fn set_management(&mut self, ws: &mut Workspace, node: NodeId, config: Config) {
        let before = ws.topology.clone();
        let accepted = ws
            .gui_console()
            .cli_set_running_management(node, config)
            .is_ok();
        if accepted {
            ws.record_if_changed(before);
        }
        self.outcome(accepted);
    }
    fn set_acl(&mut self, ws: &mut Workspace, node: NodeId, config: acl::Config) {
        let before = ws.topology.clone();
        let accepted = ws.gui_console().cli_set_running_acl(node, config).is_ok();
        if accepted {
            ws.record_if_changed(before);
        }
        self.outcome(accepted);
    }
    fn outcome(&mut self, accepted: bool) {
        self.notice = Some(if accepted {
            (true, "Applied through CLI.", "Применено через CLI.")
        } else {
            (
                false,
                "Command rejected. Check CLI login/privilege and command output.",
                "Команда отклонена. Проверьте авторизацию, привилегии и вывод CLI.",
            )
        });
    }
    fn invalid(&mut self) {
        self.notice = Some((
            false,
            "Invalid or missing value.",
            "Неверное или отсутствующее значение.",
        ));
    }
    fn clear_line_draft(&mut self) {
        self.line_login = None;
        self.line_transport = None;
        self.line_acl = None;
        self.line_password_action = ChangePassword::Keep;
        self.line_password.clear();
    }
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let cfg = ws
            .topology
            .management(node, false)
            .cloned()
            .unwrap_or_default();
        let acls = ws.topology.acl(node, false).cloned().unwrap_or_default();
        ui.heading(tr("Device access", "Права доступа"));
        ui.weak(tr("Local virtual lab. Changes execute in the device CLI. If login or enable is protected, authenticate there first.", "Локальная учебная сеть. Настройки выполняются через CLI устройства. Если вход или enable защищены, сначала авторизуйтесь в CLI."));
        if let Some((ok, en, ru)) = self.notice {
            ui.colored_label(
                if ok {
                    ui.visuals().widgets.active.fg_stroke.color
                } else {
                    ui.visuals().error_fg_color
                },
                tr(en, ru),
            );
        }
        ui.add_space(6.0);
        egui::CollapsingHeader::new(tr("Standard IPv4 access lists", "Стандартные ACL IPv4")).default_open(true).show(ui,|ui| {
            ui.weak(tr("Rules match source addresses in order; all unmatched sources are denied.","Правила проверяются по адресу источника по порядку; остальные адреса запрещаются."));
            ui.horizontal_wrapped(|ui| { ui.label("ACL"); if self.acl_name.is_empty(){self.acl_name="1".into();} ui.add(egui::TextEdit::singleline(&mut self.acl_name).desired_width(100.0).char_limit(32));
                for (id,list) in acls.lists() {if list.kind()==acl::Kind::Standard && ui.selectable_label(self.acl_name==id,id).clicked(){self.acl_name=id.into();}}
            });
            let name=self.acl_name.trim().to_owned();
            let old=acls.list(&name);
            let standard=old.is_none_or(|list| list.kind()==acl::Kind::Standard);
            if !standard {ui.colored_label(ui.visuals().warn_fg_color,tr("This is an extended ACL. Edit it in CLI.","Это расширенный ACL. Редактируйте его в CLI.")); return;}
            let rules=old.map(|l|l.rules()).unwrap_or_default();
            let mut remove=None;
            for (i,rule) in rules.iter().enumerate(){ ui.horizontal_wrapped(|ui| { ui.monospace(format!("{}  {}  {}",i+1,if rule.verdict==acl::Verdict::Permit{"permit"}else{"deny"},format_address(rule.source))); if ui.small_button(tr("Remove","Удалить")).clicked(){remove=Some(i+1);} }); }
            if let Some(number)=remove { let mut list=old.cloned().unwrap();let mut next=acls.clone();if list.remove(number).is_ok() && next.set_list(name.clone(),list).is_ok(){self.set_acl(ws,node,next);} else {self.invalid();} }
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.acl_deny,false,"permit");ui.selectable_value(&mut self.acl_deny,true,"deny");
                ui.add(egui::TextEdit::singleline(&mut self.acl_source).desired_width(125.0).hint_text("192.168.44.4 / any").char_limit(15));
                ui.add(egui::TextEdit::singleline(&mut self.acl_wildcard).desired_width(95.0).hint_text(tr("Wildcard (optional)","Wildcard (необяз.)")).char_limit(15));
                if ui.button(tr("Add rule", "Добавить правило")).clicked() {
                    let mut list=old.cloned().unwrap_or_else(||acl::List::new(acl::Kind::Standard));
                    let mut next=acls.clone();
                    if let Some(source)=parse_address(&self.acl_source,&self.acl_wildcard) && list.append(acl::Rule{verdict:if self.acl_deny{acl::Verdict::Deny}else{acl::Verdict::Permit},protocol:acl::Protocol::Ip,source,destination:acl::Address::ANY,source_port:acl::Port::Any,destination_port:acl::Port::Any}).is_ok() && next.set_list(name.clone(),list).is_ok(){self.set_acl(ws,node,next);}else{self.invalid();}
                }
            });
            ui.small(tr("Leave wildcard empty for one host; enter any for all sources.","Оставьте wildcard пустым для одного хоста; any — все источники."));
        });
        ui.add_space(5.0);
        egui::CollapsingHeader::new(tr("Console / VTY / AUX login", "Вход Console / VTY / AUX")).default_open(true).show(ui,|ui| {
            let previous=(self.line,self.first,self.last);
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.line,TargetLine::Console,"console 0"); if ws.topology.node(node).is_some_and(|n|n.profile==netlab_topology::Profile::Router){ui.selectable_value(&mut self.line,TargetLine::Aux,"aux 0");} ui.selectable_value(&mut self.line,TargetLine::Vty,"VTY");
                if self.line==TargetLine::Vty{ ui.add(egui::DragValue::new(&mut self.first).range(0..=15)); ui.label("–"); let last=self.last.get_or_insert(4); ui.add(egui::DragValue::new(last).range(self.first..=15)); if *last<self.first{*last=self.first;} }
            });
            if previous!=(self.line,self.first,self.last){ self.clear_line_draft(); }
            let range=LineKind::VtyRange{first:self.first,last:self.last.unwrap_or(self.first)};
            let kind=match self.line{TargetLine::Console=>LineKind::Console,TargetLine::Aux=>LineKind::Aux,TargetLine::Vty=>range};
            let policy=cfg.vty_policy(self.first).unwrap_or_else(||cfg.vty_policy(0).expect("valid VTY"));
            let line=match self.line{TargetLine::Console=>&cfg.console,TargetLine::Aux=>&cfg.aux,TargetLine::Vty=>&policy.line};
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Current login", "Текущий вход"));ui.strong(login_name(locale,line.login));ui.weak(format!("{}: {}",tr("Password","Пароль"),configured(locale,line.password.is_some())));
                if self.line==TargetLine::Vty {ui.weak(format!("transport: {} · ACL: {}",transport_name(policy.transport),policy.access_class.as_deref().unwrap_or("—")));}
            });
            let mixed=self.line==TargetLine::Vty && (self.first..=self.last.unwrap_or(self.first)).any(|n|cfg.vty_policy(n).as_ref()!=Some(&policy));
            if mixed { ui.colored_label(ui.visuals().warn_fg_color,tr("Mixed policies in this range. Only explicitly changed fields will be applied to all selected lines.","В диапазоне разные политики. На все выбранные линии будут применены только явно изменённые поля.")); }
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Login mode", "Режим входа")); egui::ComboBox::from_id_salt("management-login").selected_text(self.line_login.map_or(tr("Keep","Без изменений"),|v|login_name(locale,v))).show_ui(ui,|ui| {ui.selectable_value(&mut self.line_login,None,tr("Keep","Без изменений"));for v in [Login::Password,Login::Local,Login::None]{ui.selectable_value(&mut self.line_login,Some(v),login_name(locale,v));}});
                ui.label(tr("Line password", "Пароль линии")); egui::ComboBox::from_id_salt("management-password-action").selected_text(match self.line_password_action{ChangePassword::Keep=>tr("Keep","Без изменений"),ChangePassword::Set=>tr("Set","Установить"),ChangePassword::Remove=>tr("Remove","Удалить")}).show_ui(ui,|ui| {ui.selectable_value(&mut self.line_password_action,ChangePassword::Keep,tr("Keep","Без изменений"));ui.selectable_value(&mut self.line_password_action,ChangePassword::Set,tr("Set","Установить"));ui.selectable_value(&mut self.line_password_action,ChangePassword::Remove,tr("Remove","Удалить"));});
                if self.line_password_action==ChangePassword::Set {ui.add(egui::TextEdit::singleline(&mut self.line_password).password(true).char_limit(64).desired_width(115.0));}
            });
            if self.line==TargetLine::Vty {ui.horizontal_wrapped(|ui| {
                ui.label("transport input");egui::ComboBox::from_id_salt("management-transport").selected_text(self.line_transport.map_or(tr("Keep","Без изменений"),transport_name)).show_ui(ui,|ui|{ui.selectable_value(&mut self.line_transport,None,tr("Keep","Без изменений"));for v in [Transport::Telnet,Transport::Ssh,Transport::Both,Transport::None]{ui.selectable_value(&mut self.line_transport,Some(v),transport_name(v));}});
                ui.label("access-class");egui::ComboBox::from_id_salt("management-access-class").selected_text(match &self.line_acl{None=>tr("Keep","Без изменений"),Some(None)=>tr("None","Нет"),Some(Some(v))=>v.as_str()}).show_ui(ui,|ui|{ui.selectable_value(&mut self.line_acl,None,tr("Keep","Без изменений"));ui.selectable_value(&mut self.line_acl,Some(None),tr("None","Нет"));for (name,list) in acls.lists(){if list.kind()==acl::Kind::Standard{ui.selectable_value(&mut self.line_acl,Some(Some(name.to_owned())),name);}}});
            });}
            if ui.button(tr("Apply line settings","Применить настройки линии")).clicked() {
                let mut next=cfg.clone();
                let password=match self.line_password_action {ChangePassword::Keep=>None,ChangePassword::Remove=>Some(None),ChangePassword::Set=>match Secret::from_password(&self.line_password){Some(v)=>Some(Some(v)),None=>{self.invalid();return;}}};
                let login=self.line_login; let transport=self.line_transport;let access=self.line_acl.clone();
                let edit_line = |l: &mut management::Line| {
                    if let Some(mode) = login { l.login = mode; }
                    if let Some(p) = &password { l.password = p.clone(); }
                };
                let ok = if self.line == TargetLine::Vty {
                    next.edit_vty(kind, |p| {
                        edit_line(&mut p.line);
                        if let Some(t) = transport { p.transport = t; }
                        if let Some(a) = &access { p.access_class = a.clone(); }
                    })
                } else { next.edit_line(kind, edit_line) };
                if ok {self.set_management(ws,node,next);if self.notice.is_some_and(|(ok,_,_)|ok){self.clear_line_draft();}}else{self.invalid();}
            }
        });
        ui.add_space(5.0);
        egui::CollapsingHeader::new(tr("Local users and enable", "Пользователи и enable"))
            .default_open(false)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "enable password: {}",
                        configured(locale, cfg.enable_password.is_some())
                    ));
                    ui.label(format!(
                        "enable secret: {}",
                        configured(locale, cfg.enable_secret.is_some())
                    ));
                });
                ui.horizontal_wrapped(|ui| {
                    ui.selectable_value(&mut self.enable_secret, false, "enable password");
                    ui.selectable_value(&mut self.enable_secret, true, "enable secret");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.enable_password)
                            .password(true)
                            .char_limit(64)
                            .desired_width(110.0),
                    );
                    if ui.button(tr("Set", "Установить")).clicked() {
                        if let Some(s) = Secret::from_password(&self.enable_password) {
                            let mut next = cfg.clone();
                            if self.enable_secret {
                                next.enable_secret = Some(s);
                            } else {
                                next.enable_password = Some(s);
                            }
                            self.set_management(ws, node, next);
                            self.enable_password.clear();
                        } else {
                            self.invalid();
                        }
                    }
                    if ui.button(tr("Remove", "Удалить")).clicked() {
                        let mut next = cfg.clone();
                        if self.enable_secret {
                            next.enable_secret = None;
                        } else {
                            next.enable_password = None;
                        }
                        self.set_management(ws, node, next);
                        self.enable_password.clear();
                    }
                });
                let mut remove = None;
                for (name, user) in &cfg.users {
                    ui.horizontal(|ui| {
                        ui.monospace(format!("{name} · privilege {}", user.privilege));
                        if ui.small_button(tr("Remove", "Удалить")).clicked() {
                            remove = Some(name.clone());
                        }
                    });
                }
                if let Some(name) = remove {
                    let mut next = cfg.clone();
                    next.users.remove(&name);
                    self.set_management(ws, node, next);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.user_name)
                            .hint_text(tr("User", "Пользователь"))
                            .char_limit(32)
                            .desired_width(95.0),
                    );
                    ui.label("privilege");
                    ui.add(
                        egui::DragValue::new(self.user_privilege.get_or_insert(1)).range(0..=15),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.user_password)
                            .hint_text(tr("Password", "Пароль"))
                            .password(true)
                            .char_limit(64)
                            .desired_width(110.0),
                    );
                    if ui
                        .button(tr("Add / update", "Добавить / изменить"))
                        .clicked()
                    {
                        if management::valid_name(self.user_name.trim())
                            && let Some(password) = Secret::from_password(&self.user_password)
                        {
                            let mut next = cfg.clone();
                            next.users.insert(
                                self.user_name.trim().into(),
                                User {
                                    privilege: self.user_privilege.unwrap_or(1),
                                    password,
                                },
                            );
                            self.set_management(ws, node, next);
                            self.user_password.clear();
                        } else {
                            self.invalid();
                        }
                    }
                });
            });
        egui::CollapsingHeader::new("SSH")
            .default_open(false)
            .show(ui, |ui| {
                ui.weak(format!(
                    "{}: {} · RSA: {}",
                    tr("Domain", "Домен"),
                    cfg.domain.as_deref().unwrap_or("—"),
                    configured(locale, cfg.ssh_keys)
                ));
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.domain)
                            .hint_text("lab.local")
                            .char_limit(96),
                    );
                    if ui.button(tr("Set domain", "Задать домен")).clicked() {
                        let mut next = cfg.clone();
                        next.domain = Some(self.domain.trim().into());
                        self.set_management(ws, node, next);
                    }
                    if ui
                        .add_enabled(
                            cfg.domain.is_some(),
                            egui::Button::new(tr(
                                "Generate virtual RSA",
                                "Создать виртуальный RSA",
                            )),
                        )
                        .clicked()
                    {
                        let mut next = cfg.clone();
                        next.ssh_keys = true;
                        self.set_management(ws, node, next);
                    }
                    if ui.button(tr("Remove RSA", "Удалить RSA")).clicked() {
                        let mut next = cfg.clone();
                        next.ssh_keys = false;
                        self.set_management(ws, node, next);
                    }
                });
                ui.weak(tr(
                    "SSH and Telnet are simulated inside this project, not real host services.",
                    "SSH и Telnet моделируются внутри проекта, это не службы реального компьютера.",
                ));
            });
    }
}
fn format_address(a: acl::Address) -> String {
    if a == acl::Address::ANY {
        "any".into()
    } else if a.wildcard.is_unspecified() {
        format!("host {}", a.address)
    } else {
        format!("{} {}", a.address, a.wildcard)
    }
}
fn parse_address(source: &str, wildcard: &str) -> Option<acl::Address> {
    if source.trim().eq_ignore_ascii_case("any") {
        return wildcard.trim().is_empty().then_some(acl::Address::ANY);
    }
    let address = source.trim().parse::<Ipv4Addr>().ok()?;
    let wildcard = if wildcard.trim().is_empty() {
        Ipv4Addr::UNSPECIFIED
    } else {
        wildcard.trim().parse().ok()?
    };
    Some(acl::Address { address, wildcard })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    fn frame(
        editor: &mut Editor,
        ws: &mut Workspace,
        node: NodeId,
        ctx: &egui::Context,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1050.0, 800.0),
                )),
                events,
                focused: true,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| editor.show(ui, ws, node, Locale::En));
            },
        )
    }
    fn click(
        editor: &mut Editor,
        ws: &mut Workspace,
        node: NodeId,
        ctx: &egui::Context,
        text: &str,
    ) {
        let output = frame(editor, ws, node, ctx, vec![]);
        let pos = output
            .shapes
            .iter()
            .rev()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(shape) if shape.galley.text() == text => {
                    Some(shape.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("Visible button not found: {text}"));
        for pressed in [true, false] {
            frame(
                editor,
                ws,
                node,
                ctx,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
    }
    #[test]
    fn bob_access_panel_buttons_apply_native_commands_and_preserve_other_vty_lines() {
        let ctx = egui::Context::default();
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let mut editor = Editor {
            acl_name: "1".into(),
            acl_source: "192.168.44.4".into(),
            ..Default::default()
        };
        frame(&mut editor, &mut ws, node, &ctx, vec![]);
        click(&mut editor, &mut ws, node, &ctx, "Add rule");
        assert_eq!(
            ws.topology
                .acl(node, false)
                .unwrap()
                .list("1")
                .unwrap()
                .rules()[0]
                .source,
            acl::Address::host("192.168.44.4".parse().unwrap())
        );
        editor.line_login = Some(Login::Password);
        editor.line_password_action = ChangePassword::Set;
        editor.line_password = "synthetic-line-pass".into();
        editor.line_acl = Some(Some("1".into()));
        click(&mut editor, &mut ws, node, &ctx, "Apply line settings");
        let cfg = ws.topology.management(node, false).unwrap();
        for i in 0..=4 {
            let p = cfg.vty_policy(i).unwrap();
            assert_eq!(p.access_class.as_deref(), Some("1"));
            assert!(p.line.password.unwrap().matches("synthetic-line-pass"));
        }
        for i in 5..=15 {
            assert!(cfg.vty_policy(i).unwrap().line.password.is_none());
        }
        let events = ws.local_console.drain(node);
        let transcript = events
            .iter()
            .map(|e| e.display.as_str())
            .collect::<Vec<_>>();
        assert!(
            transcript.contains(&"line vty 0 4"),
            "ordinary commands: {transcript:?}"
        );
        assert!(transcript.contains(&"access-class 1 in"));
        assert!(!transcript.iter().any(|x| x.contains("synthetic-line-pass")
            || x.contains("[GUI]")
            || x.contains("netlab set management")));
        assert!(ws.undo.len() >= 2);
    }
}
