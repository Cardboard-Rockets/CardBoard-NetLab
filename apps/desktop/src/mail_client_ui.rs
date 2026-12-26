use crate::{Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    mail_lab::{self, Completed, Output, Problem},
    pop3::Item,
    smtp::{Alias, Body, MAX_BODY, Message, Reply},
};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Form {
    server: Option<NodeId>,
    account: String,
    recipient: String,
    body: String,
}

struct Pending {
    revision: crate::services::ServiceStamp,
    form: Form,
    rx: Receiver<Result<Completed, Problem>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Notice {
    Problem(Problem),
    Sent,
}

#[derive(Default)]
pub(crate) struct Editor {
    form: Form,
    pending: Option<Pending>,
    notice: Option<Notice>,
    inbox: Option<Vec<Item>>,
    message: Option<Message>,
    revision: Option<u64>,
}

fn error(locale: Locale, why: Problem) -> &'static str {
    let tr = |a, b| label(locale, a, b);
    match why {
        Problem::Devices => tr(
            "Virtual mail supports up to 64 devices per project.",
            "Учебная почта поддерживает до 64 устройств в проекте.",
        ),
        Problem::Configuration => tr(
            "Configure the Server Mail tab first.",
            "Сначала настройте почту на сервере.",
        ),
        Problem::Endpoints => tr(
            "Configure IPv4 on both devices (manual or DHCP for the PC).",
            "Настройте IPv4 обоих устройств (вручную или DHCP для ПК).",
        ),
        Problem::Alias | Problem::Smtp(Reply::UnknownMailbox) => tr(
            "Select a configured lab address.",
            "Выберите настроенный учебный адрес.",
        ),
        Problem::Stale => tr(
            "The lab or mailbox changed. Retry the operation.",
            "Схема или ящик изменились. Повторите операцию.",
        ),
        Problem::NoListener => tr(
            "Connection refused. Check the SMTP or POP3 switch on the Server.",
            "Сервер отклонил подключение. Проверьте переключатель SMTP или POP3.",
        ),
        Problem::Network(_) => tr(
            "No reply over the virtual network. Check both routes and links.",
            "Нет ответа по виртуальной сети. Проверьте соединения и маршруты в обе стороны.",
        ),
        Problem::Smtp(Reply::InboxFull) => tr(
            "The recipient mailbox is full (up to 8 messages).",
            "Ящик получателя заполнен (до 8 писем).",
        ),
        Problem::Smtp(_) => tr(
            "The Server did not accept the message.",
            "Сервер не принял сообщение.",
        ),
        Problem::Pop3 => tr(
            "The mailbox or message is unavailable. Refresh Inbox.",
            "Ящик или письмо недоступны. Обновите входящие.",
        ),
        Problem::Simulation => tr(
            "Could not run the virtual mail operation.",
            "Не удалось выполнить операцию учебной почты.",
        ),
    }
}

impl Editor {
    pub(crate) fn cancel(&mut self) {
        self.pending = None;
    }

    fn invalidate_view(&mut self) {
        self.cancel();
        self.inbox = None;
        self.message = None;
        self.notice = None;
    }

    fn start(&mut self, workspace: &mut Workspace, client: NodeId, action: mail_lab::Action) {
        if self.pending.is_some() {
            return;
        }
        let (Some(server), Some(account)) = (self.form.server, Alias::parse(&self.form.account))
        else {
            self.notice = Some(Notice::Problem(Problem::Alias));
            return;
        };
        let revision = workspace.revision;
        let stamp = workspace.service_stamp();
        let network = workspace.service_project();
        let job = match workspace
            .mail
            .start(&network, revision, client, server, account)
        {
            Ok(job) => job,
            Err(why) => {
                self.notice = Some(Notice::Problem(why));
                return;
            }
        };
        let (tx, rx) = mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name("netlab-mail".into())
            .spawn(move || {
                let _ = tx.send(job.run(action));
            })
            .is_err()
        {
            self.notice = Some(Notice::Problem(Problem::Simulation));
            return;
        }
        self.notice = None;
        self.pending = Some(Pending {
            revision: stamp,
            form: self.form.clone(),
            rx,
        });
    }

    fn poll(&mut self, workspace: &mut Workspace) {
        let Some(pending) = &self.pending else { return };
        if pending.revision != workspace.service_stamp() || pending.form != self.form {
            self.cancel();
            self.notice = Some(Notice::Problem(Problem::Stale));
            return;
        }
        let result = match pending.rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Disconnected) => Err(Problem::Simulation),
            Err(TryRecvError::Empty) => return,
        };
        self.pending = None;
        match result.and_then(|done| {
            workspace
                .mail
                .finish(&workspace.topology, workspace.revision, done)
        }) {
            Ok(Output::Sent) => {
                self.form.body.clear();
                self.notice = Some(Notice::Sent);
            }
            Ok(Output::Inbox(items)) => {
                self.inbox = Some(items);
                self.message = None;
                self.notice = None;
            }
            Ok(Output::Message(message)) => {
                self.message = Some(message);
                self.notice = None;
            }
            Err(why) => self.notice = Some(Notice::Problem(why)),
        }
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        pc: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        if self.revision != Some(workspace.revision) {
            self.invalidate_view();
            self.revision = Some(workspace.revision);
        }
        let connected = workspace.service_component(pc);
        let servers: Vec<_> = workspace
            .topology
            .nodes()
            .filter(|(id, node)| connected.contains(id) && node.profile == Profile::Server)
            .filter_map(|(id, node)| {
                let ip = workspace.topology.host_ipv4(id, false)?;
                workspace.topology.mail_config(id, false)?;
                Some((id, format!("{} · {}", node.name, ip.address())))
            })
            .take(64)
            .collect();
        if self
            .form
            .server
            .is_some_and(|id| !servers.iter().any(|(server, _)| *server == id))
        {
            self.form.server = None;
        }
        // Keep feedback and cancellation visible at either end of the form.
        let feedback = (self.pending.is_some(), self.notice);
        if feedback.0 {
            ui.horizontal_wrapped(|ui| {
                ui.spinner();
                ui.label(tr(
                    "Checking virtual mail…",
                    "Выполняется запрос к учебной почте…",
                ));
                if ui.button(tr("Cancel", "Отмена")).clicked() {
                    self.cancel();
                }
            });
        } else {
            match self.notice {
                Some(Notice::Sent) => {
                    ui.label(tr("Message sent.", "Письмо отправлено."));
                }
                Some(Notice::Problem(why)) => {
                    ui.colored_label(ui.visuals().error_fg_color, error(locale, why));
                }
                None => {}
            }
        }
        let mut action = None;
        egui::ScrollArea::vertical().id_salt(("mail-client", pc.get())).show(ui, |ui| {
            ui.heading(tr("Lab mail", "Учебная почта"));
            ui.label(tr("Messages stay inside this simulation and are not saved to the project.",
                "Письма остаются в симуляции и не сохраняются в проект."));
            ui.label(tr("Server", "Сервер"));
            let previous = self.form.server;
            let name = servers.iter().find(|(id, _)| Some(*id) == previous)
                .map(|(_, name)| name.as_str()).unwrap_or_else(|| tr("Choose a Server", "Выберите сервер"));
            egui::ComboBox::from_id_salt(("mail-server", pc.get())).width(190.0)
                .selected_text(name).show_ui(ui, |ui| {
                    for (id, name) in &servers {
                        ui.selectable_value(&mut self.form.server, Some(*id), name);
                    }
                });
            if previous != self.form.server {
                self.form.account.clear();
                self.form.recipient.clear();
                self.invalidate_view();
            }
            let aliases: Vec<_> = self.form.server.and_then(|id| workspace.topology.mail_config(id, false))
                .map(|cfg| cfg.aliases().map(Alias::address).collect())
                .unwrap_or_default();
            if !aliases.contains(&self.form.account) {
                self.form.account.clear();
            }
            if !aliases.contains(&self.form.recipient) {
                self.form.recipient.clear();
            }
            ui.label(tr("Your lab address", "Ваш учебный адрес"));
            let previous = self.form.account.clone();
            select_alias(ui, ("mail-account", pc.get()), &aliases, &mut self.form.account,
                tr("Choose an address", "Выберите адрес"));
            if previous != self.form.account {
                self.invalidate_view();
            }
            let ready = !self.form.account.is_empty()
                && workspace.service_host_ipv4(pc).is_some();
            if workspace.service_host_ipv4(pc).is_none() {
                ui.colored_label(ui.visuals().error_fg_color, error(locale, Problem::Endpoints));
            }
            let idle = self.pending.is_none();
            ui.separator();
            ui.heading(tr("Inbox", "Входящие"));
            if ui.add_enabled(ready && idle, egui::Button::new(tr("Refresh inbox", "Обновить входящие"))).clicked() {
                action = Some(mail_lab::Action::List);
            }
            if let Some(inbox) = &self.inbox {
                if inbox.is_empty() {
                    ui.label(tr("No messages yet.", "Писем пока нет."));
                }
                for item in inbox {
                    let caption = format!("{} №{} · {} {}", tr("Open message", "Открыть письмо"), item.id(), item.octets(), tr("bytes", "байт"));
                    if ui.add_enabled(ready && idle, egui::Button::new(caption)).clicked() {
                        action = Some(mail_lab::Action::Read(item.id()));
                    }
                }
            }
            if let Some(message) = &self.message {
                ui.label(format!("{} {}", tr("From:", "От:"), message.sender()));
                ui.label(message.body().as_str());
            }
            ui.separator();
            ui.heading(tr("New message", "Новое письмо"));
            ui.label(tr("Recipient", "Получатель"));
            select_alias(ui, ("mail-recipient", pc.get()), &aliases, &mut self.form.recipient,
                tr("Choose a recipient", "Выберите получателя"));
            ui.add(egui::TextEdit::multiline(&mut self.form.body).desired_rows(4)
                .desired_width(ui.available_width()).char_limit(MAX_BODY)
                .hint_text("Hello from NetLab"));
            let body = Body::parse(&self.form.body);
            if !self.form.body.is_empty() && body.is_none() {
                ui.colored_label(ui.visuals().error_fg_color, tr(
                    "Use printable ASCII: up to 16 nonempty lines, 160 bytes per line and 1024 bytes total.",
                    "Только латиница, цифры и знаки ASCII: до 16 непустых строк, 160 байт на строку и 1024 байта всего.",
                ));
            }
            let send = ui.add_enabled(
                ready && idle && !self.form.recipient.is_empty() && body.is_some(),
                egui::Button::new(tr("Send message", "Отправить письмо")),
            ).clicked();
            if send && let Some(body) = body {
                action = Some(mail_lab::Action::Send {recipient: self.form.recipient.clone(), body});
            }
        });
        // Do not complete a stale operation after a form edit or Cancel.
        self.poll(workspace);
        if let Some(action) = action {
            self.start(workspace, pc, action);
        }
        if feedback != (self.pending.is_some(), self.notice) {
            ui.ctx().request_repaint();
        }
        if self.pending.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(25));
        }
    }
}

fn select_alias(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash,
    aliases: &[String],
    value: &mut String,
    hint: &str,
) {
    egui::ComboBox::from_id_salt(id)
        .width(190.0)
        .selected_text(if value.is_empty() {
            hint
        } else {
            value.as_str()
        })
        .show_ui(ui, |ui| {
            for alias in aliases {
                ui.selectable_value(value, alias.clone(), alias);
            }
        });
}

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_mail_worker_sends_lists_and_reads_virtual_message() {
        use crate::services::service_lab::{routed_lease, wait};
        let (mut ws, pc, server) = routed_lease();
        let before = ws.topology.clone();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                account: "a@mail.example".into(),
                recipient: "b@mail.example".into(),
                body: "Routed letter".into(),
            },
            ..Default::default()
        };
        editor.start(
            &mut ws,
            pc,
            mail_lab::Action::Send {
                recipient: "b@mail.example".into(),
                body: Body::parse("Routed letter").unwrap(),
            },
        );
        wait(|| {
            editor.poll(&mut ws);
            editor.pending.is_none()
        });
        assert!(matches!(editor.notice, Some(Notice::Sent)));
        editor.form.account = "b@mail.example".into();
        editor.start(&mut ws, pc, mail_lab::Action::List);
        wait(|| {
            editor.poll(&mut ws);
            editor.pending.is_none()
        });
        assert_eq!(editor.inbox.as_ref().unwrap().len(), 1);
        editor.start(&mut ws, pc, mail_lab::Action::Read(NonZeroU8::MIN));
        wait(|| {
            editor.poll(&mut ws);
            editor.pending.is_none()
        });
        assert_eq!(
            editor.message.as_ref().unwrap().body().as_str(),
            "Routed letter"
        );
        assert_eq!(ws.topology, before);
    }

    use super::*;
    use crate::Endpoint;
    use netlab_topology::{Applied, Command, HostIpv4, Position, mail::Config};
    use std::{io::Cursor, num::NonZeroU8};

    fn cold() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        let mut add = |profile, name: &str, host| {
            let Applied::NodeAdded(id) = ws
                .topology
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 30, y: 30 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            ws.topology
                .set_running_host_ipv4(id, HostIpv4::new(host, 24).ok())
                .unwrap();
            id
        };
        let pc = add(Profile::Computer, "PC", [192, 0, 2, 20].into());
        let server = add(Profile::Server, "Mail lab", [192, 0, 2, 30].into());
        ws.topology
            .apply(Command::Connect {
                a: Endpoint { node: pc, port: 0 },
                b: Endpoint {
                    node: server,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        ws.topology
            .set_running_mail_config(
                server,
                Config::new(true, true, ["a@mail.example", "b@mail.example"]),
            )
            .unwrap();
        let saved = netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(saved).unwrap().project;
        (Workspace::with_topology(reopened).unwrap(), pc, server)
    }

    fn ready(editor: &mut Editor, ws: &mut Workspace, pc: NodeId, action: mail_lab::Action) {
        let revision = ws.revision;
        let stamp = ws.service_stamp();
        let network = ws.service_project();
        let job = ws
            .mail
            .start(
                &network,
                revision,
                pc,
                editor.form.server.unwrap(),
                Alias::parse(&editor.form.account).unwrap(),
            )
            .unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(job.run(action)).unwrap();
        editor.pending = Some(Pending {
            revision: stamp,
            form: editor.form.clone(),
            rx,
        });
    }

    #[test]
    fn opened_project_can_send_and_read_without_dirtying_and_cancels_stale_jobs() {
        let (mut ws, pc, server) = cold();
        let snapshot = ws.topology.clone();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                account: "a@mail.example".into(),
                recipient: "b@mail.example".into(),
                body: "First letter".into(),
            },
            ..Editor::default()
        };
        let send = || mail_lab::Action::Send {
            recipient: "b@mail.example".into(),
            body: Body::parse("First letter").unwrap(),
        };
        ready(&mut editor, &mut ws, pc, send());
        editor.cancel();
        editor.poll(&mut ws);
        ready(&mut editor, &mut ws, pc, send());
        editor.form.body.push('!');
        editor.poll(&mut ws);
        assert!(matches!(
            editor.notice,
            Some(Notice::Problem(Problem::Stale))
        ));
        ready(&mut editor, &mut ws, pc, send());
        editor.poll(&mut ws);
        assert!(matches!(editor.notice, Some(Notice::Sent)));
        editor.form.account = "b@mail.example".into();
        ready(&mut editor, &mut ws, pc, mail_lab::Action::List);
        editor.poll(&mut ws);
        let rows = editor.inbox.as_ref().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id(), NonZeroU8::MIN);
        ready(
            &mut editor,
            &mut ws,
            pc,
            mail_lab::Action::Read(NonZeroU8::MIN),
        );
        editor.poll(&mut ws);
        let message = editor.message.as_ref().unwrap();
        assert_eq!(message.sender(), "a@mail.example");
        assert_eq!(message.body().as_str(), "First letter");
        assert!(!ws.dirty && ws.undo.is_empty());
        assert_eq!(ws.topology, snapshot);
    }

    #[test]
    fn feedback_stays_visible_above_the_scrolling_mail_form() {
        for locale in [Locale::Ru, Locale::En] {
            for notice in [Notice::Problem(Problem::NoListener), Notice::Sent] {
                let (mut ws, pc, _) = cold();
                let mut editor = Editor {
                    notice: Some(notice),
                    revision: Some(ws.revision),
                    ..Editor::default()
                };
                let expected = match notice {
                    Notice::Problem(why) => error(locale, why),
                    Notice::Sent => label(locale, "Message sent.", "Письмо отправлено."),
                };
                let ctx = egui::Context::default();
                let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(268.0, 360.0));
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            // Reserve space for the device header and tabs.
                            ui.add_space(115.0);
                            editor.show(ui, &mut ws, pc, locale);
                            assert!(ui.min_rect().width() <= screen.width());
                        });
                    },
                );
                let text = |lookup: &str| {
                    output
                        .shapes
                        .iter()
                        .find_map(|clipped| match &clipped.shape {
                            egui::Shape::Text(shape) if shape.galley.text() == lookup => {
                                Some((shape.visual_bounding_rect(), clipped.clip_rect))
                            }
                            _ => None,
                        })
                };
                let (feedback, clip) = text(expected).expect("visible mail status");
                let (heading, scroll_clip) =
                    text(label(locale, "Lab mail", "Учебная почта")).expect("mail viewport");
                assert!(screen.contains_rect(feedback) && clip.contains_rect(feedback));
                assert!(feedback.bottom() < heading.top());
                assert!(feedback.bottom() <= scroll_clip.top());
            }
        }
    }

    #[test]
    fn both_locales_fit_narrow_pc_window() {
        for locale in [Locale::Ru, Locale::En] {
            let (mut ws, pc, server) = cold();
            let mut editor = Editor {
                revision: Some(ws.revision),
                form: Form {
                    server: Some(server),
                    account: "b@mail.example".into(),
                    ..Form::default()
                },
                ..Editor::default()
            };
            let ctx = egui::Context::default();
            let _out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 360.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &mut ws, pc, locale);
                        assert!(ui.min_rect().width() <= 268.0);
                    });
                },
            );
        }
    }
}
