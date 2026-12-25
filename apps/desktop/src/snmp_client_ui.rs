use crate::{Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    Action, Drop,
    snmp::{self, Object, OperStatus, Value},
};
use netlab_topology::Project;
use std::{
    num::NonZeroU16,
    sync::mpsc::{self, Receiver, TryRecvError},
};

const LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Field {
    #[default]
    Name,
    Count,
    Admin,
    Link,
}

impl Field {
    fn caption(self, locale: Locale) -> &'static str {
        match self {
            Self::Name => label(locale, "Device name", "Имя устройства"),
            Self::Count => label(locale, "Interface count", "Число интерфейсов"),
            Self::Admin => label(locale, "Interface enabled", "Интерфейс включён"),
            Self::Link => label(locale, "Link state", "Состояние порта"),
        }
    }

    fn object(self, row: u16) -> Option<Object> {
        Some(match self {
            Self::Name => Object::SystemName,
            Self::Count => Object::InterfaceCount,
            Self::Admin => Object::InterfaceAdmin(NonZeroU16::new(row)?),
            Self::Link => Object::InterfaceOper(NonZeroU16::new(row)?),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Form {
    server: Option<NodeId>,
    field: Field,
    row: u16,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            server: None,
            field: Field::Name,
            row: 1,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Name(String),
    Count(usize),
    Admin(bool),
    Link(OperStatus),
    Missing,
    NoListener,
    NoRequest,
    NoReply,
    Failed,
}

impl Status {
    fn text(&self, locale: Locale) -> String {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Name(name) => name.clone(),
            Self::Count(count) => count.to_string(),
            Self::Admin(true) => tr("Enabled", "Включён").into(),
            Self::Admin(false) => tr("Disabled", "Отключён").into(),
            Self::Link(OperStatus::Up) => tr("Link up", "Связь есть").into(),
            Self::Link(OperStatus::Down) => tr("Link down", "Связи нет").into(),
            Self::Link(OperStatus::LowerLayerDown) => tr(
                "Check the cable or the other device.",
                "Проверьте кабель или соседнее устройство.",
            )
            .into(),
            Self::Missing => tr(
                "No interface with this number.",
                "Интерфейса с таким номером нет.",
            )
            .into(),
            Self::NoListener => tr(
                "The Server received the request, but monitoring is off.",
                "Запрос дошёл до сервера, но мониторинг выключен.",
            )
            .into(),
            Self::NoRequest => tr(
                "The request did not reach the Server. Check the virtual links and IPv4 route.",
                "Запрос не дошёл до сервера. Проверьте соединения и маршрут IPv4.",
            )
            .into(),
            Self::NoReply => tr(
                "The Server replied, but the reply did not come back. Check its gateway.",
                "Сервер ответил, но ответ не дошёл. Проверьте шлюз сервера.",
            )
            .into(),
            Self::Failed => tr(
                "Could not run the virtual query. Check both IPv4 addresses.",
                "Не удалось выполнить запрос. Проверьте IPv4-адреса обоих устройств.",
            )
            .into(),
        }
    }
}

fn read(project: &Project, pc: NodeId, server: NodeId, object: Object) -> Status {
    let Ok(result) = snmp::query(project, pc, server, object) else {
        return Status::Failed;
    };
    match result.value {
        Some(Value::Name(name)) => Status::Name(name.into()),
        Some(Value::Count(count)) => Status::Count(count),
        Some(Value::AdminUp(up)) => Status::Admin(up),
        Some(Value::OperStatus(state)) => Status::Link(state),
        Some(Value::NoSuchInstance) => Status::Missing,
        None if result.reply.is_some() => Status::NoReply,
        None if result.request.trace.iter().any(|entry| {
            matches!(
                entry.action,
                Action::Dropped {
                    reason: Drop::UdpPortUnbound,
                    ..
                }
            )
        }) =>
        {
            Status::NoListener
        }
        None => Status::NoRequest,
    }
}

struct Job {
    revision: crate::services::ServiceStamp,
    form: Form,
    rx: Receiver<Status>,
}

#[derive(Default)]
pub(crate) struct Editor {
    form: Form,
    job: Option<Job>,
    status: Option<(crate::services::ServiceStamp, Form, Status)>,
}

impl Editor {
    pub(crate) fn cancel(&mut self) {
        self.job = None;
        self.status = None;
    }

    fn poll(&mut self, workspace: &Workspace) {
        let current = (workspace.service_stamp(), self.form);
        if self
            .status
            .as_ref()
            .is_some_and(|(revision, form, _)| (*revision, *form) != current)
        {
            self.status = None;
        }
        let Some(job) = &self.job else { return };
        if (job.revision, job.form) != current {
            self.job = None;
            return;
        }
        let status = match job.rx.try_recv() {
            Ok(status) => status,
            Err(TryRecvError::Disconnected) => Status::Failed,
            Err(TryRecvError::Empty) => return,
        };
        self.job = None;
        self.status = Some((current.0, current.1, status));
    }

    fn start(&mut self, workspace: &Workspace, pc: NodeId, context: &egui::Context) {
        let (Some(server), Some(object)) =
            (self.form.server, self.form.field.object(self.form.row))
        else {
            return;
        };
        let project = workspace.service_project();
        let repaint = context.clone();
        let (tx, rx) = mpsc::channel();
        self.status = None;
        if std::thread::Builder::new()
            .name("netlab-monitoring".into())
            .spawn(move || {
                let _ = tx.send(read(&project, pc, server, object));
                repaint.request_repaint();
            })
            .is_ok()
        {
            self.job = Some(Job {
                revision: workspace.service_stamp(),
                form: self.form,
                rx,
            });
        } else {
            self.status = Some((workspace.service_stamp(), self.form, Status::Failed));
        }
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        pc: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::ScrollArea::vertical()
            .id_salt("pc-snmp")
            .show(ui, |ui| {
                ui.heading(tr("Virtual monitoring", "Виртуальный мониторинг"));
                ui.label(tr(
                    "Read one value from a Server in this project.",
                    "Прочитайте одно значение с сервера внутри проекта.",
                ));
                if workspace.topology.nodes().take(LIMIT + 1).count() > LIMIT {
                    self.cancel();
                    ui.label(tr(
                        "This panel supports up to 64 devices.",
                        "Панель поддерживает до 64 устройств.",
                    ));
                    return;
                }
                if workspace.service_host_ipv4(pc).is_none() {
                    self.cancel();
                    ui.label(tr(
                        "Configure IPv4 or acquire a DHCP lease first.",
                        "Сначала настройте IPv4 или получите адрес по DHCP.",
                    ));
                    return;
                }
                let connected = workspace.service_component(pc);
                let servers: Vec<_> = workspace
                    .topology
                    .nodes()
                    .filter(|(id, _)| connected.contains(id))
                    .filter_map(|(id, node)| {
                        (node.profile == Profile::Server).then_some(())?;
                        Some((
                            id,
                            format!(
                                "{} · {}",
                                workspace.topology.host_ipv4(id, false)?.address(),
                                node.name
                            ),
                        ))
                    })
                    .collect();
                let selected = servers.iter().find(|(id, _)| Some(*id) == self.form.server);
                if selected.is_none() {
                    self.form.server = None;
                }
                if servers.is_empty() {
                    self.cancel();
                    ui.label(tr(
                        "Add a virtual Server with an IPv4 address.",
                        "Добавьте виртуальный сервер с IPv4-адресом.",
                    ));
                    return;
                }
                ui.label(tr("Server", "Сервер"));
                egui::ComboBox::from_id_salt("monitor-target")
                    .truncate()
                    .width(ui.available_width().min(220.0))
                    .selected_text(selected.map_or(
                        tr("Select Server", "Выберите сервер"),
                        |(_, text)| text.as_str(),
                    ))
                    .show_ui(ui, |ui| {
                        for (id, name) in &servers {
                            ui.selectable_value(&mut self.form.server, Some(*id), name);
                        }
                    });
                ui.label(tr("Value", "Значение"));
                egui::ComboBox::from_id_salt("monitor-object")
                    .selected_text(self.form.field.caption(locale))
                    .show_ui(ui, |ui| {
                        for field in [Field::Name, Field::Count, Field::Admin, Field::Link] {
                            ui.selectable_value(&mut self.form.field, field, field.caption(locale));
                        }
                    });
                if matches!(self.form.field, Field::Admin | Field::Link) {
                    ui.label(tr(
                        "Interface number (starts at 1)",
                        "Номер интерфейса (начиная с 1)",
                    ));
                    ui.add(egui::DragValue::new(&mut self.form.row).range(1..=u16::MAX));
                }
                self.poll(workspace);
                if ui
                    .add_enabled(
                        self.job.is_none() && self.form.server.is_some(),
                        egui::Button::new(tr("Read value", "Прочитать значение")),
                    )
                    .clicked()
                {
                    self.start(workspace, pc, ui.ctx());
                }
                if self.job.is_some() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        if ui.button(tr("Cancel", "Отменить")).clicked() {
                            self.cancel();
                        }
                    });
                }
                if let Some((_, _, status)) = &self.status {
                    ui.label(status.text(locale));
                }
            });
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_snmp_lab.rs"]
mod lab;

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_snmp_worker_reads_virtual_interface_count() {
        use crate::services::service_lab::{routed_lease, wait};
        let (ws, pc, server) = routed_lease();
        let before = ws.topology.clone();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                field: Field::Count,
                row: 1,
            },
            ..Default::default()
        };
        editor.start(&ws, pc, &egui::Context::default());
        wait(|| {
            editor.poll(&ws);
            editor.job.is_none()
        });
        assert!(matches!(editor.status, Some((_, _, Status::Count(1)))));
        assert_eq!(ws.topology, before);
    }

    use super::*;
    use crate::{Endpoint, Kind};
    use netlab_topology::{Command, HostIpv4, snmp::Config};

    #[test]
    fn reopened_routed_labs_distinguish_reply_loss_and_service_off() {
        for (enabled, gateway, expected) in [
            (true, true, Status::Name("Статус".into())),
            (false, true, Status::NoListener),
            (true, false, Status::NoReply),
        ] {
            let (project, [pc, server]) = lab::build(enabled, gateway);
            let archive =
                netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &project)
                    .unwrap();
            let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
            assert_eq!(reopened, project);
            assert_eq!(read(&reopened, pc, server, Object::SystemName), expected);
            assert_eq!(reopened, project);
            reopened.restore_startup(server).unwrap();
            assert_eq!(
                read(&reopened, pc, server, Object::SystemName),
                Status::Name("Статус".into())
            );
        }
    }

    #[test]
    fn read_queries_the_project_and_stale_or_cancelled_result_does_not_publish() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Pc));
        assert!(workspace.add(Kind::Server));
        let result: Vec<_> = workspace.topology.nodes().map(|(id, _)| id).collect();
        let (pc, server) = (result[0], result[1]);
        workspace
            .topology
            .apply(Command::Connect {
                a: Endpoint { node: pc, port: 0 },
                b: Endpoint {
                    node: server,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        for (node, addr) in [(pc, [192, 0, 2, 20]), (server, [192, 0, 2, 30])] {
            workspace
                .topology
                .set_running_host_ipv4(node, HostIpv4::new(addr.into(), 24).ok())
                .unwrap();
        }
        assert_eq!(
            read(&workspace.topology, pc, server, Object::InterfaceCount),
            Status::NoListener
        );
        workspace
            .topology
            .set_running_snmp_config(server, Some(Config { enabled: true }))
            .unwrap();
        let before = workspace.topology.clone();
        assert_eq!(
            read(&workspace.topology, pc, server, Object::InterfaceCount),
            Status::Count(1)
        );
        assert_eq!(
            read(
                &workspace.topology,
                pc,
                server,
                Object::InterfaceOper(NonZeroU16::MAX)
            ),
            Status::Missing
        );
        let mut editor = Editor::default();
        for cancelled in [false, true] {
            let (tx, rx) = mpsc::channel();
            tx.send(Status::Count(1)).unwrap();
            editor.job = Some(Job {
                revision: workspace.service_stamp(),
                form: editor.form,
                rx,
            });
            if cancelled {
                editor.cancel();
            } else {
                editor.form.row += 1;
            }
            editor.poll(&workspace);
            assert!(editor.status.is_none());
        }
        assert_eq!(workspace.topology, before);
    }

    #[test]
    fn both_locales_fit_with_a_long_server_name_and_interface_number() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Pc));
        assert!(workspace.add(Kind::Server));
        let result: Vec<_> = workspace.topology.nodes().map(|(id, _)| id).collect();
        let (pc, server) = (result[0], result[1]);
        workspace
            .topology
            .apply(Command::Rename {
                node: server,
                name: "Ш".repeat(64),
            })
            .unwrap();
        for (node, addr) in [(pc, [192, 0, 2, 20]), (server, [192, 0, 2, 30])] {
            workspace
                .topology
                .set_running_host_ipv4(node, HostIpv4::new(addr.into(), 24).ok())
                .unwrap();
        }
        let form = Form {
            server: Some(server),
            field: Field::Link,
            row: u16::MAX,
        };
        let before = workspace.topology.clone();
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor {
                form,
                status: Some((workspace.service_stamp(), form, Status::NoReply)),
                job: None,
            };
            let output = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &workspace, pc, locale);
                        assert!(ui.min_rect().right() <= 268.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(workspace.topology, before);
    }
}
