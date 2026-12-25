use crate::{Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    Action, Drop,
    syslog::{Delivery, DeliveryError, Message, Outcome, send},
};
use std::sync::mpsc::{self, Receiver, TryRecvError};

const LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Accepted,
    Filtered { severity: u8, maximum: u8 },
    NoListener,
    NotDelivered,
    Stale,
    Failed,
}

type WorkerResult = Result<Delivery, DeliveryError>;

struct Job {
    revision: crate::services::ServiceStamp,
    collector: NodeId,
    level: u8,
    rx: Receiver<WorkerResult>,
}

pub(crate) struct Editor {
    collector: Option<NodeId>,
    level: u8,
    job: Option<Job>,
    status: Option<(crate::services::ServiceStamp, Status)>,
}

impl Default for Editor {
    fn default() -> Self {
        Self {
            collector: None,
            level: 4,
            job: None,
            status: None,
        }
    }
}

fn lab_message(locale: Locale, severity: u8) -> Message<'static> {
    Message {
        facility: 16,
        severity,
        host: "virtual-pc",
        app: "NetLab",
        id: "LAB",
        text: label(
            locale,
            "Test event from a virtual PC.",
            "Учебное событие от виртуального ПК.",
        ),
    }
}

impl Editor {
    pub(crate) fn cancel(&mut self) {
        self.job = None;
        self.status = None;
    }

    pub(crate) fn poll(&mut self, workspace: &mut Workspace) {
        if self
            .status
            .is_some_and(|(revision, _)| revision != workspace.service_stamp())
        {
            self.status = None;
        }
        let Some(job) = &self.job else { return };
        let result = match job.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        let Some(job) = self.job.take() else { return };
        let status = if job.revision != workspace.service_stamp()
            || self.collector != Some(job.collector)
            || self.level != job.level
        {
            Status::Stale
        } else if let Some(Ok(delivery)) = result.filter(|result| {
            result
                .as_ref()
                .is_ok_and(|d| d.collector() == job.collector)
        }) {
            receive(workspace, delivery)
        } else {
            Status::Failed
        };
        self.status = Some((workspace.service_stamp(), status));
    }

    fn start(&mut self, workspace: &Workspace, pc: NodeId, locale: Locale, ctx: &egui::Context) {
        if self.job.is_some() {
            return;
        }
        let Some(collector) = self.collector else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let topology = workspace.service_project();
        let level = self.level;
        let repaint = ctx.clone();
        self.status = None;
        let launched = std::thread::Builder::new()
            .name("netlab-syslog".into())
            .spawn(move || {
                let _ = tx.send(send(&topology, pc, collector, lab_message(locale, level)));
                repaint.request_repaint();
            });
        if launched.is_ok() {
            self.job = Some(Job {
                revision: workspace.service_stamp(),
                collector,
                level,
                rx,
            });
        } else {
            self.status = Some((workspace.service_stamp(), Status::Failed));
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
        ui.heading(tr("Send a lab Syslog event", "Учебное событие Syslog"));
        ui.label(tr(
            "Only within this project; no system logs are read.",
            "Только внутри проекта. Системные журналы не читаются.",
        ));
        if workspace.topology.nodes().take(LIMIT + 1).count() > LIMIT {
            ui.label(tr(
                "This tool supports up to 64 devices.",
                "Инструмент поддерживает до 64 устройств.",
            ));
            return;
        }
        if workspace.service_host_ipv4(pc).is_none() {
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
                if id == pc || node.profile != Profile::Server {
                    return None;
                }
                let address = workspace.topology.host_ipv4(id, false)?.address();
                Some((id, address))
            })
            .collect();
        if servers.is_empty() {
            self.collector = None;
            ui.label(tr(
                "Add a virtual Server with an IPv4 address.",
                "Добавьте виртуальный сервер с IPv4-адресом.",
            ));
            return;
        }
        if !servers.iter().any(|(id, _)| Some(*id) == self.collector) {
            self.collector = None;
            self.status = None;
        }
        let previous = (self.collector, self.level);
        ui.add_enabled_ui(self.job.is_none(), |ui| {
            ui.label(tr(
                "Virtual collector (UDP 514)",
                "Сервер в проекте (UDP 514)",
            ));
            let selected = servers
                .iter()
                .find(|(id, _)| Some(*id) == self.collector)
                .map_or_else(
                    || tr("Choose a Server", "Выберите сервер").into(),
                    |(id, ip)| format!("{ip} · #{}", id.get()),
                );
            egui::ComboBox::from_id_salt(("syslog-collector", pc.get()))
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for (id, ip) in servers {
                        ui.selectable_value(
                            &mut self.collector,
                            Some(id),
                            format!("{ip} · #{}", id.get()),
                        );
                    }
                });
            ui.label(tr(
                "Severity (0 is most urgent)",
                "Уровень (0 – самый срочный)",
            ));
            egui::ComboBox::from_id_salt(("syslog-level", pc.get()))
                .selected_text(self.level.to_string())
                .show_ui(ui, |ui| {
                    for n in 0..=7 {
                        ui.selectable_value(&mut self.level, n, n.to_string());
                    }
                });
        });
        if previous != (self.collector, self.level) {
            self.status = None;
        }
        if ui
            .add_enabled(
                self.job.is_none() && self.collector.is_some(),
                egui::Button::new(tr("Send lab event", "Отправить учебное событие")),
            )
            .clicked()
        {
            self.start(workspace, pc, locale, ui.ctx());
        }
        if self.job.is_some() {
            ui.label(tr("Simulating delivery…", "Проверяется доставка…"));
        }
        if let Some((_, status)) = self.status {
            let line: String = match status {
                Status::Accepted => tr(
                    "Accepted. Open Syslog on the Server to see the entry.",
                    "Принято. Откройте Syslog на сервере, чтобы увидеть запись.",
                )
                .into(),
                Status::Filtered { severity, maximum } => format!(
                    "{}: {severity} > {maximum}",
                    tr("Filtered by the Server", "Сервер отфильтровал уровень")
                ),
                Status::NoListener => tr(
                    "Reached the Server, but it is not listening on UDP 514.",
                    "Пакет дошёл, но сервер не слушает UDP 514.",
                )
                .into(),
                Status::NotDelivered => tr(
                    "Not delivered. Check the virtual links and IPv4 route.",
                    "Пакет не дошёл. Проверьте связи и маршрут IPv4.",
                )
                .into(),
                Status::Stale => tr(
                    "The project changed. Send again to check the current route.",
                    "Проект изменился. Отправьте событие заново.",
                )
                .into(),
                Status::Failed => tr(
                    "This lab event could not be simulated.",
                    "Не удалось смоделировать событие.",
                )
                .into(),
            };
            ui.label(line);
        }
    }
}

fn receive(workspace: &mut Workspace, delivery: Delivery) -> Status {
    match delivery.outcome {
        Outcome::Accepted(_) => {
            workspace.syslog.observe(delivery);
            Status::Accepted
        }
        Outcome::Filtered { severity, maximum } => Status::Filtered { severity, maximum },
        Outcome::NotDelivered => {
            if delivery.datagram.trace.iter().any(|entry| {
                matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::UdpPortUnbound,
                        ..
                    }
                )
            }) {
                Status::NoListener
            } else {
                Status::NotDelivered
            }
        }
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_syslog_lab.rs"]
mod fixture;

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_syslog_worker_delivers_and_filters_real_datagram() {
        use crate::services::service_lab::{routed_lease, wait};
        let (mut ws, pc, collector) = routed_lease();
        let before = ws.topology.clone();
        let mut editor = Editor {
            collector: Some(collector),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        editor.start(&ws, pc, Locale::Ru, &ctx);
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(matches!(editor.status, Some((_, Status::Accepted))));
        assert_eq!(ws.syslog.rows(collector).count(), 1);
        editor.level = 5;
        editor.start(&ws, pc, Locale::Ru, &ctx);
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(matches!(editor.status, Some((_, Status::Filtered { .. }))));
        assert_eq!(ws.syslog.rows(collector).count(), 1);
        assert_eq!(ws.topology, before);
    }

    use super::*;

    fn lab() -> (Workspace, NodeId, NodeId) {
        use std::io::Cursor;
        let (project, pc, server) = fixture::build(true, true);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        (Workspace::with_topology(reopened).unwrap(), pc, server)
    }

    fn finished(editor: &mut Editor, ws: &Workspace, pc: NodeId, collector: NodeId) {
        let (tx, rx) = mpsc::channel();
        tx.send(send(
            &ws.service_project(),
            pc,
            collector,
            lab_message(Locale::Ru, editor.level),
        ))
        .unwrap();
        editor.job = Some(Job {
            revision: ws.service_stamp(),
            collector,
            level: editor.level,
            rx,
        });
    }

    #[test]
    fn only_a_current_delivered_job_appends_and_never_changes_project() {
        let (mut ws, pc, collector) = lab();
        let mut editor = Editor {
            collector: Some(collector),
            ..Default::default()
        };
        let original = ws.topology.clone();
        let revision = ws.service_stamp();
        ws.dirty = false;
        finished(&mut editor, &ws, pc, collector);
        editor.poll(&mut ws);
        editor.poll(&mut ws);
        assert_eq!(editor.status, Some((revision, Status::Accepted)));
        assert_eq!(ws.syslog.rows(collector).count(), 1);
        assert_eq!(ws.topology, original);
        assert!(!ws.dirty);
        editor.level = 5;
        finished(&mut editor, &ws, pc, collector);
        editor.poll(&mut ws);
        assert_eq!(
            editor.status,
            Some((
                revision,
                Status::Filtered {
                    severity: 5,
                    maximum: 4
                }
            ))
        );
        editor.level = 4;
        finished(&mut editor, &ws, pc, collector);
        ws.revision += 1;
        editor.poll(&mut ws);
        assert_eq!(editor.status, Some((ws.service_stamp(), Status::Stale)));
        finished(&mut editor, &ws, pc, collector);
        editor.cancel();
        editor.poll(&mut ws);
        assert_eq!(editor.status, None);
        ws.topology
            .set_running_syslog_config(collector, None)
            .unwrap();
        finished(&mut editor, &ws, pc, collector);
        editor.poll(&mut ws);
        assert_eq!(
            editor.status,
            Some((ws.service_stamp(), Status::NoListener))
        );
        assert_eq!(ws.syslog.rows(collector).count(), 1);
    }

    #[test]
    fn pc_form_stays_narrow_in_both_languages() {
        let (ws, pc, collector) = lab();
        let mut editor = Editor {
            collector: Some(collector),
            status: Some((ws.service_stamp(), Status::Accepted)),
            ..Default::default()
        };
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let frame = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &ws, pc, locale);
                        assert!(ui.min_rect().right() <= 268.0);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
        }
    }
}
