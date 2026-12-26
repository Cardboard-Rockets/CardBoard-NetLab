use crate::{Endpoint, Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    Action, Drop, Host, UdpBinding,
    ntp::{Exchange, Query, Sample, query},
};
use netlab_simulation_core::Tick;
use netlab_topology::{Project, ntp::MAX_OFFSET_MS};
use std::{
    net::Ipv4Addr,
    num::NonZeroU16,
    sync::mpsc::{self, Receiver, TryRecvError},
};

const LIMIT: usize = 64;
const CLIENT_UDP: NonZeroU16 = NonZeroU16::new(50_001).unwrap();
const UNITS_PER_MS: f64 = 4_294_967.296;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    NeedsAddress,
    Server,
    Offset,
    TooManyDevices,
    Worker,
    Exchange,
    Stale,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |a, b| label(locale, a, b);
        match self {
            Self::NeedsAddress => tr(
                "Configure IPv4 or acquire a DHCP lease first.",
                "Сначала настройте IPv4 или получите адрес по DHCP.",
            ),
            Self::Server => tr(
                "Select a virtual server with static IPv4.",
                "Выберите виртуальный сервер со статическим IPv4.",
            ),
            Self::Offset => tr(
                "Enter an integer from −86400000 to 86400000.",
                "Введите целое число от −86400000 до 86400000.",
            ),
            Self::TooManyDevices => tr(
                "NTP measurement supports up to 64 devices.",
                "Измерение NTP поддерживает до 64 устройств.",
            ),
            Self::Worker => tr(
                "The NTP measurement could not start or finish.",
                "Не удалось запустить или завершить измерение NTP.",
            ),
            Self::Exchange => tr(
                "Check the virtual addresses, links and routing.",
                "Проверьте виртуальные адреса, соединения и маршруты.",
            ),
            Self::Stale => tr(
                "The project changed. Run a new measurement.",
                "Проект изменился. Выполните новое измерение.",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Outcome {
    Measured(Sample),
    NoListener,
    RequestLost,
    ReplyLost,
}

fn summarize(report: Exchange) -> Result<Outcome, Problem> {
    if let Some(sample) = report.sample {
        return Ok(Outcome::Measured(sample));
    }
    if report.request.received.is_none() {
        let unbound = report.request.trace.iter().any(|entry| {
            matches!(
                entry.action,
                Action::Dropped {
                    reason: Drop::UdpPortUnbound,
                    ..
                }
            )
        });
        return Ok(if unbound {
            Outcome::NoListener
        } else {
            Outcome::RequestLost
        });
    }
    if report.reply.is_some_and(|reply| reply.received.is_none()) {
        return Ok(Outcome::ReplyLost);
    }
    Err(Problem::Exchange)
}

fn configured_host(project: &Project, node: NodeId) -> Option<Host> {
    let ipv4 = project.host_ipv4(node, false)?;
    Some(Host {
        port: Endpoint { node, port: 0 },
        address: ipv4.address(),
        prefix: ipv4.prefix(),
    })
}

fn offset(value: &str) -> Result<i32, Problem> {
    value
        .trim()
        .parse::<i32>()
        .ok()
        .filter(|value| (-MAX_OFFSET_MS..=MAX_OFFSET_MS).contains(value))
        .ok_or(Problem::Offset)
}

fn prepare(
    project: &Project,
    pc: NodeId,
    server: Option<NodeId>,
    offset_ms: i32,
) -> Result<(Vec<Host>, Query), Problem> {
    if project.nodes().take(LIMIT + 1).count() > LIMIT {
        return Err(Problem::TooManyDevices);
    }
    let source = configured_host(project, pc)
        .filter(|_| {
            project
                .node(pc)
                .is_some_and(|node| node.profile == Profile::Computer)
        })
        .ok_or(Problem::NeedsAddress)?;
    let server = server
        .filter(|&id| {
            project
                .node(id)
                .is_some_and(|node| node.profile == Profile::Server)
        })
        .and_then(|id| configured_host(project, id))
        .ok_or(Problem::Server)?;
    let hosts = project
        .nodes()
        .filter_map(|(id, _)| configured_host(project, id))
        .collect();
    Ok((
        hosts,
        Query {
            client: UdpBinding {
                host: source.port,
                port: CLIENT_UDP,
            },
            server,
            start: Tick(0),
            client_offset_ms: offset_ms,
        },
    ))
}

struct Job {
    revision: crate::services::ServiceStamp,
    address: Ipv4Addr,
    rx: Receiver<Result<Outcome, Problem>>,
}

struct ResultRow {
    revision: crate::services::ServiceStamp,
    address: Ipv4Addr,
    outcome: Outcome,
}

struct JobOutcome {
    revision: crate::services::ServiceStamp,
    result: Result<Outcome, Problem>,
}

pub(crate) struct ClientEditor {
    server: Option<NodeId>,
    offset: String,
    job: Option<Job>,
    last: Option<ResultRow>,
    problem: Option<Problem>,
}

impl Default for ClientEditor {
    fn default() -> Self {
        Self {
            server: None,
            offset: "0".into(),
            job: None,
            last: None,
            problem: None,
        }
    }
}

impl ClientEditor {
    pub(crate) fn cancel(&mut self) {
        self.job = None;
        self.last = None;
        self.problem = None;
    }

    pub(crate) fn poll(&mut self, workspace: &Workspace) {
        if self
            .last
            .as_ref()
            .is_some_and(|row| row.revision != workspace.service_stamp())
        {
            self.last = None;
            self.problem = Some(Problem::Stale);
        }
        let Some(job) = self.job.as_ref() else { return };
        let result = match job.rx.try_recv() {
            Ok(outcome) => outcome,
            Err(TryRecvError::Disconnected) => Err(Problem::Worker),
            Err(TryRecvError::Empty) => return,
        };
        let address = job.address;
        let result = JobOutcome {
            revision: job.revision,
            result,
        };
        self.job = None;
        self.accept(workspace, address, result);
    }

    fn accept(&mut self, workspace: &Workspace, address: Ipv4Addr, outcome: JobOutcome) {
        self.last = None;
        if outcome.revision != workspace.service_stamp() {
            self.problem = Some(Problem::Stale);
        } else {
            match outcome.result {
                Ok(result) => {
                    self.last = Some(ResultRow {
                        revision: workspace.service_stamp(),
                        address,
                        outcome: result,
                    });
                    self.problem = None;
                }
                Err(problem) => self.problem = Some(problem),
            }
        }
    }

    fn start(
        &mut self,
        workspace: &Workspace,
        pc: NodeId,
        repaint: egui::Context,
    ) -> Result<(), Problem> {
        if self.job.is_some() {
            return Ok(());
        }
        let snapshot = workspace.service_project();
        let (hosts, request) = prepare(&snapshot, pc, self.server, offset(&self.offset)?)?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("netlab-virtual-ntp".into())
            .spawn(move || {
                let result = query(&snapshot, &hosts, request)
                    .map_err(|_| Problem::Exchange)
                    .and_then(summarize);
                let _ = tx.send(result);
                repaint.request_repaint();
            })
            .map_err(|_| Problem::Worker)?;
        self.job = Some(Job {
            revision: workspace.service_stamp(),
            address: request.server.address,
            rx,
        });
        Ok(())
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        pc: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.heading(tr("NTP measurement", "Измерение NTP"));
        ui.label(tr(
            "Measures virtual clock offset and round-trip delay. It never sets the system clock.",
            "Показывает смещение виртуальных часов и время обмена. Системное время не меняется.",
        ));
        let busy = self.job.is_some();
        let server_before = self.server;
        let connected = workspace.service_component(pc);
        if self.server.is_some_and(|id| !connected.contains(&id)) {
            self.server = None;
        }
        let selection = |id| {
            connected
                .contains(&id)
                .then(|| configured_host(&workspace.topology, id))
                .flatten()
                .map(|host| host.address.to_string())
        };
        let target = self.server.and_then(selection);
        let large = workspace.topology.nodes().take(LIMIT + 1).count() > LIMIT;
        let mut edited = false;
        ui.add_enabled_ui(!busy, |ui| {
            let server_label = ui.label(tr("Server IPv4", "IPv4 сервера"));
            egui::ComboBox::from_id_salt(("ntp-server", pc.get()))
                .width(157.0)
                .selected_text(
                    target
                        .as_deref()
                        .unwrap_or(tr("Select server", "Выберите сервер")),
                )
                .show_ui(ui, |ui| {
                    for (id, node) in workspace.topology.nodes().take(LIMIT) {
                        if node.profile == Profile::Server
                            && let Some(address) = selection(id)
                        {
                            let name = node.name.chars().take(18).collect::<String>();
                            ui.selectable_value(
                                &mut self.server,
                                Some(id),
                                format!("{address} · {name}"),
                            );
                        }
                    }
                })
                .response
                .labelled_by(server_label.id);
            let caption = ui.label(tr(
                "Client clock offset (ms)",
                "Смещение часов клиента (мс)",
            ));
            edited = ui
                .add(
                    egui::TextEdit::singleline(&mut self.offset)
                        .char_limit(12)
                        .desired_width(112.0),
                )
                .labelled_by(caption.id)
                .changed();
        });
        if edited || server_before != self.server {
            self.last = None;
            self.problem = None;
        }
        let initial_problem = if large {
            Some(Problem::TooManyDevices)
        } else if workspace.service_host_ipv4(pc).is_none() {
            Some(Problem::NeedsAddress)
        } else if offset(&self.offset).is_err() {
            Some(Problem::Offset)
        } else {
            None
        };
        if let Some(problem) = initial_problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
        }
        if ui
            .add_enabled(
                !busy && initial_problem.is_none() && self.server.and_then(selection).is_some(),
                egui::Button::new(tr("Measure", "Измерить")),
            )
            .clicked()
        {
            self.last = None;
            self.problem = self.start(workspace, pc, ui.ctx().clone()).err();
        }
        if busy {
            ui.label(tr("Measuring…", "Измерение…"));
        }
        if let Some(problem) = self
            .problem
            .filter(|problem| Some(*problem) != initial_problem)
        {
            ui.colored_label(ui.visuals().warn_fg_color, problem.text(locale));
        }
        if let Some(row) = &self.last {
            ui.separator();
            ui.label(format!("{}: {}", tr("Server", "Сервер"), row.address));
            let (request, reply) = match row.outcome {
                Outcome::Measured(sample) => {
                    let unit = tr("ms", "мс");
                    ui.label(format!(
                        "{}: {:+.3} {unit}",
                        tr("Clock offset", "Смещение часов"),
                        sample.offset_units as f64 / UNITS_PER_MS
                    ));
                    ui.label(format!(
                        "{}: {:.3} {unit}",
                        tr("Round-trip delay", "Время обмена"),
                        sample.delay_units as f64 / UNITS_PER_MS
                    ));
                    (tr("Delivered", "Доставлен"), tr("Delivered", "Доставлен"))
                }
                Outcome::NoListener => (
                    tr("No NTP listener", "Нет службы NTP"),
                    tr("Not sent", "Не отправлен"),
                ),
                Outcome::RequestLost => (
                    tr("Not delivered", "Не доставлен"),
                    tr("Not sent", "Не отправлен"),
                ),
                Outcome::ReplyLost => (
                    tr("Delivered", "Доставлен"),
                    tr("Not delivered", "Не доставлен"),
                ),
            };
            ui.label(format!("{}: {request}", tr("Request", "Запрос")));
            ui.label(format!("{}: {reply}", tr("Reply", "Ответ")));
        }
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_ntp_lab.rs"]
mod lab;

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_ntp_worker_measures_virtual_clock() {
        use crate::services::service_lab::{routed_lease, wait};
        let (ws, pc, server) = routed_lease();
        let before = ws.topology.clone();
        let mut editor = ClientEditor {
            server: Some(server),
            offset: "500".into(),
            ..Default::default()
        };
        editor.start(&ws, pc, egui::Context::default()).unwrap();
        wait(|| {
            editor.poll(&ws);
            editor.job.is_none()
        });
        let Outcome::Measured(sample) = editor.last.unwrap().outcome else {
            panic!("NTP not delivered")
        };
        assert!((sample.offset_units as f64 / UNITS_PER_MS + 1250.0).abs() < 0.001);
        assert_eq!(ws.topology, before);
    }

    use super::*;
    use std::io::Cursor;

    fn fixture(enabled: bool, gateway: bool) -> (Workspace, NodeId, NodeId) {
        let (project, hosts) = lab::build(enabled, gateway);
        let archive = netlab_project_format::write_to(Cursor::new(Vec::new()), &project).unwrap();
        let project = netlab_project_format::read_from(archive).unwrap().project;
        (
            Workspace::with_topology(project).unwrap(),
            hosts[0].port.node,
            hosts[1].port.node,
        )
    }

    #[test]
    fn result_labels_distinguish_reopened_virtual_labs_without_modifying_them() {
        for (enabled, return_path) in [(true, true), (true, false), (false, true)] {
            let (workspace, pc, server) = fixture(enabled, return_path);
            let baseline = workspace.topology.clone();
            assert!(matches!(
                prepare(&workspace.topology, pc, Some(pc), 0),
                Err(Problem::Server)
            ));
            let (hosts, request) = prepare(&workspace.topology, pc, Some(server), 500).unwrap();
            let result = summarize(query(&workspace.topology, &hosts, request).unwrap()).unwrap();
            match (enabled, return_path, result) {
                (true, true, Outcome::Measured(sample)) => {
                    assert!((sample.offset_units as f64 / UNITS_PER_MS + 1250.0).abs() < 0.001);
                    assert!(sample.delay_units > 0);
                }
                (true, false, Outcome::ReplyLost) | (false, true, Outcome::NoListener) => {}
                _ => panic!("unexpected outcome {result:?}"),
            }
            assert_eq!(workspace.topology, baseline);
        }
    }

    #[test]
    fn stale_result_is_not_displayed_and_narrow_form_fits_both_languages() {
        let (mut workspace, pc, server) = fixture(true, true);
        let mut editor = ClientEditor {
            server: Some(server),
            ..Default::default()
        };
        let address = [198, 51, 100, 30].into();
        let revision = workspace.service_stamp();
        workspace.revision += 1;
        editor.accept(
            &workspace,
            address,
            JobOutcome {
                revision,
                result: Ok(Outcome::ReplyLost),
            },
        );
        assert!(editor.last.is_none());
        assert_eq!(editor.problem, Some(Problem::Stale));
        editor.accept(
            &workspace,
            address,
            JobOutcome {
                revision: workspace.service_stamp(),
                result: Ok(Outcome::ReplyLost),
            },
        );
        assert_eq!(editor.last.as_ref().unwrap().outcome, Outcome::ReplyLost);
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let result = context.run(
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
            assert!(!result.shapes.is_empty());
        }
    }
}
