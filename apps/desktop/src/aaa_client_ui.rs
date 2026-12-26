use crate::{Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    Action, Drop,
    aaa::{self, AdministrationTask, Decision, ExampleProof, Principal, Reason, Service},
    tcp,
};
use netlab_topology::Project;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
};

const LIMIT: usize = 64;
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

pub(crate) struct Store {
    epoch: u64,
    sequence: u64,
    journals: BTreeMap<NodeId, Slot>,
}

struct Slot {
    generation: u64,
    config: netlab_topology::aaa::Config,
    journal: aaa::Journal,
}

struct Snapshot {
    epoch: u64,
    generation: Option<u64>,
    server: NodeId,
    config: Option<netlab_topology::aaa::Config>,
    journal: aaa::Journal,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            epoch: NEXT_EPOCH.fetch_add(1, Ordering::Relaxed),
            sequence: 0,
            journals: BTreeMap::new(),
        }
    }
}

impl Store {
    pub(crate) fn reconcile(&mut self, project: &Project) {
        self.journals
            .retain(|server, slot| project.aaa_config(*server, false) == Some(slot.config));
    }

    pub(crate) fn journal(&self, project: &Project, server: NodeId) -> Option<&aaa::Journal> {
        let slot = self.journals.get(&server)?;
        (project.aaa_config(server, false) == Some(slot.config)).then_some(&slot.journal)
    }

    fn snapshot(&self, project: &Project, server: NodeId) -> Snapshot {
        let config = project.aaa_config(server, false);
        let slot = self
            .journals
            .get(&server)
            .filter(|slot| Some(slot.config) == config);
        Snapshot {
            epoch: self.epoch,
            generation: slot.map(|slot| slot.generation),
            server,
            config,
            journal: slot.map(|slot| slot.journal.clone()).unwrap_or_default(),
        }
    }

    fn accept(&mut self, project: &Project, completed: Completion) -> Status {
        let Completion { snapshot, status } = completed;
        let config = project.aaa_config(snapshot.server, false);
        if self.epoch != snapshot.epoch || snapshot.config != config {
            return Status::Stale;
        }
        if !matches!(status, Status::Evaluated(_)) {
            return status;
        }
        let Some(config) = config else {
            return Status::Stale;
        };
        let generation = self
            .journals
            .get(&snapshot.server)
            .map(|slot| slot.generation);
        if generation != snapshot.generation {
            return Status::Stale;
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.journals.insert(
            snapshot.server,
            Slot {
                generation: self.sequence,
                config,
                journal: snapshot.journal,
            },
        );
        status
    }
}

struct Completion {
    snapshot: Snapshot,
    status: Status,
}

impl Snapshot {
    fn run(mut self, project: &Project, pc: NodeId, form: Form) -> Completion {
        let status = if form.server == Some(self.server) {
            run(&mut self.journal, project, pc, form)
        } else {
            Status::Failed
        };
        Completion {
            snapshot: self,
            status,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Form {
    server: Option<NodeId>,
    service: Service,
    principal: Principal,
    proof: ExampleProof,
    task: AdministrationTask,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            server: None,
            service: Service::NetworkAccess,
            principal: Principal::LabStudent,
            proof: ExampleProof::Matching,
            task: AdministrationTask::ViewSettings,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    Evaluated(Decision),
    ListenerOff,
    NoRequest,
    NoReply,
    Stale,
    Failed,
}

impl Status {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Evaluated(decision) => match decision.reason {
                Reason::Allowed => tr(
                    "Identity accepted. The role allows this action.",
                    "Личность принята. Роль разрешает это действие.",
                ),
                Reason::InsufficientRole | Reason::WrongServiceForOperation => tr(
                    "Identity accepted, but this role cannot perform the action.",
                    "Личность принята, но у роли нет права на это действие.",
                ),
                Reason::UnrecognizedPrincipal => tr(
                    "Identity rejected: the example role is unknown.",
                    "Личность отклонена: учебная роль не распознана.",
                ),
                Reason::IncorrectExampleProof => tr(
                    "Identity rejected: the example choice does not match.",
                    "Личность отклонена: учебный ответ не совпадает.",
                ),
                Reason::ServiceOff => tr(
                    "The virtual service is off.",
                    "Виртуальная служба выключена.",
                ),
            },
            Self::ListenerOff => tr(
                "The server is reachable, but this exercise is off.",
                "Сервер доступен, но это упражнение выключено.",
            ),
            Self::NoRequest => tr(
                "No request completed. Check the virtual links and IPv4 route.",
                "Запрос не прошёл. Проверьте виртуальные соединения и маршрут IPv4.",
            ),
            Self::NoReply => tr(
                "No reply returned. Check the server's route back to the PC.",
                "Ответ не вернулся. Проверьте маршрут от сервера к ПК.",
            ),
            Self::Stale => tr(
                "The exercise changed while running. Try again.",
                "Пока шла проверка, упражнение изменилось. Повторите запрос.",
            ),
            Self::Failed => tr(
                "Unable to run the example. Check both IPv4 addresses.",
                "Не удалось запустить пример. Проверьте оба адреса IPv4.",
            ),
        }
    }
}

fn run(journal: &mut aaa::Journal, project: &Project, pc: NodeId, form: Form) -> Status {
    let Some(server) = form.server else {
        return Status::Failed;
    };
    match form.service {
        Service::NetworkAccess => {
            let Ok(result) = journal.run_network(project, pc, server, form.principal, form.proof)
            else {
                return Status::Failed;
            };
            if let Some(decision) = result.decision() {
                Status::Evaluated(decision)
            } else if result.reply.is_some() {
                Status::NoReply
            } else if result.request.trace.iter().any(|entry| {
                matches!(
                    entry.action,
                    Action::Dropped {
                        reason: Drop::UdpPortUnbound,
                        ..
                    }
                )
            }) {
                Status::ListenerOff
            } else {
                Status::NoRequest
            }
        }
        Service::DeviceAdministration => {
            let Ok(result) = journal.run_administration(
                project,
                pc,
                server,
                form.principal,
                form.proof,
                form.task,
            ) else {
                return Status::Failed;
            };
            if let Some(decision) = result.decision() {
                Status::Evaluated(decision)
            } else {
                match result.transport.outcome {
                    tcp::Outcome::Refused => Status::ListenerOff,
                    tcp::Outcome::Failed(Drop::ReplyOffSubnet) => Status::NoReply,
                    tcp::Outcome::Failed(_) => Status::NoRequest,
                    tcp::Outcome::Received(_) => Status::Failed,
                }
            }
        }
    }
}

pub(crate) fn choice<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    id: &str,
    name: &str,
    value: &mut T,
    options: &[(T, &str)],
) {
    ui.label(name);
    let text = options
        .iter()
        .find(|(option, _)| option == value)
        .map_or("—", |(_, caption)| *caption);
    egui::ComboBox::from_id_salt(id)
        .truncate()
        .width(ui.available_width().min(220.0))
        .selected_text(text)
        .show_ui(ui, |ui| {
            for &(option, caption) in options {
                ui.selectable_value(value, option, caption);
            }
        });
}

struct Job {
    revision: crate::services::ServiceStamp,
    form: Form,
    rx: Receiver<Completion>,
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

    fn poll(&mut self, workspace: &mut Workspace) {
        let current = (workspace.service_stamp(), self.form);
        if self
            .status
            .is_some_and(|(revision, form, _)| (revision, form) != current)
        {
            self.status = None;
        }
        let Some(job) = &self.job else { return };
        if (job.revision, job.form) != current {
            self.job = None;
            return;
        }
        let status = match job.rx.try_recv() {
            Ok(completed) => workspace.aaa.accept(&workspace.topology, completed),
            Err(TryRecvError::Disconnected) => Status::Failed,
            Err(TryRecvError::Empty) => return,
        };
        self.job = None;
        self.status = Some((current.0, current.1, status));
    }

    fn start(&mut self, workspace: &Workspace, pc: NodeId, context: &egui::Context) {
        let Some(server) = self.form.server else {
            return;
        };
        let snapshot = workspace.aaa.snapshot(&workspace.topology, server);
        let revision = workspace.service_stamp();
        let form = self.form;
        let project = workspace.service_project();
        let repaint = context.clone();
        let (tx, rx) = mpsc::channel();
        self.status = None;
        if std::thread::Builder::new()
            .name("netlab-access-example".into())
            .spawn(move || {
                let _ = tx.send(snapshot.run(&project, pc, form));
                repaint.request_repaint();
            })
            .is_ok()
        {
            self.job = Some(Job { revision, form, rx });
        } else {
            self.status = Some((revision, form, Status::Failed));
        }
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        pc: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        egui::ScrollArea::vertical()
            .id_salt("pc-access-examples")
            .show(ui, |ui| {
                ui.heading(tr("Access exercises", "Учебный доступ"));
                ui.label(tr(
                    "Try a fictional role. No account is created and no operation runs.",
                    "Проверьте учебную роль. Учётная запись не создаётся, действие не выполняется.",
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
                            Some(id),
                            format!(
                                "{} · {}",
                                workspace.topology.host_ipv4(id, false)?.address(),
                                node.name
                            ),
                        ))
                    })
                    .collect();
                if !servers.iter().any(|(id, _)| *id == self.form.server) {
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
                let mut candidates = vec![(None, tr("Select Server", "Выберите сервер"))];
                candidates.extend(servers.iter().map(|(id, name)| (*id, name.as_str())));
                choice(
                    ui,
                    "aaa-target",
                    tr("Server", "Сервер"),
                    &mut self.form.server,
                    &candidates,
                );
                choice(
                    ui,
                    "aaa-service",
                    tr("Exercise", "Упражнение"),
                    &mut self.form.service,
                    &[
                        (
                            Service::NetworkAccess,
                            tr("Network access (RADIUS)", "Доступ к сети (RADIUS)"),
                        ),
                        (
                            Service::DeviceAdministration,
                            tr("Administration (TACACS+)", "Администрирование (TACACS+)"),
                        ),
                    ],
                );
                choice(
                    ui,
                    "aaa-role",
                    tr("Example role", "Учебная роль"),
                    &mut self.form.principal,
                    &[
                        (Principal::Visitor, tr("Visitor", "Посетитель")),
                        (Principal::LabStudent, tr("Student", "Ученик")),
                        (Principal::LabOperator, tr("Operator", "Оператор")),
                    ],
                );
                choice(
                    ui,
                    "aaa-example",
                    tr("Example answer", "Учебный ответ"),
                    &mut self.form.proof,
                    &[
                        (ExampleProof::Matching, tr("Matching", "Совпадает")),
                        (ExampleProof::Incorrect, tr("Incorrect", "Не совпадает")),
                    ],
                );
                if self.form.service == Service::DeviceAdministration {
                    choice(
                        ui,
                        "aaa-task",
                        tr("Requested action", "Запрашиваемое действие"),
                        &mut self.form.task,
                        &[
                            (
                                AdministrationTask::ViewSettings,
                                tr("View settings", "Просмотр настроек"),
                            ),
                            (
                                AdministrationTask::EditSettings,
                                tr("Edit settings", "Изменение настроек"),
                            ),
                        ],
                    );
                }
                self.poll(workspace);
                if ui
                    .add_enabled(
                        self.job.is_none() && self.form.server.is_some(),
                        egui::Button::new(tr("Check access", "Проверить доступ")),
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
                if let Some((_, _, status)) = self.status {
                    ui.label(status.text(locale));
                }
            });
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_aaa_lab.rs"]
mod lab;

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_aaa_worker_evaluates_virtual_access() {
        use crate::services::service_lab::{routed_lease, wait};
        let (mut ws, pc, server) = routed_lease();
        let before = ws.topology.clone();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                ..Default::default()
            },
            ..Default::default()
        };
        let ctx = egui::Context::default();
        editor.start(&ws, pc, &ctx);
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(
            matches!(editor.status, Some((_, _, Status::Evaluated(decision))) if decision.allows())
        );
        editor.form.proof = ExampleProof::Incorrect;
        editor.start(&ws, pc, &ctx);
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(
            matches!(editor.status, Some((_, _, Status::Evaluated(decision))) if !decision.allows())
        );
        assert_eq!(ws.topology, before);
    }

    use super::*;
    use netlab_topology::{Command, aaa::Config};

    fn run_once(project: &Project, pc: NodeId, form: Form) -> Status {
        run(&mut aaa::Journal::default(), project, pc, form)
    }

    const ON: Config = Config {
        network_enabled: true,
        administration_enabled: true,
    };

    #[test]
    fn checks_both_routes_and_does_not_confuse_transport_with_a_rejected_role() {
        let (project, [pc, server]) = lab::build(ON, true);
        let before = project.clone();
        let mut form = Form {
            server: Some(server),
            ..Form::default()
        };
        assert!(matches!(run_once(&project, pc, form), Status::Evaluated(d) if d.allows()));
        form.proof = ExampleProof::Incorrect;
        assert!(
            matches!(run_once(&project, pc, form), Status::Evaluated(d) if d.reason == Reason::IncorrectExampleProof)
        );
        form.service = Service::DeviceAdministration;
        form.proof = ExampleProof::Matching;
        form.task = AdministrationTask::EditSettings;
        assert!(
            matches!(run_once(&project, pc, form), Status::Evaluated(d) if d.reason == Reason::InsufficientRole)
        );
        form.principal = Principal::LabOperator;
        assert!(matches!(run_once(&project, pc, form), Status::Evaluated(d) if d.allows()));
        for (settings, gateway, expected) in [
            (Config::default(), true, Status::ListenerOff),
            (ON, false, Status::NoReply),
        ] {
            let (failing, [pc, server]) = lab::build(settings, gateway);
            for service in [Service::NetworkAccess, Service::DeviceAdministration] {
                assert_eq!(
                    run_once(
                        &failing,
                        pc,
                        Form {
                            server: Some(server),
                            service,
                            ..form
                        }
                    ),
                    expected
                );
            }
        }
        assert_eq!(project, before);
    }

    #[test]
    fn journal_accepts_only_the_current_server_and_workspace_snapshot() {
        let (mut project, [pc, server]) = lab::build(ON, true);
        let mut store = Store::default();
        let form = Form {
            server: Some(server),
            ..Form::default()
        };
        let completed = store.snapshot(&project, server).run(&project, pc, form);
        let concurrent = store.snapshot(&project, server).run(&project, pc, form);
        let foreign = store.snapshot(&project, server).run(&project, pc, form);
        assert_eq!(Store::default().accept(&project, foreign), Status::Stale);
        assert!(matches!(store.accept(&project, completed), Status::Evaluated(d) if d.allows()));
        assert_eq!(store.accept(&project, concurrent), Status::Stale);
        assert_eq!(
            store.journals[&server]
                .journal
                .totals(Service::NetworkAccess)
                .allowed,
            1
        );
        assert!(
            store
                .snapshot(&project, pc)
                .journal
                .recent()
                .next()
                .is_none()
        );
        project
            .apply(Command::Rename {
                node: server,
                name: "Renamed".into(),
            })
            .unwrap();
        store.reconcile(&project);
        assert_eq!(store.journals[&server].journal.recent().len(), 1);
        let old = store.snapshot(&project, server).run(&project, pc, form);
        project
            .set_running_aaa_config(server, Some(Config::default()))
            .unwrap();
        assert!(store.journal(&project, server).is_none());
        store.reconcile(&project);
        assert_eq!(store.accept(&project, old), Status::Stale);
        let off = store.snapshot(&project, server).run(&project, pc, form);
        assert_eq!(store.accept(&project, off), Status::ListenerOff);
        assert!(store.journals.is_empty());
    }

    #[test]
    fn publisher_ignores_changed_forms_projects_and_cancelled_jobs() {
        let mut workspace = Workspace::new();
        let (_, [_, server]) = lab::build(ON, true);
        let mut editor = Editor::default();
        for change in 0..4 {
            editor.cancel();
            let (tx, rx) = mpsc::channel();
            tx.send(Completion {
                snapshot: workspace.aaa.snapshot(&workspace.topology, server),
                status: Status::NoReply,
            })
            .ok()
            .unwrap();
            editor.job = Some(Job {
                revision: workspace.service_stamp(),
                form: editor.form,
                rx,
            });
            match change {
                1 => editor.form.proof = ExampleProof::Incorrect,
                2 => workspace.revision += 1,
                3 => editor.cancel(),
                _ => {}
            }
            editor.poll(&mut workspace);
            assert_eq!(editor.status.is_some(), change == 0);
        }
    }

    #[test]
    fn narrow_client_renders_both_locales_with_long_server_name_without_mutating_project() {
        let (mut project, [pc, server]) = lab::build(ON, true);
        project
            .apply(Command::Rename {
                node: server,
                name: "Ш".repeat(64),
            })
            .unwrap();
        let mut workspace = Workspace::new();
        workspace.topology = project.clone();
        let form = Form {
            server: Some(server),
            service: Service::DeviceAdministration,
            ..Form::default()
        };
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor {
                form,
                job: None,
                status: Some((workspace.service_stamp(), form, Status::NoReply)),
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
                        editor.show(ui, &mut workspace, pc, locale);
                        assert!(ui.min_rect().right() <= 268.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert_eq!(workspace.topology, project);
    }
}
