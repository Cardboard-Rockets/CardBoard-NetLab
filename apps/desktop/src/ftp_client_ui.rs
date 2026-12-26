use crate::{Endpoint, Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    Host,
    ftp::{self, Access, Command, DataOperation, LabToken, Reply, TransferOutcome},
    tcp,
};
use netlab_topology::{
    Project,
    ftp::{FileName, MAX_FILE_BYTES},
    tftp::MAX_NAME_BYTES,
};
use std::{
    num::NonZeroU16,
    sync::mpsc::{self, Receiver, TryRecvError},
};

const MAX_DEVICES: usize = 64;
const CLIENT_PORT: NonZeroU16 = NonZeroU16::new(54_000).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    NeedsAddress,
    Server,
    Name,
    Size,
    TooManyDevices,
    Worker,
    Connection,
    NoListener,
    Role,
    File,
    Data,
    Stale,
}

impl Problem {
    fn text(self, locale: Locale) -> &'static str {
        let tr = |a, b| label(locale, a, b);
        match self {
            Self::NeedsAddress => tr(
                "Configure IPv4 or acquire a DHCP lease on this PC.",
                "Настройте IPv4 или получите адрес по DHCP.",
            ),
            Self::Server => tr(
                "Select a virtual server with static IPv4.",
                "Выберите виртуальный сервер со статическим IPv4.",
            ),
            Self::Name => tr(
                "Enter a flat file name starting with a Latin letter or digit.",
                "Начните имя файла с латинской буквы или цифры. Путь не нужен.",
            ),
            Self::Size => tr(
                "The upload exceeds 1,024 bytes.",
                "Файл превышает 1 024 байта.",
            ),
            Self::TooManyDevices => tr(
                "FTP supports up to 64 virtual devices per project.",
                "FTP поддерживает до 64 виртуальных устройств в проекте.",
            ),
            Self::Worker => tr(
                "Could not run the virtual transfer.",
                "Не удалось запустить виртуальную передачу.",
            ),
            Self::Connection => tr(
                "The FTP control reply did not arrive. Check links and both routes.",
                "Ответ FTP не пришёл. Проверьте соединения и оба маршрута.",
            ),
            Self::NoListener => tr(
                "The virtual server refused the FTP connection.",
                "Виртуальный сервер отказал в подключении FTP.",
            ),
            Self::Role => tr(
                "The selected lab role cannot perform this action.",
                "У выбранной учебной роли нет доступа к этому действию.",
            ),
            Self::File => tr(
                "File unavailable. Check the name, duplicates or storage limits.",
                "Файл недоступен. Проверьте имя, наличие дубликата или объём хранилища.",
            ),
            Self::Data => tr(
                "The FTP data channel failed. Nothing was stored.",
                "Канал передачи FTP не сработал. Файл не сохранён.",
            ),
            Self::Stale => tr(
                "The project changed. Run the transfer again.",
                "Проект изменился. Повторите передачу.",
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Form {
    server: Option<NodeId>,
    role: Access,
    name: String,
    body: String,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            server: None,
            role: Access::Reader,
            name: String::new(),
            body: String::new(),
        }
    }
}

struct Job {
    revision: crate::services::ServiceStamp,
    form: Form,
    rx: Receiver<Result<TransferOutcome, Problem>>,
}

enum ResultView {
    Download(Vec<u8>),
    Upload(usize),
    List(Vec<String>),
}

fn hosts(project: &Project) -> Vec<Host> {
    project
        .nodes()
        .filter_map(|(node, _)| {
            let ipv4 = project.host_ipv4(node, false)?;
            Some(Host {
                port: Endpoint { node, port: 0 },
                address: ipv4.address(),
                prefix: ipv4.prefix(),
            })
        })
        .take(MAX_DEVICES + 1)
        .collect()
}

#[derive(Clone, Copy)]
enum Operation {
    Download,
    Upload,
    List,
}

#[cfg(test)]
fn run(
    project: &Project,
    client: NodeId,
    form: &Form,
    upload: bool,
) -> Result<TransferOutcome, Problem> {
    run_operation(
        project,
        client,
        form,
        if upload {
            Operation::Upload
        } else {
            Operation::Download
        },
    )
}

fn run_operation(
    project: &Project,
    client: NodeId,
    form: &Form,
    operation: Operation,
) -> Result<TransferOutcome, Problem> {
    if project.nodes().take(MAX_DEVICES + 1).count() > MAX_DEVICES {
        return Err(Problem::TooManyDevices);
    }
    let hosts = hosts(project);
    let at = Endpoint {
        node: client,
        port: 0,
    };
    if !hosts.iter().any(|host| host.port == at) {
        return Err(Problem::NeedsAddress);
    }
    let server = hosts
        .iter()
        .copied()
        .find(|host| Some(host.port.node) == form.server)
        .filter(|host| {
            project
                .node(host.port.node)
                .is_some_and(|node| node.profile == Profile::Server)
        })
        .ok_or(Problem::Server)?;
    let operation = match operation {
        Operation::List => DataOperation::NameList,
        Operation::Upload => {
            let name = FileName::parse(&form.name).ok_or(Problem::Name)?;
            if form.role != Access::Writer {
                return Err(Problem::Role);
            }
            if form.body.len() > MAX_FILE_BYTES {
                return Err(Problem::Size);
            }
            DataOperation::Upload {
                name,
                bytes: form.body.as_bytes(),
            }
        }
        Operation::Download => {
            DataOperation::Download(FileName::parse(&form.name).ok_or(Problem::Name)?)
        }
    };
    let socket = tcp::Socket {
        host: at,
        port: CLIENT_PORT,
    };
    let (greeting, channel) =
        ftp::connect(project, &hosts, socket, server).map_err(|_| Problem::Connection)?;
    let mut channel = channel.ok_or(match greeting.transport.outcome {
        tcp::Outcome::Refused => Problem::NoListener,
        _ => Problem::Connection,
    })?;
    let user = LabToken::parse(form.role.name()).ok_or(Problem::Role)?;
    let pass = LabToken::parse(form.role.lab_token()).ok_or(Problem::Role)?;
    for (command, expected) in [
        (Command::User(user), Reply::NeedPass),
        (Command::Pass(pass), Reply::Authorized),
        (Command::Binary, Reply::Binary),
        (Command::ExtendedPassive, Reply::Passive(ftp::DATA_PORT)),
    ] {
        match channel
            .command(command)
            .map_err(|_| Problem::Connection)?
            .reply
        {
            Some(reply) if reply == expected => {}
            Some(Reply::NotAuthorized) => return Err(Problem::Role),
            _ => return Err(Problem::Connection),
        }
    }
    let report = channel.transfer(operation).map_err(|_| Problem::Data)?;
    let status = report
        .final_control
        .as_ref()
        .map_or(report.preliminary.reply, |reply| reply.reply);
    match (status, report.outcome) {
        (
            Some(Reply::Completed),
            out @ (TransferOutcome::Downloaded(_)
            | TransferOutcome::Uploaded { .. }
            | TransferOutcome::Listed(_)),
        ) => Ok(out),
        (Some(Reply::FileUnavailable), _) => Err(Problem::File),
        (Some(Reply::NotAuthorized), _) => Err(Problem::Role),
        (Some(Reply::DataUnavailable), _) => Err(Problem::Data),
        (None, _) => Err(Problem::Connection),
        _ => Err(Problem::Data),
    }
}

#[derive(Default)]
pub(crate) struct Editor {
    form: Form,
    job: Option<Job>,
    last: Option<(crate::services::ServiceStamp, ResultView)>,
    problem: Option<Problem>,
}

impl Editor {
    pub(crate) fn cancel(&mut self) {
        self.job = None;
    }

    pub(crate) fn poll(&mut self, workspace: &mut Workspace) {
        let Some(job) = &self.job else { return };
        let response = match job.rx.try_recv() {
            Ok(reply) => reply,
            Err(TryRecvError::Disconnected) => Err(Problem::Worker),
            Err(TryRecvError::Empty) => return,
        };
        let job = self.job.take().expect("active FTP job");
        if job.revision != workspace.service_stamp() || job.form != self.form {
            self.last = None;
            self.problem = Some(Problem::Stale);
            return;
        }
        match response {
            Ok(TransferOutcome::Uploaded { project, bytes }) => {
                let Some(server) = job.form.server else {
                    self.problem = Some(Problem::Stale);
                    return;
                };
                let Some(config) = project.ftp_config(server, false).cloned() else {
                    self.problem = Some(Problem::Data);
                    return;
                };
                let before = workspace.topology.clone();
                if workspace
                    .topology
                    .cli_set_running_ftp_config(server, Some(config))
                    .is_err()
                {
                    self.problem = Some(Problem::File);
                    return;
                }
                workspace.record_if_changed(before);
                self.last = Some((workspace.ftp_result_stamp(), ResultView::Upload(bytes)));
                self.problem = None;
            }
            Ok(TransferOutcome::Downloaded(bytes)) => {
                self.last = Some((workspace.ftp_result_stamp(), ResultView::Download(bytes)));
                self.problem = None;
            }
            Ok(TransferOutcome::Listed(names)) => {
                self.last = Some((workspace.ftp_result_stamp(), ResultView::List(names)));
                self.problem = None;
            }
            Ok(TransferOutcome::Incomplete) => self.problem = Some(Problem::Data),
            Err(problem) => self.problem = Some(problem),
        }
    }

    #[cfg(test)]
    fn start(
        &mut self,
        workspace: &Workspace,
        client: NodeId,
        upload: bool,
        repaint: egui::Context,
    ) -> Result<(), Problem> {
        self.start_operation(
            workspace,
            client,
            if upload {
                Operation::Upload
            } else {
                Operation::Download
            },
            repaint,
        )
    }

    fn start_operation(
        &mut self,
        workspace: &Workspace,
        client: NodeId,
        operation: Operation,
        repaint: egui::Context,
    ) -> Result<(), Problem> {
        let form = self.form.clone();
        let for_worker = form.clone();
        let snapshot = workspace.service_project();
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("netlab-virtual-ftp".into())
            .spawn(move || {
                let _ = tx.send(run_operation(&snapshot, client, &for_worker, operation));
                repaint.request_repaint();
            })
            .map_err(|_| Problem::Worker)?;
        self.job = Some(Job {
            revision: workspace.service_stamp(),
            form,
            rx,
        });
        Ok(())
    }

    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        client: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        ui.heading(tr("FTP client", "Клиент FTP"));
        ui.weak(tr(
            "IPv4 (manual or DHCP), built-in lab roles. Files stay inside this project.",
            "IPv4 (вручную или DHCP), учебные роли. Файлы остаются в проекте.",
        ));
        let busy = self.job.is_some();
        let old_form = self.form.clone();
        let mut operation = None;
        ui.add_enabled_ui(!busy, |ui| {
            let connected = workspace.service_component(client);
            let peers = workspace
                .topology
                .nodes()
                .filter(|(id, _)| connected.contains(id))
                .filter_map(|(id, node)| {
                    let ip = workspace.topology.host_ipv4(id, false)?;
                    (node.profile == Profile::Server).then_some((id, &node.name, ip.address()))
                })
                .take(MAX_DEVICES + 1)
                .collect::<Vec<_>>();
            let selected = peers
                .iter()
                .find(|(id, _, _)| Some(*id) == self.form.server);
            if selected.is_none() {
                self.form.server = None;
            }
            egui::ComboBox::from_id_salt(("ftp-peer", client.get()))
                .width(ui.available_width())
                .truncate()
                .selected_text(selected.map_or_else(
                    || tr("Select a server", "Выберите сервер").to_owned(),
                    |(_, name, ip)| format!("{name} · {ip}"),
                ))
                .show_ui(ui, |ui| {
                    for (id, name, ip) in peers {
                        let same = self.form.server == Some(id);
                        if ui
                            .add(egui::Button::selectable(same, format!("{name} · {ip}")).wrap())
                            .clicked()
                        {
                            self.form.server = Some(id);
                        }
                    }
                });
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(
                    &mut self.form.role,
                    Access::Reader,
                    tr("Reader", "Читатель"),
                );
                ui.selectable_value(&mut self.form.role, Access::Writer, tr("Writer", "Автор"));
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.form.name)
                    .hint_text(tr("File name, e.g. lab.txt", "Имя файла, например lab.txt"))
                    .desired_width(ui.available_width())
                    .char_limit(MAX_NAME_BYTES),
            );
            if self.form.role == Access::Writer {
                ui.add(
                    egui::TextEdit::multiline(&mut self.form.body)
                        .hint_text(tr("Text to upload (UTF-8)", "Текст для загрузки (UTF-8)"))
                        .desired_width(ui.available_width())
                        .desired_rows(3)
                        .char_limit(MAX_FILE_BYTES),
                );
                ui.label(format!(
                    "{} / {MAX_FILE_BYTES} {}",
                    self.form.body.len(),
                    tr("bytes", "байт")
                ));
            }
            let can_transfer =
                FileName::parse(&self.form.name).is_some() && self.form.server.is_some();
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        self.form.server.is_some(),
                        egui::Button::new(tr("List files", "Список файлов")),
                    )
                    .clicked()
                {
                    operation = Some(Operation::List);
                }
                if ui
                    .add_enabled(can_transfer, egui::Button::new(tr("Download", "Скачать")))
                    .clicked()
                {
                    operation = Some(Operation::Download);
                }
                if self.form.role == Access::Writer
                    && ui
                        .add_enabled(
                            can_transfer && self.form.body.len() <= MAX_FILE_BYTES,
                            egui::Button::new(tr("Upload", "Загрузить")),
                        )
                        .clicked()
                {
                    operation = Some(Operation::Upload);
                }
            });
        });
        if old_form != self.form {
            self.last = None;
            self.problem = None;
        }
        if let Some(operation) = operation {
            self.last = None;
            self.problem = self
                .start_operation(workspace, client, operation, ui.ctx().clone())
                .err();
        }
        if busy {
            ui.label(tr(
                "Transferring in the virtual network…",
                "Идёт передача в виртуальной сети…",
            ));
            if ui.button(tr("Cancel", "Отмена")).clicked() {
                self.cancel();
            }
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
        }
        if self
            .last
            .as_ref()
            .is_some_and(|(stamp, _)| *stamp != workspace.ftp_result_stamp())
        {
            self.last = None;
        }
        if let Some((_, result)) = &self.last {
            match result {
                ResultView::Download(bytes) => {
                    ui.strong(tr("File received (226)", "Файл получен (226)"));
                    crate::ftp_server_ui::preview(ui, client, locale, bytes);
                }
                ResultView::List(names) => {
                    ui.strong(tr(
                        "Remote files (NLST / 226)",
                        "Файлы сервера (NLST / 226)",
                    ));
                    if names.is_empty() {
                        ui.weak(tr("The server folder is empty.", "Папка сервера пуста."));
                    }
                    for name in names {
                        if ui.selectable_label(self.form.name == *name, name).clicked() {
                            self.form.name.clone_from(name);
                        }
                    }
                }
                ResultView::Upload(bytes) => {
                    ui.strong(tr(
                        "File stored on the virtual server (226)",
                        "Файл сохранён на виртуальном сервере (226)",
                    ));
                    ui.label(format!("{bytes} {}", tr("bytes", "байт")));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../examples/support/stage13_ftp_lab.rs"]
mod fixture;

#[cfg(test)]
mod tests {

    #[test]
    fn ftp_list_survives_auto_rip_and_unrelated_edits_but_not_revocation() {
        use crate::services::service_lab::{routed_lease, stable_ticks, wait};
        let (mut ws, pc, server) = routed_lease();
        let mut editor = Editor::default();
        editor.form.server = Some(server);
        editor.form.role = Access::Writer;
        editor.form.name = "audit-upload.txt".into();
        editor.form.body = "GUI audit FTP file".into();
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        editor.start(&ws, pc, true, ctx.clone()).unwrap();
        stable_ticks(&mut ws);
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(matches!(editor.last, Some((_, ResultView::Upload(18)))));
        editor
            .start_operation(&ws, pc, Operation::List, ctx.clone())
            .unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        let visible = |editor: &mut Editor, ws: &Workspace| {
            let frame = ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| editor.show(ui, ws, pc, Locale::En));
            });
            frame
                .platform_output
                .accesskit_update
                .unwrap()
                .nodes
                .iter()
                .any(|(_, n)| {
                    n.label() == Some("audit-upload.txt")
                        && n.role() == egui::accesskit::Role::Button
                })
        };
        assert!(visible(&mut editor, &ws));
        stable_ticks(&mut ws);
        let previous = ws.topology.clone();
        ws.topology.set_running_http_config(server, None).unwrap();
        ws.record_if_changed(previous);
        assert!(visible(&mut editor, &ws));
        editor.start(&ws, pc, false, ctx.clone()).unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        stable_ticks(&mut ws);
        let _ = visible(&mut editor, &ws);
        assert!(
            matches!(&editor.last, Some((_, ResultView::Download(data))) if data == b"GUI audit FTP file")
        );
        let previous = ws.topology.clone();
        ws.topology.set_running_ftp_config(server, None).unwrap();
        ws.record_if_changed(previous);
        assert!(ws.history(false));
        assert!(!visible(&mut editor, &ws));
        assert!(editor.last.is_none());
    }

    #[test]
    fn dhcp_rip_ftp_worker_stores_only_file_and_reads_it_back() {
        use crate::services::service_lab::{routed_lease, wait};
        let (mut ws, pc, server) = routed_lease();
        let route_time = ws.rip.as_ref().unwrap().time();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                role: Access::Writer,
                name: "routed.cfg".into(),
                body: "FTP through RIP and DHCP".into(),
            },
            ..Default::default()
        };
        let ctx = egui::Context::default();
        editor.start(&ws, pc, true, ctx.clone()).unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(matches!(editor.last, Some((_, ResultView::Upload(24)))));
        assert!(ws.topology.dhcp_client(pc, false));
        assert!(ws.topology.host_ipv4(pc, false).is_none());
        assert!(ws.topology.host_dns(pc, false).is_none());
        assert_eq!(ws.rip.as_ref().unwrap().time(), route_time);
        assert!(
            ws.topology
                .nodes()
                .all(|(id, _)| ws.topology.static_routes(id, false).is_none())
        );
        let encoded =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let reopened = netlab_project_format::read_from(encoded).unwrap().project;
        assert!(reopened.dhcp_client(pc, false));
        assert!(reopened.host_ipv4(pc, false).is_none());
        assert!(reopened.host_dns(pc, false).is_none());
        assert!(
            reopened
                .nodes()
                .all(|(id, _)| reopened.static_routes(id, false).is_none())
        );
        editor.form.role = Access::Reader;
        editor
            .start_operation(&ws, pc, Operation::List, ctx.clone())
            .unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(
            matches!(editor.last, Some((_, ResultView::List(ref names))) if names == &["routed.cfg"])
        );
        editor.start(&ws, pc, false, ctx).unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(
            matches!(editor.last, Some((_, ResultView::Download(ref bytes))) if bytes == editor.form.body.as_bytes())
        );

        // A completed upload with an old lease must not be committed.
        editor.form.role = Access::Writer;
        editor.form.name = "stale.cfg".into();
        ready(&mut editor, &ws, pc);
        let revision = ws.revision;
        assert!(ws.release_ipv4(pc).unwrap());
        assert_eq!(ws.revision, revision);
        editor.poll(&mut ws);
        assert_eq!(editor.problem, Some(Problem::Stale));
        assert!(
            ws.topology
                .ftp_config(server, false)
                .unwrap()
                .files
                .get(FileName::parse("stale.cfg").unwrap())
                .is_none()
        );
    }

    use super::*;
    use netlab_topology::{Applied, Command as Edit, HostIpv4, Position, ftp::Config};

    fn setup() -> (Workspace, NodeId, NodeId) {
        let mut workspace = Workspace::new();
        let mut add = |profile, name: &str, address| {
            let Applied::NodeAdded(node) = workspace
                .topology
                .apply(Edit::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            workspace
                .topology
                .set_running_host_ipv4(node, HostIpv4::new(address, 24).ok())
                .unwrap();
            node
        };
        let pc = add(Profile::Computer, "PC", [192, 0, 2, 20].into());
        let server = add(Profile::Server, "Files", [192, 0, 2, 30].into());
        workspace
            .topology
            .apply(Edit::Connect {
                a: Endpoint { node: pc, port: 0 },
                b: Endpoint {
                    node: server,
                    port: 0,
                },
                cable: None,
            })
            .unwrap();
        workspace
            .topology
            .set_running_ftp_config(
                server,
                Some(Config {
                    enabled: true,
                    allow_reader: true,
                    allow_writer: true,
                    ..Config::default()
                }),
            )
            .unwrap();
        (workspace, pc, server)
    }

    fn ready(editor: &mut Editor, workspace: &Workspace, client: NodeId) {
        let revision = workspace.service_stamp();
        let (tx, rx) = mpsc::sync_channel(1);
        tx.send(run(
            &workspace.service_project(),
            client,
            &editor.form,
            true,
        ))
        .unwrap();
        editor.job = Some(Job {
            revision,
            form: editor.form.clone(),
            rx,
        });
    }

    #[test]
    fn upload_applies_once_and_closed_or_stale_session_does_not_apply() {
        let (mut workspace, pc, server) = setup();
        let mut editor = Editor {
            form: Form {
                server: Some(server),
                role: Access::Writer,
                name: "lab.txt".to_owned(),
                body: "Сеть".to_owned(),
            },
            ..Editor::default()
        };
        let before = workspace.topology.clone();
        ready(&mut editor, &workspace, pc);
        editor.cancel();
        editor.poll(&mut workspace);
        assert_eq!(workspace.topology, before);
        ready(&mut editor, &workspace, pc);
        editor.form.body.push('!');
        editor.poll(&mut workspace);
        assert_eq!(editor.problem, Some(Problem::Stale));
        assert_eq!(workspace.topology, before);
        ready(&mut editor, &workspace, pc);
        editor.poll(&mut workspace);
        let accepted = workspace.revision;
        editor.poll(&mut workspace);
        assert_eq!(workspace.revision, accepted);
        assert!(matches!(editor.last, Some((_, ResultView::Upload(_)))));
        let encoded =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &workspace.topology)
                .unwrap();
        let saved = netlab_project_format::read_from(encoded).unwrap().project;
        editor.form.role = Access::Reader;
        assert!(matches!(run(&saved, pc, &editor.form, false),
            Ok(TransferOutcome::Downloaded(data)) if data == editor.form.body.as_bytes()));
        assert!(workspace.history(false));
        assert_eq!(workspace.topology, before);
    }

    #[test]
    fn reopened_routed_fixtures_preserve_both_failure_modes_and_startup_repair() {
        for (enabled, return_path, problem) in [
            (true, true, None),
            (false, true, Some(Problem::NoListener)),
            (true, false, Some(Problem::Connection)),
        ] {
            let (project, pc, server) = fixture::build(enabled, return_path);
            let archive =
                netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &project)
                    .unwrap();
            let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
            let mut form = Form {
                server: Some(server),
                name: "sample.bin".to_owned(),
                ..Form::default()
            };
            match (run(&reopened, pc, &form, false), problem) {
                (Ok(TransferOutcome::Downloaded(data)), None) => assert_eq!(data, fixture::BINARY),
                (Err(actual), Some(expected)) => assert_eq!(actual, expected),
                _ => panic!("unexpected initial status"),
            }
            assert_eq!(reopened, project);
            reopened.restore_startup(server).unwrap();
            form.name = "readme.txt".to_owned();
            assert!(matches!(run(&reopened, pc, &form, false),
                Ok(TransferOutcome::Downloaded(data)) if data == fixture::TEXT.as_bytes()));
            form.role = Access::Writer;
            form.name = "answer.txt".to_owned();
            form.body = "Учебный ответ".to_owned();
            let Ok(TransferOutcome::Uploaded {
                project: updated,
                bytes,
            }) = run(&reopened, pc, &form, true)
            else {
                panic!("no upload after startup repair")
            };
            assert_eq!(bytes, form.body.len());
            assert!(
                updated
                    .ftp_config(server, true)
                    .unwrap()
                    .files
                    .get(FileName::parse("answer.txt").unwrap())
                    .is_none()
            );
        }
    }

    #[test]
    fn both_locales_fit_narrow_client_and_failures_are_distinct() {
        let (mut workspace, pc, server) = setup();
        let mut editor = Editor::default();
        for locale in [Locale::Ru, Locale::En] {
            let ctx = egui::Context::default();
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| {
                            editor.show(ui, &workspace, pc, locale);
                            assert!(ui.min_rect().right() <= 268.0);
                        })
                        .inner
                },
            );
            assert!(!frame.shapes.is_empty());
        }
        editor.form.server = Some(server);
        editor.form.name = "missing.txt".to_owned();
        assert!(matches!(
            run(&workspace.topology, pc, &editor.form, false),
            Err(Problem::File)
        ));
        assert!(matches!(
            run(&workspace.topology, pc, &editor.form, true),
            Err(Problem::Role)
        ));
        workspace
            .topology
            .set_running_ftp_config(server, None)
            .unwrap();
        assert!(matches!(
            run(&workspace.topology, pc, &editor.form, false),
            Err(Problem::NoListener)
        ));
    }
}
