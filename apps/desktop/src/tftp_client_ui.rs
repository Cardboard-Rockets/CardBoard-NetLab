use crate::{Endpoint, Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    Drop, Host, UdpBinding,
    tftp::{self, ErrorCode, Outcome, Phase, Report, Request, TransferError},
};
use netlab_topology::{
    Project,
    tftp::{Config, FileName, MAX_FILE_BYTES, MAX_NAME_BYTES},
};
use std::{
    net::Ipv4Addr,
    num::NonZeroU16,
    sync::mpsc::{self, Receiver, TryRecvError},
};

const MAX_DEVICES: usize = 64;
const CLIENT_UDP: NonZeroU16 = NonZeroU16::new(50_001).unwrap();
const SERVER_UDP: NonZeroU16 = NonZeroU16::new(50_002).unwrap();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    NeedsAddress,
    Server,
    Name,
    Size,
    TooManyDevices,
    Worker,
    Transfer,
    Stale,
    CannotStore,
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
                "Select a virtual server with a static IPv4 address.",
                "Выберите виртуальный сервер со статическим IPv4.",
            ),
            Self::Name => tr(
                "Enter a file name using Latin letters, digits, dot, dash or underscore. Start with a letter or digit.",
                "Введите имя файла латиницей. Начните с буквы или цифры; допустимы точка, дефис и подчёркивание.",
            ),
            Self::Size => tr("The upload exceeds 16 KiB.", "Файл превышает 16 КиБ."),
            Self::TooManyDevices => tr(
                "This transfer supports at most 64 virtual devices.",
                "Передача поддерживает не более 64 виртуальных устройств.",
            ),
            Self::Worker => tr(
                "Could not run the virtual transfer.",
                "Не удалось запустить виртуальную передачу.",
            ),
            Self::Transfer => tr(
                "Transfer failed. Check addresses, links and routing.",
                "Передача не удалась. Проверьте адреса, соединения и маршруты.",
            ),
            Self::Stale => tr(
                "The project changed. The transfer result was discarded; try again.",
                "Проект изменился. Результат передачи отброшен; попробуйте снова.",
            ),
            Self::CannotStore => tr(
                "The result was not written to the project.",
                "Результат не записан в проект.",
            ),
        }
    }
}

enum Direction {
    Download,
    Upload(Vec<u8>),
}

struct Job {
    revision: crate::services::ServiceStamp,
    name: String,
    server: NodeId,
    address: Ipv4Addr,
    rx: Receiver<Result<Reply, TransferError>>,
}

struct Reply {
    report: Report,
    updated: Option<Config>,
}

fn run_transfer(
    mut project: Project,
    hosts: Vec<Host>,
    client: Endpoint,
    server: Host,
    name: &str,
    direction: Direction,
) -> Result<Reply, TransferError> {
    let request = Request {
        client: UdpBinding {
            host: client,
            port: CLIENT_UDP,
        },
        server,
        transfer_port: SERVER_UDP,
        name: FileName::parse(name).ok_or(TransferError::InvalidEndpoints)?,
    };
    let report = match direction {
        Direction::Download => tftp::download(&project, &hosts, request)?,
        Direction::Upload(bytes) => tftp::upload(&mut project, &hosts, request, &bytes)?,
    };
    let updated = if matches!(report.outcome, Outcome::Stored(_)) {
        Some(
            project
                .tftp_config(server.port.node, false)
                .cloned()
                .ok_or(TransferError::ProjectStorage)?,
        )
    } else {
        None
    };
    Ok(Reply { report, updated })
}

fn finish(
    workspace: &mut Workspace,
    revision: crate::services::ServiceStamp,
    server: NodeId,
    reply: Reply,
) -> Result<Report, Problem> {
    if workspace.service_stamp() != revision {
        return Err(Problem::Stale);
    }
    if let Some(config) = reply.updated {
        let before = workspace.topology.clone();
        workspace
            .topology
            .cli_set_running_tftp_config(server, Some(config))
            .map_err(|_| Problem::CannotStore)?;
        workspace.record_history(before);
    }
    Ok(reply.report)
}

fn configured_hosts(project: &Project) -> Vec<Host> {
    project
        .nodes()
        .filter_map(|(node, _)| {
            let ip = project.host_ipv4(node, false)?;
            Some(Host {
                port: Endpoint { node, port: 0 },
                address: ip.address(),
                prefix: ip.prefix(),
            })
        })
        .take(MAX_DEVICES + 1)
        .collect()
}

#[derive(Default)]
pub(crate) struct ClientEditor {
    name: String,
    body: String,
    server: Option<NodeId>,
    job: Option<Job>,
    last: Option<(String, Ipv4Addr, Report)>,
    problem: Option<Problem>,
    reveal_result: bool,
}

impl ClientEditor {
    pub(crate) fn cancel(&mut self) {
        if self.job.take().is_some() {
            self.last = None;
        }
    }

    pub(crate) fn poll(&mut self, workspace: &mut Workspace) {
        let Some(job) = &self.job else { return };
        let response = match job.rx.try_recv() {
            Ok(reply) => reply.map_err(|_| Problem::Transfer),
            Err(TryRecvError::Disconnected) => Err(Problem::Worker),
            Err(TryRecvError::Empty) => return,
        };
        let Some(job) = self.job.take() else { return };
        match response.and_then(|reply| finish(workspace, job.revision, job.server, reply)) {
            Ok(report) => {
                self.last = Some((job.name, job.address, report));
                self.problem = None;
            }
            Err(problem) => self.problem = Some(problem),
        }
    }

    fn start(
        &mut self,
        workspace: &Workspace,
        client: NodeId,
        upload: bool,
        repaint: egui::Context,
    ) -> Result<(), Problem> {
        self.reveal_result = true;
        let name = FileName::parse(&self.name)
            .ok_or(Problem::Name)?
            .as_str()
            .to_owned();
        if workspace.topology.nodes().take(MAX_DEVICES + 1).count() > MAX_DEVICES {
            return Err(Problem::TooManyDevices);
        }
        let snapshot = workspace.service_project();
        let hosts = configured_hosts(&snapshot);
        let client = Endpoint {
            node: client,
            port: 0,
        };
        if !hosts.iter().any(|host| host.port == client) {
            return Err(Problem::NeedsAddress);
        }
        let id = self.server.ok_or(Problem::Server)?;
        let server = hosts
            .iter()
            .find(|host| host.port.node == id)
            .copied()
            .filter(|_| {
                workspace
                    .topology
                    .node(id)
                    .is_some_and(|node| node.profile == Profile::Server)
            })
            .ok_or(Problem::Server)?;
        let direction = if upload {
            if self.body.len() > MAX_FILE_BYTES {
                return Err(Problem::Size);
            }
            Direction::Upload(self.body.as_bytes().to_vec())
        } else {
            Direction::Download
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let file = name.clone();
        std::thread::Builder::new()
            .name("netlab-virtual-tftp".into())
            .spawn(move || {
                let _ = tx.send(run_transfer(
                    snapshot, hosts, client, server, &file, direction,
                ));
                repaint.request_repaint();
            })
            .map_err(|_| Problem::Worker)?;
        self.job = Some(Job {
            revision: workspace.service_stamp(),
            name,
            server: id,
            address: server.address,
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
    ) -> egui::scroll_area::ScrollAreaOutput<()> {
        egui::ScrollArea::vertical()
            .id_salt(("tftp-client-form", client.get()))
            .auto_shrink([false, false])
            .show(ui, |ui| self.show_content(ui, workspace, client, locale))
    }

    fn show_content(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &Workspace,
        client: NodeId,
        locale: Locale,
    ) {
        let tr = |a, b| label(locale, a, b);
        ui.heading(tr("TFTP client", "Клиент TFTP"));
        ui.weak(tr(
            "IPv4 (manual or DHCP). Files travel inside this project, not to your computer.",
            "IPv4 (вручную или DHCP). Файлы передаются внутри проекта, а не на компьютер.",
        ));
        let busy = self.job.is_some();
        let mut operation = None;
        ui.add_enabled_ui(!busy, |ui| {
            let connected = workspace.service_component(client);
            let servers: Vec<_> = workspace
                .topology
                .nodes()
                .filter(|(id, _)| connected.contains(id))
                .filter_map(|(id, node)| {
                    let ip = workspace.topology.host_ipv4(id, false)?;
                    (node.profile == Profile::Server).then_some((id, &node.name, ip.address()))
                })
                .take(MAX_DEVICES + 1)
                .collect();
            if !servers.iter().any(|(id, _, _)| Some(*id) == self.server) {
                self.server = None;
            }
            let selected = servers
                .iter()
                .find(|(id, _, _)| Some(*id) == self.server)
                .map(|(_, name, ip)| format!("{name} · {ip}"))
                .unwrap_or_else(|| {
                    tr("Select a virtual server", "Выберите виртуальный сервер").into()
                });
            ui.label(tr("Server", "Сервер"));
            egui::ComboBox::from_id_salt(("tftp-client-server", client.get()))
                .width(ui.available_width())
                .truncate()
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for (id, name, ip) in servers {
                        if ui
                            .selectable_value(&mut self.server, Some(id), format!("{name} · {ip}"))
                            .changed()
                        {
                            self.problem = None;
                        }
                    }
                });
            ui.label(tr("File name", "Имя файла"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.name)
                        .hint_text("lab.cfg")
                        .char_limit(MAX_NAME_BYTES)
                        .desired_width(ui.available_width()),
                )
                .changed()
            {
                self.problem = None;
            }
            if ui
                .button(tr("Download from server", "Скачать с сервера"))
                .clicked()
            {
                operation = Some(false);
            }
            ui.separator();
            ui.label(tr("Text to upload (UTF-8)", "Текст для отправки (UTF-8)"));
            if ui
                .add(
                    egui::TextEdit::multiline(&mut self.body)
                        .desired_rows(3)
                        .char_limit(MAX_FILE_BYTES)
                        .desired_width(ui.available_width()),
                )
                .changed()
            {
                self.problem = None;
            }
            ui.label(format!(
                "{} / {} {}",
                self.body.len(),
                MAX_FILE_BYTES,
                tr("bytes", "байт")
            ));
            if ui
                .button(tr("Upload to server", "Отправить на сервер"))
                .clicked()
            {
                operation = Some(true);
            }
        });
        if let Some(upload) = operation {
            self.last = None;
            self.problem = self
                .start(workspace, client, upload, ui.ctx().clone())
                .err();
        }
        if self.job.is_some() {
            ui.label(tr(
                "Transferring in the virtual network…",
                "Идёт передача в виртуальной сети…",
            ));
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        if let Some(problem) = self.problem {
            let message = ui.colored_label(ui.visuals().error_fg_color, problem.text(locale));
            if self.job.is_none() && std::mem::take(&mut self.reveal_result) {
                message.scroll_to_me_animation(
                    Some(egui::Align::Center),
                    egui::style::ScrollAnimation::none(),
                );
            }
        }
        if let Some((name, address, report)) = &self.last {
            ui.separator();
            let heading = ui.add(
                egui::Label::new(egui::RichText::new(format!("{name} · {address}")).strong())
                    .wrap(),
            );
            render_report(ui, report, locale, client);
            // Reveal a new result exactly once, not on every repaint. The
            // preview may have its own scroll area; target the outer app after it.
            if std::mem::take(&mut self.reveal_result) {
                heading.scroll_to_me_animation(
                    Some(egui::Align::Min),
                    egui::style::ScrollAnimation::none(),
                );
            }
        }
    }
}

fn render_report(ui: &mut egui::Ui, report: &Report, locale: Locale, client: NodeId) {
    let tr = |a, b| label(locale, a, b);
    match &report.outcome {
        Outcome::Received(bytes) => {
            ui.label(format!(
                "{}: {}",
                tr("Bytes received", "Получено байт"),
                bytes.len()
            ));
            if let Ok(text) = std::str::from_utf8(bytes) {
                egui::ScrollArea::vertical()
                    .id_salt(("tftp-download", client.get()))
                    .max_height(100.0)
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(egui::RichText::new(text).monospace()).wrap());
                    });
            } else {
                ui.label(tr(
                    "Binary file. Text preview is unavailable.",
                    "Двоичный файл. Текстовый просмотр недоступен.",
                ));
            }
        }
        Outcome::Stored(bytes) => {
            ui.label(format!(
                "{}: {bytes}",
                tr("Bytes stored on server", "Записано байт на сервере")
            ));
        }
        Outcome::Denied(code) => {
            ui.colored_label(
                ui.visuals().error_fg_color,
                match code {
                    ErrorCode::NotFound => tr(
                        "The server does not have this file.",
                        "На сервере нет этого файла.",
                    ),
                    ErrorCode::AccessDenied => tr(
                        "The server does not allow uploads.",
                        "Сервер не разрешает отправку файлов.",
                    ),
                    ErrorCode::DiskFull => tr(
                        "The server or project storage limit was reached.",
                        "Достигнут лимит хранилища сервера или проекта.",
                    ),
                    ErrorCode::AlreadyExists => tr(
                        "The file already exists. It was not overwritten.",
                        "Файл уже существует. Он не был перезаписан.",
                    ),
                    _ => tr(
                        "The virtual server rejected the request.",
                        "Виртуальный сервер отклонил запрос.",
                    ),
                },
            );
        }
        Outcome::TimedOut(phase) => {
            let stage = match phase {
                Phase::Read => tr("read request", "запрос чтения").into(),
                Phase::Write => tr("write request", "запрос записи").into(),
                Phase::Data(n) => format!("{} {n}", tr("data block", "блок данных")),
                Phase::Ack(n) => format!("{} {n}", tr("acknowledgement", "подтверждение")),
                Phase::Error => tr("error reply", "ответ об ошибке").into(),
            };
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("{}: {stage}", tr("No delivery", "Пакет не доставлен")),
            );
            if let Some(drop) = report.flights.last().and_then(|leg| leg.drop) {
                ui.weak(match drop {
                    Drop::UdpPortUnbound => tr(
                        "TFTP is not enabled on the server.",
                        "TFTP не включён на сервере.",
                    ),
                    Drop::NoRoute | Drop::OffSubnet | Drop::ReplyOffSubnet => {
                        tr("Check the gateway or route.", "Проверьте шлюз или маршрут.")
                    }
                    Drop::DisabledPort | Drop::Disconnected | Drop::DeviceUnpowered => tr(
                        "Check the link and device power.",
                        "Проверьте соединение и питание устройства.",
                    ),
                    Drop::AclDenied { .. } => tr(
                        "A virtual access rule blocked the packet.",
                        "Пакет заблокирован правилом доступа.",
                    ),
                    _ => tr(
                        "Check the virtual link and the simulation log.",
                        "Проверьте виртуальную линию и журнал симуляции.",
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn dhcp_rip_tftp_worker_upload_and_download() {
        use crate::services::service_lab::{routed_lease, wait};
        let (mut ws, pc, server) = routed_lease();
        let mut editor = ClientEditor {
            name: "routed.cfg".into(),
            body: "Virtual TFTP".into(),
            server: Some(server),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        editor.start(&ws, pc, true, ctx.clone()).unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(matches!(
            editor.last,
            Some((
                _,
                _,
                Report {
                    outcome: Outcome::Stored(12),
                    ..
                }
            ))
        ));
        editor.start(&ws, pc, false, ctx).unwrap();
        wait(|| {
            editor.poll(&mut ws);
            editor.job.is_none()
        });
        assert!(
            matches!(editor.last, Some((_, _, Report { outcome: Outcome::Received(ref bytes), .. })) if bytes == b"Virtual TFTP")
        );
        assert!(ws.topology.dhcp_client(pc, false));
        assert!(ws.topology.host_ipv4(pc, false).is_none());
    }

    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position};

    fn setup() -> (Workspace, Endpoint, Host) {
        let mut ws = Workspace::new();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(node) = ws
                .topology
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let pc = add(Profile::Computer, "PC");
        let sw = add(Profile::Switch, "Switch");
        let server = add(Profile::Server, "Files");
        for (port, octet, peer) in [(pc, 20, sw), (server, 30, Endpoint { port: 1, ..sw })] {
            ws.topology
                .apply(Command::Connect {
                    a: port,
                    b: peer,
                    cable: None,
                })
                .unwrap();
            ws.topology
                .set_running_host_ipv4(
                    port.node,
                    HostIpv4::new(Ipv4Addr::new(192, 0, 2, octet), 24).ok(),
                )
                .unwrap();
        }
        ws.topology
            .set_running_tftp_config(
                server.node,
                Some(Config {
                    enabled: true,
                    allow_writes: true,
                    ..Default::default()
                }),
            )
            .unwrap();
        ws.topology.copy_running_to_startup(server.node).unwrap();
        let server = configured_hosts(&ws.topology)
            .into_iter()
            .find(|host| host.port == server)
            .unwrap();
        (ws, pc, server)
    }

    #[test]
    fn obsolete_completion_cannot_store_and_current_upload_is_undoable() {
        let (mut ws, pc, server) = setup();
        let project_before = ws.topology.clone();
        let original = ws.service_stamp();
        let run = |project: &Project| {
            run_transfer(
                project.clone(),
                configured_hosts(project),
                pc,
                server,
                "lab.cfg",
                Direction::Upload("текст".as_bytes().to_vec()),
            )
            .unwrap()
        };
        let past = run(&ws.topology);
        ws.revision += 1;
        assert_eq!(
            finish(&mut ws, original, server.port.node, past),
            Err(Problem::Stale)
        );
        assert_eq!(ws.topology, project_before);

        let now = ws.service_stamp();
        let reply = run(&ws.topology);
        assert!(matches!(
            finish(&mut ws, now, server.port.node, reply)
                .unwrap()
                .outcome,
            Outcome::Stored(10)
        ));
        let name = FileName::parse("lab.cfg").unwrap();
        assert_eq!(
            ws.topology
                .tftp_config(server.port.node, false)
                .unwrap()
                .files
                .get(name),
            Some("текст".as_bytes())
        );
        assert!(
            ws.topology
                .tftp_config(server.port.node, true)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
        let reply = run_transfer(
            ws.topology.clone(),
            configured_hosts(&ws.topology),
            pc,
            server,
            name.as_str(),
            Direction::Download,
        )
        .unwrap();
        assert_eq!(
            reply.report.outcome,
            Outcome::Received("текст".as_bytes().to_vec())
        );
        assert!(reply.updated.is_none());
        assert!(ws.history(false));
        assert_eq!(ws.topology, project_before);
    }

    #[test]
    fn actual_background_transfer_does_not_store_until_polled() {
        let (mut ws, pc, server) = setup();
        let mut client = ClientEditor {
            name: "queued.cfg".into(),
            body: "payload".into(),
            server: Some(server.port.node),
            ..Default::default()
        };
        client
            .start(&ws, pc.node, true, egui::Context::default())
            .unwrap();
        let name = FileName::parse("queued.cfg").unwrap();
        assert!(
            ws.topology
                .tftp_config(server.port.node, false)
                .unwrap()
                .files
                .get(name)
                .is_none()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while client.job.is_some() && std::time::Instant::now() < deadline {
            client.poll(&mut ws);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(client.job.is_none(), "virtual transfer did not complete");
        assert!(matches!(
            client.last.as_ref().map(|(_, _, report)| &report.outcome),
            Some(Outcome::Stored(7))
        ));
        assert_eq!(
            ws.topology
                .tftp_config(server.port.node, false)
                .unwrap()
                .files
                .get(name),
            Some(b"payload".as_slice())
        );
    }

    #[test]
    fn completed_tftp_result_is_visible_and_scrollable_in_device_view() {
        use crate::services::service_lab::wait;
        let (mut ws, pc, server) = setup();
        let text = "Virtual TFTP result\n".repeat(12);
        let hosts = configured_hosts(&ws.topology);
        let upload = run_transfer(
            ws.topology.clone(),
            hosts,
            pc,
            server,
            "audit.txt",
            Direction::Upload(text.as_bytes().to_vec()),
        )
        .unwrap();
        let stamp = ws.service_stamp();
        finish(&mut ws, stamp, server.port.node, upload).unwrap();
        let before = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            for (width, height) in [(355.0, 240.0), (650.0, 500.0)] {
                let mut client = ClientEditor {
                    name: "audit.txt".into(),
                    server: Some(server.port.node),
                    ..Default::default()
                };
                let ctx = egui::Context::default();
                crate::appearance::install(&ctx);
                client.start(&ws, pc.node, false, ctx.clone()).unwrap();
                wait(|| {
                    client.poll(&mut ws);
                    client.job.is_none()
                });
                assert!(matches!(
                    client.last.as_ref().map(|(_, _, report)| &report.outcome),
                    Some(Outcome::Received(bytes)) if bytes == text.as_bytes()
                ));
                let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, height));
                let expected = format!(
                    "{}: {}",
                    label(locale, "Bytes received", "Получено байт"),
                    text.len()
                );
                let mut visible = false;
                for _ in 0..3 {
                    let output = ctx.run(
                        egui::RawInput {
                            screen_rect: Some(screen),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                // Device tabs and Desktop back header remain outside scroll area.
                                ui.add_space(92.0);
                                let scroll = client.show(ui, &ws, pc.node, locale);
                                assert!(scroll.inner_rect.bottom() <= screen.bottom());
                                if height == 240.0 {
                                    assert!(scroll.content_size.y > scroll.inner_rect.height());
                                }
                            });
                        },
                    );
                    visible |= output.shapes.iter().any(|clipped| match &clipped.shape {
                        egui::Shape::Text(shape) if shape.galley.text() == expected => {
                            let rect = shape.visual_bounding_rect();
                            screen.contains_rect(rect) && clipped.clip_rect.contains_rect(rect)
                        }
                        _ => false,
                    });
                }
                assert!(
                    visible,
                    "completed TFTP result must appear in {locale:?} at {width}x{height}"
                );
                assert!(!client.reveal_result);
                assert_eq!(ws.topology, before);
            }
        }
    }

    #[test]
    fn narrow_client_renders_both_languages_without_writing() {
        let (ws, pc, server) = setup();
        let mut client = ClientEditor {
            server: Some(server.port.node),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let out = ctx.run(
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
                            client.show(ui, &ws, pc.node, locale);
                            assert!(ui.min_rect().right() <= 268.0);
                        })
                        .inner
                },
            );
            assert!(!out.shapes.is_empty());
            assert!(client.job.is_none());
            assert!(!ws.dirty);
        }
    }
}
