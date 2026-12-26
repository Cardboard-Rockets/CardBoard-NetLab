use crate::{Endpoint, Locale, NodeId, Project, Tick, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    ipv6::{DirectError, RipngSession},
    ripng,
};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::ripng::Mode;
use std::sync::mpsc::{self, TryRecvError};

const TICKS_PER_SECOND: u64 = 1_000_000 / MICROS_PER_TICK;

struct Job {
    revision: u64,
    result: mpsc::Receiver<(RipngSession, Result<(), DirectError>)>,
}

#[derive(Default)]
pub(super) struct Runtime {
    session: Option<RipngSession>,
    pending: Option<Job>,
    failed: bool,
}

impl Runtime {
    pub(super) fn session(&self) -> Option<&RipngSession> {
        self.session.as_ref()
    }

    pub(super) fn is_advancing(&self, revision: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|job| job.revision == revision)
    }

    pub(super) fn invalidate(&mut self) {
        self.session = None;
        self.failed = false;
    }

    pub(super) fn poll(&mut self, revision: u64) {
        let Some(job) = &self.pending else {
            return;
        };
        let finished = match job.result.try_recv() {
            Ok(finished) => Some(finished),
            Err(TryRecvError::Disconnected) => None,
            Err(TryRecvError::Empty) => return,
        };
        let expected = job.revision;
        self.pending = None;
        if expected != revision {
            return;
        }
        let Some((session, result)) = finished else {
            self.failed = true;
            return;
        };
        self.session = Some(session);
        self.failed = result.is_err();
    }

    fn advance(&mut self, project: &Project, revision: u64, seconds: u64, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let (send, result) = mpsc::sync_channel(1);
        let (start, input) = mpsc::sync_channel::<Option<RipngSession>>(1);
        let project_fallback = self.session.is_none().then(|| project.clone());
        let ctx = ctx.clone();
        let launch = std::thread::Builder::new()
            .name("netlab-ripng".into())
            .spawn(move || {
                if let Ok(existing) = input.recv()
                    && let Some(mut session) =
                        existing.or_else(|| RipngSession::new(project_fallback.as_ref()?).ok())
                {
                    let target = Tick(session.time().0.saturating_add(seconds * TICKS_PER_SECOND));
                    let status = session.advance(target);
                    let _ = send.send((session, status));
                }
                ctx.request_repaint();
            });
        if launch.is_err() {
            self.failed = true;
            return;
        }
        if let Err(mpsc::SendError(session)) = start.send(self.session.take()) {
            self.session = session;
            self.failed = true;
            return;
        }
        self.failed = false;
        self.pending = Some(Job { revision, result });
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        revision: u64,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.collapsing("RIPng", |ui| {
            ui.weak(tr(
                "Advance the virtual clock to exchange IPv6 routes.",
                "Продвиньте виртуальное время, чтобы маршрутизаторы обменялись маршрутами IPv6.",
            ));
            let busy = self.pending.is_some();
            ui.horizontal_wrapped(|ui| {
                for (seconds, caption) in [(1, tr("+1 s", "+1 с")), (30, tr("+30 s", "+30 с"))] {
                    if ui
                        .add_enabled(
                            !busy && project.has_ripng_settings(),
                            egui::Button::new(caption),
                        )
                        .clicked()
                    {
                        self.advance(project, revision, seconds, ui.ctx());
                    }
                }
                if ui
                    .add_enabled(
                        !busy && self.session.is_some(),
                        egui::Button::new(tr("Reset", "Сбросить")),
                    )
                    .clicked()
                {
                    self.invalidate();
                }
            });
            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Exchanging routes…", "Обмен маршрутами…"));
                });
            }
            if self.failed {
                ui.colored_label(egui::Color32::LIGHT_RED, tr(
                    "RIPng could not finish this step. Check the topology or reset the session.",
                    "Шаг RIPng не завершён. Проверьте схему или сбросьте сеанс.",
                ));
            }
            let Some(session) = &self.session else {
                return;
            };
            ui.monospace(format!(
                "t = {:.2} {}",
                session.time().0 as f64 / TICKS_PER_SECOND as f64,
                tr("s", "с"),
            ));
            ui.label(tr("Learned IPv6 routes", "Выученные маршруты IPv6"));
            if session.routes(node).next().is_none() {
                ui.weak(tr("No routes learned.", "Выученных маршрутов нет."));
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt(("ripng-routes", node.get()))
                .max_height(150.0)
                .show(ui, |ui| {
                    for row in session.routes(node) {
                        let interface = project
                            .node(node)
                            .and_then(|device| device.port(row.interface.port))
                            .map_or("?", |connector| connector.name);
                        let status = if row.metric == ripng::UNREACHABLE {
                            tr(" · withdrawn", " · отозван")
                        } else {
                            ""
                        };
                        ui.label(format!(
                            "{}/{}  [120/{}]{status}",
                            row.network.address(),
                            row.network.prefix(),
                            row.metric
                        ));
                        ui.weak(format!("{} · {interface}", row.next_hop));
                    }
                });
        });
    }
}

fn mode_label(locale: Locale, mode: Option<Mode>) -> &'static str {
    match mode {
        None => label(locale, "Off", "Выключен"),
        Some(Mode::Active) => label(locale, "Active", "Активный"),
        Some(Mode::Passive) => label(locale, "Passive", "Пассивный"),
    }
}

fn apply_mode(workspace: &mut Workspace, at: Endpoint, mode: Option<Mode>) -> bool {
    let before = workspace.topology.clone();
    if workspace
        .gui_console()
        .cli_set_running_ripng_mode(at, mode)
        .is_err()
    {
        return false;
    }
    workspace.record_if_changed(before);
    true
}

pub(super) fn show_mode(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    at: Endpoint,
    locale: Locale,
) {
    if !workspace.topology.permits_ripng(at) {
        return;
    }
    let previous = workspace.topology.ripng_mode(at, false);
    let mut mode = previous;
    ui.label(label(
        locale,
        "RIPng on this interface",
        "RIPng на этом интерфейсе",
    ));
    egui::ComboBox::from_id_salt(("ripng-mode", at.port))
        .selected_text(mode_label(locale, mode))
        .show_ui(ui, |ui| {
            for option in [None, Some(Mode::Active), Some(Mode::Passive)] {
                ui.selectable_value(&mut mode, option, mode_label(locale, option));
            }
        });
    if mode != previous && !apply_mode(workspace, at, mode) {
        ui.colored_label(
            egui::Color32::LIGHT_RED,
            label(
                locale,
                "Mode could not be applied.",
                "Не удалось применить режим.",
            ),
        );
    }
    if mode == Some(Mode::Active)
        && workspace
            .topology
            .interface_ipv6(at, false)
            .and_then(|interface| interface.link_local())
            .is_none()
    {
        ui.weak(label(
            locale,
            "Set a link-local IPv6 address to exchange routes.",
            "Задайте локальный IPv6-адрес канала для обмена маршрутами.",
        ));
    }
}

#[cfg(test)]
#[path = "../examples/support/stage12_ripng.rs"]
pub(super) mod lab;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn opened_lab_uses_live_routes_for_both_pcs_and_expires_on_undo() {
        use std::io::Cursor;
        let (project, a, b, routers) = lab::laboratory();
        let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let mut workspace = Workspace::new();
        workspace.topology = netlab_project_format::read_from(Cursor::new(&data))
            .unwrap()
            .project;
        let mut console = crate::pc::ComputerDesktop::default();
        let cmd = |console: &mut crate::pc::ComputerDesktop,
                   workspace: &mut Workspace,
                   at: Endpoint,
                   input: &str| {
            console
                .command(workspace, at.node, input, Locale::En)
                .join("\n")
        };
        let ping = format!("ping -6 {}", lab::RIGHT);
        assert!(!cmd(&mut console, &mut workspace, a, &ping).contains("Reply from"));
        let mut session = RipngSession::new(&workspace.topology).unwrap();
        let (_, empty) = mpsc::sync_channel(1);
        workspace.ripng.pending = Some(Job {
            revision: workspace.revision,
            result: empty,
        });
        assert!(cmd(&mut console, &mut workspace, a, &ping).contains("updating routes"));
        workspace.ripng.pending = None;
        session.advance(Tick(31 * TICKS_PER_SECOND)).unwrap();
        workspace.ripng.session = Some(session);
        for (host, destination) in [(a, lab::RIGHT), (b, lab::LEFT)] {
            let ping = format!("ping -6 {destination} 1300 --mtu 1280");
            assert!(cmd(&mut console, &mut workspace, host, &ping).contains("Reply from"));
            let trace = cmd(
                &mut console,
                &mut workspace,
                host,
                &format!("tracert -6 {destination}"),
            );
            let hops: Vec<_> = trace.lines().collect();
            assert_eq!(hops.len(), 5, "{trace}");
            for (index, hop) in hops[..4].iter().enumerate() {
                let fields: Vec<_> = hop.split_ascii_whitespace().collect();
                assert_eq!(fields.len(), 4, "{trace}");
                assert_eq!(fields[0].parse::<usize>().unwrap(), index + 1);
                assert!(fields[1].parse::<f64>().unwrap() > 0.0, "{trace}");
                assert_eq!(fields[2], "ms");
            }
            assert_eq!(
                hops[3].split_ascii_whitespace().last(),
                Some(destination.to_string().as_str())
            );
            assert_eq!(hops[4], "Trace complete.");
        }
        let downstream = Endpoint {
            port: 1,
            ..routers[1]
        };
        assert!(apply_mode(&mut workspace, downstream, None));
        assert!(workspace.ripng.session().is_none());
        assert!(!cmd(&mut console, &mut workspace, a, &ping).contains("Reply from"));
        assert!(workspace.history(false));
        assert!(!cmd(&mut console, &mut workspace, a, &ping).contains("Reply from"));
        let mut session = RipngSession::new(&workspace.topology).unwrap();
        session.advance(Tick(31 * TICKS_PER_SECOND)).unwrap();
        workspace.ripng.session = Some(session);
        assert!(cmd(&mut console, &mut workspace, a, &ping).contains("Reply from"));
    }

    #[test]
    fn router_console_reads_current_observations_and_edits_with_undo() {
        let (project, _, _, [r0, ..]) = lab::laboratory();
        let mut workspace = Workspace::new();
        workspace.topology = project;
        let mut terminal = crate::DeviceTerminal::default();
        let command =
            |terminal: &mut crate::DeviceTerminal, workspace: &mut Workspace, input: &str| {
                terminal.transcript.clear();
                terminal.input = input.into();
                terminal.execute(workspace, r0.node, Locale::En, None);
                terminal
                    .transcript
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n")
            };
        let show = "show ipv6 route ripng";
        assert!(command(&mut terminal, &mut workspace, show).contains("has not started"));
        let (_send, result) = mpsc::sync_channel(1);
        workspace.ripng.pending = Some(Job {
            revision: workspace.revision,
            result,
        });
        assert!(command(&mut terminal, &mut workspace, show).contains("is advancing"));
        workspace.ripng.pending = None;
        let mut session = RipngSession::new(&workspace.topology).unwrap();
        session.advance(Tick(31 * TICKS_PER_SECOND)).unwrap();
        workspace.ripng.session = Some(session);
        let output = command(&mut terminal, &mut workspace, show);
        assert!(
            output.contains("2001:db8:40::/64 [120/3] via fe80::2, GigabitEthernet0/1"),
            "{output}"
        );
        for input in ["enable", "conf t", "interface g0/1", "no ipv6 ripng", "end"] {
            assert!(!command(&mut terminal, &mut workspace, input).contains("Error"));
        }
        let active = Endpoint { port: 1, ..r0 };
        assert_eq!(workspace.topology.ripng_mode(active, false), None);
        assert!(command(&mut terminal, &mut workspace, show).contains("has not started"));
        assert!(workspace.history(false));
        assert_eq!(
            workspace.topology.ripng_mode(active, false),
            Some(Mode::Active)
        );
        assert!(command(&mut terminal, &mut workspace, show).contains("has not started"));
    }

    #[test]
    fn current_worker_advances_virtual_time_and_renders_in_both_languages() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Router));
        let node = workspace.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        assert!(apply_mode(&mut workspace, at, Some(Mode::Active)));
        let ctx = egui::Context::default();
        workspace
            .ripng
            .advance(&workspace.topology, workspace.revision, 1, &ctx);
        let pending = workspace.ripng.pending.take().unwrap();
        let value = pending
            .result
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let (send, result) = mpsc::sync_channel(1);
        send.send(value).unwrap();
        workspace.ripng.pending = Some(Job {
            revision: pending.revision,
            result,
        });
        workspace.ripng.poll(workspace.revision);
        let session = workspace.ripng.session.as_ref().unwrap();
        assert_eq!(session.time(), Tick(TICKS_PER_SECOND));
        assert_eq!(session.routes(node).count(), 0);
        for locale in [Locale::En, Locale::Ru] {
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(280.0, 480.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        show_mode(ui, &mut workspace, at, locale);
                        workspace.ripng.show(
                            ui,
                            &workspace.topology,
                            workspace.revision,
                            node,
                            locale,
                        );
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
        }
    }

    #[test]
    fn applying_mode_is_undoable_and_an_old_worker_cannot_restore_its_results() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Router));
        let node = workspace.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        assert!(apply_mode(&mut workspace, at, Some(Mode::Active)));
        assert_eq!(workspace.topology.ripng_mode(at, false), Some(Mode::Active));
        assert_eq!(workspace.topology.ripng_mode(at, true), None);
        let old_rev = workspace.revision;
        let old = RipngSession::new(&workspace.topology).unwrap();
        let (send, result) = mpsc::sync_channel(1);
        workspace.ripng.pending = Some(Job {
            revision: old_rev,
            result,
        });
        assert!(workspace.history(false));
        send.send((old, Ok(()))).unwrap();
        workspace.ripng.poll(workspace.revision);
        assert!(workspace.ripng.pending.is_none());
        assert!(workspace.ripng.session.is_none());
        assert_eq!(workspace.topology.ripng_mode(at, false), None);
        assert!(workspace.history(true));
        assert_eq!(workspace.topology.ripng_mode(at, false), Some(Mode::Active));
    }
}
