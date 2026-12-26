use crate::{Endpoint, Locale, NodeId, Project, Tick, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    hsrp::{Role, Session},
    ipv6::DirectError,
};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::hsrp::Interface;
use std::{
    net::Ipv4Addr,
    sync::mpsc::{self, TryRecvError},
};

const TPS: u64 = 1_000_000 / MICROS_PER_TICK;
type Outcome = Result<(Session, bool), DirectError>;

#[derive(Clone, Copy)]
enum Change {
    Advance(u64),
    Port(Endpoint, bool),
}

struct Job {
    revision: u64,
    result: mpsc::Receiver<Outcome>,
}

#[derive(Default)]
pub(super) struct Runtime {
    session: Option<Session>,
    pending: Option<Job>,
    status: Status,
}

#[derive(Clone, Copy, Default)]
enum Status {
    #[default]
    Idle,
    Limited,
    Failed,
}

impl Runtime {
    pub(super) fn invalidate(&mut self) {
        self.session = None;
        self.status = Status::Idle;
    }

    fn start(&mut self, project: &Project, revision: u64, change: Change, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let (send, result) = mpsc::sync_channel(1);
        let (start, input) = mpsc::sync_channel::<Option<Session>>(1);
        let fallback = self.session.is_none().then(|| project.clone());
        let ctx = ctx.clone();
        let launch = std::thread::Builder::new()
            .name("netlab-hsrp".into())
            .spawn(move || {
                if let Ok(existing) = input.recv() {
                    let run = || {
                        let mut session = match existing {
                            Some(session) => session,
                            None => Session::new(fallback.as_ref().ok_or(DirectError::Scheduler)?)?,
                        };
                        let finished = match change {
                            Change::Advance(seconds) => {
                                let at = Tick(
                                    session.now().0.saturating_add(seconds.saturating_mul(TPS)),
                                );
                                session.advance(at)?
                            }
                            Change::Port(at, up) => {
                                session.set_port(at, up)?;
                                true
                            }
                        };
                        Ok((session, finished))
                    };
                    let _ = send.send(run());
                }
                ctx.request_repaint();
            });
        if launch.is_err() {
            self.status = Status::Failed;
            return;
        }
        if let Err(mpsc::SendError(session)) = start.send(self.session.take()) {
            self.session = session;
            self.status = Status::Failed;
            return;
        }
        self.status = Status::Idle;
        self.pending = Some(Job { revision, result });
    }

    pub(super) fn poll(&mut self, revision: u64) {
        let Some(job) = &self.pending else {
            return;
        };
        let outcome = match job.result.try_recv() {
            Ok(outcome) => outcome,
            Err(TryRecvError::Disconnected) => Err(DirectError::Scheduler),
            Err(TryRecvError::Empty) => return,
        };
        let expected = job.revision;
        self.pending = None;
        if expected != revision {
            return;
        }
        match outcome {
            Ok((session, reached)) => {
                self.session = Some(session);
                self.status = if reached {
                    Status::Idle
                } else {
                    Status::Limited
                };
            }
            Err(_) => {
                self.session = None;
                self.status = Status::Failed;
            }
        }
    }
}

/// Keep the test-port faults and clock in one snapshot. Select this probe
/// only for a pair of statically addressed hosts whose routed ping uses a VIP.
pub(super) fn pc_echo(
    workspace: &Workspace,
    source: NodeId,
    target: Ipv4Addr,
    locale: Locale,
) -> Result<Option<Result<netlab_packet_core::EchoReport, netlab_packet_core::Error>>, &'static str>
{
    use netlab_topology::routing::Network;
    let project = &workspace.topology;
    if !project.has_hsrp_settings() || project.dhcp_client(source, false) {
        return Ok(None);
    }
    let Some(source_ip) = project.host_ipv4(source, false) else {
        return Ok(None);
    };
    let Some((destination, dest_ip)) = project.nodes().find_map(|(id, _)| {
        let ip = project.host_ipv4(id, false)?;
        (ip.address() == target && !project.dhcp_client(id, false)).then_some((id, ip))
    }) else {
        return Ok(None);
    };
    let uses_vip = |id, local: netlab_topology::HostIpv4, other| {
        let Some(subnet) = Network::containing(local.address(), local.prefix()) else {
            return false;
        };
        let Some(gateway) = project.host_gateway(id, false) else {
            return false;
        };
        !subnet.contains(other)
            && project.nodes().any(|(node, device)| {
                device.ports().iter().any(|(port, _)| {
                    let at = Endpoint { node, port };
                    project.hsrp_interface(at, false).is_some_and(|group| {
                        group.virtual_ip() == gateway
                            && project.interface_ipv4(at, false).is_some_and(|physical| {
                                subnet.contains(physical.address()) && group.matches(physical)
                            })
                    })
                })
            })
    };
    if !uses_vip(source, source_ip, target) && !uses_vip(destination, dest_ip, source_ip.address())
    {
        return Ok(None);
    }
    let clock = &workspace.hsrp;
    if clock
        .pending
        .as_ref()
        .is_some_and(|job| job.revision == workspace.revision)
    {
        return Err(label(
            locale,
            "HSRP is updating. Try again after the step finishes.",
            "HSRP обновляется. Повторите команду после завершения шага.",
        ));
    }
    let Some(session) = &clock.session else {
        return Err(label(
            locale,
            "The HSRP clock has not started. Advance time in a router’s HSRP panel.",
            "Часы HSRP не запущены. Продвиньте время в разделе HSRP роутера.",
        ));
    };
    Ok(Some(session.echo_v4(source, target)))
}

fn display_role(role: Role, locale: Locale) -> &'static str {
    match role {
        Role::Listening => label(locale, "Listening", "Ожидает"),
        Role::Standby => label(locale, "Standby", "Резервный"),
        Role::Active => label(locale, "Active", "Активный"),
    }
}

#[derive(Default)]
pub(super) struct Draft {
    bound: Option<(Endpoint, Option<Interface>)>,
    enabled: bool,
    group: u8,
    priority: u8,
    preempt: bool,
    vip: String,
}

impl Draft {
    fn load(&mut self, at: Endpoint, current: Option<Interface>) {
        self.bound = Some((at, current));
        self.enabled = current.is_some();
        self.group = current.map_or(1, |group| group.group);
        self.priority = current.map_or(100, |group| group.priority);
        self.preempt = current.is_some_and(|group| group.preempt);
        self.vip = current.map_or_else(String::new, |group| group.virtual_ip().to_string());
    }

    fn sync(&mut self, project: &Project, at: Endpoint) {
        let saved = project.hsrp_interface(at, false);
        if self.bound != Some((at, saved)) {
            self.load(at, saved);
        }
    }

    fn settings(&self) -> Option<Interface> {
        Interface::new(
            self.group,
            self.vip.trim().parse::<Ipv4Addr>().ok()?,
            self.priority,
            self.preempt,
        )
    }

    fn dirty(&self, saved: Option<Interface>) -> bool {
        if self.enabled {
            self.settings().is_none_or(|value| saved != Some(value))
        } else {
            saved.is_some()
        }
    }

    fn apply(&mut self, workspace: &mut Workspace) -> bool {
        let Some((at, saved)) = self.bound else {
            return false;
        };
        if !self.dirty(saved) || workspace.topology.hsrp_interface(at, false) != saved {
            return false;
        }
        let value = if self.enabled {
            let Some(value) = self.settings() else {
                return false;
            };
            Some(value)
        } else {
            None
        };
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_hsrp_interface(at, value)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(at, value);
        true
    }

    fn show(&mut self, ui: &mut egui::Ui, workspace: &mut Workspace, node: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        let ports: Vec<_> = workspace
            .topology
            .node(node)
            .into_iter()
            .flat_map(|device| device.ports().iter())
            .filter(|(port, _)| {
                workspace
                    .topology
                    .permits_hsrp(Endpoint { node, port: *port })
            })
            .collect();
        let Some(&(first, _)) = ports.first() else {
            *self = Self::default();
            ui.weak(tr("No copper router ports.", "Нет медных портов роутера."));
            return;
        };
        let mut port = self
            .bound
            .map(|(at, _)| at)
            .filter(|at| at.node == node && ports.iter().any(|(index, _)| *index == at.port))
            .map_or(first, |at| at.port);
        ui.small(tr("Interface", "Интерфейс"));
        egui::ComboBox::from_id_salt("hsrp-interface")
            .selected_text(
                ports
                    .iter()
                    .find(|(index, _)| *index == port)
                    .map_or("?", |(_, descriptor)| descriptor.name),
            )
            .show_ui(ui, |ui| {
                for (index, descriptor) in &ports {
                    ui.selectable_value(&mut port, *index, descriptor.name);
                }
            });
        let at = Endpoint { node, port };
        self.sync(&workspace.topology, at);
        ui.checkbox(&mut self.enabled, tr("Enable HSRP", "Включить HSRP"));
        let mut valid = true;
        if self.enabled {
            for (value, caption) in [
                (&mut self.group, tr("Group (0–255)", "Группа (0–255)")),
                (
                    &mut self.priority,
                    tr("Priority (0–255)", "Приоритет (0–255)"),
                ),
            ] {
                ui.horizontal_wrapped(|ui| {
                    ui.label(caption);
                    ui.add(egui::DragValue::new(value).range(0..=255));
                });
            }
            ui.checkbox(
                &mut self.preempt,
                tr(
                    "Take over when priority is higher",
                    "Перехватывать роль при более высоком приоритете",
                ),
            );
            ui.small(tr("Virtual IPv4 gateway", "Виртуальный шлюз IPv4"));
            ui.add(
                egui::TextEdit::singleline(&mut self.vip)
                    .char_limit(15)
                    .desired_width(140.0)
                    .hint_text("192.0.2.1"),
            );
            let physical = workspace.topology.interface_ipv4(at, false);
            let error = match (self.settings(), physical) {
                (_, None) => Some(tr(
                    "Assign an IPv4 address to this port first.",
                    "Сначала назначьте порту адрес IPv4.",
                )),
                (None, _) => Some(tr(
                    "Enter a usable IPv4 gateway address.",
                    "Введите допустимый адрес шлюза IPv4.",
                )),
                (Some(group), Some(physical)) if !group.matches(physical) => Some(tr(
                    "Use a different usable address in the port’s subnet.",
                    "Укажите другой допустимый адрес в подсети порта.",
                )),
                _ => None,
            };
            if let Some(error) = error {
                valid = false;
                ui.colored_label(egui::Color32::LIGHT_RED, error);
            }
        }
        let saved = workspace.topology.hsrp_interface(at, false);
        let dirty = self.dirty(saved);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(dirty && valid, egui::Button::new(tr("Apply", "Применить")))
                .clicked()
            {
                self.apply(workspace);
            }
            if ui
                .add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод")))
                .clicked()
            {
                self.load(at, saved);
            }
        });
        if dirty {
            ui.weak(tr(
                "Apply before switching ports. Applying resets the HSRP clock.",
                "Примените изменения перед сменой порта. При применении часы HSRP сбросятся.",
            ));
        }
    }
}

pub(super) fn show(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    node: NodeId,
    locale: Locale,
    draft: &mut Draft,
) {
    let tr = |en, ru| label(locale, en, ru);
    ui.push_id(("hsrp", node.get()), |ui| {
        ui.collapsing(
            tr("HSRP gateway", "Резервный шлюз HSRP"),
            |ui| {
                draft.show(ui, workspace, node, locale);
                ui.separator();
                let Some(router) = workspace.topology.node(node) else {
                    return;
                };
                let configured = workspace.topology.has_hsrp_settings();
                let clock = &mut workspace.hsrp;
                let controls = clock.pending.is_none();
                ui.weak(tr(
                    "This clock and test failures do not change your project.",
                    "Эти часы и имитация отказов не меняют проект.",
                ));
                ui.weak(tr(
                    "PC ping through the virtual gateway uses static IPv4 and this HSRP clock.",
                    "Пинг ПК через виртуальный шлюз использует статический IPv4 и эти часы HSRP.",
                ));
                ui.horizontal_wrapped(|ui| {
                    for (seconds, caption) in [
                        (1, tr("+1 s", "+1 с")),
                        (10, tr("+10 s", "+10 с")),
                        (30, tr("+30 s", "+30 с")),
                    ] {
                        if ui
                            .add_enabled(controls && configured, egui::Button::new(caption))
                            .clicked()
                        {
                            clock.start(
                                &workspace.topology,
                                workspace.revision,
                                Change::Advance(seconds),
                                ui.ctx(),
                            );
                        }
                    }
                    if ui
                        .add_enabled(
                            controls && clock.session.is_some(),
                            egui::Button::new(tr("Reset", "Сбросить")),
                        )
                        .clicked()
                    {
                        clock.invalidate();
                    }
                });
                if !controls {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(tr("Updating HSRP…", "Обновление HSRP…"));
                    });
                }
                match clock.status {
                    Status::Idle => (),
                    Status::Limited => {
                        ui.weak(tr(
                            "Step limit reached. Advance again.",
                            "Достигнут предел шага. Продвиньте время ещё раз.",
                        ));
                    }
                    Status::Failed => {
                        ui.weak(tr(
                            "HSRP could not update. Check the topology.",
                            "Не удалось обновить HSRP. Проверьте схему.",
                        ));
                    }
                }
                if let Some(session) = &clock.session {
                    ui.label(format!(
                        "{}: {:.3} {}",
                        tr("Virtual time", "Виртуальное время"),
                        session.now().0 as f64 / TPS as f64,
                        tr("s", "с")
                    ));
                }
                let mut action = None;
                let mut any = false;
                for (port, descriptor) in router.ports().iter() {
                    let at = Endpoint { node, port };
                    let Some(group) = workspace.topology.hsrp_interface(at, false) else {
                        continue;
                    };
                    any = true;
                    let available = workspace.topology.active_hsrp_interface(at).is_some();
                    ui.separator();
                    ui.label(format!(
                        "{} · {} {} · {}",
                        descriptor.name,
                        tr("Group", "Группа"),
                        group.group,
                        group.virtual_ip()
                    ));
                    if !available {
                        ui.weak(tr(
                            "Paused: check the physical port and its IPv4 address.",
                            "Приостановлен: проверьте порт и его IPv4-адрес.",
                        ));
                        continue;
                    }
                    if let Some(session) = &clock.session {
                        let role = session.role(at);
                        let status = role.map_or(
                            tr("Test port is down", "Порт отключён для проверки"),
                            |role| display_role(role, locale),
                        );
                        ui.label(status);
                        for peer in session.observations().filter(|row| row.hello.at == at) {
                            let remaining = peer.expires_at.0.saturating_sub(session.now().0)
                                as f64
                                / TPS as f64;
                            ui.weak(format!(
                                "{} · {} · {:.3} {}",
                                peer.hello.source,
                                display_role(peer.hello.role, locale),
                                remaining,
                                tr("s left", "с осталось")
                            ));
                        }
                        let button = if role.is_some() {
                            tr("Simulate port failure", "Имитировать отказ порта")
                        } else {
                            tr("Restore test port", "Восстановить порт")
                        };
                        if ui
                            .add_enabled(controls, egui::Button::new(button))
                            .clicked()
                        {
                            action = Some(Change::Port(at, role.is_none()));
                        }
                    } else if controls {
                        ui.weak(tr(
                            "Advance time to elect a gateway.",
                            "Продвиньте время, чтобы выбрать шлюз.",
                        ));
                    }
                }
                if !any {
                    ui.weak(tr(
                        "No HSRP group is configured on this router.",
                        "На этом роутере нет настроенной группы HSRP.",
                    ));
                }
                if let Some(change) = action {
                    clock.start(&workspace.topology, workspace.revision, change, ui.ctx());
                }
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position, Profile};
    use std::{
        net::Ipv4Addr,
        time::{Duration, Instant},
    };

    fn lab() -> (Project, Endpoint, Endpoint) {
        let mut project = Project::default();
        let mut add = |title: &str, profile| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: title.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                unreachable!()
            };
            Endpoint { node, port: 0 }
        };
        let a = add("R0", Profile::Router);
        let b = add("R1", Profile::Router);
        let sw = add("LAN", Profile::Switch);
        for (port, end) in [(0, a), (1, b)] {
            project
                .apply(Command::Connect {
                    a: end,
                    b: Endpoint { port, ..sw },
                    cable: None,
                })
                .unwrap();
        }
        for (port, suffix, priority) in [(a, 2, 120), (b, 3, 100)] {
            project
                .set_running_interface_ipv4(
                    port,
                    HostIpv4::new(Ipv4Addr::new(192, 0, 2, suffix), 24).ok(),
                )
                .unwrap();
            project
                .set_running_hsrp_interface(
                    port,
                    Interface::new(7, Ipv4Addr::new(192, 0, 2, 1), priority, false),
                )
                .unwrap();
        }
        (project, a, b)
    }

    fn wait(runtime: &mut Runtime, revision: u64) {
        let timeout = Instant::now() + Duration::from_secs(5);
        while runtime.pending.is_some() {
            assert!(Instant::now() < timeout, "HSRP worker timed out");
            std::thread::yield_now();
            runtime.poll(revision);
        }
    }

    mod fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/examples/support/stage12_hsrp_lab.rs"
        ));
    }

    #[test]
    fn reopened_pc_pings_follow_hsrp_without_taking_over_local_probes() {
        use crate::pc::ComputerDesktop;
        use std::io::Cursor;
        let (project, [a, b, _], [primary, backup]) = fixture::build();
        let data = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let open = || {
            Workspace::with_topology(
                netlab_project_format::read_from(Cursor::new(&data))
                    .unwrap()
                    .project,
            )
            .unwrap()
        };
        let mut ws = open();
        let ctx = egui::Context::default();
        let run = |ws: &mut Workspace, action| {
            let rev = ws.revision;
            ws.hsrp.start(&ws.topology, rev, action, &ctx);
            wait(&mut ws.hsrp, rev);
        };
        let mut pc = ComputerDesktop::default();
        let mut command = |ws: &mut Workspace, source: Endpoint, text: &str| {
            pc.command(ws, source.node, text, Locale::En).join("\n")
        };
        let left_to_right = "ping 198.51.100.20";
        let right_to_left = "ping 192.0.2.20";
        assert!(command(&mut ws, a, left_to_right).contains("clock has not started"));
        assert!(command(&mut ws, a, "ping 192.0.2.21").contains("Reply from"));
        run(&mut ws, Change::Advance(5));
        assert!(command(&mut ws, a, left_to_right).contains("Reply from"));
        assert!(command(&mut ws, a, "arp -a").contains("192.0.2.1  06:07:c0:00:02:01"));
        assert!(command(&mut ws, b, right_to_left).contains("Reply from"));
        for port in 0..=1 {
            run(&mut ws, Change::Port(Endpoint { port, ..primary }, false));
        }
        assert!(command(&mut ws, a, left_to_right).contains("NoArpReply"));
        assert!(command(&mut ws, b, right_to_left).contains("NoArpReply"));
        run(&mut ws, Change::Advance(10));
        assert!(command(&mut ws, a, left_to_right).contains("Reply from"));
        assert!(command(&mut ws, a, "arp -a").contains("192.0.2.1  06:07:c0:00:02:01"));
        assert!(command(&mut ws, b, right_to_left).contains("Reply from"));
        for port in 0..=1 {
            assert_eq!(
                ws.hsrp
                    .session
                    .as_ref()
                    .unwrap()
                    .role(Endpoint { port, ..backup }),
                Some(Role::Active)
            );
            run(&mut ws, Change::Port(Endpoint { port, ..primary }, true));
        }
        run(&mut ws, Change::Advance(5));
        assert_eq!(
            ws.hsrp.session.as_ref().unwrap().role(primary),
            Some(Role::Standby)
        );
        assert!(command(&mut ws, a, left_to_right).contains("Reply from"));
        assert_eq!(ws.topology, project);
        assert!(command(&mut open(), b, right_to_left).contains("clock has not started"));
    }

    #[test]
    fn editor_validates_on_link_gateway_and_preserves_suspended_settings() {
        let (mut project, a, _) = lab();
        project.copy_running_to_startup(a.node).unwrap();
        let initial = project.hsrp_interface(a, false).unwrap();
        let mut ws = Workspace::with_topology(project).unwrap();
        let mut draft = Draft::default();
        draft.sync(&ws.topology, a);
        for invalid in ["not-an-ip", "198.51.100.1", "192.0.2.2", "192.0.2.255"] {
            draft.vip = invalid.into();
            assert!(!draft.apply(&mut ws));
        }
        assert!(ws.undo.is_empty());
        draft.vip = "192.0.2.90".into();
        draft.group = 0;
        draft.preempt = true;
        let ctx = egui::Context::default();
        ws.hsrp
            .start(&ws.topology, ws.revision, Change::Advance(5), &ctx);
        wait(&mut ws.hsrp, ws.revision);
        assert!(draft.apply(&mut ws));
        assert!(ws.hsrp.session.is_none());
        assert_eq!(ws.undo.len(), 1);
        assert_eq!(ws.topology.hsrp_interface(a, true), Some(initial));
        let changed = ws.topology.hsrp_interface(a, false).unwrap();
        assert_eq!((changed.group, changed.preempt), (0, true));
        assert_eq!(changed.virtual_ip().to_string(), "192.0.2.90");
        draft.priority = 255;
        assert!(ws.history(false));
        assert!(!draft.apply(&mut ws));
        assert!(ws.history(true));
        draft.sync(&ws.topology, a);

        let previous = ws.topology.clone();
        ws.topology.set_running_interface_ipv4(a, None).unwrap();
        ws.record_if_changed(previous);
        assert!(ws.topology.active_hsrp_interface(a).is_none());
        assert_eq!(ws.topology.hsrp_interface(a, false), Some(changed));
        assert!(!draft.apply(&mut ws));
        let stable = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            let frame = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        draft.show(ui, &mut ws, a.node, locale);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            assert_eq!(ws.topology, stable);
        }
        assert_eq!(draft.vip, "192.0.2.90");
        draft.enabled = false;
        assert!(draft.apply(&mut ws));
        assert!(ws.topology.hsrp_interface(a, false).is_none());
        assert_eq!(ws.topology.hsrp_interface(a, true), Some(initial));
    }

    #[test]
    fn test_shutdown_keeps_project_intact_and_stale_work_cannot_return() {
        let ctx = egui::Context::default();
        let (project, a, b) = lab();
        let mut runtime = Runtime::default();
        let status = |r: &Runtime, at| r.session.as_ref().unwrap().role(at);
        runtime.start(&project, 1, Change::Advance(5), &ctx);
        wait(&mut runtime, 1);
        assert_eq!(
            (status(&runtime, a), status(&runtime, b)),
            (Some(Role::Active), Some(Role::Standby))
        );
        runtime.start(&project, 1, Change::Port(a, false), &ctx);
        wait(&mut runtime, 1);
        assert_eq!(status(&runtime, a), None);
        assert!(project.active_hsrp_interface(a).is_some());
        runtime.start(&project, 1, Change::Advance(10), &ctx);
        wait(&mut runtime, 1);
        assert_eq!(status(&runtime, b), Some(Role::Active));
        runtime.start(&project, 1, Change::Port(a, true), &ctx);
        wait(&mut runtime, 1);
        assert_eq!(status(&runtime, a), Some(Role::Listening));
        runtime.start(&project, 1, Change::Advance(10), &ctx);
        runtime.invalidate();
        wait(&mut runtime, 2);
        assert!(runtime.session.is_none());
    }
}
