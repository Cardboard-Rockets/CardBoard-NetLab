use crate::{Endpoint, Locale, NodeId, Project, Tick, Workspace, egui, services::label};
use netlab_device_cli::EigrpView;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{eigrp::Session, ipv6::DirectError};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::eigrp::{Interface, Mode};
use std::sync::mpsc::{self, TryRecvError};

const TPS: u64 = 1_000_000 / MICROS_PER_TICK;
type Outcome = Result<(Session, bool), DirectError>;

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

    pub(super) fn view(&self, revision: u64) -> EigrpView<'_> {
        if self
            .pending
            .as_ref()
            .is_some_and(|job| job.revision == revision)
        {
            EigrpView::Advancing
        } else {
            self.session
                .as_ref()
                .map_or(EigrpView::Idle, EigrpView::Ready)
        }
    }

    fn start(&mut self, project: &Project, revision: u64, seconds: u64, ctx: &egui::Context) {
        if self.pending.is_some() {
            return;
        }
        let (send, result) = mpsc::sync_channel(1);
        let (start, input) = mpsc::sync_channel::<Option<Session>>(1);
        let fallback = self.session.is_none().then(|| project.clone());
        let ctx = ctx.clone();
        let launch = std::thread::Builder::new()
            .name("netlab-eigrp".into())
            .spawn(move || {
                if let Ok(existing) = input.recv() {
                    let run = || {
                        let mut session = match existing {
                            Some(session) => session,
                            None => Session::new(fallback.as_ref().ok_or(DirectError::Scheduler)?)?,
                        };
                        let at = Tick(session.now().0.saturating_add(seconds.saturating_mul(TPS)));
                        let finished = session.advance(at)?;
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

pub(super) fn show(
    ui: &mut egui::Ui,
    workspace: &mut Workspace,
    node: NodeId,
    locale: Locale,
    draft: &mut Draft,
) {
    let tr = |en, ru| label(locale, en, ru);
    ui.push_id(("eigrp", node.get()), |ui| {
        ui.collapsing(tr("EIGRP routing", "Маршрутизация EIGRP"), |ui| {
            draft.show(ui, workspace, node, locale);
            ui.separator();
            ui.weak(tr(
                "Learning uses a separate virtual clock. Hellos are sent every five seconds.",
                "Обмен идёт по отдельным виртуальным часам. Приветствия отправляются каждые пять секунд.",
            ));
            let configured = workspace.topology.nodes().any(|(node, device)| {
                device.ports().iter().any(|(port, _)| {
                    workspace.topology.eigrp_interface(Endpoint { node, port }, false).is_some()
                })
            });
            let clock = &mut workspace.eigrp;
            let controls = clock.pending.is_none();
            ui.horizontal_wrapped(|ui| {
                for (seconds, caption) in [(1, tr("+1 s","+1 с")), (10, tr("+10 s","+10 с")), (30, tr("+30 s","+30 с"))] {
                    if ui.add_enabled(controls && configured, egui::Button::new(caption)).clicked() {
                        clock.start(&workspace.topology, workspace.revision, seconds, ui.ctx());
                    }
                }
                if ui.add_enabled(controls && clock.session.is_some(), egui::Button::new(tr("Reset", "Сбросить"))).clicked() {
                    clock.invalidate();
                }
            });
            if !configured {
                ui.weak(tr(
                    "Enable EIGRP on a copper router port above to advance.",
                    "Чтобы запустить часы, включите EIGRP на медном порту выше.",
                ));
            }
            if let Some(job) = &clock.pending {
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    ui.label(if job.revision == workspace.revision {
                        tr("Advancing virtual time…", "Продвигается виртуальное время…")
                    } else {
                        tr("Discarding an older step…", "Завершается устаревший шаг…")
                    });
                });
            }
            match clock.status {
                Status::Idle => (),
                Status::Limited => {
                    ui.weak(tr("Processing limit reached. You can advance again.",
                        "Достигнут предел обработки. Можно сделать ещё один шаг."));
                }
                Status::Failed => {
                    ui.colored_label(egui::Color32::LIGHT_RED, tr(
                        "EIGRP could not advance. Check the topology.",
                        "Не удалось выполнить шаг EIGRP. Проверьте схему.",
                    ));
                }
            }
            if let Some(session) = &clock.session {
                ui.monospace(format!(
                    "t = {:.2} {}",
                    session.now().0 as f64 / TPS as f64,
                    tr("s", "с"),
                ));
                let neighbors = session.neighbors().filter(|row| row.at.node == node);
                ui.label(format!(
                    "{}: {}",
                    tr("Mutual neighbors", "Двусторонние соседи"),
                    neighbors.filter(|row| session.mutually_discovered(row.at)).count(),
                ));
                let rows = session.routes(node);
                if rows.is_empty() {
                    ui.weak(tr("No learned routes.", "Изученных маршрутов нет."));
                } else {
                    egui::ScrollArea::vertical().id_salt("eigrp-routes").max_height(136.0).show(ui, |ui| {
                        for row in rows {
                            ui.label(format!(
                                "{}/{} · {} {}",
                                row.network.address(), row.network.prefix(),
                                tr("via", "через"), row.next_hop,
                            ));
                            ui.small(format!(
                                "{} {} · {} {} · MTU {}",
                                tr("Metric", "Метрика"), row.vector.distance(),
                                tr("Hops", "Переходы"), row.hops, row.mtu,
                            ));
                        }
                    });
                }
            }
        });
    });
}

#[derive(Default)]
pub(super) struct Draft {
    bound: Option<(Endpoint, Option<Interface>)>,
    mode: Option<Mode>,
    asn: String,
    bandwidth: String,
    delay: String,
}

fn parse<T: std::str::FromStr>(input: &str) -> Option<T> {
    input
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| input.parse().ok())
        .flatten()
}

fn another_as(project: &Project, at: Endpoint) -> Option<std::num::NonZeroU16> {
    let device = project.node(at.node)?;
    device
        .ports()
        .iter()
        .filter(|(index, _)| *index != at.port)
        .find_map(|(port, _)| {
            project
                .eigrp_interface(Endpoint { port, ..at }, false)
                .map(|config| config.asn)
        })
}

impl Draft {
    fn load(&mut self, project: &Project, at: Endpoint, current: Option<Interface>) {
        self.bound = Some((at, current));
        self.mode = current.map(|cfg| cfg.mode);
        self.asn = current
            .map(|cfg| cfg.asn)
            .or_else(|| another_as(project, at))
            .map_or_else(|| "1".into(), |value| value.to_string());
        self.bandwidth =
            current.map_or_else(|| "100000".into(), |cfg| cfg.bandwidth_kbps.to_string());
        self.delay = current.map_or_else(|| "10".into(), |cfg| cfg.delay_tens_us.to_string());
    }

    fn sync(&mut self, project: &Project, at: Endpoint) {
        let config = project.eigrp_interface(at, false);
        if self.bound != Some((at, config)) {
            self.load(project, at, config);
        }
    }

    fn candidate(&self, project: &Project) -> Option<Option<Interface>> {
        let (at, _) = self.bound?;
        Some(match self.mode {
            None => None,
            Some(mode) => {
                let asn = parse(&self.asn)?;
                if another_as(project, at).is_some_and(|existing| existing != asn) {
                    return None;
                }
                Some(Interface {
                    asn,
                    mode,
                    bandwidth_kbps: parse(&self.bandwidth)?,
                    delay_tens_us: parse(&self.delay)?,
                })
            }
        })
    }

    fn apply(&mut self, workspace: &mut Workspace) -> bool {
        let Some((at, saved)) = self.bound else {
            return false;
        };
        let Some(change) = self.candidate(&workspace.topology) else {
            return false;
        };
        if saved != workspace.topology.eigrp_interface(at, false)
            || !workspace.topology.permits_eigrp(at)
            || change == saved
        {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_eigrp_interface(at, change)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(&workspace.topology, at, change);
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
                    .permits_eigrp(Endpoint { node, port: *port })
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
        egui::ComboBox::from_id_salt("eigrp-interface")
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
        ui.horizontal_wrapped(|ui| {
            for (mode, caption) in [
                (None, tr("Off", "Выключен")),
                (Some(Mode::Active), tr("Active", "Активный")),
                (Some(Mode::Passive), tr("Passive", "Пассивный")),
            ] {
                ui.selectable_value(&mut self.mode, mode, caption);
            }
        });
        if let Some(mode) = self.mode {
            ui.weak(match mode {
                Mode::Active => tr(
                    "Exchanges routes on this link.",
                    "Обменивается маршрутами через этот порт.",
                ),
                Mode::Passive => tr(
                    "Announces the subnet without exchanging routes here.",
                    "Объявляет подсеть без обмена маршрутами через этот порт.",
                ),
            });
            if workspace.topology.interface_ipv4(at, false).is_none() {
                ui.weak(tr(
                    "This port needs an IPv4 address before learning can start.",
                    "Для обмена этому порту нужен адрес IPv4.",
                ));
            }
            ui.small(tr("Autonomous system (AS)", "Автономная система (AS)"));
            ui.add(
                egui::TextEdit::singleline(&mut self.asn)
                    .char_limit(5)
                    .desired_width(112.0),
            );
            match parse::<std::num::NonZeroU16>(&self.asn) {
                None => {
                    ui.colored_label(
                        egui::Color32::LIGHT_RED,
                        tr(
                            "Enter a number from 1 to 65535.",
                            "Введите число от 1 до 65535.",
                        ),
                    );
                }
                Some(value) => {
                    if let Some(required) =
                        another_as(&workspace.topology, at).filter(|&required| required != value)
                    {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            format!(
                                "{} {required}",
                                tr(
                                    "Other ports on this router use AS",
                                    "На других портах этого роутера задана AS"
                                ),
                            ),
                        );
                    }
                }
            }
            for (value, caption) in [
                (
                    &mut self.bandwidth,
                    tr("Bandwidth (kbit/s)", "Пропускная способность (кбит/с)"),
                ),
                (
                    &mut self.delay,
                    tr("Delay (units of 10 µs)", "Задержка (единицы по 10 мкс)"),
                ),
            ] {
                ui.small(caption);
                ui.add(
                    egui::TextEdit::singleline(value)
                        .char_limit(10)
                        .desired_width(112.0),
                );
                if parse::<std::num::NonZeroU32>(value).is_none() {
                    ui.colored_label(
                        egui::Color32::LIGHT_RED,
                        tr(
                            "Enter a number from 1 to 4294967295.",
                            "Введите число от 1 до 4294967295.",
                        ),
                    );
                }
            }
        }
        let current = workspace.topology.eigrp_interface(at, false);
        let candidate = self.candidate(&workspace.topology);
        let dirty = candidate != Some(current);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    dirty && candidate.is_some(),
                    egui::Button::new(tr("Apply", "Применить")),
                )
                .clicked()
            {
                self.apply(workspace);
            }
            if ui
                .add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод")))
                .clicked()
            {
                self.load(&workspace.topology, at, current);
            }
        });
        if dirty {
            ui.weak(tr(
                "Apply before switching ports. Applying resets the EIGRP clock.",
                "Примените изменения перед сменой порта. При применении часы EIGRP сбросятся.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn drain(clock: &mut Runtime, rev: u64) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while clock.pending.is_some() {
            clock.poll(rev);
            assert!(Instant::now() < deadline, "EIGRP worker did not finish");
            if clock.pending.is_some() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    #[test]
    fn reopened_pc_commands_combine_eigrp_with_lease_and_other_routing_snapshots() {
        use crate::pc::ComputerDesktop;
        use netlab_packet_core::{DhcpSession, Error, eigrp::ProbeSources, ospf, rip};
        use netlab_topology::{
            Applied, Command, DhcpPool, HostIpv4, Position, Profile, rip::Config as RipConfig,
            routing::Network,
        };
        use std::{io::Cursor, num::NonZeroU16};

        let mut project = Project::default();
        let mut add = |profile, name: &str, x| {
            let Applied::NodeAdded(node) = project
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x, y: 0 },
                })
                .unwrap()
            else {
                panic!("node")
            };
            Endpoint { node, port: 0 }
        };
        let left = add(Profile::Computer, "PC-A", 0);
        let a = add(Profile::Router, "R0", 120);
        let b = add(Profile::Router, "R1", 240);
        let right = add(Profile::Computer, "PC-B", 360);
        let a_lan = Endpoint { port: 1, ..a };
        let b_lan = Endpoint { port: 1, ..b };
        for (one, other) in [(left, a_lan), (a, b), (b_lan, right)] {
            project
                .apply(Command::Connect {
                    a: one,
                    b: other,
                    cable: None,
                })
                .unwrap();
        }
        let ip = |text: &str| text.parse::<std::net::Ipv4Addr>().unwrap();
        for (port, addr, mode) in [
            (a, "192.0.2.1", Mode::Active),
            (b, "192.0.2.2", Mode::Active),
            (a_lan, "198.51.100.1", Mode::Passive),
            (b_lan, "203.0.113.1", Mode::Passive),
        ] {
            project
                .set_running_interface_ipv4(port, HostIpv4::new(ip(addr), 24).ok())
                .unwrap();
            project
                .set_running_eigrp_interface(
                    port,
                    Some(Interface {
                        asn: 7.try_into().unwrap(),
                        mode,
                        bandwidth_kbps: 100_000.try_into().unwrap(),
                        delay_tens_us: 10.try_into().unwrap(),
                    }),
                )
                .unwrap();
        }
        for (router, passive) in [(a, a_lan), (b, b_lan)] {
            let every_network = Network::new(ip("0.0.0.0"), 0).unwrap();
            project
                .set_running_rip_config(
                    router.node,
                    RipConfig::new(vec![every_network], vec![passive.port]),
                )
                .unwrap();
        }
        let left_ip = ip("198.51.100.20");
        let right_ip = ip("203.0.113.20");
        project
            .set_running_host_ipv4(right.node, HostIpv4::new(right_ip, 24).ok())
            .unwrap();
        project
            .set_running_host_gateway(right.node, Some(ip("203.0.113.1")))
            .unwrap();
        project.set_running_dhcp_client(left.node, true).unwrap();
        project
            .set_running_dhcp_pool(
                a_lan,
                Some(DhcpPool::new(left_ip, 24, 5, Some(ip("198.51.100.1")), None, &[]).unwrap()),
            )
            .unwrap();
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &project)
            .unwrap()
            .into_inner();
        let open = || {
            Workspace::with_topology(
                netlab_project_format::read_from(Cursor::new(&bytes))
                    .unwrap()
                    .project,
            )
            .unwrap()
        };
        let mut ws = open();
        let mut dhcp = DhcpSession::configured_snapshot(ws.topology.clone(), a_lan).unwrap();
        dhcp.acquire(left, 123).unwrap();
        assert_eq!(dhcp.address(left).unwrap().lease.address, left_ip);
        let cold = Session::new(&ws.topology).unwrap();
        let ospf_v2 = ospf::Session::new(&ws.topology, netlab_topology::ospf::Version::V2).unwrap();
        let v3 = ospf::Session::new(&ws.topology, netlab_topology::ospf::Version::V3).unwrap();
        let mut rip_live = rip::Session::new(&ws.topology).unwrap();
        rip_live.advance(Tick(31 * TPS)).unwrap();
        let options = ProbeSources {
            ospf: Some(&ospf_v2),
            rip: Some(&rip_live),
            dhcp: Some(&dhcp),
        };
        let limit = NonZeroU16::new(4).unwrap();
        assert!(
            cold.echo_with_sources(left.node, right_ip, options)
                .unwrap()
                .rtt
                .is_some()
        );
        assert_eq!(
            cold.trace_with_sources(left.node, right_ip, limit, options)
                .unwrap()
                .len(),
            3
        );
        assert!(matches!(
            cold.echo_with_sources(
                left.node,
                right_ip,
                ProbeSources {
                    ospf: Some(&v3),
                    ..options
                }
            ),
            Err(Error::InvalidBinding)
        ));
        let mut other_project = ws.topology.clone();
        other_project.set_running_eigrp_interface(a, None).unwrap();
        let foreign = rip::Session::new(&other_project).unwrap();
        assert!(matches!(
            cold.trace_with_sources(
                left.node,
                right_ip,
                limit,
                ProbeSources {
                    rip: Some(&foreign),
                    ..options
                }
            ),
            Err(Error::InvalidBinding)
        ));

        ws.dhcp = Some((ws.revision, dhcp));
        let ctx = egui::Context::default();
        let mut pc = ComputerDesktop::default();
        let cmd = |pc: &mut ComputerDesktop, ws: &mut Workspace, at: Endpoint, text: &str| {
            pc.command(ws, at.node, text, Locale::En).join("\n")
        };
        let ping = format!("ping {right_ip}");
        assert!(!cmd(&mut pc, &mut ws, left, &ping).contains("Reply from"));
        let rev = ws.revision;
        ws.eigrp.start(&ws.topology, rev, 1, &ctx);
        assert!(cmd(&mut pc, &mut ws, left, &ping).contains("EIGRP is updating routes"));
        drain(&mut ws.eigrp, rev);
        assert!(!cmd(&mut pc, &mut ws, left, &ping).contains("Reply from"));
        ws.eigrp.start(&ws.topology, rev, 10, &ctx);
        drain(&mut ws.eigrp, rev);
        for (source, dest) in [(left, right_ip), (right, left_ip)] {
            let ping = cmd(&mut pc, &mut ws, source, &format!("ping {dest}"));
            assert!(ping.contains("Reply from"), "{ping}");
            let trace = cmd(&mut pc, &mut ws, source, &format!("tracert {dest}"));
            let hops: Vec<_> = trace.lines().collect();
            assert_eq!(hops.len(), 4, "{trace}");
            for (index, hop) in hops[..3].iter().enumerate() {
                let fields: Vec<_> = hop.split_ascii_whitespace().collect();
                assert_eq!(fields.len(), 4, "{trace}");
                assert_eq!(fields[0].parse::<usize>().unwrap(), index + 1);
                assert!(fields[1].parse::<f64>().unwrap() > 0.0, "{trace}");
                assert_eq!(fields[2], "ms");
            }
            assert_eq!(
                hops[2].split_ascii_whitespace().last(),
                Some(dest.to_string().as_str())
            );
            assert_eq!(hops[3], "Trace complete.");
        }
        let EigrpView::Ready(live) = ws.eigrp.view(rev) else {
            panic!("running EIGRP")
        };
        assert_eq!(live.now(), Tick(11 * TPS));
        assert_eq!(ws.topology, project);
        let mut reopened = open();
        assert!(matches!(
            reopened.eigrp.view(reopened.revision),
            EigrpView::Idle
        ));
        assert!(!cmd(&mut pc, &mut reopened, left, &ping).contains("Reply from"));
    }

    #[test]
    fn port_form_applies_one_undo_without_touching_startup_and_rejects_stale_input() {
        use crate::ripng_ui::lab;
        let (topology, _, _, [at, _, _]) = lab::laboratory();
        let other = Endpoint { port: 1, ..at };
        let mut ws = Workspace::with_topology(topology).unwrap();
        let ctx = egui::Context::default();
        let mut draft = Draft::default();
        draft.sync(&ws.topology, at);
        draft.mode = Some(Mode::Active);
        draft.asn = "7".into();
        draft.delay = "0".into();
        let rev = ws.revision;
        assert!(!draft.apply(&mut ws));
        assert_eq!(ws.revision, rev);
        draft.delay = "10".into();
        assert!(draft.apply(&mut ws));
        assert_eq!(ws.undo.len(), 1);
        assert!(ws.topology.eigrp_interface(at, true).is_none());
        ws.topology.copy_running_to_startup(at.node).unwrap();
        let saved = ws.topology.eigrp_interface(at, true).unwrap();

        draft.sync(&ws.topology, other);
        assert_eq!(draft.asn, "7");
        draft.mode = Some(Mode::Passive);
        draft.asn = "8".into();
        assert!(draft.candidate(&ws.topology).is_none());
        assert!(!draft.apply(&mut ws));
        draft.asn = "7".into();
        ws.eigrp.start(&ws.topology, ws.revision, 1, &ctx);
        let before = ws.revision;
        drain(&mut ws.eigrp, before);
        assert!(matches!(ws.eigrp.view(before), EigrpView::Ready(_)));
        assert!(draft.apply(&mut ws));
        assert_eq!(ws.undo.len(), 2);
        assert!(matches!(ws.eigrp.view(ws.revision), EigrpView::Idle));
        assert!(ws.topology.eigrp_interface(other, true).is_none());
        assert_eq!(ws.topology.eigrp_interface(at, true), Some(saved));
        let applied = ws.topology.eigrp_interface(other, false).unwrap();
        assert_eq!(applied.mode, Mode::Passive);

        draft.delay = "30".into();
        let previous = ws.topology.clone();
        let mut changed = applied;
        changed.delay_tens_us = 20.try_into().unwrap();
        ws.topology
            .set_running_eigrp_interface(other, Some(changed))
            .unwrap();
        ws.record_if_changed(previous);
        assert!(!draft.apply(&mut ws));
        draft.sync(&ws.topology, other);
        assert_eq!(draft.delay, "20");
        assert!(ws.history(false));
        draft.sync(&ws.topology, other);
        assert_eq!(draft.delay, "10");
        assert!(ws.history(false));
        assert!(ws.topology.eigrp_interface(other, false).is_none());
        assert_eq!(ws.topology.eigrp_interface(at, true), Some(saved));

        let stable = ws.topology.clone();
        for locale in [Locale::Ru, Locale::En] {
            draft.sync(&ws.topology, at);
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
                        draft.show(ui, &mut ws, at.node, locale);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            assert_eq!(ws.topology, stable);
        }
    }

    #[test]
    fn router_terminal_shows_actual_current_workspace_and_loses_it_on_edit() {
        use crate::{DeviceTerminal, ripng_ui::lab};
        use netlab_topology::{
            HostIpv4,
            eigrp::{Interface, Mode},
        };
        let (mut topology, _, _, [left, middle, _]) = lab::laboratory();
        for (port, ip, mode) in [
            (Endpoint { port: 1, ..left }, "192.0.2.1", Mode::Active),
            (middle, "192.0.2.2", Mode::Active),
            (
                Endpoint { port: 1, ..middle },
                "198.51.100.1",
                Mode::Passive,
            ),
        ] {
            topology
                .set_running_interface_ipv4(port, HostIpv4::new(ip.parse().unwrap(), 24).ok())
                .unwrap();
            topology
                .set_running_eigrp_interface(
                    port,
                    Some(Interface {
                        asn: 7.try_into().unwrap(),
                        mode,
                        bandwidth_kbps: 100_000.try_into().unwrap(),
                        delay_tens_us: 10.try_into().unwrap(),
                    }),
                )
                .unwrap();
        }
        let mut ws = Workspace::with_topology(topology).unwrap();
        let ctx = egui::Context::default();
        let rev = ws.revision;
        ws.eigrp.start(&ws.topology, rev, 1, &ctx);
        drain(&mut ws.eigrp, rev);
        let mut terminal = DeviceTerminal::default();
        let run = |t: &mut DeviceTerminal, ws: &mut Workspace, command: &str| {
            t.input = command.into();
            t.execute(ws, left.node, Locale::En, None);
        };
        run(&mut terminal, &mut ws, "show ip eigrp neighbors");
        assert!(
            terminal
                .transcript
                .iter()
                .any(|line| line.contains("192.0.2.2 AS 7 mutual"))
        );
        run(&mut terminal, &mut ws, "show ip route eigrp");
        assert!(
            terminal
                .transcript
                .iter()
                .any(|line| line.contains("No learned EIGRP routes"))
        );
        ws.eigrp.start(&ws.topology, rev, 10, &ctx);
        drain(&mut ws.eigrp, rev);
        run(&mut terminal, &mut ws, "show ip route eigrp");
        assert!(
            terminal
                .transcript
                .iter()
                .any(|line| line.contains("D 198.51.100.0/24 metric 30720"))
        );
        assert!(!ws.dirty);
        let before = ws.topology.clone();
        ws.topology
            .set_running_eigrp_interface(middle, None)
            .unwrap();
        ws.record_if_changed(before);
        assert!(ws.dirty);
        run(&mut terminal, &mut ws, "show ip route eigrp");
        assert!(
            terminal
                .transcript
                .back()
                .is_some_and(|line| line.contains("clock has not started"))
        );
    }

    #[test]
    fn actual_worker_advances_and_discards_results_from_an_older_revision() {
        let ctx = egui::Context::default();
        let mut ws = Workspace::new();
        ws.eigrp.start(&ws.topology, 0, 1, &ctx);
        assert!(matches!(ws.eigrp.view(0), EigrpView::Advancing));
        drain(&mut ws.eigrp, 0);
        let EigrpView::Ready(first) = ws.eigrp.view(0) else {
            panic!("ready clock")
        };
        assert_eq!(first.now(), Tick(TPS));
        assert!(first.matches_project(&ws.topology));
        ws.eigrp.start(&ws.topology, 0, 10, &ctx);
        drain(&mut ws.eigrp, 0);
        let EigrpView::Ready(next) = ws.eigrp.view(0) else {
            panic!("ready clock")
        };
        assert_eq!(next.now(), Tick(11 * TPS));
        ws.eigrp.start(&ws.topology, 0, 30, &ctx);
        ws.eigrp.invalidate();
        assert!(matches!(ws.eigrp.view(1), EigrpView::Idle));
        drain(&mut ws.eigrp, 1);
        assert!(matches!(ws.eigrp.view(1), EigrpView::Idle));
        assert!(matches!(
            ws.ospf.view(netlab_topology::ospf::Version::V2, 1),
            netlab_device_cli::OspfView::Idle
        ));
    }
}
