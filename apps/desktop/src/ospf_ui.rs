use crate::{Endpoint, Locale, NodeId, Project, Tick, Workspace, egui, services::label};
use netlab_device_cli::OspfView;
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{
    ipv6::DirectError,
    ospf::{NetworkPrefix, Session},
};
use netlab_simulation_core::MICROS_PER_TICK;
use netlab_topology::ospf::Version;
use std::sync::mpsc::{self, TryRecvError};

const TICKS_PER_SECOND: u64 = 1_000_000 / MICROS_PER_TICK;
const FAMILIES: [Version; 2] = [Version::V2, Version::V3];

#[derive(Default)]
pub(super) struct Runtime {
    v2: Clock,
    v3: Clock,
}

type Outcome = Result<(Session, bool), DirectError>;

struct Job {
    revision: u64,
    result: mpsc::Receiver<Outcome>,
}

#[derive(Default)]
struct Clock {
    session: Option<Session>,
    pending: Option<Job>,
    status: Status,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Status {
    #[default]
    Idle,
    Limited,
    Failed,
}

impl Runtime {
    fn clock(&self, version: Version) -> &Clock {
        match version {
            Version::V2 => &self.v2,
            Version::V3 => &self.v3,
        }
    }

    fn clock_mut(&mut self, version: Version) -> &mut Clock {
        match version {
            Version::V2 => &mut self.v2,
            Version::V3 => &mut self.v3,
        }
    }

    pub(super) fn view(&self, version: Version, revision: u64) -> OspfView<'_> {
        let clock = self.clock(version);
        if clock
            .pending
            .as_ref()
            .is_some_and(|job| job.revision == revision)
        {
            OspfView::Advancing
        } else {
            clock
                .session
                .as_ref()
                .map_or(OspfView::Idle, OspfView::Ready)
        }
    }

    pub(super) fn invalidate(&mut self) {
        for version in FAMILIES {
            self.clock_mut(version).reset();
        }
    }

    pub(super) fn poll(&mut self, revision: u64) {
        for version in FAMILIES {
            self.clock_mut(version).poll(revision);
        }
    }

    fn show_clocks(
        &mut self,
        ui: &mut egui::Ui,
        project: &Project,
        revision: u64,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.weak(tr(
            "Each protocol has its own virtual clock. Hellos are sent every 10 seconds.",
            "У каждой версии своё виртуальное время. Приветствия отправляются каждые 10 секунд.",
        ));
        for (version, name) in [
            (Version::V2, "OSPFv2 · IPv4"),
            (Version::V3, "OSPFv3 · IPv6"),
        ] {
            ui.collapsing(name, |ui| {
                let clock = self.clock_mut(version);
                let available = available(project, version);
                let busy = clock.pending.is_some();
                ui.horizontal_wrapped(|ui| {
                    for (seconds, caption) in [(1, tr("+1 s", "+1 с")), (10, tr("+10 s", "+10 с")), (30, tr("+30 s", "+30 с"))] {
                        if ui.add_enabled(available && !busy, egui::Button::new(caption)).clicked() {
                            clock.start(project, revision, version, seconds, ui.ctx());
                        }
                    }
                    if ui.add_enabled(!busy && clock.session.is_some(), egui::Button::new(tr("Reset", "Сбросить"))).clicked() {
                        clock.reset();
                    }
                });
                if !available {
                    ui.weak(tr(
                        "Enable this version on a router interface to begin.",
                        "Включите эту версию на интерфейсе маршрутизатора.",
                    ));
                }
                if let Some(job) = &clock.pending {
                    ui.horizontal_wrapped(|ui| {
                        ui.spinner();
                        ui.label(if job.revision == revision {
                            tr("Advancing virtual time…", "Продвигается виртуальное время…")
                        } else {
                            tr("Discarding an older step…", "Завершается устаревший шаг…")
                        });
                    });
                }
                match clock.status {
                    Status::Idle => (),
                    Status::Limited => {
                        ui.weak(tr(
                            "The step reached the processing limit. The current time is shown below.",
                            "Достигнут предел обработки шага. Текущее время указано ниже.",
                        ));
                    }
                    Status::Failed => {
                        ui.colored_label(egui::Color32::LIGHT_RED, tr(
                            "OSPF could not finish this step. Check the topology.",
                            "Шаг OSPF не завершён. Проверьте схему.",
                        ));
                    }
                }
                if let Some(session) = &clock.session {
                    show_routes(ui, project, node, locale, session);
                }
            });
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
    ui.push_id(("ospf", node.get()), |ui| {
        ui.collapsing(
            label(locale, "OSPF routing", "Маршрутизация OSPF"),
            |ui| {
                draft.show(ui, workspace, node, locale);
                ui.separator();
                workspace.ospf.show_clocks(
                    ui,
                    &workspace.topology,
                    workspace.revision,
                    node,
                    locale,
                );
            },
        );
    });
}

type Settings = netlab_topology::ospf::Interface;
type PortMode = netlab_topology::ospf::Mode;

#[derive(Default)]
pub(super) struct Draft {
    bound: Option<(Endpoint, Version, Option<Settings>)>,
    mode: Option<PortMode>,
    area: String,
    cost: String,
    rejected: bool,
}

impl Draft {
    fn sync(&mut self, port: Endpoint, version: Version, current: Option<Settings>) {
        if self.bound != Some((port, version, current)) {
            self.load(port, version, current);
        }
    }

    fn load(&mut self, port: Endpoint, version: Version, settings: Option<Settings>) {
        self.bound = Some((port, version, settings));
        self.mode = settings.map(|value| value.mode);
        self.area = settings.map_or_else(|| "0".into(), |value| value.area.to_string());
        self.cost = settings.map_or_else(|| "10".into(), |value| value.cost.to_string());
        self.rejected = false;
    }

    fn area(&self) -> Option<u32> {
        decimal(&self.area)
    }

    fn cost(&self) -> Option<std::num::NonZeroU16> {
        decimal(&self.cost)
    }

    fn candidate(&self) -> Option<Option<Settings>> {
        Some(match self.mode {
            None => None,
            Some(mode) => Some(Settings {
                mode,
                area: self.area()?,
                cost: self.cost()?,
            }),
        })
    }

    fn apply(&mut self, workspace: &mut Workspace) -> bool {
        let Some((port, version, original)) = self.bound else {
            return false;
        };
        let Some(candidate) = self.candidate() else {
            return false;
        };
        if original != workspace.topology.ospf_interface(port, version, false)
            || !workspace.topology.permits_ospf(port)
            || candidate == original
        {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_ospf_interface(port, version, candidate)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(port, version, candidate);
        true
    }

    fn show(&mut self, ui: &mut egui::Ui, workspace: &mut Workspace, node: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        let ports: Vec<_> = workspace
            .topology
            .node(node)
            .into_iter()
            .flat_map(|device| device.ports().iter())
            .filter(|(index, _)| {
                workspace
                    .topology
                    .permits_ospf(Endpoint { node, port: *index })
            })
            .collect();
        let Some(&(first, _)) = ports.first() else {
            *self = Self::default();
            ui.weak(tr(
                "No supported Ethernet interfaces.",
                "Нет поддерживаемых Ethernet-интерфейсов.",
            ));
            return;
        };
        let mut port = self
            .bound
            .map(|(endpoint, _, _)| endpoint)
            .filter(|endpoint| {
                endpoint.node == node && ports.iter().any(|(index, _)| *index == endpoint.port)
            })
            .map_or(first, |endpoint| endpoint.port);
        let mut version = self
            .bound
            .filter(|(endpoint, _, _)| endpoint.node == node)
            .map_or(Version::V2, |(_, version, _)| version);
        ui.small(tr("Interface", "Интерфейс"));
        egui::ComboBox::from_id_salt("ospf-port")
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
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut version, Version::V2, "OSPFv2 · IPv4");
            ui.selectable_value(&mut version, Version::V3, "OSPFv3 · IPv6");
        });
        let at = Endpoint { node, port };
        let current = workspace.topology.ospf_interface(at, version, false);
        self.sync(at, version, current);
        let modes = [
            (None, tr("Off", "Выключен")),
            (Some(PortMode::Active), tr("Active", "Активный")),
            (Some(PortMode::Passive), tr("Passive", "Пассивный")),
        ];
        ui.horizontal_wrapped(|ui| {
            for (mode, caption) in modes {
                ui.selectable_value(&mut self.mode, mode, caption);
            }
        });
        if let Some(mode) = self.mode {
            let purpose = match mode {
                PortMode::Active => tr(
                    "Exchanges routes with neighbors on this interface.",
                    "Обменивается маршрутами с соседями через этот интерфейс.",
                ),
                PortMode::Passive => tr(
                    "Advertises the connected network without forming neighbors here.",
                    "Объявляет подключённую сеть без обмена с соседями через этот порт.",
                ),
            };
            ui.weak(purpose);
            let addressed = match version {
                Version::V2 => workspace.topology.interface_ipv4(at, false).is_some(),
                Version::V3 => workspace
                    .topology
                    .interface_ipv6(at, false)
                    .and_then(|value| match mode {
                        PortMode::Active => value.link_local(),
                        PortMode::Passive => value.unicast(),
                    })
                    .is_some(),
            };
            if !addressed {
                ui.weak(match (version, mode) {
                    (Version::V2, _) => tr(
                        "This interface needs an IPv4 address.",
                        "Этому интерфейсу нужен адрес IPv4.",
                    ),
                    (Version::V3, PortMode::Active) => tr(
                        "This interface needs an IPv6 link-local address.",
                        "Этому интерфейсу нужен локальный адрес IPv6 (link-local).",
                    ),
                    (Version::V3, PortMode::Passive) => tr(
                        "This interface needs an IPv6 unicast address.",
                        "Этому интерфейсу нужен unicast-адрес IPv6.",
                    ),
                });
            }
            ui.small(tr("Area", "Область"));
            ui.add(
                egui::TextEdit::singleline(&mut self.area)
                    .char_limit(10)
                    .desired_width(112.0),
            );
            if self.area().is_none() {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    tr(
                        "Use a decimal number from 0 to 4294967295.",
                        "Введите десятичное число от 0 до 4294967295.",
                    ),
                );
            }
            ui.small(tr("Cost", "Стоимость"));
            ui.add(
                egui::TextEdit::singleline(&mut self.cost)
                    .char_limit(5)
                    .desired_width(112.0),
            );
            if self.cost().is_none() {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    tr(
                        "Use a whole number from 1 to 65535.",
                        "Введите целое число от 1 до 65535.",
                    ),
                );
            }
        }
        let candidate = self.candidate();
        let dirty = candidate != Some(current);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    dirty && candidate.is_some(),
                    egui::Button::new(tr("Apply", "Применить")),
                )
                .clicked()
            {
                self.rejected = !self.apply(workspace);
            }
            if ui
                .add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод")))
                .clicked()
            {
                self.load(at, version, current);
            }
        });
        if self.rejected && dirty {
            ui.colored_label(
                egui::Color32::LIGHT_RED,
                tr(
                    "Settings could not be applied.",
                    "Не удалось применить настройки.",
                ),
            );
        }
        if dirty {
            ui.weak(tr(
                "Apply before switching interface or version. Applying resets both OSPF clocks.",
                "Примените изменения перед сменой порта или версии. При применении часы обеих версий OSPF сбросятся.",
            ));
        }
    }
}

fn decimal<T: std::str::FromStr>(input: &str) -> Option<T> {
    if input.bytes().all(|byte| byte.is_ascii_digit()) {
        input.parse().ok()
    } else {
        None
    }
}

fn available(project: &Project, version: Version) -> bool {
    project.nodes().any(|(node, device)| {
        device.ports().iter().any(|(port, _)| {
            project
                .ospf_interface(Endpoint { node, port }, version, false)
                .is_some()
        })
    })
}

fn show_routes(
    ui: &mut egui::Ui,
    project: &Project,
    node: NodeId,
    locale: Locale,
    session: &Session,
) {
    let tr = |en, ru| label(locale, en, ru);
    ui.monospace(format!(
        "t = {:.2} {}",
        session.now().0 as f64 / TICKS_PER_SECOND as f64,
        tr("s", "с"),
    ));
    let neighbors = session
        .neighbors()
        .filter(|row| row.at.node == node)
        .count();
    ui.label(format!("{}: {neighbors}", tr("Neighbors", "Соседи")));
    let routes = session.routes(node);
    if routes.is_empty() {
        ui.weak(tr("No learned routes.", "Выученных маршрутов нет."));
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt((
            "ospf-learned-routes",
            node.get(),
            match session.version() {
                Version::V2 => 2,
                Version::V3 => 3,
            },
        ))
        .max_height(136.0)
        .show(ui, |ui| {
            for row in routes {
                let (address, prefix) = match row.prefix {
                    NetworkPrefix::V4(net) => (std::net::IpAddr::from(net.address()), net.prefix()),
                    NetworkPrefix::V6(net) => (std::net::IpAddr::from(net.address()), net.prefix()),
                };
                let interface =
                    netlab_device_cli::device_interface_name(project, node, row.interface.port)
                        .unwrap_or("?");
                ui.label(format!("{address}/{prefix}"));
                ui.weak(format!(
                    "{} {} · {} {}",
                    tr("Cost", "Стоимость"),
                    row.cost,
                    tr("Area", "Область"),
                    row.area
                ));
                ui.weak(format!("{} · {interface}", row.next_hop));
            }
        });
}

impl Clock {
    fn reset(&mut self) {
        self.session = None;
        self.status = Status::Idle;
    }

    fn start(
        &mut self,
        project: &Project,
        revision: u64,
        version: Version,
        seconds: u64,
        ctx: &egui::Context,
    ) {
        if self.pending.is_some() {
            return;
        }
        let (send, result) = mpsc::sync_channel(1);
        let (start, input) = mpsc::sync_channel::<Option<Session>>(1);
        let fallback = self.session.is_none().then(|| project.clone());
        let ctx = ctx.clone();
        let launch = std::thread::Builder::new()
            .name("netlab-ospf".into())
            .spawn(move || {
                if let Ok(existing) = input.recv() {
                    let run = || {
                        let mut session = match existing {
                            Some(session) => session,
                            None => Session::new(
                                fallback.as_ref().ok_or(DirectError::Scheduler)?,
                                version,
                            )?,
                        };
                        let at = Tick(
                            session
                                .now()
                                .0
                                .saturating_add(seconds.saturating_mul(TICKS_PER_SECOND)),
                        );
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

    fn poll(&mut self, revision: u64) {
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
            Ok((session, finished)) => {
                self.session = Some(session);
                self.status = if finished {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceTerminal, Kind, Workspace, ripng_ui::lab as ipv6_lab};
    use netlab_topology::{
        HostIpv4,
        ipv6::{Address, Interface},
        ospf::{Interface as Settings, Mode},
    };
    use std::time::{Duration, Instant};

    fn wait_for_clocks(workspace: &mut Workspace) {
        let until = Instant::now() + Duration::from_secs(3);
        while FAMILIES
            .into_iter()
            .any(|version| workspace.ospf.clock(version).pending.is_some())
        {
            workspace.ospf.poll(workspace.revision);
            assert!(Instant::now() < until, "virtual worker did not finish");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn reopened_ipv4_lab_uses_ospf_and_keeps_dhcp_and_rip_sources() {
        use netlab_packet_core::{DhcpSession, rip};
        use netlab_topology::{DhcpPool as Pool, rip as rip_config, routing::Network};
        use std::{io::Cursor, num::NonZeroU16};
        let (mut topology, a, b, [first, middle, last]) = ipv6_lab::laboratory();
        let other = |at| Endpoint { port: 1, ..at };
        let ip = |text: &str| text.parse::<std::net::Ipv4Addr>().unwrap();
        let version = Version::V2;
        for (port, addr, mode) in [
            (first, "192.0.2.1", Mode::Passive),
            (other(first), "10.0.21.1", Mode::Active),
            (middle, "10.0.21.2", Mode::Active),
            (other(middle), "10.0.31.1", Mode::Active),
            (last, "10.0.31.2", Mode::Active),
            (other(last), "198.51.100.1", Mode::Passive),
        ] {
            topology
                .set_running_interface_ipv4(port, HostIpv4::new(ip(addr), 24).ok())
                .unwrap();
            topology
                .set_running_ospf_interface(
                    port,
                    version,
                    Some(Settings {
                        mode,
                        area: 7,
                        cost: 10.try_into().unwrap(),
                    }),
                )
                .unwrap();
        }
        let source = "192.0.2.20";
        let target = "198.51.100.20";
        topology
            .set_running_host_ipv4(b.node, HostIpv4::new(ip(target), 24).ok())
            .unwrap();
        topology
            .set_running_host_gateway(b.node, Some(ip("198.51.100.1")))
            .unwrap();
        topology.set_running_dhcp_client(a.node, true).unwrap();
        topology
            .set_running_dhcp_pool(
                first,
                Some(Pool::new(ip(source), 24, 5, Some(ip("192.0.2.1")), None, &[]).unwrap()),
            )
            .unwrap();
        for (router, passive) in [
            (first, vec![first.port]),
            (middle, vec![]),
            (last, vec![other(last).port]),
        ] {
            topology
                .set_running_rip_config(
                    router.node,
                    rip_config::Config::new(vec![Network::new(ip("0.0.0.0"), 0).unwrap()], passive),
                )
                .unwrap();
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &topology)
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
        let mut workspace = open();
        let mut dhcp = DhcpSession::configured_snapshot(workspace.topology.clone(), first).unwrap();
        dhcp.acquire(a, 123).unwrap();
        assert_eq!(dhcp.address(a).unwrap().lease.address, ip(source));
        let cold = Session::new(&workspace.topology, version).unwrap();
        let limit = NonZeroU16::new(8).unwrap();
        assert!(
            cold.echo_v4_with_sources(a.node, ip(target), None, Some(&dhcp))
                .unwrap()
                .rtt
                .is_none()
        );
        let mut rip_live = rip::Session::new(&workspace.topology).unwrap();
        rip_live.advance(Tick(31 * TICKS_PER_SECOND)).unwrap();
        assert!(
            cold.echo_v4_with_sources(a.node, ip(target), Some(&rip_live), Some(&dhcp))
                .unwrap()
                .rtt
                .is_some()
        );
        assert_eq!(
            cold.trace_v4(a.node, ip(target), limit, Some(&rip_live), Some(&dhcp))
                .unwrap()
                .last()
                .unwrap()
                .ttl,
            4
        );
        let mut foreign = workspace.topology.clone();
        foreign
            .set_running_ospf_interface(last, version, None)
            .unwrap();
        let foreign = rip::Session::new(&foreign).unwrap();
        assert!(matches!(
            cold.echo_v4_with_sources(a.node, ip(target), Some(&foreign), None),
            Err(netlab_packet_core::Error::InvalidBinding)
        ));

        workspace.dhcp = Some((workspace.revision, dhcp));
        let mut pc = crate::pc::ComputerDesktop::default();
        let cmd =
            |pc: &mut crate::pc::ComputerDesktop, ws: &mut Workspace, at: Endpoint, text: &str| {
                pc.command(ws, at.node, text, Locale::En).join("\n")
            };
        let ctx = egui::Context::default();
        let ping = format!("ping {target}");
        assert!(!cmd(&mut pc, &mut workspace, a, &ping).contains("Reply from"));
        workspace
            .ospf
            .v2
            .start(&workspace.topology, workspace.revision, version, 31, &ctx);
        assert!(cmd(&mut pc, &mut workspace, a, &ping).contains("OSPFv2 is updating routes"));
        wait_for_clocks(&mut workspace);
        let before = workspace.ospf.v2.session.as_ref().unwrap().now();
        for (port, destination) in [(a, target), (b, source)] {
            let reply = cmd(
                &mut pc,
                &mut workspace,
                port,
                &format!("ping {destination}"),
            );
            assert!(reply.contains("Reply from"), "{reply}");
            let trace = cmd(
                &mut pc,
                &mut workspace,
                port,
                &format!("tracert {destination}"),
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
        assert_eq!(workspace.ospf.v2.session.as_ref().unwrap().now(), before);
        assert_eq!(workspace.topology, topology);
        assert!(!cmd(&mut pc, &mut open(), a, &ping).contains("Reply from"));
    }

    #[test]
    fn reopened_ipv6_lab_uses_ospf_for_ping_trace_and_works_alongside_ripng() {
        use netlab_packet_core::ipv6::{EchoPathMtus, HostObservations, RipngSession};
        use std::{io::Cursor, num::NonZeroU8};
        let (mut topology, a, b, routers) = ipv6_lab::laboratory();
        let version = Version::V3;
        for router in routers {
            for port in 0..2 {
                let at = Endpoint { port, ..router };
                let mode = if [
                    Endpoint {
                        port: 0,
                        ..routers[0]
                    },
                    Endpoint {
                        port: 1,
                        ..routers[2]
                    },
                ]
                .contains(&at)
                {
                    Mode::Passive
                } else {
                    Mode::Active
                };
                topology
                    .set_running_ospf_interface(
                        at,
                        version,
                        Some(Settings {
                            mode,
                            area: 7,
                            cost: 10.try_into().unwrap(),
                        }),
                    )
                    .unwrap();
            }
        }
        let bytes = netlab_project_format::write_to(Cursor::new(Vec::new()), &topology)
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
        let mut workspace = open();
        let cold = Session::new(&workspace.topology, version).unwrap();
        let mut ripng = RipngSession::new(&workspace.topology).unwrap();
        ripng.advance(Tick(31 * TICKS_PER_SECOND)).unwrap();
        let ip = ipv6_lab::RIGHT.parse().unwrap();
        let options = || HostObservations {
            now: Tick(0),
            slaac: &[],
            dhcp: &[],
        };
        let mtu = Some(EchoPathMtus {
            request: 1280,
            reply: 1280,
        });
        let limit = NonZeroU8::new(64).unwrap();
        assert!(
            cold.echo_v6_with_ripng(a, ip, 1300, limit, options(), (mtu, None))
                .is_err()
        );
        assert!(
            cold.echo_v6_with_ripng(a, ip, 1300, limit, options(), (mtu, Some(&ripng)))
                .is_ok()
        );
        let mut foreign = workspace.topology.clone();
        foreign
            .set_running_ospf_interface(routers[1], version, None)
            .unwrap();
        let other_ripng = RipngSession::new(&foreign).unwrap();
        assert!(matches!(
            cold.echo_v6_with_ripng(a, ip, 1300, limit, options(), (mtu, Some(&other_ripng))),
            Err(DirectError::UnsupportedEndpoint)
        ));

        let mut pc = crate::pc::ComputerDesktop::default();
        let cmd =
            |pc: &mut crate::pc::ComputerDesktop, ws: &mut Workspace, at: Endpoint, text: &str| {
                pc.command(ws, at.node, text, Locale::En).join("\n")
            };
        let ctx = egui::Context::default();
        let ping = format!("ping -6 {} 1300 --mtu 1280", ipv6_lab::RIGHT);
        assert!(!cmd(&mut pc, &mut workspace, a, &ping).contains("Reply from"));
        workspace
            .ospf
            .v3
            .start(&workspace.topology, workspace.revision, version, 31, &ctx);
        assert!(cmd(&mut pc, &mut workspace, a, &ping).contains("OSPFv3 is updating routes"));
        wait_for_clocks(&mut workspace);
        let before = workspace.ospf.v3.session.as_ref().unwrap().now();
        for (port, destination) in [(a, ipv6_lab::RIGHT), (b, ipv6_lab::LEFT)] {
            let reply = cmd(
                &mut pc,
                &mut workspace,
                port,
                &format!("ping -6 {destination} 1300 --mtu 1280"),
            );
            assert!(reply.contains("Reply from"), "{reply}");
            let trace = cmd(
                &mut pc,
                &mut workspace,
                port,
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
        assert_eq!(workspace.ospf.v3.session.as_ref().unwrap().now(), before);

        let at = Endpoint {
            port: 1,
            ..routers[1]
        };
        let previous = workspace.topology.clone();
        let mut cfg = workspace
            .topology
            .ospf_interface(at, version, false)
            .unwrap();
        cfg.area = 8;
        workspace
            .topology
            .set_running_ospf_interface(at, version, Some(cfg))
            .unwrap();
        workspace.record_if_changed(previous);
        workspace
            .ospf
            .v3
            .start(&workspace.topology, workspace.revision, version, 31, &ctx);
        wait_for_clocks(&mut workspace);
        assert!(!cmd(&mut pc, &mut workspace, a, &ping).contains("Reply from"));
        assert!(workspace.history(false));
        workspace
            .ospf
            .v3
            .start(&workspace.topology, workspace.revision, version, 31, &ctx);
        wait_for_clocks(&mut workspace);
        assert!(cmd(&mut pc, &mut workspace, a, &ping).contains("Reply from"));
        assert!(!cmd(&mut pc, &mut open(), a, &ping).contains("Reply from"));
    }

    #[test]
    fn interface_draft_validates_and_applies_one_version_with_undo() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Router));
        let node = workspace.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        let v2 = Version::V2;
        let v3 = Version::V3;
        let mut draft = Draft::default();
        draft.sync(at, v2, None);
        draft.mode = Some(Mode::Active);
        let rev = workspace.revision;
        for (area, cost) in [
            ("", "10"),
            ("4294967296", "10"),
            ("+7", "10"),
            ("7", "0"),
            ("7", "65536"),
        ] {
            draft.area = area.into();
            draft.cost = cost.into();
            assert!(draft.candidate().is_none());
            assert!(!draft.apply(&mut workspace));
        }
        assert_eq!(workspace.revision, rev);
        assert!(workspace.topology.ospf_interface(at, v2, false).is_none());
        draft.area = "4294967295".into();
        draft.cost = "65535".into();
        assert!(draft.apply(&mut workspace));
        assert_eq!(workspace.revision, rev + 1);
        let first = workspace.topology.ospf_interface(at, v2, false).unwrap();
        assert_eq!(
            (first.mode, first.area, first.cost.get()),
            (Mode::Active, u32::MAX, u16::MAX)
        );
        assert!(!draft.apply(&mut workspace));
        assert!(workspace.topology.ospf_interface(at, v2, true).is_none());

        let ctx = egui::Context::default();
        workspace
            .ospf
            .v2
            .start(&workspace.topology, workspace.revision, v2, 1, &ctx);
        wait_for_clocks(&mut workspace);
        assert!(matches!(
            workspace.ospf.view(v2, workspace.revision),
            OspfView::Ready(_)
        ));
        draft.sync(at, v3, None);
        draft.mode = Some(Mode::Passive);
        assert!(draft.apply(&mut workspace));
        let second = workspace.topology.ospf_interface(at, v3, false).unwrap();
        assert_eq!(
            (second.mode, second.area, second.cost.get()),
            (Mode::Passive, 0, 10)
        );
        assert_eq!(
            workspace.topology.ospf_interface(at, v2, false),
            Some(first)
        );
        assert!(matches!(
            workspace.ospf.view(v2, workspace.revision),
            OspfView::Idle
        ));
        assert!(workspace.history(false));
        assert!(!draft.apply(&mut workspace));
        assert_eq!(
            workspace.topology.ospf_interface(at, v2, false),
            Some(first)
        );
        assert!(workspace.topology.ospf_interface(at, v3, false).is_none());
        assert!(workspace.history(true));
        assert_eq!(
            workspace.topology.ospf_interface(at, v3, false),
            Some(second)
        );
        draft.sync(at, v3, Some(second));
        draft.mode = None;
        assert!(draft.apply(&mut workspace));
        assert!(workspace.topology.ospf_interface(at, v3, false).is_none());
        assert_eq!(
            workspace.topology.ospf_interface(at, v2, false),
            Some(first)
        );

        let serial = Endpoint { node, port: 2 };
        assert!(!workspace.topology.permits_ospf(serial));
        draft.sync(serial, v2, None);
        draft.mode = Some(Mode::Active);
        assert!(!draft.apply(&mut workspace));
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
                        draft.show(ui, &mut workspace, node, locale);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            assert!(
                draft
                    .bound
                    .is_some_and(|(endpoint, ..)| workspace.topology.permits_ospf(endpoint))
            );
        }
    }

    #[test]
    fn desktop_console_uses_independent_worker_clocks_and_discards_stale_results() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Router));
        let a = Endpoint {
            node: workspace.selected.unwrap(),
            port: 0,
        };
        assert!(workspace.add(Kind::Router));
        let b = Endpoint {
            node: workspace.selected.unwrap(),
            port: 0,
        };
        assert!(workspace.change(crate::Change::Connect { a, b, cable: None }));
        for (port, v4, local) in [(a, "192.0.2.1", "fe80::a"), (b, "192.0.2.2", "fe80::b")] {
            let previous = workspace.topology.clone();
            workspace
                .topology
                .set_running_interface_ipv4(port, HostIpv4::new(v4.parse().unwrap(), 24).ok())
                .unwrap();
            workspace
                .topology
                .set_running_interface_ipv6(
                    port,
                    Interface::new(None, Address::new(local.parse().unwrap(), 64)),
                )
                .unwrap();
            for version in FAMILIES {
                workspace
                    .topology
                    .set_running_ospf_interface(
                        port,
                        version,
                        Some(Settings {
                            mode: Mode::Active,
                            area: 7,
                            cost: 10.try_into().unwrap(),
                        }),
                    )
                    .unwrap();
            }
            workspace.record_if_changed(previous);
        }
        let topology = workspace.topology.clone();
        let initial_rev = workspace.revision;
        let ctx = egui::Context::default();
        for (version, seconds) in [(Version::V2, 1), (Version::V3, 21)] {
            workspace.ospf.clock_mut(version).start(
                &workspace.topology,
                initial_rev,
                version,
                seconds,
                &ctx,
            );
            assert!(matches!(
                workspace.ospf.view(version, initial_rev),
                OspfView::Advancing
            ));
        }
        wait_for_clocks(&mut workspace);
        let mut terminal = DeviceTerminal::default();
        for line in [
            "show ip ospf neighbor",
            "show ipv6 ospf neighbor",
            "show ipv6 ospf database",
        ] {
            terminal.input = line.into();
            terminal.execute(&mut workspace, a.node, Locale::En, None);
        }
        assert!(
            terminal
                .transcript
                .iter()
                .any(|s| s.contains("Init area 7 via 192.0.2.2"))
        );
        assert!(
            terminal
                .transcript
                .iter()
                .any(|s| s.contains("TwoWay area 7 via fe80::b"))
        );
        assert!(
            terminal
                .transcript
                .iter()
                .any(|s| s.contains("Area 7 Router-LSA"))
        );
        assert_eq!(workspace.topology, topology);
        assert_eq!(workspace.revision, initial_rev);

        workspace
            .ospf
            .v2
            .start(&workspace.topology, initial_rev, Version::V2, 30, &ctx);
        assert!(workspace.history(false));
        wait_for_clocks(&mut workspace);
        for version in FAMILIES {
            assert!(matches!(
                workspace.ospf.view(version, workspace.revision),
                OspfView::Idle
            ));
        }
        assert!(workspace.history(true));
        assert_eq!(workspace.topology, topology);
        assert!(matches!(
            workspace.ospf.view(Version::V3, workspace.revision),
            OspfView::Idle
        ));
    }
}
