use crate::{Endpoint, Locale, NodeId, Tick, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::{Action, Protocol, rip};
use netlab_topology::{
    rip::{Config, Version},
    routing::Network,
};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

const TICKS_PER_SEC: u64 = 1_000_000 / netlab_simulation_core::MICROS_PER_TICK;

pub(super) struct AutoClock {
    pub enabled: bool,
    next: Option<Instant>,
    pub stopped: bool,
}
impl Default for AutoClock {
    fn default() -> Self {
        Self {
            enabled: true,
            next: None,
            stopped: false,
        }
    }
}
impl Workspace {
    /// Classroom realtime mode: advance one bounded second per wall-clock poll.
    /// Large graphs and event budget failures remain available to manual stepping.
    pub(super) fn poll_rip_clock(&mut self, now: Instant) -> bool {
        if !self.rip_clock.enabled
            || self.topology.nodes().count() > 64
            || !self
                .topology
                .nodes()
                .any(|(node, _)| self.topology.rip_config(node, false).is_some())
        {
            self.rip_clock.next = None;
            return false;
        }
        if self.rip_clock.next.is_some_and(|next| now < next) {
            return true;
        }
        self.rip_clock.next = Some(now + Duration::from_secs(1));
        if self.rip.is_none() {
            self.rip = rip::Session::new(&self.topology).ok();
        }
        let failed = self.rip.as_mut().is_none_or(|runtime| {
            runtime
                .advance(Tick(runtime.time().0.saturating_add(TICKS_PER_SEC)))
                .is_err()
        });
        if failed {
            self.rip_clock.enabled = false;
            self.rip_clock.stopped = true;
        }
        !failed
    }
}

#[derive(Default)]
pub(super) struct Draft {
    node: Option<NodeId>,
    input: String,
    invalid: bool,
    budget_stop: bool,
    show_updates: bool,
}

fn parse_selector(input: &str) -> Option<Network> {
    let input = input.trim();
    if !input.contains('/') {
        let address: Ipv4Addr = input.parse().ok()?;
        let bits = match address.octets()[0] {
            1..=126 => 8,
            128..=191 => 16,
            192..=223 => 24,
            _ => return None,
        };
        return Network::containing(address, bits);
    }
    let (address, prefix) = input.split_once('/')?;
    let address: Ipv4Addr = address.parse().ok()?;
    if !(netlab_topology::HostIpv4::valid_address(address) || address.is_unspecified()) {
        return None;
    }
    Network::new(address, prefix.parse().ok()?)
}

impl Draft {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        self.show_panel(ui, workspace, node, locale, false);
    }
    pub(super) fn show_expanded(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        self.show_panel(ui, workspace, node, locale, true);
    }
    fn show_panel(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
        expanded: bool,
    ) {
        let tr = |en, ru| if locale == Locale::Ru { ru } else { en };
        if self.node != Some(node) {
            *self = Self {
                node: Some(node),
                ..Self::default()
            };
        }
        ui.push_id(("rip", node.get()), |ui| {
            egui::CollapsingHeader::new("RIP")
                .default_open(expanded)
                .show(ui, |ui| {
                    let current = workspace.topology.rip_config(node, false).cloned();
                    let mut enabled = current.is_some();
                    let enabled_changed = ui
                        .checkbox(&mut enabled, tr("Enable RIP", "Включить RIP"))
                        .changed();
                    if !enabled {
                        if enabled_changed {
                            let previous = workspace.topology.clone();
                            if workspace
                                .topology
                                .cli_set_running_rip_config(node, None)
                                .is_ok()
                            {
                                workspace.record_if_changed(previous);
                            }
                        }
                        return;
                    }
                    let current = current.unwrap_or_default();
                    let mut networks = current.networks().to_vec();
                    let mut passive = current.passive_ports().to_vec();
                    let mut changed = enabled_changed;
                    let mut version = current.version();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr("Version", "Версия"));
                        changed |= ui
                            .selectable_value(&mut version, Version::V1, "RIPv1")
                            .changed();
                        changed |= ui
                            .selectable_value(&mut version, Version::V2, "RIPv2")
                            .changed();
                    });
                    ui.weak(match version {
                        Version::V1 => tr(
                            "RIPv1 · classful summaries",
                            "RIPv1 · классовые сводные маршруты",
                        ),
                        Version::V2 => tr(
                            "RIPv2 · classless updates · automatic summary off",
                            "RIPv2 · бесклассовые обновления · без автосуммаризации",
                        ),
                    });
                    ui.label(tr(
                        "Advertised networks (address or CIDR)",
                        "Объявляемые сети (адрес или CIDR)",
                    ));
                    let mut remove = None;
                    for &network in &networks {
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(format!("{}/{}", network.address(), network.prefix()));
                            if ui.small_button(tr("Remove", "Удалить")).clicked() {
                                remove = Some(network);
                            }
                        });
                    }
                    if let Some(network) = remove {
                        networks.retain(|&row| row != network);
                        changed = true;
                    }
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.input)
                                .desired_width(140.0)
                                .char_limit(18)
                                .hint_text("192.0.2.0/24"),
                        )
                        .changed()
                    {
                        self.invalid = false;
                    }
                    if ui
                        .small_button(tr("Add network", "Добавить сеть"))
                        .clicked()
                    {
                        if let Some(network) = parse_selector(&self.input) {
                            if !networks.contains(&network) {
                                networks.push(network);
                                changed = true;
                            }
                            self.input.clear();
                        } else {
                            self.invalid = true;
                        }
                    }
                    if ui
                        .small_button(tr(
                            "Add my interface networks",
                            "Добавить сети моих интерфейсов",
                        ))
                        .clicked()
                    {
                        for (port, _) in workspace
                            .topology
                            .node(node)
                            .into_iter()
                            .flat_map(|n| n.ports().iter())
                        {
                            if let Some(network) = workspace
                                .topology
                                .interface_ipv4(Endpoint { node, port }, false)
                                .and_then(|ip| Network::containing(ip.address(), ip.prefix()))
                                && !networks.contains(&network)
                            {
                                networks.push(network);
                                changed = true;
                            }
                        }
                    }
                    ui.label(tr(
                        "Passive Ethernet interfaces",
                        "Пассивные порты Ethernet",
                    ));
                    let ports = workspace
                        .topology
                        .node(node)
                        .into_iter()
                        .flat_map(|device| device.ports().iter());
                    for (port, descriptor) in ports {
                        if descriptor.medium != netlab_topology::Medium::Copper {
                            continue;
                        }
                        let mut is_passive = current.is_passive(port);
                        if ui.checkbox(&mut is_passive, descriptor.name).changed() {
                            passive.retain(|&other| other != port);
                            if is_passive {
                                passive.push(port);
                            }
                            changed = true;
                        }
                    }
                    if changed {
                        self.invalid =
                            Config::with_version(version, networks, passive).is_none_or(|config| {
                                let previous = workspace.topology.clone();
                                if workspace
                                    .topology
                                    .cli_set_running_rip_config(node, Some(config))
                                    .is_err()
                                {
                                    return true;
                                }
                                workspace.record_if_changed(previous);
                                self.budget_stop = false;
                                self.show_updates = false;
                                false
                            });
                    }
                    if self.invalid {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            tr(
                                "Enter a canonical IPv4 network and prefix, up to 64 networks.",
                                "Введите адрес сети IPv4 и префикс. Не больше 64 сетей.",
                            ),
                        );
                    }
                    ui.separator();
                    ui.label(tr("Virtual RIP clock", "Виртуальное время RIP"));
                    if ui.checkbox(&mut workspace.rip_clock.enabled, tr("Automatic RIP (realtime)", "Автоматический RIP (реальное время)")).changed() {
                        workspace.rip_clock.next = None;
                        workspace.rip_clock.stopped = false;
                        ui.ctx().request_repaint();
                    }
                    ui.weak(tr("Pause to advance virtual time manually. Nothing is sent to the real network.", "Отключите автоматический режим для ручного времени. Реальная сеть не используется."));
                    if workspace.rip_clock.stopped || workspace.topology.nodes().count() > 64 {
                        ui.weak(tr("Automatic clock stopped for the event/size limit. Manual controls remain available.", "Автоматическое время остановлено из-за лимита событий/размера. Ручное управление доступно."));
                    }
                    ui.horizontal_wrapped(|ui| {
                        for (seconds, label) in
                            [(1, tr("+1 s", "+1 с")), (30, tr("+30 s", "+30 с"))]
                        {
                            if ui.button(label).clicked() {
                                if workspace.rip.is_none() {
                                    workspace.rip = rip::Session::new(&workspace.topology).ok();
                                }
                                self.budget_stop = workspace.rip.as_mut().is_none_or(|runtime| {
                                    let target = Tick(
                                        runtime.time().0.saturating_add(seconds * TICKS_PER_SEC),
                                    );
                                    runtime.advance(target).is_err()
                                });
                            }
                        }
                        if ui.small_button(tr("Reset RIP", "Сбросить RIP")).clicked() {
                            workspace.rip = None;
                            workspace.service_versions.rip_reset = workspace.service_versions.rip_reset.wrapping_add(1);
                            workspace.remote_console = Default::default();
                            workspace.rip_clock.enabled = false;
                            workspace.rip_clock.next = None;
                            self.budget_stop = false;
                        }
                    });
                    if self.budget_stop {
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            tr(
                                "Event limit reached. Advance again to continue.",
                                "Достигнут лимит событий. Продвиньте время ещё раз.",
                            ),
                        );
                    }
                    if let Some(runtime) = &workspace.rip {
                        ui.monospace(format!(
                            "t = {:.2} {}",
                            runtime.time().0 as f64 / TICKS_PER_SEC as f64,
                            tr("s", "с")
                        ));
                        ui.label(tr("Learned routes", "Выученные маршруты"));
                        egui::ScrollArea::vertical()
                            .id_salt("rip-learned")
                            .max_height(180.0)
                            .show(ui, |ui| {
                                let mut count = 0;
                                for (network, route) in runtime.routes(node) {
                                    count += 1;
                                    let interface = netlab_device_cli::device_interface_name(
                                        &workspace.topology,
                                        node,
                                        route.learned_from.via.port,
                                    )
                                    .unwrap_or_default();
                                    let state = if route.metric == rip::UNREACHABLE {
                                        tr(" · withdrawn", " · отозван")
                                    } else {
                                        ""
                                    };
                                    ui.label(format!(
                                        "R {}/{} -> {} [120/{}]{state}",
                                        network.address(),
                                        network.prefix(),
                                        route.next_hop,
                                        route.metric
                                    ));
                                    ui.weak(interface);
                                }
                                if count == 0 {
                                    ui.weak(tr(
                                        "No learned routes yet.",
                                        "Пока нет выученных маршрутов.",
                                    ));
                                }
                            });
                        ui.checkbox(
                            &mut self.show_updates,
                            tr("Show RIP updates", "Показать обновления RIP"),
                        );
                        if self.show_updates {
                            egui::ScrollArea::vertical()
                                .id_salt("rip-packets")
                                .max_height(160.0)
                                .show(ui, |ui| {
                                    for (time, from, to) in runtime
                                        .trace()
                                        .iter()
                                        .rev()
                                        .filter_map(|row| match row.action {
                                            Action::Sent {
                                                from,
                                                to,
                                                protocol: Protocol::Udp { destination, .. },
                                                headers,
                                            } if destination.get() == rip::PORT
                                                && matches!(
                                                    headers.addresses().1,
                                                    rip::GROUP | Ipv4Addr::BROADCAST
                                                )
                                                && (from.node == node || to.node == node) =>
                                            {
                                                Some((row.time, from, to))
                                            }
                                            _ => None,
                                        })
                                        .take(24)
                                    {
                                        ui.monospace(format!(
                                            "{} t  {} -> {} UDP/520",
                                            time.0,
                                            device_port(from),
                                            device_port(to)
                                        ));
                                    }
                                });
                        }
                    } else {
                        ui.weak(tr(
                            "RIP clock has not started.",
                            "Виртуальное время RIP ещё не запущено.",
                        ));
                    }
                });
        });
    }
}

fn device_port(end: Endpoint) -> String {
    format!("#{}:{}", end.node.get(), end.port)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_clock_converges_without_opening_router_panel_and_can_pause() {
        use crate::{Change, Kind};
        use netlab_topology::HostIpv4;
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let (r1, r2, pc1, pc2) = (
            add(Kind::Router),
            add(Kind::Router),
            add(Kind::Pc),
            add(Kind::Pc),
        );
        let end = |node, port| Endpoint { node, port };
        for (a, b) in [
            (end(r1, 0), end(pc1, 0)),
            (end(r2, 0), end(pc2, 0)),
            (end(r1, 1), end(r2, 1)),
        ] {
            assert!(ws.change(Change::Connect { a, b, cable: None }));
        }
        for (node, port, addr, bits) in [
            (r1, 0, "10.0.1.1", 24),
            (r2, 0, "10.0.2.1", 24),
            (r1, 1, "10.0.3.1", 30),
            (r2, 1, "10.0.3.2", 30),
        ] {
            ws.topology
                .set_running_interface_ipv4(
                    end(node, port),
                    Some(HostIpv4::new(addr.parse().unwrap(), bits).unwrap()),
                )
                .unwrap();
        }
        for node in [r1, r2] {
            ws.topology
                .set_running_rip_config(
                    node,
                    Config::new(
                        vec![Network::new(Ipv4Addr::UNSPECIFIED, 0).unwrap()],
                        vec![0],
                    ),
                )
                .unwrap();
        }
        let start = Instant::now();
        for sec in 0..=3 {
            assert!(ws.poll_rip_clock(start + Duration::from_secs(sec)));
        }
        let runtime = ws.rip.as_ref().unwrap();
        let expected = Network::new("10.0.2.0".parse().unwrap(), 24).unwrap();
        assert!(
            runtime
                .routes(r1)
                .any(|(network, route)| network == expected && route.metric < rip::UNREACHABLE)
        );
        let at = runtime.time();
        ws.rip_clock.enabled = false;
        assert!(!ws.poll_rip_clock(start + Duration::from_secs(10)));
        assert_eq!(ws.rip.as_ref().unwrap().time(), at);
    }

    #[test]
    fn selector_accepts_networks_not_host_bits_or_multicast() {
        assert!(parse_selector("192.0.2.0/26").is_some());
        assert_eq!(parse_selector("10.0.0.0").unwrap().prefix(), 8);
        assert!(parse_selector("192.0.2.1/26").is_none());
        assert!(parse_selector("224.0.0.0/4").is_none());
    }
}
