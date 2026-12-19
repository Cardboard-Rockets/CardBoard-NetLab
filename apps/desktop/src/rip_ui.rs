use crate::{Endpoint, Locale, NodeId, Profile, Tick, Workspace, egui};
use netlab_packet_core::{Action, Protocol, rip};
use netlab_topology::{rip::Config, routing::Network};
use std::net::Ipv4Addr;

const TICKS_PER_SEC: u64 = 1_000_000 / netlab_simulation_core::MICROS_PER_TICK;

#[derive(Default)]
pub(super) struct Draft {
    node: Option<NodeId>,
    input: String,
    invalid: bool,
    budget_stop: bool,
    show_updates: bool,
}

fn parse_selector(input: &str) -> Option<Network> {
    let (address, prefix) = input.trim().split_once('/')?;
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
        let tr = |en, ru| if locale == Locale::Ru { ru } else { en };
        if self.node != Some(node) {
            *self = Self {
                node: Some(node),
                ..Self::default()
            };
        }
        ui.push_id(("rip", node.get()), |ui| {
            ui.collapsing("RIPv2", |ui| {
                let current = workspace.topology.rip_config(node, false).cloned();
                let mut enabled = current.is_some();
                let enabled_changed = ui
                    .checkbox(&mut enabled, tr("Enable RIPv2", "Включить RIPv2"))
                    .changed();
                if !enabled {
                    if enabled_changed {
                        let previous = workspace.topology.clone();
                        if workspace
                            .topology
                            .set_running_rip_config(node, None)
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
                ui.weak(tr(
                    "Classless updates · automatic summary off",
                    "Бесклассовые обновления · без автосуммаризации",
                ));
                ui.label(tr("Network selectors (CIDR)", "Выбор сетей (CIDR)"));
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
                ui.label(tr(
                    "Passive Ethernet interfaces",
                    "Пассивные порты Ethernet",
                ));
                for (port, medium) in Profile::Router.ports().iter().enumerate() {
                    if *medium != netlab_topology::Medium::Copper {
                        continue;
                    }
                    let port = port as u16;
                    let mut is_passive = current.is_passive(port);
                    let label = netlab_device_cli::interface_name(Profile::Router, port)
                        .unwrap_or_default();
                    if ui.checkbox(&mut is_passive, label).changed() {
                        passive.retain(|&other| other != port);
                        if is_passive {
                            passive.push(port);
                        }
                        changed = true;
                    }
                }
                if changed {
                    self.invalid = Config::new(networks, passive).is_none_or(|config| {
                        let previous = workspace.topology.clone();
                        if workspace
                            .topology
                            .set_running_rip_config(node, Some(config))
                            .is_err()
                        {
                            return true;
                        }
                        workspace.record_if_changed(previous);
                        self.budget_stop = false;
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
                ui.weak(tr(
                    "Advance time to exchange updates; nothing is sent to the real network.",
                    "Продвиньте время для обмена маршрутами. Реальная сеть не используется.",
                ));
                ui.horizontal_wrapped(|ui| {
                    for (seconds, label) in [(1, tr("+1 s", "+1 с")), (30, tr("+30 s", "+30 с"))]
                    {
                        if ui.button(label).clicked() {
                            if workspace.rip.is_none() {
                                workspace.rip = rip::Session::new(&workspace.topology).ok();
                            }
                            self.budget_stop = workspace.rip.as_mut().is_none_or(|runtime| {
                                let target =
                                    Tick(runtime.time().0.saturating_add(seconds * TICKS_PER_SEC));
                                runtime.advance(target).is_err()
                            });
                        }
                    }
                    if ui.small_button(tr("Reset RIP", "Сбросить RIP")).clicked() {
                        workspace.rip = None;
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
                                let interface = netlab_device_cli::interface_name(
                                    Profile::Router,
                                    route.learned_from.via.port,
                                )
                                .unwrap_or_default();
                                let state = if route.metric == rip::UNREACHABLE {
                                    tr(" · withdrawn", " · отозван")
                                } else {
                                    ""
                                };
                                ui.label(format!(
                                    "R {}/{} → {} [120/{}]{state}",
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
                                            && headers.addresses().1 == rip::GROUP
                                            && (from.node == node || to.node == node) =>
                                        {
                                            Some((row.time, from, to))
                                        }
                                        _ => None,
                                    })
                                    .take(24)
                                {
                                    ui.monospace(format!(
                                        "{} t  {} → {} UDP/520",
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
    fn selector_accepts_networks_not_host_bits_or_multicast() {
        assert!(parse_selector("192.0.2.0/26").is_some());
        assert!(parse_selector("192.0.2.1/26").is_none());
        assert!(parse_selector("224.0.0.0/4").is_none());
    }
}
