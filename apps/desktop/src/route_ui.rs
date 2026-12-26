use crate::{Locale, NodeId, Workspace, egui};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::routing::{Network, Static, resolve_next_hop};

#[derive(Default)]
pub(super) struct Draft {
    node: Option<NodeId>,
    network: String,
    gateway: String,
    mask: String,
    invalid: bool,
}

fn parse(network: &str, gateway: &str) -> Option<Static> {
    let (address, prefix) = network.trim().split_once('/')?;
    Some(Static {
        destination: Network::new(address.parse().ok()?, prefix.parse().ok()?)?,
        next_hop: gateway.trim().parse().ok()?,
    })
}

fn parse_fields(network: &str, mask: &str, gateway: &str) -> Option<Static> {
    if mask.trim().is_empty() {
        return parse(network, gateway);
    }
    let address = network.trim().parse().ok()?;
    Some(Static {
        destination: Network::new(address, crate::router_config_ui::parse_mask(mask)?)?,
        next_hop: gateway.trim().parse().ok()?,
    })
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
        let topology = &workspace.topology;
        let mut table = topology
            .static_routes(node, false)
            .cloned()
            .unwrap_or_default();
        let links = topology.active_routed_links(node);
        let mut changed = false;
        ui.push_id(("routes", node.get()), |ui| {
            egui::CollapsingHeader::new(tr("IPv4 routes", "Маршруты IPv4"))
                .default_open(expanded)
                .show(ui, |ui| {
                    ui.weak(tr(
                        "C: connected · S: static",
                        "C: подключённый · S: статический",
                    ));
                    for &(_, addr) in &links {
                        if let Some(network) = Network::containing(addr.address(), addr.prefix()) {
                            ui.label(format!("C  {}/{}", network.address(), network.prefix()));
                        }
                    }
                    let mut remove = None;
                    egui::ScrollArea::vertical()
                        .max_height(190.0)
                        .show(ui, |ui| {
                            for route in table.iter() {
                                let net = route.destination;
                                ui.push_id((net.address(), net.prefix()), |ui| {
                                    let reachable =
                                        resolve_next_hop(&links, route.next_hop).is_some();
                                    ui.label(format!(
                                        "S{} {}/{} -> {}",
                                        if reachable { "" } else { "!" },
                                        net.address(),
                                        net.prefix(),
                                        route.next_hop
                                    ));
                                    ui.horizontal_wrapped(|ui| {
                                        if !reachable {
                                            ui.weak(tr("Unresolved", "Шлюз недоступен"));
                                        }
                                        if ui.small_button(tr("Remove", "Удалить")).clicked()
                                        {
                                            remove = Some(net);
                                        }
                                    });
                                });
                            }
                        });
                    if let Some(network) = remove {
                        changed |= table.remove(network);
                    }
                    ui.label(tr(
                        "Destination network (or CIDR)",
                        "Сеть назначения (или CIDR)",
                    ));
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.network)
                                .desired_width(145.0)
                                .char_limit(18)
                                .hint_text("192.168.2.0"),
                        )
                        .changed()
                    {
                        self.invalid = false;
                    }
                    ui.label(tr(
                        "Subnet mask / prefix (empty if CIDR)",
                        "Маска / префикс (пусто для CIDR)",
                    ));
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.mask)
                                .desired_width(145.0)
                                .char_limit(15)
                                .hint_text("255.255.255.0"),
                        )
                        .changed()
                    {
                        self.invalid = false;
                    }
                    ui.label(tr("Next hop IPv4", "IPv4 следующего узла"));
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.gateway)
                                .desired_width(145.0)
                                .char_limit(15)
                                .hint_text("10.0.0.2"),
                        )
                        .changed()
                    {
                        self.invalid = false;
                    }
                    if ui
                        .button(tr("Add or update route", "Добавить или обновить маршрут"))
                        .clicked()
                    {
                        if parse_fields(&self.network, &self.mask, &self.gateway)
                            .is_some_and(|route| table.put(route).is_ok())
                        {
                            changed = true;
                            self.network.clear();
                            self.mask.clear();
                            self.gateway.clear();
                            self.invalid = false;
                        } else {
                            self.invalid = true;
                        }
                    }
                    if self.invalid {
                        ui.colored_label(
                        ui.visuals().error_fg_color,
                        tr(
                            "Check the network and gateway, or remove a route to free space.",
                            "Проверьте сеть и шлюз или удалите маршрут, чтобы освободить место.",
                        ),
                    );
                    }
                });
        });
        if changed {
            let previous = workspace.topology.clone();
            if workspace
                .gui_console()
                .cli_set_running_static_routes(node, table)
                .is_ok()
            {
                workspace.record_if_changed(previous);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editor_accepts_default_but_rejects_noncanonical_cidr() {
        assert!(parse("0.0.0.0/0", "10.0.0.2").is_some());
        assert!(parse_fields("192.168.2.0", "255.255.255.0", "10.0.0.2").is_some());
        assert!(parse_fields("192.168.2.0", "255.0.255.0", "10.0.0.2").is_none());
        assert!(parse("192.168.2.1/24", "10.0.0.2").is_none());
        assert!(parse("192.168.2.0/24", "gateway.example").is_none());
    }
}
