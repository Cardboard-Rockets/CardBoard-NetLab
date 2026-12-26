use crate::{Locale, NodeId, Workspace, egui, pc};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::{
    Endpoint, PortDescriptor,
    ipv6::{self, AdvertisedPrefix, ConfiguredRoute, Discovery, Interface, Network, RouteTable},
};

#[derive(Default)]
pub(super) struct Draft {
    node: Option<NodeId>,
    port: Option<u16>,
    model: Option<Interface>,
    address: String,
    local: String,
    address_error: bool,
    advertisement: AdvertisementDraft,
    destination: String,
    next_hop: String,
    scope: Option<u16>,
    route_error: bool,
}

type Ports = [(u16, &'static PortDescriptor)];

impl Draft {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| translated(locale, en, ru);
        if self.node != Some(node) {
            *self = Self {
                node: Some(node),
                ..Self::default()
            };
        }
        let topology = &workspace.topology;
        let ports: Vec<_> = topology
            .node(node)
            .into_iter()
            .flat_map(|device| device.ports().iter())
            .filter(|(port, _)| topology.permits_interface_ipv6(Endpoint { node, port: *port }))
            .collect();
        ui.push_id(("router-ipv6", node.get()), |ui| {
            ui.collapsing(tr("IPv6 configuration", "Настройка IPv6"), |ui| {
                if ports.is_empty() {
                    ui.weak(tr(
                        "No IPv6 Ethernet port is available.",
                        "Нет Ethernet-портов для IPv6.",
                    ));
                    return;
                }
                ui.label(tr("Interface", "Интерфейс"));
                self.interface(ui, workspace, node, locale, &ports);
                ui.separator();
                self.routes(ui, workspace, node, locale, &ports);
                ui.separator();
                workspace
                    .ripng
                    .show(ui, &workspace.topology, workspace.revision, node, locale);
            });
        });
    }

    fn load_interface(&mut self, port: u16, model: Option<Interface>) {
        self.port = Some(port);
        self.model = model;
        self.address = pc::format_ipv6(model.and_then(Interface::unicast));
        self.local = pc::format_ipv6(model.and_then(Interface::link_local));
        self.address_error = false;
    }

    fn interface(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
        ports: &Ports,
    ) {
        let tr = |en, ru| translated(locale, en, ru);
        let mut port = self
            .port
            .filter(|id| ports.iter().any(|(p, _)| p == id))
            .unwrap_or(ports[0].0);
        egui::ComboBox::from_id_salt("interface-port")
            .selected_text(port_name(ports, port).unwrap_or(""))
            .show_ui(ui, |ui| {
                for (id, descriptor) in ports {
                    ui.selectable_value(&mut port, *id, descriptor.name);
                }
            });
        let at = Endpoint { node, port };
        let current = workspace.topology.interface_ipv6(at, false);
        if self.port != Some(port) || self.model != current {
            self.load_interface(port, current);
        }
        if let Some(state) = workspace.topology.link_state(at) {
            ui.weak(locale.get(crate::link_state_label(state)));
        }
        ui.label(tr("Unicast address / prefix", "Unicast-адрес / префикс"));
        let changed = edit(ui, &mut self.address, "2001:db8:1::1/64", 49);
        let address = pc::parse_ipv6_field(&self.address, false);
        if address.is_err() {
            error(
                ui,
                tr(
                    "Enter a unicast IPv6 address with prefix, or leave this blank.",
                    "Введите unicast-адрес IPv6 с префиксом или оставьте поле пустым.",
                ),
            );
        }
        ui.label(tr(
            "Link-local address / prefix",
            "Локальный адрес канала / префикс",
        ));
        let local_changed = edit(ui, &mut self.local, "fe80::1/64", 49);
        let local = pc::parse_ipv6_field(&self.local, true);
        if local.is_err() {
            error(
                ui,
                tr(
                    "Enter an address in fe80::/64 with /64, or leave this blank.",
                    "Введите адрес из fe80::/64 с префиксом /64 или оставьте поле пустым.",
                ),
            );
        }
        if changed || local_changed {
            self.address_error = false;
        }
        let candidate = address
            .ok()
            .zip(local.ok())
            .map(|(global, local)| Interface::new(global, local));
        let dirty = self.address != pc::format_ipv6(current.and_then(Interface::unicast))
            || self.local != pc::format_ipv6(current.and_then(Interface::link_local));
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    dirty && candidate.is_some(),
                    egui::Button::new(tr("Apply addresses", "Применить адреса")),
                )
                .clicked()
                && let Some(candidate) = candidate
            {
                self.address_error = !apply_interface(workspace, at, candidate);
                if !self.address_error {
                    self.load_interface(port, candidate);
                }
            }
            if ui
                .add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод")))
                .clicked()
            {
                self.load_interface(port, current);
            }
        });
        if self.address_error {
            error(
                ui,
                tr(
                    "The addresses conflict with this router's configuration.",
                    "Адреса конфликтуют с настройками этого маршрутизатора.",
                ),
            );
        }
        self.advertisement.show(ui, workspace, at, locale);
        ui.separator();
        crate::ripng_ui::show_mode(ui, workspace, at, locale);
    }

    fn routes(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
        ports: &Ports,
    ) {
        let tr = |en, ru| translated(locale, en, ru);
        ui.label(tr("IPv6 routes", "Маршруты IPv6"));
        let mut table = workspace
            .topology
            .ipv6_routes(node, false)
            .cloned()
            .unwrap_or_default();
        let links = workspace.topology.active_ipv6_addresses(node);
        let mut delete = None;
        egui::ScrollArea::vertical()
            .id_salt("route-list")
            .max_height(160.0)
            .show(ui, |ui| {
                if links.is_empty() && table.is_empty() {
                    ui.weak(tr("No routes yet.", "Пока нет маршрутов."));
                }
                for (at, address) in &links {
                    ui.label(format!(
                        "C  {}  ·  {}",
                        format_network(address.network()),
                        port_name(ports, at.port).unwrap_or("")
                    ));
                }
                for route in table.routes() {
                    let scoped = route.scoped(node);
                    let connected = ipv6::select(route.next_hop, scoped.interface, &links, &[]);
                    let scope_name = route.port.and_then(|id| port_name(ports, id));
                    ui.push_id(
                        (route.destination.address(), route.destination.prefix()),
                        |ui| {
                            let suffix =
                                scope_name.map_or(String::new(), |name| format!("  ·  {name}"));
                            ui.label(format!(
                                "S  {} → {}{suffix}",
                                format_network(route.destination),
                                route.next_hop
                            ));
                            ui.horizontal_wrapped(|ui| {
                                if connected.is_none() {
                                    ui.weak(tr(
                                        "Next hop unavailable",
                                        "Следующий узел недоступен",
                                    ));
                                }
                                if ui.small_button(tr("Remove", "Удалить")).clicked() {
                                    delete = Some(route.destination);
                                }
                            });
                        },
                    );
                }
            });
        if let Some(network) = delete {
            table.remove(network);
            self.route_error = !save_table(workspace, node, table.clone());
        }
        if self.scope.is_some_and(|id| port_name(ports, id).is_none()) {
            self.scope = None;
        }
        ui.label(tr(
            "Destination network / prefix",
            "Сеть назначения / префикс",
        ));
        let changed = edit(ui, &mut self.destination, "2001:db8:2::/64", 49);
        let network = parse_network(&self.destination);
        if !self.destination.is_empty() && network.is_none() {
            error(
                ui,
                tr(
                    "Enter a canonical IPv6 prefix, with host bits set to zero.",
                    "Введите канонический префикс IPv6: биты узла должны быть нулевыми.",
                ),
            );
        }
        ui.label(tr("IPv6 next hop", "IPv6 следующего узла"));
        let next_changed = edit(ui, &mut self.next_hop, "fe80::2", 45);
        let next = pc::parse_gateway_ipv6(&self.next_hop, 0)
            .ok()
            .flatten()
            .map(|gateway| gateway.next_hop);
        if !self.next_hop.is_empty() && next.is_none() {
            error(
                ui,
                tr(
                    "Enter a unicast IPv6 address without a prefix.",
                    "Введите unicast-адрес IPv6 без префикса.",
                ),
            );
        }
        ui.label(tr("Outgoing interface", "Исходящий интерфейс"));
        let old_scope = self.scope;
        egui::ComboBox::from_id_salt("route-scope")
            .selected_text(
                self.scope
                    .and_then(|id| port_name(ports, id))
                    .unwrap_or(tr("Automatic", "Автоматически")),
            )
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.scope, None, tr("Automatic", "Автоматически"));
                for (id, descriptor) in ports {
                    ui.selectable_value(&mut self.scope, Some(*id), descriptor.name);
                }
            });
        let needs_scope = self.scope.is_none() && next.is_some_and(|ip| ip.is_unicast_link_local());
        if needs_scope {
            error(
                ui,
                tr(
                    "Choose an interface for a link-local next hop.",
                    "Для локального адреса следующего узла выберите интерфейс.",
                ),
            );
        }
        if changed || next_changed || self.scope != old_scope {
            self.route_error = false;
        }
        let route = network
            .zip(next)
            .filter(|_| !needs_scope)
            .map(|(destination, next_hop)| ConfiguredRoute {
                destination,
                next_hop,
                port: self.scope,
            });
        let exists = network
            .is_some_and(|destination| table.routes().iter().any(|r| r.destination == destination));
        let label = if exists {
            tr("Replace route", "Заменить маршрут")
        } else {
            tr("Add route", "Добавить маршрут")
        };
        if ui
            .add_enabled(route.is_some(), egui::Button::new(label))
            .clicked()
            && let Some(route) = route
        {
            self.route_error = table.put(route).is_err() || !save_table(workspace, node, table);
            if !self.route_error {
                self.destination.clear();
                self.next_hop.clear();
                self.scope = None;
            }
        }
        if self.route_error {
            error(
                ui,
                tr(
                    "The IPv6 route table did not accept the change.",
                    "Не удалось изменить таблицу маршрутов IPv6.",
                ),
            );
        }
    }
}

struct AdvertisementDraft {
    endpoint: Option<Endpoint>,
    saved: Option<Discovery>,
    enabled: bool,
    lifetime: u16,
    advertise_prefix: bool,
    network: String,
    on_link: bool,
    automatic: bool,
    valid: u32,
    preferred: u32,
    rejected: bool,
}

impl Default for AdvertisementDraft {
    fn default() -> Self {
        Self {
            endpoint: None,
            saved: None,
            enabled: false,
            lifetime: 1800,
            advertise_prefix: false,
            network: String::new(),
            on_link: true,
            automatic: true,
            valid: 86_400,
            preferred: 14_400,
            rejected: false,
        }
    }
}

impl AdvertisementDraft {
    fn load(&mut self, at: Endpoint, saved: Option<Discovery>) {
        *self = Self {
            endpoint: Some(at),
            saved,
            ..Self::default()
        };
        if let Some(Discovery::Advertise {
            router_lifetime_seconds,
            prefix,
        }) = saved
        {
            self.enabled = true;
            self.lifetime = router_lifetime_seconds;
            if let Some(prefix) = prefix {
                self.advertise_prefix = true;
                self.network = format_network(prefix.network);
                self.on_link = prefix.on_link;
                self.automatic = prefix.autonomous;
                self.valid = prefix.valid_seconds;
                self.preferred = prefix.preferred_seconds;
            }
        }
    }

    fn candidate(&self) -> Result<Option<Discovery>, ()> {
        if !self.enabled {
            return Ok(None);
        }
        let prefix = if self.advertise_prefix {
            Some(AdvertisedPrefix {
                network: parse_network(&self.network).ok_or(())?,
                on_link: self.on_link,
                autonomous: self.automatic,
                valid_seconds: self.valid,
                preferred_seconds: self.preferred,
            })
        } else {
            None
        };
        let value = Discovery::Advertise {
            router_lifetime_seconds: self.lifetime,
            prefix,
        };
        value.is_valid().then_some(Some(value)).ok_or(())
    }

    fn show(&mut self, ui: &mut egui::Ui, workspace: &mut Workspace, at: Endpoint, locale: Locale) {
        let tr = |en, ru| translated(locale, en, ru);
        let saved = workspace.topology.ipv6_discovery(at, false);
        if self.endpoint != Some(at) || self.saved != saved {
            self.load(at, saved);
        }
        ui.push_id(("ipv6-advertisement", at.port), |ui| {
            ui.collapsing(tr("Router advertisements", "Объявления маршрутизатора"), |ui| {
                ui.checkbox(&mut self.enabled, tr("Send advertisements", "Отправлять объявления"));
                if self.enabled {
                    ui.label(tr("Default router lifetime (seconds)", "Срок действия шлюза (секунды)"));
                    ui.add(egui::DragValue::new(&mut self.lifetime).range(0..=9000));
                    ui.weak(tr("0 does not announce a default gateway.", "0: не объявлять шлюз по умолчанию."));
                    ui.checkbox(&mut self.advertise_prefix, tr("Include a prefix", "Объявлять префикс"));
                    if self.advertise_prefix {
                        ui.label(tr("Network /64", "Сеть /64"));
                        edit(ui, &mut self.network, "2001:db8:1::/64", 49);
                        ui.checkbox(&mut self.on_link, tr("On-link prefix (L)", "Префикс в локальном канале (L)"));
                        ui.checkbox(&mut self.automatic, tr("Automatic address (A)", "Автоматический адрес (A)"));
                        ui.label(tr("Valid lifetime (seconds)", "Срок действия (секунды)"));
                        ui.add(egui::DragValue::new(&mut self.valid));
                        ui.label(tr("Preferred lifetime (seconds)", "Предпочтительный срок (секунды)"));
                        ui.add(egui::DragValue::new(&mut self.preferred));
                    }
                    if workspace.topology.interface_ipv6(at, false).and_then(Interface::link_local).is_none() {
                        ui.weak(tr("Set a link-local address on this port before it can advertise.", "Чтобы порт мог отправлять объявления, задайте ему локальный адрес канала."));
                    }
                }
                let candidate = self.candidate();
                if candidate.is_err() {
                    error(ui, tr("Enter a canonical unicast /64 (not link-local), and keep preferred lifetime at or below valid lifetime.", "Введите канонический unicast-префикс /64 (не link-local). Предпочтительный срок не должен превышать срок действия."));
                }
                let dirty = candidate != Ok(saved);
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(dirty && candidate.is_ok(), egui::Button::new(tr("Apply announcements", "Применить объявления"))).clicked()
                        && let Ok(value) = candidate
                    {
                        self.rejected = !apply_advertisement(workspace, at, value);
                        if !self.rejected {
                            self.load(at, value);
                        }
                    }
                    if ui.add_enabled(dirty, egui::Button::new(tr("Discard", "Отменить ввод"))).clicked() {
                        self.load(at, saved);
                    }
                });
                if self.rejected {
                    error(ui, tr("This port did not accept the setting.", "Не удалось изменить настройку порта."));
                }
            });
        });
    }
}

fn apply_advertisement(workspace: &mut Workspace, at: Endpoint, value: Option<Discovery>) -> bool {
    let previous = workspace.topology.clone();
    if workspace
        .gui_console()
        .cli_set_running_ipv6_discovery(at, value)
        .is_err()
    {
        return false;
    }
    workspace.record_if_changed(previous);
    true
}

fn translated<'a>(locale: Locale, en: &'a str, ru: &'a str) -> &'a str {
    if locale == Locale::Ru { ru } else { en }
}

fn edit(ui: &mut egui::Ui, field: &mut String, hint: &str, max: usize) -> bool {
    ui.add(
        egui::TextEdit::singleline(field)
            .hint_text(hint)
            .desired_width(160.0)
            .char_limit(max),
    )
    .changed()
}

fn error(ui: &mut egui::Ui, label: &str) {
    ui.colored_label(ui.visuals().error_fg_color, label);
}

fn port_name(ports: &Ports, id: u16) -> Option<&'static str> {
    ports
        .iter()
        .find_map(|(port, descriptor)| (*port == id).then_some(descriptor.name))
}

fn format_network(network: Network) -> String {
    format!("{}/{}", network.address(), network.prefix())
}

fn parse_network(value: &str) -> Option<Network> {
    let (address, prefix) = value.trim().split_once('/')?;
    Network::new(address.parse().ok()?, prefix.parse().ok()?)
}

fn apply_interface(workspace: &mut Workspace, at: Endpoint, config: Option<Interface>) -> bool {
    let previous = workspace.topology.clone();
    if workspace
        .gui_console()
        .cli_set_running_interface_ipv6(at, config)
        .is_err()
    {
        return false;
    }
    workspace.record_if_changed(previous);
    true
}

fn save_table(workspace: &mut Workspace, node: NodeId, table: RouteTable) -> bool {
    let previous = workspace.topology.clone();
    if workspace
        .gui_console()
        .cli_set_running_ipv6_routes(node, table)
        .is_err()
    {
        return false;
    }
    workspace.record_if_changed(previous);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    #[test]
    fn router_advertisement_draft_validates_and_round_trips_by_port() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        let second = Endpoint { node, port: 1 };
        let mut draft = AdvertisementDraft::default();
        assert_eq!(draft.candidate(), Ok(None));
        draft.enabled = true;
        draft.advertise_prefix = true;
        draft.network = "2001:db8:1::1/64".to_owned();
        assert!(draft.candidate().is_err());
        draft.network = "fe80::/64".to_owned();
        assert!(draft.candidate().is_err());
        draft.network = "2001:db8:1::/64".to_owned();
        draft.valid = 30;
        assert!(draft.candidate().is_err());
        draft.preferred = 25;
        draft.lifetime = 0;
        draft.on_link = false;
        let config = draft.candidate().unwrap();
        let marker = ws.undo.len();
        assert!(apply_advertisement(&mut ws, at, config));
        assert_eq!(ws.undo.len(), marker + 1);
        assert!(ws.topology.ipv6_discovery(at, true).is_none());
        assert!(ws.topology.ipv6_discovery(second, false).is_none());
        assert!(ws.history(false));
        assert!(ws.topology.ipv6_discovery(at, false).is_none());
        assert!(ws.history(true));
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let restored = netlab_project_format::read_from(archive).unwrap().project;
        draft.load(at, restored.ipv6_discovery(at, false));
        assert_eq!(draft.candidate(), Ok(config));
        draft.load(second, restored.ipv6_discovery(second, false));
        assert_eq!(draft.candidate(), Ok(None));
    }

    #[test]
    fn router_interface_and_static_route_edits_are_separate_and_undoable() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Router));
        let node = ws.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        let second = Endpoint { node, port: 1 };
        let console = ws
            .topology
            .node(node)
            .unwrap()
            .ports()
            .iter()
            .find(|(_, d)| d.medium == netlab_topology::Medium::Console)
            .unwrap()
            .0;
        let address = Interface::new(
            pc::parse_ipv6_field("2001:db8:1::1/64", false).unwrap(),
            pc::parse_ipv6_field("fe80::1/64", true).unwrap(),
        );
        assert!(apply_interface(&mut ws, at, address));
        let first = ws.topology.clone();
        let marker = ws.undo.len();
        assert!(!apply_interface(&mut ws, second, address));
        assert!(!apply_interface(
            &mut ws,
            Endpoint {
                node,
                port: console
            },
            address
        ));
        assert_eq!(ws.topology, first);
        assert_eq!(ws.undo.len(), marker);
        assert!(parse_network("2001:db8:2::1/64").is_none());
        let mut table = RouteTable::default();
        let mut route = ConfiguredRoute {
            destination: parse_network("2001:db8:2::/64").unwrap(),
            next_hop: "fe80::2".parse().unwrap(),
            port: None,
        };
        assert!(table.put(route).is_err());
        route.port = Some(console);
        table.put(route).unwrap();
        assert!(!save_table(&mut ws, node, table.clone()));
        route.port = Some(at.port);
        table.put(route).unwrap();
        assert!(save_table(&mut ws, node, table));
        assert_eq!(
            ws.topology.ipv6_routes(node, false).unwrap().routes(),
            &[route]
        );
        assert!(ws.topology.ipv6_routes(node, true).is_none());
        assert_eq!(ws.undo.len(), marker + 1);
        assert!(ws.history(false));
        assert_eq!(ws.topology, first);
        assert!(ws.history(true));
        let archive =
            netlab_project_format::write_to(std::io::Cursor::new(Vec::new()), &ws.topology)
                .unwrap();
        let restored = netlab_project_format::read_from(archive).unwrap().project;
        assert_eq!(restored.interface_ipv6(at, false), address);
        assert_eq!(
            restored.ipv6_routes(node, false).unwrap().routes(),
            &[route]
        );
        assert!(restored.ipv6_routes(node, true).is_none());
    }
}
