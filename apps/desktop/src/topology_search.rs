//! Read-only search over the current workspace, including live DHCP addresses.
use crate::{Locale, NodeId, Workspace, egui, services::label};
use netlab_topology::{Endpoint, Medium, Profile, Project, vlan};
use std::net::IpAddr;

const LIMIT: usize = 40;
const MAX_QUERY: usize = 96;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Hit {
    node: NodeId,
    name: String,
    detail: String,
}

enum Query {
    Text {
        needle: String,
        address: Option<IpAddr>,
    },
    Mac([u8; 6]),
    Vlan(vlan::Id),
}

impl Query {
    fn new(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.chars().count() > MAX_QUERY {
            return None;
        }
        let needle = text.to_lowercase();
        if let Some(value) = needle.strip_prefix("vlan:") {
            let digits = value.trim();
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            return Some(Self::Vlan(vlan::Id::new(digits.parse().ok()?)?));
        }
        if let Some(value) = needle.strip_prefix("mac:") {
            return parse_mac(value.trim()).map(Self::Mac);
        }
        if let Some(mac) = parse_mac(text) {
            return Some(Self::Mac(mac));
        }
        Some(Self::Text {
            needle,
            address: text.parse().ok(),
        })
    }

    fn text(&self, value: &str) -> bool {
        matches!(self, Self::Text { needle, .. } if value.to_lowercase().contains(needle))
    }

    fn ip(&self, ip: impl Into<IpAddr>) -> bool {
        let ip = ip.into();
        matches!(self, Self::Text { address: Some(addr), .. } if *addr == ip)
            || self.text(&ip.to_string())
    }
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let bytes = text.as_bytes();
    let separator = match bytes.len() {
        12 => None,
        17 if matches!(bytes[2], b':' | b'-') => Some(bytes[2]),
        _ => return None,
    };
    let stride = if separator.is_some() { 3 } else { 2 };
    let mut address = [0; 6];
    for (index, octet) in address.iter_mut().enumerate() {
        let start = index * stride;
        let digits = &bytes[start..start + 2];
        if !digits.iter().all(u8::is_ascii_hexdigit)
            || (index != 5 && separator.is_some_and(|s| bytes[start + 2] != s))
        {
            return None;
        }
        *octet = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
    }
    Some(address)
}

fn vlan_detail(project: &Project, node: NodeId, id: vlan::Id) -> Option<String> {
    let number = u16::from(id);
    let device = project.node(node)?;
    if let Some(interface) = project
        .switch_interfaces(node, false)
        .and_then(|cfg| cfg.get(id))
    {
        return Some(format!(
            "VLAN {number} · SVI · {}",
            interface.ipv4.address()
        ));
    }
    if let Some(interface) = project
        .subinterfaces(node, false)
        .and_then(|cfg| cfg.interfaces().iter().find(|entry| entry.id.vlan == id))
    {
        let name = device.port(interface.id.parent)?.name;
        return Some(format!(
            "VLAN {number} · {name}.{number} · {}",
            interface.ipv4.address()
        ));
    }
    if device.profile != Profile::Switch {
        return None;
    }
    let defaults = vlan::SwitchConfig::default();
    let config = project.switch_vlan(node, false).unwrap_or(&defaults);
    let name = config.registry().name(id)?;
    let port = device.ports().iter().find_map(|(index, port)| {
        (port.medium == Medium::Copper && config.egress(index, id).is_some()).then_some(port.name)
    });
    Some(match port {
        Some(port) => format!("VLAN {number} · {name} · {port}"),
        None => format!("VLAN {number} · {name}"),
    })
}

fn results(ws: &Workspace, input: &str) -> (Vec<Hit>, bool) {
    let Some(query) = Query::new(input) else {
        return (Vec::new(), false);
    };
    let project = &ws.topology;
    let mut hits = Vec::new();
    for (node, device) in project.nodes() {
        let detail = if let Query::Mac(mac) = &query {
            netlab_packet_core::virtual_mac_address(node)
                .ok()
                .filter(|value| value == mac)
                .map(|[a, b, c, d, e, f]| {
                    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
                })
        } else if let Query::Vlan(id) = &query {
            vlan_detail(project, node, *id)
        } else if query.text(&device.name) {
            Some(String::new())
        } else if let Some(hostname) = project
            .device_hostname(node, false)
            .filter(|v| query.text(v))
        {
            Some(hostname.to_owned())
        } else if let Some(address) = ws
            .dhcp_address(node)
            .map(|lease| lease.lease.address)
            .or_else(|| project.host_ipv4(node, false).map(|host| host.address()))
            .filter(|&value| query.ip(value))
        {
            Some(address.to_string())
        } else {
            device.ports().iter().find_map(|(port, descriptor)| {
                let end = Endpoint { node, port };
                let ipv4 = project
                    .interface_ipv4(end, false)
                    .map(|config| config.address())
                    .filter(|&value| query.ip(value))
                    .map(|value| value.to_string());
                let address = ipv4.or_else(|| {
                    project
                        .interface_ipv6(end, false)?
                        .addresses()
                        .find(|value| query.ip(value.address()))
                        .map(|value| value.address().to_string())
                });
                address
                    .map(|value| format!("{} · {value}", descriptor.name))
                    .or_else(|| {
                        query
                            .text(descriptor.name)
                            .then(|| descriptor.name.to_owned())
                    })
            })
        };
        if let Some(detail) = detail {
            if hits.len() == LIMIT {
                return (hits, true);
            }
            hits.push(Hit {
                node,
                name: device.name.clone(),
                detail,
            });
        }
    }
    (hits, false)
}

#[derive(Default)]
pub(super) struct Controls {
    pub(super) open: bool,
    input: String,
    focus: bool,
    pub(super) reveal: Option<NodeId>,
}

impl Controls {
    pub(super) fn toggle(&mut self) {
        self.open = !self.open;
        self.focus = self.open;
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &Workspace,
        locale: Locale,
    ) -> Option<NodeId> {
        if !self.open {
            return None;
        }
        let tr = |en, ru| label(locale, en, ru);
        let input = ui.add(
            egui::TextEdit::singleline(&mut self.input)
                .hint_text(tr(
                    "Name, IP, MAC, VLAN or port",
                    "Имя, IP, MAC, VLAN или порт",
                ))
                .char_limit(MAX_QUERY)
                .desired_width(ui.available_width()),
        );
        if std::mem::take(&mut self.focus) {
            input.request_focus();
        }
        if input.has_focus() && ui.input(|state| state.key_pressed(egui::Key::Escape)) {
            self.open = false;
            return None;
        }
        let (hits, more) = results(ws, &self.input);
        if hits.is_empty() {
            ui.label(if self.input.trim().is_empty() {
                tr(
                    "Find a device. For VLAN use vlan:10.",
                    "Найдите устройство. Для VLAN: vlan:10.",
                )
            } else {
                tr("No matching devices.", "Ничего не найдено.")
            });
            return None;
        }
        let mut selected = (input.lost_focus()
            && ui.input(|state| state.key_pressed(egui::Key::Enter)))
        .then_some(hits[0].node);
        egui::ScrollArea::vertical()
            .id_salt("network-search-results")
            .max_height(155.0)
            .show(ui, |ui| {
                for hit in hits {
                    let caption = if hit.detail.is_empty() {
                        hit.name
                    } else {
                        format!("{}  ·  {}", hit.name, hit.detail)
                    };
                    if ui.add(egui::Button::new(caption).wrap()).clicked() {
                        selected = Some(hit.node);
                    }
                }
            });
        if more {
            ui.weak(tr(
                "More results. Narrow the search.",
                "Сузьте поиск, чтобы увидеть остальные.",
            ));
        }
        if selected.is_some() {
            self.open = false;
        }
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Desktop, Kind};
    use netlab_topology::{DhcpPool, HostIpv4};

    #[test]
    fn search_matches_current_names_configured_interfaces_and_virtual_lease() {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let client = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        assert!(ws.add(Kind::Router));
        let router = ws.selected.unwrap();
        let end = |node| Endpoint { node, port: 0 };
        let address = |text: &str| HostIpv4::new(text.parse().unwrap(), 24).unwrap();
        ws.topology
            .set_running_host_ipv4(server, Some(address("192.0.2.2")))
            .unwrap();
        ws.topology
            .set_running_interface_ipv4(end(router), Some(address("198.51.100.1")))
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end(server),
                Some(DhcpPool::new("192.0.2.40".parse().unwrap(), 24, 1, None, None, &[]).unwrap()),
            )
            .unwrap();
        assert!(ws.change(netlab_topology::Command::Connect {
            a: end(client),
            b: end(server),
            cable: None
        }));
        assert!(ws.auto_ipv4(client, true));
        assert!(ws.acquire_ipv4(client).is_ok());
        let before = ws.topology.clone();
        let exact = |query: &str| {
            results(&ws, query)
                .0
                .into_iter()
                .map(|hit| hit.node)
                .collect::<Vec<_>>()
        };
        assert_eq!(exact(" 192.0.2.40 "), [client]);
        assert_eq!(exact("192.0.2.2"), [server]);
        assert_eq!(exact("198.51.100.1"), [router]);
        let name = &ws.topology.node(router).unwrap().name;
        assert_eq!(exact(&name.to_lowercase()), [router]);
        let port = ws.topology.node(router).unwrap().port(0).unwrap().name;
        assert!(exact(&port.to_uppercase()).contains(&router));
        assert!(exact(" ").is_empty());
        assert_eq!(ws.topology, before);
        assert!(ws.release_ipv4(client).unwrap());
        assert!(results(&ws, "192.0.2.40").0.is_empty());
    }

    #[test]
    fn search_matches_simulated_mac_without_using_partial_octets() {
        let mut ws = Workspace::new();
        ws.add(Kind::Pc);
        let pc = ws.selected.unwrap();
        ws.add(Kind::Switch);
        let [a, b, c, d, e, f] = netlab_packet_core::virtual_mac_address(pc).unwrap();
        for input in [
            format!("{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}"),
            format!("MAC: {a:02x}-{b:02x}-{c:02x}-{d:02x}-{e:02x}-{f:02x}"),
            format!("{a:02x}{b:02x}{c:02x}{d:02x}{e:02x}{f:02x}"),
        ] {
            let hits = results(&ws, &input).0;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].node, pc);
        }
        for invalid in ["mac:02:00", "mac:02-00:00-00-00-01", "mac:02:00:00:00:00:é"] {
            assert!(results(&ws, invalid).0.is_empty());
        }
    }

    #[test]
    fn vlan_lookup_tracks_running_configuration_not_membership_guesses() {
        use netlab_topology::subinterface;
        let mut ws = Workspace::new();
        ws.add(Kind::Pc);
        ws.add(Kind::Switch);
        let switch = ws.selected.unwrap();
        ws.add(Kind::Router);
        let router = ws.selected.unwrap();
        let id = vlan::Id::new(204).unwrap();
        let mut config = vlan::SwitchConfig::default();
        config.registry_mut().configure(id, "LAB".into()).unwrap();
        config.set_port(0, vlan::Port::Access { id });
        ws.topology.set_running_switch_vlan(switch, config).unwrap();
        let interfaces = subinterface::Config::try_from(vec![subinterface::Interface {
            id: subinterface::Id {
                parent: 0,
                vlan: id,
            },
            ipv4: HostIpv4::new("192.0.2.1".parse().unwrap(), 24).unwrap(),
        }])
        .unwrap();
        ws.topology
            .set_running_subinterfaces(router, interfaces)
            .unwrap();
        let before = ws.topology.clone();
        let hits = results(&ws, "VLAN:204").0;
        assert_eq!(
            hits.iter().map(|hit| hit.node).collect::<Vec<_>>(),
            [switch, router]
        );
        assert!(hits[0].detail.contains("LAB"));
        assert!(hits[1].detail.contains("192.0.2.1"));
        assert_eq!(results(&ws, "vlan:1").0.len(), 1);
        for invalid in ["vlan:", "vlan:+204", "vlan:0", "vlan:4095", "vlan:20"] {
            assert!(results(&ws, invalid).0.is_empty());
        }
        assert_eq!(before, ws.topology);
        ws.topology
            .set_running_switch_vlan(switch, vlan::SwitchConfig::default())
            .unwrap();
        assert_eq!(results(&ws, "vlan:204").0[0].node, router);
    }

    #[test]
    fn caps_results_and_renders_narrow_in_both_languages() {
        let mut ws = Workspace::new();
        for _ in 0..LIMIT + 5 {
            assert!(ws.add(Kind::Pc));
        }
        let name = ws.topology.nodes().next().unwrap().1.name.clone();
        let stem = name.trim_end_matches(|c: char| c.is_ascii_digit()).trim();
        assert!(!stem.is_empty());
        let (hits, more) = results(&ws, stem);
        assert_eq!(hits.len(), LIMIT);
        assert!(more);
        for locale in [Locale::Ru, Locale::En] {
            let context = egui::Context::default();
            let mut desktop = Desktop::new(&context, "test".into());
            desktop.workspace = Workspace::with_topology(ws.topology.clone()).unwrap();
            let before = desktop.workspace.topology.clone();
            desktop.topology_search.input = stem.into();
            desktop.topology_search.toggle();
            let output = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(260., 350.),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        assert!(
                            desktop
                                .topology_search
                                .show(ui, &desktop.workspace, locale)
                                .is_none()
                        );
                        assert!(ui.min_rect().right() <= 260.);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
            assert_eq!(before, desktop.workspace.topology);
            assert!(!desktop.workspace.dirty);
        }
    }
}
