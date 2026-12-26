use crate::{Endpoint, Locale, NodeId, Project, Workspace, egui, services::label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_topology::dhcp_relay::Relay;

#[derive(Default)]
pub(super) struct Draft {
    bound: Option<(Endpoint, u64, Option<Relay>)>,
    enabled: bool,
    destination: String,
}

#[derive(Clone, Copy)]
enum Problem {
    Address,
    PhysicalPort,
    RemoteSubnet,
    LocalAddress,
}

impl Problem {
    fn message(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Address => tr(
                "Enter a valid server IPv4 address.",
                "Введите допустимый IPv4-адрес сервера.",
            ),
            Self::PhysicalPort => tr(
                "Assign IPv4 to the client-facing port first.",
                "Сначала назначьте IPv4-адрес порту со стороны клиентов.",
            ),
            Self::RemoteSubnet => tr(
                "The server must be outside the client subnet.",
                "Сервер должен быть вне подсети клиентов.",
            ),
            Self::LocalAddress => tr(
                "Use an address on another router.",
                "Укажите адрес другого роутера.",
            ),
        }
    }
}

impl Draft {
    fn load(&mut self, at: Endpoint, workspace: &Workspace) {
        let value = workspace.topology.dhcp_relay(at, false);
        self.bound = Some((at, workspace.revision, value));
        self.enabled = value.is_some();
        self.destination = value.map_or_else(String::new, |relay| relay.server().to_string());
    }

    fn parsed(&self, project: &Project, at: Endpoint) -> Result<Option<Relay>, Problem> {
        if !self.enabled {
            return Ok(None);
        }
        let relay = self
            .destination
            .trim()
            .parse()
            .ok()
            .and_then(Relay::new)
            .ok_or(Problem::Address)?;
        let local = project
            .interface_ipv4(at, false)
            .ok_or(Problem::PhysicalPort)?;
        if !relay.matches(local) {
            return Err(Problem::RemoteSubnet);
        }
        if project.node(at.node).is_some_and(|node| {
            node.ports().iter().any(|(port, _)| {
                project
                    .interface_ipv4(Endpoint { port, ..at }, false)
                    .is_some_and(|ip| ip.address() == relay.server())
            })
        }) {
            return Err(Problem::LocalAddress);
        }
        Ok(Some(relay))
    }

    fn apply(&mut self, workspace: &mut Workspace) -> bool {
        let Some((at, revision, current)) = self.bound else {
            return false;
        };
        if revision != workspace.revision || current != workspace.topology.dhcp_relay(at, false) {
            return false;
        }
        let Ok(next) = self.parsed(&workspace.topology, at) else {
            return false;
        };
        if current == next {
            return false;
        }
        let previous = workspace.topology.clone();
        if workspace
            .gui_console()
            .cli_set_running_dhcp_relay(at, next)
            .is_err()
        {
            return false;
        }
        workspace.record_if_changed(previous);
        self.load(at, workspace);
        true
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.push_id(("dhcp-relay", node.get()), |ui| {
            ui.collapsing(
                tr("IPv4 DHCP relay", "Ретранслятор DHCPv4"),
                |ui| {
                    self.fields(ui, workspace, node, locale);
                },
            );
        });
    }

    fn fields(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        node: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        let ports: Vec<_> = workspace
            .topology
            .node(node)
            .into_iter()
            .flat_map(|device| device.ports().iter())
            .filter(|(port, _)| {
                workspace
                    .topology
                    .permits_dhcp_relay(Endpoint { node, port: *port })
            })
            .collect();
        let Some(&(first, _)) = ports.first() else {
            ui.weak(tr("No copper router ports.", "Нет медных портов роутера."));
            return;
        };
        let default = ports
            .iter()
            .find(|(port, _)| {
                workspace
                    .topology
                    .dhcp_relay(Endpoint { node, port: *port }, false)
                    .is_some()
            })
            .map_or(first, |(port, _)| *port);
        let mut port = self
            .bound
            .map(|(at, _, _)| at)
            .filter(|at| at.node == node && ports.iter().any(|(i, _)| *i == at.port))
            .map_or(default, |at| at.port);
        ui.small(tr("Client-facing port", "Порт со стороны клиентов"));
        egui::ComboBox::from_id_salt("relay-interface")
            .selected_text(
                ports
                    .iter()
                    .find(|(i, _)| *i == port)
                    .map_or("?", |(_, d)| d.name),
            )
            .show_ui(ui, |ui| {
                for (i, d) in &ports {
                    ui.selectable_value(&mut port, *i, d.name);
                }
            });
        let at = Endpoint { node, port };
        let saved = workspace.topology.dhcp_relay(at, false);
        if self.bound != Some((at, workspace.revision, saved)) {
            self.load(at, workspace);
        }
        ui.checkbox(
            &mut self.enabled,
            tr("Enable relay", "Включить ретранслятор"),
        );
        if self.enabled {
            let caption = ui.small(tr("Remote server IPv4", "IPv4 удалённого сервера"));
            ui.add(
                egui::TextEdit::singleline(&mut self.destination)
                    .desired_width(140.0)
                    .char_limit(15)
                    .hint_text("198.51.100.2"),
            )
            .labelled_by(caption.id);
        }
        let parsed = self.parsed(&workspace.topology, at);
        if let Err(problem) = parsed {
            ui.colored_label(ui.visuals().error_fg_color, problem.message(locale));
        }
        if saved.is_some() && workspace.topology.active_dhcp_relay(at).is_none() {
            ui.weak(tr("Saved relay inactive: check the port and its IPv4 address.", "Настройка сохранена, но ретранслятор не работает. Проверьте порт и его IPv4-адрес."));
        }
        let dirty = parsed.as_ref().map_or(self.enabled, |next| *next != saved);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    dirty && parsed.is_ok(),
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
                self.load(at, workspace);
            }
        });
        ui.weak(tr(
            "Use one relay per lab. Set a remote router's DHCP pool for this client subnet and a route back to it. Applying clears current leases.",
            "На схеме допускается один ретранслятор. Настройте удалённому роутеру пул DHCP для подсети клиентов и маршрут обратно в неё. Применение сбросит текущие аренды.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;
    use netlab_topology::HostIpv4;

    #[test]
    fn applying_relay_validates_scope_and_undoes_one_running_change() {
        let mut workspace = Workspace::new();
        assert!(workspace.add(Kind::Router));
        let node = workspace.selected.unwrap();
        let at = Endpoint { node, port: 0 };
        let out = Endpoint { node, port: 1 };
        for (port, ip) in [(at, [192, 0, 2, 1]), (out, [198, 51, 100, 1])] {
            workspace
                .topology
                .set_running_interface_ipv4(port, HostIpv4::new(ip.into(), 24).ok())
                .unwrap();
        }
        let mut draft = Draft::default();
        draft.load(at, &workspace);
        draft.enabled = true;
        for bad in ["wrong", "192.0.2.2", "198.51.100.1"] {
            draft.destination = bad.into();
            assert!(!draft.apply(&mut workspace));
        }
        draft.destination = "198.51.100.2".into();
        let history = workspace.undo.len();
        assert!(draft.apply(&mut workspace));
        assert_eq!(
            workspace
                .topology
                .dhcp_relay(at, false)
                .unwrap()
                .server()
                .to_string(),
            "198.51.100.2"
        );
        assert_eq!(workspace.topology.dhcp_relay(at, true), None);
        assert_eq!(workspace.undo.len(), history + 1);
        let stable = workspace.topology.clone();
        let context = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let frame = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(268.0, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        draft.fields(ui, &mut workspace, node, locale);
                    });
                },
            );
            assert!(!frame.shapes.is_empty());
            assert_eq!(workspace.topology, stable);
        }
        assert!(workspace.history(false));
        assert_eq!(workspace.topology.dhcp_relay(at, false), None);
        assert!(!draft.apply(&mut workspace), "stale draft");
    }
}
