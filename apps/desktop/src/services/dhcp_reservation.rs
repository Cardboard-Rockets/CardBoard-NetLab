use super::{Endpoint, Locale, NodeId, Profile, Workspace, egui, label};
use netlab_device_cli::settings::SettingEditor as _;
use netlab_packet_core::virtual_mac_address;
use netlab_topology::{DhcpPool, DhcpPoolError, DhcpReservation};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    Changed,
    PoolUnavailable,
    Client,
    Address,
    Duplicate,
    Limit,
}

impl Problem {
    fn message(self, locale: Locale) -> &'static str {
        let tr = |en, ru| label(locale, en, ru);
        match self {
            Self::Changed => tr(
                "Project changed. Open the form again.",
                "Проект изменился. Откройте форму заново.",
            ),
            Self::PoolUnavailable => tr(
                "Apply a DHCP pool on this subnet first.",
                "Сначала примените пул DHCP в этой подсети.",
            ),
            Self::Client => tr(
                "Select a virtual PC in this project.",
                "Выберите виртуальный ПК в этом проекте.",
            ),
            Self::Address => tr(
                "Enter an available IPv4 address in this pool.",
                "Введите доступный IPv4-адрес из этого пула.",
            ),
            Self::Duplicate => tr(
                "This PC or address already has a reservation.",
                "У этого ПК или адреса уже есть резерв.",
            ),
            Self::Limit => tr(
                "This pool supports up to 64 reservations.",
                "Этот пул поддерживает до 64 резервов.",
            ),
        }
    }
}

fn client_mac(workspace: &Workspace, id: NodeId) -> Option<[u8; 6]> {
    workspace
        .topology
        .node(id)
        .filter(|node| node.profile == Profile::Computer)
        .and_then(|_| virtual_mac_address(id).ok())
}

fn active_pool(workspace: &Workspace, endpoint: Endpoint) -> Result<&DhcpPool, Problem> {
    let ipv4 = workspace
        .topology
        .host_ipv4(endpoint.node, false)
        .ok_or(Problem::PoolUnavailable)?;
    workspace
        .topology
        .dhcp_pool(endpoint, false)
        .filter(|pool| pool.matches_interface(ipv4.address(), ipv4.prefix()))
        .ok_or(Problem::PoolUnavailable)
}

#[derive(Clone)]
struct Form {
    revision: u64,
    editing: Option<[u8; 6]>,
    client: Option<NodeId>,
    address: String,
}

impl Form {
    fn new(revision: u64, editing: Option<DhcpReservation>) -> Self {
        Self {
            revision,
            editing: editing.map(|binding| binding.client_mac),
            client: None,
            address: editing.map_or_else(String::new, |binding| binding.address.to_string()),
        }
    }

    fn save(&self, workspace: &mut Workspace, endpoint: Endpoint) -> Result<(), Problem> {
        if self.revision != workspace.revision {
            return Err(Problem::Changed);
        }
        let address: Ipv4Addr = self.address.trim().parse().map_err(|_| Problem::Address)?;
        let pool = active_pool(workspace, endpoint)?;
        let mut bindings = pool.reservations().to_vec();
        if let Some(mac) = self.editing {
            let item = bindings
                .iter_mut()
                .find(|item| item.client_mac == mac)
                .ok_or(Problem::Changed)?;
            item.address = address;
        } else {
            let mac = self
                .client
                .and_then(|id| client_mac(workspace, id))
                .ok_or(Problem::Client)?;
            bindings.push(DhcpReservation {
                client_mac: mac,
                address,
            });
        }
        apply(workspace, endpoint, &bindings)
    }
}

fn apply(
    workspace: &mut Workspace,
    endpoint: Endpoint,
    bindings: &[DhcpReservation],
) -> Result<(), Problem> {
    let pool = active_pool(workspace, endpoint)?
        .clone()
        .with_reservations(bindings)
        .map_err(|err| match err {
            DhcpPoolError::DuplicateReservation => Problem::Duplicate,
            DhcpPoolError::TooManyReservations => Problem::Limit,
            DhcpPoolError::InvalidReservationClient => Problem::Client,
            _ => Problem::Address,
        })?;
    let previous = workspace.topology.clone();
    workspace
        .gui_console()
        .cli_set_running_dhcp_pool(endpoint, Some(pool))
        .map_err(|_| Problem::PoolUnavailable)?;
    workspace.record_if_changed(previous);
    Ok(())
}

fn remove(
    workspace: &mut Workspace,
    endpoint: Endpoint,
    binding: DhcpReservation,
    revision: u64,
) -> Result<(), Problem> {
    if revision != workspace.revision {
        return Err(Problem::Changed);
    }
    let pool = active_pool(workspace, endpoint)?;
    if !pool.reservations().contains(&binding) {
        return Err(Problem::Changed);
    }
    let bindings: Vec<_> = pool
        .reservations()
        .iter()
        .copied()
        .filter(|value| *value != binding)
        .collect();
    apply(workspace, endpoint, &bindings)
}

fn mac_label(mac: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

#[derive(Default)]
pub(super) struct Editor {
    form: Option<Form>,
    pending_remove: Option<(DhcpReservation, u64)>,
    problem: Option<Problem>,
}

impl Editor {
    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        workspace: &mut Workspace,
        endpoint: Endpoint,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        ui.separator();
        ui.heading(tr("IPv4 reservations", "Резервы IPv4"));
        let Ok(pool) = active_pool(workspace, endpoint) else {
            *self = Self::default();
            ui.weak(Problem::PoolUnavailable.message(locale));
            return;
        };
        let bindings = pool.reservations().to_vec();
        let clients: Vec<_> = workspace
            .topology
            .nodes()
            .filter_map(|(id, node)| {
                if node.profile != Profile::Computer {
                    return None;
                }
                let mac = virtual_mac_address(id).ok()?;
                Some((id, format!("{} · #{}", node.name, id.get()), mac))
            })
            .collect();

        if self
            .form
            .as_ref()
            .is_some_and(|form| form.revision != workspace.revision)
            || self
                .pending_remove
                .is_some_and(|(_, rev)| rev != workspace.revision)
        {
            self.form = None;
            self.pending_remove = None;
            self.problem = Some(Problem::Changed);
        }

        if bindings.is_empty() {
            ui.weak(tr(
                "No reserved addresses.",
                "Нет зарезервированных адресов.",
            ));
        }
        for &binding in &bindings {
            let client = clients
                .iter()
                .find(|(_, _, mac)| *mac == binding.client_mac)
                .map_or_else(
                    || mac_label(binding.client_mac),
                    |(_, name, _)| name.clone(),
                );
            ui.push_id(binding.client_mac, |ui| {
                ui.label(format!("{} · {}", binding.address, client));
                ui.horizontal_wrapped(|ui| {
                    if ui.small_button(tr("Edit", "Изменить")).clicked() {
                        self.form = Some(Form::new(workspace.revision, Some(binding)));
                        self.problem = None;
                        self.pending_remove = None;
                    }
                    if ui.small_button(tr("Remove", "Удалить")).clicked() {
                        self.form = None;
                        self.problem = None;
                        self.pending_remove = Some((binding, workspace.revision));
                    }
                });
            });
        }
        if ui
            .add_enabled(
                !clients.is_empty() && bindings.len() < DhcpPool::MAX_RESERVATIONS,
                egui::Button::new(tr("Add reservation", "Добавить резерв")),
            )
            .clicked()
        {
            self.form = Some(Form::new(workspace.revision, None));
            self.problem = None;
            self.pending_remove = None;
        }
        if clients.is_empty() {
            ui.weak(tr(
                "Add a virtual PC to the project first.",
                "Сначала добавьте виртуальный ПК в проект.",
            ));
        }

        let mut save = false;
        let mut cancel = false;
        if let Some(form) = &mut self.form {
            if form.editing.is_none() {
                ui.label(tr("Virtual PC", "Виртуальный ПК"));
                let selected = clients
                    .iter()
                    .find(|(id, _, _)| Some(*id) == form.client)
                    .map_or(
                        tr("Select a PC", "Выберите ПК"),
                        |(_, name, _)| name.as_str(),
                    );
                egui::ComboBox::from_id_salt(("dhcp-reservation-client", endpoint.node.get()))
                    .selected_text(selected.chars().take(24).collect::<String>())
                    .width(ui.available_width().min(190.0))
                    .height(208.0)
                    .show_ui(ui, |ui| {
                        for (id, name, _) in &clients {
                            if ui
                                .selectable_value(&mut form.client, Some(*id), name)
                                .changed()
                            {
                                self.problem = None;
                            }
                        }
                    });
            }
            let caption = ui.label(tr("Reserved IPv4 address", "Зарезервированный IPv4-адрес"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut form.address)
                        .desired_width(ui.available_width().min(190.0))
                        .char_limit(15),
                )
                .labelled_by(caption.id)
                .changed()
            {
                self.problem = None;
            }
            ui.horizontal_wrapped(|ui| {
                save = ui
                    .button(tr("Save reservation", "Сохранить резерв"))
                    .clicked();
                cancel = ui.button(tr("Cancel", "Отмена")).clicked();
            });
        }
        if save && let Some(form) = &self.form {
            self.problem = form.save(workspace, endpoint).err();
            if self.problem.is_none() {
                self.form = None;
            }
        }
        if cancel {
            self.form = None;
            self.problem = None;
        }

        if let Some((binding, revision)) = self.pending_remove {
            ui.label(format!(
                "{} {}",
                tr("Remove reservation for", "Удалить резерв для"),
                binding.address
            ));
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(tr("Confirm removal", "Подтвердить удаление"))
                    .clicked()
                {
                    self.problem = remove(workspace, endpoint, binding, revision).err();
                    self.pending_remove = None;
                }
                if ui.button(tr("Cancel", "Отмена")).clicked() {
                    self.pending_remove = None;
                    self.problem = None;
                }
            });
        }
        if let Some(problem) = self.problem {
            ui.colored_label(ui.visuals().error_fg_color, problem.message(locale));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlab_topology::{Applied, Command, HostIpv4, Position};
    use std::io::Cursor;

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, n)
    }

    fn model() -> (Workspace, Endpoint, NodeId, NodeId) {
        let mut ws = Workspace::new();
        let mut add = |profile, name: &str| {
            let Applied::NodeAdded(id) = ws
                .topology
                .apply(Command::Add {
                    profile,
                    name: name.into(),
                    position: Position { x: 0, y: 0 },
                })
                .unwrap()
            else {
                panic!("node missing")
            };
            id
        };
        let server = add(Profile::Server, "DHCP");
        let a = add(Profile::Computer, "PC A");
        let b = add(Profile::Computer, "PC B");
        let end = Endpoint {
            node: server,
            port: 0,
        };
        ws.topology
            .set_running_host_ipv4(server, HostIpv4::new(ip(2), 24).ok())
            .unwrap();
        ws.topology
            .set_running_dhcp_pool(
                end,
                Some(
                    DhcpPool::new(
                        ip(20),
                        24,
                        8,
                        Some(ip(1)),
                        None,
                        std::slice::from_ref(&(ip(24)..=ip(24))),
                    )
                    .unwrap(),
                ),
            )
            .unwrap();
        ws.topology.copy_running_to_startup(server).unwrap();
        (ws, end, a, b)
    }

    #[test]
    fn reservation_editor_layout_fits_a_narrow_width_in_both_languages() {
        let (mut ws, end, a, b) = model();
        ws.topology
            .apply(Command::Rename {
                node: a,
                name: "ДлинноеИмяВиртуальногоКомпьютера".into(),
            })
            .unwrap();
        let mut fill = Form::new(ws.revision, None);
        fill.client = Some(a);
        fill.address = ip(22).to_string();
        fill.save(&mut ws, end).unwrap();
        let binding = active_pool(&ws, end).unwrap().reservations()[0];
        let before = ws.topology.clone();
        let context = egui::Context::default();
        for state in 0..4 {
            let mut editor = Editor::default();
            match state {
                1 => {
                    let mut form = Form::new(ws.revision, None);
                    form.client = Some(b);
                    editor.form = Some(form);
                }
                2 => editor.form = Some(Form::new(ws.revision, Some(binding))),
                3 => editor.pending_remove = Some((binding, ws.revision)),
                _ => {}
            }
            for locale in [Locale::Ru, Locale::En] {
                let frame = context.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(268.0, 620.0),
                        )),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            editor.show(ui, &mut ws, end, locale);
                            assert!(ui.min_rect().right() <= 268.0, "state {state}");
                        });
                    },
                );
                assert!(!frame.shapes.is_empty());
                assert_eq!(ws.topology, before);
            }
        }
    }

    #[test]
    fn reservation_forms_validate_guard_and_undo_running_changes() {
        let (mut ws, end, a, b) = model();
        let form = |revision, client, address: &str| Form {
            revision,
            editing: None,
            client: Some(client),
            address: address.into(),
        };
        let original = ws.topology.clone();
        let revision = ws.revision;
        assert_eq!(
            form(revision, end.node, "192.0.2.21").save(&mut ws, end),
            Err(Problem::Client)
        );
        assert_eq!(
            form(revision, a, "192.0.2.24").save(&mut ws, end),
            Err(Problem::Address)
        );
        assert_eq!(ws.topology, original);
        assert_eq!(ws.revision, revision);
        form(revision, a, "192.0.2.21").save(&mut ws, end).unwrap();
        let configured = ws.topology.clone();
        let revision_after = ws.revision;
        assert_eq!(
            form(revision, b, "192.0.2.22").save(&mut ws, end),
            Err(Problem::Changed)
        );
        assert_eq!(
            form(revision_after, a, "192.0.2.22").save(&mut ws, end),
            Err(Problem::Duplicate)
        );
        assert_eq!(
            form(revision_after, b, "192.0.2.21").save(&mut ws, end),
            Err(Problem::Duplicate)
        );
        assert_eq!(ws.topology, configured);
        assert_eq!(ws.revision, revision_after);

        let binding = active_pool(&ws, end).unwrap().reservations()[0];
        let mut edit = Form::new(ws.revision, Some(binding));
        edit.address = "192.0.2.22".into();
        edit.save(&mut ws, end).unwrap();
        let changed = active_pool(&ws, end).unwrap().reservations()[0];
        assert_eq!(changed.address, ip(22));
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let mut reopened = netlab_project_format::read_from(archive).unwrap().project;
        assert_eq!(
            reopened.dhcp_pool(end, false).unwrap().reservations(),
            &[changed]
        );
        assert!(
            reopened
                .dhcp_pool(end, true)
                .unwrap()
                .reservations()
                .is_empty()
        );
        reopened.restore_startup(end.node).unwrap();
        assert!(
            reopened
                .dhcp_pool(end, false)
                .unwrap()
                .reservations()
                .is_empty()
        );

        let revision = ws.revision;
        assert_eq!(
            remove(&mut ws, end, binding, revision),
            Err(Problem::Changed)
        );
        remove(&mut ws, end, changed, revision).unwrap();
        assert!(active_pool(&ws, end).unwrap().reservations().is_empty());
        assert!(ws.history(false));
        assert_eq!(active_pool(&ws, end).unwrap().reservations(), &[changed]);
        assert!(ws.history(false));
        assert_eq!(active_pool(&ws, end).unwrap().reservations(), &[binding]);
        assert!(ws.history(false));
        assert_eq!(ws.topology, original);
    }
}
