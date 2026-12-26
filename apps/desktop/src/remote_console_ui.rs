//! Guided console lesson using only project-local names and choices.
use crate::{Endpoint, Locale, NodeId, Profile, Workspace, egui, services::label};
use netlab_packet_core::{
    aaa::{ExampleProof, Principal, Reason},
    remote_console::{Action, Handle, Lesson, Problem, Reply, Request, Sessions},
};
use netlab_simulation_core::Tick;
use netlab_topology::{HostIpv4, Project};
use std::collections::BTreeMap;

const MAX_DEVICES: usize = 64;

#[derive(Default)]
pub(crate) struct Runtime {
    stamp: Option<crate::services::ServiceStamp>,
    table: Option<Sessions>,
    active: BTreeMap<NodeId, Handle>,
}

#[derive(Debug, Eq, PartialEq)]
struct DeviceView {
    name: String,
    hostname: Option<String>,
    interface: &'static str,
    ipv4: Option<HostIpv4>,
}

fn nic(node: NodeId) -> Endpoint {
    Endpoint { node, port: 0 }
}

impl Runtime {
    fn sync_network(&mut self, stamp: crate::services::ServiceStamp) {
        if self.stamp != Some(stamp) {
            self.table = None;
            self.active.clear();
            self.stamp = Some(stamp);
        }
    }

    fn connect(
        &mut self,
        project: &Project,
        revision: u64,
        request: Request,
    ) -> Result<(), Problem> {
        let table = self
            .table
            .get_or_insert_with(|| Sessions::new(project.clone(), revision, Tick(0)));
        let handle = table.connect(request, table.time())?;
        self.active.insert(request.origin.node, handle);
        Ok(())
    }

    fn remaining(&self, pc: NodeId) -> Option<u16> {
        self.table
            .as_ref()?
            .remaining_seconds(nic(pc), *self.active.get(&pc)?)
    }

    fn advance(&mut self) -> Result<(), Problem> {
        let Some(table) = &mut self.table else {
            return Err(Problem::NoSuchSession);
        };
        table.elapse_seconds(5)?;
        self.active
            .retain(|pc, handle| table.remaining_seconds(nic(*pc), *handle).is_some());
        Ok(())
    }

    fn view(&mut self, pc: NodeId) -> Result<DeviceView, Problem> {
        let table = self.table.as_mut().ok_or(Problem::NoSuchSession)?;
        let handle = *self.active.get(&pc).ok_or(Problem::NoSuchSession)?;
        match table.exchange_view(nic(pc), handle, table.time())? {
            Reply::Device {
                label,
                hostname,
                interface,
                ipv4,
            } => Ok(DeviceView {
                name: label.into(),
                hostname: hostname.map(str::to_owned),
                interface,
                ipv4,
            }),
            Reply::Disconnected => Err(Problem::NoSuchSession),
        }
    }

    fn disconnect(&mut self, pc: NodeId) -> Result<(), Problem> {
        let table = self.table.as_mut().ok_or(Problem::NoSuchSession)?;
        let handle = self.active.remove(&pc).ok_or(Problem::NoSuchSession)?;
        table
            .act(nic(pc), handle, Action::Disconnect, table.time())
            .map(|_| ())
    }
}

#[derive(Clone, Copy)]
struct Form {
    target: Option<NodeId>,
    lesson: Lesson,
    principal: Principal,
    proof: ExampleProof,
}

impl Default for Form {
    fn default() -> Self {
        Self {
            target: None,
            lesson: Lesson::Ssh,
            principal: Principal::LabStudent,
            proof: ExampleProof::Matching,
        }
    }
}

#[derive(Default)]
pub(crate) struct Editor {
    form: Form,
    address: String,
    username: String,
    password: String,
    telnet: bool,
    management_status: Option<String>,
    terminal: Option<(
        netlab_packet_core::management::Target,
        netlab_topology::management::Config,
        crate::DeviceTerminal,
    )>,
    revision: Option<crate::services::ServiceStamp>,
    status: Option<Problem>,
    view: Option<DeviceView>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResolveError {
    Invalid,
    Dns,
}
fn resolve_management_address(
    ws: &Workspace,
    pc: NodeId,
    input: &str,
) -> Result<std::net::Ipv4Addr, ResolveError> {
    let input = input.trim();
    if let Ok(address) = input.parse() {
        return Ok(address);
    }
    let name = netlab_topology::DnsName::parse(input).ok_or(ResolveError::Invalid)?;
    match ws.lookup_dns(pc, &name) {
        Ok(netlab_packet_core::dns::Outcome::Address(record)) => Ok(record.address),
        _ => Err(ResolveError::Dns),
    }
}
impl Editor {
    pub(crate) fn command(&mut self, args: &[&str]) -> bool {
        match args {
            [cmd, address] if cmd.eq_ignore_ascii_case("telnet") => {
                self.telnet = true;
                self.address = (*address).into();
                self.username.clear();
            }
            [cmd, flag, user, address] if cmd.eq_ignore_ascii_case("ssh") && *flag == "-l" => {
                self.telnet = false;
                self.address = (*address).into();
                self.username = (*user).into();
            }
            _ => return false,
        }
        self.password.clear();
        self.management_status = None;
        self.terminal = None;
        true
    }
    fn connect_managed(&mut self, ws: &Workspace, pc: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        use netlab_packet_core::management;
        use netlab_topology::management::Protocol;

        let snapshot = ws.service_project();
        let protocol = if self.telnet {
            Protocol::Telnet
        } else {
            Protocol::Ssh
        };
        let result = resolve_management_address(ws, pc, &self.address)
            .map_err(|error| {
                match error {
                    ResolveError::Invalid => tr(
                        "Invalid IPv4 address or virtual hostname",
                        "Неверный IPv4-адрес или имя узла",
                    ),
                    ResolveError::Dns => tr(
                        "Virtual DNS could not resolve the hostname.",
                        "Виртуальный DNS не смог разрешить имя узла.",
                    ),
                }
                .to_string()
            })
            .and_then(|address| {
                use management::ConnectFailure;
                management::connect_address(
                    &snapshot,
                    pc,
                    address,
                    protocol,
                    &self.username,
                    &self.password,
                )
                .map_err(|problem| {
                    match problem {
                        ConnectFailure::Network => tr(
                            "Check your IPv4 address and network configuration.",
                            "Проверьте IPv4-адрес и настройки сети.",
                        ),
                        ConnectFailure::Refused => tr(
                            "Connection refused. Check SSH/Telnet configuration.",
                            "Подключение отклонено. Проверьте конфигурацию SSH/Telnet.",
                        ),
                        ConnectFailure::Timeout => tr(
                            "Connection timed out or blocked by an ACL/firewall.",
                            "Нет ответа или доступ заблокирован ACL/фаерволом.",
                        ),
                        ConnectFailure::Authentication => tr(
                            "Access denied: check credentials.",
                            "Доступ запрещён: проверьте логин и пароль.",
                        ),
                    }
                    .to_owned()
                })
            });
        self.password.clear();
        match result {
            Ok((target, privilege)) => {
                let terminal = crate::DeviceTerminal {
                    initialized: true,
                    session: netlab_device_cli::Session::remote(privilege),
                    remote: Some((pc, target, protocol)),
                    ..Default::default()
                };
                self.terminal = Some((target, management::policy(&snapshot, target), terminal));
                self.management_status = None;
            }
            Err(error) => self.management_status = Some(error),
        }
    }
    pub(crate) fn show(
        &mut self,
        ui: &mut egui::Ui,
        ws: &mut Workspace,
        pc: NodeId,
        locale: Locale,
    ) {
        let tr = |en, ru| label(locale, en, ru);
        use netlab_packet_core::management;
        if let Some((target, policy, terminal)) = &mut self.terminal {
            let snapshot = ws.service_project();
            if management::policy(&snapshot, *target) != *policy {
                self.terminal = None;
                self.management_status = Some(
                    tr(
                        "Management policy changed; reconnect.",
                        "Политика доступа изменена; подключитесь заново.",
                    )
                    .into(),
                );
                return;
            }
            if ui.button(tr("Disconnect", "Отключиться")).clicked() {
                self.terminal = None;
                return;
            }
            terminal.prompt_ui(ui, ws, target.endpoint.node, locale, None);
            return;
        }
        ui.heading(tr(
            "Device remote terminal",
            "Удалённый терминал устройства",
        ));
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.telnet, false, "SSH");
            ui.selectable_value(&mut self.telnet, true, "Telnet");
        });
        ui.horizontal(|ui| {
            ui.label(tr("IPv4 / DNS name", "IPv4 / имя DNS"));
            ui.add(egui::TextEdit::singleline(&mut self.address).char_limit(253));
        });
        ui.horizontal(|ui| {
            ui.label(tr("Username", "Пользователь"));
            ui.add(egui::TextEdit::singleline(&mut self.username).char_limit(32));
        });
        ui.horizontal(|ui| {
            ui.label(tr("Password", "Пароль"));
            ui.add(
                egui::TextEdit::singleline(&mut self.password)
                    .password(true)
                    .char_limit(64),
            );
        });
        if ui.button(tr("Connect", "Подключиться")).clicked() {
            self.connect_managed(ws, pc, locale);
        }
        if let Some(error) = &self.management_status {
            ui.colored_label(ui.visuals().warn_fg_color, error);
        }
        ui.separator();
        ui.strong(tr("Server read-only lesson", "Учебный просмотр сервера"));
        ui.label(tr(
            "A read-only lesson inside this scheme. No real SSH, Telnet or account.",
            "Урок внутри схемы, только просмотр. Без настоящего SSH, Telnet и учётных записей.",
        ));
        let stamp = ws.console_stamp();
        ws.remote_console.sync_network(stamp);
        if self.revision != Some(stamp) {
            self.revision = Some(stamp);
            self.status = None;
            self.view = None;
        }
        if let Some(seconds) = ws.remote_console.remaining(pc) {
            ui.label(format!(
                "{}: {seconds} {}",
                tr("Idle time left", "До отключения"),
                tr("s", "с")
            ));
            ui.horizontal_wrapped(|ui| {
                if ui.button(tr("Show server", "Показать сервер")).clicked() {
                    match ws.remote_console.view(pc) {
                        Ok(view) => {
                            self.view = Some(view);
                            self.status = None;
                        }
                        Err(error) => {
                            self.view = None;
                            self.status = Some(error);
                        }
                    }
                }
                if ui
                    .button(tr("+5 lab seconds", "+5 секунд в схеме"))
                    .clicked()
                {
                    self.status = ws.remote_console.advance().err();
                    if ws.remote_console.remaining(pc).is_none() {
                        self.status = Some(Problem::NoSuchSession);
                        self.view = None;
                    }
                }
                if ui.button(tr("Disconnect", "Отключиться")).clicked() {
                    self.status = ws.remote_console.disconnect(pc).err();
                    self.view = None;
                }
            });
            if let Some(view) = &self.view {
                ui.label(&view.name);
                if let Some(hostname) = &view.hostname {
                    ui.weak(hostname);
                }
                ui.label(format!(
                    "{} · {}",
                    view.interface,
                    view.ipv4.map_or_else(
                        || "—".into(),
                        |ipv4| format!("{}/{}", ipv4.address(), ipv4.prefix()),
                    )
                ));
            }
        } else {
            self.view = None;
            self.show_form(ui, ws, pc, locale);
        }
        if let Some(error) = self.status {
            ui.colored_label(ui.visuals().warn_fg_color, problem_label(error, locale));
        }
    }

    fn show_form(&mut self, ui: &mut egui::Ui, ws: &mut Workspace, pc: NodeId, locale: Locale) {
        let tr = |en, ru| label(locale, en, ru);
        if ws.topology.nodes().take(MAX_DEVICES + 1).count() > MAX_DEVICES {
            ui.label(tr(
                "This lesson supports up to 64 devices.",
                "В уроке может быть до 64 устройств.",
            ));
            return;
        }
        if ws.service_host_ipv4(pc).is_none() {
            ui.label(tr(
                "Configure IPv4 or acquire a DHCP lease first.",
                "Сначала настройте IPv4 или получите адрес по DHCP.",
            ));
            return;
        }
        let component = ws.service_component(pc);
        let targets = ws
            .topology
            .nodes()
            .filter_map(|(id, node)| {
                if !component.contains(&id) {
                    return None;
                }
                let ipv4 = ws.topology.host_ipv4(id, false)?;
                (node.profile == Profile::Server && ws.topology.remote_console(id, false).is_some())
                    .then(|| (id, format!("{} · {}", node.name, ipv4.address())))
            })
            .collect::<Vec<_>>();
        if !targets.iter().any(|(id, _)| Some(*id) == self.form.target) {
            self.form.target = None;
        }
        if targets.is_empty() {
            ui.label(tr(
                "Enable a lesson on a virtual Server with static IPv4.",
                "Включите урок на виртуальном сервере со статическим IPv4.",
            ));
            return;
        }
        ui.label(tr("Virtual server", "Виртуальный сервер"));
        let before = self.form;
        egui::ComboBox::from_id_salt("virtual-console-target")
            .width(ui.available_width().min(185.0))
            .truncate()
            .selected_text(
                targets
                    .iter()
                    .find(|(id, _)| Some(*id) == self.form.target)
                    .map_or(tr("Select a server", "Выберите сервер"), |(_, name)| name),
            )
            .show_ui(ui, |ui| {
                for (id, caption) in &targets {
                    ui.selectable_value(&mut self.form.target, Some(*id), caption);
                }
            });
        crate::aaa_client_ui::choice(
            ui,
            "virtual-console-mode",
            tr("Lesson", "Урок"),
            &mut self.form.lesson,
            &[(Lesson::Ssh, "SSH"), (Lesson::Telnet, "Telnet")],
        );
        crate::aaa_client_ui::choice(
            ui,
            "virtual-console-role",
            tr("Practice role", "Учебная роль"),
            &mut self.form.principal,
            &[
                (Principal::LabStudent, tr("Student", "Ученик")),
                (Principal::LabOperator, tr("Operator", "Оператор")),
                (Principal::Visitor, tr("Visitor", "Гость")),
            ],
        );
        crate::aaa_client_ui::choice(
            ui,
            "virtual-console-proof",
            tr("Practice identity", "Учебная проверка"),
            &mut self.form.proof,
            &[
                (ExampleProof::Matching, tr("Matches", "Совпадает")),
                (
                    ExampleProof::Incorrect,
                    tr("Does not match", "Не совпадает"),
                ),
            ],
        );
        if (before.target, before.lesson, before.principal, before.proof)
            != (
                self.form.target,
                self.form.lesson,
                self.form.principal,
                self.form.proof,
            )
        {
            self.status = None;
        }
        if ui
            .add_enabled(
                self.form.target.is_some(),
                egui::Button::new(tr("Connect in lab", "Подключиться в схеме")),
            )
            .clicked()
            && let Some(target) = self.form.target
        {
            let network = ws.service_project();
            self.status = ws
                .remote_console
                .connect(
                    &network,
                    ws.revision,
                    Request {
                        origin: nic(pc),
                        target: nic(target),
                        lesson: self.form.lesson,
                        principal: self.form.principal,
                        proof: self.form.proof,
                    },
                )
                .err();
        }
    }
}

fn problem_label(problem: Problem, locale: Locale) -> &'static str {
    let tr = |en, ru| label(locale, en, ru);
    match problem {
        Problem::Denied(Reason::ServiceOff) => tr(
            "Enable device administration in the server's AAA settings.",
            "Включите администрирование устройств в настройках AAA сервера.",
        ),
        Problem::Denied(_) => tr(
            "The practice identity was denied.",
            "Учебная проверка не пройдена.",
        ),
        Problem::LessonDisabled => tr(
            "This lesson is off on the selected server.",
            "На выбранном сервере этот урок выключен.",
        ),
        Problem::StaticIpv4Required(_) => tr(
            "Both devices need IPv4 addresses (manual or DHCP).",
            "Обоим устройствам нужны IPv4-адреса (вручную или DHCP).",
        ),
        Problem::InvalidOrigin | Problem::EndpointUnavailable => tr(
            "Check that both devices are powered on.",
            "Проверьте, что оба устройства включены.",
        ),
        Problem::PathUnavailable(_) | Problem::Refused | Problem::SimulatedNetwork(_) => tr(
            "No reply. Check the cables and the route back to this PC.",
            "Нет ответа. Проверьте кабели и обратный маршрут к этому ПК.",
        ),
        Problem::Busy | Problem::Capacity => tr(
            "The device already has a session, or the lab limit was reached.",
            "У устройства уже есть сеанс или достигнут лимит схемы.",
        ),
        Problem::NoSuchSession => tr("Session ended.", "Сеанс завершён."),
        Problem::RouterTransportPending => tr(
            "Only a virtual Server accepts this connection.",
            "Подключение доступно только к виртуальному серверу.",
        ),
        Problem::Time => tr(
            "The lab clock is out of range.",
            "Достигнут предел времени симуляции.",
        ),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bob_lab_dns_telnet_admin_only_wired_and_wireless_acl() {
        use super::*;
        use crate::{Change, Kind};
        use netlab_packet_core::{Action, Drop, management as m, wireless::ExampleProof};
        use netlab_topology::management::Protocol;
        use netlab_topology::{
            DnsConfig, DnsName, DnsRecord, DnsZone, EquipmentModel, HostIpv4, Medium, wireless,
        };
        use std::{io::Cursor, net::Ipv4Addr};
        let mut ws = Workspace::new();
        let mut add = |kind| {
            assert!(ws.add(kind));
            ws.selected.unwrap()
        };
        let admin = add(Kind::Pc);
        let blocked = add(Kind::Pc);
        let dns = add(Kind::Server);
        assert!(ws.add_model(EquipmentModel::Router4331));
        let router = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::Switch2960));
        let switch = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::WirelessAccessPoint));
        let ap = ws.selected.unwrap();
        assert!(ws.add_model(EquipmentModel::Laptop));
        let radio = ws.selected.unwrap();
        let ip = |last| Ipv4Addr::new(192, 168, 44, last);
        let host = |last| HostIpv4::new(ip(last), 24).ok();
        for (node, last) in [(admin, 4), (blocked, 6), (dns, 8), (radio, 7)] {
            ws.topology.set_running_host_ipv4(node, host(last)).unwrap();
            if node != dns {
                ws.topology.set_running_host_dns(node, Some(ip(8))).unwrap();
            }
        }
        // Real models, explicit active physical interfaces, no invented routes.
        for (n, p, sw_port) in [
            (admin, 0, 0),
            (blocked, 0, 1),
            (dns, 0, 2),
            (router, 0, 3),
            (ap, 0, 4),
        ] {
            assert!(ws.change(Change::Connect {
                a: Endpoint { node: n, port: p },
                b: Endpoint {
                    node: switch,
                    port: sw_port
                },
                cable: Some(Medium::Copper)
            }));
        }
        for (node, lines) in [
            (
                router,
                vec![
                    "interface GigabitEthernet0/0/0",
                    "ip address 192.168.44.5 255.255.255.0",
                    "no shutdown",
                    "exit",
                    "interface GigabitEthernet0/0/1",
                    "ip address 8.8.8.1 255.0.0.0",
                    "no shutdown",
                    "exit",
                    "access-list 1 deny any",
                ],
            ),
            (
                switch,
                vec![
                    "interface Vlan1",
                    "description lan",
                    "ip address 192.168.44.55 255.255.255.0",
                    "no shutdown",
                    "exit",
                ],
            ),
        ] {
            let mut cli = netlab_device_cli::Session::default();
            for cmd in [
                "enable",
                "configure terminal",
                "enable password test-enable",
                "username labadmin password test-user",
                "access-list 1 permit host 192.168.44.4",
            ] {
                cli.execute(&mut ws.topology, node, cmd)
                    .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
            }
            for cmd in lines {
                cli.execute(&mut ws.topology, node, cmd)
                    .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
            }
            for cmd in [
                "line console 0",
                "password test-console",
                "login",
                "exit",
                "line vty 0 4",
                "access-class 1 in",
                "password test-vty",
                "login",
                "exit",
                "line vty 5 15",
                "login",
                "exit",
                "end",
                "write memory",
            ] {
                cli.execute(&mut ws.topology, node, cmd)
                    .unwrap_or_else(|e| panic!("{cmd}: {e:?}"));
            }
        }
        let mut zone = DnsZone::default();
        for (name, last) in [("r0", 5), ("sw0", 55)] {
            assert!(zone.put(
                DnsName::parse(name).unwrap(),
                DnsRecord {
                    address: ip(last),
                    ttl: 60
                }
            ));
        }
        ws.topology
            .set_running_dns_config(
                dns,
                Some(DnsConfig {
                    enabled: true,
                    zone,
                }),
            )
            .unwrap();
        for (node, role) in [
            (ap, wireless::Role::AccessPoint),
            (radio, wireless::Role::Client),
        ] {
            ws.topology
                .set_running_wireless(
                    node,
                    Some(wireless::Config {
                        role,
                        network: wireless::NetworkName::new("BobLab").unwrap(),
                        lesson: wireless::Lesson::Open,
                        passphrase: None,
                        ipv4: None,
                    }),
                )
                .unwrap();
        }
        ws.wireless
            .join(&ws.topology, radio, ap, ExampleProof::NotNeeded)
            .unwrap();
        for (hostname, last, device) in [("r0", 5, router), ("sw0", 55, switch)] {
            for client in [admin, blocked, radio] {
                assert_eq!(
                    resolve_management_address(&ws, client, hostname),
                    Ok(ip(last))
                );
                let snapshot = ws.service_project();
                let target = m::targets(&snapshot, ip(last))[0];
                assert_eq!(target.endpoint.node, device);
                let report = m::exchange(&snapshot, client, target, Protocol::Telnet).unwrap();
                // Verify a genuine ACL denial, not simply missing connectivity.
                let acl_denied = report.trace.iter().any(|entry| {
                    matches!(
                        entry.action,
                        Action::Dropped {
                            reason: Drop::AclDenied { .. },
                            ..
                        }
                    )
                });
                assert_eq!(acl_denied, client != admin);
                let mut remote = Editor::default();
                assert!(remote.command(&["telnet", hostname]));
                remote.password = "test-vty".into();
                remote.connect_managed(&ws, client, Locale::En);
                assert!(remote.password.is_empty());
                assert_eq!(remote.terminal.is_some(), client == admin);
                if let Some((target, _, mut terminal)) = remote.terminal {
                    assert_eq!(target.endpoint.node, device);
                    assert_eq!(terminal.session.mode(), netlab_device_cli::Mode::User);
                    terminal.input = "enable".into();
                    terminal.execute(&mut ws, device, Locale::En, None);
                    assert!(terminal.session.secret_input());
                    terminal.input = "test-enable".into();
                    terminal.execute(&mut ws, device, Locale::En, None);
                    assert_eq!(terminal.session.mode(), netlab_device_cli::Mode::Privileged);
                    assert!(
                        terminal
                            .transcript
                            .iter()
                            .all(|line| !line.contains("test-enable"))
                    );
                } else {
                    assert!(
                        remote
                            .management_status
                            .as_deref()
                            .is_some_and(|text| text.contains("ACL"))
                    );
                }
            }
            let mut wrong = Editor::default();
            assert!(wrong.command(&["telnet", hostname]));
            wrong.password = "incorrect".into();
            wrong.connect_managed(&ws, admin, Locale::En);
            assert!(wrong.terminal.is_none());
            assert!(
                wrong
                    .management_status
                    .as_deref()
                    .is_some_and(|text| text.contains("Access denied"))
            );
        }
        assert_eq!(
            ws.topology
                .svi_description(switch, netlab_topology::vlan::Id::DEFAULT, false),
            Some("lan")
        );
        let archive =
            netlab_project_format::write_to(Cursor::new(Vec::new()), &ws.topology).unwrap();
        let reopened = netlab_project_format::read_from(archive).unwrap().project;
        assert_eq!(
            reopened.svi_description(switch, netlab_topology::vlan::Id::DEFAULT, true),
            Some("lan")
        );

        for node in [router, switch] {
            assert_eq!(
                reopened.management(node, false),
                ws.topology.management(node, false)
            );
            assert_eq!(
                reopened.management(node, true),
                ws.topology.management(node, true)
            );
        }
    }

    #[test]
    fn console_panel_survives_auto_rip_but_revokes_on_policy_and_route_changes() {
        use crate::services::service_lab::{routed_lease, stable_ticks};
        let (mut ws, pc, server) = routed_lease();
        let ctx = egui::Context::default();
        let mut editor = Editor::default();
        let draw = |editor: &mut Editor, ws: &mut Workspace| {
            let _ = ctx.run(Default::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| editor.show(ui, ws, pc, Locale::En));
            });
        };
        let request = Request {
            origin: nic(pc),
            target: nic(server),
            lesson: Lesson::Ssh,
            principal: Principal::LabStudent,
            proof: ExampleProof::Matching,
        };
        draw(&mut editor, &mut ws);
        ws.remote_console
            .connect(&ws.service_project(), ws.revision, request)
            .unwrap();
        editor.view = Some(ws.remote_console.view(pc).unwrap());
        ws.remote_console.advance().unwrap();
        stable_ticks(&mut ws);
        let previous = ws.topology.clone();
        ws.topology.set_running_ftp_config(server, None).unwrap();
        ws.record_if_changed(previous);
        draw(&mut editor, &mut ws);
        assert_eq!(ws.remote_console.remaining(pc), Some(25));
        assert!(editor.view.is_some());
        assert!(ws.remote_console.view(pc).is_ok());
        let previous = ws.topology.clone();
        ws.topology.set_running_aaa_config(server, None).unwrap();
        ws.record_if_changed(previous);
        assert!(ws.history(false));
        draw(&mut editor, &mut ws);
        assert!(editor.view.is_none());
        assert_eq!(ws.remote_console.view(pc), Err(Problem::NoSuchSession));
        ws.remote_console
            .connect(&ws.service_project(), ws.revision, request)
            .unwrap();
        let rip = ws.rip.as_mut().unwrap();
        let interface = ws
            .topology
            .nodes()
            .find_map(|(id, _)| {
                rip.routes(id)
                    .next()
                    .map(|(_, route)| route.learned_from.via)
            })
            .unwrap();
        rip.set_port(interface, false).unwrap();
        draw(&mut editor, &mut ws);
        assert_eq!(ws.remote_console.remaining(pc), None);
    }

    #[test]
    fn dhcp_rip_remote_console_tcp_lesson_and_stale_lease() {
        use crate::services::service_lab::{SERVER, routed_lease};
        let (mut ws, pc, server) = routed_lease();
        let before = ws.topology.clone();
        let network = ws.service_project();
        for lesson in [Lesson::Ssh, Lesson::Telnet] {
            let stamp = ws.console_stamp();
            ws.remote_console.sync_network(stamp);
            ws.remote_console
                .connect(
                    &network,
                    ws.revision,
                    Request {
                        origin: nic(pc),
                        target: nic(server),
                        lesson,
                        principal: Principal::LabStudent,
                        proof: ExampleProof::Matching,
                    },
                )
                .unwrap();
            assert_eq!(
                ws.remote_console.view(pc).unwrap().ipv4.unwrap().address(),
                SERVER
            );
            ws.remote_console.disconnect(pc).unwrap();
        }
        assert_eq!(ws.topology, before);
        ws.remote_console
            .connect(
                &network,
                ws.revision,
                Request {
                    origin: nic(pc),
                    target: nic(server),
                    lesson: Lesson::Telnet,
                    principal: Principal::LabStudent,
                    proof: ExampleProof::Matching,
                },
            )
            .unwrap();
        assert!(ws.release_ipv4(pc).unwrap());
        let stamp = ws.console_stamp();
        ws.remote_console.sync_network(stamp);
        assert_eq!(ws.remote_console.view(pc), Err(Problem::NoSuchSession));
    }

    use super::*;
    use crate::{Change, Kind};
    use netlab_topology::{Command, remote_console};

    fn lab() -> (Workspace, NodeId, NodeId) {
        let mut ws = Workspace::new();
        assert!(ws.add(Kind::Pc));
        let pc = ws.selected.unwrap();
        assert!(ws.add(Kind::Server));
        let server = ws.selected.unwrap();
        for (id, offset) in [(pc, 20), (server, 21)] {
            ws.topology
                .set_running_host_ipv4(id, HostIpv4::new([192, 0, 2, offset].into(), 24).ok())
                .unwrap();
        }
        ws.topology
            .apply(Command::Connect {
                a: nic(pc),
                b: nic(server),
                cable: None,
            })
            .unwrap();
        ws.topology
            .set_running_aaa_config(
                server,
                Some(netlab_topology::aaa::Config {
                    network_enabled: false,
                    administration_enabled: true,
                }),
            )
            .unwrap();
        ws.topology
            .set_running_remote_console(
                server,
                remote_console::Config::new(0, remote_console::Profile::SshExercise, 5),
            )
            .unwrap();
        (ws, pc, server)
    }

    #[test]
    fn allowed_session_counts_down_and_is_invalidated_by_workspace_edit() {
        let (mut ws, pc, server) = lab();
        let r = Request {
            origin: nic(pc),
            target: nic(server),
            lesson: Lesson::Ssh,
            principal: Principal::LabStudent,
            proof: ExampleProof::Matching,
        };
        let bad = Request {
            proof: ExampleProof::Incorrect,
            ..r
        };
        assert_eq!(
            ws.remote_console.connect(&ws.topology, ws.revision, bad),
            Err(Problem::Denied(Reason::IncorrectExampleProof))
        );
        ws.remote_console
            .connect(&ws.topology, ws.revision, r)
            .unwrap();
        assert_eq!(ws.remote_console.remaining(pc), Some(5));
        assert_eq!(
            ws.remote_console
                .view(pc)
                .unwrap()
                .ipv4
                .unwrap()
                .address()
                .octets(),
            [192, 0, 2, 21]
        );
        ws.remote_console.advance().unwrap();
        assert_eq!(ws.remote_console.remaining(pc), None);
        assert_eq!(ws.remote_console.view(pc), Err(Problem::NoSuchSession));
        ws.remote_console
            .connect(&ws.topology, ws.revision, r)
            .unwrap();
        ws.remote_console.disconnect(pc).unwrap();
        assert_eq!(ws.remote_console.remaining(pc), None);
        ws.remote_console
            .connect(&ws.topology, ws.revision, r)
            .unwrap();
        assert!(ws.change(Change::Remove(server)));
        assert_eq!(ws.remote_console.remaining(pc), None);
        assert_eq!(ws.remote_console.view(pc), Err(Problem::NoSuchSession));
    }

    #[test]
    fn narrow_bilingual_client_stays_in_the_panel() {
        let (mut ws, pc, _) = lab();
        let ctx = egui::Context::default();
        for locale in [Locale::Ru, Locale::En] {
            let mut editor = Editor::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(250.0, 620.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        editor.show(ui, &mut ws, pc, locale);
                        assert!(ui.min_rect().right() <= 250.0);
                    });
                },
            );
            assert!(!output.shapes.is_empty());
        }
        assert!(ws.remote_console.table.is_none());
    }
}
